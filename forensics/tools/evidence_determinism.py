#!/usr/bin/env python3
"""openssl-rs — is the committed evidence what the generators actually produce?

Why this is not a plain `git diff`
---------------------------------
Most derived artefacts are a pure function of committed inputs and must be
byte-identical when regenerated. A few *fields* are not, because they record the
**build product** — the compiler's output — rather than a committed input:

  * `inputs[name=crate-archive|extra-object].sha256` in
    `forensics/atlas/implemented-surface.json`. A Rust static archive is not
    guaranteed byte-reproducible across build environments.
  * `internal_symbols.compiler_emitted_count` in the same artefact. Which global
    symbols a toolchain emits is a property of that toolchain: most of the
    archive's symbol population is LLVM-internalised anonymous data named
    `anon.<hash>.<n>.llvm.<hash>`, and those hashes change from build to build.
    The *names* are not recorded at all for this reason; the stable C-identifier
    subset is (`internal_symbols.c_style`) and **is** compared exactly.
  * `body_hash` is computed over the evidence subset of `body`, so the build
    product cannot propagate into it, and the obligation ledgers bind that
    digest rather than the artefact's file digest.

So this tool compares the committed artefacts against freshly generated ones
after **normalising exactly those declared fields**, and it reports which fields
it normalised and why. Everything else — every count, every symbol name, every
phase state, every obligation — is compared exactly.

What it catches
---------------
A committed artefact that has drifted from its generator: a ledger whose counts no
longer match the implemented surface, a `STATUS.md` that was edited by hand, a
phase state that was not re-derived after the evidence changed. Those are the ways
a claim silently becomes unverifiable.

Usage
-----
    python3 forensics/tools/evidence_determinism.py          # regenerate and converge
    python3 forensics/tools/evidence_determinism.py --keep   # leave converged outputs written
    python3 forensics/tools/evidence_determinism.py --max-passes 3

A bounded convergence search runs the registry until the normalised comparison
shows zero moves, then stops. A generator that returns different bytes for the
same input is refused immediately as nondeterministic rather than iterated.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atlas_common import REPO_ROOT, rel  # noqa: E402

# The generators, in dependency order: each may consume the previous artefact.
# `implemented_surface.py` needs a built archive, so the build is a precondition
# and the caller runs it first.
#
# The per-stratum obligation generators are **discovered**, not listed. Listing them
# meant every new stratum had to remember to add its generator here as well as to the
# court runner, the ownership audit and the regression guard -- four registries for
# one fact, which is the failure mode `run_courts.py` removed for the courts and
# D94 records in full. The glob is checked in both directions below: a
# `phase<N>_obligations.py` with no ledger, and a ledger with no generator, are both
# failures rather than silent omissions.
#
# `ownership_audit.py` sits **after** the obligation generators, not before them: it
# reconciles the ledgers and records each one's sha256 as an input, so running it
# first makes it record the *previous* generation's hashes. That mistake is invisible
# to this tool, because `inputs[].sha256` for a path that is itself compared is
# normalised away (COMPARED_INPUT_PATHS below) -- the ledger's content is compared
# directly, so a wrong recorded hash changes nothing this check can see. It was found
# by running the audit alone, after the ledgers, and watching the recorded hashes
# move. Measured on the Phase 5.3 landing.
GENERATORS_BEFORE_LEDGERS = [
    "forensics/tools/symbol_ownership.py",
    "forensics/tools/implemented_surface.py",
    # Phase 6.7b: the character-class table, derived from the authority's own
    # `crypto/ctype.c`. It is listed so that a stale committed copy is a failure
    # rather than a silent divergence: the whole point of generating it was to stop
    # 128 masks being recalled, and a generator nothing re-runs would reintroduce
    # exactly that.
    "forensics/tools/gen_ctype_table.py",
    # The error-coordinate plane (D135, closing D109's open half). It reads the
    # authority's source tree too, so it carries the same two-tier check: re-derive when
    # the tree is present, and check `src/runtime/err_sites.rs` against the committed
    # `err-raise-sites.json` when it is not. `check_evidence_portability.py` tests
    # `ed.GENERATORS` as one set, so listing it here is also what puts it in that gate's
    # exercised set -- which was the other half of what D109 left open, and the reason
    # doing only one of the two would have replaced one silent gap with two.
    "forensics/tools/gen_err_raise_sites.py",
    "forensics/tools/gen_bn_primes.py",
    # Phase 8.5's named-group constants (D332). It is listed here so a stale committed copy
    # is a failure and not a silent divergence: the whole point of reading 13,536 bytes of
    # limb data back from the authority instead of transcribing them is defeated by a
    # generator nothing re-runs. It has two tiers like the two above -- re-derive with the
    # authority present, rebuild-and-compare from the committed pair without it -- and it
    # additionally checks `src/bn/dh.rs`'s accessor table against `bn_dh.c`'s own
    # `make_dh_bn` inventory in **both** tiers, so a hand edit to that table fails on a
    # runner with no authority too.
    "forensics/tools/gen_bn_dh.py",
    # Phase 8.7's built-in curve parameters (D334). Listed here so a stale committed copy is a
    # failure and not a silent divergence: the whole point of reading 14,542 bytes of curve
    # constants back from the authority instead of transcribing them is defeated by a generator
    # nothing re-runs. It has the same two tiers as the three above -- re-derive with the
    # authority present, rebuild-and-compare from the committed pair without it -- and it
    # additionally checks `src/ec/support.rs`'s two name tables against `crypto/evp/ec_support.c`
    # in **both** tiers, so a hand edit to that module fails on a runner with no authority too.
    "forensics/tools/gen_ec_curves.py",
    # The provider algorithm-row census (D237). It reads the authority's provider tables and
    # the crate's two provider modules, and nothing else, so it has no position dependence
    # beyond being after the crate's sources are final; it is listed here so a stale
    # committed copy is a failure rather than a silent divergence. The whole point of the
    # census is that `DES3-WRAP` was invisible, so a generator nothing re-runs would
    # reintroduce exactly that.
    "forensics/tools/gen_provider_algorithms.py",
    # Phase 18.1's hostile TLS corpus. It reads no authority -- the corpus is authored state, not
    # authority-derived -- but it is listed here so a stale committed fixture is a failure and not
    # a silent divergence: the whole point of a *fixed* corpus is that the bytes the court drove
    # are the bytes the generator derives, and a corpus nothing re-runs would drift from the
    # ledger row that names it. It writes one file per entry plus the manifest; the manifest is
    # compared below, and `RT-HOSTILE-TLS` itself re-verifies every entry byte for byte, so a hand
    # edit to a fixture fails the court rather than changing what it drove.
    "forensics/tools/gen_hostile_tls_corpus.py",
    # Phase 18.2's hostile X.509 / malformed-input corpus. Like 18.1's it reads no authority --
    # the corpus is authored state over four committed Phase 17 fixtures -- but it is listed
    # here so a stale committed fixture is a failure and not a silent divergence: the whole
    # point of a *fixed* corpus is that the bytes the court drove are the bytes the generator
    # derives. It writes one file per entry plus the manifest; the manifest is compared below,
    # and `RT-HOSTILE-X509` itself re-verifies every entry byte for byte, so a hand edit to a
    # fixture fails the court rather than changing what it drove.
    "forensics/tools/gen_hostile_x509_corpus.py",
    # Phase 18.6's measured unsafe / FFI footprint. It reads only the crate's own
    # `src/**/*.rs`, so it has no position dependence beyond being after the sources are final;
    # it is listed here so a stale committed footprint is a failure and not a silent divergence.
    # The whole point of the table is that the memory-safety claim is a measurement rather than
    # an assertion, which a generator nothing re-runs would defeat. `render_status.py` renders it
    # into `forensics/STATUS.md`, so it must run before that renderer, and the register court in
    # `phase18_courts.py` re-scans against the authored bounds at court time.
    "forensics/tools/unsafe_footprint.py",
    # Phase 23.1's release catalogue and lineage (D535). It reads the committed archaeology
    # snapshot `forensics/multitrack/release-archaeology.json` and nothing else, so it has no
    # position dependence beyond being after the sources are final; it is listed here so a stale
    # committed catalogue is a failure rather than a silent divergence. The whole point of
    # deriving the catalogue from the snapshot rather than typing it is that the lineage is a
    # fact a reader can recompute, which a generator nothing re-runs would defeat. The court
    # `RT-RELEASE-CATALOG` reads the two artefacts it writes.
    "forensics/tools/authority_catalog.py",
    # Phase 23.3's parameterized archaeology atlas (D538). It is a pure function of committed
    # inputs -- the default-authority alias, the admitted/historical registries and the committed
    # source manifests -- so a stale receipt or plane census is a failure rather than a silent
    # divergence. The RT-ATLAS-PARAMETERIZATION court reads the two artefacts it writes and
    # re-derives every census through the same generator.
    "forensics/tools/atlas_authority.py",
    # Phase 23.5's entity lineage (D538's second identity plane). It is a pure function of the
    # committed per-authority atlases -- the declaration and public-symbol planes -- so a stale
    # committed plane is a failure rather than a silent divergence. The RT-ENTITY-LINEAGE court
    # reads the artefact it writes and re-derives every relation through the same identity shapes.
    "forensics/tools/entity_lineage.py",
    # Phase 23.6's delta engine. It is a pure function of the committed atlases and the entity
    # lineage -- the semantic compatibility delta over the canonical release-graph edges -- so a
    # stale committed edge delta is a failure rather than a silent divergence, and no pairwise
    # combination beyond the canonical edges is written. The RT-DELTA-ENGINE court reads the
    # artefacts it writes and re-derives every row through the same engine.
    "forensics/tools/authority_delta.py",
    # Phase 23.7's ABI/history façades. In the court container it is a pure function of the
    # committed measurement `forensics/multitrack/abi-facades.json`: it re-checks each layout's
    # provenance against the committed source manifest and regenerates
    # `src/compat/layout_generated.rs`, the repr(C) façades and their compile-time assertions, so
    # a cargo-visible generated file cannot drift from the measurement. (`--measure` runs only in
    # the historical venue and writes the measurement itself; the court never needs a compiler.)
    "forensics/tools/gen_abi_facades.py",
    # Phase 23.8's semantic multitrack courts. Its default run is a pure function of the committed
    # artefact's own preserved raw transcripts: it re-derives every normalized observation through
    # the same adapter and re-classifies every difference against the committed 23.6 delta engine,
    # so a stale committed plane is a failure rather than a silent divergence. (`--measure` compiles
    # and runs the probe against both authorities and runs only in the court venue; the court and
    # this re-derivation need neither a compiler nor an authority prefix.)
    "forensics/tools/gen_semantic_courts.py",
    # Phase 23.9's directional, dimension-specific compatibility views. It is a pure function of the
    # committed authorities' own evidence -- the authority-node registry, the production atlas, the
    # historical build receipts and census, the source manifest and the committed Phase-2
    # distribution shell -- so a stale committed plane is a failure rather than a silent divergence.
    # The RT-COMPATIBILITY-VIEWS court re-derives the whole plane through the same generator and
    # refuses a view relayed from another authority.
    "forensics/tools/compat_views.py",
    # Phase 23.12's directional, dimension-specific compatibility edges. It is a pure function of
    # the committed edge deltas, the entity lineage, the compatibility views and the Phase-2 ABI
    # courts, so a stale committed plane -- or a verdict that was typed rather than derived -- is a
    # failure rather than a silent divergence. The RT-COMPATIBILITY-EDGES court re-derives the whole
    # plane through the same generator and refuses a side whose evidence is inherited from the other.
    "forensics/tools/compat_edges.py",
    # Phase 23.13's negative and positive obligations. It is a pure function of the committed
    # censuses, ABI/history façades, edge deltas and symbols planes, so a stale committed plane --
    # or an obligation whose state was typed rather than read from its evidence -- is a failure
    # rather than a silent divergence. The RT-NEGATIVE-OBLIGATIONS court re-derives the whole plane
    # through the same generator and re-reads each record's named evidence through `adjudicate`.
    "forensics/tools/negative_obligations.py",
    # Phase 23.11's downstream multitrack court. Its default run is a pure function of the committed
    # artefact's own preserved raw outputs: it re-derives every consumer record from the raw build
    # and run bytes through the same code, so a stale committed record -- or a hand-typed outcome --
    # is a failure rather than a silent divergence. (`--measure` builds and runs the consumers
    # against the authority prefixes and runs only in the historical and forensic venues, one venue
    # per set of trials; the court and this re-derivation need neither a compiler nor a prefix.) It
    # sits **before** `historical_population.py`, which reads its `downstream-evidenced` rung, so a
    # plan change propagates in one pass rather than leaving the population stale.
    "forensics/tools/downstream_multitrack.py",
    # Phase 23.10's historical population. It is a pure function of the committed catalogue, the
    # authority-node registry, the acquisition and build receipts, the committed atlases, the
    # compatibility views, the semantic pair and the downstream-multitrack plane, so a stale
    # committed record -- or a hand-typed status -- is a failure rather than a silent divergence.
    # The RT-HISTORICAL-POPULATION court re-derives the whole record through the same generator and
    # refuses a typed status.
    "forensics/tools/historical_population.py",
    # Phase 23.15's support-status ladder (D545). It reuses 23.10's derivation -- it calls the
    # historical-population generator and re-expresses each record as the schema-validated
    # `support_status` row the plan names, adding the per-rung evidence and the reason for each rung
    # not attained, so the status has one derivation rather than two. The RT-SUPPORT-STATUS court
    # re-derives the whole plane through the same generator, reconciles every row with its population
    # record, and checks each attained rung is backed by the artefact that establishes it.
    "forensics/tools/support_status.py",
    # Phase 24.4's P1000 + reserve freeze. It is a pure function of committed non-ledger inputs --
    # the committed 24.2 families, the frozen 24.1 ranking evidence, and the committed 24.3
    # consensus signal it imports -- so a stale committed freeze, or a population re-selected by
    # something other than the recorded rule, is a failure rather than a silent divergence. It sits
    # **before** the ledgers because it reads no ledger; the RT-FAMILY-FREEZE court re-derives the
    # whole population through the same rule and refuses a family typed into the 1,000.
    "forensics/tools/downstream_freeze.py",
    # Phase 24.5's precommitted holdout partition. It is a pure function of committed non-ledger
    # inputs -- the committed 24.4 frozen P1000 and the committed 24.2 families -- so a stale
    # committed partition, or one re-divided by something other than the recorded rule, is a failure
    # rather than a silent divergence. It sits **after** the freeze (it reads family-freeze.json) and
    # **before** the ledgers because it reads no ledger; the RT-HOLDOUT-PARTITION court re-derives the
    # whole split through the same rule and refuses a holdout chosen after a candidate failure.
    "forensics/tools/downstream_holdout.py",
    # Phase 24.8's failure discovery/minimization plane. Unlike 24.6's and 24.7's atlases below it
    # executes nothing: it is a **pure function of committed inputs** -- the committed 24.6 build/link
    # atlas, the committed 24.7 runtime/functional atlas and the committed 24.4 frozen P1000 -- so a
    # stale committed failures plane, or a leftover re-classified by something other than the record's
    # authority row, is a failure rather than a silent divergence. It is exactly the pure aggregate the
    # 24.6/24.7 comments below anticipated ("a later subphase that derives a pure aggregate from it is
    # what belongs in this list"). It sits **after** the atlases it reads and **before** the ledgers
    # because it reads no ledger; the RT-FAILURE-MINIMIZATION court re-derives the whole plane through
    # the same functions and refuses a candidate-specific label the authority baseline does not justify.
    "forensics/tools/downstream_failures.py",
    # Phase 24.13's atlas reconciliation. Like 24.8's failures plane it executes nothing: it is a
    # **pure function of committed inputs** -- every committed Phase-24 plane (the frozen P1000 and
    # holdout, the build/link and runtime/functional atlases, the failures plane, the high-value tier,
    # the hostility corpus, the candidate freeze, the full P1000 run, the usage fingerprints) plus the
    # committed Phase-22 known-universe and reachability atlases it reads for coverage and the
    # direct/inferred projection -- so a stale committed reconciliation, or a rate/residual/failure
    # re-typed rather than re-derived, is a failure rather than a silent divergence. It is exactly the
    # pure aggregate the 24.6/24.7 comments below name ("the reconciliation") and the 24.8 comment
    # named as the pattern; the RT-ATLAS-RECONCILIATION court re-derives the whole accounted view
    # through the same functions and refuses a counted family with no verdict, an unknown residual, a
    # dropped failure or a hostility result mixed into the P1000 rate.
    "forensics/tools/downstream_reconciliation.py",
    # Phase 24.16's biggest-mover shared-blocker analysis. Like 24.8's and 24.13's planes it
    # executes nothing: it is a **pure function of the committed Phase-24 planes** (the frozen P1000,
    # the families, the build/link and runtime/functional atlases, the failures plane, the final
    # P1000 run and the reconciliation), so a stale committed analysis -- or a blocker, a count, a
    # funnel figure or a recipe-queue entry typed rather than re-derived -- is a failure rather than a
    # silent divergence. It reads no ledger; the RT-BLOCKER-LEVERAGE court re-derives the whole
    # partition, the ranking, the counts, the funnel and the queue through the same functions and
    # refuses a family the partition omits or double-counts. It must run **after** the planes above it
    # in this block, which it reads.
    "forensics/tools/downstream_blockers.py",
    # Phase 24.17's biggest-mover remediation record. Like 24.16's analysis it executes nothing: it
    # is a **pure function of the committed Phase-24 planes** (the committed analysis, the build/link
    # and runtime/functional atlases, the final P1000 run, the frozen P1000) plus the preserved
    # pre-remediation baseline `forensics/downstream/blocker-remediation-baseline.json`, so a stale
    # committed record -- or a movement figure that disagrees with the planes -- is a failure rather
    # than a silent divergence. It reads no ledger; the RT-BLOCKER-REMEDIATION court re-derives the
    # whole record through the same functions and refuses a claimed fix with no measured movement or
    # a still-blocked class marked resolved. It must run **after** the analysis above it, which it
    # reads.
    "forensics/tools/downstream_remediation.py",
    # Phase 24.18's recipe-admission campaign record. Like 24.17's record it executes nothing: it is
    # a **pure function of the committed Phase-24 planes** (the committed analysis, the build/link
    # and runtime/functional atlases, the final P1000 run and the frozen P1000) plus the preserved
    # pre-campaign baseline `forensics/downstream/recipe-campaign-baseline.json` and its own authored
    # attempt record, so a stale committed record -- or a movement figure that disagrees with the
    # planes, or an admitted recipe the atlas does not show linked -- is a failure rather than a
    # silent divergence. It reads no ledger; the RT-RECIPE-CAMPAIGN court re-derives the whole record
    # through the same functions and refuses a recipe that was not really built. The recipes it admits
    # are built by `downstream_build_link.py`, which imports its catalogue. It must run **after** the
    # analysis above it, which it reads.
    "forensics/tools/downstream_recipe_campaign.py",
    # Phase 24.19's close-candidate reclamation batch. Like 24.18's campaign it executes nothing: it
    # is a **pure function of the committed Phase-24 planes** (the committed analysis, the build/link
    # and runtime/functional atlases, the final P1000 run and the frozen P1000) plus the preserved
    # pre-batch baseline `forensics/downstream/close-batch-baseline.json` and its own authored attempt
    # record `forensics/downstream/close-batch-attempts.json`, so a stale committed record -- or a
    # movement figure that disagrees with the planes, an admitted recipe the atlas does not show
    # linked, or a classification finding that was not really built -- is a failure rather than a
    # silent divergence. It reads no ledger; the RT-CLOSE-BATCH court re-derives the whole record
    # through the same functions. The recipes it admits are built by `downstream_build_link.py`, which
    # imports its catalogue. It must run **after** the campaign above it, which it reads.
    "forensics/tools/downstream_close_batch.py",
    # Phase 24.6's **build/link atlas is deliberately not here, and not in `COMPARED`.** It is
    # produced by measurement -- real builds of real downstream releases inside the court container --
    # so the level each build reaches and the ELF it links are a function of the court's toolchain and
    # of the network, not of committed inputs; regenerating it needs a compiler and a prefix that a
    # CI runner (which runs this tool host-side) does not have, and the Docker-only guard refuses a
    # host invocation of the tool before it builds anything. This is the same precedent as the
    # Phase-17 measured corpus under `courts/phase17/downstream/*/result.json`: the raw measurement is
    # the court's business (`RT-BUILD-LINK-ATLAS` re-runs only its pure checks over the committed
    # artefact), not a byte-compared artefact here. If a later subphase derives a pure aggregate from
    # it, that aggregate is what belongs in this list.
    #
    # Phase 24.7's **runtime/functional atlas follows the same precedent, for the same reason and one
    # more.** It is measurement -- real builds and real local workloads inside the court container --
    # so the level a run reaches and its normalised transcript are a function of the court's toolchain
    # and of the network, not of committed inputs; a CI runner has no compiler, no prefix and no
    # loopback peer for the workloads, and the Docker-only guard refuses a host invocation before it
    # builds or launches anything. It also carries a per-run transcript digest that is a measurement,
    # not a derivation. The raw measurement is the court's business (`RT-RUNTIME-FUNCTIONAL-ATLAS`
    # re-runs only its pure checks over the committed artefact), exactly as the Phase-17 measured
    # corpus and 24.6's atlas are. A later subphase that derives a pure aggregate from it (the
    # failure minimisation, the reconciliation) is what belongs in this list.
    #
    # Phase 24.9's high-value deep tier and **Phase 24.10's hostility-augmentation corpus follow the
    # same precedent, for the same reason.** Both are measurement: the tier re-runs the Phase-17
    # build harnesses for Git and CPython, and the hostility corpus compiles a bounded set of rare-
    # surface probes (custom BIO, legacy ENGINE, provider config, the error queue, layout,
    # fork/reinit, threading, dlopen, PKCS#12, CMS, cross-implementation TLS, static) against each
    # subject and runs them locally, so the level a run reaches and its normalised transcript are a
    # function of the court's toolchain and of the network, not of committed inputs. A CI runner has
    # no compiler, no install prefix and no loopback TLS peer, and the Docker-only guard refuses a
    # host invocation before either builds anything. Neither artefact is listed here; their courts
    # (`RT-HIGH-VALUE-TIER`, `RT-HOSTILITY-AUGMENTATION`) re-run only their pure selection/checks
    # over the committed artefacts. 24.10 is a **separate** corpus, but that changes nothing about
    # how it is regenerated: it is still measurement, and a later subphase that derives a pure
    # aggregate from it is what would belong in this list.
    #
    # Phase 24.11's candidate freeze follows the same precedent, for the same reason and one more. It
    # re-runs the precommitted holdout against the frozen candidate using the exact 24.6/24.7
    # recipe/workload machinery, so the level a run reaches, its normalised transcript and the
    # candidate install's digests at the moment of the run are a measurement. It also carries an
    # **immutable first_run** that a re-run must never overwrite (a rerun is appended, not folded in),
    # so regenerating it is a deliberate act, not a byte-compare. It is therefore not listed here; the
    # `RT-CANDIDATE-FREEZE` court re-runs only its pure checks -- the identity re-derivation from the
    # committed install, the precommitted-set check, the first_run immutability (every rerun attests
    # the recorded first_run), the verdict re-derivation and the fix-source check -- over the
    # committed artefact.
    #
    # Phase 24.12's final P1000 run follows the same precedent, for the same reason: it re-runs the
    # whole frozen population under both subjects against the frozen candidate using the exact
    # 24.6/24.7 recipe/workload machinery, so the level a run reaches and its normalised transcript
    # are a measurement, not a function of committed inputs -- a CI runner has no compiler, no install
    # prefix and no network, and the Docker-only guard refuses a host invocation before it builds
    # anything. It is therefore not listed here and not in `COMPARED`; the `RT-P1000-RUN` court
    # re-runs only its pure checks -- the identity re-derivation from the committed install and its
    # equality with the 24.11 freeze, the one-verdict-per-counted-family re-derivation, the section-20
    # PASS refusal, the UNKNOWN-is-zero check, the ladder and the counts -- over the committed
    # artefact.
    #
    # Phase 25.1's **compiler-backed source census follows the same precedent, for the same reason.**
    # `forensics/tools/ms_census.py` produces `artifacts/phase25/source-census.json` by measurement --
    # one clippy run with the built-in `unsafe_code` lint (plus the three named documentation lints)
    # and a pinned-nightly `-Zunpretty=expanded` -- so its unsafe contexts, compiler-derived sites
    # and LOC projection are a function of the court's exact toolchain and of the network, not of
    # committed inputs. A CI runner has no compiler and no pinned nightly, and the Docker-only guard
    # refuses a host invocation of `ms_census.py` before it runs anything. It is therefore not listed
    # here and not in `COMPARED`; the `MS-SOURCE-CENSUS` court re-runs only its pure checks
    # (`ms_census.census_findings` and `ms_census.census_sensitivity_control`) over the committed
    # artefact. If a later subphase derives a pure aggregate from the census, that aggregate is what
    # belongs in this list.
    #
    # **Phase 25.2's non-Rust trusted computing base (`forensics/tools/ms_non_rust_tcb.py` ->
    # `artifacts/phase25/non-rust-tcb.json`) follows the same precedent, for the same reason.** It
    # inventories the first-party C the crate compiles by compiling every adapter under
    # `-std=c11 -Wall -Wextra -Werror` and running `nm` for the object's symbol sets, and it scans
    # `src` for the extern blocks and the `core::arch` intrinsics -- so its rows are a function of the
    # court's exact C toolchain and its read of the crate, not of committed inputs, and it also
    # carries the 25.1 census's FFI site ids as a cross-reference. A CI runner has no C compiler and
    # no `nm`, and the Docker-only guard refuses a host invocation of `ms_non_rust_tcb.py` before it
    # runs anything. It is therefore not listed here and not in `COMPARED`; the `MS-NON-RUST-TCB`
    # court re-runs only its pure checks (`ms_non_rust_tcb.non_rust_findings` and
    # `ms_non_rust_tcb.non_rust_sensitivity_control`) over the committed artefact and the on-disk file
    # universe. If a later subphase derives a pure aggregate from this inventory, that aggregate is
    # what belongs in this list.
    #
    # **Phase 25.3's safety obligations (`forensics/tools/ms_obligations.py` ->
    # `artifacts/phase25/safety-obligations.json`) are a pure function of committed inputs, so they
    # belong here and are byte-compared.** The plane binds every compiler-derived unsafe site of the
    # 25.1 census to a grouped contract whose per-dimension obligations follow from the operation-kind
    # -> dimension rule recorded in the plane and the source-stated contract the census indexed; it
    # runs no compiler and reads no source tree, so `forensics/memory-safety/container.json` lists it
    # `metadata_only` and the Docker-only guard admits it on any host. A stale committed plane -- or a
    # typed count, a dropped site, or a discharge no source-stated contract can establish -- is a
    # failure rather than a silent divergence, and the `MS-SAFETY-OBLIGATIONS` court re-runs the same
    # pure checks over the committed artefact and the census it is derived from.
    "forensics/tools/ms_obligations.py",
    # **Phase 25.4's ownership/allocation/callback planes (`forensics/tools/ms_ownership_planes.py` ->
    # `artifacts/phase25/ownership-planes.json`) are a pure function of committed inputs too, so they
    # belong here and are byte-compared.** The plane classifies the compiler-derived sites of the
    # 25.1 census, the FFI boundaries of the 25.2 TCB and the committed source text (the allocation
    # families, the set/get/up_ref conventions, the callback registrations, the unsafe Send/Sync
    # impls, the globals and the exported bodies) against tables recorded in the plane. It compiles
    # nothing -- no compiler, no tool, no probe -- so `forensics/memory-safety/container.json` lists
    # it `metadata_only` and the Docker-only guard admits it on any host, exactly as `ms_obligations`
    # is. A stale committed plane -- or a typed count, a dropped record, a hidden UNKNOWN panic class
    # or an unmatched FREES edge with no finding -- is a failure rather than a silent divergence, and
    # the `MS-OWNERSHIP-PLANES` court re-runs the same pure checks over the committed artefact, the
    # census, the TCB and the source it classifies.
    "forensics/tools/ms_ownership_planes.py",
    # **Phase 25.5's Phase-22 reachability crosswalk (`forensics/tools/ms_phase22_crosswalk.py` ->
    # `artifacts/phase25/phase22-crosswalk.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It maps every compiler-derived unsafe site of the 25.1
    # census to the OpenSSL public compatibility roots that can reach it, reading the committed
    # Phase-22 reachability atlas (`compatibility-closure.json`), its entity plane
    # (`reconciliation.json`) and the module -> authority-unit correspondence
    # (`transcription-edges.json`, `internal-symbols.json`, `export-defining-units.json`). It
    # compiles nothing -- no compiler, no tool, no probe -- so `forensics/memory-safety/container.json`
    # lists it `metadata_only` and the Docker-only guard admits it on any host, exactly as
    # `ms_ownership_planes` is. A stale committed crosswalk -- or a dropped site, a site mapped to a
    # root the atlas does not reach, an inverse view that disagrees with the site map, an unresolved
    # site defaulted to a root or a re-derived graph -- is a failure rather than a silent divergence,
    # and the `MS-PHASE22-CROSSWALK` court re-runs the same pure checks over the committed artefact,
    # the census and the committed Phase-22 atlas.
    "forensics/tools/ms_phase22_crosswalk.py",
    # **Phase 25.6's Phase-24 downstream crosswalk (`forensics/tools/ms_phase24_crosswalk.py` ->
    # `artifacts/phase25/phase24-crosswalk.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It maps every compiler-derived unsafe site of the 25.1
    # census to the Phase-24 measured consumers that reach it, reading the committed 25.5 crosswalk
    # for the site -> authority-unit resolution, the Phase-22 entity plane for the name index, and
    # the committed Phase-24 downstream measurement (`usage-fingerprints.json`, `reconciliation.json`,
    # `runtime-functional-atlas.json`, `build-link-atlas.json`, `p1000-run.json`,
    # `family-freeze.json`) for the imports, the runtime levels, the clusters and the counted
    # population. It compiles nothing -- no compiler, no tool, no probe -- so
    # `forensics/memory-safety/container.json` lists it `metadata_only` and the Docker-only guard
    # admits it on any host, exactly as `ms_phase22_crosswalk` is. A stale committed crosswalk -- or
    # a typed consumer, a dropped site, a runtime-observed site with no runtime row, an inverse view
    # that disagrees with the forward map or a partial join with no residual -- is a failure rather
    # than a silent divergence, and the `MS-PHASE24-CROSSWALK` court re-runs the same pure checks
    # over the committed artefact, the census and the committed Phase-24 measurement.
    "forensics/tools/ms_phase24_crosswalk.py",
    # **Phase 25.7's exposure/data-flow classification (`forensics/tools/ms_exposure.py` ->
    # `artifacts/phase25/exposure.json`) is a pure function of committed inputs too, so it belongs
    # here and is byte-compared.** It gives every compiler-derived unsafe site of the 25.1 census
    # exactly one class from the closed exposure vocabulary, reading the committed 25.5 crosswalk
    # for the authority unit and public roots, the committed 25.6 crosswalk for the downstream
    # state, the committed 25.4 ownership planes for the manual allocation sites, and the census's
    # own file/module context; the attacker-input routes and the buffer-operation census follow from
    # the same committed parser identities. It compiles nothing -- no compiler, no tool, no probe --
    # so `forensics/memory-safety/container.json` lists it `metadata_only` and the Docker-only guard
    # admits it on any host, exactly as `ms_phase24_crosswalk` is. A stale committed classification
    # A stale committed classification
    # -- or a dropped site, a remote class with no justification, an attacker route with no path, an
    # inverse view that disagrees, a boundary plan marked executed, a typed count or an
    # unknown-reachability site assigned the non-exposed tier S0 (an unknown is tier SU) -- is a
    # failure
    # rather than a silent divergence, and the `MS-EXPOSURE-CLASSIFICATION` court re-runs the same
    # pure checks over the committed artefact and the committed planes it is derived from.
    "forensics/tools/ms_exposure.py",
    # **Phase 25.8's unsafe reduction (`forensics/tools/ms_reduction.py` ->
    # `artifacts/phase25/unsafe-reduction.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It is a pure derivation because this venue applies **no**
    # reduction: the worklist is a local-replacement feasibility census, not an impossibility result
    # -- none of the reachable operations screened against the ten local-substitution patterns was
    # locally replaceable without changing the public surface or behaviour (each candidate
    # replacement would change a signature or the foreign ABI, turn a documented precondition the
    # authority states into a defined panic, or remove no site at all), which is not a claim that the
    # rest of the core is irreducible -- so the census is unchanged and the tool runs no compiler. It
    # reads the committed 25.1 census, the committed 25.7 exposure
    # classification and the committed source spans the census names; `forensics/memory-safety/
    # container.json` lists it `metadata_only` and the Docker-only guard admits it on any host,
    # exactly as `ms_exposure` is. Had a reduction been applied, re-running the compiler census would
    # have been required and the tool would have followed the `ms_census.py` measurement precedent
    # instead of this list. A stale committed worklist -- or a dropped candidate class, a typed count,
    # an applied reduction with no test evidence, a weakened lint or a frozen census that disagrees
    # with the live census -- is a failure rather than a silent divergence, and the
    # `MS-UNSAFE-REDUCTION` court re-runs the same pure checks over the committed artefact, the census
    # and the exposure classification.
    "forensics/tools/ms_reduction.py",
    # **Phase 25.13's Phase-18 fuzz crosswalk (`forensics/tools/ms_phase18_fuzz_crosswalk.py` ->
    # `artifacts/phase25/phase18-fuzz-crosswalk.json`) is a pure function of committed inputs too,
    # so it belongs here and is byte-compared.** It joins every 25.7 attacker-input route to the
    # Phase-18 hostile-fuzz target whose surface group drives that input, reading the committed 25.1
    # census for the site universe, the committed 25.7 exposure classification for the routes and
    # their sites, and the committed Phase-18 hostile-fuzz evidence (the hostile-boundary register
    # for the target verdicts, corpus sizes and findings, the Phase-18 courts registry for the
    # verdicts and the bounded mutational screen for the fuzz evidence). It compiles nothing -- no
    # compiler, no fuzzer, no probe -- so `forensics/memory-safety/container.json` lists it
    # `metadata_only` and the Docker-only guard admits it on any host, exactly as `ms_reduction` is.
    # A stale committed crosswalk -- or a dropped site, a fuzzed-site claim with no Phase-18
    # evidence, a typed count, an inverse view that disagrees with the forward map, a coverage gap
    # with no residual or a tool state that is not the register's -- is a failure rather than a
    # silent divergence, and the `MS-PHASE18-FUZZ-CROSSWALK` court re-runs the same pure checks over
    # the committed artefact, the census, the committed 25.7 routes and the committed Phase-18
    # evidence.
    "forensics/tools/ms_phase18_fuzz_crosswalk.py",
    # **Phase 25.14's Phase-24 downstream safety coverage
    # (`forensics/tools/ms_phase24_safety_coverage.py` ->
    # `artifacts/phase25/phase24-safety-coverage.json`) is a pure function of committed inputs too,
    # so it belongs here and is byte-compared.** It measures the coverage of the unreduced unsafe
    # sites by the Phase-24 downstream runs, reading the committed 25.1 census for the site
    # universe, the committed 25.6 crosswalk for the measured consumers that reach each site, the
    # committed 25.7 exposure classification for reachability, the committed 25.8 reduction counts
    # the unreduced universe is tied to, and the committed Phase-24 downstream measurement (the
    # usage fingerprints, the runtime-functional atlas, the p1000 drop-in receipts, the family
    # freeze and the holdout partition). It compiles nothing -- no compiler, no run driver, no probe
    # -- so `forensics/memory-safety/container.json` lists it `metadata_only` and the Docker-only
    # guard admits it on any host, exactly as `ms_phase18_fuzz_crosswalk` is. A stale committed
    # coverage -- or a dropped site, a coverage claim with no runtime evidence, a typed count, an
    # inverse view that disagrees with the forward map, a coverage gap with no residual or a run
    # family with no fingerprint read as attributed -- is a failure rather than a silent divergence,
    # and the `MS-PHASE24-SAFETY-COVERAGE` court re-runs the same pure checks over the committed
    # artefact, the census and the committed 25.6/25.7/25.8 and Phase-24 planes.
    "forensics/tools/ms_phase24_safety_coverage.py",
    # Phase 25.15-25.21 (`ms_historical_cve.py` .. `ms_seal.py`) are deliberately **not**
    # here: 25.15 reads `security-lineage.json` and 25.21 reads the Phase-25 obligation
    # ledger, both of which are produced after this block. They are listed in
    # `GENERATORS_AFTER_LEDGERS`, after `security_lineage.py`, where their rationale lives.
    # **Phase 25.10's ASan measurement (`forensics/tools/ms_asan.py` ->
    # `artifacts/phase25/asan-msan.json`) follows the `ms_census.py`/`ms_miri.py` measurement
    # precedent, so it is deliberately NOT listed here and NOT in `COMPARED`.** It builds the exact
    # admitted candidate under AddressSanitizer (`-Zsanitizer=address -Zbuild-std` with the pinned
    # nightly, the first-party C adapters through a `-fsanitize=address` CC wrapper), runs the
    # instrumented test binary and records a per-census-site state -- so its states, its executed-test
    # coverage and its findings are a function of the court's toolchain and its run, not of committed
    # inputs. A CI runner has no compiler, no pinned nightly and no ASan runtime, and the Docker-only
    # guard refuses a host invocation of `ms_asan.py` before it builds anything. The `MS-ASAN-MSMAN`
    # court re-runs only its pure checks (`ms_asan.asan_findings` and
    # `ms_asan.asan_sensitivity_control`) over the committed artefact and the committed census. If a
    # later subphase derives a pure aggregate from this plane, that aggregate is what belongs in this
    # list.
    # **Phase 25.11's TSan measurement (`forensics/tools/ms_tsan.py` -> `artifacts/phase25/tsan.json`)
    # follows the same `ms_census.py`/`ms_miri.py`/`ms_asan.py` measurement precedent, so it is
    # deliberately NOT listed here and NOT in `COMPARED`.** It builds the exact admitted candidate
    # under ThreadSanitizer (`-Zsanitizer=thread -Zbuild-std` with the pinned nightly, the first-party
    # C adapters through a `-fsanitize=thread` CC wrapper), runs the instrumented test binary over the
    # concurrency-relevant surface with the recorded deterministic one-thread libtest schedule and
    # records a per-surface-site state -- so its states, its executed-test coverage and its findings
    # are a function of the court's toolchain and its schedule, not of committed inputs. A CI runner
    # has no compiler, no pinned nightly and no TSan runtime, and the Docker-only guard refuses a host
    # invocation of `ms_tsan.py` before it builds anything. The `MS-TSAN` court re-runs only its pure
    # checks (`ms_tsan.tsan_findings` and `ms_tsan.tsan_sensitivity_control`) over the committed
    # artefact, the committed census and the committed 25.3 obligation rule that defines the surface.
    # If a later subphase derives a pure aggregate from this plane, that aggregate is what belongs in
    # this list.
    # **Phase 25.12's Kani measurement (`forensics/tools/ms_kani.py` -> `artifacts/phase25/kani.json`)
    # follows the same `ms_census.py`/`ms_miri.py`/`ms_asan.py`/`ms_tsan.py` measurement precedent, so
    # it is deliberately NOT listed here and NOT in `COMPARED`.** It runs the committed Kani proof
    # harnesses (`tests/kani_proofs.rs`) with the pinned release-bundle Kani 0.68.0 and its own pinned
    # toolchain (`nightly-2026-08-21`) against the exact admitted candidate and records a per-harness
    # tool state -- so its states, its transcripts and its findings are a function of the court's Kani
    # and CBMC, not of committed inputs. A CI runner has no Kani, no CBMC and no compiler, and the
    # Docker-only guard refuses a host invocation of `ms_kani.py` before it model-checks anything. The
    # `MS-KANI` court re-runs only its pure checks (`ms_kani.kani_findings` and
    # `ms_kani.kani_sensitivity_control`) over the committed artefact and the committed harness
    # source. If a later subphase derives a pure aggregate from this plane, that aggregate is what
    # belongs in this list.
    # **Phase 25.16's historical CVE replay (`forensics/tools/ms_cve_replay.py` ->
    # `artifacts/phase25/cve-replay/`) follows the same
    # `ms_census.py`/`ms_miri.py`/`ms_asan.py`/`ms_tsan.py`/`ms_kani.py` measurement precedent, so it
    # is deliberately NOT listed here and NOT in `COMPARED`.** It compiles the committed probe
    # (`courts/phase25/cve_replay_probe.c`) against the exact admitted candidate's built C ABI
    # (`artifacts/phase2`) and, where the CVE's affected range has a built vulnerable historical
    # authority, against that too -- the positive control -- then runs each memory-safety CVE's
    # input shape and records what each library did, deriving a per-CVE state in the closed replay
    # vocabulary. Its states, its commands and its control outcomes are a function of the court's C
    # toolchain and of the candidate's built ABI, not of committed inputs. A CI runner has no
    # `libcrypto.so.3` built from the candidate and no C toolchain, and the Docker-only guard refuses
    # a host invocation of `ms_cve_replay.py` before it compiles anything. The `MS-CVE-REPLAY` court
    # re-runs only its pure checks (`ms_cve_replay.cve_replay_findings` and
    # `ms_cve_replay.cve_replay_sensitivity_control`) over the committed plane, the committed 25.15
    # census and the committed probe source. If a later subphase derives a pure aggregate from this
    # plane, that aggregate is what belongs in this list.
    # **Phase 25.19's full clean regeneration (`forensics/tools/ms_regeneration.py` ->
    # `artifacts/phase25/regeneration.json`) follows the same
    # `ms_census.py`/`ms_miri.py`/`ms_asan.py`/`ms_tsan.py`/`ms_kani.py`/`ms_cve_replay.py`
    # measurement precedent, so it is deliberately NOT listed here and NOT in `COMPARED`.** It
    # re-runs each measurement plane's own `--measure` -- the compiler, Miri, ASan, TSan, Kani and
    # the CVE replays -- to confirm each still binds the current venue manifest and reproduces
    # byte-for-byte on a second run, so its outputs (the per-plane exit codes, digests and the
    # determinism result) are a function of the court's toolchain and of the frozen candidate, not
    # of committed inputs. The Docker-only guard refuses a host invocation of `ms_regeneration.py`
    # before it re-runs anything, and the manifest does not list it `metadata_only`. The
    # `MS-CLEAN-REGEN` court re-runs only its pure checks (`ms_regeneration.regen_findings` and
    # `ms_regeneration.regen_sensitivity_control`) over the committed plane and the committed
    # manifest. Its procedure constant names the planes it re-runs, so a plane added to the stratum
    # without being added to the procedure is a failure rather than a silent omission.
]
GENERATORS_AFTER_LEDGERS = [
    # The court coverage atlas (D199). It consumes the ledgers and the staged court
    # results, and `phase_state.py` consumes *it*, so it sits first in this block. It
    # is listed here so a stale committed copy is a failure and not a silent
    # divergence -- the whole point of the atlas is that the coverage claim is a fact a
    # reader can recompute.
    "forensics/tools/court_coverage.py",
    "forensics/tools/ownership_audit.py",
    "forensics/tools/prototype_court.py",
    # The provider dispatch plane (D180). It reads only the atlas's `macros.json` and
    # `typedefs.json` and the crate's sources, so it has no position dependence beyond
    # being after the surface it does not consume; it is listed here so that a stale
    # committed copy is a failure rather than a silent divergence.
    "forensics/tools/dispatch_court.py",
    # The divergence register's machine-readable form. It is listed so that a stale committed
    # copy is a failure and not a silent divergence: `phase_state.py` refuses to derive any
    # state without it, and the whole point of the file is that a triggered obligation cannot
    # be outrun by a derived `complete`, so a generator nothing re-runs would reintroduce
    # exactly that. It sits before `phase_state.py`, which consumes *it*.
    "forensics/tools/divergence_obligations.py",
    # Phase 23.14's security lineage. It is a pure function of the committed source snapshot, the
    # release catalogue, the default-authority alias, the divergence register and the negative
    # obligations plane, so a stale committed plane -- or a typed disposition, a hand-listed fix or
    # a re-adopted vulnerable behaviour -- is a failure rather than a silent divergence. It records
    # the divergence register's own hash as evidence, so it must run **after**
    # `divergence_obligations.py` (the court's content-addressing check reads the recorded hash back
    # against that file); it also supplies the `security_backport` lineage edges `authority_catalog.py`
    # merges, which stays a one-run lag exactly as the ledgers' own inputs do. The RT-SECURITY-LINEAGE
    # court re-derives the whole plane through the same generator and re-reads every cited evidence
    # path.
    "forensics/tools/security_lineage.py",
    # Phase 25.15-25.21. 25.15 reads the security lineage generated immediately above;
    # 25.17/25.18/25.20/25.21 chain off it, and 25.21 also reads the Phase-25 obligation
    # ledger, which every `LEDGERS` entry has already written by the time this block runs.
    # Listing them before the ledgers made one pass consume the *previous* plane state, so
    # `evidence_determinism.py` needed two passes to reach its fixed point -- see
    # `FEEDBACK_EDGES` for the one edge that genuinely cannot be topologically ordered.
    # **Phase 25.15's historical CVE census (`forensics/tools/ms_historical_cve.py` ->
    # `artifacts/phase25/historical-cves.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It classifies the historical memory-safety-relevant
    # OpenSSL CVEs from the closed CVE taxonomy, reading the frozen official vulnerability index and
    # the advisories it carries (`forensics/multitrack/security-source.json`) for the advisory text,
    # the affected ranges and the commit URLs, the committed security lineage
    # (`forensics/multitrack/security-lineage.json`) for the bound CVE records, 25.1's census for the
    # candidate region paths and their compiler-derived unsafe-operation counts, and 25.2's non-Rust
    # TCB for the layer a resolved region belongs to. It compiles nothing -- no compiler, no tool, no
    # probe -- so `forensics/memory-safety/container.json` lists it `metadata_only` and the
    # Docker-only guard admits it on any host, exactly as `ms_phase24_safety_coverage` is. A stale
    # committed census -- or a dropped CVE, a fabricated CVE the committed evidence does not
    # classify, a class outside the taxonomy, a typed count, an untraceable mechanism or an unjoined
    # region read as correspondent without its residual -- is a failure rather than a silent
    # divergence, and the `MS-HISTORICAL-CVE` court re-runs the same pure checks over the committed
    # artefact and the committed evidence.
    "forensics/tools/ms_historical_cve.py",
    # **Phase 25.17's vulnerability-mechanism reconciliation
    # (`forensics/tools/ms_mechanism_reconciliation.py` ->
    # `artifacts/phase25/mechanisms.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It reconciles each historical memory-corruption
    # mechanism the 25.15 census classified against the committed 25.16 replay, the committed 25.1
    # census (the candidate regions, sites and unsafe contexts), the committed 25.2 non-Rust TCB,
    # the committed 25.7 exposure classification, the committed 25.8 reduction axis and the
    # committed 25.9-25.12 evidence planes (Miri, ASan/MSan, TSan, Kani), giving each mechanism a
    # disposition in the closed vocabulary (ELIMINATED / RELOCATED_TO_BOUNDARY / HIDDEN / PRESENT /
    # UNRESOLVED), a structural-immunity reason that cites the 25.16 replay's own structure, and an
    # honest residual where the operation survives. It compiles nothing -- no compiler, no tool, no
    # probe -- so `forensics/memory-safety/container.json` lists it `metadata_only` and the
    # Docker-only guard admits it on any host, exactly as `ms_historical_cve` is. A stale committed
    # reconciliation -- or a dropped mechanism, a fabricated mechanism, a disposition outside the
    # vocabulary, a disposition with no evidence, a surviving operation read as ELIMINATED, a typed
    # count or a non-extinct mechanism with no residual -- is a failure rather than a silent
    # divergence, and the `MS-MECHANISM-RECONCILIATION` court re-runs the same pure checks over the
    # committed artefact and the committed evidence.
    "forensics/tools/ms_mechanism_reconciliation.py",
    # **Phase 25.18's red team (`forensics/tools/ms_red_team.py` -> `artifacts/phase25/red-team.json`)
    # is a pure function of committed inputs too, so it belongs here and is byte-compared.** It
    # attacks the atlas's own claims: it tries to falsify "no unexplained reachable unsafe site" by
    # hunting a reachable site the atlas left unexplained, UNKNOWN or unreachable, a claimed-safe
    # site the committed Phase-22 typed edges reach from a public root, an UNREACHABLE_PROFILE or
    # tool NOT_REACHABLE classification with no witness, an unpreserved discovered failure or a
    # reachable site dropped from a plane -- reasoning only over the committed 25.7 exposure
    # classification and its witnesses, the committed Phase-22 atlas through 25.5's crosswalk, the
    # committed 25.8 reduction axis, the committed 25.13 fuzz crosswalk and its hostile corpus, the
    # committed 25.14 coverage, the committed 25.17 mechanisms, the committed 25.9-25.12 evidence
    # planes and the committed 25.16 replay index. It compiles nothing -- no compiler, no tool, no
    # probe -- so `forensics/memory-safety/container.json` lists it `metadata_only` and the
    # Docker-only guard admits it on any host, exactly as `ms_mechanism_reconciliation` is. A stale
    # committed red team -- or a gap with no residual, an absence claim from a single method, an
    # unreachable classification with no witness, a typed count, an outcome or method outside the
    # closed vocabulary or a dropped attack -- is a failure rather than a silent divergence, and the
    # `MS-RED-TEAM` court re-runs the same pure checks over the committed artefact and the committed
    # evidence.
    "forensics/tools/ms_red_team.py",
    # **Phase 25.20's FRF/Gemel closure (`forensics/tools/ms_frf_closure.py` ->
    # `forensics/atlas/phase25/frf-closure.json`) is a pure function of committed inputs too, so it
    # belongs here and is byte-compared.** It joins every Phase-25 contract unit to its committed
    # evidence and its committed generator, joins each obligation to its court and each `.frf`
    # receipt/challenge/claim to a declarable court, disposes every residual from the closed
    # vocabularies (naming the open ones) and records the FRF chain staging and the Gemel checkpoint
    # projection. It reads only committed evidence -- the Phase-25 contract table and planes, the
    # committed FRF registry, the committed Gemel projection and the committed `.frf` store -- and
    # it compiles nothing, so `forensics/memory-safety/container.json` lists it `metadata_only` and
    # the Docker-only guard admits it on any host, exactly as `ms_red_team` is. A stale committed
    # closure -- a dropped record, an orphaned obligation, a join with no committed evidence, a
    # typed count or a closure claimed closed with an open residual -- is a failure rather than a
    # silent divergence, and the `MS-FRF-CLOSURE` court re-runs the same pure checks over the
    # committed artefact and the committed evidence.
    "forensics/tools/ms_frf_closure.py",
    # **Phase 25.21's memory-safety seal (`forensics/tools/ms_seal.py` ->
    # `artifacts/phase25/summary.json` and the generated `docs/PHASE-25-MEMORY-SAFETY-SEAL.md`) is a
    # pure function of committed inputs too, so it belongs here and is byte-compared.** It re-runs
    # each landed Phase-25 court's own handler over the committed planes, joins the census's
    # externally reachable sites to the committed tool planes' per-site state and derives the
    # seal-class closure record -- the bounded claim, the residual census, the withheld parity claim
    # and the non-claims -- and renders the seal document from the same derivation. It reads only
    # committed evidence and compiles nothing, so `forensics/memory-safety/container.json` lists it
    # `metadata_only` and the Docker-only guard admits it on any host, exactly as `ms_frf_closure`
    # is. It sits after `ms_frf_closure.py` because it embeds each court's artefact digest, the
    # closure's included, and the closure in turn reads the seal document it writes; the `MS-SEAL`
    # court re-runs the same pure checks over the committed artefact and the committed evidence. A
    # dropped court result, a dropped residual, an overclaim, a granted parity, a typed count or a
    # dropped non-claim is a failure rather than a silent divergence.
    "forensics/tools/ms_seal.py",
    # Phase 23.16's assembled compatibility matrix (D546). It is a pure function of the five
    # committed planes -- the compatibility views, the directional edges, the negative obligations,
    # the security lineage and the support-status ladder -- so a stale matrix, or a verdict that was
    # typed rather than joined, is a failure rather than a silent divergence. It reads the security
    # lineage, which this block generates just above, so it sits after it; it needs no authority and
    # no compiler. The RT-COMPATIBILITY-MATRIX court re-derives the whole matrix through the same
    # generator, re-reads every source record a cell references, and refuses a cell that contradicts
    # the plane it joins.
    "forensics/tools/compat_matrix.py",
    "forensics/tools/phase_state.py",
    # The prerequisite gate reads the phase states to decide whether a stratum has
    # sealed, so it sits after `phase_state.py` rather than beside it. It needs no
    # authority: the one authority-derived artefact it consumes is
    # `transcription-edges.json`, which `gen_prerequisite_atlas.py` generates in the
    # court job and which is committed for exactly this reason (D123).
    "forensics/tools/prerequisite_gate.py",
    # The plan-versus-crate reconciliation (D134). It sits beside the gate and for the same
    # reason: it reads `phase-state.json` to decide which strata are claiming, so it must run
    # after `phase_state.py`. The pair is deliberately adjacent in this list, because the two
    # answer the two halves of one question -- the gate asks whether every name the crate
    # *references* has an owner, and this asks whether every unit the plan *promises* is
    # reached -- and D132 was the case that fell between them.
    "forensics/tools/plan_reconciliation.py",
    # Phase 24.16's biggest-mover report generator. It is a pure function of the committed analysis
    # `forensics/downstream/shared-blockers.json` -- it renders `docs/PHASE-24-BIGGEST-MOVERS.md` and
    # the marker-bounded `downstream-blockers` block in `README.md` -- so a hand-edited summary, a
    # dropped marker or a report line that no longer matches the analysis is a failure rather than a
    # silent divergence. It executes nothing and reads no ledger; the RT-BLOCKER-LEVERAGE court
    # re-renders both from the committed analysis and requires them to reproduce and cross-link. It
    # sits before `render_seal_census.py`, which cites its section, and after the analysis it reads.
    "forensics/tools/render_biggest_movers.py",
    "forensics/tools/render_seal_census.py",
    "forensics/tools/render_status.py",
    # The Phase 8 remainder projection (docs/PHASE-8-REMAINING.md). It reads the Phase 8
    # obligation ledger the block above just wrote, so it sits after the ledgers rather
    # than before them, and it is listed here so a stale committed copy is a failure
    # rather than a silent divergence -- the document exists to answer a planning
    # question about what is left of the stratum, and a copy nothing re-runs would drift
    # from the ledger it projects.
    "forensics/tools/phase8_remaining.py",
    # The Phase 17 downstream corpus and its generated prose. Both are pure functions of the
    # measured records under `courts/phase17/downstream/<program>/result.json`, which the driver
    # `courts/phase17/downstream/run_all.sh` writes; listing them here is what makes a stale
    # committed corpus or `EVIDENCE.md` a failure rather than a silent divergence. They need no
    # authority and no container.
    "courts/phase17/downstream/lib/build_corpus.py",
    "forensics/tools/gen_downstream_evidence.py",
    # Phase 24.14's FRF/Gemel closure. It executes nothing -- it drives each Phase-24 plane's own
    # pure `*_findings`/`*_sensitivity_control` over the committed artefact, records the per-mutation
    # delta, and derives the FRF chain staging and the Gemel checkpoint projection from the committed
    # `gen_frf_courts.py` registry and the committed `forensics/GEMEL_TRAJECTORY.md`. It sits after
    # the ledgers because it reads the Phase-24 planes (several of them regenerated in the
    # before-ledgers block) and none of them reads it; the RT-FRF-CLOSURE court re-runs the same pure
    # functions over the committed artefact.
    "forensics/tools/phase24_frf.py",
]


def phase_ledgers() -> list[tuple[str, str]]:
    """`(generator, artefact)` for every stratum's obligation ledger on disk, in order.

    The order is **numeric**, not the glob's lexicographic order. Every ledger with an
    incoming hand-off set reads the ledgers of the strata *below* it (`source >= PHASE`
    is skipped), so the hand-off edge is always earlier -> later. Sorting the filenames
    as strings put `phase10`..`phase25` before `phase3`..`phase9`, which made phase 10
    and 11 read the previous pass's phase 3-9 ledgers -- the same one-run lag this tool
    exists to surface, hidden in the discovery order rather than in a hand-written list.
    """
    found: list[tuple[int, str, str]] = []
    for path in (REPO_ROOT / "forensics" / "tools").glob("phase*_obligations.py"):
        m = re.fullmatch(r"phase(\d+)_obligations\.py", path.name)
        if m is None:
            continue
        phase = int(m.group(1))
        found.append((phase, rel(path), f"forensics/phase{phase}-obligations.json"))
    if not found:
        raise SystemExit(
            "[evidence-determinism] no forensics/tools/phase<N>_obligations.py found, "
            "which cannot be right"
        )
    return [(gen, artefact) for _phase, gen, artefact in sorted(found)]


LEDGERS = phase_ledgers()
GENERATORS = (
    GENERATORS_BEFORE_LEDGERS
    + [g for g, _a in LEDGERS]
    + GENERATORS_AFTER_LEDGERS
)

# Genuine feedback edges -- an edge that *cannot* be removed by ordering. Each pair
# reads the other's committed artefact, so no single pass is topological:
#
#   * `ms_seal.py` records the Phase-25 obligation ledger's counts, and
#     `phase25_obligations.py` records the seal's findings from `summary.json`;
#   * `phase7_obligations.py` declares `phase-state.json` as an input (it records the
#     hash, not the content), and `phase_state.py` consumes every ledger.
#
# They are recorded here rather than left implicit, because the previous registry made
# the *ordering* accident carry this fact and nothing checked the residual lag. The
# fixed-point assertion in `main` re-runs every generator and requires the second pass
# to be byte-identical; a non-topological order becomes a hard failure instead of a
# silent one-run lag between the committed plane and the pass that produced it. The
# `artefact` field is the artefact whose content lags, and `reads` says what is taken
# from it -- so a reader can see exactly which claim waits a pass for its input.
FEEDBACK_EDGES = [
    {
        "consumer": "forensics/tools/ms_seal.py",
        "producer": "forensics/tools/phase25_obligations.py",
        "artefact": "forensics/phase25-obligations.json",
        "reads": "ledger counts",
    },
    {
        "consumer": "forensics/tools/phase25_obligations.py",
        "producer": "forensics/tools/ms_seal.py",
        "artefact": "artifacts/phase25/summary.json",
        "reads": "seal findings",
    },
    {
        "consumer": "forensics/tools/phase7_obligations.py",
        "producer": "forensics/tools/phase_state.py",
        "artefact": "forensics/phase-state.json",
        "reads": "declared input hash (normalised away; the content is not read)",
    },
]

# The hand-written-document consistency gate (`forensics/tools/docs_consistency.py`,
# docs/DECISIONS.md D203). It writes no artefact and compares no artefact: it asserts that
# the prose in the audited documents does not contradict the generated evidence, which is
# the one staleness `evidence_determinism.py` cannot see because the prose is not a
# generator's output. It is a separate registry rather than an entry in `GENERATORS` for a
# reason: a generator whose output nothing compares would be a silent no-op here, whereas
# this tool's whole job is to fail. It is listed at all so that `check_evidence_portability.py`
# exercises it under the binutils stubs through the same mechanism as the generators -- a
# gate that needed the host's `nm` would not be evidence either.
CHECKS = [
    "forensics/tools/docs_consistency.py",
]

# Derived artefacts that are compared. Anything not listed is not this tool's
# business (court transcripts, staged probe binaries and the ABI shell are
# produced by the court venue, not by these generators).
COMPARED = [
    "forensics/atlas/symbol-ownership.json",
    "forensics/atlas/implemented-surface.json",
    "forensics/atlas/court-coverage.json",
    "forensics/atlas/ownership-audit.json",
    "forensics/atlas/prototype-court.json",
    "forensics/atlas/dispatch-court.json",
    "forensics/atlas/unsafe-footprint.json",
    "forensics/atlas/ctype-table.json",
    "forensics/atlas/err-raise-sites.json",
    "forensics/atlas/bn-primes.json",
    "forensics/atlas/prerequisite-gate.json",
    "forensics/atlas/plan-reconciliation.json",
    *[a for _g, a in LEDGERS],
    "forensics/divergence-obligations.json",
    "forensics/phase-state.json",
    "forensics/phase-state.md",
    "docs/SEAL-CENSUS.md",
    "docs/PHASE-8-REMAINING.md",
    "forensics/STATUS.md",
    # Not a JSON artefact and not written by a generator that reads the atlas: it is
    # emitted by `gen_ctype_table.py` above, so it is compared in the same pass. It
    # is listed here rather than in the atlas because a `cargo`-visible source file
    # being stale is the failure this catches.
    "src/runtime/ctype_table.rs",
    # The same argument for the error-coordinate plane, and the one D109 left open: a
    # `cargo`-visible file generated from the authority was in neither this list nor the
    # generator list, so it could drift from the atlas without anything noticing.
    "src/runtime/err_sites.rs",
    # Phase 8.5's named-group constants (D332), for the same reason as the two above and
    # `src/bn/dh_data.rs`, for the same reason as the two above and
    # with one extra property the other generated `.rs` files do not need: this file's
    # renderer is **`rustfmt`-stable**, so `pipeline.sh` may run it before `cargo fmt`
    # without the formatter moving a byte. That is what lets it be compared here at all,
    # and why the two Phase 8 table generators below are deliberately not.
    "src/bn/dh_data.rs",
    # Phase 8.7's built-in curve parameters (D334), the same argument again: a `cargo`-visible
    # file generated from the authority, whose renderer is `rustfmt`-stable, so a formatter pass
    # cannot move it. It is 75 `EC_CURVE_DATA` structures and `curve_list[]`'s eighty-two rows.
    "src/ec/curve_data.rs",
    # The Phase 17 downstream corpus and the prose generated from it. The records themselves are
    # measurement, not generator output, so they are the court's business (RT-DOWNSTREAM-CORPUS);
    # the aggregate and the EVIDENCE.md/README.md built from them are compared here so prose
    # cannot drift from the recorded measurement.
    "forensics/atlas/downstream-corpus.json",
    "courts/phase17/downstream/README.md",
    *[f"courts/phase17/downstream/{p}/EVIDENCE.md"
      for p in ("curl", "git", "haproxy", "nginx", "openssh", "python")],
    # Phase 18.1's hostile TLS corpus manifest: the entries and their per-entry sha256, which the
    # court's `RT-HOSTILE-TLS` row records as the corpus's provenance. The `.bin` fixtures
    # themselves are binary and are re-derived by the generator above and re-verified by the
    # court, so the compared artefact is the manifest that pins them.
    "courts/phase18/fixtures/hostile-tls/MANIFEST.json",
    # Phase 18.2's hostile X.509 / malformed-input corpus manifest: the entries, their per-entry
    # sha256 and the provenance of the four fixed Phase 17 base objects the corpus mutates. The
    # `.bin` fixtures are re-derived by the generator above and re-verified by the court, so the
    # compared artefact is the manifest that pins them.
    "courts/phase18/fixtures/hostile-x509/MANIFEST.json",
    # Phase 23.1's release catalogue and its typed lineage: pure functions of the committed
    # `forensics/multitrack/release-archaeology.json`, so a stale committed copy is a failure and
    # not a silent divergence -- the whole point of deriving the catalogue rather than typing it
    # is defeated by a generator nothing re-runs.
    "forensics/release-catalog.json",
    "forensics/authority-lineage.json",
    # Phase 23.3's parameterization receipt and the historical authorities' plane censuses: pure
    # functions of the committed default-authority alias and the committed source manifests, so a
    # stale copy is a failure and not a silent divergence.
    "forensics/atlas/parameterization-receipt.json",
    *[rel(p) for p in sorted((REPO_ROOT / "forensics" / "atlas").glob(
        "openssl-*-historical/plane-census.json"))],
    # Phase 23.5's entity lineage: what became of each public entity across the covered release
    # pair, a pure function of the committed declaration and symbol planes, so a stale copy is a
    # failure and not a silent divergence.
    "forensics/multitrack/entity-lineage.json",
    # Phase 23.6's canonical edge deltas: the semantic compatibility delta over the release-graph
    # edges, a pure function of the committed atlases and the entity lineage. Every committed edge
    # delta is compared -- the artefact set is the canonical edges, never their pairwise product --
    # so a stale copy is a failure and not a silent divergence.
    *[rel(p) for p in sorted((REPO_ROOT / "forensics" / "deltas").glob("*.json"))],
    # Phase 23.7's generated repr(C) façades and their compile-time layout assertions. A
    # cargo-visible generated file regenerated from the committed measurement, so a hand edit or a
    # measurement drift is a failure rather than a silent divergence. The measurement itself
    # (`forensics/multitrack/abi-facades.json`) is a historical-venue measurement, compared by the
    # RT-ABI-HISTORY-FACADES court against its provenance rather than regenerated here.
    "src/compat/layout_generated.rs",
    # Phase 23.8's normalized oracle-to-oracle observations and the raw transcripts they were
    # re-derived from. A pure function of those preserved raw bytes and the committed 23.6 delta, so
    # a hand edit to a normalized reading or a classification is a failure rather than a silent
    # divergence -- which is exactly the erasure the court's sensitivity control injects.
    "forensics/multitrack/semantic-courts.json",
    # Phase 23.9's compatibility views: a pure function of each authority's own committed evidence,
    # so a stale committed plane -- or a view relayed from another authority -- is a failure rather
    # than a silent divergence.
    "forensics/multitrack/compatibility-views.json",
    # Phase 23.12's compatibility edges: a pure function of the committed edge delta, the entity
    # lineage, the compatibility views and the Phase-2 ABI courts, so a stale plane -- or an edge
    # whose verdict is not established by its evidence -- is a failure rather than a silent
    # divergence.
    "forensics/multitrack/compatibility-edges.json",
    # Phase 23.13's negative and positive obligations: a pure function of the committed censuses,
    # ABI/history façades, edge deltas and symbols planes, so a stale plane -- or an obligation
    # whose state was not read from its evidence -- is a failure rather than a silent divergence.
    "forensics/multitrack/negative-obligations.json",
    # Phase 23.14's security lineage: a pure function of the frozen source snapshot, the release
    # catalogue, the default-authority alias, the divergence register and the negative obligations
    # plane, so a stale plane -- or a typed disposition, a hand-listed fix or a re-adopted
    # vulnerable behaviour -- is a failure rather than a silent divergence. The source snapshot
    # itself (`forensics/multitrack/security-source.json`) is an acquisition, not a derivation, so
    # it is the input this plane binds rather than an artefact compared here.
    "forensics/multitrack/security-lineage.json",
    # Phase 23.10's historical population: a pure function of the committed catalogue, authority
    # nodes, receipts, atlases, compatibility views and semantic pair, so a stale record or a typed
    # status is a failure rather than a silent divergence.
    "forensics/multitrack/historical-population.json",
    # Phase 23.15's support-status ladder: a pure function of the 23.10 population, so a stale row, a
    # typed status or a row that disagrees with its population record is a failure rather than a
    # silent divergence.
    "forensics/multitrack/support-status.json",
    # Phase 23.16's assembled compatibility matrix: a pure function of the five committed planes, so a
    # stale cell, a typed verdict or a cell that contradicts the plane it joins is a failure rather
    # than a silent divergence. Every cell references its source records rather than restating them,
    # so the matrix cannot drift from the planes it joins.
    "forensics/multitrack/compatibility-matrix.json",
    # Phase 23.11's downstream multitrack court: a pure function of the committed artefact's own
    # preserved raw outputs, so a stale record or a hand-typed outcome is a failure rather than a
    # silent divergence. The raw build/run outputs are carried inside the artefact, which is why the
    # re-derivation needs no compiler, no network and no authority prefix.
    "forensics/multitrack/downstream-multitrack.json",
    # Phase 24.4's frozen P1000 + reserve: a pure function of the committed 24.2 families and the
    # frozen 24.1 ranking evidence, so a stale population, or one re-selected by something other than
    # the recorded rule, is a failure rather than a silent divergence. It carries no candidate result
    # (the freeze precedes every candidate run), which is why re-deriving it needs no compiler and no
    # candidate.
    "forensics/downstream/family-freeze.json",
    # Phase 24.16's biggest-mover shared-blocker analysis: a pure function of the committed Phase-24
    # planes, so a stale analysis -- or a blocker, a count, the funnel or the recipe queue typed
    # rather than re-derived -- is a failure rather than a silent divergence. It reads no ledger.
    "forensics/downstream/shared-blockers.json",
    # Phase 24.17's preserved pre-remediation baseline and the before/after record derived from it:
    # the baseline is the 24.16 partition captured once, and the record re-derives the re-measured
    # `after` from the planes, so a stale record -- or a movement figure typed rather than subtracted
    # -- is a failure rather than a silent divergence.
    "forensics/downstream/blocker-remediation-baseline.json",
    "forensics/downstream/blocker-remediation.json",
    # Phase 24.18's preserved pre-campaign baseline and the admission record derived from it: the
    # baseline is the 24.17-state blocker summary captured once, and the record re-derives the
    # re-measured `after` from the planes, so a stale record -- or a movement figure typed rather than
    # subtracted -- is a failure rather than a silent divergence.
    "forensics/downstream/recipe-campaign-baseline.json",
    "forensics/downstream/recipe-campaign.json",
    # Phase 24.19's preserved pre-batch baseline and the close-candidate reclamation record derived
    # from it: the baseline is the 24.18-state blocker summary captured once, and the record re-derives
    # the re-measured `after` from the planes, so a stale record -- or a movement figure typed rather
    # than subtracted -- is a failure rather than a silent divergence.
    "forensics/downstream/close-batch-baseline.json",
    "forensics/downstream/close-batch.json",
    # The detailed report 24.16 renders from `shared-blockers.json`, byte-compared so its prose
    # cannot drift from the analysis it cites. The marker-bounded `downstream-blockers` block of
    # `README.md` is compared in the same pass.
    "docs/PHASE-24-BIGGEST-MOVERS.md",
    "README.md",
    # Phase 24.5's precommitted development/holdout partition: a pure function of the committed 24.4
    # frozen P1000 (and the committed 24.2 families it re-checks), so a stale split, or one
    # re-divided by something other than the recorded rule, is a failure rather than a silent
    # divergence. It carries no candidate result (the split is fixed before any candidate run), which
    # is why re-deriving it needs no compiler and no candidate.
    "forensics/downstream/holdout.json",
    # Phase 24.8's classified, preserved, minimized failures: a pure function of the committed 24.6
    # build/link atlas, the 24.7 runtime/functional atlas and the 24.4 frozen P1000, so a stale plane,
    # a fabricated record, a candidate-specific label the authority baseline does not justify or an
    # unclassified leftover is a failure rather than a silent divergence. The minimized fixtures it
    # references are re-hashed from disk by the RT-FAILURE-MINIMIZATION court, so a fixture drifting
    # from its record fails the court rather than passing here.
    "forensics/downstream/failures.json",
    # Phase 24.13's reconciliation of the atlas: a pure function of every committed Phase-24 plane
    # (and the Phase-22 denominators), so a stale accounted view -- or a rate, a residual
    # classification or a failure summary that was typed rather than re-derived -- is a failure rather
    # than a silent divergence. It carries no measurement (it executes nothing and reads nothing that
    # moves), which is why re-deriving it needs no compiler, no prefix and no network.
    "forensics/downstream/reconciliation.json",
    # Phase 24.14's FRF/Gemel closure: the per-plane FRF challenges, the FRF chain staging and the
    # Gemel checkpoint projection. A pure function of the committed Phase-24 planes, the committed
    # `gen_frf_courts.py` registry and the committed `forensics/GEMEL_TRAJECTORY.md`, so a stale
    # challenge delta, a chain record that no longer matches the registry, or a Gemel current
    # checkpoint that moved is a failure rather than a silent divergence. It executes no probe and
    # opens no store.
    "forensics/atlas/phase24/frf-closure.json",
    # Phase 25.3's safety obligations: a pure function of the committed 25.1 census and 25.2 non-Rust
    # TCB and the operation-kind -> dimension rule the plane records, so a stale plane -- or a typed
    # count, a dropped site, or a `discharged` obligation no source-stated contract can establish --
    # is a failure rather than a silent divergence. It executes nothing and reads no source tree, so
    # re-deriving it needs no compiler and no authority.
    "artifacts/phase25/safety-obligations.json",
    # Phase 25.4's ownership/allocation/callback planes: a pure function of the committed 25.1
    # census, the committed 25.2 non-Rust TCB and the committed source text it classifies against the
    # tables the plane records, so a stale plane -- or a typed count, a dropped record, a hidden
    # UNKNOWN panic class or an unmatched `FREES` edge with no finding -- is a failure rather than a
    # silent divergence. It compiles nothing and reads no authority, so re-deriving it needs no
    # compiler and no candidate.
    "artifacts/phase25/ownership-planes.json",
    # Phase 25.5's Phase-22 reachability crosswalk: a pure function of the committed 25.1 census and
    # the committed Phase-22 reachability atlas (its closure, its entity plane and the module ->
    # authority-unit correspondence), so a stale crosswalk -- or a dropped site, a site mapped to a
    # root the atlas does not reach, an inverse view that disagrees with the site map, an unresolved
    # site defaulted to a root or a re-derived graph -- is a failure rather than a silent divergence.
    # It executes nothing and reads no compiler output, so re-deriving it needs no compiler and no
    # candidate.
    "artifacts/phase25/phase22-crosswalk.json",
    # Phase 25.6's Phase-24 downstream crosswalk: a pure function of the committed 25.1 census, the
    # committed 25.5 crosswalk and the committed Phase-24 downstream measurement (the usage
    # fingerprints, the reconciliation clusters, the runtime and build/link atlases, the drop-in run
    # and the family freeze), so a stale crosswalk -- or a typed consumer, a dropped site, a
    # runtime-observed site with no runtime row, an inverse view that disagrees with the forward map
    # or a partial join with no residual -- is a failure rather than a silent divergence. It executes
    # nothing and reads no compiler output, so re-deriving it needs no compiler and no candidate.
    "artifacts/phase25/phase24-crosswalk.json",
    # Phase 25.7's exposure/data-flow classification: a pure function of the committed 25.1 census,
    # the committed 25.5 crosswalk, the committed 25.6 crosswalk and the committed 25.4 ownership
    # planes. A dropped site, a remote class with no justification, an attacker route with no path,
    # an inverse view that disagrees, a boundary plan marked executed or a typed count is a failure
    # rather than a silent divergence. It executes nothing and reads no compiler output, so
    # re-deriving it needs no compiler and no candidate.
    "artifacts/phase25/exposure.json",
    # Phase 25.8's unsafe reduction: a pure function of the committed 25.1 census, the committed 25.7
    # exposure classification and the committed source spans the census names. It applies no
    # worklist reduction -- the worklist is a local-replacement feasibility census, not an
    # impossibility result: no reachable operation screened against the ten local-substitution
    # patterns was locally replaceable without changing the public surface or behaviour, which is not
    # a claim that the rest of the core is irreducible -- so the census is unchanged and it runs no
    # compiler. A dropped candidate
    # class, a typed count, an applied reduction with no test evidence, a weakened lint, a reduced
    # site still present or a frozen census that disagrees with the live census is a failure rather
    # than a silent divergence. It executes nothing and reads no compiler output, so re-deriving it
    # needs no compiler and no candidate.
    "artifacts/phase25/unsafe-reduction.json",
    # Phase 25.13's Phase-18 fuzz crosswalk: a pure function of the committed 25.1 census, the
    # committed 25.7 exposure classification and the committed Phase-18 hostile-fuzz evidence (the
    # hostile-boundary register, the Phase-18 courts registry and the bounded mutational screen over
    # the hostile-X.509 corpus). A dropped site, a fuzzed-site claim with no Phase-18 evidence, a
    # typed count, an inverse view that disagrees with the forward map, a coverage gap with no
    # residual or a tool state that is not the register's is a failure rather than a silent
    # divergence. It executes nothing and reads no compiler output, so re-deriving it needs no
    # compiler, no fuzzer and no candidate.
    "artifacts/phase25/phase18-fuzz-crosswalk.json",
    # Phase 25.14's Phase-24 downstream safety coverage: a pure function of the committed 25.1
    # census, the committed 25.6 crosswalk, the committed 25.7 exposure classification, the
    # committed 25.8 reduction counts and the committed Phase-24 downstream measurement. A dropped
    # site, a coverage claim with no runtime evidence, a typed count, an inverse view that disagrees
    # with the forward map, a coverage gap with no residual or a run family with no fingerprint read
    # as attributed is a failure rather than a silent divergence. It executes nothing and reads no
    # compiler output, so re-deriving it needs no compiler, no run driver and no candidate.
    "artifacts/phase25/phase24-safety-coverage.json",
    # Phase 25.15's historical CVE census: a pure function of the frozen official vulnerability index
    # and its advisories (forensics/multitrack/security-source.json), the committed security lineage
    # (forensics/multitrack/security-lineage.json), the committed 25.1 census and the committed 25.2
    # non-Rust TCB. It compiles nothing and reads no compiler output, so re-deriving it needs no
    # compiler and no candidate machine. A dropped CVE, a fabricated CVE, a class outside the
    # taxonomy, a typed count, an untraceable mechanism or an unjoined region read as correspondent
    # without its residual is a failure rather than a silent divergence.
    "artifacts/phase25/historical-cves.json",
    # Phase 25.17's vulnerability-mechanism reconciliation: a pure function of the committed 25.15
    # census (the mechanism set and the candidate regions), the committed 25.16 replay (the
    # observed dispositions), the committed 25.1 census (the sites and their unsafe contexts), the
    # committed 25.2 non-Rust TCB, the committed 25.7 exposure classification, the committed 25.8
    # reduction axis and the committed 25.9-25.12 evidence planes. It compiles nothing and reads no
    # compiler output, so re-deriving it needs no compiler and no candidate machine. A dropped or
    # fabricated mechanism, a disposition outside the closed vocabulary, a disposition with no
    # evidence, a surviving operation read as ELIMINATED, a typed count or a non-extinct mechanism
    # with no residual is a failure rather than a silent divergence.
    "artifacts/phase25/mechanisms.json",
    # Phase 25.18's red team: a pure function of the committed 25.7 exposure classification and its
    # witnesses, the committed Phase-22 atlas through 25.5's crosswalk, the committed 25.8 reduction
    # axis, the committed 25.13 fuzz crosswalk and its hostile corpus, the committed 25.14 coverage,
    # the committed 25.17 mechanisms, the committed 25.9-25.12 evidence planes and the committed
    # 25.16 replay index. It compiles nothing and reads no compiler output, so re-deriving it needs
    # no compiler and no candidate machine. A gap with no residual, an absence claim from a single
    # method, an unreachable classification with no witness, a typed count, an outcome or method
    # outside the closed vocabulary or a dropped attack is a failure rather than a silent
    # divergence.
    "artifacts/phase25/red-team.json",
    # Phase 25.20's FRF/Gemel closure: a pure function of the committed Phase-25 contract table and
    # the committed planes that are each unit's evidence, the committed FRF registry, the committed
    # Gemel projection and the committed `.frf` receipt/challenge/claim store. It compiles nothing
    # and reads no compiler output, so re-deriving it needs no compiler and no candidate machine. A
    # dropped record, an orphaned obligation, a join with no committed evidence, a typed count, a
    # closure claimed closed with an open residual or an undisposed residual is a failure rather
    # than a silent divergence.
    "forensics/atlas/phase25/frf-closure.json",
    # Phase 25.21's memory-safety seal: a pure function of the committed Phase-25 planes and the
    # re-derived landed courts, the committed tool planes and the committed obligation ledger. It
    # compiles nothing and reads no compiler output, so re-deriving it needs no compiler and no
    # candidate machine. The seal-class closure record and the generated seal document are compared
    # together; a dropped court result, a dropped residual, an overclaim in the bounded claim, a
    # granted parity, a typed count or a dropped non-claim is a failure rather than a silent
    # divergence.
    "artifacts/phase25/summary.json",
    "docs/PHASE-25-MEMORY-SAFETY-SEAL.md",
]

# ---------------------------------------------------------------------------
# The declared build-product surface. Nothing outside this set is normalised.
# ---------------------------------------------------------------------------

NORMALISED_DIGEST = "<build-product-digest-normalised>"
NORMALISED_COUNT = "<build-product-count-normalised>"

# `inputs[]` entries whose `sha256` is a build product, by entry name.
BUILD_PRODUCT_INPUT_NAMES = frozenset({"crate-archive", "extra-object"})

# A compared artefact may itself be an input of another compared artefact --
# `ownership-audit.json` records the hash of `implemented-surface.json`, which it
# reads. That recorded hash cannot be compared exactly on any machine whose
# toolchain produces a different crate archive, because the *artefact* being
# hashed contains the declared build-product fields. Measured: the CI runner's
# `ownership-audit.json` input hash for `implemented-surface.json` differed while
# `implemented-surface.json` itself compared equal modulo normalisation.
#
# The binding is redundant rather than lost: the inner artefact is compared
# directly, so a substantive change to it fails on its own account before the
# outer artefact's input hash is even reached. What is blanked is a hash that
# could only ever match modulo a normalisation the inner artefact already
# declares.
COMPARED_INPUT_PATHS = frozenset(COMPARED)

# `body.internal_symbols.<field>` values that are build products, by field name.
BUILD_PRODUCT_SYMBOL_FIELDS = ("compiler_emitted_count",)

# How many differences to print before truncating. Enough to diagnose, bounded
# so a wholesale drift does not produce an unreadable wall of text.
MAX_REPORTED_DIFFERENCES = 12


def normalise(doc: object, fired: set[str]) -> object:
    """Blank the declared build-product fields, recursively.

    Returns a copy, so the caller's document is untouched. A JSON string is
    returned unchanged (used for the Markdown artefacts). `fired` accumulates the
    names of the normalisations that actually applied, so the exception is
    reported rather than silent.
    """
    if isinstance(doc, str):
        return doc
    if isinstance(doc, list):
        return [normalise(x, fired) for x in doc]
    if not isinstance(doc, dict):
        return doc
    out: dict = {}
    for k, v in doc.items():
        if k == "inputs" and isinstance(v, list):
            new_inputs = []
            for entry in v:
                if isinstance(entry, dict) and entry.get("name") in BUILD_PRODUCT_INPUT_NAMES:
                    fired.add(f"inputs[name={entry.get('name')}].sha256")
                    entry = {**entry, "sha256": NORMALISED_DIGEST}
                elif isinstance(entry, dict) and entry.get("path") in COMPARED_INPUT_PATHS:
                    fired.add(f"inputs[path={entry.get('path')}].sha256")
                    entry = {**entry, "sha256": NORMALISED_DIGEST}
                new_inputs.append(normalise(entry, fired))
            out[k] = new_inputs
        elif k == "internal_symbols" and isinstance(v, dict):
            sub = dict(v)
            for field in BUILD_PRODUCT_SYMBOL_FIELDS:
                if field in sub:
                    fired.add(f"internal_symbols.{field}")
                    sub[field] = NORMALISED_COUNT
            out[k] = normalise(sub, fired)
        else:
            out[k] = normalise(v, fired)
    return out


def load_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def differences(a: object, b: object, path: str = "",
                found: list[str] | None = None) -> list[str]:
    """Every structural difference, as readable `path: detail` strings.

    Reporting *all* of them, not just the first, is deliberate: a gate that names
    only the first divergence costs its reader a regeneration cycle per hidden
    one.
    """
    if found is None:
        found = []
    if len(found) >= MAX_REPORTED_DIFFERENCES:
        return found
    if type(a) is not type(b):
        found.append(f"{path or '<root>'}: {type(a).__name__} vs {type(b).__name__}")
        return found
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                found.append(f"{path}.{k}: only in regenerated")
            elif k not in b:
                found.append(f"{path}.{k}: only in committed")
            else:
                differences(a[k], b[k], f"{path}.{k}", found)
            if len(found) >= MAX_REPORTED_DIFFERENCES:
                break
        return found
    if isinstance(a, list):
        if len(a) != len(b):
            found.append(f"{path}: {len(a)} entries vs {len(b)}")
            only_a = [x for x in a if x not in b][:3]
            only_b = [x for x in b if x not in a][:3]
            if only_a:
                found.append(f"{path}: only in committed, e.g. {only_a}")
            if only_b:
                found.append(f"{path}: only in regenerated, e.g. {only_b}")
            return found
        for i, (x, y) in enumerate(zip(a, b)):
            differences(x, y, f"{path}[{i}]", found)
            if len(found) >= MAX_REPORTED_DIFFERENCES:
                break
        return found
    if a != b:
        ra, rb = repr(a), repr(b)
        if len(ra) > 80:
            ra = ra[:77] + "..."
        if len(rb) > 80:
            rb = rb[:77] + "..."
        found.append(f"{path}: committed {ra} vs regenerated {rb}")
    return found


def artefact_differences(relpath: str, committed_text: str, now_text: str,
                         fired: set[str]) -> list[str]:
    """Differences between a committed and a regenerated artefact, normalised.

    Shared with `check_evidence_portability.py` so that the normalisation policy is
    applied *symmetrically*: a field declared as a build product is not evidence in
    either tool, and every field that **is** evidence must be identical in both. A
    second, drifting comparison policy would be a place for a claim to hide.
    """
    if not relpath.endswith(".json"):
        if committed_text == now_text:
            return []
        return [f"{relpath}: content differs (first line: "
                f"{now_text.splitlines()[:1]})"]
    a = normalise(json.loads(committed_text), fired)
    b = normalise(json.loads(now_text), fired)
    return [f"{relpath}: {d}" for d in differences(a, b)]


def moved_between_passes(before: dict[str, str], after: dict[str, str]
                         ) -> tuple[list[str], list[str]]:
    """Split byte movement between two passes into evidence movement and masked movement.

    The fixed-point assertion is about **evidence**, so it must use the same policy
    as the staleness comparison: a field `normalise` declares not to be evidence in
    `artefact_differences` cannot be evidence of a broken fixed point here either.
    The two shapes that motivate this are a recorded `inputs[].sha256` of a
    *compared* artefact and the declared build-product fields -- both are blanked by
    `normalise` because the inner artefact is compared directly, and both move on a
    second pass whenever the first pass rewrote an input that another generator had
    already hashed. Applying one policy to staleness and another to convergence made
    the same field simultaneously non-evidence and decisive.

    The "inner artefact is compared directly" argument fails for a **self-hash**: an
    artefact that records its own file digest would have its only instability masked.
    Such a recording is never treated as masked here, so a self-reference remains a
    fixed-point failure.

    Byte identity is still required for everything else, **including key order and
    formatting**: a document whose masked-normalised content matches but whose
    serialisation differs is reported as moved, so an unordered-set iteration order
    or a whitespace change is still a failure.

    Returns `(moved, masked_only)` in `before`'s key order.
    """
    moved: list[str] = []
    masked_only: list[str] = []
    for relpath in before:
        a, b = before[relpath], after[relpath]
        if a == b:
            continue
        masked = False
        if relpath.endswith(".json"):
            try:
                da, db = json.loads(a), json.loads(b)
            except ValueError:
                pass  # unparseable is a content change, never a masked field
            else:
                recorded = {
                    entry.get("path")
                    for document in (da, db)
                    if isinstance(document, dict)
                    for entry in (document.get("inputs") or [])
                    if isinstance(entry, dict)
                }
                fired: set[str] = set()
                masked = (
                    relpath not in recorded
                    and json.dumps(normalise(da, fired), sort_keys=True)
                    == json.dumps(normalise(db, fired), sort_keys=True)
                    and json.dumps(da, sort_keys=True) != json.dumps(db, sort_keys=True)
                )
        (masked_only if masked else moved).append(relpath)
    return moved, masked_only


# ---------------------------------------------------------------------------
# Bounded fixed-point search. Two failures are kept distinct: genuine
# nondeterminism (a generator that returns different bytes for the *same* input)
# can never be fixed by iterating, while a declared feedback edge is expected to
# settle in one extra pass. Only the second may consume a pass budget.
# ---------------------------------------------------------------------------

DEFAULT_MAX_PASSES = 3


@dataclass
class ConvergenceOutcome:
    """Result of iterating the generator registry to a fixed point.

    `first` is the first sample of the determinism probe (pass 1), retained so the
    caller can still ask the separate staleness question -- *is the committed
    artefact what the generator produces?* -- against a single pass.
    """

    converged: bool
    passes_used: int
    first: dict[str, str]
    final: dict[str, str]
    probe_moved: list[str]
    probe_masked: list[str]
    moves: list[tuple[int, list[str], list[str]]]
    nondeterministic: list[str]
    bound_exceeded: bool


def converge(
    initial: dict[str, str],
    generate: Callable[[dict[str, str]], dict[str, str]],
    max_passes: int = DEFAULT_MAX_PASSES,
) -> ConvergenceOutcome:
    """Iterate `generate` from `initial` until the normalised comparison shows zero moves.

    Three outcomes, deliberately not collapsed:

    * **Converged.**  `moved_between_passes` reports zero *evidence* movement, so
      the normalised fixed point is reached. A move confined to a declared
      non-evidence field (the build-product fields, or a recorded hash of a
      compared artefact) is reported as masked and never counts as content drift.
    * **Genuine nondeterminism.**  A generator that returns different bytes for
      the *same* input is not a slow fixed point and iteration cannot settle it.
      The probe runs `generate` twice from the identical `initial` snapshot --
      the same input bytes on two passes -- and compares under the one
      `normalise` policy. Any evidence move is refused immediately, before a
      single iteration, with the offending artefacts named.
    * **Bound exceeded.**  A deterministic system that did not settle within
      `max_passes` passes. The per-pass moves are reported so the edges can be
      re-examined rather than iterated forever.
    """
    if max_passes < 2:
        raise ValueError(
            "max_passes must be at least 2: a fixed point needs a second pass")

    # Determinism probe: identical input bytes, two independent passes. This is
    # the only place a change is unambiguously an input-less change.
    probe_a = generate(dict(initial))
    probe_b = generate(dict(initial))
    probe_moved, probe_masked = moved_between_passes(probe_a, probe_b)
    if probe_moved:
        return ConvergenceOutcome(
            converged=False, passes_used=1, first=probe_a, final=probe_a,
            probe_moved=probe_moved, probe_masked=probe_masked, moves=[],
            nondeterministic=probe_moved, bound_exceeded=False)

    moves: list[tuple[int, list[str], list[str]]] = []
    prev = probe_a
    for pass_no in range(2, max_passes + 1):
        cur = generate(dict(prev))
        moved, masked_only = moved_between_passes(prev, cur)
        moves.append((pass_no, moved, masked_only))
        if not moved:
            return ConvergenceOutcome(
                converged=True, passes_used=pass_no, first=probe_a, final=cur,
                probe_moved=probe_moved, probe_masked=probe_masked, moves=moves,
                nondeterministic=[], bound_exceeded=False)
        prev = cur

    return ConvergenceOutcome(
        converged=False, passes_used=max_passes, first=probe_a, final=prev,
        probe_moved=probe_moved, probe_masked=probe_masked, moves=moves,
        nondeterministic=[], bound_exceeded=True)


def snapshot_state() -> dict[str, str]:
    return {relpath: (REPO_ROOT / relpath).read_text(encoding="utf-8")
            for relpath in COMPARED}


def generate_from(state: dict[str, str],
                  generators: list[str] | None = None) -> dict[str, str]:
    """Make `state` the on-disk input, run the generators, snapshot the result.

    Writing the whole snapshot before each pass is what makes a pass a true
    function of its input: the determinism probe can then run twice from the
    *same* bytes instead of the second run silently inheriting the first run's
    output.
    """
    for relpath, text in state.items():
        (REPO_ROOT / relpath).write_text(text, encoding="utf-8")
    run_generators(generators)
    return snapshot_state()


def run_generators(generators: list[str] | None = None) -> None:
    """Run every generator once, in registry order, failing on the first nonzero exit."""
    for gen in (GENERATORS if generators is None else generators):
        res = subprocess.run([sys.executable, gen], cwd=REPO_ROOT,
                             capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise SystemExit(
                f"[evidence-determinism] {gen} failed with {res.returncode}:\n"
                f"{res.stdout}\n{res.stderr}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keep", action="store_true",
                    help="leave the converged artefact in place (default: restore)")
    ap.add_argument("--max-passes", type=int, default=DEFAULT_MAX_PASSES,
                    metavar="N",
                    help="bound the fixed-point search at N generator passes "
                         f"(default {DEFAULT_MAX_PASSES}; at least 2); the search stops "
                         "as soon as the normalised comparison shows zero moves")
    args = ap.parse_args(argv)

    if args.max_passes < 2:
        print("[evidence-determinism] FAIL: --max-passes must be at least 2: "
              "a fixed point needs a second pass", file=sys.stderr)
        return 2

    # Snapshot the committed artefacts, then iterate to a fixed point.
    committed: dict[str, str] = {}
    for relpath in COMPARED:
        p = REPO_ROOT / relpath
        if not p.is_file():
            raise SystemExit(f"[evidence-determinism] missing artefact: {relpath}")
        committed[relpath] = p.read_text(encoding="utf-8")

    # Never leave an unconverged tree behind if a generator fails mid-search.
    try:
        outcome = converge(committed, generate_from, args.max_passes)
    except BaseException:
        for relpath in COMPARED:
            (REPO_ROOT / relpath).write_text(committed[relpath], encoding="utf-8")
        raise

    # Staleness is a separate, one-pass question, asked against the committed corpus:
    # *is the committed artefact what the generator produces?* A stale corpus can still
    # converge, and a converged corpus can still be stale; neither answer implies the
    # other. `outcome.first` (pass 1) is the regenerated baseline this test is about.
    problems: list[str] = []
    fired: set[str] = set()
    for relpath in COMPARED:
        problems += artefact_differences(relpath, committed[relpath],
                                         outcome.first[relpath], fired)

    # The prose checks read the regenerated evidence. Run them only once the evidence
    # has settled, so a failure to converge is not hidden behind a prose check.
    check_failure: str | None = None
    if outcome.converged:
        for check in CHECKS:
            res = subprocess.run([sys.executable, check], cwd=REPO_ROOT,
                                 capture_output=True, text=True, check=False)
            if res.returncode != 0:
                check_failure = (
                    f"[evidence-determinism] {check} failed with {res.returncode}:\n"
                    f"{res.stdout}\n{res.stderr}")
                break

    # A settled result may be kept; anything else is restored, because an unconverged
    # or nondeterministic tree must never be mistaken for regenerated evidence.
    target = outcome.final if (outcome.converged and args.keep) else committed
    for relpath in COMPARED:
        (REPO_ROOT / relpath).write_text(target[relpath], encoding="utf-8")

    if fired:
        print("[evidence-determinism] normalised declared build-product fields: "
              + ", ".join(sorted(fired)))
        print("  a Rust static archive is not byte-reproducible across build "
              "environments, and the archive's compiler-emitted symbol population "
              "is a property of the toolchain;")
        print("  every other field is compared exactly "
              "(docs/DECISIONS.md D30, D33).")

    # Report masked-only movement per pass: it is not evidence, so it never blocks a
    # fixed point, but it is where a stale recorded input hash would otherwise hide.
    for pass_no, _moved, masked_only in outcome.moves:
        if masked_only:
            print(f"[evidence-determinism] pass {pass_no}: {len(masked_only)} "
                  "artefact(s) moved only in declared non-evidence fields (a recorded "
                  "hash of a compared artefact, or of the build product):")
            for relpath in masked_only:
                print(f"  NORMALISED-MOVE: {relpath}")

    if outcome.probe_moved:
        print("[evidence-determinism] FAIL: genuine nondeterminism -- "
              f"{len(outcome.probe_moved)} artefact(s) changed between two passes from "
              "identical input bytes:")
        for relpath in outcome.probe_moved:
            print(f"  NONDETERMINISTIC: {relpath}")
        if outcome.probe_masked:
            print("  (masked-field-only changes on the same probe, not failures: "
                  + ", ".join(outcome.probe_masked) + ")")
        print("  A generator that returns different bytes for the same input is not a "
              "slow fixed point; iteration cannot settle it. Fix the generator -- do "
              "not raise --max-passes.")
        return 1

    if outcome.bound_exceeded:
        print(f"[evidence-determinism] FAIL: no fixed point within "
              f"{args.max_passes} pass(es)")
        for pass_no, moved, _masked in outcome.moves:
            print(f"  pass {pass_no}: {len(moved)} evidence move(s)")
            for relpath in moved:
                print(f"    MOVED: {relpath}")
        if FEEDBACK_EDGES:
            print("  Declared feedback edges (each is expected to settle in one extra "
                  "pass):")
            for edge in FEEDBACK_EDGES:
                print(f"    {edge['consumer']} reads {edge['reads']} from "
                      f"{edge['artefact']}")
        print("  A declared feedback edge must settle; a move that persists is either "
              "an undeclared edge or nondeterminism. Raise --max-passes only after "
              "showing the extra pass settles.")
        return 1

    print(f"[evidence-determinism] converged: fixed point reached after "
          f"{outcome.passes_used} pass(es)")
    for pass_no, moved, masked_only in outcome.moves:
        print(f"  pass {pass_no}: {len(moved)} evidence move(s), "
              f"{len(masked_only)} masked-only")
    if outcome.probe_masked:
        print("[evidence-determinism] determinism probe: "
              f"{len(outcome.probe_masked)} masked-only, 0 evidence move(s)")

    if check_failure:
        print(check_failure)
        return 1

    if problems:
        print(f"[evidence-determinism] FAIL: {len(problems)} stale artefact(s)")
        for p in problems:
            print(f"  STALE: {p}")
        print("  Regenerate and commit: the generators are the source of truth.")
        return 1

    print(f"[evidence-determinism] ok: {len(COMPARED)} artefact(s) reproduce "
          f"from their generators")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
