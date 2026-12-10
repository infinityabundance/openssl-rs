#!/usr/bin/env python3
"""freeze_all.py -- run the record generators in one declared dependency order.

Why this exists
---------------
Hand-sequencing a freeze does not converge: every derived record pins the digests
of records above it, so a scoped re-pin leaves one population bound to one
identity and the verification bound to another.  This driver fixes the *order*
in one place, runs the write pass, then runs each record's own verification mode.
It does not make a judgment call: the plan's ``DECISION`` items are printed and
skipped, never resolved.  Restoring consistency is not validating the
observations and is not resolving a decision.

Derivation of the order (read from the builders' inputs)
--------------------------------------------------------
* ``evidence/a17/build_evidence.py`` re-runs and reads A15 (``rerun_a15``,
  ``A15_MEMBERS``) -> A17 after A15.
* ``forensics/tools/etp_t1_seed.py`` reads ``evidence/etp-t4/SAFETY-SITES.json``
  and ``AXIOMS.json`` from the working tree (``T4_SITES``/``T4_AXIOMS``), and
  ``forensics/tools/unsafe_obligations.py inventory`` writes ``SAFETY-SITES.json``
  -> unsafe_obligations before traceability.  This is the reverse of the plan's
  prose order and the code is the authority.
* ``evidence/a11/build_evidence.py`` freezes ``h.SCAN_GLOB`` (``evidence/*.json``)
  less ``evidence/a11/`` -> A11 pins every evidence-JSON writer above it.
* ``evidence/a16/build_evidence.py`` freezes ``evidence/*.json`` less the
  declared A11 cut and its own records -> A16 pins every evidence-JSON writer
  above it; A11 additionally pins A16's records -> A16 before A11.
* ``forensics/tools/cbom_export.py`` writes ``docs/CAMPAIGN-B/cbom.cdx.json``,
  not evidence JSON -> no population edge.
* ``evidence/a13`` reads a prebuilt artefact and ``render_docs`` reads
  ``atlas-refresh/`` -> ``NEEDS_BUILD``.
* ``evidence/a5/POPULATIONS.json`` and ``evidence/frc`` consume
  ``evidence/etp-t4/SAFETY-SITES.json`` -> UNSAFE first.  ``evidence_graph``
  classifies those edges ``coverage`` (the enclosing population wins), so the
  dependency is declared explicitly in ``requires``.
* ``evidence/a20`` consumes the A5/A15/A17/A19 records; ``evidence/b4`` consumes
  A5/A9/A17.  Their bundle members are byte-identical payload copies, not
  independent records, so B4's only produced records are its four top-level
  files.
* ``evidence/a11/SCAN.json`` and ``evidence/a16/INVENTORY.json`` enumerate the
  A13 records as population members, so A13 precedes both freezers.
* A9 (intoto) and FRC write evidence JSON but the plan classifies them
  ``DECISION`` (D-6, D-1); they are placed before the population freezers so an
  un-skip remains correctly ordered, and are skipped here.

Exit status
-----------
``0`` every write succeeded and every available verification passed;
``1`` a write or verification failed (the failing record is named), or the
pre-flight identity check refused because ``--commit`` disagrees with the base
commit a generator pins (no record is written);
``2`` the driver cannot run (no commit, the commit does not resolve, a dirty
work tree when a population is re-pinned, or a producer is absent).

For ``--reproduce`` the status measures the reproduction, not the driver:
``0`` no generator ran into non-determinism or a difference from its pinned
record; ``1`` at least one generator ran and was non-deterministic or differed
(``DIFFERS``/``NONDETERMINISTIC``); ``NOT_RUN`` and ``WITHHELD`` are recorded in
the matrix but do not by themselves fail the command.  ``--reproduce`` never
writes the working tree and does not require ``--commit``.

Pre-flight identity check
-------------------------
Each generator pins a ``BASE_COMMIT`` (a module constant, a ``--source-commit``
default, or a field in the record it writes).  The records these producers write
describe that identity.  Overriding it with a different ``--commit`` silently
changes what the evidence describes -- and, because derived records pin the
digests of records above them, it corrupts the population.  The driver therefore
discovers each generator's pinned identity and refuses *before the first write*
unless ``--allow-rebase`` is passed, which records the identity change for review
first.  Rebasing a record onto another base is a decision about which identity
the evidence should describe, never an engineering convenience.

The check is **per generator**.  Each generator is rendered and checked at its
own historical identity: its explicitly declared ``observed_at``, or the
identity its producer pins (a module constant, a ``--source-commit`` default,
or a record field).  The run-wide ``--commit`` is never substituted for a
missing identity; a generator that declares no identity is withheld with a
recorded decision.  An explicit ``observed_at`` does not authorise a rebase: if
it disagrees with the identity the producer pins, the run refuses, naming the
generator and the effective identity.

Pins are data, not code
-----------------------
``pin_manifest.json`` beside this tool is the **authority** for a generator's
declared identity.  When it carries an entry, both the identity the pre-flight
compares against and the identity the record is rendered at come from the
manifest; the ``observed_at``/``declared_pin`` constants below are the fallback
only when the manifest has no entry.  Advancing a pin is therefore a data edit
(``pin_resolvability.py --advance``), not an edit to this file -- and this file
is package-selected, so a code edit would invalidate the package manifest and
force a full re-emission chain.  A missing manifest falls back to the
constants; a present-but-invalid manifest refuses rather than degrading
silently to stale constants.

Reproduction from an immutable snapshot (``--reproduce``)
----------------------------------------------------------
Rendering an invocation at a pin does not make the producer *read* the pin: a
producer started in the working tree hashes the working tree, whatever
``--source-commit`` says.  ``--reproduce`` therefore materialises each pinned
identity as an isolated, read-only ``git worktree`` (``git worktree add
--detach``), starts that snapshot's own producer with the snapshot as its
working directory and as the directory the executable path names, and writes
only to a separate writable output directory.  The measured inputs are the
snapshot tree; the live working tree is never read and never written, and the
driver refuses an invocation whose script is not inside the snapshot.

Each run is executed twice into fresh output directories and compared byte for
byte.  The produced bytes are also compared with the committed record at the
pin when that record exists there.  A pin that does not resolve in this object
database, a producer absent at its pin, or a producer that cannot run is
reported as ``NOT_RUN`` with the exact blocker; it is never reported as a pass.
Snapshots are removed after the generator is measured unless
``--keep-snapshots`` is given.

Re-emission into the working tree (``--reemit``)
------------------------------------------------
``--reproduce`` measures a generator and never writes the working tree.
``--reemit`` is the production path: it runs each *selected* generator (an
ordered ``--only`` list) in dependency order from one read-only snapshot of
``--identity`` and installs only deterministic output into ``evidence/<g>/``.

Before any snapshot is created the driver (1) resolves ``--identity`` to a
commit and requires it to be an ancestor of ``HEAD``, (2) refuses a tracked
working tree that is dirty outside the selected generators' declared output
paths and names every dirty path, and (3) refuses a generator whose producer
cannot take ``--source-commit`` or is absent at the identity.  The caller's
``--only`` order must be topological over ``requires`` (a reversed pair is
refused), but order is not sufficient: a ``clean`` generator may not share an
invocation with anything it transitively ``requires`` (see below).  Each
producer is executed from the snapshot's own file with the
snapshot as its working directory, ``--source-commit <identity>`` and a
writable ``--out`` outside the snapshot.  The two determinism runs use two
*independent* worktrees, each materialised from ``--identity`` and removed
before the other is created, so state one run leaves cannot be read by the
next.  The producer runs with a sanitised environment (no inherited
``GIT_DIR``/``GIT_WORK_TREE``/``GIT_INDEX_FILE`` or Python path overrides; a
fresh ``HOME``/``TMPDIR`` and a stable minimal ``PATH``), and each snapshot is
made read-only *after* the overlay is written: when unprivileged user
namespaces are available the snapshot is bind-mounted read-only in a private
mount namespace, otherwise only its write mode bits deny writes.  A write probe
refuses an invocation whose snapshot is still writable.  The two
fresh snapshots are compared byte for byte: a difference reports
``NONDETERMINISTIC`` and nothing from the invocation is installed.  When every
selected generator has produced deterministic output, the whole invocation is
promoted at once, with a
per-file ``added``/``changed``/``unchanged`` report.  Promotion is transactional:
every target is staged and digest-checked, existing targets are backed up, the
staged files are moved in with ``os.replace``, and a manifest under
``.git/freeze-transactions/<run-id>/`` records ``PREPARED`` -> ``PROMOTING`` ->
``COMMITTED``.  A failure at any point restores every original, removes newly
added targets and records ``ROLLED_BACK``.  On startup an interrupted
``PREPARED``/``PROMOTING`` transaction is rolled back before new work begins.
Each prepared output is overlaid into *each* fresh snapshot before it is made
read-only (``HEAD`` stays the identity) so the next selected producer reads the
bytes it is meant to consume.  The overlay is content-addressed: its sorted
``(path, sha256)`` entries plus the identity derive an ``overlayIdentity`` that
is reported per generator (the input state its runs read) and recorded with the
overlay entries in the transaction manifest.  Each selected generator's
transitive dependency closure is digest-bound too: a dependency not selected in
the invocation is digested from ``--identity``'s committed record files, while a
selected dependency is digested from the staged bytes the overlay carries.  The
closure is recorded per generator in the manifest beside ``overlayIdentity``,
and a missing record, an empty closure, or an overlay dependency with no staged
entries is refused.  Every snapshot is removed in a ``finally`` and the driver
raises if one survives.

An invocation may select generators with a dependency only when the downstream
generator's ``read_mode`` allows it.  A ``clean`` generator binds its inputs to
``--identity``'s committed blobs (A16 reads ``_blob_reader(identity)``), or
records a population that must agree with that identity (A11), so it may not be
re-emitted in the same pass as anything it depends on, directly or transitively:
an upstream re-emission installed only in the working tree is invisible to it and
the resulting records describe different bytes under one identity.  Such a pair
(or chain) is refused before any snapshot is created, naming the pair; the
remedy is to commit the upstream re-emission and re-run the downstream generator
at the new identity.  An ``overlay`` generator instead reads the snapshot
working tree after the driver has overlaid earlier selected output there and
corroborates ``--source-commit`` against it, so it may share a pass with its
dependencies (A21 is the declared overlay; see ``GENERATORS``).

Freeze-time records (the generators flagged ``"freezeTime": true`` in
``pin_manifest.json``, currently A16/A11) are emitted per release candidate and
may stay ``FREEZE_TIME`` between releases.  ``--reemit`` therefore drops them
from the ``--only`` selection unless ``--release-candidate`` is given, and a
request naming only freeze-time records exits 0 with a note and writes nothing;
only release admission requires those records ``CURRENT``.

Exit status: ``0`` every selected generator prepared and committed; ``1`` a run
failed or was non-deterministic, or promotion failed and was rolled back (nothing
from the invocation remains installed); ``2`` a precondition refused (identity,
ancestor, dirty tree, unusable producer, out-of-order selection, same-pass
dependency selection, unrecoverable transaction) before any record was written.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import pre_work_markers as _pre_work_markers
except (ImportError, ValueError):  # pragma: no cover
    import pre_work_markers as _pre_work_markers  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import git_status as _git_status
except (ImportError, ValueError):  # pragma: no cover
    import git_status as _git_status  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import git_blob_stream as _git_blob_stream
    from . import incremental as _incremental
except (ImportError, ValueError):  # pragma: no cover
    import git_blob_stream as _git_blob_stream  # type: ignore[no-redef]
    import incremental as _incremental  # type: ignore[no-redef]

REPO_ROOT = Path(__file__).resolve().parents[2]

#: The mutable pin data this driver consumes.  It is deliberately excluded by
#: exact path from the ETP6 package selection (``etp6_package.SELECTION_EXCLUDED``)
#: so advancing a pin cannot dirty the package manifest it feeds.
PIN_MANIFEST = REPO_ROOT / "forensics" / "tools" / "pin_manifest.json"

MECHANICAL = "MECHANICAL"
NEEDS_BUILD = "NEEDS_BUILD"
DECISION = "DECISION"


@dataclass(frozen=True)
class Generator:
    id: str
    record: str
    requires: tuple[str, ...]
    classification: str
    write: tuple[str, ...] | None = None
    verify: tuple[str, ...] | None = None
    decision: str | None = None
    note: str = ""
    pin_source: str | None = None
    #: Repository-relative prefixes under ``record`` whose files are byte-identical
    #: payload copies of *another* generator's records.  They are the artefact under
    #: test, not output this generator derives, so ownership checks must not
    #: attribute them to it: doing so invents a digest edge from an upstream record
    #: to its own copy.
    copy_aliases: tuple[str, ...] = ()
    #: The identity at which this generator's observation was taken.  When set it
    #: replaces the run-wide ``--commit`` for ``{commit}`` rendering and for the
    #: pinned-identity pre-flight; generators without one keep the run-wide
    #: identity.  It is a statement about the record, not a rebase authority.
    observed_at: str | None = None
    #: The static pin a converted producer no longer hardcodes.  When set it is
    #: the identity the pre-flight compares ``observed_at`` against, and the
    #: producer's legacy ``BASE_COMMIT`` (if any) is historical provenance (for
    #: example the base the ``before`` counts were observed at), not the record
    #: identity.  Used where ``--source-commit`` makes the identity an input.
    declared_pin: str | None = None
    #: How the producer consumes the records it ``requires``.  ``"clean"``
    #: (the default) binds those inputs to ``--identity``'s committed blobs, so
    #: it may not share a pass with anything it transitively requires -- the
    #: upstream re-emission installed only in the working tree is invisible to
    #: it.  ``"overlay"`` reads the snapshot working tree after earlier selected
    #: output has been overlaid there and corroborates ``--source-commit``
    #: against that output, so it may be selected together with its
    #: dependencies in one pass.  A21 is ``overlay``: its producer reads the
    #: overlaid A20 ``DECISION`` and checks ``candidate.commit ==
    #: --source-commit``, which the overlay satisfies.
    read_mode: str = "clean"


def _g(
    gen_id: str,
    record: str,
    write: tuple[str, ...] | None,
    verify: tuple[str, ...] | None,
    *,
    requires: tuple[str, ...] = (),
    classification: str = MECHANICAL,
    decision: str | None = None,
    note: str = "",
    pin_source: str | None = None,
    copy_aliases: tuple[str, ...] = (),
    observed_at: str | None = None,
    declared_pin: str | None = None,
    read_mode: str = "clean",
) -> Generator:
    return Generator(gen_id, record, requires, classification, write, verify,
                     decision, note, pin_source, copy_aliases, observed_at,
                     declared_pin, read_mode)


# The declared order.  ``requires`` is checked by ``_check_order`` so the
# declaration cannot silently drift from the derivation above.  The order is
# also asserted against the derivation edges ``evidence_graph`` finds between
# the records these generators write (``tests/test_freeze_order.py``): a record
# that consumes another generator's record must be written after it.
#
# ``observed_at`` states, per generator, the historical identity the record
# describes.  For a producer that still hardcodes its identity it mirrors the
# ``BASE_COMMIT`` the producer pins and is checked against that pin by the
# pre-flight.  A producer converted to take ``--source-commit`` no longer
# hardcodes the record identity; its pin is stated explicitly as
# ``declared_pin`` and the legacy ``BASE_COMMIT`` (if retained) is historical
# provenance.  The driver does not infer an identity from the run commit.  A
# generator with no pinned identity (UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER)
# declares none and is withheld from a write pass.
GENERATORS: tuple[Generator, ...] = (
    # SAFETY-SITES is upstream of A5, FRC and TRACE, so it is first.
    _g(
        "UNSAFE",
        "forensics/tools/unsafe_obligations.py",
        ("{python}", "forensics/tools/unsafe_obligations.py", "inventory"),
        ("{python}", "forensics/tools/unsafe_obligations.py", "validate"),
        note="writes evidence/etp-t4/SAFETY-SITES.json (AXIOMS is not regenerated by 'inventory')",
    ),
    _g(
        "TRACE",
        "evidence/etp-t1/TRACEABILITY.json",
        ("{python}", "forensics/tools/etp_t1_seed.py",
         "--output", "evidence/etp-t1/TRACEABILITY.json"),
        None,
        requires=("UNSAFE",),
        note="reads the ETP-T4 records from the working tree; no --check mode",
    ),
    _g(
        "A15",
        "evidence/a15",
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}"),
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}", "--check"),
        note="thresholds; omission re-runs it",
        observed_at="b099cd599b6728a7b7686a76b515ff0b67a7acc1",
    ),
    _g(
        "A17",
        "evidence/a17",
        ("{python}", "evidence/a17/build_evidence.py", "--out", "evidence/a17"),
        None,
        requires=("A15",),
        note="omission; reads and re-runs A15",
        observed_at="731b066e261ebc64cf8acb909df18d23b9b11883",
    ),
    _g(
        "A5",
        "evidence/a5",
        ("{python}", "evidence/a5/build_evidence.py", "--out", "evidence/a5"),
        None,
        requires=("UNSAFE",),
        note="completeness; POPULATIONS consumes SAFETY-SITES; no --check mode",
    ),
    _g(
        "A9",
        "evidence/a9",
        ("{python}", "evidence/a9/build_evidence.py", "--out", "evidence/a9"),
        None,
        requires=("A5",),
        classification=DECISION,
        decision="D-6",
        note="choosing the attested commit changes the attested identity",
    ),
    _g(
        "B2",
        "evidence/b2",
        ("{python}", "evidence/b2/build_evidence.py"),
        ("{python}", "evidence/b2/build_evidence.py", "--check"),
        requires=("A9",),
        note="timestamp; TOKENS/TIMES/VERIFICATION consume the A9 statements",
        observed_at="ebc539869",
    ),
    _g(
        "A19",
        "evidence/a19",
        ("{python}", "evidence/a19/build_evidence.py", "--out", "evidence/a19",
         "--source-commit", "{commit}"),
        None,
        requires=("TRACE",),
        note="corrections; PROPAGATION consumes TRACEABILITY; no --check mode",
        # Re-emitted deterministically at 942d80987 through the snapshot driver;
        # the declared identity is the full SHA the record itself carries
        # (candidate.baseCommit).  See
        # forensics/CHAIN-FINAL-B8-A19-2026-12-08.md.
        observed_at="942d809870b0c1e40262c80a438af68822fe8b74",
        declared_pin="942d809870b0c1e40262c80a438af68822fe8b74",
    ),
    _g(
        "A20",
        "evidence/a20",
        ("{python}", "evidence/a20/build_evidence.py", "--out", "evidence/a20",
         "--source-commit", "{commit}"),
        None,
        requires=("A5", "A15", "A17", "A19"),
        note="policy decision over the A5/A15/A17/A19 records; no --check mode",
        # Re-emitted deterministically at a45da79c5 after A19; the declared
        # identity is the full SHA the record itself carries (candidate.commit).
        observed_at="a45da79c57204b073b5a16902922e29ef0311b10",
        declared_pin="a45da79c57204b073b5a16902922e29ef0311b10",
    ),
    _g(
        "A21",
        "evidence/a21",
        ("{python}", "evidence/a21/build_evidence.py", "--out", "evidence/a21",
         "--source-commit", "{commit}"),
        None,
        requires=("A20",),
        note=("summary of A20's decision; its identity is the decision's "
              "candidate.commit, not a field of its own"),
        # A21 reads A20's DECISION from the snapshot working tree (including an
        # A20 re-emitted earlier in the same pass) and requires
        # candidate.commit == --source-commit; an overlaid A20 satisfies that.
        # It does not freeze A20's committed blobs, so it may share a pass with
        # A20, unlike the clean freezers A16/A11.
        read_mode="overlay",
    ),
    _g(
        "B4",
        "evidence/b4",
        ("{python}", "evidence/b4/build_evidence.py", "--out", "evidence/b4"),
        ("{python}", "evidence/b4/build_evidence.py", "--check"),
        requires=("A5", "A9", "A17"),
        note=("publication bundle over A5/A9/A17; bundle members are payload "
              "copies, not independent records"),
        copy_aliases=("evidence/b4/BUNDLE/",),
        observed_at="dc5855733d6c98095425b4f1a36655afaec866ce",
    ),
    _g(
        "A22",
        "evidence/a22",
        ("{python}", "evidence/a22/build_evidence.py", "--out", "evidence/a22"),
        None,
        note="adversarial qualification; no --check mode",
        pin_source="forensics/tools/adversarial_qualification.py",
    ),
    _g(
        "A26",
        "evidence/a26",
        ("{python}", "evidence/a26/build_evidence.py", "--out", "evidence/a26"),
        None,
        note="verification economics; no --check mode",
    ),
    _g(
        "B8",
        "evidence/b8",
        ("{python}", "evidence/b8/build_evidence.py", "--out", "evidence/b8",
         "--source-commit", "{commit}"),
        ("{python}", "evidence/b8/build_evidence.py", "--out", "evidence/b8",
         "--source-commit", "{commit}", "--check"),
        note="continuous enforcement",
        # Re-emitted deterministically at 942d80987 through the snapshot driver;
        # the declared identity is the full SHA the record itself carries
        # (baseCommit), naming source commit S.  See
        # forensics/CHAIN-FINAL-B8-A19-2026-12-08.md.
        observed_at="942d809870b0c1e40262c80a438af68822fe8b74",
        declared_pin="942d809870b0c1e40262c80a438af68822fe8b74",
    ),
    _g(
        "FRC",
        "evidence/frc",
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc"),
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc", "--check"),
        requires=("UNSAFE",),
        classification=DECISION,
        decision="D-1",
        note="inventory 15->25 and the admitted Kani must be reviewed first",
    ),
    # A13 writes records that both population freezers enumerate, so it is
    # upstream of A16 and A11 rather than after them.
    _g(
        "A13",
        "evidence/a13",
        ("{python}", "evidence/a13/build_evidence.py", "--out", "evidence/a13",
         "--source-commit", "{commit}"),
        None,
        requires=("A5", "A9"),
        classification=NEEDS_BUILD,
        note="requires artifacts/phase2/install/lib/libcrypto.so.3 rebuilt twice",
        observed_at="6b33f1caa",
    ),
    _g(
        "A16",
        "evidence/a16",
        ("{python}", "evidence/a16/build_evidence.py", "--out", "evidence/a16",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        None,
        requires=("A15", "A17", "A5", "A9", "B2", "A19", "A20", "A21", "B4", "A22",
                  "A26", "B8", "FRC", "A13", "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except the A11 cut and its own",
        # Re-emitted deterministically at 9e5b014ca (the bounded-fact producer)
        # through the enforcing snapshot driver with a disk-backed /var/tmp
        # snapshot base: runs [0, 0], byte-identical output.  Every member digest
        # is read from that commit's blobs (1285/1285 population, 42/42
        # certificates) and agrees with the installed working tree; no emitted
        # record carries an absolute repository path.  The producer takes the
        # identity as --source-commit/--freeze-population and the record's
        # sourceIdentity.baseCommit carries the full SHA.  A16 binds member
        # digests to the declared commit's blobs (never the working tree); the
        # earlier same-pass collapse is closed by
        # forensics/PHASE2-REEMISSION-F06188280.md and the location dependence by
        # forensics/PHASE2-REEMISSION-FFB7EC426.md.  This pass advances the pin
        # from 62fd2d5e4 with 0 added and 0 removed members; the 3 members whose
        # digests move are exactly the records re-pinned since that commit
        # (etp6/MANIFEST, etp-t9/DEPENDENCIES, etp-t12/RUN), so only the identity
        # fields and those member digests change, plus the appended superseded
        # entry; see forensics/FINAL-A16-2026-12-08.md.
        observed_at="9e5b014ca0ea7cfa282cfffa6ad63fdf680f4da4",
        declared_pin="9e5b014ca0ea7cfa282cfffa6ad63fdf680f4da4",
    ),
    _g(
        "A11",
        "evidence/a11",
        ("{python}", "evidence/a11/build_evidence.py", "--out", "evidence/a11",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        ("{python}", "forensics/tools/harden.py", "scan", "--frozen", "evidence/a11/SCAN.json"),
        requires=("A16", "A15", "A17", "A5", "A9", "B2", "A19", "A20", "A21", "B4",
                  "A22", "A26", "B8", "FRC", "A13", "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except evidence/a11/",
        # Re-emitted deterministically at 35b57fc7b through the enforcing
        # snapshot driver with a disk-backed /var/tmp snapshot base; the
        # population path set is read from S's tree (1288 members) and every
        # digest is recomputed in the snapshot (1288/1288 against S's blobs and
        # the installed working tree).  The member set is unchanged from
        # 9dae64d4a (0 added, 0 removed); the 6 digest-changed members are
        # exactly the records whose bytes moved since that pin (A16 x3,
        # etp-t12 x1, etp-t9 x1, etp6 x1), so only the identity fields and those
        # member digests change.  The producer takes the identity as
        # --source-commit/--freeze-population and the record's
        # sourceIdentity.baseCommit carries the full SHA -- see
        # forensics/FINAL-A11-2026-12-08.md.
        observed_at="35b57fc7bd5c91453c597ec593cca830eee74a1e",
        declared_pin="35b57fc7bd5c91453c597ec593cca830eee74a1e",
    ),
    _g(
        "CBOM",
        "docs/CAMPAIGN-B/cbom.cdx.json",
        ("{python}", "forensics/tools/cbom_export.py",
         "--graph", "docs/CAMPAIGN-B/assumptions.json",
         "--output", "docs/CAMPAIGN-B/cbom.cdx.json"),
        None,
        note="writes documentation, not evidence JSON",
    ),
    _g(
        "RENDER",
        "docs",
        ("{python}", "forensics/tools/render_docs.py", "--write"),
        ("{python}", "forensics/tools/render_docs.py", "--check"),
        classification=NEEDS_BUILD,
        note="requires atlas-refresh/build-<version>.json from a real build",
    ),
)

# Plan decisions with no in-tree writer; printed so they are never silently
# resolved.  D-1 and D-6 have generator entries above; these do not.
DECISION_REVIEW: tuple[tuple[str, str, str], ...] = (
    ("D-2", "spec_guard", "remove wide_mul_x86 from docs/PERFORMANCE-FRONTIER.md or narrow the guard"),
    ("D-3", "instrument_qualify", "install binsec, or introduce NOT_RUN/IQ_INSTRUMENT_ABSENT"),
    ("D-4", "sarif_adapter / evidence_preservation", "explain 51->49 before changing any total"),
    ("D-5", "protocol_audit", "which external auditors are in scope, and what 'established' means without them"),
    ("D-7", "etp_claims / quarantine / binary_assurance", "re-sealing, re-pinning or host-toolchain binding changes a claim"),
    ("D-8", "location_fidelity / performance_admission / performance_classification", "re-projected line numbers, reference digests and admitted registers have no in-tree writer"),
)


def _render(argv: tuple[str, ...], identity: str) -> list[str]:
    """Render ``{python}`` and ``{commit}`` at one resolved identity.

    ``identity`` is a generator's own declared or pinned historical identity; the
    run-wide ``--commit`` is never substituted for it.  A generator without an
    identity is withheld by the caller rather than rendered here.
    """
    return [
        sys.executable if part == "{python}" else identity if part == "{commit}" else part
        for part in argv
    ]


READ_MODES = ("clean", "overlay")


def _check_order() -> None:
    """Refuse a declared order that violates a ``requires`` edge."""
    seen: set[str] = set()
    for generator in GENERATORS:
        if generator.read_mode not in READ_MODES:
            raise SystemExit(
                f"freeze_all: {generator.id} declares unknown read_mode "
                f"{generator.read_mode!r}; expected one of {', '.join(READ_MODES)}"
            )
        missing = [dependency for dependency in generator.requires if dependency not in seen]
        if missing:
            raise SystemExit(
                f"freeze_all: declared order violates a dependency: "
                f"{generator.id} requires {', '.join(missing)}"
            )
        seen.add(generator.id)


#: Module constants a producer uses to declare the source identity its records
#: describe.  The longest value wins (``BASE_COMMIT_LONG`` over a short hash).
PIN_CONSTANTS = (
    "BASE_COMMIT_LONG",
    "SOURCE_COMMIT_LONG",
    "BASE_COMMIT",
    "SOURCE_COMMIT",
    "DEFAULT_COMMIT",
    "BASE_COMMIT_SHORT",
)

#: Fields a record carries when the pin lives in the record rather than in code.
PIN_RECORD_KEYS = (
    "baseCommitLong",
    "base_commit_long",
    "baseCommit",
    "base_commit",
    "sourceCommit",
    "source_commit",
)


@dataclass(frozen=True)
class PinRow:
    generator: Generator
    pinned: str | None
    origin: str
    status: str
    #: The identity this generator is actually checked and rendered at.
    effective: str | None = None
    #: ``observed_at`` or ``run-commit``; printed so a reader can tell which
    #: identity the comparison used.
    identity: str = "run-commit"


def _pin_script(generator: Generator) -> str | None:
    if generator.pin_source is not None:
        return generator.pin_source
    if generator.write is not None and len(generator.write) >= 2:
        return generator.write[1]
    return None


def _constant_pins(path: Path) -> list[str]:
    """Read declared ``BASE_COMMIT``-style constants without executing code."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    found: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            names = [node.target.id] if isinstance(node.target, ast.Name) else []
            value = node.value
        else:
            continue
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            continue
        if any(name in PIN_CONSTANTS for name in names):
            found.append(value.value)
    return found


def _record_pins(record: str) -> list[str]:
    """Read a pin from a record file; directory records are not scanned."""
    path = REPO_ROOT / record
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    if not isinstance(document, dict):
        return []
    return [
        document[key]
        for key in PIN_RECORD_KEYS
        if isinstance(document.get(key), str)
    ]


class PinManifestError(ValueError):
    """The pin manifest exists but is not a usable pin authority."""


def _pin_text(value: object) -> str | None:
    """``value`` as a non-empty trimmed string, or ``None``."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def load_pin_manifest(path: Path | str | None = None) -> dict[str, dict[str, object]]:
    """Load the generator pin manifest, keyed by generator id.

    The manifest is the authority for each generator's declared identity, so a
    pin advance is a data edit rather than a tool edit.  A **missing** manifest
    returns an empty mapping: the driver then falls back to the registry's
    ``observed_at``/``declared_pin`` constants exactly as it did before the
    manifest existed.  A manifest that is present but unparseable or
    structurally invalid raises :class:`PinManifestError`: a broken authority
    must refuse rather than silently degrade to stale code constants.
    """
    path = PIN_MANIFEST if path is None else Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise PinManifestError(f"cannot read pin manifest {path}: {error}") from error
    try:
        document = json.loads(text)
    except ValueError as error:
        raise PinManifestError(
            f"pin manifest {path} is not valid JSON: {error}"
        ) from error
    if not isinstance(document, dict):
        raise PinManifestError(f"pin manifest {path} is not a JSON object")
    identities = document.get("identities")
    if not isinstance(identities, list):
        raise PinManifestError(f"pin manifest {path} has no 'identities' list")
    by_generator: dict[str, dict[str, object]] = {}
    for entry in identities:
        if not isinstance(entry, dict):
            raise PinManifestError(f"pin manifest {path} carries a non-object identity")
        generator = entry.get("generator")
        if not isinstance(generator, str) or not generator:
            raise PinManifestError(
                f"pin manifest {path} has an identity without a generator"
            )
        if generator in by_generator:
            raise PinManifestError(f"pin manifest {path} declares {generator} twice")
        if (
            _pin_text(entry.get("declared")) is None
            and _pin_text(entry.get("full")) is None
        ):
            raise PinManifestError(
                f"pin manifest {path} declares {generator} without a declared or full identity"
            )
        by_generator[generator] = entry
    return by_generator


def manifest_identity(entry: dict[str, object]) -> tuple[str | None, str | None]:
    """Return ``(declared, effective)`` for one manifest entry.

    ``declared`` is what the pre-flight compares against and ``effective`` is
    what a record is rendered at.  Both come from the manifest, so a pin
    advanced there cannot be overruled by a stale code constant.
    """
    declared = _pin_text(entry.get("declared"))
    full = _pin_text(entry.get("full"))
    return declared or full, full or declared


def _discover_pin(generator: Generator) -> tuple[str | None, str]:
    if generator.declared_pin:
        return generator.declared_pin, "declared in freeze_all"
    script = _pin_script(generator)
    if script is not None:
        values = _constant_pins(REPO_ROOT / script)
        if values:
            return max(values, key=len), f"constant in {script}"
    values = _record_pins(generator.record)
    if values:
        return max(values, key=len), f"field in {generator.record}"
    return None, "none declared"


def _matches(requested: str, pinned: str) -> bool:
    wanted = requested.strip().lower()
    pinned = pinned.strip().lower()
    return bool(pinned) and (wanted.startswith(pinned) or pinned.startswith(wanted))


def _effective_identity(
    generator: Generator, pinned: str | None
) -> tuple[str | None, str]:
    """Return ``(identity, source)`` for rendering and the pre-flight.

    The generator's explicitly declared ``observed_at`` wins; otherwise the
    identity its producer pins is used.  ``(None, "withheld")`` means the
    generator declares no identity and must be skipped, never rendered at the
    run-wide ``--commit``.
    """
    if generator.observed_at:
        return generator.observed_at, "observed_at"
    if pinned:
        return pinned, "pinned"
    return None, "withheld"


def _pin_rows() -> list[PinRow]:
    try:
        markers = _pre_work_markers.load_if_present(
            REPO_ROOT / "forensics" / "PRE-WORK-MARKERS.json"
        )
    except _pre_work_markers.RegistryError as error:
        raise SystemExit(f"freeze_all: pre-work-marker registry is invalid: {error}")
    try:
        by_generator = load_pin_manifest()
    except PinManifestError as error:
        raise SystemExit(f"freeze_all: pin manifest is invalid: {error}")
    pre_work = set(markers["byGenerator"])
    rows: list[PinRow] = []
    for generator in GENERATORS:
        if generator.write is None:
            continue
        entry = by_generator.get(generator.id)
        if entry is None:
            # No manifest entry: the code constant is the established fallback.
            pinned, origin = _discover_pin(generator)
            effective, identity = _effective_identity(generator, pinned)
        else:
            pinned, effective = manifest_identity(entry)
            origin, identity = "pin_manifest.json", "manifest"
        if generator.classification == DECISION:
            status = "SKIP-DECISION"
        elif generator.id in pre_work:
            # A pre-work marker is not an observation identity: the declared
            # base predates the record and the producer/record are absent there.
            # The identity is retained for the reproduce path's diagnostic, but
            # it is never rendered or run as a write identity.
            status = "PRE_WORK_MARKER"
        elif pinned is None:
            # No declared identity: the run commit is not a substitute.
            effective, identity = None, "withheld"
            status = "WITHHELD"
        else:
            status = "match" if _matches(effective, pinned) else "MISMATCH"
        rows.append(PinRow(generator, pinned, origin, status, effective, identity))
    return rows


def _print_pins(commit: str, rows: list[PinRow]) -> None:
    print(
        f"freeze_all: pinned-identity pre-flight (run commit {commit}; "
        f"identities are per generator):"
    )
    for row in rows:
        pinned = row.pinned or "<none>"
        effective = row.effective or "<none>"
        print(
            f"  {row.generator.id:<7} pinned={pinned:<42} "
            f"effective={effective[:9]} ({row.identity}) {row.status}"
        )
        if row.status == "MISMATCH":
            print(f"      origin: {row.origin}")
        elif row.status == "PRE_WORK_MARKER":
            print(
                "      decision: forensics/PRE-WORK-MARKERS.md "
                "(NO_OBSERVATION; no write identity)"
            )


def _identity_refusal(rows: list[PinRow], commit: str) -> int:
    print(
        "freeze_all: REFUSED: a generator's effective identity disagrees with the "
        "base commit it pins; no record was written.",
        file=sys.stderr,
    )
    for row in rows:
        if row.status == "MISMATCH":
            effective = row.effective or commit
            print(
                f"  {row.generator.id}: effective {effective} ({row.identity}) "
                f"!= pinned {row.pinned} ({row.origin})",
                file=sys.stderr,
            )
    print(
        "freeze_all: a base-commit rebase changes the identity the record describes; "
        "it is a decision, not a convenience. Pass --allow-rebase to record it "
        "explicitly for review.",
        file=sys.stderr,
    )
    return 1


def _print_rebase(rows: list[PinRow], commit: str) -> None:
    print("freeze_all: --allow-rebase: the base identity of these records will move:")
    for row in rows:
        if row.status == "MISMATCH":
            effective = row.effective or commit
            print(f"  {row.generator.id}: {row.pinned} -> {effective} ({row.identity})")


def _record_rebase(rows: list[PinRow], commit: str) -> Path:
    directory = REPO_ROOT / "forensics" / "freeze-rebases"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"REBASE-{commit[:9]}.json"
    document = {
        "note": (
            "A base-commit rebase changes the identity a record describes. This is "
            "recorded before the same run rewrites the records, so the identity "
            "change is visible for review rather than applied silently."
        ),
        "requestedCommit": commit,
        "requestedCommitShort": commit[:9],
        "rebasedGenerators": [
            {
                "id": row.generator.id,
                "previousPinnedBase": row.pinned,
                "effectiveIdentity": row.effective,
                "identitySource": row.identity,
                "origin": row.origin,
            }
            for row in rows
            if row.status == "MISMATCH"
        ],
    }
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"freeze_all: recorded rebase for review: {path.relative_to(REPO_ROOT)}")
    return path


def _git_in(repo: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo), *arguments],
        capture_output=True,
        text=True,
    )


def _git(*arguments: str) -> subprocess.CompletedProcess[str]:
    return _git_in(REPO_ROOT, *arguments)


def _print_plan(commit: str | None, rows: list[PinRow]) -> None:
    identities = {row.generator.id: row for row in rows}
    print(f"freeze_all: commit {commit or '<commit>'} repo {REPO_ROOT}")
    for index, generator in enumerate(GENERATORS, start=1):
        print(f"{index:2d}. {generator.id:<7} [{generator.classification}] {generator.record}")
        if generator.requires:
            print(f"    requires: {', '.join(generator.requires)}")
        if generator.note:
            print(f"    note: {generator.note}")
        if generator.classification == DECISION:
            print(f"    SKIP (DECISION {generator.decision}): not run")
        row = identities.get(generator.id)
        identity = row.effective if row is not None else None
        if row is not None and row.status == "PRE_WORK_MARKER":
            print(
                "    write:  PRE_WORK_MARKER (declared base is a pre-work marker; "
                "no write identity; see forensics/PRE-WORK-MARKERS.md)"
            )
            if generator.verify is not None:
                print(
                    "    verify: PRE_WORK_MARKER (declared base is a pre-work "
                    "marker; no write identity)"
                )
            continue
        if row is not None and row.status == "WITHHELD":
            print(
                "    write:  WITHHELD (no pinned identity; the run commit is "
                "not substituted)"
            )
            if generator.verify is not None:
                print(
                    "    verify: WITHHELD (no pinned identity; the run commit is "
                    "not substituted)"
                )
            continue
        # A DECISION command is shown for review but never run; render it at its
        # own identity when it declares one, otherwise leave the token unresolved.
        shown = identity if identity is not None else (commit or "<commit>")
        if generator.write is not None:
            print(f"    write:  {' '.join(_render(generator.write, shown))}")
        if generator.verify is not None:
            print(f"    verify: {' '.join(_render(generator.verify, shown))}")
        elif generator.write is not None:
            print("    verify: NONE (no producer verification mode)")
    if DECISION_REVIEW:
        print("freeze_all: plan DECISION items skipped (no in-tree writer):")
        for decision, items, question in DECISION_REVIEW:
            print(f"  - {decision} {items}: {question}")


def _run(label: str, argv: tuple[str, ...], identity: str) -> int:
    command = _render(argv, identity)
    print(f"freeze_all: run {label}: {' '.join(command)}", flush=True)
    result = subprocess.run(command, cwd=str(REPO_ROOT), capture_output=True, text=True)
    if result.returncode != 0:
        output = (result.stderr or "").strip() or (result.stdout or "").strip()
        tail = "\n".join(output.splitlines()[-20:])
        print(
            f"freeze_all: FAILED {label} (exit {result.returncode})\n{tail}",
            file=sys.stderr,
        )
    return result.returncode


# ---------------------------------------------------------------------------
# Immutable input snapshots and bounded reproduction
# ---------------------------------------------------------------------------

#: Repository-relative producer scripts.  ``argv[1]`` is the producer for every
#: generator that writes a record; the token ``{python}`` is ``argv[0]``.

def _producer_script(argv: tuple[str, ...] | None) -> str | None:
    """The repository-relative producer a generator's ``write`` argv names."""
    if not argv or len(argv) < 2:
        return None
    candidate = argv[1]
    if candidate.endswith(".py"):
        return candidate
    return None


def _resolve_identity(identity: str, repo: Path = REPO_ROOT) -> tuple[str | None, str]:
    """Resolve ``identity`` to a full commit, or return ``(None, reason)``."""
    result = _git_in(repo, "rev-parse", "--verify", "--quiet", f"{identity}^{{commit}}")
    if result.returncode != 0 or not result.stdout.strip():
        return None, f"identity {identity} is not in this object database"
    return result.stdout.strip(), ""


def _object_exists(identity: str, relative: str, repo: Path = REPO_ROOT) -> bool:
    return _git_in(repo, "cat-file", "-e", f"{identity}:{relative}").returncode == 0


#: A stable, minimal search path for a producer.  It is deliberately not the
#: caller's ``PATH``: an inherited entry could place a different ``git`` or
#: ``python`` ahead of the system one and change what the record measures.
PRODUCER_PATH = "/usr/local/bin:/usr/bin:/bin"

#: Environment variables that redirect git or Python away from the snapshot.
#: A producer environment is built from scratch, so none of these can be
#: inherited; the tuple documents the overrides the isolation is defending
#: against and is asserted by the tests.  ``GIT_CONFIG_GLOBAL``,
#: ``GIT_CONFIG_SYSTEM`` and ``GIT_CONFIG_NOSYSTEM`` are not path redirections;
#: they are *replaced* with isolation values by ``_producer_environment``.
INHERITED_OVERRIDES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
)


def _producer_environment(home: Path) -> dict[str, str]:
    """The exact, minimal environment a producer runs with.

    Built from scratch rather than by copying and deleting: a variable that is
    not listed here is absent, so a hostile inherited ``GIT_DIR`` or
    ``PYTHONPATH`` cannot redirect the producer.  ``HOME``, its XDG directories
    and ``TMPDIR`` are fresh per run, so state written there by one determinism
    run is not visible to the other.  Git's system and global configuration are
    disabled for the same reason.
    """
    home = home.resolve()
    config = home / ".config"
    cache = home / ".cache"
    temporary = home / "tmp"
    for directory in (home, config, cache, temporary):
        directory.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": PRODUCER_PATH,
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(config),
        "XDG_CACHE_HOME": str(cache),
        "TMPDIR": str(temporary),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "PYTHONIOENCODING": "utf-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }


#: Absolute tools for the optional mount-namespace isolation.  Resolved from a
#: fixed list, never from the caller's ``PATH``, so a poisoned search path
#: cannot substitute the program that establishes the read-only view.
_ISOLATION_TOOLS = {
    "unshare": ("/usr/bin/unshare", "/bin/unshare"),
    "mount": ("/usr/bin/mount", "/bin/mount"),
    "sh": ("/bin/sh", "/usr/bin/sh"),
    "rm": ("/usr/bin/rm", "/bin/rm"),
    "touch": ("/usr/bin/touch", "/bin/touch"),
}


#: Printed once per process so a run states which isolation it actually got.
_isolation_notice_printed = False


def _tool(name: str) -> str | None:
    for candidate in _ISOLATION_TOOLS[name]:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _mount_scripts() -> tuple[list[str], list[str]] | None:
    """Return ``(probe_prefix, run_prefix)`` for read-only bind mounts, or None.

    ``unshare --user --map-root-user --mount`` needs no host privilege: the user
    namespace grants the mapped uid ``CAP_SYS_ADMIN`` for mounts that exist only
    in the private namespace.  The probe mounts the snapshot read-only and
    writes to a probe name; if the write succeeds the setup is unsupported and
    the caller falls back to mode bits.  The run prefix does the same mount and
    ``exec``s the producer inside it.
    """
    unshare = _tool("unshare")
    mount = _tool("mount")
    shell = _tool("sh")
    remove = _tool("rm")
    touch = _tool("touch")
    if not (unshare and mount and shell and remove and touch):
        return None
    probe_script = (
        f'set -e; "{mount}" --bind "$1" "$1"; '
        f'"{mount}" -o remount,bind,ro "$1"; '
        f'if "{touch}" "$1/.reemit-mount-probe" 2>/dev/null; then '
        f'"{remove}" -f "$1/.reemit-mount-probe"; exit 3; fi; exit 0'
    )
    run_script = (
        f'set -e; "{mount}" --bind "$1" "$1"; '
        f'"{mount}" -o remount,bind,ro "$1"; cd "$1"; shift; exec "$@"'
    )
    namespace = [unshare, "--user", "--map-root-user", "--mount", shell]
    probe = [*namespace, "-c", probe_script, "sh"]
    run = [*namespace, "-c", run_script, "sh"]
    return probe, run


def read_only_prefix(
    snapshot: Path, environment: dict[str, str], timeout: int
) -> list[str]:
    """A command prefix that bind-mounts ``snapshot`` read-only, or ``[]``.

    The probe is per snapshot: a filesystem that refuses a user-namespace bind
    mount falls back to mode bits for *that* tree, and the run never proceeds
    under a wrapper whose mount step could fail after the probe.
    """
    global _isolation_notice_printed
    scripts = _mount_scripts()
    prefix: list[str] = []
    if scripts is not None:
        probe, run = scripts
        try:
            result = subprocess.run(
                [*probe, str(snapshot)],
                cwd=str(snapshot),
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0:
            prefix = [*run, str(snapshot)]
        residue = snapshot / ".reemit-mount-probe"
        if residue.exists():
            try:
                residue.unlink()
            except OSError:
                pass
    if not _isolation_notice_printed:
        _isolation_notice_printed = True
        if prefix:
            print(
                "freeze_all: reemit read-only isolation: unshare --user --mount "
                "bind-mounted read-only (OS-enforced in a private mount namespace)"
            )
        else:
            print(
                "freeze_all: reemit read-only isolation: write mode bits only "
                "(no unprivileged user namespace; DAC denies writes for this uid)"
            )
    return prefix


def _verify_write_denied(root: Path) -> None:
    """Refuse a tree that is still writable after the read-only preparation.

    A probe file catches creation; a write-open of an existing input catches
    in-place mutation.  Both use the real (unprivileged) uid, so a mount
    namespace that is applied only to the producer is not what this checks:
    the file modes themselves must deny the write.
    """
    probe = root / ".reemit-write-probe"
    try:
        with open(probe, "xb"):
            pass
    except OSError:
        pass
    else:
        try:
            probe.unlink()
        except OSError:
            pass
        raise SystemExit(
            f"freeze_all: reemit: snapshot {root} is writable; refusing to run a "
            f"producer against a tree that is not read-only"
        )
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            descriptor = os.open(path, os.O_WRONLY)
        except OSError:
            return
        else:
            os.close(descriptor)
            raise SystemExit(
                f"freeze_all: reemit: snapshot {root} is writable ({path}); "
                f"refusing to run a producer against a tree that is not read-only"
            )


def _make_read_only(root: Path) -> None:
    """Remove every write bit below ``root``, children first.

    A snapshot is a *read-only* input: a producer that tries to repair, create
    or delete an input in place must fail rather than silently mutate the
    measured tree.  Symlinks are left alone so ``git worktree remove`` can
    still resolve them.
    """
    paths = sorted(root.rglob("*"), key=lambda path: len(path.parts), reverse=True)
    for path in paths:
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    mode = root.stat().st_mode
    root.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _make_writable(root: Path) -> None:
    """Restore owner write permission so a snapshot can be removed."""
    for path in [root, *root.rglob("*")]:
        if path.is_symlink():
            continue
        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        path.chmod(mode | stat.S_IWUSR)


def snapshot_create(
    identity: str,
    base: Path,
    name: str,
    repo: Path = REPO_ROOT,
    *,
    read_only: bool = True,
) -> Path:
    """Materialise ``identity`` as an isolated worktree under ``base``.

    Raises ``SystemExit`` (never returns a partial tree) when the identity does
    not resolve or ``git worktree add`` fails.  When ``read_only`` is true (the
    default) the checkout is made read-only before it is returned.  A caller
    that must write an overlay passes ``read_only=False`` and makes the tree
    read-only itself (``_make_read_only``) before any producer runs, so the
    overlay is part of the immutable input view.  ``base`` must not be the
    working tree.
    """
    commit, reason = _resolve_identity(identity, repo)
    if commit is None:
        raise SystemExit(f"freeze_all: snapshot: {reason}")
    repo = repo.resolve()
    directory = (base / name).resolve()
    if directory == repo or repo in directory.parents:
        raise SystemExit(
            f"freeze_all: snapshot: refusing to materialise inside the working "
            f"tree: {directory}"
        )
    if directory.exists():
        raise SystemExit(f"freeze_all: snapshot: {directory} already exists")
    base.mkdir(parents=True, exist_ok=True)
    result = _git_in(repo, "worktree", "add", "--detach", str(directory), commit)
    if result.returncode != 0:
        raise SystemExit(
            "freeze_all: snapshot: git worktree add failed: "
            + (result.stderr or result.stdout).strip()
        )
    try:
        if read_only:
            _make_read_only(directory)
    except OSError as error:
        try:
            snapshot_remove(directory, repo)
        except SystemExit:
            pass
        raise SystemExit(f"freeze_all: snapshot: cannot make read-only: {error}") from error
    return directory


def snapshot_remove(directory: Path, repo: Path = REPO_ROOT) -> None:
    """Remove a snapshot and its worktree registration.  Explicit, never implicit.

    ``git worktree remove`` refuses a dirty tree, and a read-only tree reads as
    dirty to the removal path; permissions are restored first.  If the git
    removal still fails, the directory is deleted and the registration is
    pruned, so a failed cleanup is reported rather than left behind.
    """
    directory = directory.resolve()
    if not directory.exists():
        return
    _make_writable(directory)
    result = _git_in(repo, "worktree", "remove", "--force", str(directory))
    if result.returncode != 0:
        shutil.rmtree(directory, ignore_errors=True)
    _git_in(repo, "worktree", "prune")
    if directory.exists():
        raise SystemExit(f"freeze_all: snapshot: cannot remove {directory}")


def _rewrite_out(argv: list[str], out_dir: Path) -> list[str]:
    """Point the producer's ``--out`` at the writable output directory.

    The snapshot is read-only by construction, so the producer must never be
    left with an output default that resolves inside it.  A ``--out=`` form is
    handled too; an argv with no ``--out`` is not silently accepted.
    """
    rewritten = list(argv)
    for index, part in enumerate(rewritten):
        if part == "--out":
            if index + 1 >= len(rewritten):
                raise SystemExit("freeze_all: --out has no value")
            rewritten[index + 1] = str(out_dir)
            return rewritten
        if part.startswith("--out="):
            rewritten[index] = f"--out={out_dir}"
            return rewritten
    raise SystemExit(
        "freeze_all: reproduction requires an explicit --out; "
        "the producer would otherwise write inside the snapshot"
    )


def reproduction_argv(
    generator: Generator,
    identity: str,
    snapshot: Path,
    out_dir: Path,
) -> list[str]:
    """Render ``generator.write`` against an explicit snapshot and output path.

    The script path that is executed is the snapshot's own copy, so every
    module the producer derives its repository root from lives in the snapshot;
    the live working tree is not named anywhere in the command.  This is the
    explicit input hand-off: the driver chooses the snapshot, not the producer's
    current working directory.
    """
    if generator.write is None:
        raise SystemExit(f"freeze_all: {generator.id} has no write command")
    rendered = _render(generator.write, identity)
    script = _producer_script(generator.write)
    if script is None:
        raise SystemExit(
            f"freeze_all: {generator.id} has no repository-relative .py producer"
        )
    target = (snapshot / script).resolve()
    try:
        target.relative_to(snapshot.resolve())
    except ValueError as error:
        raise SystemExit(
            f"freeze_all: {generator.id}: producer {script} is outside the snapshot"
        ) from error
    if not target.is_file():
        raise SystemExit(
            f"freeze_all: {generator.id}: producer {script} is absent at "
            f"{identity} (snapshot {snapshot})"
        )
    rendered[1] = str(target)
    return _rewrite_out(rendered, out_dir)


def _tree_bytes(root: Path) -> dict[str, bytes]:
    """Every regular file below ``root``, keyed by relative POSIX path."""
    root = root.resolve()
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def compare_trees(
    left: dict[str, bytes], right: dict[str, bytes]
) -> tuple[bool, list[str]]:
    """Byte-for-byte comparison; returns ``(equal, differences)``."""
    differences: list[str] = []
    for name in sorted(set(left) | set(right)):
        if name not in left:
            differences.append(f"missing in first: {name}")
        elif name not in right:
            differences.append(f"missing in second: {name}")
        elif left[name] != right[name]:
            differences.append(f"differs: {name}")
    return (not differences, differences)


def compare_with_record(
    produced: dict[str, bytes], committed: dict[str, bytes]
) -> tuple[bool, list[str], list[str]]:
    """Compare produced bytes with the record committed at the pin.

    Returns ``(equal, differences, record_only)``.  A produced file that is
    absent at the pin or differs is a fatal difference.  A file that exists in
    the record directory but that the producer does not write (a ``RECEIPT.md``,
    for example) is *record-only*: it is reported, but it does not by itself
    mean the producer failed to reproduce its own output.
    """
    differences: list[str] = []
    for name, data in sorted(produced.items()):
        if name not in committed:
            differences.append(f"produced but absent at pin: {name}")
        elif committed[name] != data:
            differences.append(f"differs from pin: {name}")
    record_only = sorted(set(committed) - set(produced))
    return (not differences, differences, record_only)


@dataclass
class ReproRow:
    """One generator's bounded reproduction outcome.

    ``status`` is one of ``REPRODUCED``, ``DIFFERS``, ``NONDETERMINISTIC``,
    ``WITHHELD`` (no declared identity) or ``NOT_RUN`` (with ``blocker``).
    ``deterministic`` and ``reproduced`` are ``None`` when the corresponding
    comparison could not be made; ``None`` is never reported as a pass.
    """

    generator: str
    identity: str | None
    status: str
    blocker: str = ""
    snapshot: str | None = None
    producer_present: bool | None = None
    runs: list[int] = field(default_factory=list)
    deterministic: bool | None = None
    reproduced: bool | None = None
    differences: list[str] = field(default_factory=list)
    record_only: list[str] = field(default_factory=list)

    def document(self) -> dict[str, object]:
        return {
            "generator": self.generator,
            "identity": self.identity,
            "status": self.status,
            "blocker": self.blocker,
            "snapshot": self.snapshot,
            "producerPresent": self.producer_present,
            "runs": self.runs,
            "deterministic": self.deterministic,
            "reproducedAtPin": self.reproduced,
            "differences": self.differences,
            "recordOnly": self.record_only,
        }


def _run_in_snapshot(
    argv: list[str],
    snapshot: Path,
    timeout: int,
    *,
    environment: dict[str, str] | None = None,
    prefix: list[str] | None = None,
) -> tuple[int, str]:
    """Run one producer with the snapshot as its working directory.

    ``environment`` and ``prefix`` are supplied by ``--reemit``: the restricted
    producer environment and, when available, the read-only mount wrapper.
    ``--reproduce`` passes neither and keeps its historical inherited
    environment.
    """
    if environment is None:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [*prefix, *argv] if prefix else argv
    try:
        result = subprocess.run(
            command,
            cwd=str(snapshot),
            env=environment,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as error:
        return 126, str(error)
    output = (result.stderr or "").strip() or (result.stdout or "").strip()
    return result.returncode, "\n".join(output.splitlines()[-20:])


def reproduce_generator(
    generator: Generator,
    identity: str | None,
    *,
    snapshot_base: Path,
    output_base: Path,
    timeout: int,
    keep_snapshots: bool,
    repo: Path = REPO_ROOT,
) -> ReproRow:
    """Reproduce one generator from an immutable snapshot, twice."""
    row = ReproRow(generator.id, identity, "NOT_RUN")
    if identity is None:
        row.status = "WITHHELD"
        row.blocker = "no pinned identity; the run commit is not substituted"
        return row
    commit, reason = _resolve_identity(identity, repo)
    if commit is None:
        row.blocker = reason
        return row
    script = _producer_script(generator.write)
    if script is None:
        row.blocker = "no repository-relative .py producer in the write argv"
        return row
    if not _object_exists(commit, script, repo):
        row.producer_present = False
        row.blocker = f"producer {script} is absent at {identity[:9]}"
        return row
    row.producer_present = True

    snapshot_name = f"{generator.id}-{commit[:9]}"
    try:
        snapshot = snapshot_create(commit, snapshot_base, snapshot_name, repo)
    except SystemExit as error:
        row.blocker = str(error)
        return row
    row.snapshot = str(snapshot)

    run_dirs = [output_base / generator.id / f"run{index}" for index in (1, 2)]
    trees: list[dict[str, bytes] | None] = [None, None]
    try:
        for index, out_dir in enumerate(run_dirs):
            out_dir.mkdir(parents=True, exist_ok=True)
            argv = reproduction_argv(generator, commit, snapshot, out_dir)
            print(
                f"freeze_all: reproduce {generator.id} run{index + 1}: "
                + " ".join(argv),
                flush=True,
            )
            code, output = _run_in_snapshot(argv, snapshot, timeout)
            row.runs.append(code)
            if code != 0:
                row.status = "NOT_RUN"
                row.blocker = f"run{index + 1} exited {code}: {output}"
                return row
            trees[index] = _tree_bytes(out_dir)
        equal, differences = compare_trees(trees[0] or {}, trees[1] or {})
        row.deterministic = equal
        row.differences = differences
        if not equal:
            row.status = "NONDETERMINISTIC"
            return row

        record = snapshot / generator.record
        if not record.exists():
            row.status = "REPRODUCED"
            row.reproduced = None
            row.blocker = (
                f"record {generator.record} is absent at the pin; determinism "
                "established, reproduction against a committed record not testable"
            )
            return row
        committed = (
            _tree_bytes(record) if record.is_dir() else {record.name: record.read_bytes()}
        )
        same, record_differences, record_only = compare_with_record(
            trees[0] or {}, committed
        )
        row.reproduced = same
        row.differences = record_differences
        row.record_only = record_only
        row.status = "REPRODUCED" if same else "DIFFERS"
        return row
    finally:
        if not keep_snapshots:
            snapshot_remove(snapshot, repo)
            row.snapshot = None


def _print_repro(row: ReproRow) -> None:
    identity = row.identity[:9] if row.identity else "<none>"
    print(
        f"  {row.generator:<7} identity={identity:<10} {row.status}"
        + (f" runs={row.runs}" if row.runs else "")
        + (f" deterministic={row.deterministic}" if row.deterministic is not None else "")
        + (f" reproduced={row.reproduced}" if row.reproduced is not None else "")
    )
    if row.blocker:
        print(f"      blocker: {row.blocker}")
    for difference in row.differences[:10]:
        print(f"      {difference}")
    if len(row.differences) > 10:
        print(f"      ... {len(row.differences) - 10} more difference(s)")
    if row.record_only:
        print(f"      record-only (not written by the producer): {len(row.record_only)}")


def _reproduce(
    rows: list[PinRow],
    *,
    snapshot_base: Path,
    output_base: Path,
    timeout: int,
    only: set[str] | None,
    keep_snapshots: bool,
    matrix_out: Path | None,
) -> int:
    results: list[ReproRow] = []
    for row in rows:
        if row.generator.write is None:
            continue
        if only is not None and row.generator.id not in only:
            continue
        if row.generator.classification == DECISION:
            results.append(
                ReproRow(
                    row.generator.id,
                    row.effective,
                    "NOT_RUN",
                    blocker=f"DECISION {row.generator.decision}; never run by the driver",
                )
            )
            continue
        results.append(
            reproduce_generator(
                row.generator,
                row.effective,
                snapshot_base=snapshot_base,
                output_base=output_base,
                timeout=timeout,
                keep_snapshots=keep_snapshots,
            )
        )

    print("freeze_all: reproduction matrix (snapshots are read-only worktrees):")
    for result in results:
        _print_repro(result)

    if matrix_out is not None:
        matrix_out.parent.mkdir(parents=True, exist_ok=True)
        matrix_out.write_text(
            json.dumps([result.document() for result in results], indent=2,
                       sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        print(f"freeze_all: wrote reproduction matrix: {matrix_out}")

    failures = [
        result
        for result in results
        if result.status in ("NONDETERMINISTIC", "DIFFERS")
    ]
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# Snapshot re-emission into the working tree (--reemit)
# ---------------------------------------------------------------------------


def _declared_output_paths(generator: Generator) -> tuple[str, ...]:
    """The repository-relative paths a generator's write argv declares it owns.

    ``--out`` is the output the producer is told to write; the record path is
    where the driver installs it.  Both are treated as owned so a re-emission
    may leave the *previous* generator's records dirty without being refused.
    """
    paths: list[str] = []
    if generator.write is not None:
        for index, part in enumerate(generator.write):
            if part == "--out" and index + 1 < len(generator.write):
                paths.append(generator.write[index + 1])
            elif part.startswith("--out="):
                paths.append(part.split("=", 1)[1])
    if generator.record:
        paths.append(generator.record)
    cleaned = [
        path.rstrip("/")
        for path in paths
        if path and not path.startswith("{") and not path.startswith("/")
    ]
    return tuple(dict.fromkeys(cleaned))


def _output_directory(generator: Generator, root: Path) -> Path:
    """The directory under ``root`` the producer's files are installed into."""
    record = root / generator.record
    if record.is_dir() or not record.suffix:
        return record
    return record.parent


def _status_paths(repo: Path) -> list[str]:
    """The paths ``git status --porcelain=v1 -z`` reports, both rename ends."""
    return _git_status.status_paths(repo)


def _is_under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def _dependency_paths(
    generator_id: str, by_id: dict[str, Generator]
) -> dict[str, tuple[str, ...]]:
    """Every transitive dependency of ``generator_id`` and one path to it.

    The path starts at ``generator_id`` and ends at the dependency, so a refusal
    can show either a direct pair or the intermediate generators of a transitive
    chain.  Breadth-first, so the shortest path is chosen deterministically.
    """
    paths: dict[str, tuple[str, ...]] = {}
    queue: list[tuple[str, ...]] = [
        (generator_id, dependency) for dependency in by_id[generator_id].requires
    ]
    cursor = 0
    while cursor < len(queue):
        path = queue[cursor]
        cursor += 1
        dependency = path[-1]
        if dependency in paths:
            continue
        paths[dependency] = path
        queue.extend(path + (child,) for child in by_id[dependency].requires)
    return paths


#: How a dependency's closure entries were obtained.  ``committed`` is a
#: dependency not selected in this invocation, digested from ``--identity``'s
#: committed record files.  ``overlay`` is a selected dependency whose staged
#: bytes the overlay reader consumed from the snapshot working tree.  ``staged``
#: is a selected dependency whose bytes are the transaction's staged output but
#: are not read through an overlay; the current selection rules refuse that case,
#: so it is retained for a future non-overlay shared pass.
CLOSURE_COMMITTED = "committed"
CLOSURE_OVERLAY = "overlay"
CLOSURE_STAGED = "staged"


def _committed_record_paths(
    record: str, commit: str, repo: Path
) -> list[str] | None:
    """Every committed file of a dependency's record at ``commit``.

    A file record is that one path; a directory record is every file below it.
    ``None`` means the record is absent at the identity (a refusal, not an
    empty directory), so a producer whose declared record was never committed
    cannot enter a closure.
    """
    kind = _git_in(repo, "cat-file", "-t", f"{commit}:{record}")
    if kind.returncode != 0:
        return None
    object_type = kind.stdout.strip()
    if object_type == "blob":
        return [record]
    if object_type != "tree":
        return None
    listing = _git_in(
        repo, "ls-tree", "-r", "-z", "--name-only", commit, "--", record
    )
    if listing.returncode != 0:
        return None
    paths = sorted(path for path in listing.stdout.split("\0") if path)
    return paths or None


def _committed_record_entries(
    record: str, commit: str, repo: Path
) -> list[dict[str, object]] | None:
    """Digest every committed file of ``record`` at ``commit``.

    The blobs are streamed through :class:`git_blob_stream.GitBlobStream`, one
    at a time.  ``None`` covers both an absent record and an unreadable one so
    the caller refuses rather than recording a partial or guessed closure.
    """
    paths = _committed_record_paths(record, commit, repo)
    if not paths:
        return None
    entries: list[dict[str, object]] = []
    try:
        with _git_blob_stream.GitBlobStream(repo) as stream:
            for path in paths:
                digest = stream.sha256(f"{commit}:{path}")
                entries.append({"path": path, "sha256": digest.digest})
    except (_git_blob_stream.GitError, OSError):
        return None
    return entries


def _overlay_prefix(generator: Generator, repo: Path) -> str:
    """The repository-relative prefix the driver overlays this generator under."""
    return _output_directory(generator, repo).relative_to(repo).as_posix()


def _overlay_entries(
    prefix: str, overlays: dict[str, bytes]
) -> list[dict[str, object]]:
    """The staged overlay entries under ``prefix`` with their digests."""
    return [
        {"path": relative, "sha256": _sha256(overlays[relative])}
        for relative in sorted(overlays)
        if _is_under(relative, prefix)
    ]


def _dependency_cycles(
    generator_id: str, by_id: dict[str, Generator]
) -> list[tuple[str, ...]]:
    """Non-trivial dependency cycles reachable from ``generator_id``.

    The BFS in :func:`_dependency_paths` already terminates on a cycle because
    it carries a visited set.  This reuses ``incremental``'s SCC search to name
    the cycles it crossed instead of silently flattening them.
    """
    edges = _incremental.normalise_edges(
        {generator.id: generator.requires for generator in by_id.values()}
    )
    nodes = {generator_id} | set(_dependency_paths(generator_id, by_id))
    _, cycles = _incremental._scc_order(edges, nodes)
    return list(cycles)


def _dependency_closure(
    selected: list[str],
    commit: str,
    repo: Path,
    overlays: dict[str, bytes],
) -> dict[str, dict[str, object]]:
    """The digest-bound transitive dependency closure of every selected generator.

    A dependency not selected here is resolved from its committed record files
    at ``commit``; a selected dependency is resolved from the staged bytes the
    overlay carries (a selected dependency with no overlay entries is refused).
    The result is keyed by generator and is recorded verbatim in the transaction
    manifest, so the bytes a record was derived from are named by digest rather
    than by ordering alone.
    """
    by_id = {generator.id: generator for generator in GENERATORS}
    selected_set = set(selected)
    closure: dict[str, dict[str, object]] = {}
    for generator_id in selected:
        generator = by_id[generator_id]
        dependencies = _dependency_paths(generator_id, by_id)
        if generator.requires and not dependencies:
            raise SystemExit(
                f"freeze_all: --reemit: {generator_id} declares dependencies "
                f"({', '.join(generator.requires)}) but its closure is empty"
            )
        records: list[dict[str, object]] = []
        for dependency_id in sorted(dependencies):
            dependency = by_id[dependency_id]
            if dependency_id in selected_set:
                prefix = _overlay_prefix(dependency, repo)
                entries = _overlay_entries(prefix, overlays)
                if not entries:
                    raise SystemExit(
                        f"freeze_all: --reemit: overlay generator "
                        f"{generator_id} depends on selected {dependency_id}, "
                        f"but no staged overlay entries exist under {prefix}"
                    )
                source = (
                    CLOSURE_OVERLAY
                    if generator.read_mode == "overlay"
                    else CLOSURE_STAGED
                )
            else:
                entries = _committed_record_entries(
                    dependency.record, commit, repo
                )
                if entries is None:
                    raise SystemExit(
                        f"freeze_all: --reemit: {generator_id} requires "
                        f"{dependency_id}, but its record {dependency.record} "
                        f"is missing or unreadable at {commit[:9]}"
                    )
                source = CLOSURE_COMMITTED
            records.append(
                {"dependency": dependency_id, "source": source,
                 "entries": entries}
            )
        closure[generator_id] = {
            "dependencies": records,
            "cycles": [list(cycle) for cycle in _dependency_cycles(
                generator_id, by_id
            )],
        }
    return closure


def _closure_preconditions(
    selected: list[str], commit: str, repo: Path
) -> None:
    """Refuse a closure that cannot be digest-bound, before any snapshot.

    Only dependencies *not* selected in this invocation can be resolved now;
    a selected dependency's staged entries do not exist until earlier selected
    generators have prepared, so that check runs per generator in ``_reemit``.
    """
    by_id = {generator.id: generator for generator in GENERATORS}
    selected_set = set(selected)
    for generator_id in selected:
        generator = by_id[generator_id]
        dependencies = _dependency_paths(generator_id, by_id)
        if generator.requires and not dependencies:
            raise SystemExit(
                f"freeze_all: --reemit: {generator_id} declares dependencies "
                f"({', '.join(generator.requires)}) but its closure is empty"
            )
        for dependency_id in sorted(dependencies):
            if dependency_id in selected_set:
                continue
            dependency = by_id[dependency_id]
            if _committed_record_entries(dependency.record, commit, repo) is None:
                raise SystemExit(
                    f"freeze_all: --reemit: {generator_id} requires "
                    f"{dependency_id}, but its record {dependency.record} is "
                    f"missing or unreadable at {commit[:9]}"
                )


def _overlay_dependency_refusal(
    generator: Generator,
    by_id: dict[str, Generator],
    selected: set[str],
    overlays: dict[str, bytes],
    repo: Path,
) -> str | None:
    """Why an overlay generator's selected dependency has no staged entries."""
    if generator.read_mode != "overlay":
        return None
    for dependency_id in sorted(_dependency_paths(generator.id, by_id)):
        if dependency_id not in selected:
            continue
        prefix = _overlay_prefix(by_id[dependency_id], repo)
        if not _overlay_entries(prefix, overlays):
            return (
                f"freeze_all: --reemit: overlay generator {generator.id} "
                f"depends on selected {dependency_id}, but no staged overlay "
                f"entries exist under {prefix}"
            )
    return None


def _print_closure(closure: dict[str, dict[str, object]]) -> None:
    """Print a compact summary of the digest-bound closure."""
    dependencies = sum(len(row["dependencies"]) for row in closure.values())
    entries = sum(
        len(dependency["entries"])
        for row in closure.values()
        for dependency in row["dependencies"]
    )
    committed = sum(
        1
        for row in closure.values()
        for dependency in row["dependencies"]
        if dependency["source"] == CLOSURE_COMMITTED
    )
    overlay = sum(
        1
        for row in closure.values()
        for dependency in row["dependencies"]
        if dependency["source"] == CLOSURE_OVERLAY
    )
    print(
        f"freeze_all: reemit dependency closure: generators={len(closure)} "
        f"dependencies={dependencies} entries={entries} committed={committed} "
        f"overlay={overlay}"
    )
    for generator_id in sorted(closure):
        row = closure[generator_id]
        line = (
            f"  closure {generator_id}: "
            f"dependencies={len(row['dependencies'])} entries="
            f"{sum(len(dependency['entries']) for dependency in row['dependencies'])}"
        )
        if row["cycles"]:
            line += f" cycles={row['cycles']}"
        print(line)


#: Policy tag carried by ``pin_manifest.json`` for a freeze-time declaration.
FREEZE_TIME_POLICY = "freeze-time/1"


def freeze_time_generators() -> tuple[str, ...]:
    """Generator ids declared freeze-time in the pin manifest, in declared order.

    A freeze-time record is emitted per release candidate.  Between releases it
    may be non-current (``evidence_currency`` classifies that ``FREEZE_TIME``),
    and only release admission requires it ``CURRENT``.  The declaration lives
    in ``pin_manifest.json`` beside each generator's identity, so this reads the
    policy's ``generators`` list and every identity entry flagged
    ``"freezeTime": true`` rather than restating the ids here.  A missing
    manifest declares nothing (throwaway fixtures); a present but malformed
    manifest refuses, exactly as ``load_pin_manifest`` does.
    """
    try:
        document = json.loads(PIN_MANIFEST.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ()
    except (OSError, ValueError) as error:
        raise SystemExit(f"freeze_all: pin manifest is invalid: {error}")
    if not isinstance(document, dict):
        raise SystemExit("freeze_all: pin manifest is not a JSON object")
    ids: dict[str, None] = {}
    policy = document.get("freezeTimePolicy")
    if isinstance(policy, dict):
        declared = policy.get("generators")
        if isinstance(declared, list):
            for item in declared:
                if isinstance(item, str) and item:
                    ids.setdefault(item, None)
    identities = document.get("identities")
    if isinstance(identities, list):
        for entry in identities:
            if not isinstance(entry, dict) or entry.get("freezeTime") is not True:
                continue
            generator = entry.get("generator")
            if isinstance(generator, str) and generator:
                ids.setdefault(generator, None)
    return tuple(ids)


def _reemit_selection(
    only: str | None, release_candidate: bool = True
) -> list[str]:
    """Validate the requested generator order against ``requires``.

    The caller's comma-separated order is the declared execution order.  A
    selected generator may run only after every selected generator it
    ``requires`` has already appeared: the downstream producer reads the
    upstream records, so a reversed pair would bind stale bytes.

    Independence is stricter than order for ``clean`` generators.  Even in
    dependency order, a ``clean`` generator may not share a pass with anything it
    transitively ``requires``: the producer freezes the dependency's bytes at
    ``--identity`` (the committed blobs), so an upstream record installed only in
    the working tree would leave the two records describing different bytes under
    one identity.  A generator declared ``overlay`` consumes the snapshot working
    tree, which already carries the selected upstream output the driver overlaid,
    so it may share the pass with its dependencies (for example ``A20,A21``).

    ``release_candidate`` gates the freeze-time records (``pin_manifest.json``'s
    ``freezeTime`` generators, A16/A11).  They are emitted per release candidate
    and may stay ``FREEZE_TIME`` between releases, so the development default is
    to drop them from the requested set *before* the same-pass dependency check
    and an all-freeze-time request yields an empty selection (the caller exits 0
    without a write pass).  ``--release-candidate`` re-emits them; only release
    admission needs them ``CURRENT``.
    """
    if not only:
        raise SystemExit(
            "freeze_all: --reemit requires --only with one generator or a pair; "
            "a clean generator may not share a pass with anything it requires "
            "(an overlay generator, such as A21, may; see --only A20,A21)"
        )
    requested = [item.strip() for item in only.split(",") if item.strip()]
    if not requested:
        raise SystemExit("freeze_all: --reemit: --only names no generator")
    if len(set(requested)) != len(requested):
        raise SystemExit("freeze_all: --reemit: --only names a generator twice")
    by_id = {generator.id: generator for generator in GENERATORS}
    unknown = [item for item in requested if item not in by_id]
    if unknown:
        raise SystemExit(
            "freeze_all: --reemit: unknown generator(s): " + ", ".join(unknown)
        )
    if not release_candidate:
        freeze_time = set(freeze_time_generators())
        requested = [item for item in requested if item not in freeze_time]
        if not requested:
            # Every requested generator is freeze-time; the caller reports the
            # skip and exits 0 without creating a snapshot or writing a record.
            return []
    seen: set[str] = set()
    for generator_id in requested:
        generator = by_id[generator_id]
        late = [
            dependency
            for dependency in generator.requires
            if dependency in requested and dependency not in seen
        ]
        if late:
            raise SystemExit(
                f"freeze_all: --reemit: out-of-order invocation: {generator_id} "
                f"requires {', '.join(late)} to be re-emitted before it in this "
                f"invocation; got {' -> '.join(requested)}"
            )
        seen.add(generator_id)

    selected = set(requested)
    for generator_id in requested:
        generator = by_id[generator_id]
        if generator.read_mode == "overlay":
            # The producer reads the snapshot working tree after earlier output
            # was overlaid and corroborates --source-commit against it, so a
            # selected dependency's re-emission is visible to it.
            continue
        for dependency, path in _dependency_paths(generator_id, by_id).items():
            if dependency not in selected:
                continue
            chain = " -> ".join(path)
            via = (
                ""
                if len(path) == 2
                else f" (via {' -> '.join(path[1:-1])})"
            )
            raise SystemExit(
                f"freeze_all: --reemit: refusing a same-pass re-emission: "
                f"{generator_id} depends on {dependency}{via}: {chain}.  A "
                f"clean downstream producer freezes its dependency's committed "
                f"bytes, not the working-tree output just installed, so the pair "
                f"cannot share one identity.  Commit the {dependency} re-emission "
                f"first, then re-run at the new identity: --reemit --identity "
                f"<new-commit> --only {generator_id}"
            )
    return requested


def _reemit_preconditions(
    selected: list[str], commit: str, repo: Path
) -> None:
    """Refuse a re-emission that cannot be sound, before creating a snapshot."""
    by_id = {generator.id: generator for generator in GENERATORS}
    unusable: list[str] = []
    missing: list[str] = []
    for generator_id in selected:
        generator = by_id[generator_id]
        if generator.classification == DECISION:
            unusable.append(f"{generator_id} (DECISION {generator.decision})")
            continue
        if generator.write is None:
            unusable.append(f"{generator_id} (no write command)")
            continue
        if not any(
            part == "--source-commit" or part.startswith("--source-commit=")
            for part in generator.write
        ):
            unusable.append(
                f"{generator_id} (producer does not take --source-commit)"
            )
            continue
        script = _producer_script(generator.write)
        if script is None:
            unusable.append(f"{generator_id} (no repository-relative .py producer)")
            continue
        if not _object_exists(commit, script, repo):
            missing.append(f"{generator_id} ({script} absent at {commit[:9]})")
    if unusable:
        raise SystemExit(
            "freeze_all: --reemit: cannot re-emit these generators: "
            + "; ".join(unusable)
        )
    if missing:
        raise SystemExit(
            "freeze_all: --reemit: producer absent at the identity: "
            + "; ".join(missing)
        )


def _reemit_argv(
    generator: Generator, commit: str, snapshot: Path, out_dir: Path, repo: Path
) -> list[str]:
    """Render the producer against the snapshot with an explicit identity."""
    argv = reproduction_argv(generator, commit, snapshot, out_dir)
    if "--source-commit" in argv:
        value = argv[argv.index("--source-commit") + 1]
    else:
        value = next(
            part.split("=", 1)[1]
            for part in argv
            if part.startswith("--source-commit=")
        )
    resolved, _ = _resolve_identity(value, repo)
    if resolved != commit:
        raise SystemExit(
            f"freeze_all: {generator.id}: rendered --source-commit {value} does "
            f"not resolve to the snapshot identity {commit}"
        )
    return argv


def _apply_overlays(snapshot: Path, overlays: dict[str, bytes]) -> None:
    """Write this invocation's prepared bytes into a *writable* snapshot.

    The snapshot is then made read-only before a producer runs, so the overlay
    becomes part of the immutable input view: ``HEAD`` is still the identity and
    the only difference from it is the declared output of the generators
    already re-emitted in this invocation.  Each determinism run gets a fresh
    snapshot and therefore its own copy of the same overlay bytes.
    """
    root = snapshot.resolve()
    for relative, data in sorted(overlays.items()):
        destination = snapshot / relative
        try:
            destination.resolve().relative_to(root)
        except ValueError as error:
            raise SystemExit(
                f"freeze_all: reemit: overlay {relative} escapes the snapshot"
            ) from error
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)


def _overlay_identity(commit: str, overlays: dict[str, bytes]) -> str:
    """Derive the explicit identity of an effective input state.

    The identity is a digest over the source commit and every overlaid
    ``(path, sha256)`` entry in sorted order.  Two invocations that read the
    same commit *and* the same overlay bytes therefore name the same input
    state; a change to the commit, a path or any overlay byte changes it.  The
    empty overlay still has a defined identity, so a generator that consumes no
    upstream output states that too.
    """
    digest = hashlib.sha256()
    digest.update(b"openssl-rs/reemit-overlay/v1\0")
    digest.update(commit.encode("ascii") + b"\0")
    for relative in sorted(overlays):
        digest.update(relative.encode("utf-8") + b"\0")
        digest.update(_sha256(overlays[relative]).encode("ascii") + b"\0")
    return digest.hexdigest()


def _plan_outputs(
    generator: Generator, produced: dict[str, bytes], repo: Path
) -> dict[str, str]:
    """Classify each produced file against the working tree, without writing.

    The classification is taken when the invocation is prepared, so it describes
    the bytes the transaction will replace.  Nothing is installed here: a later
    generator's failure must leave the working tree untouched.
    """
    target = _output_directory(generator, repo)
    statuses: dict[str, str] = {}
    for name, data in sorted(produced.items()):
        destination = target / name
        if not destination.exists():
            statuses[name] = "added"
        elif destination.is_file() and destination.read_bytes() == data:
            statuses[name] = "unchanged"
        else:
            statuses[name] = "changed"
    return statuses


class _TransactionError(RuntimeError):
    """A staged publication could not be completed and was rolled back."""


#: The on-disk schema of ``manifest.json``.  Bump it when a field changes meaning,
#: so a future driver refuses an old in-flight journal instead of misreading it.
TRANSACTION_SCHEMA = 1
TRANSACTION_DIRECTORY = "freeze-transactions"


@dataclass(frozen=True)
class _PreparedOutput:
    """One produced file whose target, bytes and digest were validated."""

    generator: str
    target: str  # repository-relative POSIX path
    data: bytes


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_directory(repo: Path) -> Path:
    """The checkout's own git directory (a worktree's admin dir, never the tree)."""
    result = _git_in(repo, "rev-parse", "--absolute-git-dir")
    if result.returncode != 0:
        raise _TransactionError(
            "cannot locate the git directory: "
            + (result.stderr or result.stdout).strip()
        )
    return Path(result.stdout.strip())


def _transaction_root(repo: Path) -> Path:
    """Transaction state lives under ``.git`` so ``git status`` never sees it."""
    return _git_directory(repo) / TRANSACTION_DIRECTORY


def _fsync_directory(path: Path) -> None:
    """Persist a directory entry where the platform supports it."""
    try:
        handle = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(handle)
    except OSError:
        pass
    finally:
        os.close(handle)


def _write_json_durable(path: Path, document: dict[str, object]) -> None:
    """Write ``document`` atomically and flush it to stable storage."""
    temporary = path.with_name(path.name + ".tmp")
    payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    _fsync_directory(path.parent)


def _write_manifest(directory: Path, manifest: dict[str, object]) -> None:
    _write_json_durable(directory / "manifest.json", manifest)


def _promote_replace(source: Path, destination: Path) -> None:
    """The atomic promotion step; named so a test can inject a mid-promotion failure."""
    os.replace(source, destination)


def _missing_directories(repo: Path, target: Path) -> list[str]:
    """Repository-relative directories that must be created for ``target``."""
    missing: list[Path] = []
    parent = target.parent
    while not parent.exists():
        missing.append(parent)
        if parent == repo or parent.parent == parent:
            break
        parent = parent.parent
    return [path.relative_to(repo).as_posix() for path in reversed(missing)]


def _cleanup_transaction(
    directory: Path, manifest: dict[str, object], *, keep_manifest: bool
) -> None:
    """Remove staged and backup data; optionally the whole journal directory."""
    for name in ("staged", "backup"):
        shutil.rmtree(directory / name, ignore_errors=True)
    if not keep_manifest:
        shutil.rmtree(directory, ignore_errors=True)


def _rollback_transaction(
    directory: Path, manifest: dict[str, object], repo: Path
) -> None:
    """Restore every original, remove every newly added target, record the state.

    Idempotent by construction: a prior-existing target is restored only when its
    backup is present (a backup is written before its target is replaced), and a
    target that did not exist before is removed if it exists now.
    """
    failures: list[str] = []
    entries = manifest.get("entries", [])
    for entry in reversed(entries):
        target = repo / entry["target"]
        try:
            if entry.get("existed"):
                backup = entry.get("backup")
                if backup and (directory / backup).exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(directory / backup, target)
            elif target.exists() and target.is_file():
                target.unlink()
        except OSError as error:
            failures.append(f"{entry['target']}: {error}")
    for relative in sorted(
        manifest.get("created_directories", []), key=len, reverse=True
    ):
        try:
            (repo / relative).rmdir()
        except OSError:
            pass
    manifest["state"] = "ROLLED_BACK"
    _write_manifest(directory, manifest)
    _cleanup_transaction(directory, manifest, keep_manifest=True)
    if failures:
        raise _TransactionError(
            "rollback could not restore: " + "; ".join(failures)
            + f"; journal retained at {directory}"
        )


def _stage_and_promote(
    outputs: list[_PreparedOutput],
    *,
    repo: Path,
    identity: str,
    overlay: dict[str, bytes] | None = None,
    overlay_identity: str | None = None,
    closure: dict[str, dict[str, object]] | None = None,
) -> None:
    """Stage every output, then publish all of them or none.

    The journal is written ``PREPARED`` only after every staged file has been
    read back and digest-checked, and each target's prior content re-checked.
    Promotion then writes ``PROMOTING``, backs up existing targets, ``os.replace``
    each staged file, and writes ``COMMITTED`` last.  Any failure -- including one
    injected between two ``os.replace`` calls -- restores the originals.
    """
    root = _transaction_root(repo)
    run_id = (
        f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.getpid()}-"
        f"{secrets.token_hex(4)}"
    )
    directory = root / run_id

    manifest: dict[str, object] | None = None
    try:
        root.mkdir(parents=True, exist_ok=True)
        if root.stat().st_dev != repo.stat().st_dev:
            raise _TransactionError(
                f"transaction journal {root} is on a different filesystem than the "
                f"working tree {repo}; atomic promotion cannot be guaranteed"
            )
        directory.mkdir(parents=False, exist_ok=False)
        staged_root = directory / "staged"
        backup_root = directory / "backup"
        staged_root.mkdir()
        backup_root.mkdir()

        entries: list[dict[str, object]] = []
        created: list[str] = []
        for index, output in enumerate(outputs):
            target = (repo / output.target)
            if target.is_symlink():
                raise _TransactionError(
                    f"refusing to replace symbolic link {output.target}"
                )
            if target.exists() and not target.is_file():
                raise _TransactionError(
                    f"target {output.target} exists and is not a regular file"
                )
            staged = staged_root / f"{index:04d}" / output.target
            staged.parent.mkdir(parents=True, exist_ok=True)
            with open(staged, "wb") as handle:
                handle.write(output.data)
                handle.flush()
                os.fsync(handle.fileno())
            if staged.read_bytes() != output.data:
                raise _TransactionError(
                    f"staged bytes for {output.target} do not round-trip"
                )
            existed = target.exists()
            entries.append(
                {
                    "generator": output.generator,
                    "target": output.target,
                    "staged": staged.relative_to(directory).as_posix(),
                    "backup": (
                        (backup_root / f"{index:04d}" / output.target)
                        .relative_to(directory)
                        .as_posix()
                        if existed
                        else None
                    ),
                    "existed": existed,
                    "prior_sha256": _sha256(target.read_bytes()) if existed else None,
                    "sha256": _sha256(output.data),
                }
            )
            for relative in _missing_directories(repo, target):
                if relative not in created:
                    created.append(relative)

        manifest = {
            "schema": TRANSACTION_SCHEMA,
            "run_id": run_id,
            "kind": "reemit",
            "identity": identity,
            "overlayIdentity": overlay_identity,
            "overlay": [
                {"path": relative, "sha256": _sha256((overlay or {})[relative])}
                for relative in sorted(overlay or {})
            ],
            "closure": closure or {},
            "state": "PREPARED",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "created_directories": created,
            "entries": entries,
        }
        _write_manifest(directory, manifest)

        # Re-check the exact originals the manifest claims to replace.
        for entry in entries:
            target = repo / entry["target"]
            if entry["existed"]:
                current = _sha256(target.read_bytes()) if target.is_file() else None
                if current != entry["prior_sha256"]:
                    raise _TransactionError(
                        f"{entry['target']} changed while the transaction was staged"
                    )
            elif target.exists():
                raise _TransactionError(
                    f"{entry['target']} appeared while the transaction was staged"
                )

        manifest["state"] = "PROMOTING"
        _write_manifest(directory, manifest)

        for entry in entries:
            target = repo / entry["target"]
            target.parent.mkdir(parents=True, exist_ok=True)
            if entry["existed"]:
                backup = directory / entry["backup"]
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, backup)
                with open(backup, "rb") as handle:
                    os.fsync(handle.fileno())
            _promote_replace(directory / entry["staged"], target)
            _fsync_directory(target.parent)

        manifest["state"] = "COMMITTED"
        _write_manifest(directory, manifest)
        _cleanup_transaction(directory, manifest, keep_manifest=False)
    except BaseException as error:
        if manifest is None:
            shutil.rmtree(directory, ignore_errors=True)
        else:
            try:
                _rollback_transaction(directory, manifest, repo)
            except Exception as rollback_error:  # noqa: BLE001 - reported below
                raise _TransactionError(
                    f"publication failed ({error}) and rollback failed "
                    f"({rollback_error}); journal retained at {directory}"
                ) from error
        if isinstance(error, (SystemExit, KeyboardInterrupt)):
            raise
        if isinstance(error, _TransactionError):
            raise
        raise _TransactionError(
            f"publication failed and was rolled back: {error}"
        ) from error


def _recover_incomplete_transactions(repo: Path) -> list[Path]:
    """Roll back every journal left ``PREPARED``/``PROMOTING`` by a crash.

    Runs before the dirty-tree check, because an interrupted promotion is exactly
    the state the check would otherwise refuse.  Terminal journals
    (``COMMITTED``/``ROLLED_BACK``) are cleaned; a journal that cannot be read is
    a refusal with an explicit path, never a guess.
    """
    root = _transaction_root(repo)
    if not root.is_dir():
        return []
    recovered: list[Path] = []
    for directory in sorted(root.iterdir()):
        if not directory.is_dir():
            continue
        manifest_path = directory / "manifest.json"
        if not manifest_path.is_file():
            raise _TransactionError(
                f"incomplete freeze transaction {directory} has no manifest.json; "
                f"inspect it and remove it before re-running"
            )
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise _TransactionError(
                f"cannot read freeze transaction {manifest_path}: {error}; "
                f"inspect it and remove it before re-running"
            ) from error
        if not isinstance(manifest, dict):
            raise _TransactionError(
                f"freeze transaction {manifest_path} is not a JSON object; "
                f"inspect it and remove it before re-running"
            )
        if manifest.get("schema") != TRANSACTION_SCHEMA:
            raise _TransactionError(
                f"freeze transaction {directory} has schema "
                f"{manifest.get('schema')!r}, expected {TRANSACTION_SCHEMA}; "
                f"inspect it and remove it before re-running"
            )
        state = manifest.get("state")
        if state in ("PREPARED", "PROMOTING"):
            print(
                f"freeze_all: recovering interrupted freeze transaction "
                f"{directory.name} (state {state})"
            )
            _rollback_transaction(directory, manifest, repo)
            recovered.append(directory)
        elif state in ("COMMITTED", "ROLLED_BACK"):
            _cleanup_transaction(directory, manifest, keep_manifest=False)
        else:
            raise _TransactionError(
                f"freeze transaction {directory} has unknown state {state!r}; "
                f"inspect it and remove it before re-running"
            )
    return recovered


def _promote_prepared(
    rows: list["ReemitRow"],
    *,
    repo: Path,
    identity: str,
    overlay: dict[str, bytes] | None = None,
    overlay_identity: str | None = None,
    closure: dict[str, dict[str, object]] | None = None,
) -> None:
    """Turn prepared rows into one validated, all-or-nothing publication."""
    by_id = {generator.id: generator for generator in GENERATORS}
    outputs: list[_PreparedOutput] = []
    seen: dict[str, str] = {}
    for row in rows:
        generator = by_id[row.generator]
        directory = _output_directory(generator, repo)
        for name, data in sorted(row.produced.items()):
            target = (directory / name).resolve()
            try:
                relative = target.relative_to(repo).as_posix()
            except ValueError as error:
                raise _TransactionError(
                    f"{row.generator}: output {name} escapes the repository"
                ) from error
            if relative in seen:
                raise _TransactionError(
                    f"{row.generator} and {seen[relative]} both write {relative}"
                )
            seen[relative] = row.generator
            outputs.append(_PreparedOutput(row.generator, relative, data))
    if not outputs:
        raise _TransactionError("no staged output to promote")
    _stage_and_promote(
        outputs,
        repo=repo,
        identity=identity,
        overlay=overlay,
        overlay_identity=overlay_identity,
        closure=closure,
    )


@dataclass
class ReemitRow:
    """One generator's re-emission outcome.

    ``status`` is ``PREPARED``, ``INSTALLED``, ``NONDETERMINISTIC``, ``FAILED``
    or ``REFUSED``.  ``PREPARED`` holds deterministic bytes with nothing written;
    ``INSTALLED`` is set only after the whole invocation's promotion commits.
    ``overlay_identity`` names the exact effective input state (source commit
    plus the sorted overlay entries) this generator's two runs read.
    """

    generator: str
    identity: str
    status: str = "REFUSED"
    runs: list[int] = field(default_factory=list)
    deterministic: bool | None = None
    differences: list[str] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    blocker: str = ""
    overlay_identity: str = ""
    produced: dict[str, bytes] = field(default_factory=dict, repr=False)


def reemit_generator(
    generator: Generator,
    commit: str,
    *,
    snapshot_base: Path,
    staging_base: Path,
    repo: Path,
    timeout: int,
    overlays: dict[str, bytes],
) -> ReemitRow:
    """Run one producer in two independent snapshots; prepare only if stable.

    Each run materialises its own worktree from ``commit``, receives the same
    overlay bytes while the tree is writable, is made read-only, and is removed
    before the other run's worktree is created.  Nothing one run leaves in its
    snapshot or environment can be read by the next.  No working-tree write
    happens here: the deterministic bytes are classified against the tree and
    kept on the row for the invocation's single promotion.
    """
    row = ReemitRow(generator.id, commit)
    row.overlay_identity = _overlay_identity(commit, overlays)
    script = _producer_script(generator.write)
    if script is None or not _object_exists(commit, script, repo):
        row.blocker = f"producer {script} is absent at {commit[:9]}"
        return row
    run_dirs = [staging_base / generator.id / f"run{index}" for index in (1, 2)]
    trees: list[dict[str, bytes]] = []
    for index, out_dir in enumerate(run_dirs):
        out_dir.mkdir(parents=True, exist_ok=True)
        name = f"reemit-{commit[:9]}-{generator.id}-run{index + 1}"
        environment_root = Path(
            tempfile.mkdtemp(prefix=f"openssl-rs-reemit-{generator.id}-env-")
        )
        snapshot: Path | None = None
        try:
            snapshot = snapshot_create(
                commit, snapshot_base, name, repo, read_only=False
            )
            print(
                f"freeze_all: reemit snapshot {snapshot} at {commit} "
                f"(run{index + 1}, inputs {row.overlay_identity[:12]})"
            )
            _apply_overlays(snapshot, overlays)
            _make_read_only(snapshot)
            _verify_write_denied(snapshot)
            environment = _producer_environment(environment_root / "home")
            prefix = read_only_prefix(snapshot, environment, timeout)
            argv = _reemit_argv(generator, commit, snapshot, out_dir, repo)
            print(
                f"freeze_all: reemit {generator.id} run{index + 1}: "
                + " ".join(argv),
                flush=True,
            )
            code, output = _run_in_snapshot(
                argv, snapshot, timeout, environment=environment, prefix=prefix
            )
        finally:
            shutil.rmtree(environment_root, ignore_errors=True)
            if snapshot is not None:
                snapshot_remove(snapshot, repo)
                if snapshot.exists():
                    raise SystemExit(
                        f"freeze_all: reemit: snapshot {snapshot} survived removal"
                    )
        row.runs.append(code)
        if code != 0:
            row.status = "FAILED"
            row.blocker = f"run{index + 1} exited {code}: {output}"
            return row
        trees.append(_tree_bytes(out_dir))
    if not trees[0]:
        row.status = "FAILED"
        row.blocker = "producer wrote no files"
        return row
    equal, differences = compare_trees(trees[0], trees[1])
    row.deterministic = equal
    row.differences = differences
    if not equal:
        row.status = "NONDETERMINISTIC"
        return row
    row.produced = trees[0]
    row.files = _plan_outputs(generator, row.produced, repo)
    row.status = "PREPARED"
    return row


def _print_reemit(row: ReemitRow) -> None:
    print(
        f"  {row.generator:<7} identity={row.identity[:9]:<10} {row.status}"
        + (f" runs={row.runs}" if row.runs else "")
        + (f" deterministic={row.deterministic}"
           if row.deterministic is not None else "")
        + (f" inputs={row.overlay_identity[:12]}"
           if row.overlay_identity else "")
    )
    for name, status in sorted(row.files.items()):
        print(f"      {status:<9} {name}")
    for difference in row.differences[:10]:
        print(f"      {difference}")
    if len(row.differences) > 10:
        print(f"      ... {len(row.differences) - 10} more difference(s)")
    if row.blocker:
        print(f"      blocker: {row.blocker}")


def _reemit(
    selected: list[str],
    commit: str,
    *,
    repo: Path,
    snapshot_base: Path,
    timeout: int,
) -> int:
    """Prepare every selected generator, then publish all of them or none."""
    by_id = {generator.id: generator for generator in GENERATORS}
    staging = Path(tempfile.mkdtemp(prefix="openssl-rs-reemit-"))
    rows: list[ReemitRow] = []
    overlays: dict[str, bytes] = {}
    transaction_failed = False
    try:
        for generator_id in selected:
            generator = by_id[generator_id]
            refusal = _overlay_dependency_refusal(
                generator, by_id, set(selected), overlays, repo
            )
            if refusal is not None:
                raise SystemExit(refusal)
            row = reemit_generator(
                generator,
                commit,
                snapshot_base=snapshot_base,
                staging_base=staging,
                repo=repo,
                timeout=timeout,
                overlays=dict(overlays),
            )
            rows.append(row)
            if row.status != "PREPARED":
                break
            # The next generator's snapshots receive these bytes (not the
            # working tree), and every consumer in this invocation sees the
            # same overlay identity for them.
            target = _output_directory(generator, repo)
            for name, data in sorted(row.produced.items()):
                relative = (target / name).relative_to(repo).as_posix()
                overlays[relative] = data
        completed = {row.generator for row in rows if row.status == "PREPARED"}
        for generator_id in selected:
            if generator_id not in completed and all(
                row.generator != generator_id for row in rows
            ):
                rows.append(
                    ReemitRow(
                        generator_id,
                        commit,
                        "REFUSED",
                        blocker="not run: an earlier generator in this invocation "
                        "did not prepare",
                        overlay_identity=_overlay_identity(commit, overlays),
                    )
                )
        overlay_identity = _overlay_identity(commit, overlays)
        print(
            f"freeze_all: reemit overlay identity {overlay_identity} "
            f"entries={len(overlays)}"
        )
        if len(rows) == len(selected) and all(
            row.status == "PREPARED" for row in rows
        ):
            # Nothing has been written to the working tree yet; the whole
            # invocation succeeds or is rolled back together.  The closure is
            # digest-bound before promotion so a refusal still installs nothing.
            closure = _dependency_closure(selected, commit, repo, overlays)
            _print_closure(closure)
            try:
                _promote_prepared(
                    rows,
                    repo=repo,
                    identity=commit,
                    overlay=overlays,
                    overlay_identity=overlay_identity,
                    closure=closure,
                )
            except _TransactionError as error:
                transaction_failed = True
                print(f"freeze_all: reemit: {error}", file=sys.stderr)
            else:
                for row in rows:
                    row.status = "INSTALLED"
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        if snapshot_base.is_dir():
            leftovers = sorted(
                path
                for path in snapshot_base.iterdir()
                if path.is_dir() and path.name.startswith("reemit-")
            )
            for leftover in leftovers:
                snapshot_remove(leftover, repo)
            if leftovers:
                raise SystemExit(
                    "freeze_all: reemit: snapshot(s) survived removal: "
                    + ", ".join(str(path) for path in leftovers)
                )

    print("freeze_all: re-emission matrix (independent read-only snapshots):")
    for row in rows:
        _print_reemit(row)

    if transaction_failed:
        return 1
    if any(row.status in ("FAILED", "NONDETERMINISTIC") for row in rows):
        return 1
    if any(row.status == "REFUSED" for row in rows):
        return 2
    return 0


def _reemit_main(arguments: argparse.Namespace) -> int:
    """Entry point for ``--reemit``; returns the documented exit status."""
    if arguments.identity is None:
        print("freeze_all: --reemit requires --identity <commit>", file=sys.stderr)
        return 2
    repo = Path(arguments.repo).resolve() if arguments.repo else REPO_ROOT
    try:
        _recover_incomplete_transactions(repo)
    except (_TransactionError, OSError) as error:
        print(f"freeze_all: --reemit: {error}", file=sys.stderr)
        return 2
    try:
        selected = _reemit_selection(
            arguments.only, release_candidate=arguments.release_candidate
        )
    except SystemExit as error:
        print(str(error), file=sys.stderr)
        return 2
    if not selected:
        # A request naming only freeze-time records (the development default
        # filters A16/A11) is a no-op, not a failure: nothing was written.
        print(
            "freeze_all: --reemit: freeze-time records skipped; pass "
            "--release-candidate to re-emit "
            + "/".join(freeze_time_generators())
        )
        return 0
    commit, reason = _resolve_identity(arguments.identity, repo)
    if commit is None:
        print(f"freeze_all: --reemit: {reason}", file=sys.stderr)
        return 2
    ancestor = _git_in(repo, "merge-base", "--is-ancestor", commit, "HEAD")
    if ancestor.returncode != 0:
        detail = "not an ancestor of HEAD" if ancestor.returncode == 1 else (
            ancestor.stderr.strip() or f"git merge-base exited {ancestor.returncode}"
        )
        print(
            f"freeze_all: --reemit: identity {commit[:9]} is {detail}; the snapshot "
            f"must be on the line the working tree descends from",
            file=sys.stderr,
        )
        return 2

    by_id = {generator.id: generator for generator in GENERATORS}
    allowed = tuple(
        dict.fromkeys(
            path
            for generator_id in selected
            for path in _declared_output_paths(by_id[generator_id])
        )
    )
    try:
        paths = _status_paths(repo)
    except _git_status.GitStatusError as error:
        print(
            f"freeze_all: --reemit: git status failed: {error}",
            file=sys.stderr,
        )
        return 2
    dirty = [
        path
        for path in paths
        if not any(_is_under(path, prefix) for prefix in allowed)
    ]
    if dirty:
        print(
            "freeze_all: --reemit: REFUSED: the tracked working tree is dirty "
            "outside the generators' declared output paths:",
            file=sys.stderr,
        )
        for path in dirty:
            print(f"  dirty: {path}", file=sys.stderr)
        print(
            "freeze_all: --reemit: allowed output paths: "
            + (", ".join(allowed) if allowed else "<none>"),
            file=sys.stderr,
        )
        return 2

    try:
        _reemit_preconditions(selected, commit, repo)
        _closure_preconditions(selected, commit, repo)
    except SystemExit as error:
        print(str(error), file=sys.stderr)
        return 2

    if arguments.dry_run:
        print(
            f"freeze_all: --reemit dry-run: identity {commit} is an ancestor of "
            f"HEAD; the tracked tree is clean outside {', '.join(allowed)}"
        )
        for generator_id in selected:
            print(f"  reemit {generator_id}: " + " ".join(by_id[generator_id].write or ()))
        return 0

    snapshot_base = (
        Path(arguments.snapshot_base)
        if arguments.snapshot_base is not None
        else Path(tempfile.mkdtemp(prefix="openssl-rs-reemit-snap-"))
    )
    try:
        return _reemit(
            selected,
            commit,
            repo=repo,
            snapshot_base=snapshot_base,
            timeout=arguments.timeout,
        )
    except SystemExit as error:
        print(str(error), file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--commit", default=None, help="the identity every record is bound to")
    parser.add_argument("--dry-run", action="store_true",
                        help="list the order, pinned identities and commands without running them")
    parser.add_argument(
        "--reproduce",
        action="store_true",
        help=(
            "reproduce each pinned generator from a read-only snapshot of its own "
            "identity, twice into separate output directories; never writes the "
            "working tree"
        ),
    )
    parser.add_argument(
        "--reemit",
        action="store_true",
        help=(
            "re-emit selected generators from a read-only snapshot of --identity "
            "into the working tree, twice into separate output directories, and "
            "install only deterministic output; refuses an unverified identity or "
            "a tracked tree dirty outside the declared output paths"
        ),
    )
    parser.add_argument(
        "--identity",
        default=None,
        help="the commit --reemit executes from (must resolve and be an ancestor of HEAD)",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="repository --reemit reads and installs into (default: this repository)",
    )
    parser.add_argument(
        "--snapshot-base",
        default=None,
        help="directory for read-only snapshot worktrees (default: a fresh temp dir, not the tree)",
    )
    parser.add_argument(
        "--output-base",
        default=None,
        help="directory for writable reproduction outputs (default: a fresh temp dir)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=1800,
        help="per-run wall-clock bound in seconds for --reproduce (default 1800)",
    )
    parser.add_argument(
        "--only",
        default=None,
        help="comma-separated generator ids to reproduce (default: every pinned generator)",
    )
    parser.add_argument(
        "--release-candidate",
        action="store_true",
        help=(
            "also re-emit the freeze-time records declared in "
            "pin_manifest.json (A16, A11); between releases they may stay "
            "FREEZE_TIME, and only release admission requires them CURRENT"
        ),
    )
    parser.add_argument(
        "--keep-snapshots",
        action="store_true",
        help="leave read-only snapshots in place (default: remove each after measurement)",
    )
    parser.add_argument(
        "--matrix-out",
        default=None,
        help="write the reproduction matrix as JSON to this path",
    )
    parser.add_argument(
        "--allow-rebase",
        action="store_true",
        help=(
            "permit a write pass whose base-commit rebase is recorded as a change "
            "of identity for review before any record is rewritten"
        ),
    )
    arguments = parser.parse_args(argv)

    _check_order()

    if arguments.reemit:
        if arguments.reproduce:
            print("freeze_all: --reemit and --reproduce are mutually exclusive",
                  file=sys.stderr)
            return 2
        if arguments.commit is not None:
            print("freeze_all: --reemit takes its identity from --identity, not --commit",
                  file=sys.stderr)
            return 2
        return _reemit_main(arguments)

    if arguments.identity is not None or arguments.repo is not None:
        print("freeze_all: --identity/--repo are only valid with --reemit",
              file=sys.stderr)
        return 2

    if arguments.reproduce:
        rows = _pin_rows()
        _print_pins(arguments.commit or "<per-generator>", rows)
        snapshot_base = (
            Path(arguments.snapshot_base)
            if arguments.snapshot_base is not None
            else Path(tempfile.mkdtemp(prefix="openssl-rs-freeze-snap-"))
        )
        output_base = (
            Path(arguments.output_base)
            if arguments.output_base is not None
            else Path(tempfile.mkdtemp(prefix="openssl-rs-freeze-out-"))
        )
        print(
            f"freeze_all: snapshots under {snapshot_base}; outputs under {output_base}"
        )
        only = (
            {item.strip() for item in arguments.only.split(",") if item.strip()}
            if arguments.only is not None
            else None
        )
        return _reproduce(
            rows,
            snapshot_base=snapshot_base,
            output_base=output_base,
            timeout=arguments.timeout,
            only=only,
            keep_snapshots=arguments.keep_snapshots,
            matrix_out=Path(arguments.matrix_out) if arguments.matrix_out else None,
        )

    if arguments.commit is None:
        if not arguments.dry_run:
            print("freeze_all: --commit is required for a write pass", file=sys.stderr)
            return 2
        _print_plan(None, _pin_rows())
        print(
            "freeze_all: dry-run without --commit: each generator is rendered at "
            "its own pinned identity; --commit is only required for a write pass"
        )
        return 0

    resolved = _git("rev-parse", "--verify", "--quiet", f"{arguments.commit}^{{commit}}")
    if resolved.returncode != 0 or not resolved.stdout.strip():
        print(f"freeze_all: cannot resolve commit {arguments.commit}", file=sys.stderr)
        return 2
    commit = resolved.stdout.strip()

    rows = _pin_rows()
    mismatched = any(row.status == "MISMATCH" for row in rows)
    identities = {row.generator.id: row.effective for row in rows}
    withheld = {row.generator.id for row in rows if row.status == "WITHHELD"}
    pre_work = {row.generator.id for row in rows if row.status == "PRE_WORK_MARKER"}

    if arguments.dry_run:
        _print_plan(commit, rows)
        _print_pins(commit, rows)
        if mismatched and arguments.allow_rebase:
            _print_rebase(rows, commit)
            print(
                "freeze_all: dry-run: a write pass with --allow-rebase would record "
                "the rebase before rewriting any record"
            )
        return 0

    # The identity pre-flight runs *before* the dirty-tree check and before the
    # first write: a disagreement must refuse, not damage a record.
    if mismatched and not arguments.allow_rebase:
        return _identity_refusal(rows, commit)

    try:
        dirty_status = _status_paths(REPO_ROOT)
    except _git_status.GitStatusError as error:
        print(f"freeze_all: git status failed: {error}", file=sys.stderr)
        return 2
    if dirty_status:
        print(
            "freeze_all: working tree is dirty; --freeze-population binds the "
            "commit's blobs while the producers read the working tree",
            file=sys.stderr,
        )
        return 2

    _print_plan(commit, rows)
    _print_pins(commit, rows)
    if mismatched:
        _print_rebase(rows, commit)
        _record_rebase(rows, commit)

    for generator in GENERATORS:
        if generator.classification == DECISION:
            print(
                f"freeze_all: SKIP {generator.id}: DECISION {generator.decision} "
                f"({generator.note})"
            )
            continue
        if generator.write is None:
            continue
        if generator.id in pre_work:
            print(
                f"freeze_all: WITHHOLD {generator.id}: declared base is a pre-work "
                f"marker (NO_OBSERVATION; see forensics/PRE-WORK-MARKERS.md)"
            )
            continue
        identity = identities.get(generator.id)
        if identity is None:
            print(
                f"freeze_all: WITHHOLD {generator.id}: no pinned identity; the run "
                f"commit is not substituted (recorded decision)"
            )
            continue
        code = _run(generator.id, generator.write, identity)
        if code != 0:
            print(f"freeze_all: stopped at {generator.id}; no later record was written",
                  file=sys.stderr)
            return 1

    no_verify: list[str] = []
    for generator in GENERATORS:
        if generator.classification == DECISION or generator.write is None:
            continue
        if generator.id in pre_work:
            continue
        identity = identities.get(generator.id)
        if identity is None:
            continue
        if generator.verify is None:
            no_verify.append(generator.id)
            continue
        code = _run(f"{generator.id} verify", generator.verify, identity)
        if code != 0:
            print(f"freeze_all: verification failed: {generator.id}", file=sys.stderr)
            return 1

    print("freeze_all: write pass complete")
    if withheld:
        print(
            "freeze_all: withheld (no pinned identity): "
            + ", ".join(sorted(withheld))
        )
    if no_verify:
        print("freeze_all: no producer verification mode: " + ", ".join(no_verify))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
