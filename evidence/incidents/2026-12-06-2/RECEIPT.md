# Memory incident — 2026-12-06-2

Classification: AGENTS.md §24.1 — an OOM kill of a process during a heavy
command. This is the third such incident in the campaign and the second in
this session.

## What happened

Three downstream verification suites were run back to back at HEAD
`f2b818834`/`930657419`:

- Phase-2 courts (`phase2_courts.py`) — PASS 11/11
- curl hybrid court (`hybrid_probe.sh`) — PASS, `failures=0`
- OpenSSH court (`probe.sh`) — first `NOT_RUN` (missing rebound prefix), then
  a full rebuild of OpenSSH via `courts/phase17/downstream/openssh/build.sh`
  (tar.gz fetch, sha256 verify, configure, make) and PASS (31/31, 16/16)

Every dispatch reported `free -g` `available = 20 GiB` and the derived cap
`min(4g, available-8g) = 4g`. The build then exhausted host memory.

## Why the protection did not hold

The arithmetic was performed as the standard specifies and still failed, which
means the *input threshold* was wrong, not the arithmetic.

The campaign has a measured figure for the editor itself: **19.8 GiB resident
plus 37.2 GiB of swap** before `MemoryMax=20G`/`MemorySwapMax=8G` were made
persistent (`evidence/incidents/2026-12-05-2/RECEIPT.md`). So `available = 20
GiB` does **not** mean 20 GiB of headroom: it means the editor is already
holding nearly all of what has not been reserved, and the reclaim path is the
one that was just exhausted.

A second error compounded it: each of the three dispatches used the same
20 GiB reading as if it were independent. They were sequential, but each one's
workload (court run, then a full OpenSSH fetch-and-build) sits on top of the
previous one's page cache. Reporting `available` per command is necessary but
not sufficient; the admission decision has to account for what the *previous*
heavy command left resident.

## Corrective rule (binding on every dispatch from now)

1. **Build admission floor.** Any command that compiles, links, tests, or runs
   a consumer build requires `available >= cap + 24 GiB`, with cap =
   `min(4g, available - 8g)`. With cap 4g that is `available >= 28 GiB`. The
   previous instruction's floor of 20 GiB is withdrawn: it was chosen against
   the wrong mental model of what `available` reports.
2. **No threshold arithmetic on a thin reading.** If `available` is within
   4 GiB of the floor, the command does not run; report it and do the
   non-building work instead.
3. **Cache-aware sequencing.** After any heavy command, re-measure before the
   next one. Do not carry a reading forward across a build, a court, or a
   consumer build.
4. **One heavy command per dispatch** where the command is a build. Court runs
   and builds do not share a dispatch.
5. A refusal costs one dispatch. An OOM costs the session.

## What was lost

The editor session. The verification results themselves are preserved: the
downstream receipt at `evidence/downstream/2026-12-06/RECEIPT.md` was written
before the incident, and the earlier batches were committed and pushed as they
landed.

## Reduced units that replace further heavy work

Until `available` is measured at or above the new floor, dispatch only work that
does not compile:

- source and tooling analysis;
- Python-only forensics tools (`docs_consistency.py`,
  `abi_signature_manifest.py`, `split_owner_deps.py`,
  `internal_export_check.py`, `generated_obj_table_check.py`);
- evidence and ledger records.

A Python tool that shells out to `cargo` or `readelf` on a built artefact is
**not** in this class and must carry the build admission floor.

## Claim discipline

Per §24.7 nothing here is `PASS`. The three downstream results above were
observed and are recorded as observed, but no further heavy verification is
claimed until the new floor is measured and met.
