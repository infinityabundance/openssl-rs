# Pins as data — manifest-authoritative pin resolution (2026-12-08)
**Source identity.** `/home/user/DEV/openssl-rs`, `staging`, HEAD `1d322cb1a`;
Python/git only, no build; `available` 30 GiB; named tests only.
Change set: `forensics/tools/{freeze_all,pin_resolvability}.py`, `pin_manifest.json`,
`forensics/tools/tests/{test_pin_resolvability,test_freeze_observed_at}.py`, this receipt.

## A. Resolution precedence
1. **Manifest entry present** — supplies the pre-flight pin (`declared`) and the
   rendered/effective identity (`full`); a disagreeing code constant is superseded.
2. **No entry** — the code constant decides as before; the guard reports row drift
   `no manifest entry` and `--strict` refuses.
3. **Manifest missing** — driver falls back to the constants (`{}`); the guard
   refuses (exit 2, `file is absent`) because a release gate has no safe fallback.
4. **Manifest malformed** (not JSON/object, no `identities`, non-object entry, duplicate generator, no identity) — driver refuses; guard exits 2.
Drift now means manifest-internal inconsistency (`declared` not extending `full`,
`full` not 40-hex, object ≠ `full`, no entry); structural extras, JSON output, fetch
targets, modes and pre-flight rows are unchanged.
## B. Advance mechanism (manifest only)
`pin_resolvability.py --advance GENERATOR=<40-hex> [--manifest PATH]` sets
`declared`/`full`, appends the previous identity to `superseded`, and replaces the
file atomically; no repo read, generator run, tool or record edit. It refuses
short/non-hex identity, unknown generator, and missing/malformed manifest before
writing. `pin_manifest.json` is excluded by exact path from the package selection
(`etp6_package.py:103`) and is not an A16/A11 member, so an advance cannot dirty the
package manifest. Observed on a temp copy: `--advance A11=9e5b014ca…` reported
`manifest only; no code edited`; the driver's A11 effective moved while the code
constant stayed `35b57fc7b…` and `superseded` recorded the old identity.

## C. Tests
| module | ran | result |
|---|---|---|
| `test_pin_resolvability` | **25** (was 17; +8) | OK |
| `test_freeze_all` | **10** | OK |
| `test_freeze_observed_at` | **14** | OK |
| `test_freeze_reemit` | **34** | OK |
| extra: `test_freeze_order` / `test_freeze_snapshot` | 12 / 18 | OK |
No `test_pin_manifest*` module exists. New controls: manifest overrides code in
driver and guard; missing manifest falls back / refuses; malformed per policy; an
advance changes the effective identity and pre-flight without editing
`freeze_all.py` (tool bytes compared) or the code constant; strict passes at the
advanced pin; `--advance` writes only the manifest. Real-corpus checks assert
effective = manifest `full` and that the superseded constant stays recorded.
Real: `--strict` → `resolved=10 missing=0 drift=0 manifest_problems=0` rc 0;
`freeze_all --dry-run` rc 0, counts unchanged (match 5, PRE_WORK 5, WITHHELD 8,
SKIP-DECISION 2) and identities unchanged.

## D. Gate and ordering
`docs_consistency.py` **NOT_RUN** (no re-emission/refreeze in scope; expected to fail
until step 2, as this batch edits package-selected tools/tests). No A16/A11
re-emission, no ETP6 refreeze. Order: **commit tools → refreeze
`evidence/etp6/MANIFEST.json` → re-pin t9/t12 → A16 → A11 → gate.** After step 1, no
re-emission edits a package-selected file: an advance edits only `pin_manifest.json`
(excluded) and a re-emission writes evidence records.

## E. Residual
- `--advance` does not rewrite `provenance`/`reproduction` prose; the re-emitting
  author must update it (`superseded` keeps the old identity).
- Not digest-pinned (mutable data): authority is enforced by resolver `--strict` and
  the driver pre-flight; extra entries are caught only by strict mode.
- Tool/evidence identity skew persists until steps 2–5; no green-gate claim.
