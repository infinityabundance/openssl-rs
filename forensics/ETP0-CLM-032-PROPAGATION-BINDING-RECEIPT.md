# ETP0-CLM-032 root cause B — propagation identity-binding repair

**Status:** bounded instrument repair, test-first. **No commit, no push, no
branch change, no evidence record written.** The live A19 producer was *not*
run in write mode. Diff is confined to the live tool `corrections.py`, its test
module, and this receipt. Python/git only; no Rust build, no Docker, no full
unittest discovery (AGENTS.md §24.3, named modules only). `docker/` untouched.

This repairs the independent, pre-existing **root cause B** diagnosed in
`forensics/ETP0-CLM-032-PIN-DIAGNOSIS.md` §D: the false-positive dependent
`evidence/build-window-2026-12-02/mldsa-rng-cleanup.md`, which would otherwise
contaminate A19's re-emitted `PROPAGATION.json`. It is separate from the
ETP0-CLM-032 pin correction (root cause A).

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD | `54e1240d50fd7e1aafbdfd7f66ffd9471d9ed939` (`54e1240d5`) |
| work tree | 2 modified files + this new receipt; no `evidence/**` change |
| Python | `/usr/bin/python3` (3.14.10); no `~/.cargo/bin/python3` memguard wrapper observed — recorded, not assumed |
| memory | `free -g` → 62 total, 14 used, **48 GiB available**; Python/git workload only, no build cap required |
| scratch | `tempfile.TemporaryDirectory()` inside the tests; nothing under `evidence/` was written |

---

## A. Reproduction (before the fix)

Exact command, at HEAD `54e1240d5` with the tree still unmodified:

```sh
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json
```

Observed (`rc=1`):

```
propagate: code=CR_REFUSED_INVALIDATION_NOT_PROPAGATED dependents=15 \
  evidence/build-window-2026-12-02/mldsa-rng-cleanup.md cites \
  ['3546517c184012f7d5c5cdbd1caaf1f0daaefa62150554222384209510345bc9'] and is VALID
```

The named test reproduced it too:

```sh
python3 -m unittest forensics.tools.tests.test_corrections
# Ran 51 tests ... FAILED (failures=2)
#   CommandLine.test_propagate_exits_zero_and_prints_the_code        <- this defect
#   Determinism.test_two_runs_are_byte_identical_and_match_committed <- transitional (A19-E22)
```

## B. Root cause — the matcher is a raw substring scan of a *value literal*

`corrections.py` derives dependents from `oldValue.citation` as if every
citation were an identity. The responsible original lines:

```python
# derive_dependents, before this change (lines 1212-1221)
        tokens: dict[str, str] = {}
        for event in log["events"]:
            ...
            citation = old.get("citation")
            if isinstance(citation, str) and citation:
                tokens.setdefault(citation, old["digest"])
```

```python
# _citation_lines, before this change (lines 1172-1181)
def _citation_lines(text: str, token: str, limit: int = 8) -> list[dict[str, Any]]:
    lines = text.splitlines()
    found: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        position = line.find(token)
        if position < 0:
            continue
```

```python
# derive_dependents scan loop, before this change (lines 1234-1239)
        for token, digest in tokens.items():
            found = _citation_lines(text, token)
            if not found:
                continue
            if digest not in cites:
                cites.append(digest)
```

So the answer to the question posed is precise:

* **raw scalar, not identity:** the token is literally `oldValue.citation`;
  `A19-E02.oldValue.citation == "0xA5"` and `A19-E02.oldValue.digest ==
  3546517c…`. The token map becomes `"0xA5" -> 3546517c…`.
* **no artifact/event identity required:** any file whose bytes contain the
  three characters `0xA5` is declared to cite the superseded value. No event id,
  subject, record path or digest is required.
* **not a regex over prose:** `_citation_lines` uses `line.find(token)`, a plain
  substring search. (There was no regex in the matcher before this change; the
  fix adds one only to classify whether a token is itself a digest.)

`evidence/build-window-2026-12-02/mldsa-rng-cleanup.md:35` uses `0xA5` as the
byte value an RNG failure callback writes into the caller's buffer — an
unrelated incidental literal. The file names no A19 event, no
`A4/L3-md32-update` subject, no `evidence/a4/INSTANCES.json` record and no
`3546517c…` digest. It is therefore not a dependent at all; the old scan
invented the dependency from a coincidental three-character substring.

## C. The fix — bind a value literal to an event/artifact identity

A **digest** is (practically) unique and remains an identity token: any file
containing it cites the superseded record. A short **value literal** is not
unique, so it now counts only when the same file also names the event or the
artifact that carries the value. New code (`corrections.py`, helpers added
immediately before `derive_dependents`, and the token-scan guard):

```python
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def _is_digest_token(token: str) -> bool:
    return _DIGEST_RE.fullmatch(token) is not None


def _event_identity_references(event: Mapping[str, Any]) -> set[str]:
    """The references that bind a short value literal to this event."""
    references: set[str] = {event["eventId"]}
    previous = (event.get("supersedes") or {}).get("previousEventId")
    if isinstance(previous, str) and previous:
        references.add(previous)
    subject = event.get("subject")
    if isinstance(subject, str) and subject:
        references.add(subject)
        leading = subject.split("/", 1)[0]
        if "-" in leading:               # HAZ-15, ETP0-CLM-004, gate-reliability
            references.add(leading)
    for tag in ("oldValue", "newValue"):
        record = (event.get(tag) or {}).get("record") or {}
        path = record.get("path")
        if isinstance(path, str) and path:
            references.add(path)
            references.add(path.rsplit("/", 1)[-1])
    return references
```

```python
        citation = old.get("citation")
        if isinstance(citation, str) and citation and citation not in tokens:
            tokens[citation] = old["digest"]
            if not _is_digest_token(citation):
                value_references[citation] = _event_identity_references(event)
...
        for token, digest in tokens.items():
            found = _citation_lines(text, token)
            if not found:
                continue
            references = value_references.get(token)
            if references is not None and not any(
                reference and reference in text for reference in references
            ):
                # incidental repetition, not a citation of the record
                continue
            if digest not in cites:
                cites.append(digest)
```

The identity references accepted are: the correcting event id, its predecessor
event id, the full subject, an identifier-like leading subject segment (one
containing `-`, e.g. `HAZ-15`), and the old/new record paths (full and
basename). These are exactly event/artifact identity references, not value
equality. Detection is **not** broadened to "ignore `0xA5`": the same literal is
still a citation in `evidence/a4/RECEIPT.md`, `docs/ETP-TODO.md` and
`docs/LOCATION-FIDELITY.md`, all of which name `evidence/a4/INSTANCES.json`.
The fix only *filters* (it never adds a token), so it cannot create a new
refusal.

Result after the fix:

```sh
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json
# propagate: code=CR_OK dependents=14 invalidated=14 valid=0 supersededDigests=15
# rc=0
```

The 14 retained dependents are byte-for-byte the committed set; the mldsa
document is absent. (`supersededDigests=15` counts the distinct superseded
digests, not dependents.)

## D. Negative controls (mandatory)

New test class `forensics.tools.tests.test_corrections.IdentityBinding` (7
tests, all `OK`). It reads the citation, superseded digest and identity from the
log rather than restating them, so the test module cannot itself become a
dependent of the value it exercises.

| control | assertion |
|---|---|
| `test_the_literal_without_an_identity_is_incidental` | a file with the value literal and no identity produces **no** dependent |
| `test_the_literal_with_the_event_identity_is_a_dependency` | literal + event id produces one dependent citing the superseded digest, declared `VALID` |
| `test_the_literal_with_the_artifact_identity_is_a_dependency` | literal + record path (`evidence/a4/INSTANCES.json`) produces one dependent |
| `test_a_dependency_left_valid_is_still_refused` | **canary of the genuine defect class**: literal + event identity, no marker → `CR_REFUSED_INVALIDATION_NOT_PROPAGATED` |
| `test_a_dependency_with_a_marker_still_propagates` | literal + identity + marker (`old value` / `superseded`) → `INVALIDATED`, `CR_OK` |
| `test_an_identity_without_the_literal_is_not_a_dependency` | identity alone does not create a dependency (no over-broadening) |
| `test_the_mldsa_record_is_not_a_dependency` | the real mldsa path is absent from `derive_dependents` and the report is `CR_OK` with `codes=[]` |

The digest-level canaries already in the corpus remain and pass unchanged:
`Refusals.test_invalidation_not_propagated`,
`Chain.test_retraction_with_a_dependent_left_valid_is_refused`,
`Refusals.test_spurious_invalidation`, and
`Chain.test_retraction_propagates_to_a_dependent`.

## E. Test counts (actual output, named modules only)

| module | before | after |
|---|---|---|
| `forensics.tools.tests.test_corrections` | **51 ran, 2 failed** | **58 ran, 1 failed** |
| `forensics.tools.tests.test_corrections.IdentityBinding` (new) | — | **7 ran, OK** |
| `forensics.tools.tests.test_a19_identity` | — | **9 ran, OK** |
| `forensics.tools.tests.test_a19_pin` | — | **5 ran, OK** |
| `forensics.tools.tests.test_etp_claims` | — | **95 ran, OK** |

The single remaining `test_corrections` failure is **transitional and
explicitly not green**:

```
FAIL: Determinism.test_two_runs_are_byte_identical_and_match_committed
AssertionError: ... "f03d038a1605718a0615409aa8117f3a96091cd3c..." !=
                   "bac28d0afabc4ed35bb1c10eacc145df6331f799b..." : EVENTS.json
```

It is the A19-E22 `bac28d0a… → f03d038a…` byte-determinism drift that only the
A19 re-emission task can close. It is **not** caused by this repair; the
propagate failure that shared the module is gone.

## F. Residual risk and deferred follow-ups

* **Repo-wide residual scan.** In the scanned population
  (`evidence/`, `docs/`, `forensics/tools/`, `courts/`), the four value-literal
  tokens occur as follows:
  - `0xA5`: identity present in `evidence/a4/RECEIPT.md`, `docs/ETP-TODO.md`,
    `docs/LOCATION-FIDELITY.md` (all name `INSTANCES.json`); *incidental only*
    in the mldsa document. This is the only incidental occurrence.
  - `99.6%`: `docs/ETP-TODO.md`, `evidence/haz-15/REENTRANCY-AND-LENGTH.md`
    (both name `HAZ-15`).
  - `MemAvailable 10 GiB`: `evidence/gate-reliability/RECEIPT.md` (names
    `verify.py`/`gate-reliability`).
  - `SHA-256(decrypted block)`: eight files, all naming `HAZ-15` or
    `evidence/haz-15/KDK-CORRECTION.md`.
  No other incidental literal was found in the current tree. A future document
  that quotes only a short value literal and never names the event or artifact
  will not be found — that is the intended identity-keyed contract, and it is
  already stated as a non-claim in `docs/CORRECTIONS.md` §12.
* **Documentation is now slightly incomplete.** `docs/CORRECTIONS.md` §5 and
  §12 and the A19 producer's `method.dependentDerivation` prose still describe
  the old "digest and citation" scan. They were left untouched to keep this
  diff within the task's stated bound; they should be updated at A19
  re-emission (or a separate docs change).
* **Frozen copy.** `evidence/a24/PACKAGE/forensics/tools/corrections.py` is the
  A24 package snapshot (a tracked evidence artefact), not the live instrument.
  It was not modified; the A19 producer imports the live tool.
* **The receipt itself** lives under `forensics/`, which is outside the scanned
  roots, so its quotations cannot become dependents.
* **Transitional:** `Determinism` stays red until A19 is re-emitted. No green
  result is claimed for it.

## Files changed

```
 M forensics/tools/corrections.py              (identity binding + helpers)
 M forensics/tools/tests/test_corrections.py   (IdentityBinding, 7 controls)
?? forensics/ETP0-CLM-032-PROPAGATION-BINDING-RECEIPT.md   (this record)
```

## Commands run (selection)

```sh
free -g
python3 --version; command -v python3
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json   # before: rc=1
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json   # after:  rc=0
python3 -m py_compile forensics/tools/corrections.py
python3 -m unittest forensics.tools.tests.test_corrections
python3 -m unittest forensics.tools.tests.test_corrections.IdentityBinding
python3 -m unittest forensics.tools.tests.test_a19_identity
python3 -m unittest forensics.tools.tests.test_a19_pin
python3 -m unittest forensics.tools.tests.test_etp_claims
python3 (read-only residual scan of the four value-literal tokens)
```

## NOT_RUN

- A19/A20/A21/A16/A11 re-emission; the A19 producer's **write mode**
  (`--out evidence/a19`) was not run. Only its existing `--out <temp>` determinism
  invocations inside `test_corrections.Determinism` executed.
- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- Any write under `evidence/`.
- Rust build/`fmt`/`clippy`/`cargo test` — no Rust source changed.
- `docker/` — out of scope.
