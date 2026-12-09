# Dirty-tree NUL parsing — EVMECH-05 / MEM-39 (2026-12-08)

**Source identity:** branch `staging`, HEAD `3e7099b36` (no commit made; subagent
does not commit or push). Python/git only; no Rust build was run.

## Defect
`git status --porcelain -z` was split on NUL and every field sliced with
`text[3:]`, as if each field repeated the `XY ` prefix. Rename/copy entries are
two fields: `XY <destination>\0<source>\0`; slicing the second truncates the
source (or drops short sources), so a refusal could miss the renamed-from path.
`freeze_all.py`'s non-NUL parser also unquoted with `strip('"')` and reported
only the destination. Whitespace/newline/unicode names were unsafe.

## Corrected parser (`forensics/tools/git_status.py`)
* `status_paths(repo, *options)` runs `git status --porcelain=v1 -z` with an
  argv list (no shell).
* `parse_porcelain_v1_z(data)` consumes one `XY <path>` field; when `X` or `Y`
  is `R`/`C` it consumes the next field as source and returns **both endpoints**
  (destination first, matching git's reversed `-z` order).
* `surrogateescape` decoding preserves spaces/tabs/newlines/non-UTF-8 exactly;
  no quoting/splitting/stripping. Malformed streams raise `GitStatusError`.
* Untracked/ignored policy stays with the caller: `evidence_currency` passes
  `--untracked-files=no`; `freeze_all` keeps git's default.

## Both-endpoint proof
* Parser: `b"R  new name.txt\0old name.txt\0"` -> both paths;
  `b"C  copy.txt\0src.txt\0"` -> both.
* Temp repo: `git mv data.txt renamed.txt` -> `{"data.txt", "renamed.txt"}`.
* Control: the retired `text[3:]` algorithm on the same stream does **not**
  yield `"data.txt"`; the new parser does.
* Freeze driver: `README` -> `README moved` refuses with exactly `dirty:
  README` and `dirty: README moved`.

## Driver integration
* `Repo.dirty_paths`/`Repo.is_clean` call `git_status.status_paths`;
  `ToolError` keeps the `git status ... failed` prefix.
* `freeze_all._status_paths(repo)` delegates to the shared parser and serves
  both `--reemit` (names every dirty path) and the write-pass dirty check.
  Refusal text and exit `2` unchanged; only the path set is corrected.
* Clean/modified trees behave as before.

## Tests (actual)
| module | result |
|---|---|
| `test_evidence_currency` | 27 OK |
| `test_freeze_reemit` | 17 OK |
| `test_freeze_all` | 10 OK |
| `test_freeze_observed_at` | 14 OK |

Added `StatusZParser` (7 cases incl. old-slice control) and `DirtyPaths` (6
temp-repo cases: clean; modified/staged/deleted; untracked configured; rename
both endpoints; spaces/newlines/unicode; copy when git reports `C`), plus one
freeze-driver rename refusal test.

## Residuals
No known hidden obligation. Newline paths stay exact in output by design. The
parser is strict about stream shape; callers must not pass `--branch` (none does).
