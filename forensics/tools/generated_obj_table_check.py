#!/usr/bin/env python3
"""openssl-rs — prove generated sources are reproducible from their generators.

Why this gate exists
--------------------
Several committed sources are machine-generated because they carry authority data
where a wrong value silently changes semantics: `src/nid_leaf.rs` and
`src/runtime/obj_table.rs` (NID constants and OID tables, one generator),
`src/apps/tables.rs` (CLI dispatch/options), `src/compat/layout_generated.rs`
(repr(C) façades), `src/bn/dh_data.rs` (named-group DH constants), and
`src/ml_dsa/tables.rs` / `src/ml_kem/tables.rs` (NTT root tables). A committed
generated file that cannot be regenerated from its generator is a data-integrity
defect, not a formatting nuisance, so each is regenerated to a scratch path under
`target/` and compared byte-for-byte with the committed file.

Per-file method
---------------
* `obj_table`, `nid_leaf`, `apps_tables`, `layout_generated`, `ml_dsa_tables`,
  `ml_kem_tables` run their Python generator with its output path redirected to a
  scratch file. `apps_tables` internally runs the authority's C preprocessor
  (`cc -E`, not a Rust build); `layout_generated` materialises from the committed
  `abi-facades.json`.
* `bn_dh_data` uses the generator's *artefact tier*: `gen_bn_dh`'s authority tier
  compiles and runs a C probe, which this no-build gate must not do. The artefact
  tier re-renders from the committed `bn-dh.json`, verifying every array's length
  and SHA-256 first, so a hand-edited value fails. The authority re-derivation
  remains the court's job and is NOT_RUN here, never passed.

Exit status, fail-closed
------------------------
  0  every covered file is byte-identical to freshly generated output
  1  at least one covered file differs (the first differing line is printed)
  2  NOT_RUN: a generator or its inputs are unavailable (missing authority input,
     import failure, I/O error) and no definite mismatch was found. A refusal,
     never a pass.

`--candidate PATH` compares an alternate file (default: the primary object table);
`--only KEY` restricts the run to one covered file; `--negative-control` perturbs
one byte in a temporary copy of each committed file and asserts the comparison
fires.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPO_ROOT = TOOLS.parents[1]
sys.path.insert(0, str(TOOLS))


class NotRun(Exception):
    """The generator or its inputs are unavailable, so no verdict is possible."""


class Mismatch(Exception):
    """A definite data-integrity mismatch was found while generating."""


@dataclass(frozen=True)
class Spec:
    key: str
    path: str
    module: str
    out_attr: str = ""
    extra_out: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    takes_argv: bool = True
    method: str = "module"  # "module" or "dh_artefact"


SPECS: tuple[Spec, ...] = (
    Spec("obj_table", "src/runtime/obj_table.rs", "gen_nid_table",
         "OUT_PATH", (("NID_LEAF_OUT", "nid_leaf.rs"),), takes_argv=False),
    Spec("nid_leaf", "src/nid_leaf.rs", "gen_nid_table",
         "NID_LEAF_OUT", (("OUT_PATH", "obj_table.rs"),), takes_argv=False),
    Spec("apps_tables", "src/apps/tables.rs", "gen_cli_tables", "OUT"),
    Spec("layout_generated", "src/compat/layout_generated.rs",
         "gen_abi_facades", "OUT_RUST"),
    Spec("bn_dh_data", "src/bn/dh_data.rs", "gen_bn_dh", method="dh_artefact"),
    Spec("ml_dsa_tables", "src/ml_dsa/tables.rs", "gen_ml_dsa_tables", "OUT",
         (("ATLAS", "ml-dsa-atlas.json"),)),
    Spec("ml_kem_tables", "src/ml_kem/tables.rs", "gen_ml_kem_tables", "OUT",
         (("ATLAS", "ml-kem-atlas.json"),)),
)
BY_KEY = {s.key: s for s in SPECS}
PRIMARY = "obj_table"


def _import(spec: Spec):
    try:
        return importlib.import_module(spec.module)
    except Exception as exc:  # noqa: BLE001 - any import failure is NOT_RUN
        raise NotRun(f"cannot import {spec.module}: {exc}") from exc


def _generate_module(spec: Spec) -> bytes:
    mod = _import(spec)
    target = REPO_ROOT / "target"
    target.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f"gencheck-{spec.key}-", dir=target))
    out = scratch / Path(spec.path).name
    previous = {spec.out_attr: getattr(mod, spec.out_attr)}
    setattr(mod, spec.out_attr, out)
    for attr, name in spec.extra_out:
        if hasattr(mod, attr):
            previous[attr] = getattr(mod, attr)
            setattr(mod, attr, scratch / name)
    try:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = mod.main() if not spec.takes_argv else mod.main([])
        if rc != 0:
            raise NotRun(f"{spec.module} returned {rc}")
        if not out.is_file():
            raise NotRun(f"{spec.module} wrote no output to {out.name}")
        return out.read_bytes()
    except SystemExit as exc:  # generators may exit directly
        raise NotRun(f"the generator refused: {exc}") from exc
    except OSError as exc:
        raise NotRun(f"the generator could not run: {exc}") from exc
    finally:
        for attr, value in previous.items():
            setattr(mod, attr, value)
        shutil.rmtree(scratch, ignore_errors=True)


def _generate_dh_artefact(spec: Spec) -> bytes:
    """Re-render `dh_data.rs` from the committed artefact, verifying every hash.

    This mirrors `gen_bn_dh.check_against_artefact` without invoking the
    authority tier (which compiles C). A value edited in the committed Rust fails
    the SHA-256 check; a formatting drift fails the byte comparison downstream.
    """
    mod = _import(spec)
    committed_path = REPO_ROOT / spec.path
    if not committed_path.is_file():
        raise NotRun(f"{spec.path} is missing")
    try:
        doc = json.loads(mod.OUT_JSON.read_text(encoding="utf-8"))
        record = doc["body"]["constants"]
    except Exception as exc:  # noqa: BLE001
        raise NotRun(f"cannot read {mod.OUT_JSON}: {exc}") from exc
    rust = committed_path.read_text(encoding="utf-8")
    values: dict[str, bytes] = {}
    for row in record:
        name = row["symbol"].upper() + "_BYTES"
        m = re.search(
            rf"^pub\(crate\) const {re.escape(name)}: \[u8; (\d+)\]\s*=\s*(.*?);$",
            rust, re.M | re.S)
        if m is None:
            raise Mismatch(f"{spec.path} has no `{name}` array that {mod.OUT_JSON} records")
        declared = int(m.group(1))
        value = bytes(int(b, 16) for b in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(2)))
        if (declared != row["bytes"] or len(value) != row["bytes"]
                or hashlib.sha256(value).hexdigest() != row["sha256"]):
            raise Mismatch(
                f"{name} in {spec.path} does not hash to the value {mod.OUT_JSON} "
                "records; the generated file was edited by hand or the artefact is stale")
        values[row["symbol"]] = value
    return mod.render_rust(doc["authority"], record, values).encode("utf-8")


def generate_bytes(spec: Spec) -> bytes:
    if spec.method == "dh_artefact":
        return _generate_dh_artefact(spec)
    return _generate_module(spec)


def first_difference(generated: bytes, committed: bytes) -> str | None:
    """Describe the first line where two files diverge, or None if equal."""
    if generated == committed:
        return None
    left = generated.splitlines()
    right = committed.splitlines()
    for index in range(min(len(left), len(right))):
        if left[index] != right[index]:
            return (
                f"line {index + 1} differs:\n"
                f"    generated: {left[index][:120]!r}\n"
                f"    committed: {right[index][:120]!r}"
            )
    if len(left) != len(right):
        return f"line count differs: generated {len(left)}, committed {len(right)}"
    return "the files differ only in trailing bytes"


def _perturb(data: bytes) -> bytes:
    """Change one ASCII digit or letter in the second half of the file."""
    midpoint = len(data) // 2
    for index in range(midpoint, len(data)):
        byte = data[index]
        if 0x30 <= byte <= 0x38 or 0x41 <= byte <= 0x59:
            return data[:index] + bytes([byte + 1]) + data[index + 1:]
    return data + b"\n"


def _negative_control(selected: tuple[Spec, ...]) -> int:
    failures = 0
    for spec in selected:
        committed_path = REPO_ROOT / spec.path
        try:
            generated = generate_bytes(spec)
        except NotRun as exc:
            print(f"generated-sources: NOT_RUN: {spec.key}: {exc}")
            failures += 1
            continue
        except Mismatch as exc:
            print(f"generated-sources: negative control FAILED: {spec.key}: {exc}")
            failures += 1
            continue
        if not committed_path.is_file():
            print(f"generated-sources: NOT_RUN: {spec.key}: {committed_path} missing")
            failures += 1
            continue
        perturbed = _perturb(committed_path.read_bytes())
        if perturbed == committed_path.read_bytes():
            print(f"generated-sources: negative control FAILED: {spec.key}: "
                  "could not perturb the committed file")
            failures += 1
            continue
        if first_difference(generated, perturbed) is None:
            print(f"generated-sources: negative control FAILED: {spec.key}: a "
                  "one-byte perturbation was not detected")
            failures += 1
        else:
            print(f"generated-sources: negative control ok: {spec.key}: a one-byte "
                  "perturbation was detected")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidate", type=Path, default=None,
                    help="compare this file instead of the primary committed table")
    ap.add_argument("--only", choices=list(BY_KEY), default=None,
                    help="restrict the run to one covered generated file")
    ap.add_argument("--negative-control", action="store_true",
                    help="perturb one byte in each committed file; the check must fire")
    args = ap.parse_args(argv)

    if args.only:
        selected = (BY_KEY[args.only],)
    elif args.candidate is not None:
        selected = (BY_KEY[PRIMARY],)
    else:
        selected = SPECS

    if args.negative_control:
        return _negative_control(selected)

    mismatches: list[tuple[Spec, str]] = []
    not_run: list[tuple[Spec, str]] = []
    for spec in selected:
        candidate_path = REPO_ROOT / spec.path
        if args.candidate is not None and (args.only == spec.key
                                           or (args.only is None and spec.key == PRIMARY)):
            candidate_path = args.candidate
        if not candidate_path.is_file():
            not_run.append((spec, f"{candidate_path} is missing"))
            continue
        try:
            generated = generate_bytes(spec)
        except NotRun as exc:
            not_run.append((spec, str(exc)))
            continue
        except Mismatch as exc:
            mismatches.append((spec, str(exc)))
            continue
        difference = first_difference(generated, candidate_path.read_bytes())
        if difference is None:
            print(f"generated-sources: ok: {spec.path} is byte-identical to "
                  f"{spec.module}.py output")
        else:
            mismatches.append((spec, difference))

    for spec, detail in mismatches:
        print(f"generated-sources: FAIL: {spec.path} is stale against its generator "
              f"({spec.module}.py): {detail}")
        print("  Regenerate it with its generator; do not hand-edit the file.")
    for spec, detail in not_run:
        print(f"generated-sources: NOT_RUN: {spec.key} ({spec.path}): {detail}")

    if mismatches:
        return 1
    if not_run:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
