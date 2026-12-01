#!/usr/bin/env python3
"""openssl-rs — emit the FRC candidate receipt *from the build that made it*.

Why this exists
---------------
The campaign produced a candidate first and wrote its receipt afterwards, and
twice an artifact was lost or mis-recorded in the interval.  The defect is in
the process, not in any one run: as long as the receipt is a separate,
later, hand-transcribed step, the bytes it names can drift from the bytes that
exist.  This tool removes the step.  It is invoked by
``forensics/tools/frc_canonical_build.sh`` at the end of the canonical build and
computes the receipt's fields from the artifacts *as written*:

* **source identity** — ``git`` commit and tree of the tree that was built;
* **the three input families and their roots** — derived by
  ``build_identity.py`` from cargo's dep-info, the vendored cargo-index and the
  declared packaging inputs (no hand-maintained list);
* **toolchain and configuration** — read from the tools themselves and from the
  wrapper files the build actually used;
* **the artifact digests with sizes** — ``sha256`` of the bytes on disk;
* **the executable-section hashes** — dumped with ``objcopy`` and hashed;
* **the build-id** — read with ``readelf -n``;
* **a reproduction slot** — a named field the second build fills from *its own*
  computed comparison, never from a transcription.

Derivation rule, stated for the record: every digest in the receipt is the
SHA-256 of the file bytes at the path recorded beside it, computed after that
file was written by this build.  Emission never compares against an expected
value; the only expected-value comparison in this tool is ``--reproduce-of``,
which is the reproduction step itself.

Modes
-----
    # 1. after `cargo build`, before the packaging step rewrites the seed
    frc_candidate_receipt.py --capture-inputs \
        --root /work --target-dir TARGET --out-file OUT/logs/build-inputs.json

    # 2. after split/strip, from the artifacts on disk
    frc_candidate_receipt.py --write \
        --root /work --target-dir TARGET --out-dir OUT \
        --inputs OUT/logs/build-inputs.json --config OUT/logs/build-config.json \
        --receipt-dir evidence/frc4

    # 3. from a second identical build; fills the recorded receipt's slot
    frc_candidate_receipt.py --write ... \
        --reproduce-of evidence/frc4/CANDIDATE-<id>.json \
        --reproduce-out evidence/frc4

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

SCHEMA = "openssl-rs.frc-candidate-receipt/v1"
REPRO_SCHEMA = "openssl-rs.frc-reproduction/v1"

UNSTRIPPED = "libcrypto.so.3.unstripped"
DETACHED_DWARF = "libcrypto.so.3.debug"
STRIPPED = "libcrypto.so.3.stripped"
LIBSSL_UNSTRIPPED = "libssl.so.3.unstripped"
LIBSSL_DWARF = "libssl.so.3.debug"
LIBSSL_STRIPPED = "libssl.so.3.stripped"

# The candidate identity is the libcrypto DSO; the libssl DSO is the paired
# second artefact. `_comparable` keeps the libcrypto-only field set so the
# historical 10-check reproduction record keeps its shape; the pair is compared
# separately and recorded alongside it.
CRYPTO_ARTIFACT_ROLES = (
    "archive", "rlib", "unstripped_dso", "detached_dwarf", "stripped_dso",
)
LIBSSL_ARTIFACT_ROLES = (
    "libssl_unstripped_dso", "libssl_detached_dwarf", "libssl_stripped_dso",
)


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} failed: {result.stderr.strip()}")
    return result.stdout


def _git(root: Path) -> dict:
    def out(*args: str) -> str:
        return _run(["git", "-C", str(root), *args]).strip()

    status = out("status", "--porcelain=v1")
    return {
        "commit": out("rev-parse", "HEAD"),
        "tree": out("rev-parse", "HEAD^{tree}"),
        "clean": status == "",
        # Untracked files that are not build inputs (the receipt machinery) are
        # recorded, never hidden; `clean` stays false while they exist.
        "status_porcelain": status.splitlines(),
    }


def _tool_versions() -> dict:
    versions = {}
    for name, argv in (
        ("rustc", ["rustc", "--version"]),
        ("cargo", ["cargo", "--version"]),
        ("cc", ["cc", "--version"]),
        ("ld", ["ld", "--version"]),
    ):
        try:
            versions[name] = _run(argv).splitlines()[0].strip()
        except (OSError, RuntimeError, IndexError):
            versions[name] = None
    return versions


def _capture_inputs(root: Path, target_dir: Path, profile: str) -> dict:
    identity = _load(root / "forensics" / "tools" / "build_identity.py", "build_identity")
    document = identity.derive(root, target_dir, profile)
    document["version"] = identity._version(root)
    return document


def _artifact(root: Path, path: Path) -> dict:
    if not path.is_file():
        raise SystemExit(f"frc-receipt: artifact missing: {path}")
    try:
        relative = str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        relative = str(path)
    return {"path": relative, "sha256": sha256(path), "size": path.stat().st_size}


def _split_invariants(split_strip, unstripped: Path, stripped: Path) -> dict:
    before = split_strip.sections(unstripped)
    after = split_strip.sections(stripped)
    removed = sorted(name for name in before if name not in after)
    added = sorted(name for name in after if name not in before)
    executable = sorted(name for name, meta in before.items() if meta["executable"])
    non_debug_removed = [
        name for name in removed
        if not (name.startswith(".debug") or name.startswith(".zdebug"))
    ]
    return {
        "executable_sections": executable,
        "removed_sections": removed,
        "added_sections": added,
        "non_debug_removed": non_debug_removed,
    }


def _section_digests(split_strip, path: Path, names: list[str]) -> dict:
    import tempfile

    result = {}
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for name in names:
            result[name] = {
                "sha256": split_strip.section_digest(path, name, scratch),
            }
    return result


def _dso_forms(split_strip, root: Path, out_dir: Path, base: str,
               roles: tuple[str, str, str], split_report_path: Path) -> dict:
    """Digest one split/strip form set and verify what stripping removed."""
    unstripped = out_dir / f"{base}.unstripped"
    dwarf = out_dir / f"{base}.debug"
    stripped = out_dir / f"{base}.stripped"
    artifacts = {
        roles[0]: _artifact(root, unstripped),
        roles[1]: _artifact(root, dwarf),
        roles[2]: _artifact(root, stripped),
    }

    ids = {
        "unstripped": split_strip.build_id(unstripped),
        "detached_dwarf": split_strip.build_id(dwarf),
        "stripped": split_strip.build_id(stripped),
    }
    if len(set(ids.values())) != 1 or any(value is None for value in ids.values()):
        raise SystemExit(f"frc-receipt: {base} build-id differs across forms: {ids}")

    invariants = _split_invariants(split_strip, unstripped, stripped)
    executable = invariants["executable_sections"]
    section_digests = _section_digests(split_strip, unstripped, executable)
    stripped_digests = _section_digests(split_strip, stripped, executable)
    executable_sections = {}
    for name in executable:
        same = section_digests[name]["sha256"] == stripped_digests[name]["sha256"]
        executable_sections[name] = {
            "sha256": section_digests[name]["sha256"],
            "stripped_sha256": stripped_digests[name]["sha256"],
            "identical": same,
        }
        if not same:
            raise SystemExit(
                f"frc-receipt: {base} executable section {name} changed under strip")

    if invariants["added_sections"]:
        raise SystemExit(
            f"frc-receipt: {base} strip added sections: {invariants['added_sections']}")
    if invariants["non_debug_removed"]:
        raise SystemExit(
            f"frc-receipt: {base} strip removed non-debug sections: "
            f"{invariants['non_debug_removed']}")

    report = {}
    if split_report_path.is_file():
        report = json.loads(split_report_path.read_text(encoding="utf-8"))

    return {
        "artifacts": artifacts,
        "build_id": ids["stripped"],
        "build_id_forms": ids,
        "executable_sections": executable_sections,
        "split": {
            "verdict": report.get("verdict"),
            "removed_sections": invariants["removed_sections"],
            "added_sections": invariants["added_sections"],
            "non_debug_removed": invariants["non_debug_removed"],
            "retained_section_mismatches": report.get("retained_section_mismatches"),
        },
    }


def build_receipt(root: Path, target_dir: Path, out_dir: Path, inputs: dict,
                  config: dict, profile: str) -> dict:
    split_strip = _load(root / "evidence" / "frc4" / "split_strip.py", "split_strip")

    archive = target_dir / "release" / "libopenssl_rs.a"
    rlib = target_dir / "release" / "libopenssl_rs.rlib"

    crypto = _dso_forms(
        split_strip, root, out_dir, "libcrypto.so.3",
        ("unstripped_dso", "detached_dwarf", "stripped_dso"),
        out_dir / "split-report.json")
    libssl = _dso_forms(
        split_strip, root, out_dir, "libssl.so.3",
        LIBSSL_ARTIFACT_ROLES,
        out_dir / "split-report-libssl.json")

    artifacts = {
        "archive": _artifact(root, archive),
        "rlib": _artifact(root, rlib),
        **crypto["artifacts"],
        **libssl["artifacts"],
    }
    build_id = crypto["build_id"]
    ids = crypto["build_id_forms"]
    executable_sections = crypto["executable_sections"]
    crypto_split = crypto["split"]

    families = [
        {
            "name": family["name"],
            "kind": family["kind"],
            "root": family["root"],
            "input_count": family["input_count"],
            "tree_root": family.get("tree_root"),
        }
        for family in inputs["families"]
    ]

    candidate = artifacts["stripped_dso"]["sha256"]
    short = candidate[:8]

    configuration = {
        "profile": profile,
        "debug": config.get("debug"),
        "incremental": config.get("incremental"),
        "overflow_checks": config.get("overflow_checks"),
        "panic": config.get("panic"),
        "features": config.get("features", []),
        "dependencies": config.get("dependencies", []),
        "remap": config.get("remap", []),
        "offline": config.get("offline", True),
        "source_date_epoch": config.get("source_date_epoch"),
        "cargo_build_jobs": config.get("cargo_build_jobs"),
        "env": config.get("env", {}),
        "tool_versions": _tool_versions(),
        "wrappers": {},
        "packaging_tools": {},
        "version_script": None,
        "libssl_version_script": None,
        "implemented_surface_used_for_link": None,
    }
    for role, key in (("cc", "cc_wrapper_path"), ("ar", "ar_wrapper_path")):
        path = config.get(key)
        if path and Path(path).is_file():
            configuration["wrappers"][role] = {
                "path": path,
                "content": Path(path).read_text(encoding="utf-8"),
                "sha256": sha256(Path(path)),
            }
    for role, rel in (
        ("phase2_shell", "forensics/tools/phase2_shell.py"),
        ("implemented_surface", "forensics/tools/implemented_surface.py"),
        ("split_strip", "evidence/frc4/split_strip.py"),
        ("build_identity", "forensics/tools/build_identity.py"),
    ):
        path = root / rel
        if path.is_file():
            configuration["packaging_tools"][role] = {"path": rel, "sha256": sha256(path)}
    version_script = config.get("version_script")
    if version_script and Path(version_script).is_file():
        configuration["version_script"] = {
            "path": version_script,
            "sha256": sha256(Path(version_script)),
        }
    libssl_version_script = config.get("libssl_version_script")
    if libssl_version_script and Path(libssl_version_script).is_file():
        configuration["libssl_version_script"] = {
            "path": libssl_version_script,
            "sha256": sha256(Path(libssl_version_script)),
        }
    surface_copy = config.get("implemented_surface_used_for_link")
    if surface_copy and Path(surface_copy).is_file():
        configuration["implemented_surface_used_for_link"] = {
            "path": surface_copy,
            "sha256": sha256(Path(surface_copy)),
        }

    predecessors = sorted(
        path.stem for path in (root / "evidence" / "frc4").glob("CANDIDATE-*.json")
        if path.stem != f"CANDIDATE-{short}"
    )

    receipt = {
        "schema": SCHEMA,
        "candidate": candidate,
        "candidate_short": short,
        "derivation": (
            "every digest is the SHA-256 of the file bytes at the recorded path, "
            "computed by this build after the file was written; no expected value "
            "is read during emission (expected-value comparison is --reproduce-of)"
        ),
        "source": _git(root),
        "input_families": families,
        "manifest_root": inputs.get("manifest_root"),
        "input_schema": inputs.get("schema"),
        "toolchain": inputs.get("toolchain"),
        "declared_env": inputs.get("declared_env"),
        "excluded_inputs": inputs.get("excluded", []),
        "configuration": configuration,
        "artifacts": artifacts,
        "build_id": build_id,
        "build_id_forms": ids,
        "executable_sections": executable_sections,
        "split": crypto_split,
        "libssl": {
            "build_id": libssl["build_id"],
            "build_id_forms": libssl["build_id_forms"],
            "executable_sections": libssl["executable_sections"],
            "split": libssl["split"],
        },
        "pair": {
            "libcrypto": candidate,
            "libssl": libssl["artifacts"]["libssl_stripped_dso"]["sha256"],
            "rule": (
                "libcrypto.so.3 and libssl.so.3 are produced by one canonical "
                "build from one source tree and one static archive; a consumer "
                "claim that names either digest must name both. libssl carries "
                "its own whole-archive copy of the crate, so the handshake path "
                "executes from this libssl artefact, not from the libcrypto DSO."
            ),
        },
        "predecessors": [f"evidence/frc4/{name}.json" for name in predecessors],
        "reproduction": {
            "slot": f"REPRODUCTION-{short}.json",
            "status": "AWAITING_SECOND_BUILD",
            "note": (
                "filled by a second identical build run with --reproduce-of; the "
                "verdict is computed from that build's digests, not transcribed"
            ),
        },
    }
    return receipt


def _comparable(receipt: dict) -> dict:
    return {
        "candidate": receipt["candidate"],
        "source.commit": receipt["source"]["commit"],
        "source.tree": receipt["source"]["tree"],
        "manifest_root": receipt["manifest_root"],
        "input_families": {
            family["name"]: {
                "root": family["root"],
                "input_count": family["input_count"],
                "tree_root": family.get("tree_root"),
            }
            for family in receipt["input_families"]
        },
        "artifacts": {
            role: {"sha256": value["sha256"], "size": value["size"]}
            for role, value in receipt["artifacts"].items()
            if role in CRYPTO_ARTIFACT_ROLES
        },
        "build_id": receipt["build_id"],
        "executable_sections": {
            name: {"sha256": value["sha256"], "stripped_sha256": value["stripped_sha256"]}
            for name, value in receipt["executable_sections"].items()
        },
        "configuration": {
            "profile": receipt["configuration"]["profile"],
            "debug": receipt["configuration"]["debug"],
            # The left-hand side of a remap is the per-build absolute path and is
            # expected to differ between two builds; only the normalised target
            # (what the bytes are actually remapped to) is part of the identity.
            "remap_targets": sorted(
                value.split("=", 1)[1]
                for value in receipt["configuration"]["remap"]
                if "=" in value
            ),
        },
        "split_verdict": receipt["split"]["verdict"],
    }


def _libssl_comparable(receipt: dict) -> dict:
    libssl = receipt["libssl"]
    return {
        "libssl.artifacts": {
            role: {"sha256": value["sha256"], "size": value["size"]}
            for role, value in receipt["artifacts"].items()
            if role in LIBSSL_ARTIFACT_ROLES
        },
        "libssl.build_id": libssl["build_id"],
        "libssl.executable_sections": {
            name: {"sha256": value["sha256"], "stripped_sha256": value["stripped_sha256"]}
            for name, value in libssl["executable_sections"].items()
        },
        "libssl.split_verdict": libssl["split"]["verdict"],
        "pair": receipt["pair"],
    }


def _compare_maps(left: dict, right: dict) -> dict:
    checks = []
    mismatches = []
    for key in left:
        match = left[key] == right.get(key)
        checks.append({"key": key, "recorded": left[key], "current": right.get(key),
                       "match": match})
        if not match:
            mismatches.append(key)
    return {"checks": checks, "mismatches": mismatches,
            "verdict": "IDENTICAL" if not mismatches else "DIFFER"}


def compare(recorded: dict, current: dict) -> dict:
    comparison = _compare_maps(_comparable(recorded), _comparable(current))
    return {
        "schema": REPRO_SCHEMA,
        "recorded_receipt": recorded["candidate_short"],
        "current_receipt": current["candidate_short"],
        **comparison,
    }


def compare_libssl(recorded: dict, current: dict) -> dict:
    comparison = _compare_maps(_libssl_comparable(recorded), _libssl_comparable(current))
    return {
        "schema": REPRO_SCHEMA,
        "scope": "libssl-pair",
        "recorded_receipt": recorded["candidate_short"],
        "current_receipt": current["candidate_short"],
        **comparison,
    }


def _write_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")


def render_markdown(receipt: dict) -> str:
    artifacts = receipt["artifacts"]
    families = receipt["input_families"]
    config = receipt["configuration"]
    sections = receipt["executable_sections"]
    reproduction = receipt["reproduction"]
    lines = []
    lines.append(f"# FRC candidate `{receipt['candidate_short']}` — machine-readable receipt")
    lines.append("")
    lines.append(
        "**This receipt was emitted by the build, not written afterwards.** "
        "`forensics/tools/frc_candidate_receipt.py`, invoked by "
        "`forensics/tools/frc_canonical_build.sh`, computed every field below from the "
        "artifacts it had just written. Machine record: "
        f"`CANDIDATE-{receipt['candidate_short']}.json`.")
    lines.append("")
    lines.append(f"Derivation: {receipt['derivation']}.")
    lines.append("")
    lines.append("```yaml")
    lines.append(f"candidate:        stripped DSO sha256 {receipt['candidate']}")
    lines.append(f"source commit:    {receipt['source']['commit']}")
    lines.append(f"source tree:      {receipt['source']['tree']}")
    for family in families:
        lines.append(f"{family['name'] + ' root:':<18}{family['root']} "
                     f"({family['input_count']} inputs)")
    lines.append(f"manifest root:    {receipt['manifest_root']}")
    lines.append(f"build-id:         {receipt['build_id']}")
    lines.append(f"split:            {receipt['split']['verdict']}")
    lines.append(f"reproduction:     {reproduction['status']} "
                 f"(slot {reproduction['slot']})")
    lines.append("```")
    lines.append("")
    lines.append("## 1. Source identity")
    lines.append("")
    lines.append(f"- commit `{receipt['source']['commit']}`")
    lines.append(f"- tree `{receipt['source']['tree']}`")
    lines.append(f"- working tree clean at build: `{receipt['source']['clean']}`")
    if receipt["source"]["status_porcelain"]:
        lines.append("- `git status --porcelain` at build:")
        lines.append("")
        lines.append("```")
        lines.extend(receipt["source"]["status_porcelain"])
        lines.append("```")
    lines.append("")
    lines.append("## 2. The three input families")
    lines.append("")
    lines.append("Derived by `build_identity.py` (source: cargo dep-info and build-script "
                 "outputs; cargo-index: the vendored sparse-index metadata; packaging: "
                 "the declared DSO packaging inputs and their import closure).")
    lines.append("")
    lines.append("| family | root | inputs | tree root |")
    lines.append("|---|---|---:|---|")
    for family in families:
        lines.append(f"| `{family['name']}` | `{family['root']}` | {family['input_count']} "
                     f"| `{family['tree_root'] or '—'}` |")
    lines.append("")
    lines.append(f"Manifest root (all three families): `{receipt['manifest_root']}`.")
    lines.append("")
    lines.append("## 3. Toolchain and configuration")
    lines.append("")
    lines.append(f"- profile `{config['profile']}`, debug `{config['debug']}`, "
                 f"incremental `{config['incremental']}`, overflow-checks "
                 f"`{config['overflow_checks']}`, panic `{config['panic']}`")
    lines.append(f"- features `{config['features']}`, dependencies `{config['dependencies']}`, "
                 f"offline `{config['offline']}`")
    lines.append(f"- remap `{config['remap']}`")
    lines.append(f"- `SOURCE_DATE_EPOCH={config['source_date_epoch']}`, "
                 f"`CARGO_BUILD_JOBS={config['cargo_build_jobs']}`")
    lines.append("")
    lines.append("| tool | version |")
    lines.append("|---|---|")
    for name, version in config["tool_versions"].items():
        lines.append(f"| `{name}` | `{version}` |")
    lines.append("")
    lines.append("| wrapper | sha256 | content |")
    lines.append("|---|---|---|")
    for role, wrapper in config["wrappers"].items():
        content = wrapper["content"].strip().replace("|", "\\|")
        lines.append(f"| `{role}` | `{wrapper['sha256']}` | `{content}` |")
    lines.append("")
    lines.append("| packaging tool | sha256 |")
    lines.append("|---|---|")
    for role, tool in config["packaging_tools"].items():
        lines.append(f"| `{role}` | `{tool['sha256']}` |")
    if config.get("version_script"):
        lines.append(f"| version script | `{config['version_script']['sha256']}` |")
    if config.get("implemented_surface_used_for_link"):
        surface = config["implemented_surface_used_for_link"]
        lines.append(f"| implemented-surface used for the link | `{surface['sha256']}` |")
    lines.append("")
    lines.append("## 4. Artifacts (digests read from the bytes on disk)")
    lines.append("")
    lines.append("| role | path | sha256 | size |")
    lines.append("|---|---|---|---:|")
    for role, artifact in artifacts.items():
        lines.append(f"| {role} | `{artifact['path']}` | `{artifact['sha256']}` "
                     f"| {artifact['size']:,} B |")
    lines.append("")
    lines.append(f"GNU build-id `{receipt['build_id']}` is identical in the unstripped, "
                 "detached-DWARF and stripped forms.")
    lines.append("")
    lines.append("### The distribution pair")
    lines.append("")
    lines.append(f"`libcrypto.so.3` (`{receipt['pair']['libcrypto']}`) and "
                 f"`libssl.so.3` (`{receipt['pair']['libssl']}`) are produced by this "
                 "one canonical build, from one source tree and one static archive. "
                 "A consumer claim that names either digest must name both.")
    lines.append("")
    lines.append(f"libssl build-id `{receipt['libssl']['build_id']}`; split "
                 f"`{receipt['libssl']['split']['verdict']}`; non-debug sections removed "
                 f"`{receipt['libssl']['split']['non_debug_removed']}`.")
    lines.append("")
    lines.append("## 5. Executable sections")
    lines.append("")
    lines.append("| section | sha256 | stripped sha256 | identical |")
    lines.append("|---|---|---|---|")
    for name, value in sections.items():
        lines.append(f"| `{name}` | `{value['sha256']}` | `{value['stripped_sha256']}` "
                     f"| `{value['identical']}` |")
    lines.append("")
    lines.append(f"Removed sections (exactly the debug set): "
                 f"`{receipt['split']['removed_sections']}`. Added: "
                 f"`{receipt['split']['added_sections']}`. Non-debug removed: "
                 f"`{receipt['split']['non_debug_removed']}`.")
    lines.append("")
    lines.append("## 6. Reproduction")
    lines.append("")
    lines.append(f"- slot: `{reproduction['slot']}`")
    lines.append(f"- status: `{reproduction['status']}`")
    for key in ("second_build_out", "digests_match", "checks", "mismatches"):
        if key in reproduction:
            lines.append(f"- {key}: `{reproduction[key]}`")
    lines.append("")
    lines.append("## 7. Cross-references")
    lines.append("")
    lines.append("Predecessor receipts present at emission (retained; this receipt does "
                 "not replace them):")
    lines.append("")
    for path in receipt["predecessors"]:
        lines.append(f"- `{path}`")
    lines.append("")
    lines.append("## 8. Retention")
    lines.append("")
    lines.append("Content-addressed copies of this candidate pair are retained on the build "
                 "host outside the package, following `evidence/frc3/dso/RETENTION.md`. "
                 "`libcrypto.so.3` and `libssl.so.3` are one pair: retaining or citing "
                 "one without the other is not a candidate identity. "
                 "The tracked shipped DSOs `artifacts/phase2/install/lib/{libcrypto,libssl}.so.3` "
                 "are not overwritten by this batch; replacing them is a deliberate "
                 "promotion that updates every script naming them.")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture-inputs", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--root", default="/work")
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--out-file", type=Path)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--receipt-dir", type=Path)
    parser.add_argument("--profile", default="release")
    parser.add_argument("--reproduce-of", type=Path)
    parser.add_argument("--reproduce-out", type=Path)
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    target_dir = Path(args.target_dir).resolve()

    if args.capture_inputs:
        if not args.out_file:
            parser.error("--capture-inputs requires --out-file")
        document = _capture_inputs(root, target_dir, args.profile)
        _write_json(args.out_file, document)
        print(f"frc-receipt: captured build inputs ({document['input_count']} source, "
              f"root {document['root']}; manifest root {document['manifest_root']})")
        return 0

    if not args.out_dir or not args.inputs:
        parser.error("--write requires --out-dir and --inputs")
    if not args.inputs.is_file():
        raise SystemExit(f"frc-receipt: captured inputs missing: {args.inputs}")
    inputs = json.loads(args.inputs.read_text(encoding="utf-8"))
    config = {}
    if args.config and args.config.is_file():
        config = json.loads(args.config.read_text(encoding="utf-8"))

    receipt = build_receipt(root, target_dir, args.out_dir.resolve(), inputs, config,
                            args.profile)
    short = receipt["candidate_short"]
    receipt_dir = (args.receipt_dir or args.out_dir).resolve()
    json_path = receipt_dir / f"CANDIDATE-{short}.json"
    md_path = receipt_dir / f"CANDIDATE-{short}.md"

    if not args.reproduce_of:
        _write_json(json_path, receipt)
        md_path.write_text(render_markdown(receipt) + "\n", encoding="utf-8")
        print(f"frc-receipt: wrote {json_path}")
        print(f"frc-receipt: wrote {md_path}")
        print(f"candidate: {receipt['candidate']}")
        print(f"build-id:  {receipt['build_id']}")
        return 0

    # Reproduction: compare against the recorded receipt and fill its slot.
    recorded_path = args.reproduce_of.resolve()
    recorded = json.loads(recorded_path.read_text(encoding="utf-8"))
    comparison = compare(recorded, receipt)
    libssl_comparison = compare_libssl(recorded, receipt)
    comparison["recorded_receipt_path"] = str(recorded_path)
    comparison["current_artifacts"] = receipt["artifacts"]
    comparison["current_build_id"] = receipt["build_id"]
    comparison["current_source"] = receipt["source"]
    comparison["current_input_families"] = receipt["input_families"]
    comparison["current_manifest_root"] = receipt["manifest_root"]
    comparison["libssl_comparison"] = libssl_comparison

    reproduce_out = (args.reproduce_out or recorded_path.parent).resolve()
    comparison_path = reproduce_out / f"REPRODUCTION-{short}.json"
    _write_json(comparison_path, comparison)
    libssl_comparison["recorded_receipt_path"] = str(recorded_path)
    libssl_comparison["current_artifacts"] = receipt["artifacts"]
    libssl_comparison["current_build_id"] = receipt["libssl"]["build_id"]
    libssl_comparison["current_source"] = receipt["source"]
    libssl_comparison["current_input_families"] = receipt["input_families"]
    libssl_comparison["current_manifest_root"] = receipt["manifest_root"]
    libssl_comparison_path = reproduce_out / f"REPRODUCTION-{short}-libssl.json"
    _write_json(libssl_comparison_path, libssl_comparison)

    # The second build's own receipt, kept beside its outputs so it is not lost.
    _write_json(receipt_dir / f"CANDIDATE-{short}.json", receipt)
    (receipt_dir / f"CANDIDATE-{short}.md").write_text(
        render_markdown(receipt) + "\n", encoding="utf-8")

    # Fill the slot in the recorded receipt from the computed comparison. This is
    # the build writing its own result, not a later transcription.
    updated = copy.deepcopy(recorded)
    updated["reproduction"] = {
        "slot": f"REPRODUCTION-{short}.json",
        "status": comparison["verdict"],
        "second_build_out": str(args.out_dir),
        "second_build_target": str(target_dir),
        "digests_match": comparison["verdict"] == "IDENTICAL",
        "checks": len(comparison["checks"]),
        "mismatches": comparison["mismatches"],
        "libssl": {
            "slot": f"REPRODUCTION-{short}-libssl.json",
            "status": libssl_comparison["verdict"],
            "checks": len(libssl_comparison["checks"]),
            "mismatches": libssl_comparison["mismatches"],
        },
        "pair": {
            "status": (
                "IDENTICAL"
                if comparison["verdict"] == "IDENTICAL"
                and libssl_comparison["verdict"] == "IDENTICAL"
                else "DIFFER"
            ),
            "libcrypto": recorded["pair"]["libcrypto"],
            "libssl": recorded["pair"]["libssl"],
        },
    }
    _write_json(recorded_path, updated)
    (recorded_path.with_suffix(".md")).write_text(
        render_markdown(updated) + "\n", encoding="utf-8")

    print(f"frc-receipt: reproduction {comparison['verdict']} "
          f"({len(comparison['checks'])} checks, {len(comparison['mismatches'])} mismatches)")
    print(f"frc-receipt: libssl reproduction {libssl_comparison['verdict']} "
          f"({len(libssl_comparison['checks'])} checks, "
          f"{len(libssl_comparison['mismatches'])} mismatches)")
    failures = comparison["mismatches"] + [
        f"libssl:{key}" for key in libssl_comparison["mismatches"]]
    if failures:
        for key in failures:
            print(f"  MISMATCH {key}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
