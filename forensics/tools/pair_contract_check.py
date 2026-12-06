#!/usr/bin/env python3
"""openssl-rs — a split libssl/libcrypto pair must agree on its symbol contract.

Why this gate exists
--------------------
`forensics/rt-split/SPLIT-L7.md` records a real load failure: a split
`libssl.so.3` was paired with a `libcrypto.so.3` that predated the internal
export node, and the pair could not load:

    undefined symbol: openssl_rs_init_crypto, version OPENSSL_RS_INTERNAL_1.0

The split itself was fine; the *pair* was invalid. The `OPENSSL_RS_INTERNAL_1.0`
node is a contract between exactly two artifacts, and today a mismatched pair is
discovered when a probe fails at load, not by a build/bundle check. This tool
turns that discovery into a check.

What it computes
----------------
With `readelf`/`nm` only (no rebuild, no binary edit):

* the versioned **undefined** dynamic symbols of libssl, and
* the versioned **defined** dynamic symbols of libcrypto,

then reports every symbol libssl requires *from libcrypto* that libcrypto does
not provide. "From libcrypto" is scoped by the versions libcpu requires
(`readelf --version-info` VERNEED lists, per dependency file, the version names
one DSO needs from another), so `GLIBC_*`/`GCC_*` imports are not mistaken for
libcrypto requirements. Every `OPENSSL_*`-versioned import is also treated as a
libcrypto requirement, so a libcrypto that does not define the internal node at
all is still caught.

The `OPENSSL_RS_INTERNAL_1.0` subset is reported separately: the question "does
every internal symbol libssl imports exist in libcrypto?" is the pair contract.

Modes
-----
    ```
    python3 forensics/tools/pair_contract_check.py --libssl PATH --libcrypto PATH
    python3 forensics/tools/pair_contract_check.py --negative-control \\
        --libssl PATH --libcrypto PATH
    python3 forensics/tools/pair_contract_check.py \\
        --fingerprint LIBSSL.json --paired-fingerprint LIBCRYPTO.json
```

`--libssl`/`--libcrypto` default to the current `artifacts/phase2` pair.
`--expect-internal N` asserts the number of internal-node imports.
`--libssl-sha256`/`--libcrypto-sha256` bind the check to a named artifact
identity (prefix comparison allowed).
`--negative-control` removes one *provided* required internal symbol from a
filtered symbol set (never edits a binary) and confirms the check refuses it.

`--fingerprint`/`--paired-fingerprint` add the *layout* contract that a symbol
table cannot express: two artifacts may export the same internal names while
disagreeing on the private structure layouts and ownership semantics those
names share. Each argument names an ABI-surface manifest produced by
`forensics/tools/abi_surface_fingerprint.py`. When both are supplied and their
`fingerprint` fields differ, the pair is refused. Supplying only one, or a
missing/unreadable manifest, is `NOT_RUN` (exit 2) — fail closed. This binds
source layout only: a pair is not proven to match a fingerprint until the build
records the fingerprint into the artifacts (`SPLIT-ABI-SURFACE-FINGERPRINT`).

Exit codes: 0 the pair agrees on its symbol interface; 1 a required symbol is
missing (or an identity/expectation binding fails); 2 the check cannot run
(missing file, missing `readelf`/`nm`, unreadable symbol tables) — **fail
closed**, never a pass on inability.

This says nothing about correctness, cryptographic assurance, or memory safety.
A valid pair only means the two artifacts agree on their dynamic symbol
interface.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

INTERNAL_VERSION = "OPENSSL_RS_INTERNAL_1.0"
OPENSSL_VERSION_PREFIX = "OPENSSL_"

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LIBSL = REPO_ROOT / "artifacts/phase2/libssl.so.3"
DEFAULT_LIBCRYPTO = REPO_ROOT / "artifacts/phase2/libcrypto.so.3"


class CannotRun(Exception):
    """The check could not be performed; map to exit 2 (fail closed)."""


def _run(argv: list[str]) -> str:
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise CannotRun(f"could not start {argv[0]}: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        reason = detail[-1] if detail else "no diagnostic"
        raise CannotRun(f"{Path(argv[0]).name} failed on {argv[-1]}: {reason}")
    return completed.stdout


def _require_file(path: Path) -> None:
    if not path.is_file():
        raise CannotRun(f"artifact is absent: {path}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _soname(path: Path) -> str | None:
    text = _run([shutil.which("readelf") or "readelf", "-d", str(path)])
    match = re.search(r"\(SONAME\).*\[(.+?)\]", text)
    return match.group(1) if match else None


_FILE_RE = re.compile(r"File:\s*(\S+?)\s+Cnt:")
_NAME_RE = re.compile(r"Name:\s+(\S+)")  # definition lines put Rev/Index/Cnt first


def _version_info(path: Path) -> tuple[set[str], dict[str, list[str]]]:
    """Return (version names this DSO defines, {dependency: versions needed})."""
    text = _run([shutil.which("readelf") or "readelf", "--version-info", str(path)])
    defined: set[str] = set()
    needs: dict[str, list[str]] = {}
    section = ""
    current: str | None = None
    for line in text.splitlines():
        if "Version definition section" in line:
            section, current = "def", None
        elif "Version needs section" in line:
            section, current = "need", None
        elif "Version symbols section" in line:
            section, current = "sym", None
            continue
        if section == "need":
            file_match = _FILE_RE.search(line)
            if file_match:
                current = file_match.group(1)
                needs.setdefault(current, [])
                continue
        name_match = _NAME_RE.search(line)
        if not name_match:
            continue
        name = name_match.group(1)
        if section == "def":
            defined.add(name)
        elif section == "need" and current is not None:
            needs.setdefault(current, []).append(name)
    return defined, needs


def _dyn_symbols(path: Path, *, defined: bool) -> set[tuple[str, str]]:
    """Return {(symbol, version)} from the dynamic symbol table."""
    flag = "--defined-only" if defined else "--undefined-only"
    text = _run(
        [
            shutil.which("nm") or "nm",
            "-D",
            flag,
            "--with-symbol-versions",
            str(path),
        ]
    )
    symbols: set[tuple[str, str]] = set()
    for line in text.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        rendered = tokens[-1]
        if "@@" in rendered:
            name, _, version = rendered.partition("@@")
        elif "@" in rendered:
            name, _, version = rendered.partition("@")
        else:
            continue  # unversioned; cannot satisfy a versioned requirement
        if name:
            symbols.add((name, version))
    return symbols


def collect(libssl: Path, libcrypto: Path) -> dict:
    """Read both symbol tables and compute the pair's requirements."""
    _require_file(libssl)
    _require_file(libcrypto)
    if shutil.which("readelf") is None or shutil.which("nm") is None:
        raise CannotRun("readelf and nm are required but not both on PATH")

    crypto_versions, _ = _version_info(libcrypto)
    _, ssl_needs = _version_info(libssl)
    crypto_soname = _soname(libcrypto) or "libcrypto.so.3"

    ssl_imports = _dyn_symbols(libssl, defined=False)
    crypto_exports = _dyn_symbols(libcrypto, defined=True)

    # A symbol is required from libcrypto when it is versioned with one of the
    # nodes libcrypto itself defines, one of the nodes libssl declares it needs
    # from libcrypto by SONAME, or any OpenSSL-ABI node at all.
    pair_versions = set(crypto_versions)
    pair_versions.update(ssl_needs.get(crypto_soname, []))
    pair_versions.update(
        version
        for _, version in ssl_imports
        if version.startswith(OPENSSL_VERSION_PREFIX)
    )

    requirements = {
        (name, version)
        for name, version in ssl_imports
        if version in pair_versions
    }
    internal_required = {
        pair for pair in requirements if pair[1] == INTERNAL_VERSION
    }
    missing = sorted(requirements - crypto_exports)
    internal_missing = sorted(internal_required - crypto_exports)
    return {
        "libssl": libssl,
        "libcrypto": libcrypto,
        "crypto_soname": crypto_soname,
        "crypto_versions": crypto_versions,
        "requirements": requirements,
        "internal_required": internal_required,
        "crypto_exports": crypto_exports,
        "missing": missing,
        "internal_missing": internal_missing,
        "ssl_import_count": len(ssl_imports),
    }


def evaluate(data: dict) -> list[str]:
    """Return findings; empty means the pair agrees on its symbol interface."""
    findings: list[str] = []
    for name, version in data["missing"]:
        tag = " (internal node)" if version == INTERNAL_VERSION else ""
        findings.append(f"required by libssl, not provided by libcrypto: {name}@{version}{tag}")
    return findings


def _report(data: dict, sha_ssl: str, sha_crypto: str) -> None:
    print("pair-contract-check: pair report")
    print(f"  libssl   {data['libssl']}\n    sha256 {sha_ssl}")
    print(f"  libcrypto {data['libcrypto']}\n    sha256 {sha_crypto} (soname {data['crypto_soname']})")
    print(
        f"  libssl versioned imports: {data['ssl_import_count']}; "
        f"required from libcrypto: {len(data['requirements'])}"
    )
    print(
        f"  libcrypto versioned exports: {len(data['crypto_exports'])}; "
        f"version nodes: {', '.join(sorted(data['crypto_versions'])) or '(none)'}"
    )
    print(
        f"  internal node {INTERNAL_VERSION}: "
        f"{len(data['internal_required'])} imported, "
        f"{len(data['internal_required']) - len(data['internal_missing'])} provided, "
        f"{len(data['internal_missing'])} missing"
    )


def _resolve(arg: str | None, default: Path) -> Path:
    if arg is None:
        return default
    candidate = Path(arg)
    if candidate.is_file():
        return candidate
    alternative = REPO_ROOT / candidate
    return alternative if alternative.is_file() else candidate


def _manifest_fingerprint(path: Path) -> str:
    if not path.is_file():
        raise CannotRun(f"ABI-surface manifest is absent: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CannotRun(f"ABI-surface manifest is unreadable or not JSON: {path}: {exc}")
    fingerprint = data.get("fingerprint") if isinstance(data, dict) else None
    if not isinstance(fingerprint, str) or not fingerprint:
        raise CannotRun(f"ABI-surface manifest has no fingerprint field: {path}")
    return fingerprint


def check_fingerprints(
    libssl_manifest: str | None, libcrypto_manifest: str | None
) -> tuple[int, str]:
    """Compare two ABI-surface manifests. Return (exit code, message).

    A fingerprint is only meaningful as a pair; one side cannot be compared. An
    absent manifest or a one-sided request is exit 2 (fail closed), never a pass.
    """
    if libssl_manifest is None or libcrypto_manifest is None:
        return 2, (
            "NOT_RUN: --fingerprint and --paired-fingerprint must be supplied "
            "together; one ABI-surface manifest cannot be compared with nothing"
        )
    try:
        ssl = _manifest_fingerprint(_resolve(libssl_manifest, Path(libssl_manifest)))
        crypto = _manifest_fingerprint(
            _resolve(libcrypto_manifest, Path(libcrypto_manifest))
        )
    except CannotRun as exc:
        return 2, f"NOT_RUN: {exc}"
    if ssl != crypto:
        return 1, (
            "FAIL: ABI-surface fingerprint mismatch: libssl manifest "
            f"{ssl}, libcrypto manifest {crypto}; the two artifacts were not "
            "built against the same shared layout/ownership surface"
        )
    return 0, f"ABI-surface fingerprints agree ({ssl})"


def negative_control(data: dict) -> int:
    """Inject one absent *internal* requirement via a filtered symbol set."""
    requirements = data["requirements"]
    exports = data["crypto_exports"]
    candidates = sorted(
        pair
        for pair in requirements
        if pair[1] == INTERNAL_VERSION and pair in exports
    )
    if not candidates:
        candidates = sorted(pair for pair in requirements if pair in exports)
    if not candidates:
        print(
            "pair-contract-check: NOT_RUN: no required symbol is currently "
            "provided, so a synthetic omission cannot be distinguished"
        )
        return 2
    injected = candidates[0]
    filtered = exports - {injected}
    missing = sorted(requirements - filtered)
    if injected in missing:
        print(
            "pair-contract-check: negative control fired "
            f"({injected[0]}@{injected[1]} removed from the filtered symbol set "
            "and refused)"
        )
        return 0
    print(
        "pair-contract-check: negative control FAILED: removing "
        f"{injected[0]}@{injected[1]} from the provided set produced no finding"
    )
    return 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--libssl", default=None, help="path to libssl.so.3")
    ap.add_argument("--libcrypto", default=None, help="path to libcrypto.so.3")
    ap.add_argument(
        "--expect-internal",
        type=int,
        default=None,
        metavar="N",
        help=f"assert that libssl imports exactly N {INTERNAL_VERSION} symbols",
    )
    ap.add_argument("--libssl-sha256", default=None, metavar="HEX")
    ap.add_argument("--libcrypto-sha256", default=None, metavar="HEX")
    ap.add_argument(
        "--negative-control",
        action="store_true",
        help="remove one provided internal requirement from a filtered symbol "
        "set and confirm the check fires",
    )
    ap.add_argument(
        "--fingerprint",
        default=None,
        metavar="PATH",
        help="ABI-surface manifest for the libssl side (with --paired-fingerprint)",
    )
    ap.add_argument(
        "--paired-fingerprint",
        default=None,
        metavar="PATH",
        help="ABI-surface manifest for the libcrypto side (with --fingerprint)",
    )
    args = ap.parse_args(argv)

    if args.fingerprint is not None or args.paired_fingerprint is not None:
        code, message = check_fingerprints(args.fingerprint, args.paired_fingerprint)
        print(f"pair-contract-check: {message}")
        if code != 0:
            return code

    libssl = _resolve(args.libssl, DEFAULT_LIBSL)
    libcrypto = _resolve(args.libcrypto, DEFAULT_LIBCRYPTO)

    try:
        data = collect(libssl, libcrypto)
    except CannotRun as exc:
        print(f"pair-contract-check: NOT_RUN: {exc}")
        return 2

    sha_ssl = _sha256(libssl)
    sha_crypto = _sha256(libcrypto)

    if args.negative_control:
        return negative_control(data)

    findings = evaluate(data)

    for label, expected, actual in (
        ("libssl", args.libssl_sha256, sha_ssl),
        ("libcrypto", args.libcrypto_sha256, sha_crypto),
    ):
        if expected is not None and not actual.lower().startswith(expected.lower()):
            findings.append(
                f"{label} digest mismatch: expected prefix {expected!r}, "
                f"actual {actual}"
            )
    if args.expect_internal is not None:
        observed = len(data["internal_required"])
        if observed != args.expect_internal:
            findings.append(
                f"expected {args.expect_internal} {INTERNAL_VERSION} import(s) "
                f"from libssl, observed {observed}"
            )

    _report(data, sha_ssl, sha_crypto)
    if findings:
        print(f"pair-contract-check: FAIL: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  {finding}")
        return 1

    if data["requirements"]:
        print(
            f"pair-contract-check: PASS — libssl requires "
            f"{len(data['requirements'])} versioned symbol(s) from libcrypto and "
            f"all are provided ({len(data['internal_required'])} in "
            f"{INTERNAL_VERSION})"
        )
    else:
        print(
            "pair-contract-check: PASS — libssl requires no versioned symbol "
            "from libcrypto (full/monolithic build); the pair contract is "
            "vacuously satisfied"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
