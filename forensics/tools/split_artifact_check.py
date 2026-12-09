#!/usr/bin/env python3
"""openssl-rs — the split libssl must satisfy its link properties on every run.

Why this gate exists
--------------------
The split milestone's properties were established once, by hand, in prose: the
split `libssl.so.3` needs `libcrypto.so.3`, leaves no undefined symbol, defines
none of the cryptographic implementations (they live in libcrypto), exports
exactly the authority's 603 symbols, and does not duplicate a libcrypto
definition.  A link flag such as `--allow-multiple-definition` can hide the last
property, and a later relink can silently reintroduce a body.  This tool turns
those five hand measurements into a check that runs every time.

What it computes
----------------
With `readelf`/`nm` only (no rebuild, no binary edit):

* **needed-libcrypto** — `DT_NEEDED` includes `libcrypto.so.3`;
* **no-unresolved** — every undefined dynamic symbol resolves against the
  paired libcrypto or a libc/system dependency (counts and unresolved names are
  reported);
* **no-crypto-implementation** — the artifact defines none of a watched set of
  cryptographic implementations.  The watched set is derived, not hand-listed:
  the authority libcrypto's exported symbols are filtered through a documented,
  bounded selection of regexes (`SHA256*`, `SHA384*`, `SHA512*`, `HMAC*`,
  `HKDF*`, `AES_*`, `RSA_*`, `EC_*`, `BN_*`, `CRYPTO_*`, `OPENSSL_sk_*`).
  This uses the *full* symbol table (`.symtab`), because a version script makes
  a duplicate implementation LOCAL and invisible in the dynamic table — the
  exact case a dynamic-only check would miss;
* **authority-surface** — the exported dynamic set equals the authority libssl
  set (0 missing, 0 extras);
* **no-duplicate-definitions** — the number of symbols defined in libssl that
  libcrypto also exports, with the top 10 names.  Zero is the milestone's
  property; a nonzero count is what `--allow-multiple-definition` hides.

The authority symbol list is the one the ABI courts use,
`forensics/atlas/openssl-3.6.4-production/symbols-libssl.json` and
`symbols-libcrypto.json`.  `--authority` accepts that directory, either JSON
file (the sibling is then found), or an ELF artifact (symbols are read with
`nm -D`).

Modes
-----
    ```
    python3 forensics/tools/split_artifact_check.py                 # default pair
    python3 forensics/tools/split_artifact_check.py \\
        --libssl court/split-link/libssl.so.3 \\
        --libcrypto artifacts/phase2/libcrypto.so.3 --json out.json
    python3 forensics/tools/split_artifact_check.py --scope monolithic   # wire-up
    python3 forensics/tools/split_artifact_check.py \\
        --scope monolithic --duplicate-baseline recorded   # post-link (monolithic)
    python3 forensics/tools/split_artifact_check.py \\
        --libssl artifacts/split/libssl.so.3 \\
        --identity artifacts/split/IDENTITY.json
```

`--duplicate-baseline N|recorded` makes `no-duplicate-definitions` a
regression threshold instead of an absolute zero: a monolithic build expects
duplicates because libssl is linked from the same whole archive as libcrypto, so
the count is reported and the assertion fails only when it **grows** beyond the
baseline. `recorded` uses `RECORDED_MONOLITHIC_DUPLICATE_BASELINE` (5910, taken
from `artifacts/phase2/libssl.so.3` on 2026-12-06). Without the flag the
assertion keeps the split semantics (zero duplicates) and a duplicate is a
failure. The flag is refused outside `--scope monolithic`: a split build must
never silently allow a duplicate.

`--identity PATH` pins the artifact to a JSON manifest (see
`artifacts/split/IDENTITY.json`).  The manifest's `sha256` is compared with the
actual `libssl` digest **before** any assertion runs.  A mismatch is reported as
the distinct `identity-mismatch` failure (exit 1) and the assertions are not
run, because they would describe a different binary.  An unreadable or
malformed manifest is `CannotRun` (exit 2), never a pass.

Defaults are the current `artifacts/phase2` pair, because the split artifact
lives under `court/`, which is not committed.  Point `--libssl` at the split
artifact to assert the split properties; the negative control is the
monolithic pair, where `no-crypto-implementation` and
`no-duplicate-definitions` must fail.

`--scope monolithic` (used by `docs_consistency.py` while the monolithic pair is
canonical) reports those two split-only properties `NOT_RUN`, never `PASS`; the
other three are still enforced.  With `--duplicate-baseline`, the duplicate
assertion is instead enforced as a growth check and is not reported `NOT_RUN`;
`no-crypto-implementation` stays `NOT_RUN`.  They are enforced again when the
split becomes the canonical target and the caller switches to the default
`--scope split`.

Exit codes: 0 every applicable assertion passes; 1 at least one fails (the
failing assertion is named); 2 the check cannot run (missing artifact, missing
`readelf`/`nm`, no `.symtab`, unreadable authority list) — **fail closed**,
never a pass on inability.

This says nothing about cryptographic correctness, memory safety, or protocol
behaviour.  It checks five ELF-level link properties of one artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LIBSL = REPO_ROOT / "artifacts/phase2/libssl.so.3"
DEFAULT_LIBCRYPTO = REPO_ROOT / "artifacts/phase2/libcrypto.so.3"
DEFAULT_AUTHORITY = REPO_ROOT / "forensics/atlas/openssl-3.6.4-production"

LIBRARY = "libssl.so.3"
CRYPTO_SONAME = "libcrypto.so.3"
OPENSSL_VERSION_PREFIX = "OPENSSL_"

# A version-definition marker (`OPENSSL_3.0.0`) is an ABS symbol that records a
# node, not an exported function.  It is not part of the authority surface.
VERSION_MARKER_RE = re.compile(r"^OPENSSL_3\.\d+\.\d+$")

# The bounded, documented selection used to derive the watched set from the
# authority libcrypto export list.  Ordered so the report is stable.
WATCH_PATTERNS: list[tuple[str, str]] = [
    ("SHA256", r"^SHA256"),
    ("SHA384", r"^SHA384"),
    ("SHA512", r"^SHA512"),
    ("HMAC", r"^HMAC"),
    ("HKDF", r"^HKDF"),
    ("AES_", r"^AES_"),
    ("RSA_", r"^RSA_"),
    ("EC_", r"^EC_"),
    ("BN_", r"^BN_"),
    ("CRYPTO_", r"^CRYPTO_"),
    ("OPENSSL_sk_", r"^OPENSSL_sk_"),
]

# Standard locations searched for a DT_NEEDED soname that is not the paired
# libcrypto.  The directory of each supplied artifact is searched first.
STANDARD_LIB_DIRS = (
    "/lib64",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib",
    "/usr/lib",
)

ASSERTION_IDS = (
    "needed-libcrypto",
    "no-unresolved",
    "no-crypto-implementation",
    "authority-surface",
    "no-duplicate-definitions",
)

# These two properties describe a *split* libssl (crypto bodies in libcrypto).
# A monolithic pair is expected to violate both, so a caller that checks the
# monolithic canonical artifact must declare that scope; the assertions are then
# reported NOT_RUN, never PASS, and are enforced again once the split is
# canonical.
SPLIT_ONLY_ASSERTIONS = ("no-crypto-implementation", "no-duplicate-definitions")

# A monolithic build links libssl from the same whole archive as libcrypto, so
# every libcrypto export that libssl also defines is a legitimate duplicate.
# The number below was recorded on 2026-12-06 from
# `artifacts/phase2/libssl.so.3` paired with `artifacts/phase2/libcrypto.so.3`
# (`--scope monolithic --duplicate-baseline recorded`). It is a regression
# threshold, not a target: `--duplicate-baseline` fails only when the count grows
# beyond it. If a deliberate change alters the archive's symbol set, re-record
# this value with the run that established it.
RECORDED_MONOLITHIC_DUPLICATE_BASELINE = 5910


class CannotRun(Exception):
    """The check could not be performed; map to exit 2 (fail closed)."""


def _run(argv: list[str]) -> str:
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise CannotRun(f"could not start {argv[0]}: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        reason = detail[-1] if detail else "no diagnostic"
        raise CannotRun(f"{Path(argv[0]).name} failed on {argv[-1]}: {reason}")
    return completed.stdout


def _tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise CannotRun(f"{name} is required but not on PATH")
    return found


def _require_file(path: Path) -> None:
    if not path.is_file():
        raise CannotRun(f"artifact is absent: {path}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_identity(path: Path) -> dict:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CannotRun(f"identity manifest is unreadable: {path}: {exc}") from exc
    except (ValueError, TypeError) as exc:
        raise CannotRun(f"identity manifest is not valid JSON: {path}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise CannotRun(f"identity manifest is not a JSON object: {path}")
    digest = manifest.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise CannotRun(f"identity manifest has no valid sha256: {path}")
    return manifest


def _split_version(rendered: str) -> tuple[str, str | None]:
    if "@@" in rendered:
        name, _, version = rendered.partition("@@")
    elif "@" in rendered:
        name, _, version = rendered.partition("@")
    else:
        name, version = rendered, None
    return name, (version or None)


def _nm_defined(path: Path, *, dynamic: bool) -> set[tuple[str, str | None]]:
    """Defined symbols as {(name, version)} from the dynamic or full table."""
    argv = [_tool("nm")]
    if dynamic:
        argv.append("-D")
    argv += ["--defined-only", "--with-symbol-versions", "--format=posix", str(path)]
    symbols: set[tuple[str, str | None]] = set()
    for line in _run(argv).splitlines():
        tokens = line.split()
        if not tokens:
            continue
        name, version = _split_version(tokens[0])
        if name and not VERSION_MARKER_RE.match(name):
            symbols.add((name, version))
    return symbols


def _nm_undefined(path: Path) -> list[tuple[str, str | None, bool]]:
    """Undefined dynamic symbols as (name, version, weak)."""
    text = _run(
        [
            _tool("nm"),
            "-D",
            "--undefined-only",
            "--with-symbol-versions",
            "--format=posix",
            str(path),
        ]
    )
    undefined: list[tuple[str, str | None, bool]] = []
    for line in text.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        name, version = _split_version(tokens[0])
        kind = tokens[1] if len(tokens) > 1 else "U"
        weak = kind.lower() in {"w", "v"}
        if name:
            undefined.append((name, version, weak))
    return undefined


def _needed(path: Path) -> list[str]:
    text = _run([_tool("readelf"), "-d", str(path)])
    return re.findall(r"\(NEEDED\).*\[(.+?)\]", text)


def _soname(path: Path) -> str | None:
    text = _run([_tool("readelf"), "-d", str(path)])
    match = re.search(r"\(SONAME\).*\[(.+?)\]", text)
    return match.group(1) if match else None


def _version_nodes(path: Path) -> set[str]:
    text = _run([_tool("readelf"), "--version-info", str(path)])
    nodes: set[str] = set()
    section = ""
    for line in text.splitlines():
        if "Version definition section" in line:
            section = "def"
        elif "Version needs section" in line:
            section = "need"
        elif "Version symbols section" in line:
            section = "sym"
        elif section == "def":
            match = re.search(r"Name:\s*(\S+)", line)
            if match:
                nodes.add(match.group(1))
    return nodes


def _has_symtab(path: Path) -> bool:
    text = _run([_tool("readelf"), "-S", str(path)])
    return re.search(r"\.symtab\b", text) is not None


def _names(symbols: set[tuple[str, str | None]]) -> set[str]:
    return {name for name, _ in symbols}


def _load_symbol_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CannotRun(f"authority symbol list is unreadable: {path}: {exc}") from exc
    body = data.get("body") if isinstance(data, dict) else None
    records = body.get("records") if isinstance(body, dict) else None
    if not isinstance(records, list):
        raise CannotRun(f"authority symbol list has no body.records: {path}")
    exported: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        dso = record.get("dso") or {}
        symbol = record.get("symbol")
        if isinstance(symbol, str) and dso.get("present"):
            exported.add(symbol)
    if not exported:
        raise CannotRun(f"authority symbol list has no exported records: {path}")
    return {
        "library": body.get("library", ""),
        "symbols": exported,
        "source": str(path),
    }


def _load_authority_sets(spec: Path) -> dict[str, dict]:
    """Return {'libssl': {...}, 'libcrypto': {...}} for a directory or JSON."""
    if spec.is_dir():
        ssl_path = spec / "symbols-libssl.json"
        crypto_path = spec / "symbols-libcrypto.json"
    elif spec.is_file() and spec.suffix == ".json":
        first = _load_symbol_json(spec)
        if first["library"] == "libssl":
            ssl_path, crypto_path = spec, spec.with_name("symbols-libcrypto.json")
        elif first["library"] == "libcrypto":
            crypto_path, ssl_path = spec, spec.with_name("symbols-libssl.json")
        else:
            raise CannotRun(
                f"cannot tell whether {spec} is the libssl or libcrypto list "
                f"(body.library={first['library']!r})"
            )
    elif spec.is_file():
        dynamic = _nm_defined(spec, dynamic=True)
        names = _names(dynamic)
        return {
            "libssl": {"symbols": names, "source": str(spec)},
            "libcrypto": {"symbols": names, "source": str(spec)},
        }
    else:
        raise CannotRun(f"authority symbol list is absent: {spec}")

    missing = [path for path in (ssl_path, crypto_path) if not path.is_file()]
    if missing:
        raise CannotRun(
            "authority symbol list is incomplete; missing "
            + ", ".join(str(path) for path in missing)
        )
    return {
        "libssl": _load_symbol_json(ssl_path),
        "libcrypto": _load_symbol_json(crypto_path),
    }


def _derive_watched(crypto_exports: set[str]) -> tuple[set[str], list[dict]]:
    """Return (watched names, per-regex counts) derived from the authority list."""
    watched: set[str] = set()
    per_pattern: list[dict] = []
    for label, pattern in WATCH_PATTERNS:
        regex = re.compile(pattern)
        matched = sorted(name for name in crypto_exports if regex.match(name))
        watched.update(matched)
        per_pattern.append({"regex": pattern, "count": len(matched)})
    if not watched:
        raise CannotRun(
            "the watched set is empty, so 'no crypto implementation' would pass "
            "vacuously; the authority libcrypto export list is unusable"
        )
    return watched, per_pattern


def _library_dirs(libssl: Path, libcrypto: Path) -> list[Path]:
    dirs = [libssl.parent, libcrypto.parent, Path.cwd()]
    for entry in os.environ.get("LD_LIBRARY_PATH", "").split(":"):
        if entry:
            dirs.append(Path(entry))
    dirs.extend(Path(entry) for entry in STANDARD_LIB_DIRS)
    for parent in ("/lib", "/usr/lib"):
        try:
            dirs.extend(path for path in Path(parent).iterdir() if path.is_dir())
        except OSError:
            continue
    seen: list[Path] = []
    for directory in dirs:
        if directory not in seen:
            seen.append(directory)
    return seen


def _locate(soname: str, dirs: list[Path]) -> Path | None:
    for directory in dirs:
        candidate = directory / soname
        if candidate.is_file():
            return candidate
    return None


def _resolve_system(
    needed: list[str],
    libcrypto: Path,
    libssl: Path,
) -> tuple[set[tuple[str, str | None]], set[str]]:
    """Return (system export tuples, names of unlocatable dependencies)."""
    crypto_soname = _soname(libcrypto) or CRYPTO_SONAME
    dirs = _library_dirs(libssl, libcrypto)
    exports: set[tuple[str, str | None]] = set()
    unlocated: list[str] = []
    for soname in needed:
        if soname in (crypto_soname, CRYPTO_SONAME):
            continue
        path = _locate(soname, dirs)
        if path is None:
            unlocated.append(soname)
            continue
        try:
            exports |= _nm_defined(path, dynamic=True)
        except CannotRun:
            unlocated.append(soname)
    return exports, set(unlocated)


def collect(libssl: Path, libcrypto: Path, authority_spec: Path) -> dict:
    _require_file(libssl)
    _require_file(libcrypto)
    _tool("readelf")
    _tool("nm")
    for path in (libssl, libcrypto):
        if not _has_symtab(path):
            raise CannotRun(
                f"{path} has no .symtab; a stripped artifact would make the "
                "implementation and duplicate checks pass vacuously"
            )

    authority = _load_authority_sets(authority_spec)
    watched, per_pattern = _derive_watched(authority["libcrypto"]["symbols"])

    libssl_dynamic = _nm_defined(libssl, dynamic=True)
    libssl_defined = _nm_defined(libssl, dynamic=False)
    libcrypto_dynamic = _nm_defined(libcrypto, dynamic=True)

    libssl_exports = _names(libssl_dynamic)
    libssl_all = _names(libssl_defined)
    crypto_exports = _names(libcrypto_dynamic)

    needed = _needed(libssl)

    crypto_versions = _version_nodes(libcrypto)
    crypto_versions.update(version for _, version in libcrypto_dynamic if version)

    system_exports, unlocated = _resolve_system(needed, libcrypto, libssl)
    system_names = _names(system_exports)

    undefined = _nm_undefined(libssl)
    crypto_required: list[tuple[str, str | None]] = []
    system_required: list[tuple[str, str | None]] = []
    weak_skipped = 0
    for name, version, weak in undefined:
        if weak:
            weak_skipped += 1
        elif version is not None and (
            version in crypto_versions or version.startswith(OPENSSL_VERSION_PREFIX)
        ):
            crypto_required.append((name, version))
        else:
            system_required.append((name, version))

    crypto_unresolved = [
        f"{name}@{version}" if version else name
        for name, version in crypto_required
        if (name, version) not in libcrypto_dynamic and name not in crypto_exports
    ]
    system_unresolved = [
        f"{name}@{version}" if version else name
        for name, version in system_required
        if (name, version) not in system_exports and name not in system_names
    ]
    unresolved = sorted(set(crypto_unresolved + system_unresolved))

    watched_defined = sorted(watched & libssl_all)
    duplicates = sorted(libssl_all & crypto_exports)

    authority_ssl = authority["libssl"]["symbols"]
    missing = sorted(authority_ssl - libssl_exports)
    extra = sorted(libssl_exports - authority_ssl)

    return {
        "libssl": str(libssl),
        "libcrypto": str(libcrypto),
        "libssl_sha256": _sha256(libssl),
        "libcrypto_sha256": _sha256(libcrypto),
        "authority_source": authority["libssl"]["source"],
        "authority_crypto_source": authority["libcrypto"]["source"],
        "needed": needed,
        "libssl_exports": len(libssl_exports),
        "libssl_defined": len(libssl_all),
        "libcrypto_exports": len(crypto_exports),
        "undefined_total": len(undefined),
        "resolved_libcrypto": len(crypto_required) - len(crypto_unresolved),
        "resolved_system": len(system_required) - len(system_unresolved),
        "weak_skipped": weak_skipped,
        "unlocated_dependencies": sorted(unlocated),
        "unresolved": unresolved,
        "watched_total": len(watched),
        "watched_patterns": per_pattern,
        "watched_defined": watched_defined,
        "duplicate_count": len(duplicates),
        "duplicate_top10": duplicates[:10],
        "authority_ssl": len(authority_ssl),
        "missing": missing,
        "extra": extra,
    }


def _result(assertion_id: str, passed: bool, detail: str, **extra) -> dict:
    return {
        "id": assertion_id,
        "status": "PASS" if passed else "FAIL",
        "detail": detail,
        **extra,
    }


def evaluate(data: dict, duplicate_baseline: int | None = None) -> list[dict]:
    results: list[dict] = []

    needed = data["needed"]
    results.append(
        _result(
            "needed-libcrypto",
            CRYPTO_SONAME in needed,
            f"{CRYPTO_SONAME} {'present' if CRYPTO_SONAME in needed else 'ABSENT'} "
            f"among {len(needed)} DT_NEEDED entries: {', '.join(needed) or '(none)'}",
            needed=needed,
        )
    )

    results.append(
        _result(
            "no-unresolved",
            not data["unresolved"],
            f"{data['undefined_total']} undefined; "
            f"{data['resolved_libcrypto']} resolved by libcrypto, "
            f"{data['resolved_system']} by libc/system, "
            f"{data['weak_skipped']} weak (not required), "
            f"{len(data['unresolved'])} unresolved"
            + (": " + ", ".join(data["unresolved"][:10]) if data["unresolved"] else "")
            + (
                "; unlocatable dependencies: "
                + ", ".join(data["unlocated_dependencies"])
                if data["unlocated_dependencies"]
                else ""
            ),
            resolved_libcrypto=data["resolved_libcrypto"],
            resolved_system=data["resolved_system"],
            unresolved=data["unresolved"],
        )
    )

    watched_defined = data["watched_defined"]
    results.append(
        _result(
            "no-crypto-implementation",
            not watched_defined,
            f"{data['watched_total']} watched authority libcrypto symbol(s) from "
            f"{len(data['watched_patterns'])} regex(es); "
            f"{len(watched_defined)} defined in libssl"
            + (": " + ", ".join(watched_defined[:10]) if watched_defined else ""),
            watched_total=data["watched_total"],
            watched_defined_count=len(watched_defined),
            watched_defined=watched_defined[:20],
            watched_patterns=data["watched_patterns"],
        )
    )

    results.append(
        _result(
            "authority-surface",
            not data["missing"] and not data["extra"],
            f"exported {data['libssl_exports']} vs authority {data['authority_ssl']}: "
            f"{len(data['missing'])} missing, {len(data['extra'])} extra"
            + (f"; missing: {', '.join(data['missing'][:10])}" if data["missing"] else "")
            + (f"; extra: {', '.join(data['extra'][:10])}" if data["extra"] else ""),
            missing=data["missing"],
            extra=data["extra"],
            libssl_exports=data["libssl_exports"],
            authority_exports=data["authority_ssl"],
        )
    )

    duplicate_count = data["duplicate_count"]
    duplicate_top = data["duplicate_top10"]
    if duplicate_baseline is None:
        duplicate_pass = duplicate_count == 0
        duplicate_detail = (
            f"{duplicate_count} symbol(s) defined in libssl that libcrypto "
            f"also exports"
            + ("; top: " + ", ".join(duplicate_top) if duplicate_top else "")
        )
    else:
        growth = duplicate_count - duplicate_baseline
        duplicate_pass = growth <= 0
        if growth > 0:
            verdict = f"GROWTH +{growth} beyond baseline {duplicate_baseline}"
        elif growth == 0:
            verdict = f"at recorded baseline {duplicate_baseline}"
        else:
            verdict = f"{-growth} below recorded baseline {duplicate_baseline}"
        duplicate_detail = (
            f"{duplicate_count} duplicate definition(s) expected in a monolithic "
            f"build; {verdict}"
            + ("; top: " + ", ".join(duplicate_top) if duplicate_top else "")
        )
    results.append(
        _result(
            "no-duplicate-definitions",
            duplicate_pass,
            duplicate_detail,
            duplicate_count=duplicate_count,
            duplicate_top10=duplicate_top,
            duplicate_baseline=duplicate_baseline,
        )
    )
    return results


def _apply_scope(
    results: list[dict], scope: str, duplicate_baseline: int | None = None
) -> None:
    if scope != "monolithic":
        return
    for result in results:
        if result["id"] not in SPLIT_ONLY_ASSERTIONS:
            continue
        # A baseline turns the duplicate assertion into a growth check, which is
        # meaningful for a monolithic artifact. `no-crypto-implementation` stays
        # NOT_RUN: a monolithic libssl is expected to define crypto bodies.
        if result["id"] == "no-duplicate-definitions" and duplicate_baseline is not None:
            result["detail"] = (
                "baseline-checked (monolithic duplicates expected): "
                + result["detail"]
            )
            continue
        result["status"] = "NOT_RUN"
        result["detail"] = (
            "NOT_RUN: split-only property, not asserted against the monolithic "
            "canonical artifact (--scope monolithic); " + result["detail"]
        )


def _print_report(
    data: dict, results: list[dict], code: int
) -> None:
    print("split-artifact-check: artifact report")
    print(f"  libssl    {data['libssl']}\n    sha256 {data['libssl_sha256']}")
    print(f"  libcrypto {data['libcrypto']}\n    sha256 {data['libcrypto_sha256']}")
    if data.get("identity_manifest"):
        print(f"  identity  {data['identity_manifest']} (sha256 matches)")
    print(f"  authority {data['authority_source']}")
    print(
        "  watched set derived from "
        f"{data['authority_crypto_source']}: {data['watched_total']} symbol(s) via "
        + ", ".join(
            f"{entry['regex']}={entry['count']}"
            for entry in data["watched_patterns"]
        )
    )
    print()
    for result in results:
        print(f"[{result['status']}] {result['id']}: {result['detail']}")
    passed = [result["id"] for result in results if result["status"] == "PASS"]
    deferred = [result["id"] for result in results if result["status"] == "NOT_RUN"]
    failed = [result["id"] for result in results if result["status"] == "FAIL"]
    print()
    if code == 0 and deferred:
        print(
            f"split-artifact-check: {len(passed)}/{len(results) - len(deferred)} "
            f"applicable assertion(s) pass; NOT_RUN (not applicable in this scope): "
            f"{', '.join(deferred)}"
        )
    elif code == 0:
        print(f"split-artifact-check: {len(results)}/{len(results)} assertions pass")
    else:
        print(
            f"split-artifact-check: FAIL "
            f"({len(failed)}/{len(results)}): {', '.join(failed)}"
        )


def _write_json(path: Path, data: dict, results: list[dict], code: int, scope: str) -> None:
    duplicate_baseline = next(
        (
            result.get("duplicate_baseline")
            for result in results
            if result["id"] == "no-duplicate-definitions"
        ),
        None,
    )
    report = {
        "tool": "split_artifact_check",
        "scope": scope,
        "duplicate_baseline": duplicate_baseline,
        "exit_code": code,
        "assertions": results,
        "artifacts": {
            "libssl": {"path": data["libssl"], "sha256": data["libssl_sha256"]},
            "libcrypto": {
                "path": data["libcrypto"],
                "sha256": data["libcrypto_sha256"],
            },
            "authority": {
                "libssl": data["authority_source"],
                "libcrypto": data["authority_crypto_source"],
            },
        },
        "watch_patterns": data["watched_patterns"],
        "watched_total": data["watched_total"],
        "counts": {
            "needed": data["needed"],
            "libssl_exports": data["libssl_exports"],
            "libssl_defined": data["libssl_defined"],
            "libcrypto_exports": data["libcrypto_exports"],
            "undefined_total": data["undefined_total"],
            "resolved_libcrypto": data["resolved_libcrypto"],
            "resolved_system": data["resolved_system"],
            "weak_skipped": data["weak_skipped"],
            "unresolved": data["unresolved"],
            "duplicate_count": data["duplicate_count"],
            "duplicate_top10": data["duplicate_top10"],
        },
    }
    try:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"split-artifact-check: WARNING: could not write {path}: {exc}")


def _resolve(arg: str | None, default: Path) -> Path:
    if arg is None:
        return default
    candidate = Path(arg)
    if candidate.is_file() or candidate.is_dir():
        return candidate
    alternative = REPO_ROOT / candidate
    return alternative if alternative.is_file() or alternative.is_dir() else candidate


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--libssl", default=None, help="path to libssl.so.3")
    ap.add_argument("--libcrypto", default=None, help="path to libcrypto.so.3")
    ap.add_argument(
        "--authority",
        default=None,
        help="authority symbol list: directory, symbols-*.json, or an ELF artifact",
    )
    ap.add_argument("--json", default=None, metavar="PATH", help="write a JSON report")
    ap.add_argument(
        "--identity",
        default=None,
        metavar="PATH",
        help="JSON manifest whose sha256 must match the libssl artifact before "
        "the assertions run; a mismatch is reported as identity-mismatch",
    )
    ap.add_argument(
        "--scope",
        choices=("split", "monolithic"),
        default="split",
        help="split (default) asserts all five properties; monolithic reports the "
        "two split-only properties NOT_RUN because a monolithic pair is expected "
        "to violate them",
    )
    ap.add_argument(
        "--duplicate-baseline",
        default=None,
        metavar="N|recorded",
        help="monolithic only: expected duplicate-definition count. 'recorded' "
        f"uses the recorded baseline ({RECORDED_MONOLITHIC_DUPLICATE_BASELINE}); "
        "the assertion then fails only when the count grows beyond it. Without "
        "this flag the assertion requires zero duplicates (split semantics).",
    )
    ap.add_argument(
        "--assertion",
        action="append",
        choices=ASSERTION_IDS,
        default=None,
        metavar="ID",
        help="report only this assertion (repeatable); default all five. Post-link "
        "callers select no-duplicate-definitions so an unrelated environment "
        "difference cannot mask the duplicate check",
    )
    args = ap.parse_args(argv)

    duplicate_baseline: int | None = None
    if args.duplicate_baseline is not None:
        if args.scope != "monolithic":
            ap.error(
                "--duplicate-baseline is a monolithic-build allowance; a split "
                "build must pass --scope split and require zero duplicates"
            )
        if args.duplicate_baseline == "recorded":
            duplicate_baseline = RECORDED_MONOLITHIC_DUPLICATE_BASELINE
        else:
            try:
                duplicate_baseline = int(args.duplicate_baseline)
            except ValueError:
                ap.error("--duplicate-baseline must be an integer or 'recorded'")
            if duplicate_baseline < 0:
                ap.error("--duplicate-baseline must be non-negative")

    libssl = _resolve(args.libssl, DEFAULT_LIBSL)
    libcrypto = _resolve(args.libcrypto, DEFAULT_LIBCRYPTO)
    authority = _resolve(args.authority, DEFAULT_AUTHORITY)
    json_path = Path(args.json) if args.json else None
    identity_path = Path(args.identity) if args.identity else None

    try:
        data = collect(libssl, libcrypto, authority)
        identity = _load_identity(identity_path) if identity_path is not None else None
    except CannotRun as exc:
        print(f"split-artifact-check: NOT_RUN: {exc}")
        if json_path is not None:
            try:
                json_path.write_text(
                    json.dumps(
                        {"tool": "split_artifact_check", "exit_code": 2, "error": str(exc)},
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            except OSError:
                pass
        return 2

    if identity is not None:
        expected = identity["sha256"].lower()
        actual = data["libssl_sha256"].lower()
        if expected != actual:
            results = [
                _result(
                    "identity-mismatch",
                    False,
                    f"artifact sha256 {actual} != manifest {expected} "
                    f"({identity_path}); assertions not run against a different "
                    "binary; rebuild, or update the manifest deliberately",
                    expected=expected,
                    actual=actual,
                )
            ]
            _print_report(data, results, 1)
            if json_path is not None:
                _write_json(json_path, data, results, 1, args.scope)
            return 1
        data["identity_manifest"] = str(identity_path)

    results = evaluate(data, duplicate_baseline)
    _apply_scope(results, args.scope, duplicate_baseline)
    if args.assertion:
        selected = set(args.assertion)
        results = [result for result in results if result["id"] in selected]
    code = 0 if all(result["status"] != "FAIL" for result in results) else 1
    _print_report(data, results, code)
    if json_path is not None:
        _write_json(json_path, data, results, code, args.scope)
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
