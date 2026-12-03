#!/usr/bin/env python3
"""ct_release_gate.py -- a fail-closed ctgrind release gate for a built pair.

Why this gate exists
--------------------
On 2026-12-03 a DSO-bound ctgrind run found a secret-dependent conditional
transfer in ``run_mont_ladder`` (``cmp %rcx,%rbx; jne`` at ``+0x1076``) that
existed only after optimisation.  A source test cannot cover that class: the
branch is manufactured by the compiler.  This gate makes the artefact-level
measurement a release step instead of a one-off finding.

What it does
------------
It takes an **already-built** ``libcrypto.so.3``/``libssl.so.3`` pair and the
SHA-256 digests it was told to expect.  It refuses to run against a path whose
digest it was not given; there is no implicit "current build".

It reuses the project's existing ctgrind drivers unchanged:

  * ``courts/phase18/timing/ct_bn.c``        -- ``modexp`` (and the existing
    ``modexp_len`` / ``cmpcmp`` / ``cmpnaive`` controls);
  * ``courts/phase18/timing/ct_rsa.c``       -- ``crt``, ``crt_exp``,
    ``crt_primes`` and ``noncrt`` (the four taint modes);
  * ``evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c`` --
    ML-KEM decapsulation (``--mode taint``);
  * ``courts/phase18/timing/ecdsa_ct.c``     -- ECDSA signing (``ecdsa``).

It also runs the **memory-borne canary** (``--canary-dso``, the ``memory``
build from ``forensics/mlkem-ct/build_canary.sh``).  A run in which the canary
does not fire is a failure, not a pass: without it a zero on the candidate
establishes nothing.

Carrier class (the only fatal taint class)
------------------------------------------
The gate fails when a memcheck error's **top frame** names a BN ladder or
masked-selection carrier -- ``run_mont_ladder``, ``select_window_digit``,
``mont_mul_*`` -- or the ML-KEM implicit-rejection carrier ``key::decap``.
That is the class of the 2026-12-03 catch.

Other tainted contexts are reported as ``residue`` and are **not** certified
clean by this gate.  In particular the ECDSA signing driver still reports
residue in nonce setup / ``fixed_base::typed_base_mul_x``; the gate surfaces
it and explicitly does not turn it into a pass.  The gate's claim is narrow:
the ladder/masked-select carrier class is absent at the named digests.

Exit codes
----------
  0  PASS       every entry point ran; no carrier context; every required
                control behaved (canary fired, positive control fired,
                negative control silent, length control fired without a
                carrier).
  1  FAIL       a carrier context appeared, the canary did not fire, a
                control misbehaved, or a driver did not complete.
  2  REFUSED    identity/tooling failure: a missing path, a digest not
                supplied or not matching, no valgrind/cc, not in the court,
                a fixture whose identity changed.  Refusal is not a pass.

This script does not build anything and does not choose a candidate.  Supply
the release pair and its digests; the release record keeps the table and the
logs.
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
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[2]

# The fixture the RSA driver has always used.  Pinned because the measurement
# is only meaningful on the same key.
RSA_FIXTURE = REPO_ROOT / "courts/phase18/timing/fixtures/rsa2048.der"
RSA_FIXTURE_SHA256 = (
    "e21dc60477d01d7524cbeb840f15f6d03abf043adebff811d0ad2a9d8fa4e4f1"
)

CT_BN = REPO_ROOT / "courts/phase18/timing/ct_bn.c"
CT_RSA = REPO_ROOT / "courts/phase18/timing/ct_rsa.c"
CT_ECDSA = REPO_ROOT / "courts/phase18/timing/ecdsa_ct.c"
MLKEM_HARNESS = (
    REPO_ROOT / "evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c"
)
DEFAULT_INCLUDE = REPO_ROOT / "artifacts/phase2/install/include"

# A memcheck error block's first frame.  Only the class named here is fatal.
CARRIER_RE = re.compile(
    r"(?:run_mont_ladder"
    r"|select_window_digit"
    r"|mont_mul(?:_[A-Za-z0-9_]+)?"
    r"|ml_kem::key::decap)"
)

SUMMARY_RE = re.compile(
    r"ERROR SUMMARY: (\d+) errors from (\d+) contexts"
)
MSG_RE = re.compile(
    r"^==\d+== (?:Conditional jump|Use of uninitialised|Jump to|"
    r"Syscall param|Invalid (?:read|write|free|jump))"
)
FRAME_RE = re.compile(r"^==\d+==\s+at 0x[0-9A-Fa-f]+: (.*)$")
DECAP_RE = re.compile(r"ml_kem::key::decap")


class Refusal(Exception):
    """An identity or tooling refusal: exit 2, never a pass."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class Failure(Exception):
    """A gate failure: exit 1."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class Row:
    kind: str           # "entry" or "control"
    name: str
    driver: str
    mode: str
    tainted: str
    errors: int = 0
    contexts: int = 0
    carrier: int = 0
    decap: int = 0
    exit_code: Optional[int] = None
    verdict: str = "NOT_RUN"
    log: str = ""
    stdout: str = ""

    @property
    def residue(self) -> int:
        return max(0, self.contexts - self.carrier)

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "name": self.name,
            "driver": self.driver,
            "mode": self.mode,
            "tainted": self.tainted,
            "errors": self.errors,
            "contexts": self.contexts,
            "carrier_contexts": self.carrier,
            "decap_contexts": self.decap,
            "residue_contexts": self.residue,
            "valgrind_exit": self.exit_code,
            "verdict": self.verdict,
            "log": self.log,
            "stdout": self.stdout,
        }


@dataclass
class Report:
    subject: dict = field(default_factory=dict)
    canary: dict = field(default_factory=dict)
    rows: list = field(default_factory=list)
    verdict: str = "NOT_RUN"
    exit_code: Optional[int] = None
    refusal: Optional[dict] = None
    failure: Optional[dict] = None
    started: str = ""
    finished: str = ""
    carrier_class: list = field(default_factory=lambda: [
        "run_mont_ladder",
        "select_window_digit",
        "mont_mul_*",
        "ml_kem::key::decap",
    ])

    def as_dict(self) -> dict:
        return {
            "gate": "ct-release-gate",
            "subject": self.subject,
            "canary": self.canary,
            "carrier_class": self.carrier_class,
            "rows": [r.as_dict() for r in self.rows],
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "refusal": self.refusal,
            "failure": self.failure,
            "started": self.started,
            "finished": self.finished,
        }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def normalise_digest(raw: str) -> str:
    d = raw.strip().lower()
    if d.startswith("sha256:"):
        d = d[len("sha256:"):]
    if not re.fullmatch(r"[0-9a-f]{64}", d):
        raise Refusal("RG_CT_DIGEST_MALFORMED", f"not a SHA-256 hex digest: {raw!r}")
    return d


def require_file(path: Path, code: str, what: str) -> Path:
    if not path.is_file():
        raise Refusal(code, f"{what} not found: {path}")
    return path


def check_digest(path: Path, expected: str, code: str, what: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise Refusal(
            code,
            f"{what} digest mismatch: given {expected}, file is {actual} ({path})",
        )
    return actual


def check_tools() -> None:
    if not Path("/.dockerenv").exists():
        raise Refusal(
            "RG_CT_NOT_IN_COURT",
            "run this gate inside the court (docker/openssl-rs-court.sh); "
            "nothing executes on the host",
        )
    for tool, code in (
        ("valgrind", "RG_CT_VALGRIND_MISSING"),
        ("cc", "RG_CT_CC_MISSING"),
        ("ldd", "RG_CT_LDD_MISSING"),
    ):
        if shutil.which(tool) is None:
            raise Refusal(code, f"{tool} is not installed in this court")


def compile_driver(src: Path, out: Path, include: Path, libdir: Path,
                   extra: list[str]) -> None:
    cmd = [
        "cc", "-D_GNU_SOURCE", "-O1", "-g",
        "-Wno-deprecated-declarations",
        *extra,
        f"-I{include}",
        str(src),
        f"-L{libdir}",
        f"-Wl,-rpath,{libdir}",
        "-l:libcrypto.so.3",
        "-ldl",
        "-o", str(out),
    ]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        raise Failure(
            "RG_CT_COMPILE_FAILED",
            f"cc failed for {src.name}:\n{proc.stdout[-4000:]}",
        )


def stage_subject(name: str, libcrypto: Path, libssl: Path,
                  workdir: Path) -> Path:
    libdir = workdir / name / "lib"
    libdir.mkdir(parents=True, exist_ok=True)
    for link, target in (("libcrypto.so.3", libcrypto), ("libssl.so.3", libssl)):
        dest = libdir / link
        if dest.is_symlink() or dest.exists():
            dest.unlink()
        dest.symlink_to(Path(target).resolve())
    return libdir


def check_link(binary: Path, libdir: Path, libcrypto: Path) -> None:
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(libdir)
    proc = subprocess.run(["ldd", str(binary)], env=env, cwd=REPO_ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True)
    mapped = None
    for line in proc.stdout.splitlines():
        if "libcrypto.so.3" in line and "=>" in line:
            mapped = line.split("=>", 1)[1].strip().split(" ")[0]
            break
    if mapped is None:
        raise Failure("RG_CT_LINK_UNBOUND", f"ldd shows no libcrypto.so.3 for {binary}")
    if Path(mapped).resolve() != Path(libcrypto).resolve():
        raise Failure(
            "RG_CT_LINK_UNBOUND",
            f"{binary.name} maps {mapped}, not the supplied {libcrypto}",
        )


def parse_summary(log: Path) -> tuple[int, int]:
    text = log.read_text(errors="replace")
    matches = SUMMARY_RE.findall(text)
    if not matches:
        raise Failure("RG_CT_VALGRIND_NO_SUMMARY", f"no ERROR SUMMARY in {log}")
    errors, contexts = matches[-1]
    return int(errors), int(contexts)


def top_frames(log: Path):
    want = False
    with open(log, errors="replace") as f:
        for line in f:
            if MSG_RE.match(line):
                want = True
                continue
            if want:
                m = FRAME_RE.match(line)
                if m:
                    yield m.group(1)
                    want = False


def count_carriers(log: Path) -> int:
    return sum(1 for frame in top_frames(log) if CARRIER_RE.search(frame))


def count_decap(log: Path) -> int:
    return sum(1 for frame in top_frames(log) if DECAP_RE.search(frame))


def check_loaded(stdout: Path, expected: Path, what: str) -> None:
    """Require the dlopen harness to have mapped exactly the supplied library."""
    loaded = None
    foreign = None
    for line in stdout.read_text(errors="replace").splitlines():
        if line.startswith("LOADED realpath="):
            loaded = line.split("=", 1)[1].split(" ", 1)[0]
        elif line.startswith("FOREIGN libcrypto="):
            foreign = line.split("=", 1)[1].strip()
    if loaded is None or Path(loaded).resolve() != Path(expected).resolve():
        raise Failure(
            "RG_CT_NOT_MAPPED",
            f"{what}: mapped {loaded!r}, not {expected}",
        )
    if foreign != "0":
        raise Failure(
            "RG_CT_FOREIGN_LIBCRYPTO",
            f"{what}: FOREIGN libcrypto={foreign}",
        )


def run_valgrind(binary: Path, args: list[str], libdir: Optional[Path],
                 log: Path, stdout: Path, timeout: int) -> int:
    cmd = [
        "valgrind", "--tool=memcheck", "--error-exitcode=99",
        "--leak-check=no", "--error-limit=no", "--num-callers=8",
        f"--log-file={log}", str(binary), *args,
    ]
    env = os.environ.copy()
    if libdir is not None:
        env["LD_LIBRARY_PATH"] = str(libdir)
    started = time.time()
    with open(stdout, "wb") as f:
        try:
            proc = subprocess.run(cmd, cwd=REPO_ROOT, env=env, stdout=f,
                                  stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Failure(
                "RG_CT_TIMEOUT",
                f"{binary.name} exceeded {timeout}s (log {log})",
            )
    elapsed = time.time() - started
    print(
        f"  ran {binary.name} {' '.join(args)} -> exit {proc.returncode} "
        f"in {elapsed:.1f}s",
        file=sys.stderr,
    )
    if proc.returncode not in (0, 99):
        raise Failure(
            "RG_CT_VALGRIND_EXIT",
            f"{binary.name} {' '.join(args)} exited {proc.returncode} "
            f"(expected 0 or 99); see {stdout}",
        )
    return proc.returncode


def expect_marker(stdout: Path, pattern: str, what: str) -> None:
    text = stdout.read_text(errors="replace")
    if not re.search(pattern, text, re.MULTILINE):
        raise Failure(
            "RG_CT_DRIVER_INCOMPLETE",
            f"{what}: expected {pattern!r} in {stdout}",
        )


def subject_rows(workdir: Path, libdir: Path,
                 include: Path) -> dict[str, Path]:
    """Compile the drivers against one subject and return their paths."""
    out = workdir / "bin"
    out.mkdir(parents=True, exist_ok=True)
    bins = {
        "ct_bn": out / "ct_bn",
        "ct_rsa": out / "ct_rsa",
        "ecdsa_ct": out / "ecdsa_ct",
    }
    compile_driver(CT_BN, bins["ct_bn"], include, libdir, [])
    compile_driver(CT_RSA, bins["ct_rsa"], include, libdir, [])
    compile_driver(CT_ECDSA, bins["ecdsa_ct"], include, libdir, [])
    for b in bins.values():
        check_link(b, libdir, Path(libdir / "libcrypto.so.3").resolve())
    return bins


def run_subject(name: str, libcrypto: Path, libssl: Path, include: Path,
                canary: Path, rsa_key: Path, workdir: Path,
                timeout: int) -> list[Row]:
    libdir = stage_subject(name, libcrypto, libssl, workdir)
    bins = subject_rows(workdir, libdir, include)
    # The ML-KEM harness dlopen()s the library explicitly; compile it once.
    mlkem = workdir / "bin" / "pfp31_mlkem"
    compile_driver(MLKEM_HARNESS, mlkem, include, libdir, [])
    logs = workdir / name
    logs.mkdir(parents=True, exist_ok=True)

    rows: list[Row] = []

    def entry(row: Row, args: list[str], use_libdir: Optional[Path],
              marker: str) -> Row:
        log = logs / f"{row.name}.log"
        stdout = logs / f"{row.name}.stdout"
        row.log = str(log)
        row.stdout = str(stdout)
        row.exit_code = run_valgrind(
            bins[row.driver] if row.driver in bins else mlkem,
            args, use_libdir, log, stdout, timeout,
        )
        expect_marker(stdout, marker, row.name)
        row.errors, row.contexts = parse_summary(log)
        row.carrier = count_carriers(log)
        row.decap = count_decap(log)
        rows.append(row)
        return row

    # --- secret entry points -------------------------------------------------
    entry(Row("entry", "bn-modexp", "ct_bn", "modexp",
              "BN_mod_exp_mont_consttime, exponent contents"),
          ["modexp"], libdir,
          r"^ctgrind\.modexp\.returned=1$")
    entry(Row("entry", "rsa-crt", "ct_rsa", "crt",
              "RSA_private_encrypt CRT, p,q,d,dmp1,dmq1"),
          ["crt", str(rsa_key)], libdir,
          r"^ctrsa\.crt\.returned=1$")
    entry(Row("entry", "rsa-crt-exp", "ct_rsa", "crt_exp",
              "RSA CRT, d,dmp1,dmq1"),
          ["crt_exp", str(rsa_key)], libdir,
          r"^ctrsa\.crt_exp\.returned=1$")
    entry(Row("entry", "rsa-crt-primes", "ct_rsa", "crt_primes",
              "RSA CRT, p,q"),
          ["crt_primes", str(rsa_key)], libdir,
          r"^ctrsa\.crt_primes\.returned=1$")
    entry(Row("entry", "rsa-noncrt", "ct_rsa", "noncrt",
              "RSA non-CRT, d"),
          ["noncrt", str(rsa_key)], libdir,
          r"^ctrsa\.noncrt\.returned=1$")
    entry(Row("entry", "ecdsa-sign", "ecdsa_ct", "ecdsa",
              "ECDSA_do_sign, message digest"),
          ["ecdsa"], libdir,
          r"^ecdsa_ct\.ecdsa\.returned=1$")
    mlkem_row = entry(
        Row("entry", "mlkem-decap", "pfp31_mlkem", "taint",
            "ML-KEM decapsulation, FIPS 203 seed"),
        ["--lib", str(libcrypto), "--mode", "taint", "--param", "512"],
        None,
        r"^RESULT mode=taint .* ok=1(?: |$)",
    )
    check_loaded(Path(mlkem_row.stdout), libcrypto, "mlkem-decap")

    # --- controls ------------------------------------------------------------
    entry(Row("control", "control-bn-cmpcmp", "ct_bn", "cmpcmp",
              "negative control: CRYPTO_memcmp"),
          ["cmpcmp"], libdir,
          r"^ctgrind\.cmpcmp\.returned=1$")
    entry(Row("control", "control-bn-cmpnaive", "ct_bn", "cmpnaive",
              "positive control: deliberately leaky comparator"),
          ["cmpnaive"], libdir,
          r"^ctgrind\.cmpnaive\.returned=1$")
    entry(Row("control", "control-length-taint", "ct_bn", "modexp_len",
              "length-taint sensitivity: exponent length"),
          ["modexp_len"], libdir,
          r"^ctgrind\.modexp_len\.returned=1$")
    canary_row = Row("control", "control-canary-B", "pfp31_mlkem", "taint",
                     "memory-borne canary (must fire)")
    canary_log = logs / "control-canary-B.log"
    canary_stdout = logs / "control-canary-B.stdout"
    canary_row.log = str(canary_log)
    canary_row.stdout = str(canary_stdout)
    canary_row.exit_code = run_valgrind(
        mlkem,
        ["--lib", str(canary), "--mode", "taint", "--param", "512"],
        None, canary_log, canary_stdout, timeout,
    )
    expect_marker(canary_stdout, r"^TAINT name=kem-seed bytes=64$",
                  "control-canary-B")
    expect_marker(canary_stdout, r"^RESULT mode=taint .* ok=1(?: |$)",
                  "control-canary-B")
    check_loaded(canary_stdout, canary, "control-canary-B")
    canary_row.errors, canary_row.contexts = parse_summary(canary_log)
    canary_row.carrier = count_carriers(canary_log)
    canary_row.decap = count_decap(canary_log)
    rows.append(canary_row)
    return rows


def judge(rows: list[Row]) -> None:
    by_name = {r.name: r for r in rows}

    # Every entry point: no carrier.
    for r in rows:
        if r.kind != "entry":
            continue
        if r.carrier > 0:
            r.verdict = "CARRIER"
        elif r.name == "bn-modexp" and r.errors != 0:
            r.verdict = "FAIL"
        else:
            r.verdict = "PASS"

    # Controls must behave as the instrument's contract says.
    neg = by_name["control-bn-cmpcmp"]
    neg.verdict = "PASS" if neg.errors == 0 else "FAIL"
    pos = by_name["control-bn-cmpnaive"]
    pos.verdict = "FIRED" if pos.errors > 0 else "FAIL"
    length = by_name["control-length-taint"]
    if length.errors == 0:
        length.verdict = "FAIL"
    elif length.carrier > 0:
        length.verdict = "CARRIER"
    else:
        length.verdict = "PASS"
    canary = by_name["control-canary-B"]
    canary.verdict = "FIRED" if canary.decap > 0 else "FAIL"


def print_table(rows: list[Row]) -> None:
    header = (
        f"{'entry point':<24} {'kind':<8} {'mode':<10} {'tainted':<46} "
        f"{'errors':>8} {'ctx':>5} {'carrier':>7} {'decap':>5} "
        f"{'residue':>7}  verdict"
    )
    print()
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{r.name:<24} {r.kind:<8} {r.mode:<10} {r.tainted:<46} "
            f"{r.errors:>8} {r.contexts:>5} {r.carrier:>7} {r.decap:>5} "
            f"{r.residue:>7}  {r.verdict}"
        )
    print()


def run(args: argparse.Namespace) -> Report:
    report = Report(started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    try:
        check_tools()
        libcrypto = require_file(
            Path(args.libcrypto).resolve(), "RG_CT_LIBCRYPTO_MISSING", "libcrypto"
        )
        libssl = require_file(
            Path(args.libssl).resolve(), "RG_CT_LIBSSL_MISSING", "libssl"
        )
        canary = require_file(
            Path(args.canary_dso).resolve(), "RG_CT_CANARY_MISSING",
            "memory-borne canary DSO",
        )
        include = Path(args.include).resolve() if args.include else DEFAULT_INCLUDE
        if not include.is_dir():
            raise Refusal(
                "RG_CT_INCLUDE_MISSING",
                f"OpenSSL include directory not found: {include}",
            )
        rsa_key = require_file(
            Path(args.rsa_key).resolve() if args.rsa_key else RSA_FIXTURE,
            "RG_CT_RSA_FIXTURE_MISSING", "RSA fixture",
        )

        crypto_digest = normalise_digest(args.libcrypto_sha256)
        ssl_digest = normalise_digest(args.libssl_sha256)
        canary_digest = normalise_digest(args.canary_sha256)

        report.subject = {
            "libcrypto": str(libcrypto),
            "libcrypto_sha256": check_digest(
                libcrypto, crypto_digest, "RG_CT_LIBCRYPTO_DIGEST",
                "libcrypto",
            ),
            "libssl": str(libssl),
            "libssl_sha256": check_digest(
                libssl, ssl_digest, "RG_CT_LIBSSL_DIGEST", "libssl",
            ),
        }
        report.canary = {
            "path": str(canary),
            "sha256": check_digest(
                canary, canary_digest, "RG_CT_CANARY_DIGEST", "canary",
            ),
        }
        if report.canary["sha256"] == report.subject["libcrypto_sha256"]:
            raise Refusal(
                "RG_CT_CANARY_IS_SUBJECT",
                "the canary and the subject are the same DSO; the canary is a "
                "separate memory-borne control, not the candidate",
            )
        fixture_digest = sha256_file(rsa_key)
        if rsa_key == RSA_FIXTURE and fixture_digest != RSA_FIXTURE_SHA256:
            raise Refusal(
                "RG_CT_RSA_FIXTURE_CHANGED",
                f"{rsa_key} is {fixture_digest}, expected {RSA_FIXTURE_SHA256}",
            )
        report.subject["rsa_fixture"] = str(rsa_key)
        report.subject["rsa_fixture_sha256"] = fixture_digest

        if args.workdir:
            workdir = Path(args.workdir).resolve()
        else:
            scratch = REPO_ROOT / "court/tmp"
            scratch.mkdir(parents=True, exist_ok=True)
            workdir = Path(tempfile.mkdtemp(prefix="ct-release-gate-", dir=str(scratch)))
        workdir.mkdir(parents=True, exist_ok=True)
        report.subject["workdir"] = str(workdir)

        print(f"ct-release-gate: subject libcrypto={report.subject['libcrypto_sha256']}",
              file=sys.stderr)
        print(f"ct-release-gate: subject libssl={report.subject['libssl_sha256']}",
              file=sys.stderr)
        print(f"ct-release-gate: canary={report.canary['sha256']}",
              file=sys.stderr)

        rows = run_subject(
            "subject", libcrypto, libssl, include, canary, rsa_key,
            workdir, args.timeout,
        )
        report.rows = rows
        judge(rows)
        print_table(rows)
        sys.stdout.flush()

        bad = [r for r in rows if r.verdict in ("CARRIER", "FAIL")]
        if bad:
            names = ", ".join(r.name for r in bad)
            report.verdict = "FAIL"
            report.exit_code = 1
            report.failure = {
                "code": "RG_CT_CARRIER_OR_CONTROL",
                "detail": f"failing rows: {names}",
            }
            print(
                f"ct-release-gate: FAIL -- carrier/control failure in: {names}",
                file=sys.stderr,
            )
            return report

        report.verdict = "PASS"
        report.exit_code = 0
        print(
            "ct-release-gate: PASS -- no carrier in the declared class at the "
            "named digests; the memory-borne canary fired; residue is reported "
            "above and is not certified clean",
            file=sys.stderr,
        )
        return report
    except Refusal as e:
        report.verdict = "REFUSED"
        report.exit_code = 2
        report.refusal = {"code": e.code, "detail": e.detail}
        print(f"REFUSED {e.code} {e.detail}", file=sys.stderr)
        return report
    except Failure as e:
        report.verdict = "FAIL"
        report.exit_code = 1
        report.failure = {"code": e.code, "detail": e.detail}
        print(f"FAIL {e.code} {e.detail}", file=sys.stderr)
        return report
    finally:
        report.finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ct_release_gate.py",
        description=(
            "Fail-closed ctgrind release gate for an already-built "
            "libcrypto/libssl pair.  Supply every digest; there is no implicit "
            "current build."
        ),
    )
    p.add_argument("--libcrypto", required=True,
                   help="path to the built libcrypto.so.3")
    p.add_argument("--libcrypto-sha256", required=True,
                   help="SHA-256 the gate must find on --libcrypto")
    p.add_argument("--libssl", required=True,
                   help="path to the built libssl.so.3 of the same release")
    p.add_argument("--libssl-sha256", required=True,
                   help="SHA-256 the gate must find on --libssl")
    p.add_argument("--canary-dso", required=True,
                   help="memory-borne canary DSO (build_canary.sh ... memory)")
    p.add_argument("--canary-sha256", required=True,
                   help="SHA-256 the gate must find on --canary-dso")
    p.add_argument("--rsa-key", default=None,
                   help="RSA DER fixture (default: courts/phase18/timing/fixtures/rsa2048.der)")
    p.add_argument("--include", default=None,
                   help="OpenSSL include directory (default: artifacts/phase2/install/include)")
    p.add_argument("--workdir", default=None,
                   help="directory for logs and instrument binaries")
    p.add_argument("--timeout", type=int, default=900,
                   help="per-valgrind-run timeout in seconds (default: 900)")
    p.add_argument("--json", default=None,
                   help="write the machine-readable report to this path")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    report = run(args)
    if args.json:
        Path(args.json).write_text(json.dumps(report.as_dict(), indent=2) + "\n")
    return report.exit_code if report.exit_code is not None else 2


if __name__ == "__main__":
    sys.exit(main())
