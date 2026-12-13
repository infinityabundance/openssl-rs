#!/usr/bin/env python3
"""Controls for the graduation-claim consistency check.

Behaviours proven against in-memory fixtures so no repository document is
touched:

* a graduation claim with no receipt is a finding;
* a graduation claim citing a receipt whose ``safe_compatible`` is ``false`` is
  a finding;
* a ``true`` receipt is still a finding unless it is population-wide with the
  ``pass + fail + scoped == population`` invariant, bound to the current
  identity, and not superseded/refuted;
* refutation text (``not``/``retracted``/``no SAFE_COMPATIBLE``) is not a
  positive assertion and passes;
* headings, table column definitions, claim-algebra identifiers and bare
  quotations of the token are not assertions;
* a historical exemption is substring-scoped: a different graduation claim in
  the same file is still a finding;
* a stale or malformed exemption is itself rejected.

Run by name:

    python3 -m unittest forensics.tools.tests.test_claim_consistency -v
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import claim_consistency as cc  # noqa: E402

#: A fixed candidate/current digest and tree digest for the in-memory controls.
_DIGEST = "d" * 64
_TREE_DIGEST = "c" * 64

# --- minimal ELF64 builder (no external tools) -------------------------------
# Copied from ``test_build_equivalence`` so the recomputation controls exercise
# real executable sections over retained bytes.
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_PROGBITS = 1
SHT_NOTE = 7
SHT_NOBITS = 8
NT_GNU_BUILD_ID = 3
EHDR64 = "<16sHHIQQQIHHHHHH"
SHDR64 = "<IIQQQQIIQQ"


def _align(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _note(build_id: str) -> bytes:
    desc = bytes.fromhex(build_id)
    name = b"GNU\0"

    def pad(blob: bytes) -> bytes:
        return blob + b"\0" * ((4 - len(blob) % 4) % 4)

    return (struct.pack("<III", len(name), len(desc), NT_GNU_BUILD_ID)
            + pad(name) + pad(desc))


def _make_elf(sections: list[dict]) -> bytes:
    """Build a minimal little-endian ELF64 with the given named sections."""
    entries = [dict(name="", type=0, flags=0, content=b"")] + sections + [
        dict(name=".shstrtab", type=3, flags=0, content=None)]
    shstr = b"\0"
    name_off: dict[str, int] = {}
    for entry in entries:
        name = entry["name"]
        if name not in name_off:
            name_off[name] = len(shstr)
            shstr += name.encode() + b"\0"
    entries[-1]["content"] = shstr

    offset = 64
    blobs: list[tuple[int, bytes]] = []
    shdrs: list[tuple] = []
    for entry in entries:
        sh_type = entry["type"]
        if sh_type == SHT_NOBITS:
            sh_offset = offset
            payload = b""
            size = entry.get("size", 0)
        else:
            offset = _align(offset, 8)
            sh_offset = offset
            payload = entry.get("content") or b""
            size = len(payload)
            offset += len(payload)
        blobs.append((sh_offset, payload))
        shdrs.append((name_off[entry["name"]], sh_type, entry.get("flags", 0),
                      0, sh_offset, size, 0, 0, 1, 0))

    shoff = _align(offset, 8)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    out = bytearray(struct.pack(
        EHDR64, ident, 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64,
        len(entries), len(entries) - 1))
    for sh_offset, payload in blobs:
        if not payload:
            continue
        if len(out) < sh_offset:
            out.extend(b"\0" * (sh_offset - len(out)))
        out[sh_offset:sh_offset + len(payload)] = payload
    if len(out) < shoff:
        out.extend(b"\0" * (shoff - len(out)))
    for header in shdrs:
        out.extend(struct.pack(SHDR64, *header))
    return bytes(out)


def _exec_dso(text: bytes, build_id: str, *, comment: bytes = b"toolchain",
              debug: bool = False) -> bytes:
    sections = [
        dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
             content=_note(build_id)),
        dict(name=".init", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\x48\x83\xec\x08\xe8\x00\x00\x00\x00\x48\x83\xc4\x08\xc3"),
        dict(name=".plt", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\xff\x25\x00\x00\x00\x00\x68\x00\x00\x00\x00\xe9\x00\x00\x00\x00"),
        dict(name=".plt.got", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\xff\x25\x00\x00\x00\x00\x66\x90"),
        dict(name=".text", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=text),
        dict(name=".fini", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\x48\x83\xc4\x08\xc3"),
        dict(name=".comment", type=SHT_PROGBITS, flags=0, content=comment),
        dict(name=".data", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_WRITE,
             content=b"DATA"),
        dict(name=".bss", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE,
             size=0x20),
    ]
    if debug:
        sections.append(dict(name=".debug_info", type=SHT_PROGBITS, flags=0,
                             content=b"DEBUG-INFO"))
    return _make_elf(sections)


BUILD_ID_RELEASE = "00112233445566778899aabbccddeeff"
BUILD_ID_CLOSURE = "ffeeddccbbaa99887766554433221100"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ClaimConsistencyControls(unittest.TestCase):
    def test_graduation_with_no_receipt_fails(self):
        texts = {"docs/FIXTURE.md": "The family was graduated SAFE_COMPATIBLE.\n"}
        assertions = cc.scan(texts, cc.MemoryLookup())
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)
        self.assertIn("no graduation receipt", assertions[0].problem)

    def test_graduation_with_false_receipt_fails(self):
        texts = {
            "docs/FIXTURE.md": (
                "The family was graduated SAFE_COMPATIBLE; see receipt.\n"
                "Receipt: docs/CLOSURE-AB-RUN-1.md\n"
            ),
        }
        receipts = {
            "docs/CLOSURE-AB-RUN-1.md": (
                "verdict.safe_compatible: false\n"
            ),
        }
        assertions = cc.scan(texts, cc.MemoryLookup(md=receipts))
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)
        self.assertIn("safe_compatible='false'", assertions[0].problem)

    def test_refutation_text_passes(self):
        texts = {
            "docs/FIXTURE.md": (
                "SAFE_COMPATIBLE is not established; the graduation was "
                "retracted.\n"
            ),
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    @staticmethod
    def _current_identity(**overrides):
        """A current identity whose install and tree digests are established."""
        values = {
            "head": "test-head",
            "current_install_digest": _DIGEST,
            "current_build_relevant_digest": _TREE_DIGEST,
            "ancestor_checker": lambda _commit: True,
        }
        values.update(overrides)
        return cc.RepoIdentity(**values)

    @staticmethod
    def _admissible_receipt() -> str:
        """A receipt that records every admissibility fact, including identity."""
        return (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            f"libcrypto_so_3_sha256: {_DIGEST}\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )

    def _one_assertion(self, receipt: str, identity=None):
        texts = {
            "docs/FIXTURE.md": (
                "Graduated SAFE_COMPATIBLE.\n"
                "Receipt: docs/CLOSURE-AB-RUN-1.md\n"
            ),
        }
        receipts = {"docs/CLOSURE-AB-RUN-1.md": receipt}
        if identity is None:
            identity = self._current_identity()
        assertions = cc.scan(
            texts, cc.MemoryLookup(md=receipts, identity=identity))
        self.assertEqual(len(assertions), 1)
        return assertions[0]

    def test_true_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_true_but_not_population_wide_fails(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("not population-wide", assertion.problem)

    def test_population_wide_without_invariant_fails(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("population invariant", assertion.problem)

    def test_population_invariant_must_hold(self):
        receipt = self._admissible_receipt().replace(
            "= 2,514", "= 2,515"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("does not hold", assertion.problem)

    def test_superseded_true_receipt_fails(self):
        receipt = "This run was refuted.\n" + self._admissible_receipt()
        assertion = self._one_assertion(receipt)
        self.assertIn("superseded/refuted", assertion.problem)

    def test_superseded_section_fails(self):
        padding = "".join(f"note {index}\n" for index in range(45))
        receipt = (
            self._admissible_receipt()
            + padding
            + "## Superseded\nThis record was withdrawn.\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("Superseded section", assertion.problem)

    def test_true_population_wide_current_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_true_population_wide_not_current_fails(self):
        # Ancestry is not qualification: an identity with no current digest does
        # not admit a source-commit-only receipt.
        identity = cc.RepoIdentity(
            head="deadbeef", ancestor_checker=lambda _commit: True
        )
        assertion = self._one_assertion(self._admissible_receipt(), identity)
        self.assertIn("ancestry is not qualification", assertion.problem)

    def test_json_receipt_passes_when_admissible(self):
        texts = {
            "docs/FIXTURE.md": (
                "Graduated SAFE_COMPATIBLE.\n"
                "Receipt: docs/receipt.json\n"
            ),
        }
        js = {
            "docs/receipt.json": json.dumps({
                "verdict": {"safe_compatible": True},
                "closure_discipline": {
                    "exclusion_population": "streamed-population",
                    "population": 2514,
                    "pass": 2447,
                    "fail": 27,
                    "scoped": 40,
                },
                "candidate_identity": {"libcrypto_so_3_sha256": _DIGEST},
                "source_commit":
                    "4b7225d1a0b4091236d1d915a28ea041439fc9a7",
            }),
        }
        assertions = cc.scan(
            texts,
            cc.MemoryLookup(js=js, identity=self._current_identity()))
        self.assertEqual(len(assertions), 1)
        self.assertIsNone(assertions[0].problem)

    def test_historical_false_does_not_override_verdict(self):
        # Receipts narrate superseded runs before their own verdict row; the
        # authoritative `verdict.safe_compatible` row must win.
        text = (
            "A prior run had safe_compatible **`false`**.\n"
            "| verdict.safe_compatible | **`true`** |\n"
        )
        self.assertEqual(cc.extract_safe_compatible(text), "true")

    def test_no_safe_compatible_negation(self):
        texts = {
            "docs/FIXTURE.md": (
                "- **no `SAFE_COMPATIBLE`** graduation for any consumer family;\n"
                "- No `SAFE_COMPATIBLE` family graduation.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_risk_acceptance_negation(self):
        texts = {
            "docs/FIXTURE.md": (
                "b85c was reclassified `RISK_ACCEPTED`, not issued "
                "SAFE_COMPATIBLE.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_heading_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": "## SAFE_COMPATIBLE issued for ssh at b85c\n"
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_table_column_definition_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "| state | meaning |\n"
                "|---|---|\n"
                "| `SAFE_COMPATIBLE` | the closure is discharged |\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_claim_algebra_identifier_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "The code is `EG_SAFE_COMPATIBLE_CLOSURE_UNBOUND`, a "
                "graduation refusal.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_quoted_token_without_verb_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "(`ESTABLISHED`, `SAFE_COMPATIBLE`) or a graduation modality.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_quoted_token_with_adjacent_verb_is_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": "The family was recorded `SAFE_COMPATIBLE`, graduated.\n"
        }
        assertions = cc.scan(texts, cc.MemoryLookup())
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)

    def test_exemption_is_substring_scoped(self):
        # The historical line is exempted; a different graduation claim in the
        # same file is not, because the exemption matches a substring only.
        qualifying = "issued for `ssh` at candidate b85c"
        texts = {
            "docs/FIXTURE.md": (
                "2026-11-17 — `SAFE_COMPATIBLE` issued for `ssh` at candidate "
                "b85c.\n"
                "The family was graduated SAFE_COMPATIBLE.\n"
            )
        }
        exemptions = ((
            "docs/FIXTURE.md",
            qualifying,
            "historical record",
            "docs/STATUS.md",
        ),)
        assertions = cc.scan(texts, cc.MemoryLookup(), exemptions=exemptions)
        self.assertEqual(len(assertions), 1)
        self.assertIn("graduated SAFE_COMPATIBLE", assertions[0].text)

    def test_exemption_verification_accepts_live_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", "historical",
                "docs/STATUS.md",
            ),)
            self.assertEqual(cc.verify_exemptions(root, exemptions), [])

    def test_exemption_verification_rejects_stale_substring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "different text\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "absent text", "historical", "docs/STATUS.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("stale", problems[0])

    def test_exemption_verification_rejects_missing_superseded_by(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", "historical",
                "docs/MISSING.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("superseded_by", problems[0])

    def test_exemption_verification_rejects_empty_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", " ", "docs/STATUS.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("reason is empty", problems[0])

    # --- Exact identity or a verified equivalence witness (M4) ---

    def _source_only_receipt(self) -> str:
        """The admissible receipt with its exact candidate digest removed."""
        lines = [line for line in self._admissible_receipt().splitlines()
                 if "libcrypto_so_3_sha256" not in line]
        return "\n".join(lines) + "\n"

    def test_ancestor_commit_without_exact_digest_fails(self):
        # A source commit that is an ancestor of HEAD is provenance, not
        # qualification: with no exact digest the receipt is inadmissible.
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=None,
            ancestor_checker=lambda _commit: True)
        assertion = self._one_assertion(self._source_only_receipt(), identity)
        self.assertIsNotNone(assertion.problem)
        self.assertIn("ancestry is not qualification", assertion.problem)

    def test_exact_digest_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_source_only_receipt_with_neither_identity_fails(self):
        # A current digest exists, but the receipt carries neither a candidate
        # digest nor an equivalence witness: inadmissible.
        assertion = self._one_assertion(self._source_only_receipt())
        self.assertIsNotNone(assertion.problem)
        self.assertIn("carries no equivalence witness", assertion.problem)

    def test_ancestry_is_recorded_but_never_admits(self):
        receipt = cc.Receipt(
            kind="json", safe_compatible="true", population_wide=True,
            invariant_found=True, invariant_holds=True,
            source_commit="4b7225d1a0b4091236d1d915a28ea041439fc9a7")
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=None,
            ancestor_checker=lambda _commit: True)
        problem = receipt.admissibility_problem(identity)
        self.assertIsNotNone(problem)
        self.assertIn("ancestry is not qualification", problem)
        self.assertTrue(receipt.provenance_ancestor)

    # --- Equivalence witness schema (exec-section-equality/v1) ---

    _SHA_LIB = "e" * 64
    _SHA_CARGO = "f" * 64
    _BLOB_LIB = "1" * 40
    _BLOB_CARGO = "2" * 40

    @classmethod
    def _tree_inputs(cls):
        return {
            "src/lib.rs": {"mode": "100644", "type": "blob",
                           "git_blob": cls._BLOB_LIB,
                           "sha256": cls._SHA_LIB},
            "Cargo.toml": {"mode": "100644", "type": "blob",
                           "git_blob": cls._BLOB_CARGO,
                           "sha256": cls._SHA_CARGO},
        }

    @classmethod
    def _valid_witness(cls, inputs=None, digest=None, *, release_sha=None,
                       closure_sha=None, release_path=None, closure_path=None,
                       property_value=None):
        if inputs is None:
            inputs = {
                "src/lib.rs": {"sha256": cls._SHA_LIB,
                               "git_blob": cls._BLOB_LIB},
                "Cargo.toml": {"sha256": cls._SHA_CARGO,
                               "git_blob": cls._BLOB_CARGO},
            }
        if digest is None:
            digest = cc.equivalence_witness_aggregate(inputs)
        return {
            "schema": "openssl-rs/equivalence-witness/v1",
            "artefacts": {
                "release": {
                    "path": (release_path
                             or "artifacts/release/libcrypto.so.3"),
                    "sha256": release_sha or "a" * 64},
                "closure": {
                    "path": (closure_path
                             or "artifacts/closure/libcrypto.so.3"),
                    "sha256": closure_sha or "b" * 64},
            },
            "comparison": {
                "executable_sections_identical": True,
                "sections": [".init", ".plt", ".text", ".fini"],
                "differing_bytes": 0,
            },
            "policy": "exec-section-equality/v1",
            "property": property_value or "executable-sections-identical",
            "build_relevant_digest": digest,
            "inputs": inputs,
        }

    @staticmethod
    def _witness_json(witness, candidate_digest=None) -> str:
        if candidate_digest is None:
            candidate_digest = (
                (witness.get("artefacts") or {}).get("release") or {}
            ).get("sha256") or "0" * 64
        return json.dumps({
            "verdict": {"safe_compatible": True},
            "closure_discipline": {
                "exclusion_population": "streamed-population",
                "population": 2514, "pass": 2447, "fail": 27, "scoped": 40,
            },
            "source_commit": "4b7225d1a0b4091236d1d915a28ea041439fc9a7",
            "candidate_identity": {"libcrypto_so_3_sha256": candidate_digest},
            "equivalence_witness": witness,
        })

    def _witness_assertion(self, witness, current_inputs=None, *,
                           current_install_digest=None, root=None,
                           candidate_digest=None):
        texts = {"docs/FIXTURE.md": (
            "Graduated SAFE_COMPATIBLE.\nReceipt: docs/receipt.json\n")}
        js = {"docs/receipt.json": self._witness_json(witness, candidate_digest)}
        identity = cc.RepoIdentity(
            head="test-head",
            current_install_digest=current_install_digest,
            current_build_relevant_digest=None,
            current_inputs=(self._tree_inputs() if current_inputs is None
                            else current_inputs),
            ancestor_checker=lambda _commit: True,
            root=Path(root) if root is not None else None)
        assertions = cc.scan(
            texts, cc.MemoryLookup(js=js, identity=identity))
        self.assertEqual(len(assertions), 1)
        return assertions[0]

    def _witness_problem(self, witness, **kwargs):
        return self._witness_assertion(witness, **kwargs).problem

    def _retained_pair(self, *, differ: bool = False):
        """Retain two ELF artefacts whose executable sections agree (or not)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        release = root / "release.so"
        closure = root / "closure.so"
        text = bytes(range(64))
        release.write_bytes(_exec_dso(
            text, BUILD_ID_RELEASE, comment=b"release-cc", debug=True))
        closure_text = bytearray(text)
        if differ:
            closure_text[0] ^= 0xFF
        closure.write_bytes(_exec_dso(
            bytes(closure_text), BUILD_ID_CLOSURE, comment=b"closure-cc"))
        return root, release, closure

    def _retained_witness(self, release, closure):
        release_sha, closure_sha = _sha(release), _sha(closure)
        witness = self._valid_witness(
            release_sha=release_sha, closure_sha=closure_sha,
            release_path=str(release), closure_path=str(closure))
        return witness, release_sha, closure_sha

    def test_equivalence_witness_passes_when_valid(self):
        # Full admission: both identities bound, an allowed property, and the
        # executable-section comparison recomputed from the retained bytes.
        root, release, closure = self._retained_pair()
        witness, release_sha, closure_sha = self._retained_witness(
            release, closure)
        self.assertNotEqual(release_sha, closure_sha)
        assertion = self._witness_assertion(
            witness, current_install_digest=closure_sha, root=root,
            candidate_digest=release_sha)
        self.assertIsNone(assertion.problem, assertion.problem)

    def test_equivalence_witness_subject_mismatch_fails(self):
        # The witness must name the receipt's own candidate artifact.
        root, release, closure = self._retained_pair()
        witness, release_sha, closure_sha = self._retained_witness(
            release, closure)
        assertion = self._witness_assertion(
            witness, current_install_digest=closure_sha, root=root,
            candidate_digest="c" * 64)
        self.assertIn("does not match the receipt candidate digest",
                      assertion.problem)

    def test_equivalence_witness_current_binary_mismatch_fails(self):
        # The witness must name the current distributed binary.
        root, release, closure = self._retained_pair()
        witness, release_sha, closure_sha = self._retained_witness(
            release, closure)
        assertion = self._witness_assertion(
            witness, current_install_digest="d" * 64, root=root,
            candidate_digest=release_sha)
        self.assertIn("does not match the current distributed binary digest",
                      assertion.problem)

    def test_equivalence_witness_non_transferable_property_fails(self):
        # Executable-section equality cannot transfer memory safety or
        # constant-time behaviour; neither is in the policy allowlist.
        for property_value in ("memory safety", "constant-time execution"):
            with self.subTest(property=property_value):
                witness = self._valid_witness(property_value=property_value)
                problem = self._witness_problem(witness)
                self.assertIsNotNone(problem)
                self.assertIn("is not transferable under policy", problem)
                self.assertIn(property_value, problem)

    def test_equivalence_witness_recomputation_mismatch_fails(self):
        # differing_bytes=0 is refused when the retained .text actually differs.
        root, release, closure = self._retained_pair(differ=True)
        witness, release_sha, closure_sha = self._retained_witness(
            release, closure)
        assertion = self._witness_assertion(
            witness, current_install_digest=closure_sha, root=root,
            candidate_digest=release_sha)
        self.assertIn("recomputation over the retained artefacts finds",
                      assertion.problem)

    def test_equivalence_witness_absent_current_identity_fails(self):
        # No derivable current binary: fail closed, never unverified-but-allowed.
        root, release, closure = self._retained_pair()
        witness, release_sha, _closure_sha = self._retained_witness(
            release, closure)
        assertion = self._witness_assertion(
            witness, current_install_digest=None, root=root,
            candidate_digest=release_sha)
        self.assertIn("no current install digest", assertion.problem)

    def test_equivalence_witness_absent_artifacts_fail_closed(self):
        # Neither recomputation nor an authenticated receipt: inadmissible.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        witness = self._valid_witness(
            release_sha="a" * 64, closure_sha="b" * 64,
            release_path="artifacts/missing/release.so",
            closure_path="artifacts/missing/closure.so")
        assertion = self._witness_assertion(
            witness, current_install_digest="b" * 64, root=Path(tmp.name),
            candidate_digest="a" * 64)
        self.assertIn("not retained on disk", assertion.problem)

    def test_equivalence_witness_digest_not_matching_retained_bytes_fails(self):
        # A recorded digest must agree with the bytes actually retained.
        root, release, closure = self._retained_pair()
        _witness, _release_sha, closure_sha = self._retained_witness(
            release, closure)
        bogus = "a" * 64
        witness = self._valid_witness(
            release_sha=bogus, closure_sha=closure_sha,
            release_path=str(release), closure_path=str(closure))
        assertion = self._witness_assertion(
            witness, current_install_digest=closure_sha, root=root,
            candidate_digest=bogus)
        self.assertIn("does not match the retained bytes", assertion.problem)

    def test_equivalence_witness_wrong_schema_fails(self):
        witness = self._valid_witness()
        witness["schema"] = "openssl-rs/build-equivalence-witness/v1"
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("schema", problem)

    def test_equivalence_witness_missing_artefact_digest_fails(self):
        witness = self._valid_witness()
        del witness["artefacts"]["release"]["sha256"]
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("artefacts.release.sha256", problem)

    def test_equivalence_witness_sections_differ_fails(self):
        witness = self._valid_witness()
        witness["comparison"]["executable_sections_identical"] = False
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("executable_sections_identical", problem)

    def test_equivalence_witness_differing_bytes_fails(self):
        witness = self._valid_witness()
        witness["comparison"]["differing_bytes"] = 1
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("differing_bytes", problem)

    def test_equivalence_witness_unknown_policy_fails(self):
        witness = self._valid_witness()
        witness["policy"] = "trust-me/v1"
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("policy", problem)

    def test_equivalence_witness_arbitrary_inputs_fails(self):
        # The former weakness: a matching digest plus *any* non-empty inputs
        # dict.  Here the digest self-consistently covers an arbitrary input,
        # but that input is not in the current build-relevant set.
        inputs = {"not/a/build/input.rs": {"sha256": "e" * 64,
                                           "git_blob": "1" * 40}}
        witness = self._valid_witness(inputs=inputs)
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("build-relevant", problem)

    def test_equivalence_witness_extra_input_fails(self):
        inputs = json.loads(json.dumps(self._valid_witness()["inputs"]))
        inputs["src/extra.rs"] = {"sha256": "9" * 64, "git_blob": "9" * 40}
        witness = self._valid_witness(inputs=inputs)
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("not build-relevant", problem)

    def test_equivalence_witness_missing_input_fails(self):
        inputs = {"src/lib.rs": {"sha256": self._SHA_LIB,
                                 "git_blob": self._BLOB_LIB}}
        witness = self._valid_witness(inputs=inputs)
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("omits build-relevant", problem)

    def test_equivalence_witness_input_mismatch_fails(self):
        # Self-consistent digest, but the declared record is not the tree's.
        inputs = {
            "src/lib.rs": {"sha256": "0" * 64, "git_blob": "0" * 40},
            "Cargo.toml": {"sha256": self._SHA_CARGO,
                           "git_blob": self._BLOB_CARGO},
        }
        witness = self._valid_witness(inputs=inputs)
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("does not match the current tree", problem)

    def test_equivalence_witness_digest_not_aggregate_fails(self):
        witness = self._valid_witness()
        witness["build_relevant_digest"] = "a" * 64
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("aggregate", problem)

    def test_equivalence_witness_without_named_inputs_fails(self):
        witness = self._valid_witness()
        witness["inputs"] = {}
        problem = self._witness_problem(witness)
        self.assertIsNotNone(problem)
        self.assertIn("names no build-relevant input digests", problem)

    def test_equivalence_witness_without_current_inputs_fails(self):
        problem = self._witness_problem(self._valid_witness(),
                                        current_inputs={})
        self.assertIsNotNone(problem)
        self.assertIn("no current build-relevant input identity", problem)

    def test_markdown_equivalence_witness_matches(self):
        root, release, closure = self._retained_pair()
        witness, release_sha, closure_sha = self._retained_witness(
            release, closure)
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            f"libcrypto_so_3_sha256: {release_sha}\n"
            "equivalence_witness.schema: "
            "openssl-rs/equivalence-witness/v1\n"
            "equivalence_witness.artefacts.release.path: "
            f"{release}\n"
            f"equivalence_witness.artefacts.release.sha256: {release_sha}\n"
            "equivalence_witness.artefacts.closure.path: "
            f"{closure}\n"
            f"equivalence_witness.artefacts.closure.sha256: {closure_sha}\n"
            "equivalence_witness.comparison.executable_sections_identical: "
            "true\n"
            "equivalence_witness.comparison.sections: .init, .plt, .text, "
            ".fini\n"
            "equivalence_witness.comparison.differing_bytes: 0\n"
            "equivalence_witness.policy: exec-section-equality/v1\n"
            "equivalence_witness.property: executable-sections-identical\n"
            "equivalence_witness.build_relevant_digest: "
            f"{witness['build_relevant_digest']}\n"
            f"equivalence_witness.inputs.src/lib.rs.sha256: {self._SHA_LIB}\n"
            "equivalence_witness.inputs.src/lib.rs.git_blob: "
            f"{self._BLOB_LIB}\n"
            "equivalence_witness.inputs.Cargo.toml.sha256: "
            f"{self._SHA_CARGO}\n"
            "equivalence_witness.inputs.Cargo.toml.git_blob: "
            f"{self._BLOB_CARGO}\n"
        )
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=closure_sha,
            current_build_relevant_digest=None,
            current_inputs=self._tree_inputs(),
            ancestor_checker=lambda _commit: True, root=root)
        assertion = self._one_assertion(receipt, identity)
        self.assertIsNone(assertion.problem, assertion.problem)

    def test_markdown_equivalence_witness_without_schema_fails(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            f"equivalence_witness.build_relevant_digest: {_TREE_DIGEST}\n"
            f"equivalence_witness.inputs.src/lib.rs.sha256: {'e' * 64}\n"
        )
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=None,
            current_inputs=self._tree_inputs(),
            ancestor_checker=lambda _commit: True)
        assertion = self._one_assertion(receipt, identity)
        self.assertIsNotNone(assertion.problem)
        self.assertIn("schema", assertion.problem)


if __name__ == "__main__":
    unittest.main()
