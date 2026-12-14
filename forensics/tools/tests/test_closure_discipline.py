#!/usr/bin/env python3
"""Negative controls for the ETP-T10 closure-discipline audit.

The audit makes three claims that need independent controls:

* an exclusion argument passes only when all five bar requirements hold, and
  each requirement is load-bearing on its own;
* an opaque operation is scoped only when its contract states an assumption, a
  scope and a falsifier, otherwise it is listed as unscoped;
* an aggregate that reports a pass while containing a blocked row is refused,
  and the refusal is not softened when the blocked row is a recorded dissent;
* an embedded per-site residual list shorter than its recorded population is a
  sample, and is admitted only when the record declares its sample size, its
  population and the rule that selected it (A0-F01).

A determinism control requires two builds of the real documents to be byte
identical, and a reproduction control requires the committed evidence to match
a fresh build at the commit it names.

Run inside the court:

    python3 forensics/tools/tests/test_closure_discipline.py
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import closure_discipline as cd  # noqa: E402

EVIDENCE = cd.EVIDENCE_DIR
REPO = TOOLS.parents[1]


def check_record(procedure="proc", identity=None, absent=None) -> dict:
    return cd._check_record(
        procedure, ["input"], identity if identity is not None else {"x": 1},
        absent or [])


class ExclusionBarControls(unittest.TestCase):
    """Each of the five bar requirements is necessary, and all five suffice."""

    def test_complete_argument_passes(self) -> None:
        bar = cd._evaluate_bar({"identity": "x"}, "a reason", check_record())
        self.assertTrue(bar["passes"])
        self.assertEqual(bar["disposition"], cd.DISPOSITION_ARGUMENT)

    def test_a_missing_edge_identity_fails(self) -> None:
        bar = cd._evaluate_bar(None, "a reason", check_record())
        self.assertFalse(bar["passes"])
        self.assertIn("edge_identity", bar["missing"])

    def test_a_missing_reason_fails(self) -> None:
        bar = cd._evaluate_bar({"identity": "x"}, "", check_record())
        self.assertFalse(bar["passes"])
        self.assertIn("reason", bar["missing"])

    def test_a_missing_procedure_fails(self) -> None:
        record = cd._check_record("", ["input"], {"x": 1}, [])
        bar = cd._evaluate_bar({"identity": "x"}, "a reason", record)
        self.assertFalse(bar["passes"])
        self.assertIn("procedure", bar["missing"])

    def test_a_missing_identity_binding_fails(self) -> None:
        record = cd._check_record("proc", ["input"], {}, [])
        bar = cd._evaluate_bar({"identity": "x"}, "a reason", record)
        self.assertFalse(bar["passes"])
        self.assertIn("identity_binding", bar["missing"])

    def test_an_absent_input_fails_checkable_result(self) -> None:
        record = cd._check_record("proc", ["input"], {"x": 1}, ["input"])
        bar = cd._evaluate_bar({"identity": "x"}, "a reason", record)
        self.assertFalse(bar["passes"])
        self.assertIn("checkable_result", bar["missing"])

    def test_an_admitted_limitation_never_passes(self) -> None:
        bar = cd._evaluate_bar(None, "", None)
        self.assertFalse(bar["passes"])
        self.assertEqual(bar["disposition"], cd.DISPOSITION_ADMITTED)

    def test_a_reason_without_a_check_is_an_assertion(self) -> None:
        bar = cd._evaluate_bar(None, "a reason", None)
        self.assertFalse(bar["passes"])
        self.assertEqual(bar["disposition"], cd.DISPOSITION_ASSERTION)

    def test_an_unsampled_target_drop_is_counted_and_fails(self) -> None:
        receipt = {
            "family": "synthetic",
            "candidate_identity": {
                "install_prefix": "artifacts/install",
                "libcrypto_so_3_sha256": "0" * 64,
            },
            "source_identity": {"inventory_path": "does/not/exist.json"},
            "edge_provenance": {
                "exclusion_reasons": {"not-contributed-by-reachable-callers": 3},
                "records_sample": [{
                    "edge_id": "e",
                    "exclusions": [{"target": "T", "reason": "not-contributed"}],
                }],
            },
        }
        audit = cd.audit_receipt_dict(receipt, consumer="synthetic")
        drops = [r for r in audit["rows"]
                 if r["category"] == cd.CATEGORY_TARGET_DROP]
        self.assertEqual(len(drops), 2)
        unrecorded = [r for r in drops if r["edge"] is None]
        self.assertEqual(len(unrecorded), 1)
        self.assertFalse(unrecorded[0]["bar"]["passes"])
        self.assertEqual(
            unrecorded[0]["bar"]["disposition"], cd.DISPOSITION_ASSERTION)
        self.assertFalse(
            audit["target_drop_sample"]["complete"])


def sample_receipt(*, listed: int, population: int, bound=None) -> dict:
    """A receipt whose residual-site list is `listed` of `population` rows."""
    precision: dict = {
        "totals": {"reachable_unresolved_sites": population},
        "residual_sites": [{"dso": "libcrypto.so.3", "function": "0x%x" % i,
                            "call_site": "0x%x" % (i + 1),
                            "reason": "r", "class": "field", "text": "t"}
                           for i in range(listed)],
    }
    if bound is not None:
        precision["residual_sites_bound"] = bound
    return {"family": "synthetic", "precision": precision}


class ResidualSampleBoundControls(unittest.TestCase):
    """A truncated residual list is admissible only when it declares its bound.

    The defect (A0-F01) is a 200-row list beside a 449-site total with nothing
    saying which is which, so every control below is about whether the record
    states its own sample size, population and selection rule.
    """

    def test_an_unbounded_sample_is_refused(self) -> None:
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449))
        self.assertTrue(result["is_sample"])
        self.assertFalse(result["bound_declared"])
        self.assertEqual(result["status"], "TRUNCATED_UNBOUNDED")
        self.assertTrue(result["refused"])
        self.assertIn("CD_RESIDUAL_SAMPLE_UNBOUNDED",
                      [r["code"] for r in result["refusals"]])

    def test_a_declared_sample_is_not_refused(self) -> None:
        bound = {
            "schema": cd.SAMPLE_BOUND_SCHEMA,
            "status": "TRUNCATED_BOUNDED",
            "sample_size": 200,
            "population_size": 449,
            "omitted_members": 249,
            "selection_rule": {"rule": "first 200 of a sorted population"},
        }
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=bound))
        self.assertTrue(result["is_sample"])
        self.assertTrue(result["bound_declared"])
        self.assertEqual(result["status"], "TRUNCATED_BOUNDED")
        self.assertEqual(result["refusals"], [])

    def test_a_complete_list_needs_no_bound(self) -> None:
        result = cd.residual_sample_bound(
            sample_receipt(listed=152, population=152))
        self.assertFalse(result["is_sample"])
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["refusals"], [])

    def test_a_bound_that_disagrees_with_the_record_is_refused(self) -> None:
        bound = {
            "status": "TRUNCATED_BOUNDED",
            "sample_size": 200,
            "population_size": 450,
            "omitted_members": 249,
            "selection_rule": {"rule": "first 200 of a sorted population"},
        }
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=bound))
        self.assertTrue(result["refused"])
        self.assertIn("CD_RESIDUAL_SAMPLE_MISMATCH",
                      [r["code"] for r in result["refusals"]])

    def test_a_complete_status_on_a_truncated_list_is_refused(self) -> None:
        bound = {
            "status": "COMPLETE",
            "sample_size": 200,
            "population_size": 449,
            "omitted_members": 249,
            "selection_rule": {"rule": "first 200 of a sorted population"},
        }
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=bound))
        self.assertTrue(result["refused"])
        self.assertIn("CD_RESIDUAL_SAMPLE_MISMATCH",
                      [r["code"] for r in result["refusals"]])

    def test_a_bound_without_a_selection_rule_is_refused(self) -> None:
        bound = {
            "status": "TRUNCATED_BOUNDED",
            "sample_size": 200,
            "population_size": 449,
            "omitted_members": 249,
        }
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=bound))
        self.assertTrue(result["refused"])
        self.assertIn("CD_RESIDUAL_SAMPLE_RULE_MISSING",
                      [r["code"] for r in result["refusals"]])

    def test_unknown_rule_needs_the_method_that_would_establish_it(self) -> None:
        bare = {
            "status": "TRUNCATED_BOUNDED",
            "sample_size": 200,
            "population_size": 449,
            "omitted_members": 249,
            "selection_rule": {"rule": "UNKNOWN"},
        }
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=bare))
        self.assertTrue(result["refused"])
        self.assertIn("CD_RESIDUAL_SAMPLE_RULE_MISSING",
                      [r["code"] for r in result["refusals"]])

        named = dict(bare, status="TRUNCATED_UNBOUNDED", selection_rule={
            "rule": "UNKNOWN",
            "method_that_would_establish": "re-read the generator's cap",
        })
        result = cd.residual_sample_bound(
            sample_receipt(listed=200, population=449, bound=named))
        self.assertFalse(result["refused"], result["refusals"])
        self.assertEqual(result["status"], "TRUNCATED_UNBOUNDED")

    def test_no_population_means_no_bound_is_required(self) -> None:
        receipt = {"precision": {"residual_sites": [{"dso": "d"}]}}
        result = cd.residual_sample_bound(receipt)
        self.assertFalse(result["is_sample"])
        self.assertEqual(result["refusals"], [])

    def test_the_audit_refuses_an_unbounded_receipt_on_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            path.write_text(json.dumps(
                sample_receipt(listed=200, population=449)), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = cd.main(["audit", "--receipt", str(path)])
        self.assertEqual(status, 1)
        self.assertIn("CD_RESIDUAL_SAMPLE_UNBOUNDED", err.getvalue())

    def test_the_committed_curl_record_declares_its_bound(self) -> None:
        path = cd.REPO_ROOT / "evidence" / "closure-curl-049.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        result = cd.residual_sample_bound(receipt)
        self.assertTrue(result["is_sample"])
        self.assertEqual(result["status"], "TRUNCATED_BOUNDED")
        self.assertEqual(result["refusals"], [])
        bound = receipt["precision"]["residual_sites_bound"]
        self.assertEqual(bound["sample_size"], len(
            receipt["precision"]["residual_sites"]))
        self.assertEqual(
            bound["population_size"],
            receipt["precision"]["totals"]["reachable_unresolved_sites"])


MAY_BOUND_LIMIT = (
    "the residual bound is class-independent and therefore monotone, but it "
    "is still a may-bound: a function that no materialised-address source "
    "names is not admitted, so monotonicity is not completeness")


class DeclaredNonClaimControls(unittest.TestCase):
    """A non-claim is admitted only with a claim impact and a falsifier."""

    DIGEST = "c" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }

    class _FakeGraph:
        def __init__(self, functions, funcs, digest):
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs

    def _limit_receipt(self) -> dict:
        return {
            "family": "synthetic",
            "verdict": {"reason": "base"},
            "graph": {"limits": [MAY_BOUND_LIMIT]},
        }

    def _closefn_receipt(self) -> dict:
        return {
            "family": "synthetic",
            "verdict": {"reason": "base"},
            "candidate_identity": self.IDENTITY,
            "precision": {"residual_sites": [{
                "dso": "libcrypto.so.3",
                "function": "0x600000",
                "call_site": "0x600008",
                "reason": "reg-top",
                "class": "materialised",
                "text": "call   *%rax",
            }]},
        }

    def _graph(self, offset: str):
        reader = [
            (0x600000, "mov    %s(%%r14),%%rax" % offset),
            (0x600005, "test   %rax,%rax"),
            (0x600008, "call   *%rax"),
        ]
        return self._FakeGraph([(0x600000, reader)],
                               {0x600000: "OSSL_STORE_open_ex"}, self.DIGEST)

    def _patched(self, offset: str):
        return mock.patch.multiple(
            cd,
            _slot_dso_path=mock.Mock(return_value=Path("/fake/libcrypto.so.3")),
            _slot_dso_digest=mock.Mock(return_value=self.DIGEST),
            _slot_graph=mock.Mock(return_value=self._graph(offset)))

    def _audit(self, receipt, **kwargs):
        return cd.audit_receipt_dict(
            receipt, consumer="synthetic", emit_declarations=True, **kwargs)

    def test_a_non_claim_without_a_claim_impact_is_refused(self) -> None:
        declaration = dict(cd.DECLARED_NON_CLAIMS[0])
        declaration.pop("claim_impact")
        receipt = self._limit_receipt()
        audit = self._audit(receipt, declared_non_claims=[declaration])
        self.assertEqual(audit["exclusions_failing"], 1)
        self.assertEqual(audit["declared_non_claims"], [])
        self.assertEqual(audit["refused_non_claims"][0]["missing"],
                         ["claim_impact"])
        self.assertFalse(any(r.get("non_claim") for r in audit["rows"]))
        self.assertEqual(receipt["verdict"].get("declared_non_claims"), [])

    def test_a_non_claim_without_a_falsifier_is_refused(self) -> None:
        declaration = dict(cd.DECLARED_NON_CLAIMS[0])
        declaration.pop("falsifier")
        receipt = self._limit_receipt()
        audit = self._audit(receipt, declared_non_claims=[declaration])
        self.assertEqual(audit["exclusions_failing"], 1)
        self.assertEqual(audit["declared_non_claims"], [])
        self.assertEqual(audit["refused_non_claims"][0]["missing"],
                         ["falsifier"])
        self.assertFalse(any(r.get("non_claim") for r in audit["rows"]))

    def test_a_valid_non_claim_is_emitted_once_and_not_counted(self) -> None:
        receipt = self._limit_receipt()
        audit = self._audit(receipt)
        self.assertEqual(audit["exclusions_failing"], 0)
        self.assertEqual(
            audit["exclusions_explained_by_declaration"],
            {"count": 1, "ids": ["EX-SYNTHETIC-LIMIT-0001"]})
        self.assertEqual([d["id"] for d in audit["declared_non_claims"]],
                         ["LIMIT-0003"])
        self.assertEqual(receipt["verdict"]["declared_non_claims"],
                         audit["declared_non_claims"])
        self.assertIn("declared non-claims: LIMIT-0003",
                      receipt["verdict"]["reason"])
        emitted = [r for r in audit["rows"] if r.get("non_claim")]
        self.assertEqual([r["id"] for r in emitted],
                         ["EX-SYNTHETIC-LIMIT-0001"])
        self.assertEqual(emitted[0]["bar"]["disposition"],
                         cd.DISPOSITION_NON_CLAIM)

    def test_marking_a_row_non_claim_without_the_statement_keeps_it_failing(self) -> None:
        declaration = dict(cd.DECLARED_NON_CLAIMS[0])
        declaration["non_claim"] = True
        declaration.pop("claim_impact")
        receipt = self._limit_receipt()
        audit = self._audit(receipt, declared_non_claims=[declaration])
        self.assertEqual(audit["exclusions_failing"], 1)
        self.assertFalse(any(r.get("non_claim") for r in audit["rows"]))
        self.assertEqual(receipt["verdict"].get("declared_non_claims"), [])

    def test_the_closefn_field_is_declared_and_not_counted(self) -> None:
        receipt = self._closefn_receipt()
        with self._patched("0x50"):
            audit = self._audit(receipt)
        self.assertEqual(audit["exclusions_failing"], 0)
        self.assertEqual(
            audit["exclusions_explained_by_declaration"]["ids"],
            ["EX-SYNTHETIC-RESID-0001"])
        self.assertEqual([d["id"] for d in audit["declared_non_claims"]],
                         ["RESID-0114"])
        self.assertIn("RESID-0114", receipt["verdict"]["reason"])

    def test_a_recorded_declaration_explains_its_row_on_a_later_audit(self) -> None:
        receipt = self._limit_receipt()
        first = self._audit(receipt)
        self.assertEqual(first["exclusions_failing"], 0)
        recorded = receipt["verdict"]["declared_non_claims"]
        # A historical audit does not re-emit into the receipt, but the
        # limitation is still counted once, as explained, never as failing.
        later = cd.audit_receipt_dict(receipt, consumer="synthetic")
        self.assertEqual(later["exclusions_failing"], 0)
        self.assertEqual(
            later["exclusions_explained_by_declaration"],
            {"count": 1, "ids": ["EX-SYNTHETIC-LIMIT-0001"]})
        self.assertEqual(receipt["verdict"]["declared_non_claims"], recorded)
        self.assertEqual(receipt["verdict"]["reason"].count(
            "declared non-claims:"), 1)

    def test_a_recorded_declaration_does_not_explain_a_different_observation(self) -> None:
        receipt = self._closefn_receipt()
        with self._patched("0x50"):
            self._audit(receipt)
        self.assertEqual(
            [d["id"] for d in receipt["verdict"]["declared_non_claims"]],
            ["RESID-0114"])
        # The same receipt, but offset 0xb8 observed: the declaration no longer
        # matches the evidence, so the row is counted failing despite row_id.
        with self._patched("0xb8"):
            later = cd.audit_receipt_dict(receipt, consumer="synthetic")
        self.assertEqual(later["exclusions_failing"], 1)
        self.assertEqual(
            later["exclusions_explained_by_declaration"]["count"], 0)

    def test_an_unobserved_field_is_not_declared(self) -> None:
        receipt = self._closefn_receipt()
        with self._patched("0xb8"):
            audit = self._audit(receipt)
        self.assertEqual(audit["declared_non_claims"], [])
        self.assertEqual(audit["exclusions_failing"], 1)


class FailingRowPartitionControls(unittest.TestCase):
    """Every failing row is counted once: either explained or failing."""

    def _row(self, rid, *, passes=False, non_claim=None,
             disposition=cd.DISPOSITION_ASSERTION):
        return {"id": rid, "bar": {"passes": passes,
                                   "disposition": disposition},
                **({"non_claim": non_claim} if non_claim else {})}

    def test_the_partition_splits_and_never_overlaps(self) -> None:
        failing, explained = cd._partition_failing([
            self._row("A"),
            self._row("B", non_claim={"id": "N"},
                     disposition=cd.DISPOSITION_NON_CLAIM),
            self._row("C", passes=True),
        ])
        self.assertEqual([r["id"] for r in failing], ["A"])
        self.assertEqual([r["id"] for r in explained], ["B"])

    def test_a_duplicate_failing_id_is_refused(self) -> None:
        with self.assertRaises(cd.ClosureDisciplineError):
            cd._partition_failing([self._row("DUP"), self._row("DUP")])

    def test_a_non_claim_without_the_disposition_is_refused(self) -> None:
        with self.assertRaises(cd.ClosureDisciplineError):
            cd._partition_failing([
                self._row("A", non_claim={"id": "N"},
                          disposition=cd.DISPOSITION_ASSERTION)])


class SlotContractControls(unittest.TestCase):
    """A registered slot passes only on the observation its contract requires.

    The controls are negative by construction: an unregistered slot, a
    mismatched export set and a second writer all keep the residual row
    failing.  Only the exact observed shape (one reader load, one named writer,
    the declared export set) yields the checkable result.
    """

    DIGEST = "b" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }
    SLOT = cd.SLOT_CONTRACTS[0x90DA88]["slot"]
    TARGET = "OBJ_nid2sn@@OPENSSL_3.0.0"
    MANGLED_SYMBOL = "runtime10dso_shared10OBJ_NID2SN"

    class _FakeGraph:
        def __init__(self, functions, funcs, digest):
            self.path = Path("libcrypto.so.3")
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs

    @classmethod
    def _functions(cls, slot, writers=((0x400100, "shared_obj_nid2sn", True),),
                   slot_symbol="slot"):
        reader = [
            (0x400000, "mov    0x50d000(%%rip),%%rax        # %x <%s>"
             % (slot, slot_symbol)),
            (0x400007, "test   %rax,%rax"),
            (0x40000a, "call   *%rax"),
        ]
        functions = [(0x400000, reader)]
        funcs = {0x400000: "caller"}
        for start, name, attributed in writers:
            body = []
            if attributed:
                body.append((start, "call  3a5780 <resolve_shared_symbol>"))
            body.append((start + 0x10,
                         "mov    %%rax,0x50d000(%%rip)        # %x <slot>"
                         % slot))
            functions.append((start, body))
            funcs[start] = name
        return functions, funcs

    @classmethod
    def _site(cls):
        return {
            "dso": "libcrypto.so.3",
            "function": "0x400000",
            "call_site": "0x40000a",
            "reason": "reg-top",
            "class": "materialised",
            "text": "call   *%rax",
        }

    @classmethod
    def _observe(cls, *, slot=None,
                 writers=((0x400100, "shared_obj_nid2sn", True),),
                 exports=None, slot_symbol="slot"):
        functions, funcs = cls._functions(
            cls.SLOT if slot is None else slot, writers, slot_symbol)
        graph = cls._FakeGraph(functions, funcs, cls.DIGEST)
        return mock.patch.multiple(
            cd,
            _slot_dso_path=mock.Mock(return_value=Path("/fake/libcrypto.so.3")),
            _slot_dso_digest=mock.Mock(return_value=cls.DIGEST),
            _slot_graph=mock.Mock(return_value=graph),
            _dynamic_exports=mock.Mock(
                return_value={cls.TARGET} if exports is None else set(exports)),
        )

    @classmethod
    def _row(cls):
        receipt = {"precision": {"residual_sites": [cls._site()]}}
        return cd._residual_rows(
            receipt, "synthetic", cls.IDENTITY, {"available": True})[0]

    @staticmethod
    def _passes(row):
        return cd._evaluate_bar(row["edge"], row["reason"], row["check"])

    def test_the_registry_records_the_slot_contract(self) -> None:
        contract = cd.SLOT_CONTRACTS[0x90DA88]
        for key in ("slot", "symbol", "writer", "writer_source", "interface",
                    "targets"):
            self.assertIn(key, contract)
        self.assertEqual(contract["targets"], frozenset({self.TARGET}))

    def test_an_unregistered_slot_still_fails(self) -> None:
        with self._observe(slot=0x123456):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_mismatched_observed_target_set_fails(self) -> None:
        with self._observe(exports={"OBJ_nid2sn@@OPENSSL_9.9.9"}):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_second_writer_site_fails(self) -> None:
        with self._observe(writers=(
                (0x400100, "shared_obj_nid2sn", True),
                (0x400200, "other_writer", False))):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_the_positive_case_records_the_observation(self) -> None:
        with self._observe():
            row = self._row()
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        self.assertEqual(row["reason"], "abi-contract:slot:OBJ_NID2SN")
        result = row["check"]["result"]
        self.assertEqual(result["observed_targets"], [self.TARGET])
        self.assertEqual(result["writer_functions"], ["shared_obj_nid2sn"])
        self.assertEqual(result["slot"], hex(0x90DA88))
        self.assertTrue(result["null_means_local_body"])
        self.assertIn("slot-contract", row["check"]["procedure"])

    def test_a_relocated_slot_is_matched_by_symbol_and_records_the_observed_slot(
            self) -> None:
        # The candidate places the slot at 0x916528, not the registry's
        # 0x90DA88; the mangled symbol is the stable identity, and the result
        # must name the address actually loaded from the binary.
        with self._observe(slot=0x916528,
                           slot_symbol=self.MANGLED_SYMBOL):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        self.assertIsNotNone(record)
        self.assertEqual(row["reason"], "abi-contract:slot:OBJ_NID2SN")
        result = row["check"]["result"]
        self.assertEqual(result["slot"], hex(0x916528))
        self.assertEqual(result["slot_symbol"], self.MANGLED_SYMBOL)
        self.assertIn(hex(0x916528), row["check"]["procedure"])

    def test_a_load_whose_symbol_does_not_match_fails(self) -> None:
        # A relocated address with an unrelated symbol has no contract, so the
        # row keeps failing rather than being matched by address.
        with self._observe(slot=0x916528, slot_symbol="unrelated_slot_symbol"):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_matched_symbol_with_the_wrong_target_set_fails(self) -> None:
        with self._observe(slot=0x916528,
                           slot_symbol=self.MANGLED_SYMBOL,
                           exports={"OBJ_nid2sn@@OPENSSL_9.9.9"}):
            record = cd._slot_contract_check(
                self._site(), self.IDENTITY, cd.REPO_ROOT)
            row = self._row()
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_the_legacy_closefn_field_refusal_still_fails_its_row(self) -> None:
        self.assertNotIn(0x50, cd.FIELD_CONTRACTS)
        insns = [
            (0x600000, "mov    0x50(%r14),%rax"),
            (0x600005, "test   %rax,%rax"),
            (0x600008, "call   *%rax"),
        ]
        graph = self._FakeGraph([(0x600000, insns)],
                                {0x600000: "OSSL_STORE_open_ex"}, self.DIGEST)
        site = {
            "dso": "libcrypto.so.3",
            "function": "0x600000",
            "call_site": "0x600008",
            "reason": "reg-top",
            "class": "materialised",
            "text": "call   *%rax",
        }
        with mock.patch.multiple(
                cd,
                _slot_dso_path=mock.Mock(
                    return_value=Path("/fake/libcrypto.so.3")),
                _slot_dso_digest=mock.Mock(return_value=self.DIGEST),
                _slot_graph=mock.Mock(return_value=graph)):
            record = cd._slot_contract_check(site, self.IDENTITY, cd.REPO_ROOT)
            receipt = {"precision": {"residual_sites": [site]}}
            row = cd._residual_rows(
                receipt, "synthetic", self.IDENTITY, {"available": True})[0]
        self.assertIsNone(record)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])


class AllocatorHookSlotContractControls(unittest.TestCase):
    """Contract A: the user-installable free hook plus default_free fallback.

    The target set is open by construction, so these controls test the
    checkable structure instead: a slot load reaching the indirect call through
    a fallback to ``default_free`` and a single attributable writer.  Every
    deviation keeps the residual row failing.
    """

    DIGEST = "c" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }
    SLOT = cd.SLOT_CONTRACTS[0x90DD60]["slot"]
    FALLBACK_ADDR = 0x3AAA40
    WRITER = "CRYPTO_set_mem_functions"

    class _FakeGraph:
        def __init__(self, functions, funcs, digest):
            self.path = Path("libcrypto.so.3")
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs
            self.precision = None

    @classmethod
    def _graph(cls, *, slot=None, fallback_symbol="default_free",
               reader="fallback", writers=None):
        slot = cls.SLOT if slot is None else slot
        fb = cls.FALLBACK_ADDR
        if reader == "fallback":
            reader_insns = [
                (0x500000, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500007, "test   %rcx,%rcx"),
                (0x50000A, "lea    0x2a000(%%rip),%%rax        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x500011, "cmovne %rcx,%rax"),
                (0x500014, "call   *%rax"),
            ]
        elif reader == "copy":  # the cmov result is copied into the call register
            reader_insns = [
                (0x500000, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500007, "test   %rcx,%rcx"),
                (0x50000A, "lea    0x2a000(%%rip),%%rax        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x500011, "cmovne %rcx,%rax"),
                (0x500018, "mov    %rax,%rdx"),
                (0x50001F, "call   *%rdx"),
            ]
        elif reader == "copy_load":  # a plain slot load copied into the call reg
            reader_insns = [
                (0x500000, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500007, "mov    %rcx,%rax"),
                (0x50000E, "call   *%rax"),
            ]
        elif reader == "hoisted":  # lea hoisted across one unconditional jmp
            reader_insns = [
                (0x500000, "lea    0x2a000(%%rip),%%rax        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x50000A, "jmp    0x500011"),
                (0x500011, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500018, "test   %rcx,%rcx"),
                (0x50001B, "cmovne %rcx,%rax"),
                (0x500022, "call   *%rax"),
            ]
        elif reader == "prologue":  # lea hoisted into the prologue over a branch
            reader_insns = [
                (0x500000, "lea    0x2a000(%%rip),%%r15        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x500007, "je     0x50000e"),
                (0x50000A, "nop"),
                (0x50000E, "mov    0x50d000(%%rip),%%rax        # %x <slot>"
                 % slot),
                (0x500015, "test   %rax,%rax"),
                (0x500018, "cmove  %r15,%rax"),
                (0x50001F, "call   *%rax"),
            ]
        elif reader == "reused_scratch":
            # The real build's shape: `%r15` is scratch in an earlier loop, then
            # the fallback `lea` is the preheader definition.  The linear
            # unique-def heuristic counts all three writes and refuses; the
            # kill-aware reaching analysis sees only the `lea` (index 2).
            reader_insns = [
                (0x500000, "mov    $0x1,%r15"),
                (0x500003, "mov    $0x2,%r15"),
                (0x500006, "lea    0x2a000(%%rip),%%r15        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x500010, "je     0x500017"),
                (0x500017, "mov    0x50d000(%%rip),%%rax        # %x <slot>"
                 % slot),
                (0x50001E, "test   %rax,%rax"),
                (0x500021, "cmove  %r15,%rax"),
                (0x500028, "call   *%rax"),
            ]
        elif reader == "hoisted_ambiguous":  # two leas of the fallback register
            reader_insns = [
                (0x500000, "lea    0x2a000(%%rip),%%rax        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x50000A, "lea    0x2a000(%%rip),%%rax        # %x <%s>"
                 % (fb, fallback_symbol)),
                (0x500014, "jmp    0x50001B"),
                (0x50001B, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500022, "test   %rcx,%rcx"),
                (0x500025, "cmovne %rcx,%rax"),
                (0x50002C, "call   *%rax"),
            ]
        elif reader == "not_slot":  # a copy whose source is not the slot load
            reader_insns = [
                (0x500000, "mov    $0xdeadbeef,%rcx"),
                (0x500005, "mov    %rcx,%rax"),
                (0x50000C, "call   *%rax"),
            ]
        elif reader == "overlong":  # a five-copy chain, past the bound
            reader_insns = [
                (0x500000, "mov    0x50d000(%%rip),%%r8         # %x <slot>"
                 % slot),
                (0x500007, "mov    %r8,%r9"),
                (0x50000D, "mov    %r9,%r10"),
                (0x500013, "mov    %r10,%r11"),
                (0x500019, "mov    %r11,%rsi"),
                (0x50001F, "mov    %rsi,%rdi"),
                (0x500025, "call   *%rdi"),
            ]
        elif reader == "ambiguous":  # two defs of the followed register
            reader_insns = [
                (0x500000, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x500007, "mov    0x50d000(%%rip),%%rcx        # %x <slot>"
                 % slot),
                (0x50000E, "mov    %rcx,%rax"),
                (0x500015, "call   *%rax"),
            ]
        else:  # a call whose reaching definition is not a slot load
            reader_insns = [
                (0x500000, "mov    $0xdeadbeef,%rax"),
                (0x500005, "call   *%rax"),
            ]
        functions = [(0x500000, reader_insns)]
        funcs = {0x500000: "caller"}
        if writers is None:
            writers = [(0x501000, cls.WRITER, [
                (0x501000, "cmovne %rdx,%rcx"),
                (0x501004, "mov    %%rcx,0x50d000(%%rip)        # %x <FREE_FN>"
                 % slot),
            ])]
        for start, name, body in writers:
            functions.append((start, body))
            funcs[start] = name
        return cls._FakeGraph(functions, funcs, cls.DIGEST)

    @staticmethod
    def _call_for(reader):
        return {
            "fallback": 0x500014,
            "copy": 0x50001F,
            "copy_load": 0x50000E,
            "hoisted": 0x500022,
            "prologue": 0x50001F,
            "reused_scratch": 0x500028,
            "hoisted_ambiguous": 0x50002C,
            "not_slot": 0x50000C,
            "overlong": 0x500025,
            "ambiguous": 0x500015,
            "immediate": 0x500005,
        }.get(reader, 0x500005)

    @classmethod
    def _observe(cls, *, site=None, **kwargs):
        graph = cls._graph(**kwargs)
        return mock.patch.multiple(
            cd,
            _slot_dso_path=mock.Mock(return_value=Path("/fake/libcrypto.so.3")),
            _slot_dso_digest=mock.Mock(return_value=cls.DIGEST),
            _slot_graph=mock.Mock(return_value=graph),
        ), site or cls._site()

    @classmethod
    def _site(cls, call_site="0x500014"):
        return {
            "dso": "libcrypto.so.3",
            "function": "0x500000",
            "call_site": call_site,
            "reason": "reg-top",
            "class": "materialised",
            "text": "call   *%rax",
        }

    @classmethod
    def _row(cls, *, site=None, **kwargs):
        if site is None:
            reader = kwargs.get("reader", "fallback")
            site = cls._site(call_site=hex(cls._call_for(reader)))
        ctx, real_site = cls._observe(site=site, **kwargs)
        with ctx:
            receipt = {"precision": {"residual_sites": [real_site]}}
            return cd._residual_rows(
                receipt, "synthetic", cls.IDENTITY, {"available": True})[0]

    @staticmethod
    def _passes(row):
        return cd._evaluate_bar(row["edge"], row["reason"], row["check"])

    def test_the_registry_entry_is_a_hook_contract(self) -> None:
        contract = cd.SLOT_CONTRACTS[0x90DD60]
        self.assertEqual(contract["kind"], "hook")
        self.assertNotIn("targets", contract)
        for key in ("assumption", "scope", "falsifier", "fallback",
                    "writer_source", "interface", "target_set"):
            self.assertIn(key, contract)
        self.assertIn("open", contract["target_set"].lower())

    def test_an_unregistered_slot_still_fails(self) -> None:
        row = self._row(slot=0x123456)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_reaching_definition_that_is_not_a_slot_load_fails(self) -> None:
        row = self._row(reader="immediate",
                        site=self._site(call_site="0x500005"))
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_fallback_that_is_not_default_free_fails(self) -> None:
        row = self._row(fallback_symbol="some_other_free")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_an_unattributed_second_writer_fails(self) -> None:
        writers = [
            (0x501000, self.WRITER, [
                (0x501000, "cmovne %rdx,%rcx"),
                (0x501004, "mov    %%rcx,0x50d000(%%rip)        # %x <FREE_FN>"
                 % self.SLOT),
            ]),
            (0x502000, "other_writer", [
                (0x502000, "mov    %%rax,0x50d000(%%rip)        # %x <FREE_FN>"
                 % self.SLOT),
            ]),
        ]
        row = self._row(writers=writers)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_the_positive_case_records_the_observation(self) -> None:
        row = self._row()
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        self.assertEqual(row["reason"], "abi-contract:slot:FREE_FN")
        result = row["check"]["result"]
        self.assertEqual(result["slot"], hex(self.SLOT))
        self.assertEqual(result["writer"], self.WRITER)
        self.assertEqual(result["writer_source"], "src/runtime/mem.rs:1238")
        self.assertEqual(result["store_count"], 1)
        self.assertEqual(result["attributed_store_count"], 1)
        self.assertEqual(result["writer_functions"], [self.WRITER])
        self.assertIn("default_free", result["fallback_symbol"])
        self.assertIn("CRYPTO_set_mem_functions", result["interface"])
        self.assertIn("open", result["target_set"].lower())
        self.assertIn("slot-contract", row["check"]["procedure"])

    # -- a call register reached through a bounded chain of register copies --

    def test_a_copy_chain_to_the_cmov_records_the_observation(self) -> None:
        row = self._row(reader="copy")
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        result = row["check"]["result"]
        self.assertEqual(result["slot"], hex(self.SLOT))
        self.assertEqual(result["call_register"], "%rdx")
        self.assertEqual(result["load_site"], "0x500000")
        self.assertIn("default_free", result["fallback_symbol"])
        self.assertEqual(result["store_count"], 1)

    def test_a_copy_chain_to_a_plain_slot_load_resolves(self) -> None:
        graph = self._graph(reader="copy_load")
        site = self._site(call_site=hex(self._call_for("copy_load")))
        load = cd._slot_load(site, graph)
        self.assertIsNotNone(load)
        self.assertEqual(load["slot"], self.SLOT)
        self.assertEqual(load["register"], "%rax")
        self.assertEqual(load["shape"], "load")

    def test_a_copy_whose_source_is_not_the_slot_load_fails(self) -> None:
        row = self._row(reader="not_slot")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_copy_chain_longer_than_the_bound_fails(self) -> None:
        row = self._row(reader="overlong")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_two_reaching_definitions_of_a_followed_register_fail(self) -> None:
        row = self._row(reader="ambiguous")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    # -- a fallback lea hoisted across a single unconditional jmp ----------

    def test_a_fallback_lea_hoisted_across_a_jmp_passes(self) -> None:
        row = self._row(reader="hoisted")
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        result = row["check"]["result"]
        self.assertEqual(result["slot"], hex(self.SLOT))
        self.assertEqual(result["fallback_site"], "0x500000")
        self.assertIn("default_free", result["fallback_symbol"])
        self.assertEqual(result["call_register"], "%rax")

    def test_a_hoisted_fallback_that_is_not_default_free_fails(self) -> None:
        row = self._row(reader="hoisted", fallback_symbol="some_other_free")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_two_hoisted_fallback_definitions_fail(self) -> None:
        row = self._row(reader="hoisted_ambiguous")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_prologue_hoisted_fallback_passes(self) -> None:
        row = self._row(reader="prologue")
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        result = row["check"]["result"]
        self.assertEqual(result["slot"], hex(self.SLOT))
        self.assertEqual(result["fallback_site"], "0x500000")
        self.assertIn("default_free", result["fallback_symbol"])

    # -- a fallback whose linear unique-def scan is defeated by scratch reuse --

    def _reused_scratch_graph(self):
        graph = self._graph(reader="reused_scratch")
        graph.precision = SimpleNamespace(
            insns_by_func={0x500000: graph.functions[0][1]})
        return graph

    def _load_for_reused_scratch(self, engine):
        graph = self._reused_scratch_graph()
        with mock.patch.object(cd, "_closure_engine", return_value=engine):
            return cd._slot_load(
                self._site(call_site=hex(self._call_for("reused_scratch"))),
                graph)

    def test_a_fallback_resolved_by_reaching_defs_passes(self) -> None:
        engine = SimpleNamespace(_reaching_defs=lambda g, f, i, r: {2})
        load = self._load_for_reused_scratch(engine)
        self.assertIsNotNone(load)
        self.assertEqual(load["slot"], self.SLOT)
        self.assertEqual(load["fallback_site"], 0x500006)
        self.assertIn("default_free", load["fallback_symbol"])

    def test_without_the_reaching_analysis_the_reused_scratch_shape_fails(self) -> None:
        # No precision/CFG on the graph: the reaching fallback cannot run, so
        # the linear heuristic's refusal stands.  This is the negative control
        # proving the new rule is load-bearing rather than a widening.
        graph = self._graph(reader="reused_scratch")
        load = cd._slot_load(
            self._site(call_site=hex(self._call_for("reused_scratch"))),
            graph)
        self.assertIsNone(load)

    def test_two_reaching_fallback_definitions_still_fail(self) -> None:
        engine = SimpleNamespace(_reaching_defs=lambda g, f, i, r: {0, 2})
        self.assertIsNone(self._load_for_reused_scratch(engine))

    def test_a_reaching_fallback_that_is_not_a_lea_still_fails(self) -> None:
        engine = SimpleNamespace(_reaching_defs=lambda g, f, i, r: {1})
        self.assertIsNone(self._load_for_reused_scratch(engine))


class AllocatorSeamOperandProofControls(unittest.TestCase):
    """The O1 seam is proved from the call operand, never the function name.

    A site is admitted only when every reaching definition of the call register
    is a load of a ``FREE_FN``/``MALLOC_FN``/``REALLOC_FN`` global or the
    materialised ``default_*`` target selected by the ``test``/``cmov`` idiom.
    A merge arm that is a stack/field load or a dlsym/call result refuses.
    """

    FSTART = 0x500000

    # The compiled `mov hook; test; lea default; cmovne; call` idiom.
    POSITIVE = [
        (0x500000, "mov    0x40(%rip),%rax        # 9000 <runtime3mem7FREE_FN>"),
        (0x500007, "test   %rax,%rax"),
        (0x50000A, "lea    0x30(%rip),%rcx        # 5000 <runtime3mem12default_free>"),
        (0x500011, "cmovne %rax,%rcx"),
        (0x500014, "call   *%rcx"),
    ]
    COPY = [
        (0x500000, "mov    0x40(%rip),%rcx        # 9000 <runtime3mem7FREE_FN>"),
        (0x500007, "test   %rcx,%rcx"),
        (0x50000A, "lea    0x30(%rip),%rax        # 5000 <runtime3mem12default_free>"),
        (0x500011, "cmovne %rcx,%rax"),
        (0x500018, "mov    %rax,%rdx"),
        (0x50001F, "call   *%rdx"),
    ]
    NON_SEAM = [
        (0x500000, "mov    $0xdeadbeef,%rax"),
        (0x500005, "call   *%rax"),
    ]
    DLSYM = [
        (0x500000, "call   1234 <dlsym>"),
        (0x500005, "mov    %rax,%rcx"),
        (0x50000A, "call   *%rcx"),
    ]
    # The real compiled shape: the free target is a merge of the FREE_FN
    # hook/default and the `allocator().free` stack slot (the sibling DSO's
    # CRYPTO_free, a dlsym result).  The stack arm must refuse.
    MERGED = [
        (0x500000, "mov    0x20(%rsp),%rax"),
        (0x500007, "test   %rax,%rax"),
        (0x50000A, "jne    500018 <fallback+0x8>"),
        (0x50000C, "mov    0x40(%rip),%rax        # 9000 <runtime3mem7FREE_FN>"),
        (0x500013, "test   %rax,%rax"),
        (0x500016, "je     500018 <fallback+0x8>"),
        (0x500018, "call   *%rax"),
    ]
    TWO_SEAMS = [
        (0x500000, "mov    0x40(%rip),%rax        # 9000 <runtime3mem7FREE_FN>"),
        (0x500007, "test   %rax,%rax"),
        (0x50000A, "jne    500018 <fallback+0x8>"),
        (0x50000C, "mov    0x40(%rip),%rax        # 9008 <runtime3mem9MALLOC_FN>"),
        (0x500013, "test   %rax,%rax"),
        (0x500016, "je     500018 <fallback+0x8>"),
        (0x500018, "call   *%rax"),
    ]
    MISMATCH = [
        (0x500000, "mov    0x40(%rip),%rax        # 9000 <runtime3mem7FREE_FN>"),
        (0x500007, "test   %rax,%rax"),
        (0x50000A, "lea    0x30(%rip),%rcx        # 5010 <runtime3mem14default_malloc>"),
        (0x500011, "cmovne %rax,%rcx"),
        (0x500014, "call   *%rcx"),
    ]

    @staticmethod
    def _graph(insns, *, drop_symbol=None):
        import consumer_closure as cc
        symbols = {
            0x9000: "_RNvNtNtC_10openssl_rs7runtime3mem7FREE_FN.0",
            0x9008: "_RNvNtNtC_10openssl_rs7runtime3mem9MALLOC_FN.0",
            0x9010: "CRYPTO_set_mem_functions",
            0x5000: "_RNvNtNtC_10openssl_rs7runtime3mem12default_free.0",
            0x5010: "_RNvNtNtC_10openssl_rs7runtime3mem14default_malloc.0",
        }
        if drop_symbol in symbols:
            del symbols[drop_symbol]

        class _G:
            pass

        g = _G()
        g.functions = [(0x500000, insns)]
        g.funcs = {0x500000: "caller"}
        g.start_set = {0x500000}
        g.all_syms = symbols
        g.precision = SimpleNamespace(
            insns_by_func={0x500000: list(insns)})

        def seam_symbol(addr):
            name = symbols.get(addr) or ""
            for seam in ("MALLOC_FN", "REALLOC_FN", "FREE_FN"):
                if seam in name:
                    return seam
            return None

        g.seam_symbol = seam_symbol
        g.symbol_at = lambda addr: symbols.get(addr)
        return g

    @staticmethod
    def _site(call_addr, text="call   *%rax", **extra):
        site = {"kind": "call", "func": 0x500000, "addr": call_addr,
                "text": text}
        site.update(extra)
        return site

    def test_the_hook_and_default_idiom_resolves_from_the_operand(self):
        import consumer_closure as cc
        g = self._graph(self.POSITIVE)
        self.assertEqual(
            cc.allocator_seam_from_operand(g, self._site(0x500014,
                                                         "call   *%rcx")),
            "FREE_FN")

    def test_a_bounded_copy_chain_resolves(self):
        import consumer_closure as cc
        g = self._graph(self.COPY)
        self.assertEqual(
            cc.allocator_seam_from_operand(g, self._site(0x50001F,
                                                         "call   *%rdx")),
            "FREE_FN")

    def test_a_non_seam_indirect_call_is_not_claimed(self):
        import consumer_closure as cc
        g = self._graph(self.NON_SEAM)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x500005)))

    def test_a_dlsym_call_result_is_not_claimed(self):
        import consumer_closure as cc
        g = self._graph(self.DLSYM)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x50000A,
                                                         "call   *%rcx")))

    def test_a_merge_with_the_sibling_allocator_stack_arm_is_refused(self):
        import consumer_closure as cc
        g = self._graph(self.MERGED)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x500018)))

    def test_two_different_seams_are_ambiguous(self):
        import consumer_closure as cc
        g = self._graph(self.TWO_SEAMS)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x500018)))

    def test_a_default_of_another_seam_is_refused(self):
        # `FREE_FN` selecting `default_malloc` is not that seam's documented
        # default, so the correspondence is load-bearing, not cosmetic.
        import consumer_closure as cc
        g = self._graph(self.MISMATCH)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x500014,
                                                         "call   *%rcx")))

    def test_removing_the_seam_proof_falls_back(self):
        # Non-vacuity: with the FREE_FN symbol gone the same operand closure
        # proves nothing, so the site is not claimed.
        import consumer_closure as cc
        g = self._graph(self.POSITIVE, drop_symbol=0x9000)
        self.assertIsNone(
            cc.allocator_seam_from_operand(g, self._site(0x500014,
                                                         "call   *%rcx")))

    def test_the_function_name_is_not_the_admission_gate(self):
        import consumer_closure as cc
        g = self._graph(self.POSITIVE)
        # A name the old allowlist accepted is not enough without the operand
        # proof; and an unrelated name is admitted with it.
        self.assertIsNone(cc.allocator_contract_witness(
            g, self._site(0x500014, "call   *%rcx", seam="FREE_FN",
                          operand_seam=None), "append_current"))
        witness = cc.allocator_contract_witness(
            g, self._site(0x500014, "call   *%rcx", operand_seam="FREE_FN"),
            "ordinary_drop_glue")
        self.assertIsNotNone(witness)
        self.assertIs(witness["contract_bounded"], True)
        self.assertEqual(witness["class"], cc.ABI_CONTRACT_ALLOCATOR)


class StructFieldDispatchContractControls(unittest.TestCase):
    """A struct-field dispatch passes only on the enumerated dispatch table.

    ``OsslStoreLoader::p_close`` is loaded from ``0xb8(%base)`` and called.  The
    positive case proves the candidate's store providers publish one dispatch
    table whose ``OSSL_FUNC_STORE_CLOSE`` entry is ``file_close``.  An offset not
    in the registry, a field whose installer set is not closed, and the legacy
    close callback that is deliberately refused all keep the row failing.
    """

    DIGEST = "d" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }
    FSTART = 0x600000
    CALL = 0x600008
    TARGET = 0x600100
    DISPATCH = 0x700000
    OTHER = 0x702000
    DEFLT = 0x710000
    BASE = 0x710020
    TARGET_SYM = ("_RNvNtNtCs5Ea7QyptdSP_10openssl_rs8provider10file_store"
                  "10file_close")

    class _FakeGraph:
        def __init__(self, functions, funcs, digest, symbols, u32, u64,
                     start_set, sym_at):
            self.path = Path("libcrypto.so.3")
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs
            self.start_set = start_set
            self._symbols = symbols
            self._u32 = u32
            self._u64 = u64
            self._sym_at = sym_at

        def symbol_addresses_by_name(self):
            return self._symbols

        def read_u32(self, addr):
            return self._u32.get(addr)

        def read_u64(self, addr):
            return self._u64.get(addr)

        def symbol_at(self, addr):
            return self._sym_at.get(addr)

    @classmethod
    def _graph(cls, *, offset=0xB8,
               reader="OSSL_STORE_open_ex", closed=True):
        reader_insns = [
            (cls.FSTART, "mov    0x%x(%%r14),%%rax" % offset),
            (cls.FSTART + 5, "test   %rax,%rax"),
            (cls.CALL, "call   *%rax"),
        ]
        functions = [(cls.FSTART, reader_insns)]
        funcs = {cls.FSTART: reader}
        symbols = {
            "ossl_file_store_functions": [cls.DISPATCH],
            "_RNvNtNtCs5Ea7QyptdSP_10openssl_rs8provider10file_store12DEFLT_STORES":
                [cls.DEFLT],
            "_RNvNtNtCs5Ea7QyptdSP_10openssl_rs8provider10file_store11BASE_STORES":
                [cls.BASE],
        }
        u64 = {
            cls.DISPATCH + 8: cls.TARGET,
            cls.DEFLT: 0x1,
            cls.DEFLT + 16: cls.DISPATCH,
            cls.BASE: 0x1,
            cls.BASE + 16: cls.DISPATCH if closed else cls.OTHER,
        }
        u32 = {cls.DISPATCH: 7, cls.DISPATCH + 16: 0}
        return cls._FakeGraph(
            functions, funcs, cls.DIGEST, symbols, u32, u64,
            {cls.TARGET}, {cls.TARGET: cls.TARGET_SYM})

    @classmethod
    def _site(cls, call_site=None):
        return {
            "dso": "libcrypto.so.3",
            "function": hex(cls.FSTART),
            "call_site": hex(cls.CALL if call_site is None else call_site),
            "reason": "reg-top",
            "class": "materialised",
            "text": "call   *%rax",
        }

    @classmethod
    def _row(cls, *, offset=0xB8, closed=True, reader="OSSL_STORE_open_ex"):
        graph = cls._graph(offset=offset, closed=closed, reader=reader)
        with mock.patch.multiple(
                cd,
                _slot_dso_path=mock.Mock(
                    return_value=Path("/fake/libcrypto.so.3")),
                _slot_dso_digest=mock.Mock(return_value=cls.DIGEST),
                _slot_graph=mock.Mock(return_value=graph)):
            receipt = {"precision": {"residual_sites": [cls._site()]}}
            return cd._residual_rows(
                receipt, "synthetic", cls.IDENTITY, {"available": True})[0]

    @staticmethod
    def _passes(row):
        return cd._evaluate_bar(row["edge"], row["reason"], row["check"])

    def test_the_registry_records_the_field_contract(self) -> None:
        contract = cd.FIELD_CONTRACTS[0xB8]
        for key in ("struct", "field", "offset", "writer", "writer_source",
                    "interface", "dispatch_id", "dispatch_table_suffix",
                    "algorithm_table_suffixes", "target", "assumption",
                    "scope", "falsifier"):
            self.assertIn(key, contract)
        self.assertEqual(contract["field"], "p_close")
        self.assertEqual(contract["dispatch_id"], 7)

    def test_an_unregistered_field_offset_still_fails(self) -> None:
        row = self._row(offset=0x40)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_field_whose_installer_set_is_not_closed_fails(self) -> None:
        row = self._row(closed=False)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_a_reader_outside_the_declared_scope_fails(self) -> None:
        row = self._row(reader="some_other_store_entry")
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_the_legacy_close_callback_is_refused(self) -> None:
        self.assertNotIn(0x50, cd.FIELD_CONTRACTS)
        refusal = cd.FIELD_CONTRACT_REFUSALS[0x50]
        self.assertEqual(refusal["field"], "closefn")
        self.assertEqual(refusal["writer"], "OSS_STORE_LOADER_set_close")
        self.assertIn("arbitrary", refusal["reason"])
        row = self._row(offset=0x50)
        self.assertFalse(self._passes(row)["passes"])
        self.assertIsNone(row["check"]["result"])

    def test_the_positive_case_records_the_observation(self) -> None:
        row = self._row()
        bar = self._passes(row)
        self.assertTrue(bar["passes"], bar)
        self.assertEqual(row["reason"],
                         "abi-contract:field:OsslStoreLoader.p_close")
        result = row["check"]["result"]
        self.assertEqual(result["struct"], "OsslStoreLoader")
        self.assertEqual(result["field"], "p_close")
        self.assertEqual(result["offset"], hex(0xB8))
        self.assertEqual(result["reader_function"], "OSSL_STORE_open_ex")
        self.assertEqual(result["writer"], "loader_from_algorithm")
        self.assertEqual(result["writer_source"], "src/store/store_meth.rs:401")
        self.assertEqual(result["dispatch_id"], 7)
        self.assertEqual(result["algorithm_tables"], {
            "DEFLT_STORES": hex(self.DISPATCH),
            "BASE_STORES": hex(self.DISPATCH),
        })
        self.assertEqual(result["observed_target"]["symbol"], self.TARGET_SYM)
        self.assertEqual(result["allowed_targets"],
                         ["openssl_rs::provider::file_store::file_close"])
        self.assertIn("field-contract", row["check"]["procedure"])


class ConfModuleFieldContractControls(unittest.TestCase):
    """The ``ConfModule.init``/``finish`` external-ABI field contracts.

    The target set is open (``CONF_module_add`` and a loaded DSO's
    ``OPENSSL_init``/``OPENSSL_finish``), so the checkable obligation is
    structural: the reader load sits at the declared offset in
    ``CONF_modules_load`` and the named installer stores its parameter to that
    offset.  A stack store is not an installer store; an unregistered offset, a
    foreign reader, an absent installer and an installer that never stores the
    offset all keep the row failing.
    """

    DIGEST = "e" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }
    FSTART = 0x700000
    INSTALLER = 0x800000
    INSTALLER_SYMBOL = (
        "_RNvNtNtCshtNhG5WbMty_10openssl_rs7runtime7confmod10module_add"
        ".llvm.12018629563290907168")

    class _FakeGraph:
        def __init__(self, functions, funcs, digest, symbols):
            self.path = Path("libcrypto.so.3")
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs
            self._symbols = symbols

        def symbol_addresses_by_name(self):
            return self._symbols

    @classmethod
    def _graph(cls, *, offset=0x10, reader="CONF_modules_load",
               installer_insns=None, include_installer=True):
        reader_insns = [
            (cls.FSTART, "mov    0x%x(%%r13),%%r15" % offset),
            (cls.FSTART + 5, "test   %r15,%r15"),
            (cls.FSTART + 8, "call   *%r15"),
        ]
        functions = [(cls.FSTART, reader_insns)]
        funcs = {cls.FSTART: reader}
        symbols = {}
        if include_installer:
            if installer_insns is None:
                installer_insns = ["mov    %r13,0x10(%r14)",
                                   "mov    %rbp,0x18(%r14)"]
            body = [(cls.INSTALLER + i * 4, text)
                    for i, text in enumerate(installer_insns)]
            functions.append((cls.INSTALLER, body))
            funcs[cls.INSTALLER] = "module_add"
            symbols[cls.INSTALLER_SYMBOL] = [cls.INSTALLER]
        return cls._FakeGraph(functions, funcs, cls.DIGEST, symbols)

    @classmethod
    def _site(cls):
        return {
            "dso": "libcrypto.so.3",
            "function": hex(cls.FSTART),
            "call_site": hex(cls.FSTART + 8),
            "reason": "reg-top",
            "class": "materialised",
            "text": "call   *%r15",
        }

    @classmethod
    def _check(cls, **kwargs):
        graph = cls._graph(**kwargs)
        site = cls._site()
        with mock.patch.multiple(
                cd,
                _slot_dso_path=mock.Mock(
                    return_value=Path("/fake/libcrypto.so.3")),
                _slot_dso_digest=mock.Mock(return_value=cls.DIGEST),
                _slot_graph=mock.Mock(return_value=graph)):
            return cd._slot_contract_check(site, cls.IDENTITY, cd.REPO_ROOT)

    def test_the_registry_records_both_field_contracts(self) -> None:
        for offset, field in ((0x10, "init"), (0x18, "finish")):
            contract = cd.FIELD_CONTRACTS[offset]
            self.assertEqual(contract["kind"], "conf-module")
            self.assertEqual(contract["field"], field)
            for key in ("reader_function_suffixes", "installer_symbol_suffixes",
                        "writer", "writer_source", "interface", "target_set",
                        "assumption", "scope", "falsifier"):
                self.assertIn(key, contract)
            self.assertIn("open", contract["target_set"].lower())

    def test_the_init_positive_case_records_the_observation(self) -> None:
        record = self._check(offset=0x10)
        self.assertIsNotNone(record)
        result = record["result"]
        self.assertEqual(result["decision"], "bounded")
        self.assertEqual(result["contract"], "abi-contract:field:ConfModule.init")
        self.assertEqual(result["field"], "init")
        self.assertEqual(result["offset"], hex(0x10))
        self.assertEqual(result["reader_function"], "CONF_modules_load")
        self.assertEqual(result["installer_store_sites"], [hex(self.INSTALLER)])
        self.assertIn("open", result["target_set"].lower())

    def test_the_finish_positive_case_records_the_observation(self) -> None:
        record = self._check(offset=0x18)
        self.assertIsNotNone(record)
        result = record["result"]
        self.assertEqual(result["contract"],
                         "abi-contract:field:ConfModule.finish")
        self.assertEqual(result["field"], "finish")
        self.assertEqual(result["offset"], hex(0x18))
        self.assertEqual(result["installer_store_sites"],
                         [hex(self.INSTALLER + 4)])

    def test_an_unregistered_offset_still_fails(self) -> None:
        self.assertIsNone(self._check(offset=0x20))

    def test_a_reader_outside_the_declared_scope_fails(self) -> None:
        self.assertIsNone(self._check(offset=0x10, reader="some_other_reader"))

    def test_an_absent_installer_fails(self) -> None:
        self.assertIsNone(self._check(offset=0x10, include_installer=False))

    def test_an_installer_that_never_stores_the_offset_fails(self) -> None:
        self.assertIsNone(self._check(
            offset=0x10, installer_insns=["mov    %rax,0x20(%r14)"]))

    def test_a_stack_store_is_not_an_installer_store(self) -> None:
        # The same displacement off %rsp is a frame slot, not a ConfModule field.
        self.assertIsNone(self._check(
            offset=0x10, installer_insns=["mov    %rax,0x10(%rsp)"]))


class ProviderMethodSlotContractControls(unittest.TestCase):
    """The in-image provider method-table slot contracts.

    A ``call *disp(%base)`` is invisible to the register-load scans.  The
    contract enumerates the target from the candidate image: each declared table
    exists exactly once, its slot holds an in-image function start whose symbol
    names the mechanism.  A different displacement, a foreign reader, an absent
    or duplicated table, a null/non-start slot and an unrelated target all keep
    the row failing.
    """

    DIGEST = "f" * 64
    IDENTITY = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": DIGEST,
    }
    FSTART = 0x900000
    CHACHA_TABLE = 0xA00000
    CHACHA_TARGET = 0xB00000
    CHACHA_SYMBOL = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider6cipher"
                     "15chacha20_cipher")
    CHACHA_TABLE_SYMBOL = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider6cipher"
                           "11CHACHA20_HW")
    DSA_TABLE = 0xA10040
    RSA_TABLE = 0xA10080
    DSA_TARGET = 0xB10010
    RSA_TARGET = 0xB10020
    DSA_SYMBOL = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider17decode_msblob2key"
                  "15dsa_decode_void")
    RSA_SYMBOL = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider17decode_msblob2key"
                  "15rsa_decode_void")

    class _FakeGraph:
        def __init__(self, functions, funcs, digest, symbols, u64, start_set,
                     sym_at):
            self.path = Path("libcrypto.so.3")
            self.sha256 = digest
            self.functions = functions
            self.funcs = funcs
            self._symbols = symbols
            self._u64 = u64
            self.start_set = start_set
            self._sym_at = sym_at

        def symbol_addresses_by_name(self):
            return self._symbols

        def read_u64(self, addr):
            return self._u64.get(addr)

        def symbol_at(self, addr):
            return self._sym_at.get(addr)

    @classmethod
    def _chacha_graph(cls, *, displacement=0x8,
                      reader="chacha20_poly1305_aead_cipher",
                      target=CHACHA_TARGET, symbol=CHACHA_SYMBOL,
                      tables=None):
        insns = [(cls.FSTART, "call   *0x%x(%%rbx)" % displacement)]
        functions = [(cls.FSTART, insns)]
        funcs = {cls.FSTART: reader}
        if tables is None:
            tables = {(cls.CHACHA_TABLE_SYMBOL): cls.CHACHA_TABLE}
        symbols = {name: [addr] for name, addr in tables.items()}
        u64 = {}
        for addr in tables.values():
            u64[addr + displacement] = target
        return cls._FakeGraph(functions, funcs, cls.DIGEST, symbols, u64,
                              {target} if target else set(),
                              {target: symbol} if target else {})

    @classmethod
    def _msblob_graph(cls, *, displacement=0x18,
                      reader="msblob2key_decode", dsa=DSA_TARGET,
                      rsa=RSA_TARGET, dsa_symbol=DSA_SYMBOL,
                      rsa_symbol=RSA_SYMBOL):
        insns = [(cls.FSTART, "call   *0x%x(%%r13)" % displacement)]
        functions = [(cls.FSTART, insns)]
        funcs = {cls.FSTART: reader}
        symbols = {
            "_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider17decode_msblob2key"
            "15MSTYPE2DSA_DESC": [cls.DSA_TABLE],
            "_RNvNtNtCshtNhG5WbMty_10openssl_rs8provider17decode_msblob2key"
            "15MSTYPE2RSA_DESC": [cls.RSA_TABLE],
        }
        u64 = {cls.DSA_TABLE + displacement: dsa,
               cls.RSA_TABLE + displacement: rsa}
        start_set = {t for t in (dsa, rsa) if t}
        sym_at = {t: s for t, s in ((dsa, dsa_symbol), (rsa, rsa_symbol)) if t}
        return cls._FakeGraph(functions, funcs, cls.DIGEST, symbols, u64,
                              start_set, sym_at)

    @classmethod
    def _check(cls, graph, *, text, call_site=None, cls_="field"):
        site = {
            "dso": "libcrypto.so.3",
            "function": hex(cls.FSTART),
            "call_site": hex(cls.FSTART if call_site is None else call_site),
            "reason": "base-slot-partial",
            "class": cls_,
            "text": text,
        }
        with mock.patch.multiple(
                cd,
                _slot_dso_path=mock.Mock(
                    return_value=Path("/fake/libcrypto.so.3")),
                _slot_dso_digest=mock.Mock(return_value=cls.DIGEST),
                _slot_graph=mock.Mock(return_value=graph)):
            return cd._slot_contract_check(site, cls.IDENTITY, cd.REPO_ROOT)

    def test_the_registry_records_both_slot_contracts(self) -> None:
        by_offset = {c["offset"]: c for c in cd.PROVIDER_METHOD_SLOT_CONTRACTS}
        self.assertIn(0x8, by_offset)
        self.assertIn(0x18, by_offset)
        for contract in cd.PROVIDER_METHOD_SLOT_CONTRACTS:
            for key in ("reader_function_suffixes", "table_symbol_suffixes",
                        "target_symbol_parts", "interface", "assumption",
                        "scope", "falsifier"):
                self.assertIn(key, contract)

    def test_the_chacha_positive_case_enumerates_one_target(self) -> None:
        record = self._check(self._chacha_graph(), text="call   *0x8(%rbx)")
        self.assertIsNotNone(record)
        result = record["result"]
        self.assertEqual(result["decision"], "bounded")
        self.assertEqual(
            result["contract"],
            "abi-contract:provider-method-slot:CHACHA20_HW.cipher")
        self.assertEqual(result["observed_targets"], [hex(self.CHACHA_TARGET)])
        self.assertEqual(result["tables"], {
            "CHACHA20_HW": hex(self.CHACHA_TABLE)})
        self.assertEqual(result["target_symbols"], [self.CHACHA_SYMBOL])

    def test_the_msblob_positive_case_enumerates_two_targets(self) -> None:
        record = self._check(self._msblob_graph(), text="call   *0x18(%r13)")
        self.assertIsNotNone(record)
        result = record["result"]
        self.assertEqual(
            result["contract"],
            "abi-contract:provider-method-slot:MSBLOB_DESC.read_private_key")
        self.assertEqual(result["observed_targets"],
                         [hex(self.DSA_TARGET), hex(self.RSA_TARGET)])

    def test_a_different_displacement_on_the_same_function_fails(self) -> None:
        self.assertIsNone(self._check(
            self._chacha_graph(displacement=0x10),
            text="call   *0x10(%rbx)"))

    def test_a_foreign_reader_on_the_same_pattern_fails(self) -> None:
        self.assertIsNone(self._check(
            self._chacha_graph(reader="some_other_cipher"),
            text="call   *0x8(%rbx)"))

    def test_an_absent_table_fails(self) -> None:
        self.assertIsNone(self._check(
            self._chacha_graph(tables={}), text="call   *0x8(%rbx)"))

    def test_a_null_slot_fails(self) -> None:
        self.assertIsNone(self._check(
            self._chacha_graph(target=None), text="call   *0x8(%rbx)"))

    def test_a_target_that_is_not_a_function_start_fails(self) -> None:
        graph = self._chacha_graph()
        graph.start_set = set()
        self.assertIsNone(self._check(graph, text="call   *0x8(%rbx)"))

    def test_a_target_symbol_outside_the_mechanism_fails(self) -> None:
        self.assertIsNone(self._check(
            self._chacha_graph(symbol="unrelated_function"),
            text="call   *0x8(%rbx)"))

    def test_an_msblob_symbol_outside_the_mechanism_fails(self) -> None:
        self.assertIsNone(self._check(
            self._msblob_graph(dsa_symbol="unrelated_function"),
            text="call   *0x18(%r13)"))


class OpaqueContractControls(unittest.TestCase):
    """A contract is scoped only with an assumption, a scope and a falsifier."""

    def test_a_registry_class_is_scoped(self) -> None:
        contract, missing = cd._contract_record("ABI_CONTRACT_PROVIDER")
        self.assertIsNotNone(contract)
        self.assertEqual(missing, [])
        self.assertTrue(contract.get("contract"))
        self.assertTrue(contract.get("covers"))
        self.assertTrue(contract.get("does_not_cover"))

    def test_an_unknown_class_is_unscoped(self) -> None:
        contract, missing = cd._contract_record("ABI_NOT_A_CLASS")
        self.assertIsNone(contract)
        self.assertTrue(missing)

    def test_an_abi_class_without_a_contract_is_listed(self) -> None:
        receipt = {"precision": {"unresolved_by_class": {"ABI_MYSTERY": 4}}}
        audit = cd.audit_opaque_dict(receipt, consumer="synthetic")
        self.assertEqual(audit["unscoped_contract_rows"], 1)
        self.assertEqual(audit["operations"][0]["operation"], "ABI_MYSTERY")
        self.assertFalse(audit["operations"][0]["scoped_contract"])

    def test_a_dlsym_literal_without_a_contract_is_listed(self) -> None:
        receipt = {"precision": {"dlsym_literals": {
            "libcrypto.so.3": {
                "ERR_get_state": {"sites": 1, "exported": True},
                "MYSTERY": {"sites": 2, "exported": True},
            }}}}
        audit = cd.audit_opaque_dict(receipt, consumer="synthetic")
        listed = {r["operation"]: r for r in audit["operations"]}
        self.assertNotIn("ERR_get_state", listed)  # covered by the registry
        self.assertIn("MYSTERY", listed)
        self.assertFalse(listed["MYSTERY"]["scoped_contract"])
        self.assertEqual(listed["MYSTERY"]["sites"], 2)

    def test_an_unmodelled_shared_object_is_listed(self) -> None:
        receipt = {"artifact_identity": {"dynamic": {
            "needed": ["libcrypto.so.3", "libc.so.6"]}}}
        audit = cd.audit_opaque_dict(receipt, consumer="synthetic")
        operations = [r["operation"] for r in audit["operations"]]
        self.assertIn("libc.so.6", operations)
        self.assertNotIn("libcrypto.so.3", operations)


class AggregateControls(unittest.TestCase):
    """An aggregate that passes while containing a blocked row is refused."""

    def test_a_pass_with_a_blocked_row_is_refused(self) -> None:
        row = {"id": "cell", "state": "NOT_ESTABLISHED", "blocked": True,
               "locator": "cell"}
        result = cd._aggregate("synthetic", Path(__file__).resolve(), {},
                               "PASS", "verdict.value", [row])
        self.assertEqual(
            result["refusal"]["code"], "CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW")
        self.assertTrue(result["blocked_rows_visible_in_document"])

    def test_a_failure_with_a_blocked_row_is_not_refused(self) -> None:
        row = {"id": "cell", "state": "NOT_ESTABLISHED", "blocked": True,
               "locator": "cell"}
        result = cd._aggregate("synthetic", Path(__file__).resolve(), {},
                               "FAIL", "verdict.value", [row])
        self.assertIsNone(result["refusal"])

    def test_the_real_freeze_keeps_its_blocked_rows_visible(self) -> None:
        result = cd.audit_aggregates()
        freeze = next(a for a in result["aggregates"]
                      if a["aggregate"] == "freeze-b85c")
        self.assertEqual(freeze["reported_overall_state"], "FAIL")
        self.assertTrue(freeze["blocked_rows"])
        self.assertTrue(freeze["blocked_rows_visible_in_document"])
        self.assertIsNone(freeze["refusal"])

    def test_the_real_risk_acceptance_reports_failure_and_is_accepted(self) -> None:
        result = cd.audit_aggregates()
        graduation = next(
            a for a in result["aggregates"]
            if a["aggregate"] == "safe-compatible-openssh-b85c")
        self.assertEqual(graduation["reported_overall_state"], "FAIL")
        self.assertIn("dissent", graduation["blocked_rows"])
        self.assertTrue(graduation["blocked_rows_visible_in_document"])
        self.assertIsNone(graduation["refusal"])

    def test_the_historical_graduation_pass_still_refuses(self) -> None:
        history = cd.REPO_ROOT / "evidence/etp-t15/history/SAFE-COMPATIBLE-openssh-b85c.json"
        result = cd._aggregate_graduation(history, "safe-compatible-openssh-b85c-history")
        self.assertEqual(result["reported_overall_state"], "PASS")
        self.assertIn("dissent", result["blocked_rows"])
        self.assertEqual(
            result["refusal"]["code"],
            "CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW")

    def test_a_retraction_of_a_sub_claim_is_not_a_blocked_row(self) -> None:
        result = cd.audit_aggregates()
        graduation = next(
            a for a in result["aggregates"]
            if a["aggregate"] == "safe-compatible-openssh-b85c")
        retraction = next(
            r for r in graduation["rows"] if r["id"] == "retraction")
        self.assertFalse(retraction["blocked"])
        self.assertEqual(retraction["state"], "RETRACTED_SUB_CLAIM")


class DeterminismControls(unittest.TestCase):
    """Two builds over the same records are byte identical and reproducible."""

    def test_build_documents_is_byte_stable(self) -> None:
        commit = cd._check_commit(cd.REPO_ROOT)
        first = cd.build_documents(commit)
        second = cd.build_documents(commit)
        for left, right in zip(first, second):
            self.assertEqual(
                json.dumps(left, indent=2, sort_keys=True).encode(),
                json.dumps(right, indent=2, sort_keys=True).encode())

    def test_aggregate_audit_is_stable(self) -> None:
        first = json.dumps(cd.audit_aggregates(), sort_keys=True)
        second = json.dumps(cd.audit_aggregates(), sort_keys=True)
        self.assertEqual(first, second)

    def test_committed_evidence_matches_a_fresh_build(self) -> None:
        exclusions_path = EVIDENCE / "EXCLUSIONS.json"
        opaque_path = EVIDENCE / "OPAQUE-OPERATIONS.json"
        if not exclusions_path.is_file() or not opaque_path.is_file():
            self.skipTest("ETP-T10 evidence has not been emitted")
        exclusions = json.loads(exclusions_path.read_text(encoding="utf-8"))
        commit = exclusions["identity"]["commit"]
        fresh_exclusions, fresh_opaque = cd.build_documents(commit)
        self.assertEqual(
            json.dumps(fresh_exclusions, indent=2, sort_keys=True) + "\n",
            exclusions_path.read_text(encoding="utf-8"))
        self.assertEqual(
            json.dumps(fresh_opaque, indent=2, sort_keys=True) + "\n",
            opaque_path.read_text(encoding="utf-8"))

    def test_self_test_passes(self) -> None:
        self.assertEqual(cd.self_test(), 0)


class MemoryBoundControls(unittest.TestCase):
    """The closure producer's retained state is bounded by construction.

    The ssh run grew by every call instruction in libcrypto because the
    resolver kept its per-call log after the final pass.  These controls pin
    the two mechanisms that bound it: the log is released, and section
    hashing streams through a cache that stores only compact facts.
    """

    def test_multi_pass_resolver_releases_the_call_log(self) -> None:
        import consumer_closure as cc

        class _Graph:
            functions = []
            dynamic_defs = {}

        resolver = cc.PrecisionResolver(_Graph())
        resolver.calls = [(0x10, 0x20, [], 0x11)]
        resolver.call_stack_args = {(0x10, 0x11): (0x20,)}
        resolver.run(passes=3)
        self.assertEqual(resolver.calls, [])
        self.assertEqual(resolver.call_stack_args, {})

        # ``release_call_log`` bounds the log regardless of how it was filled.
        resolver.calls = [(0x10, 0x20, [], 0x11)]
        resolver.call_stack_args = {(0x10, 0x11): (0x20,)}
        resolver.release_call_log()
        self.assertEqual(resolver.calls, [])
        self.assertEqual(resolver.call_stack_args, {})

    def test_section_digest_streams_and_caches_only_compact_facts(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "subject.so"
            # Larger than one read chunk, so the streaming path is exercised.
            data = b"asdf" * ((cc.SECTION_READ_CHUNK * 2) // 4 + 3)
            path.write_bytes(data)

            graph = cc.DsoGraph.__new__(cc.DsoGraph)
            graph.path = path
            graph.sections = {".text": (0, 0, len(data))}
            graph._section_digest_cache = cc._bounded_cache.BoundedCache(
                max_entries=2, max_value_bytes=4096)

            digest, size = graph._section_digest(".text")
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            self.assertEqual(size, len(data))

            # A repeated request is served from the compact-fact cache.
            self.assertEqual(graph._section_digest(".text"), (digest, size))
            self.assertEqual(graph._section_digest_cache.stats().entries, 1)

            # The cache is bounded: a third distinct key evicts the oldest.
            graph._section_digest_cache.put("a", ("0", 1))
            graph._section_digest_cache.put("b", ("1", 1))
            graph._section_digest_cache.put("c", ("2", 1))
            self.assertEqual(graph._section_digest_cache.stats().entries, 2)
            self.assertNotIn(".text", graph._section_digest_cache)

            # Raw content is refused, even nested in a compact-looking value.
            with self.assertRaises(TypeError):
                graph._section_digest_cache.put("raw", b"section bytes")
            with self.assertRaises(TypeError):
                graph._section_digest_cache.put("nested", {"blob": data})


class SplitPairIdentityControls(unittest.TestCase):
    """The candidate identity binds both halves of the OpenSSL split pair.

    The ssh closure recorded libcrypto but a null libssl, because libssl is not
    in the consumer's ``DT_NEEDED``.  The identity must resolve the companion
    from the admitted install, and state why when it genuinely cannot.
    """

    def test_both_digests_when_both_libraries_are_present(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp)
            (install / "lib").mkdir()
            crypto = install / "lib" / "libcrypto.so.3"
            ssl = install / "lib" / "libssl.so.3"
            crypto.write_bytes(b"libcrypto-bytes")
            ssl.write_bytes(b"libssl-bytes")
            classification = {
                "openssl_sonames": {
                    "libcrypto.so.3": {"resolved_sha256": cc.sha256_file(crypto)},
                },
                "all_openssl_under_install": True,
            }

            identity = cc._split_pair_digests(install, classification)
            self.assertEqual(
                identity["libcrypto_so_3_sha256"],
                hashlib.sha256(b"libcrypto-bytes").hexdigest())
            self.assertEqual(
                identity["libssl_so_3_sha256"],
                hashlib.sha256(b"libssl-bytes").hexdigest())
            self.assertEqual(
                identity["libssl_so_3_basis"],
                "admitted-install lib/libssl.so.3")

    def test_an_absent_companion_records_the_reason(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp)
            (install / "lib").mkdir()
            (install / "lib" / "libcrypto.so.3").write_bytes(b"c")
            classification = {"openssl_sonames": {},
                              "all_openssl_under_install": False}

            identity = cc._split_pair_digests(install, classification)
            self.assertIsNone(identity["libssl_so_3_sha256"])
            self.assertIn("not discoverable", identity["libssl_so_3_basis"])


def _elf_base_with_build_id():
    """A small system ELF carrying a GNU build-id, or ``None``."""
    import consumer_closure as cc

    for candidate in ("/bin/true", "/bin/ls", "/usr/bin/env", "/bin/cat"):
        path = Path(candidate)
        if path.is_file() and cc.elf_build_id(path):
            return path
    return None


def _add_dwarf(elf: Path, scratch: Path, *, sections=(".debug_info",
                                                      ".debug_line")) -> Path:
    for name in sections:
        blob = scratch / (name.lstrip(".") + ".bin")
        blob.write_bytes(b"\0" * 32)
        subprocess.run(["objcopy", f"--add-section={name}={blob}", str(elf)],
                       check=True, capture_output=True)
    return elf


def _flip_build_id(elf: Path, scratch: Path) -> None:
    note = scratch / "build-id.note"
    subprocess.run(["objcopy", f"--dump-section=.note.gnu.build-id={note}",
                    str(elf)], check=True, capture_output=True)
    data = bytearray(note.read_bytes())
    data[-1] ^= 0xFF
    note.write_bytes(bytes(data))
    subprocess.run(["objcopy", f"--update-section=.note.gnu.build-id={note}",
                    str(elf)], check=True, capture_output=True)


def _remove_build_id(elf: Path) -> None:
    subprocess.run(["objcopy", "--remove-section=.note.gnu.build-id", str(elf)],
                   check=True, capture_output=True)


class DebugSidecarIdentityControls(unittest.TestCase):
    """An external DWARF sidecar is bound to the shipped DSO by build-id.

    A stripped same-link subject carries no DWARF, so line attribution must
    come from the sidecar.  A sidecar that belongs to a different binary, or
    that lacks the DWARF sections the attribution needs, is refused rather than
    mis-attributed; a missing build-id on either side is fatal because the
    binding could not be established at all.
    """

    def setUp(self) -> None:
        import consumer_closure as cc

        if shutil.which("readelf") is None or shutil.which("objcopy") is None:
            self.skipTest("binutils readelf/objcopy unavailable")
        self.cc = cc
        base = _elf_base_with_build_id()
        if base is None:
            self.skipTest("no system ELF with a GNU build-id is available")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.base = self.tmp / "subject.so"
        shutil.copy(base, self.base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _sidecar(self, name: str = "subject.debug") -> Path:
        side = self.tmp / name
        shutil.copy(self.base, side)
        return _add_dwarf(side, self.tmp)

    def test_a_matching_sidecar_records_both_digests_and_build_id(self) -> None:
        side = self._sidecar()
        identity = self.cc.debug_file_identity(self.base, side, self.tmp)
        self.assertEqual(identity["sha256"], self.cc.sha256_file(side))
        self.assertEqual(identity["path"], "subject.debug")
        self.assertEqual(identity["gnu_build_id"], self.cc.elf_build_id(self.base))
        self.assertEqual(identity["shipped_dso_gnu_build_id"],
                         self.cc.elf_build_id(self.base))
        self.assertEqual(identity["dwarf_sections"],
                         [".debug_info", ".debug_line"])
        self.assertEqual(identity["kind"], "external-debug-sidecar")

    def test_a_sidecar_with_a_different_build_id_is_refused(self) -> None:
        side = self._sidecar()
        _flip_build_id(side, self.tmp)
        self.assertNotEqual(self.cc.elf_build_id(side),
                            self.cc.elf_build_id(self.base))
        with self.assertRaises(self.cc.DebugFileRefusal) as raised:
            self.cc.debug_file_identity(self.base, side, self.tmp)
        self.assertEqual(raised.exception.code, "BUILD_ID_MISMATCH")

    def test_a_sidecar_missing_debug_line_is_refused(self) -> None:
        side = self.tmp / "nodwarf.debug"
        shutil.copy(self.base, side)
        _add_dwarf(side, self.tmp, sections=(".debug_info",))
        with self.assertRaises(self.cc.DebugFileRefusal) as raised:
            self.cc.debug_file_identity(self.base, side, self.tmp)
        self.assertEqual(raised.exception.code, "DEBUG_FILE_NO_DWARF")
        self.assertIn(".debug_line", raised.exception.detail)

    def test_a_subject_with_no_build_id_is_refused(self) -> None:
        subject = self.tmp / "stripnote.so"
        shutil.copy(self.base, subject)
        _remove_build_id(subject)
        side = self._sidecar()
        self.assertIsNone(self.cc.elf_build_id(subject))
        with self.assertRaises(self.cc.DebugFileRefusal) as raised:
            self.cc.debug_file_identity(subject, side, self.tmp)
        self.assertEqual(raised.exception.code, "BUILD_ID_ABSENT")

    def test_absent_debug_file_leaves_the_identity_unchanged(self) -> None:
        before = {"install_prefix": "artifacts/install",
                  "libcrypto_so_3_sha256": "a" * 64}
        after = self.cc.attach_debug_identity(dict(before), None)
        self.assertEqual(after, before)
        self.assertNotIn("debug_file", after)

    def test_a_matching_sidecar_marks_the_candidate_not_self_contained(self) -> None:
        side = self._sidecar()
        identity = self.cc.debug_file_identity(self.base, side, self.tmp)
        doc = self.cc.attach_debug_identity(
            {"install_prefix": "artifacts/install"}, identity)
        self.assertFalse(doc["candidate_is_self_contained"])
        self.assertTrue(doc["candidate_is_stripped_same_link"])
        self.assertEqual(doc["debug_file"], identity)


class InlinedDeclFileAttributionControls(unittest.TestCase):
    """DWARF file attribution follows a bounded DW_AT_specification chain.

    A DIE whose abstract origin has no ``DW_AT_decl_file`` is not unattributed
    when the file is one (or a few) specification hops away.  A chain with no
    file anywhere, and a cyclic chain, are both refused under the
    ``unresolvable_decl_file`` label; a file index that exists but is absent
    from the unit's line table keeps the distinct ``unresolvable_file_index``
    label.
    """

    @staticmethod
    def _die(offset, tag, attrs, parent=None, depth=0):
        return SimpleNamespace(offset=offset, depth=depth, tag=tag,
                               attrs=attrs, parent=parent)

    def _table(self, dies, *, files=None, ranges=None):
        import consumer_closure as cc

        tables = {0: {"directories": {}, "files": files or {1: (0, "src/foo.rs")}}}
        parser = SimpleNamespace(
            parse_debug_info=lambda text: dies,
            parse_debug_ranges=lambda text: ranges or {})
        with mock.patch.object(cc, "_readelf_dump",
                               side_effect=lambda *a, **k: a[1]), \
             mock.patch.object(cc, "_dwarf_parsers", return_value=parser), \
             mock.patch.object(cc, "parse_line_file_tables", return_value=tables):
            return cc.inlined_range_side_table(
                Path("subject.debug"), {}, {}, Path("."))

    def _dies(self, origin_attrs, spec_attrs=None, instance_attrs=None):
        dies = [self._die(0x00, "DW_TAG_compile_unit",
                          {"DW_AT_stmt_list": "(sec_offset) 0x0"})]
        dies.append(self._die(0x10, "DW_TAG_subprogram", origin_attrs,
                              parent=0, depth=1))
        if spec_attrs is not None:
            dies.append(self._die(0x30, "DW_TAG_subprogram", spec_attrs,
                                  parent=0, depth=1))
        attrs = {"DW_AT_abstract_origin": "(ref4) <0x10>",
                 "DW_AT_ranges": "(sec_offset) 0x40"}
        attrs.update(instance_attrs or {})
        dies.append(self._die(0x50, "DW_TAG_inlined_subroutine", attrs,
                              parent=1, depth=2))
        return dies

    def test_one_specification_hop_attributes_the_file(self) -> None:
        dies = self._dies({"DW_AT_specification": "(ref4) <0x30>"},
                          {"DW_AT_decl_file": "(data1) 1"})
        table = self._table(dies, ranges={0x40: [(0x1000, 0x1010)]})
        self.assertEqual(table["files"], {
            "src/foo.rs": {"inlined_instances": 1, "range_count": 1,
                           "ranges": [[0x1000, 0x1010]]}})
        self.assertEqual(table["totals"]["attributed_instances"], 1)
        self.assertEqual(table["totals"]["unattributed_instances"], 0)

    def test_the_chain_takes_the_first_file_found(self) -> None:
        dies = [
            self._die(0x00, "DW_TAG_compile_unit",
                      {"DW_AT_stmt_list": "(sec_offset) 0x0"}),
            self._die(0x10, "DW_TAG_subprogram",
                      {"DW_AT_specification": "(ref4) <0x30>"},
                      parent=0, depth=1),
            self._die(0x30, "DW_TAG_subprogram",
                      {"DW_AT_specification": "(ref4) <0x40>"},
                      parent=0, depth=1),
            self._die(0x40, "DW_TAG_subprogram",
                      {"DW_AT_decl_file": "(data1) 1"},
                      parent=0, depth=1),
            self._die(0x50, "DW_TAG_inlined_subroutine",
                      {"DW_AT_abstract_origin": "(ref4) <0x10>",
                       "DW_AT_ranges": "(sec_offset) 0x40"},
                      parent=1, depth=2),
        ]
        table = self._table(dies, ranges={0x40: [(0x1000, 0x1010)]})
        self.assertEqual(set(table["files"]), {"src/foo.rs"})
        self.assertEqual(table["totals"]["unattributed_instances"], 0)

    def test_no_file_anywhere_is_refused_as_unresolvable_decl_file(self) -> None:
        dies = self._dies({})
        table = self._table(dies, ranges={0x40: [(0x1000, 0x1010)]})
        breakdown = table["totals"]["unattributed_breakdown"]
        self.assertEqual(breakdown["unresolvable_decl_file"], 1)
        self.assertEqual(breakdown["unresolvable_file_index"], 0)
        self.assertEqual(table["totals"]["attributed_instances"], 0)
        self.assertEqual(table["totals"]["unattributed_samples"][0]["reason"],
                         "unresolvable_decl_file")

    def test_an_out_of_range_file_index_keeps_its_own_label(self) -> None:
        dies = self._dies({"DW_AT_specification": "(ref4) <0x30>"},
                          {"DW_AT_decl_file": "(data1) 9"})
        table = self._table(dies, files={1: (0, "src/foo.rs")},
                            ranges={0x40: [(0x1000, 0x1010)]})
        breakdown = table["totals"]["unattributed_breakdown"]
        self.assertEqual(breakdown["unresolvable_file_index"], 1)
        self.assertEqual(breakdown["unresolvable_decl_file"], 0)

    def test_a_cyclic_specification_chain_terminates_and_refuses(self) -> None:
        dies = self._dies({"DW_AT_specification": "(ref4) <0x30>"},
                          {"DW_AT_specification": "(ref4) <0x10>"})
        table = self._table(dies, ranges={0x40: [(0x1000, 0x1010)]})
        breakdown = table["totals"]["unattributed_breakdown"]
        self.assertEqual(breakdown["unresolvable_decl_file"], 1)
        self.assertEqual(table["totals"]["attributed_instances"], 0)


class ReadelfStreamingControls(unittest.TestCase):
    """``readelf --debug-dump`` text is streamed, never buffered, and cleaned up.

    The reported defect was ``subprocess.run(capture_output=True)`` holding the
    whole info dump of a ``debug=2`` libcrypto and dying at the court's 4 GiB
    ``RLIMIT_DATA``.  The fixed path writes stdout to a scratch file outside
    ``/tmp`` and returns a line iterator that unlinks the file when it ends or
    fails.
    """

    def setUp(self) -> None:
        import consumer_closure as cc

        self.cc = cc
        self._tmp = tempfile.TemporaryDirectory()
        self.scratch = Path(self._tmp.name)
        self.subject = self.scratch / "subject.debug"
        self.subject.write_bytes(b"\x7fELF")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *, body: str = "", returncode: int = 0,
             stderr: bytes = b""):
        def fake(argv, stdout=None, **kwargs):
            if stdout is not None:
                stdout.write(body.encode("utf-8"))
            return SimpleNamespace(returncode=returncode, stderr=stderr)
        return fake

    def _leftovers(self) -> list[str]:
        return [p.name for p in self.scratch.iterdir()
                if p.name != self.subject.name]

    def test_the_dump_is_a_line_iterator_over_a_scratch_file(self) -> None:
        cc = self.cc
        body = "line-1\nline-2\nline-3\n"
        with mock.patch.object(cc.subprocess, "run",
                               side_effect=self._run(body=body)):
            stream = cc._readelf_dump(self.subject, "info", self.scratch)
            self.assertFalse(isinstance(stream, (str, bytes, list)))
            self.assertIs(iter(stream), stream)
            self.assertEqual(len(self._leftovers()), 1)
            self.assertEqual(list(stream), ["line-1", "line-2", "line-3"])
        self.assertEqual(self._leftovers(), [])

    def test_an_abandoned_stream_unlinks_its_scratch_file(self) -> None:
        cc = self.cc
        with mock.patch.object(cc.subprocess, "run",
                               side_effect=self._run(body="a\nb\n")):
            stream = cc._readelf_dump(self.subject, "info", self.scratch)
            self.assertEqual(len(self._leftovers()), 1)
            stream.close()
        self.assertEqual(self._leftovers(), [])

    def test_a_failed_run_raises_with_stderr_and_leaves_no_file(self) -> None:
        cc = self.cc
        with mock.patch.object(
                cc.subprocess, "run",
                side_effect=self._run(returncode=1, body="partial",
                                      stderr=b"readelf: bad DWARF")):
            with self.assertRaises(cc.DebugFileRefusal) as raised:
                cc._readelf_dump(self.subject, "info", self.scratch)
        self.assertEqual(raised.exception.code, "DEBUG_DUMP_FAILED")
        self.assertIn("readelf: bad DWARF", str(raised.exception))
        self.assertEqual(self._leftovers(), [])

    def test_a_large_dump_is_consumed_from_disk_not_memory(self) -> None:
        cc = self.cc
        count = 200_000

        def fake(argv, stdout=None, **kwargs):
            for i in range(count):
                stdout.write(f"<1><{i:x}>: Abbrev Number: 0\n".encode())
            return SimpleNamespace(returncode=0, stderr=b"")

        with mock.patch.object(cc.subprocess, "run", side_effect=fake):
            stream = cc._readelf_dump(self.subject, "info", self.scratch)
            self.assertIs(iter(stream), stream)
            self.assertEqual(len(self._leftovers()), 1)
            seen = sum(1 for _ in stream)
        self.assertEqual(seen, count)
        self.assertEqual(self._leftovers(), [])


class SafeCompatiblePredicateControls(unittest.TestCase):
    """``safe_compatible`` is a conjunction of six observed conditions.

    It must never be a literal: each condition is independently load-bearing,
    an unavailable observation fails rather than passes, and the build-relevant
    dirty check ignores evidence-lane rewrites of the downstream atlases.  A
    read set that the independent trace has not reconciled (an absent trace, or
    any status other than ``TRACE_MATCHES``) is never safe-compatible.
    """

    @staticmethod
    def _reconciled_trace():
        """A read-set trace observation that reconciles."""
        return {"traced": True, "status": "TRACE_MATCHES"}

    @staticmethod
    def _streamed(**extra):
        """A closure-discipline observation that is population-wide by default."""
        return {
            "exclusions_failing": 0,
            "exclusion_population": "streamed-population",
            "exclusion_invariant_holds": True,
            "population_wide": True,
            **extra,
        }

    @classmethod
    def _adjudicate(cls, **overrides):
        import consumer_closure as cc

        inputs = {
            "refusals": [],
            "counts": {"BLOCKED": 0, "UNKNOWN": 0},
            "closure_discipline": cls._streamed(),
            "disposition_conflicts": {"enforced": False},
            "dirty_state": {"tracked_tree_dirty_build_relevant": False},
            "read_set_trace": cls._reconciled_trace(),
        }
        inputs.update(overrides)
        return cc.safe_compatible_adjudication(**inputs)

    def test_all_six_conditions_suffice(self) -> None:
        verdict = self._adjudicate()
        self.assertTrue(verdict["safe_compatible"])
        self.assertEqual(verdict["failing_conditions"], [])

    def test_each_condition_is_independently_necessary(self) -> None:
        cases = {
            "no_refusals": {"refusals": [{"code": "X", "detail": "d"}]},
            "no_blocked_or_unknown_obligations": {
                "counts": {"BLOCKED": 1, "UNKNOWN": 0}},
            "no_blocked_or_unknown_obligations (UNKNOWN)": {
                "counts": {"BLOCKED": 0, "UNKNOWN": 1}},
            "no_failing_exclusions": {
                "closure_discipline": self._streamed(exclusions_failing=143)},
            "disposition_conflicts_not_enforced": {
                "disposition_conflicts": {"enforced": True}},
            "build_relevant_tree_clean": {
                "dirty_state": {"tracked_tree_dirty_build_relevant": True}},
            "read_set_reconciled": {
                "read_set_trace": {"traced": True,
                                    "status": "TRACE_UNDECLARED_ROOT"}},
        }
        for expected, override in cases.items():
            with self.subTest(condition=expected):
                verdict = self._adjudicate(**override)
                self.assertFalse(verdict["safe_compatible"])
                name = expected.split(" (")[0]
                self.assertIn(name, verdict["failing_conditions"])

    def test_read_set_reconciliation_alone_blocks_graduation(self) -> None:
        # Every other condition holds and no exclusion row fails: the verdict
        # must still be false when the read set was not reconciled.  A zero
        # failing-exclusion count is not a graduation.
        verdict = self._adjudicate(
            read_set_trace={"traced": True, "status": "TRACE_UNDECLARED_ROOT"})
        self.assertFalse(verdict["safe_compatible"])
        self.assertEqual(verdict["failing_conditions"], ["read_set_reconciled"])
        self.assertFalse(
            verdict["conditions"]["read_set_reconciled"]["value"])
        self.assertEqual(
            verdict["conditions"]["read_set_reconciled"]["observed"],
            {"traced": True, "status": "TRACE_UNDECLARED_ROOT"})

    def test_an_absent_or_unrun_trace_is_not_reconciled(self) -> None:
        cases = {
            "absent": None,
            "traced-false": {"traced": False, "status": "TRACE_MATCHES"},
            "not-run": {"traced": False, "status": "TRACE_NOT_RUN"},
            "unreadable": {"traced": True, "status": "TRACE_UNREADABLE"},
        }
        for label, trace in cases.items():
            with self.subTest(case=label):
                verdict = self._adjudicate(read_set_trace=trace)
                self.assertFalse(verdict["safe_compatible"])
                self.assertIn("read_set_reconciled",
                              verdict["failing_conditions"])

    def test_the_condition_map_is_ordered_and_carries_observations(self) -> None:
        import consumer_closure as cc

        verdict = self._adjudicate(
            refusals=[{"code": "X", "detail": "d"}],
            closure_discipline=self._streamed(exclusions_failing=143))
        conditions = verdict["conditions"]
        self.assertEqual(list(conditions), list(cc.SAFE_COMPATIBLE_CONDITION_NAMES))
        for name, condition in conditions.items():
            with self.subTest(condition=name):
                self.assertEqual(set(condition), {"value", "observed"})
        self.assertEqual(conditions["no_refusals"]["observed"], 1)
        self.assertEqual(
            conditions["no_failing_exclusions"]["observed"], 143)
        self.assertEqual(
            verdict["failing_conditions"],
            ["no_refusals", "no_failing_exclusions"])

    def test_an_unavailable_observation_never_passes(self) -> None:
        verdict = self._adjudicate(closure_discipline=None)
        self.assertFalse(verdict["safe_compatible"])
        self.assertIn("no_failing_exclusions", verdict["failing_conditions"])
        self.assertIsNone(verdict["conditions"]["no_failing_exclusions"]["observed"])

    def test_the_reason_names_the_failing_conditions(self) -> None:
        import consumer_closure as cc

        verdict = self._adjudicate(
            closure_discipline=self._streamed(exclusions_failing=143))
        reason = cc._compose_verdict_reason(
            "no refusal condition fired", verdict["failing_conditions"])
        self.assertIn("no_failing_exclusions", reason)

    def test_a_material_non_claim_keeps_no_failing_exclusions_false(self) -> None:
        verdict = self._adjudicate(closure_discipline=self._streamed(
            declared_non_claims=[
                {"id": "MAT-0001", "material_limit": True}],
        ))
        self.assertFalse(verdict["safe_compatible"])
        self.assertIn("no_failing_exclusions", verdict["failing_conditions"])
        self.assertEqual(
            verdict["conditions"]["no_failing_exclusions"]["observed"], 0)
        self.assertEqual(verdict["material_non_claims"], ["MAT-0001"])

    def test_a_non_material_non_claim_does_not_block_graduation(self) -> None:
        verdict = self._adjudicate(closure_discipline=self._streamed(
            declared_non_claims=[
                {"id": "NONMAT-0001", "material_limit": False}],
        ))
        self.assertTrue(verdict["safe_compatible"])
        self.assertEqual(verdict["material_non_claims"], [])

    def test_a_non_population_wide_sample_never_passes(self) -> None:
        # G12: zero failing rows in the embedded prefix is not a population-wide
        # pass.  The condition stays false unless the population was streamed.
        verdict = self._adjudicate(closure_discipline={
            "exclusions_failing": 0,
            "exclusion_population": "embedded-sample",
            "exclusion_invariant_holds": True,
            "population_wide": False,
        })
        self.assertFalse(verdict["safe_compatible"])
        self.assertIn("no_failing_exclusions", verdict["failing_conditions"])
        self.assertEqual(
            verdict["conditions"]["no_failing_exclusions"]["observed"], 0)
        self.assertFalse(verdict["population_wide"])
        self.assertEqual(verdict["exclusion_population"], "embedded-sample")

    def test_a_streamed_population_without_the_invariant_never_passes(self) -> None:
        # G12: the label alone is not enough; the pass+fail+scoped invariant
        # must hold before a zero-failure count is population-wide.
        verdict = self._adjudicate(closure_discipline={
            "exclusions_failing": 0,
            "exclusion_population": "streamed-population",
            "exclusion_invariant_holds": False,
            "population_wide": True,
        })
        self.assertFalse(verdict["safe_compatible"])
        self.assertIn("no_failing_exclusions", verdict["failing_conditions"])
        self.assertFalse(verdict["exclusion_invariant_holds"])


def _git(cwd: Path, *argv: str) -> None:
    subprocess.run(["git", *argv], cwd=cwd, check=True, capture_output=True)


class BuildRelevantDirtyControls(unittest.TestCase):
    """Only build-relevant tracked paths feed the verdict's cleanliness."""

    def test_atlas_dirt_is_not_build_relevant_but_src_is(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            atlas = repo / "forensics" / "downstream" / "build-link-atlas.json"
            atlas.parent.mkdir(parents=True)
            src = repo / "src" / "foo.rs"
            src.parent.mkdir(parents=True)
            atlas.write_text("{}\n")
            src.write_text("pub fn f() {}\n")
            _git(repo, "init", "-q")
            _git(repo, "add", "-A")
            _git(repo, "-c", "user.name=t", "-c", "user.email=t@t",
                 "commit", "-qm", "init")

            # The evidence lane rewrites an atlas: tracked tree dirty, but no
            # build-relevant input changed.
            atlas.write_text("{\"updated\": true}\n")
            state = cc.tracked_tree_dirty_state(repo)
            self.assertTrue(state["tracked_tree_dirty"])
            self.assertFalse(state["tracked_tree_dirty_build_relevant"])
            self.assertEqual(state["build_relevant_dirty_path_count"], 0)
            self.assertEqual(
                state["tracked_dirty_paths"],
                ["forensics/downstream/build-link-atlas.json"])

            # A source edit is build-relevant.
            src.write_text("pub fn f() { let _ = 1; }\n")
            state = cc.tracked_tree_dirty_state(repo)
            self.assertTrue(state["tracked_tree_dirty_build_relevant"])
            self.assertEqual(state["build_relevant_dirty_paths"], ["src/foo.rs"])

    def test_both_dirty_booleans_are_recorded(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-q")
            state = cc.tracked_tree_dirty_state(repo)
            self.assertIn("tracked_tree_dirty", state)
            self.assertIn("tracked_tree_dirty_build_relevant", state)
            self.assertFalse(state["tracked_tree_dirty"])
            self.assertFalse(state["tracked_tree_dirty_build_relevant"])


class _ProbeGraph:
    """A graph-shaped object the fake closure engine hands back."""

    def __init__(self, path) -> None:
        self.path = Path(path)


class SlotGraphCacheControls(unittest.TestCase):
    """The disassembly graph is built once per ``(path, digest)``.

    A closure run audits ~134 residual rows against one candidate DSO.  Those
    rows share the same binary, so rebuilding the graph per row would run 134
    full ``objdump`` disassemblies; the per-row work must instead be a lookup.
    The digest is part of the key, so a graph is never reused across candidate
    identities.
    """

    PATH = Path("/fake/libcrypto.so.3")
    DIGEST_A = "a" * 64
    DIGEST_B = "b" * 64

    class _Engine:
        def __init__(self) -> None:
            self.constructions = 0

        def DsoGraph(self, path, workdir):  # noqa: N802 -- mirrors the engine
            self.constructions += 1
            return _ProbeGraph(path)

    def setUp(self) -> None:
        cd._SLOT_GRAPH_CACHE.clear()
        self.addCleanup(cd._SLOT_GRAPH_CACHE.clear)

    def _call(self, engine, digest):
        with mock.patch.object(cd, "_closure_engine", return_value=engine):
            return cd._slot_graph(self.PATH, digest)

    def test_a_second_call_for_the_same_dso_does_not_rebuild_the_graph(self):
        engine = self._Engine()
        first = self._call(engine, self.DIGEST_A)
        second = self._call(engine, self.DIGEST_A)
        self.assertIs(first, second)
        self.assertEqual(engine.constructions, 1)

    def test_a_different_digest_rebuilds_the_graph(self):
        engine = self._Engine()
        first = self._call(engine, self.DIGEST_A)
        second = self._call(engine, self.DIGEST_B)
        self.assertIsNot(first, second)
        self.assertEqual(engine.constructions, 2)
        self.assertIn((str(self.PATH), self.DIGEST_A), cd._SLOT_GRAPH_CACHE)
        self.assertIn((str(self.PATH), self.DIGEST_B), cd._SLOT_GRAPH_CACHE)

    def test_a_second_digest_call_reuses_only_its_own_graph(self):
        engine = self._Engine()
        first = self._call(engine, self.DIGEST_A)
        other = self._call(engine, self.DIGEST_B)
        again = self._call(engine, self.DIGEST_A)
        self.assertIs(first, again)
        self.assertIsNot(first, other)
        self.assertEqual(engine.constructions, 2)


class ResidualSiteIndexControls(unittest.TestCase):
    """The residual-site index makes the coverage row adjudicable from shards.

    The coverage row used to be an unarguable count: 2,345 of 2,545 reachable
    unresolved sites had no per-site record because only 200 were embedded.  The
    index writes every residual site to fixed-size shards while the sidecar
    streams, and the coverage row passes only when the shard files re-hash to the
    recorded root and their line counts sum to the reachable population.
    """

    SHARD_SIZE = 4

    def _produce(self, tmp, n, shard_size=None):
        import consumer_closure as cc

        path = Path(tmp) / "edge-records.abcdef0123456789.jsonl"
        rows = {("libcrypto.so.3", hex(0x1000 + i)): {
            "dso": "libcrypto.so.3", "dso_sha256": "a" * 64,
            "function": hex(0x100 + i),
            "call_site": hex(0x1000 + i), "reason": "r%d" % i,
            "class": "field", "text": "t%d" % i}
            for i in range(n)}
        stream = cc.EdgeRecordStream(
            None, path=path, sample_cap=10, reachable_residual=rows,
            shard_size=shard_size)
        for i in range(n):
            stream({
                "edge_id": "edge-%d" % i,
                "dso_sha256": "a" * 64,
                "disposition": cc.DISPOSITION_UNRESOLVED,
                "semantic_identity": {"artifact_local_witness": {
                    "module": "libcrypto.so.3",
                    "function_address": hex(0x100 + i),
                    "site_address": hex(0x1000 + i)}},
            })
        # A few non-residual records must not enter the index.
        for j in range(3):
            stream({
                "edge_id": "other-%d" % j,
                "dso_sha256": "a" * 64,
                "disposition": cc.DISPOSITION_PROVED,
                "semantic_identity": {"artifact_local_witness": {
                    "module": "libcrypto.so.3",
                    "function_address": hex(0x900 + j),
                    "site_address": hex(0x9000 + j)}},
            })
        stream.close()
        pattern = str(Path(tmp) / stream.residual_index.filename_template)
        index = stream.residual_index.summary(pattern)
        return stream, index

    def _reachable_ledger(self, population, extra=()):
        entries = sorted(
            [f"libcrypto.so.3:{hex(0x100 + i)}:f{i}" for i in range(population)]
            + list(extra))
        digest = hashlib.sha256()
        for entry in entries:
            digest.update(entry.encode() + b"\n")
        return {
            "reachable_functions": entries,
            "reachable_functions_sha256": digest.hexdigest(),
        }

    def _receipt(self, index, population, embedded=1, ledger=None):
        sidecar = (Path(index["shard_pattern"].format(ordinal=0)).parent
                   / "edge-records.abcdef0123456789.jsonl")
        sidecar_bytes = sidecar.read_bytes()
        return {
            "candidate_identity": {"libcrypto_so_3_sha256": "a" * 64},
            "graph": {"closure": (
                self._reachable_ledger(population)
                if ledger is None else ledger)},
            "precision": {
                "totals": {"reachable_unresolved_sites": population},
                "residual_sites": [
                    {"dso": "libcrypto.so.3", "function": "0x100",
                     "call_site": "0x1000", "reason": "r", "class": "field",
                     "text": "t"} for _ in range(embedded)],
            },
            "edge_provenance": {
                "records_path": "edge-records.abcdef0123456789.jsonl",
                "records_sha256": hashlib.sha256(sidecar_bytes).hexdigest(),
                "sidecar_lines": sidecar_bytes.count(b"\n"),
                "residual_site_index": index,
            },
        }

    def _append_sidecar_line(self, tmp, *, function, site, disposition,
                             demotion=None, module="libcrypto.so.3",
                             digest="a" * 64):
        path = Path(tmp) / "edge-records.abcdef0123456789.jsonl"
        record = {
            "edge_id": "extra-sidecar-record",
            "dso_sha256": digest,
            "disposition": disposition,
            "disposition_demotion": demotion,
            "semantic_identity": {"artifact_local_witness": {
                "module": module,
                "function_address": function,
                "site_address": site}},
        }
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def test_the_index_round_trips_and_the_root_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            self.assertEqual(index["total_records"], 10)
            self.assertEqual(index["shard_count"], 3)  # 4 + 4 + 2
            verified = cd.residual_site_index(
                self._receipt(index, 10), Path(tmp))
            self.assertTrue(verified["verified"], verified["refusals"])
            self.assertEqual(verified["recomputed_root"], index["root"])
            # The unmodified shards report the distinct identity count, the
            # shard count and the root on the checkable result.
            self.assertEqual(verified["identity_count"], 10)
            self.assertEqual(verified["population_identities"], 10)
            result = verified["check"]["result"]
            self.assertEqual(result["identity_count"], 10)
            self.assertEqual(result["shard_count"], 3)
            self.assertEqual(result["root"], index["root"])
            # Each shard's line count is what the index records.
            for ordinal, shard in enumerate(stream.residual_index._shards):
                path = Path(tmp) / shard["file"]
                self.assertEqual(path.read_bytes().count(b"\n"),
                                 shard["records"])

    def test_the_producer_and_verifier_agree_on_the_root(self):
        import consumer_closure as cc

        digests = ["%064x" % i for i in range(5)]
        self.assertEqual(cc.residual_index_root(digests),
                         cd._residual_index_root(digests))

    def test_the_index_summary_emits_the_analysis_derived_scope_marker(self):
        """The receipt's index records that equality is against the derived set.

        ``build_receipt`` embeds ``residual_site_index.summary()`` under
        ``edge_provenance.residual_site_index``.  The marker is what keeps a
        green equality from being read as a completeness proof.
        """
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            self.assertEqual(index["population_scope"], "analysis-derived")
            # ``assertIs`` fails if the constant is silently promoted, whereas
            # a plain falsey check would admit ``None`` or ``0``.
            self.assertIs(index["completeness_proven"], False)
            self.assertFalse(index["completeness_proven"])
            evidence = index["completeness_evidence"]
            self.assertTrue(any(e["established"] is True for e in evidence))
            self.assertTrue(any(e["established"] is False for e in evidence))

    def test_the_verifier_result_keeps_completeness_unproven(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            result = cd.residual_site_index(
                self._receipt(index, 10), Path(tmp))
            self.assertTrue(result["verified"], result["refusals"])
            self.assertEqual(result["population_scope"], "analysis-derived")
            self.assertIs(result["completeness_proven"], False)
            self.assertFalse(result["completeness_proven"])

    def test_the_producer_and_verifier_share_one_scope_statement(self):
        import consumer_closure as cc

        self.assertEqual(cc.residual_site_index_scope(),
                         cd.residual_site_index_scope())

    def test_the_coverage_row_passes_from_the_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            rows = cd._coverage_rows(receipt, "consumer", Path(tmp))
            cov = [r for r in rows if r["id"] == "EX-CONSUMER-COV-0001"][0]
            self.assertTrue(cov["bar"]["passes"], cov["bar"])
            self.assertEqual(cov["bar"]["disposition"],
                             cd.DISPOSITION_ARGUMENT)
            self.assertEqual(cov["check"]["result"]["root"], index["root"])
            self.assertEqual(cov["check"]["result"]["shard_count"],
                             index["shard_count"])
            self.assertEqual(cov["check"]["result"]["total_records"], 10)

    def test_a_truncated_index_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            truncated = dict(index, total_records=9)
            rows = cd._coverage_rows(self._receipt(truncated, 10),
                                     "consumer", Path(tmp))
            cov = rows[0]
            self.assertFalse(cov["bar"]["passes"])
            self.assertIn("have no per-site record", cov["statement"])
            result = cd.residual_site_index(self._receipt(truncated, 10), Path(tmp))
            self.assertFalse(result["verified"])
            self.assertIn("CD_RESIDUAL_INDEX_TOTAL",
                          [r["code"] for r in result["refusals"]])

    def test_a_shard_whose_digest_does_not_match_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            shard = Path(index["shard_pattern"].format(ordinal=1))
            data = shard.read_bytes()
            shard.write_bytes(data.replace(b"{", b"[", 1))
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            self.assertIn("CD_RESIDUAL_INDEX_ROOT",
                          [r["code"] for r in result["refusals"]])

    def _rewrite_line(self, index, ordinal, line_index, replacement):
        path = Path(index["shard_pattern"].format(ordinal=ordinal))
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        lines[line_index] = json.dumps(replacement, sort_keys=True) + "\n"
        path.write_text("".join(lines), encoding="utf-8")

    def _retie_root(self, index):
        digests = []
        for ordinal in range(index["shard_count"]):
            path = Path(index["shard_pattern"].format(ordinal=ordinal))
            digests.append(hashlib.sha256(path.read_bytes()).hexdigest())
        return dict(index, root=cd._residual_index_root(digests))

    def _first_code(self, result, code):
        return [r for r in result["refusals"] if r["code"] == code]

    def test_a_duplicated_site_with_an_omitted_identity_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            shard = Path(index["shard_pattern"].format(ordinal=0))
            records = [json.loads(line) for line in
                       shard.read_text(encoding="utf-8").splitlines()]
            # Duplicate the second record over the first: the total is unchanged
            # and one genuine identity is omitted.
            self._rewrite_line(index, 0, 0, records[1])
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            duplicate = self._first_code(result, "CD_RESIDUAL_INDEX_DUPLICATE")
            omitted = self._first_code(result, "CD_RESIDUAL_INDEX_OMITTED")
            self.assertTrue(duplicate, result["refusals"])
            self.assertTrue(omitted, result["refusals"])
            self.assertIn("0x1001", duplicate[0]["detail"])
            self.assertIn("0x1000", omitted[0]["detail"])

    def test_a_record_replaced_by_a_different_site_fails_set_equality(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            self._rewrite_line(index, 0, 0, {
                "dso": "libcrypto.so.3", "dso_sha256": "a" * 64,
                "function": "0xdead",
                "call_site": "0xdead", "reason": "r", "class": "field",
                "text": "t", "sidecar_line": 1})
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            unexpected = self._first_code(
                result, "CD_RESIDUAL_INDEX_UNEXPECTED")
            omitted = self._first_code(result, "CD_RESIDUAL_INDEX_OMITTED")
            self.assertTrue(unexpected, result["refusals"])
            self.assertTrue(omitted, result["refusals"])
            self.assertIn("0xdead", unexpected[0]["detail"])
            self.assertIn("0x1000", omitted[0]["detail"])

    def test_a_malformed_record_fails_rather_than_being_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            self._rewrite_line(index, 0, 0, {
                "dso": "libcrypto.so.3", "function": "not-hex",
                "call_site": "0x1000", "reason": "r", "class": "field",
                "text": "t", "sidecar_line": 1})
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            malformed = self._first_code(result, "CD_RESIDUAL_INDEX_MALFORMED")
            self.assertTrue(malformed, result["refusals"])
            self.assertIn("not-hex", malformed[0]["detail"])

    def test_a_record_from_another_candidate_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            self._rewrite_line(index, 0, 0, {
                "dso": "libother.so.3", "function": "0x100",
                "call_site": "0x1000", "reason": "r", "class": "field",
                "text": "t", "sidecar_line": 1})
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            candidate = self._first_code(result, "CD_RESIDUAL_INDEX_CANDIDATE")
            self.assertTrue(candidate, result["refusals"])
            self.assertIn("libother.so.3", candidate[0]["detail"])

    def test_an_empty_candidate_mapping_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            # No ``*_sha256`` key: nothing can bind a record to a build.
            receipt["candidate_identity"] = {"install_prefix": "nowhere"}
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            candidate = self._first_code(result, "CD_RESIDUAL_INDEX_CANDIDATE")
            self.assertTrue(candidate, result["refusals"])
            self.assertIn("empty candidate-module", candidate[0]["detail"])

    def _shard_records(self, index, ordinal=0):
        path = Path(index["shard_pattern"].format(ordinal=ordinal))
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines()]

    def test_a_record_with_a_module_name_and_no_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            records = self._shard_records(index)
            record = dict(records[0])
            record.pop("dso_sha256", None)
            self._rewrite_line(index, 0, 0, record)
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            digest = self._first_code(
                result, "CD_RESIDUAL_INDEX_CANDIDATE_DIGEST")
            self.assertTrue(digest, result["refusals"])
            self.assertIn("module name alone is not identity",
                          digest[0]["detail"])

    def test_a_record_from_a_different_build_with_the_same_module_is_refused(self):
        # Negative control: the module name matches, only the artifact digest
        # differs.  A name-only binding would accept this record.
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            records = self._shard_records(index)
            record = dict(records[0])
            self.assertEqual(record["dso"], "libcrypto.so.3")
            record["dso_sha256"] = "b" * 64
            self._rewrite_line(index, 0, 0, record)
            index = self._retie_root(index)
            result = cd.residual_site_index(self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            digest = self._first_code(
                result, "CD_RESIDUAL_INDEX_CANDIDATE_DIGEST")
            self.assertTrue(digest, result["refusals"])
            self.assertIn("libcrypto.so.3", digest[0]["detail"])
            self.assertIn("b" * 64, digest[0]["detail"])

    def test_a_sidecar_digest_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            receipt["edge_provenance"]["records_sha256"] = "0" * 64
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_SIDECAR_DIGEST"), result["refusals"])

    def test_an_absent_sidecar_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            del receipt["edge_provenance"]["records_sha256"]
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_SIDECAR_DIGEST"), result["refusals"])

    def test_a_ledger_entry_that_disagrees_with_its_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            ledger = receipt["graph"]["closure"]
            ledger["reachable_functions"][0] = "libcrypto.so.3:0xdead:f0"
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_REACHABILITY"), result["refusals"])

    def test_an_absent_ledger_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            del receipt["graph"]["closure"]["reachable_functions_sha256"]
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_REACHABILITY"), result["refusals"])

    def test_an_unresolved_site_outside_the_reachable_set_is_not_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            # Function 0x900 is not in the receipt's reachable-function ledger,
            # so this unresolved site is not in the shard population and its
            # absence must not be reported as an omission.
            self._append_sidecar_line(
                tmp, function="0x900", site="0x9000",
                disposition="UNRESOLVED")
            result = cd.residual_site_index(
                self._receipt(index, 10), Path(tmp))
            self.assertTrue(result["verified"], result["refusals"])
            self.assertEqual(result["population_identities"], 10)

    def test_a_demoted_unresolved_site_is_not_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            # A record demoted to UNRESOLVED from a proved set was
            # graph-resolved, so it is not a residual site even though its
            # containing function is reachable.
            self._append_sidecar_line(
                tmp, function="0x100", site="0xffff",
                disposition="UNRESOLVED", demotion="empty-target-set")
            result = cd.residual_site_index(
                self._receipt(index, 10), Path(tmp))
            self.assertTrue(result["verified"], result["refusals"])
            self.assertEqual(result["population_identities"], 10)

    def test_an_omitted_reachable_site_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            # The function is reachable and the record is not demoted, so this
            # is a genuine population member; its absent shard row is an
            # omission, not an unreachable site.
            self._append_sidecar_line(
                tmp, function="0x100", site="0xffff",
                disposition="UNRESOLVED")
            result = cd.residual_site_index(
                self._receipt(index, 10), Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_OMITTED"), result["refusals"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_POPULATION"), result["refusals"])

    def test_a_moved_reachable_ledger_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            receipt["graph"]["closure"]["reachable_functions_sha256"] = "0" * 64
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_REACHABILITY"), result["refusals"])

    def test_a_missing_reachable_ledger_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _stream, index = self._produce(tmp, 10, self.SHARD_SIZE)
            receipt = self._receipt(index, 10)
            del receipt["graph"]
            result = cd.residual_site_index(receipt, Path(tmp))
            self.assertFalse(result["verified"])
            self.assertTrue(self._first_code(
                result, "CD_RESIDUAL_INDEX_REACHABILITY"), result["refusals"])

    def test_the_writer_streams_shards_and_holds_no_records(self):
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            writer = cc.ResidualSiteIndexWriter(
                Path(tmp), "shard-{ordinal:05d}.jsonl", shard_size=3)
            # Lazy: no shard file exists until the first record is added.
            self.assertIsNone(writer._fh)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), [])
            for i in range(7):
                writer.add({"dso": "d", "call_site": hex(i),
                            "reason": "r", "class": "field", "text": "t"})
                # At most one shard file is open, and closed shards are digests only.
                self.assertEqual(sum(1 for p in Path(tmp).iterdir()
                                     if p.name.endswith(".jsonl")),
                                 min(3, (i // 3) + 1))
                for shard in writer._shards:
                    self.assertEqual(set(shard), {"file", "sha256", "records"})
            writer.close()
            self.assertEqual(writer.total, 7)
            self.assertEqual([s["records"] for s in writer._shards], [3, 3, 1])
            self.assertEqual(len(writer.summary()["root"]), 64)


class StreamedExclusionPopulationControls(unittest.TestCase):
    """G12/G13: the exclusion verdict is population-wide, not sample-wide.

    ``precision.residual_sites`` is a bounded prefix.  These controls build a
    synthetic shard population whose first 200 members all pass and whose
    single failure sits at position 250, and prove the streamed bar reports it
    (non-vacuous).  The mirror (all pass) passes, the invariant violation
    refuses, and the embedded-sample fallback is never read as population-wide.
    """

    PASS = "ABI_CONTRACT_DSO_EXPORT"      # external-contract bound -> pass
    FAIL = "materialised"                 # no bound (no candidate DSO) -> fail
    CLOSED = "ABI_CONTRACT_PROVIDER_HW_TABLE"  # closed target set -> scoped

    def _index(self, tmp, classes, shard_size=64):
        import consumer_closure as cc

        writer = cc.ResidualSiteIndexWriter(
            Path(tmp), "edge-records.test.residual-{ordinal:05d}.jsonl",
            shard_size=shard_size)
        for i, cls in enumerate(classes):
            writer.add({
                "dso": "libcrypto.so.3", "dso_sha256": "a" * 64,
                "function": hex(0x100000 + i), "call_site": hex(0x200000 + i),
                "reason": "synthetic", "class": cls, "text": "call *%rax",
            })
        writer.close()
        return writer.summary(str(Path(tmp) / writer.filename_template))

    def _receipt(self, index, population, embedded_classes):
        return {
            "family": "synthetic",
            "candidate_identity": {
                "install_prefix": "does/not/exist",
                "libcrypto_so_3_sha256": "a" * 64,
            },
            "precision": {
                "totals": {"reachable_unresolved_sites": population},
                "residual_sites": [
                    {"dso": "libcrypto.so.3", "function": hex(0x100000 + i),
                     "call_site": hex(0x200000 + i), "reason": "synthetic",
                     "class": cls, "text": "call *%rax"}
                    for i, cls in enumerate(embedded_classes)],
            },
            "edge_provenance": {"residual_site_index": index},
        }

    @staticmethod
    def _verdict(summary):
        import consumer_closure as cc

        return cc.safe_compatible_adjudication(
            [], {"BLOCKED": 0, "UNKNOWN": 0},
            {
                "exclusions_failing": summary["failing_total"],
                "exclusion_population": summary["population"],
                "exclusion_invariant_holds": summary["invariant_holds"],
                "population_wide": summary["population_wide"],
            },
            {"enforced": False},
            {"tracked_tree_dirty_build_relevant": False},
            read_set_trace={"traced": True, "status": "TRACE_MATCHES"})

    def test_a_failure_beyond_the_embedded_prefix_fails_the_bar(self):
        with tempfile.TemporaryDirectory() as tmp:
            classes = [self.PASS] * 300
            classes[249] = self.FAIL  # population position 250 (1-based)
            index = self._index(tmp, classes)
            receipt = self._receipt(index, 300, [self.PASS] * 200)

            # The embedded prefix on its own has no residual failure and is not
            # population-wide, so a sample-based verdict would be vacuous.
            sample = cd.streamed_residual_population(
                dict(receipt, edge_provenance={}))
            self.assertEqual(sample["population"], "embedded-sample")
            self.assertEqual(sample["failing_total"], 0)
            self.assertFalse(sample["population_wide"])

            audit = cd.audit_receipt_dict(
                receipt, consumer="synthetic", repo=Path(tmp))
            self.assertEqual(audit["exclusion_population"], "streamed-population")
            self.assertEqual(audit["population_covered"], 300)
            self.assertIs(audit["exclusion_invariant_holds"], True)
            self.assertTrue(audit["population_wide"])
            self.assertEqual(audit["exclusions_passing_total"], 299)
            self.assertEqual(audit["exclusions_failing_total"], 1)
            self.assertEqual(audit["exclusions_scoped_total"], 0)
            self.assertEqual(audit["exclusions_failing"], 1)
            failing_id = "RESID:libcrypto.so.3:%s:%s" % (
                hex(0x100000 + 249), hex(0x200000 + 249))
            self.assertIn(failing_id, audit["failing_ids"])
            verdict = self._verdict(audit["residual_population"])
            self.assertFalse(verdict["safe_compatible"])
            self.assertIn("no_failing_exclusions", verdict["failing_conditions"])

    def test_the_mirror_population_all_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = self._index(tmp, [self.PASS] * 300)
            receipt = self._receipt(index, 300, [self.PASS] * 200)
            audit = cd.audit_receipt_dict(
                receipt, consumer="synthetic", repo=Path(tmp))
            self.assertEqual(audit["exclusion_population"], "streamed-population")
            self.assertIs(audit["exclusion_invariant_holds"], True)
            self.assertTrue(audit["population_wide"])
            self.assertEqual(audit["exclusions_passing_total"], 300)
            self.assertEqual(audit["exclusions_failing_total"], 0)
            self.assertEqual(audit["exclusions_failing"], 0)
            verdict = self._verdict(audit["residual_population"])
            self.assertTrue(verdict["safe_compatible"], verdict)

    def test_the_scoped_category_is_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = self._index(
                tmp, [self.PASS] * 299 + [self.CLOSED])
            receipt = self._receipt(index, 300, [self.PASS] * 200)
            audit = cd.audit_receipt_dict(
                receipt, consumer="synthetic", repo=Path(tmp))
            self.assertIs(audit["exclusion_invariant_holds"], True)
            self.assertEqual(audit["exclusions_passing_total"], 299)
            self.assertEqual(audit["exclusions_failing_total"], 0)
            self.assertEqual(audit["exclusions_scoped_total"], 1)

    def test_an_invariant_violation_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = self._index(tmp, [self.PASS] * 300)
            # The index and shards hold 300 records but the receipt reports 301:
            # the population cannot be reconciled, so the streamed bar refuses.
            receipt = self._receipt(index, 301, [self.PASS] * 200)
            summary = cd.streamed_residual_population(receipt, repo=Path(tmp))
            self.assertFalse(summary["population_wide"])
            self.assertIs(summary["invariant_holds"], False)
            self.assertIn("CD_EXCLUSION_POPULATION_TOTAL",
                          [r["code"] for r in summary["refusals"]])
            verdict = self._verdict(summary)
            self.assertFalse(verdict["safe_compatible"])
            self.assertIn("no_failing_exclusions", verdict["failing_conditions"])

    def test_a_malformed_shard_record_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = self._index(tmp, [self.PASS] * 300)
            shard = Path(index["shard_pattern"].format(ordinal=0))
            shard.write_bytes(shard.read_bytes() + b"{not json}\n")
            digests = [hashlib.sha256(
                Path(index["shard_pattern"].format(ordinal=i)).read_bytes()
            ).hexdigest() for i in range(index["shard_count"])]
            index = dict(index, root=cd._residual_index_root(digests),
                         total_records=301)
            receipt = self._receipt(index, 301, [self.PASS] * 200)
            summary = cd.streamed_residual_population(receipt, repo=Path(tmp))
            self.assertFalse(summary["population_wide"])
            self.assertIs(summary["invariant_holds"], False)
            self.assertIn("CD_EXCLUSION_POPULATION_MALFORMED",
                          [r["code"] for r in summary["refusals"]])

    def test_the_embedded_sample_fallback_is_not_population_wide(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = self._receipt({}, 300, [self.PASS] * 200)
            receipt["edge_provenance"] = {}
            summary = cd.streamed_residual_population(receipt, repo=Path(tmp))
            self.assertEqual(summary["population"], "embedded-sample")
            self.assertEqual(summary["population_covered"], 200)
            self.assertFalse(summary["population_wide"])
            self.assertEqual(summary["failing_total"], 0)
            verdict = self._verdict(summary)
            self.assertFalse(verdict["safe_compatible"])
            self.assertIn("no_failing_exclusions", verdict["failing_conditions"])


ANALYSIS_COMPLETENESS_LIMIT = (
    "the analysis identity binds the enumerated analysis inputs "
    "(sections, relocations, defined and dynamic symbol tables, loader "
    "entries); it is not a proof of input completeness: a derivation that "
    "starts reading a new section must extend the enumeration, and two "
    "candidates with identical enumerated inputs but a different "
    "unenumerated fact would collide")


def _read_set_receipt(read_set: dict) -> dict:
    return {
        "family": "synthetic",
        "candidate_identity": {
            "install_prefix": "artifacts/install",
            "libcrypto_so_3_sha256": "a" * 64,
        },
        "source_identity": {
            "repository_head": "0" * 40,
            "inventory_path": "does/not/exist.json",
        },
        "graph": {"limits": [ANALYSIS_COMPLETENESS_LIMIT]},
        "precision": {"analysis_read_set": read_set},
    }


def _declared_read_set(*, observed_sections, undeclared=None) -> dict:
    undeclared = undeclared or []
    return {
        "schema": "openssl-rs/campaign/safe-c33/analysis-read-set/v1",
        "declared_sections": [".text", ".rodata"],
        "declared_files": ["libcrypto.so.3"],
        "observed_sections": observed_sections,
        "observed_files": ["/artifacts/install/lib/libcrypto.so.3"],
        "observed_section_count": len(observed_sections),
        "observed_file_count": 1,
        "undeclared": undeclared,
        "first_undeclared": undeclared[0] if undeclared else None,
        "nonempty": bool(observed_sections),
        "within_declared": not undeclared,
        "declaration_covers_observed": not undeclared,
    }


def _analysis_limit_row(receipt: dict):
    audit = cd.audit_receipt_dict(receipt, consumer="synthetic")
    rows = [r for r in audit["rows"]
            if r.get("limit_kind") == "analysis-input-completeness"]
    assert len(rows) == 1, rows
    return rows[0]


class AnalysisReadSetWitnessControls(unittest.TestCase):
    """LIMIT-0004 is derivable from the executed derivation's read-set."""

    def test_the_recorder_captures_a_real_subject(self) -> None:
        import consumer_closure as cc

        subject = Path("/bin/true")
        if not subject.is_file():
            self.skipTest("/bin/true is unavailable")
        recorder = cc.AnalysisReadSet()
        with tempfile.TemporaryDirectory() as tmp:
            graph = cc.DsoGraph(subject, Path(tmp), read_set=recorder)
        identity = cc.analysis_identity({graph.name: graph})
        summary = cc.analysis_read_set_summary(recorder, identity)
        self.assertTrue(summary["nonempty"])
        self.assertTrue(summary["within_declared"], summary["undeclared"])
        self.assertGreater(summary["observed_section_count"], 0)
        self.assertIn({"module": graph.name, "section": ".text"},
                      summary["observed_sections"])
        self.assertIn(".text", summary["declared_sections"])

    def test_an_undeclared_section_is_detected(self) -> None:
        import consumer_closure as cc

        recorder = cc.AnalysisReadSet()
        recorder.record_section("libcrypto.so.3", ".text")
        recorder.record_section("libcrypto.so.3", ".debug_info",
                                start=0, end=16)
        identity = {
            "included_sections": [".text"],
            "modules": {"libcrypto.so.3": {
                "sections": [{"name": ".text"}],
                "dso_sha256": "b" * 64,
            }},
        }
        summary = cc.analysis_read_set_summary(recorder, identity)
        self.assertFalse(summary["within_declared"])
        self.assertEqual(summary["first_undeclared"], {
            "kind": "section", "module": "libcrypto.so.3",
            "section": ".debug_info"})

    def test_an_empty_read_set_fails(self) -> None:
        read_set = _declared_read_set(observed_sections=[])
        row = _analysis_limit_row(_read_set_receipt(read_set))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("empty", row["reason"])

    def test_an_undeclared_observed_input_fails(self) -> None:
        undeclared = [{"kind": "section", "module": "libcrypto.so.3",
                       "section": ".debug_info"}]
        read_set = _declared_read_set(
            observed_sections=[{"module": "libcrypto.so.3",
                                "section": ".debug_info"}],
            undeclared=undeclared)
        row = _analysis_limit_row(_read_set_receipt(read_set))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn(".debug_info", row["reason"])
        self.assertIn("does not declare", row["reason"])

    def test_a_declared_and_covered_read_set_passes(self) -> None:
        read_set = _declared_read_set(
            observed_sections=[{"module": "libcrypto.so.3",
                                "section": ".text"}])
        row = _analysis_limit_row(_read_set_receipt(read_set))
        self.assertTrue(row["bar"]["passes"], row["bar"])
        self.assertEqual(row["bar"]["disposition"],
                         cd.DISPOSITION_ARGUMENT)
        self.assertEqual(row["check"]["result"]["decision"],
                         "read-set-within-declared")

    def test_a_read_set_that_disagrees_with_the_identity_fails(self) -> None:
        read_set = _declared_read_set(
            observed_sections=[{"module": "libcrypto.so.3",
                                "section": ".text"}])
        receipt = _read_set_receipt(read_set)
        receipt["graph"]["closure"] = {"analysis_identity": {
            "included_sections": [".text", ".rodata", ".data"]}}
        row = _analysis_limit_row(receipt)
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("disagrees", row["reason"])
        self.assertIn(".data", row["reason"])

    def test_an_absent_read_set_keeps_the_limit_failing(self) -> None:
        receipt = _read_set_receipt({})
        receipt["precision"].pop("analysis_read_set")
        row = _analysis_limit_row(receipt)
        self.assertFalse(row["bar"]["passes"])
        # A receipt that predates the witness keeps its historical row shape.
        self.assertEqual(row["source"], "graph.limits[0]")
        self.assertEqual(row["bar"]["disposition"],
                         cd.DISPOSITION_ADMITTED)


def _whole_file_read_set(*, inputs=None, expected=None, missing=None,
                         extra=None, binding_match: bool = True) -> dict:
    """A synthetic whole-file read-set witness for the LIMIT-0004 controls."""
    inputs = inputs if inputs is not None else [
        {"path": "/artifacts/install/lib/libcrypto.so.3", "size": 10,
         "sha256": "c" * 64}]
    expected = expected if expected is not None else [
        "/artifacts/install/lib/libcrypto.so.3"]
    missing = missing or []
    extra = extra or []
    return {
        "schema": "openssl-rs/campaign/safe-c33/analysis-read-set-files/v1",
        "root": "d" * 64,
        "inputs": inputs,
        "input_count": len(inputs),
        "expected": expected,
        "expected_count": len(expected),
        "missing": missing,
        "extra": extra,
        "read_set_complete": not missing and not extra,
        "candidate_binding": {
            "all_match": binding_match,
            "rows": [] if binding_match else [{
                "soname": "libcrypto.so.3",
                "recorded_sha256": "c" * 64,
                "installed_candidate_sha256": "e" * 64,
                "inventory_sha256": "c" * 64,
                "match": False}],
        },
    }


def _section_read_set_with_files(whole: dict) -> dict:
    read_set = _declared_read_set(
        observed_sections=[{"module": "libcrypto.so.3", "section": ".text"}])
    read_set["read_set"] = whole
    return read_set


class WholeFileReadSetWitnessControls(unittest.TestCase):
    """LIMIT-0004 is also witnessed at whole-file (path, size, sha256) level."""

    def test_the_recorder_streams_and_deduplicates(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            subject = Path(tmp) / "input.bin"
            subject.write_bytes(b"x" * 4096)
            recorder = cc.ReadSetRecorder()
            first = recorder.record(subject)
            second = recorder.record(subject)  # must not re-hash or duplicate
            self.assertEqual(first, second)
            self.assertEqual(len(recorder.rows()), 1)
            self.assertEqual(recorder.rows()[0]["size"], 4096)
            self.assertEqual(recorder.rows()[0]["sha256"], first)
            summary = cc.read_set_summary(
                recorder, [subject], {"all_match": True, "rows": []})
            self.assertTrue(summary["read_set_complete"])
            self.assertEqual(len(summary["root"]), 64)
            self.assertEqual(summary["missing"], [])
            self.assertEqual(summary["extra"], [])

    def test_the_root_is_domain_separated_and_order_independent(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a"
            b = Path(tmp) / "b"
            a.write_bytes(b"a")
            b.write_bytes(b"b")
            first = cc.ReadSetRecorder()
            for p in (a, b):
                first.record(p)
            second = cc.ReadSetRecorder()
            for p in (b, a):
                second.record(p)
            root = first.digest_root()
            self.assertEqual(root, second.digest_root())
            self.assertEqual(len(root), 64)
            # The domain separator means the root is not a bare digest of the
            # same tuples in another schema.
            bare = hashlib.sha256()
            for row in first.rows():
                bare.update(
                    f"{row['path']}\0{row['size']}\0{row['sha256']}\n".encode())
            self.assertNotEqual(root, bare.hexdigest())

    def test_a_complete_whole_file_read_set_passes(self) -> None:
        whole = _whole_file_read_set()
        row = _analysis_limit_row(
            _read_set_receipt(_section_read_set_with_files(whole)))
        self.assertTrue(row["bar"]["passes"], row["bar"])
        self.assertEqual(row["bar"]["disposition"], cd.DISPOSITION_ARGUMENT)
        self.assertEqual(row["check"]["result"]["read_set_root"], "d" * 64)
        self.assertTrue(row["check"]["result"]["read_set_complete"])

    def test_an_expected_but_unread_input_refuses(self) -> None:
        whole = _whole_file_read_set(
            expected=["/artifacts/install/lib/libcrypto.so.3",
                      "/artifacts/install/lib/libssl.so.3"],
            missing=["/artifacts/install/lib/libssl.so.3"])
        row = _analysis_limit_row(
            _read_set_receipt(_section_read_set_with_files(whole)))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("incomplete", row["reason"])
        self.assertIn("libssl.so.3", row["reason"])

    def test_an_extra_input_is_reported(self) -> None:
        whole = _whole_file_read_set(extra=["/surprise/read.so"])
        row = _analysis_limit_row(
            _read_set_receipt(_section_read_set_with_files(whole)))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("extra", row["reason"])
        self.assertIn("/surprise/read.so", row["reason"])

    def test_a_candidate_binding_mismatch_refuses(self) -> None:
        whole = _whole_file_read_set(binding_match=False)
        row = _analysis_limit_row(
            _read_set_receipt(_section_read_set_with_files(whole)))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("not bound", row["reason"])
        self.assertIn("libcrypto.so.3", row["reason"])

    def test_the_candidate_binding_matches_dso_install_and_inventory(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            (install / "lib").mkdir(parents=True)
            dso = install / "lib" / "libcrypto.so.3"
            dso.write_bytes(b"crypto")
            digest = hashlib.sha256(b"crypto").hexdigest()
            recorder = cc.ReadSetRecorder()
            recorder.record(dso)
            classification = {"openssl_sonames": {"libcrypto.so.3": {
                "resolved_path": str(dso), "inventory_sha256": digest}}}
            binding = cc._candidate_dso_binding(
                recorder, install, classification)
            self.assertTrue(binding["all_match"], binding)
            # A disagreeing inventory digest refuses the binding.
            classification["openssl_sonames"]["libcrypto.so.3"][
                "inventory_sha256"] = "0" * 64
            binding = cc._candidate_dso_binding(
                recorder, install, classification)
            self.assertFalse(binding["all_match"])

    def test_the_split_pair_dsos_are_whole_file_inputs(self) -> None:
        """libssl.so.3 is a recorded input, not only a binding digest."""
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            (install / "lib").mkdir(parents=True)
            recorder = cc.ReadSetRecorder()
            dsos = []
            for soname in ("libcrypto.so.3", "libssl.so.3"):
                dso = install / "lib" / soname
                dso.write_bytes(soname.encode())
                recorder.record(dso)
                dsos.append(dso)
            summary = cc.read_set_summary(recorder, dsos)
            declared = {row["path"] for row in summary["inputs"]}
            self.assertEqual(declared, {str(p) for p in dsos})
            self.assertEqual(set(summary["expected"]),
                             {str(p) for p in dsos})


class InstalledHeaderReadSetControls(unittest.TestCase):
    """The installed public headers are declared analysis inputs.

    The layout/ABI witnesses read ``include/openssl/*.h``; the independent
    trace observes those opens.  Declaring them removes the
    ``TRACE_UNDECLARED_ROOT`` class without weakening it, and the declaration
    is a deterministic enumeration of the install tree, not a copy of the
    trace's observations.
    """

    def _install(self, tmp, headers, extra=None):
        install = Path(tmp) / "install"
        hdr = install / "include" / "openssl"
        hdr.mkdir(parents=True)
        for name in headers:
            (hdr / name).write_text(f"/* {name} */\n")
        if extra is not None:
            (install / "include" / extra).write_text("notice\n")
        return install

    def test_the_include_tree_is_enumerated_deterministically(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = self._install(tmp, ["b.h", "a.h"])
            first = cc.install_header_inputs(install)
            second = cc.install_header_inputs(install)
            self.assertEqual(first, second)
            self.assertEqual([p.name for p in first], ["a.h", "b.h"])

    def test_the_include_tree_is_declared_and_recorded(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = self._install(tmp, ["a.h", "b.h"])
            recorder = cc.ReadSetRecorder()
            headers = cc.declare_install_headers(install, recorder)
            self.assertEqual(len(headers), 2)
            rows = recorder.rows()
            self.assertEqual({row["path"] for row in rows},
                             {str(p) for p in headers})
            for row in rows:
                name = Path(row["path"]).name
                self.assertEqual(row["size"],
                                 len(f"/* {name} */\n"))
            summary = cc.read_set_summary(recorder, headers)
            self.assertTrue(summary["read_set_complete"])
            self.assertEqual(summary["missing"], [])
            self.assertEqual(summary["extra"], [])

    def test_a_provenance_notice_outside_openssl_is_not_declared(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = self._install(
                tmp, ["a.h"], extra="PROVENANCE-NOTICE.h")
            headers = cc.install_header_inputs(install)
            self.assertEqual([p.name for p in headers], ["a.h"])

    def test_an_absent_include_tree_refuses(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            (install / "lib").mkdir(parents=True)
            with self.assertRaises(cc.ReadSetDeclarationRefusal) as ctx:
                cc.install_header_inputs(install)
            self.assertEqual(ctx.exception.code, "INSTALL_HEADERS_ABSENT")

    def test_an_empty_include_tree_refuses(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            (install / "include" / "openssl").mkdir(parents=True)
            with self.assertRaises(cc.ReadSetDeclarationRefusal) as ctx:
                cc.install_header_inputs(install)
            self.assertEqual(ctx.exception.code, "INSTALL_HEADERS_EMPTY")

    def test_an_unbounded_include_tree_refuses(self) -> None:
        import consumer_closure as cc

        with tempfile.TemporaryDirectory() as tmp:
            install = self._install(tmp, ["a.h", "b.h"])
            with self.assertRaises(cc.ReadSetDeclarationRefusal) as ctx:
                cc.install_header_inputs(install, max_count=1)
            self.assertEqual(ctx.exception.code, "INSTALL_HEADERS_UNBOUNDED")


INLINING_LIMIT = (
    "inlined callees have no out-of-line function node; their code is "
    "attributed to the caller, so a source file whose only contribution is "
    "inlined has no node of its own")

INLINED_RANGE_SCHEMA = "openssl-rs/campaign/safe-c33/inlined-range-side-table/v1"


def _inlined_side_table(*, files=None, unattributed: int = 0) -> dict:
    if files is None:
        files = {
            "library/core/src/ptr/mut_ptr.rs": {
                "inlined_instances": 2, "range_count": 2,
                "ranges": [[0x1000, 0x1010], [0x2000, 0x2010]]},
        }
    ranges = sum(row.get("range_count", 0) for row in files.values())
    instances = sum(row.get("inlined_instances", 0) for row in files.values())
    return {
        "schema": INLINED_RANGE_SCHEMA,
        "debug_file": {"sha256": "d" * 64, "gnu_build_id": "e" * 40},
        "candidate_identity": {
            "install_prefix": "artifacts/install",
            "libcrypto_so_3_sha256": "a" * 64,
            "libssl_so_3_sha256": None,
            "source_head": "0" * 40,
            "inventory_path": "does/not/exist.json",
            "debug_file_sha256": "d" * 64,
            "gnu_build_id": "e" * 40,
        },
        "files": files,
        "totals": {
            "files": len(files),
            "ranges": ranges,
            "inlined_instances": instances + unattributed,
            "attributed_instances": instances,
            "unattributed_instances": unattributed,
        },
    }


def _inlining_receipt(table=None, *, debug: bool = True) -> dict:
    candidate = {
        "install_prefix": "artifacts/install",
        "libcrypto_so_3_sha256": "a" * 64,
    }
    if debug:
        candidate["debug_file"] = {"sha256": "d" * 64,
                                   "gnu_build_id": "e" * 40}
    receipt = {
        "family": "synthetic",
        "candidate_identity": candidate,
        "source_identity": {
            "repository_head": "0" * 40,
            "inventory_path": "does/not/exist.json",
        },
        "graph": {"limits": [INLINING_LIMIT]},
        "precision": {},
    }
    if table is not None:
        receipt["precision"]["inlined_ranges"] = table
    return receipt


def _inlining_limit_row(receipt: dict):
    audit = cd.audit_receipt_dict(receipt, consumer="synthetic")
    rows = [r for r in audit["rows"] if r.get("limit_kind") == "inlining"]
    assert len(rows) == 1, rows
    return rows[0]


class InlinedRangeSideTableControls(unittest.TestCase):
    """LIMIT-0001 is derivable only from a complete attribution side table."""

    def test_an_absent_side_table_with_a_debug_identity_fails(self) -> None:
        row = _inlining_limit_row(_inlining_receipt(None))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("no precision.inlined_ranges", row["reason"])

    def test_an_empty_side_table_fails(self) -> None:
        row = _inlining_limit_row(
            _inlining_receipt(_inlined_side_table(files={})))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("empty", row["reason"])

    def test_a_nonzero_unattributed_count_fails(self) -> None:
        row = _inlining_limit_row(
            _inlining_receipt(_inlined_side_table(unattributed=1)))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("unattributed", row["reason"])

    def test_a_candidate_identity_that_differs_fails(self) -> None:
        table = _inlined_side_table()
        table["candidate_identity"]["libcrypto_so_3_sha256"] = "b" * 64
        row = _inlining_limit_row(_inlining_receipt(table))
        self.assertFalse(row["bar"]["passes"])
        self.assertIn("identity", row["reason"])

    def test_a_complete_table_passes_and_reports_its_totals(self) -> None:
        row = _inlining_limit_row(_inlining_receipt(_inlined_side_table()))
        self.assertTrue(row["bar"]["passes"], row["bar"])
        self.assertEqual(row["bar"]["disposition"], cd.DISPOSITION_ARGUMENT)
        self.assertEqual(row["check"]["result"]["files"], 1)
        self.assertEqual(row["check"]["result"]["ranges"], 2)
        self.assertIn("2 inlined range(s)", row["reason"])
        self.assertIn("1 source file(s)", row["reason"])

    def test_a_historical_receipt_without_the_field_stays_admitted(self) -> None:
        row = _inlining_limit_row(_inlining_receipt(None, debug=False))
        self.assertFalse(row["bar"]["passes"])
        self.assertEqual(row["source"], "graph.limits[0]")
        self.assertEqual(row["bar"]["disposition"], cd.DISPOSITION_ADMITTED)


class DsoResolverRuleControls(unittest.TestCase):
    """The `dso_shared` LazySymbol publication resolver.

    The new rule is narrow: the store to the enumerated cell must come from the
    documented resolver -- an inlined `dlsym` (name in `%rsi`) or the in-image
    `resolve_shared_symbol` helper (name in `%rdi`) -- and the name literal must
    be the cell's declared export.  A different callee, a different stored
    register, or a foreign literal is still refused, and an unlisted cell is not
    recognised at all.
    """

    CELL = 0x9000
    STRING = 0x5000
    CLEANUP = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs7runtime10dso_shared15"
               "OPENSSL_CLEANUP.llvm.1")
    UNLISTED = ("_RNvNtNtCshtNhG5WbMty_10openssl_rs7runtime10dso_shared11"
                "SOME_OTHER.llvm.1")

    class _Fake:
        def __init__(self, insns, symbol, literal):
            self.functions = [(0x1000, insns)]
            self.funcs = {0x1000: "f"}
            self.names_at = {0x9000: [symbol]}
            self._literal = literal

        def cstring_at(self, addr):
            return self._literal if addr == 0x5000 else None

    @classmethod
    def _insns(cls, *, callee="resolve_shared_symbol", value="%rax",
               cell=0x9000, symbol=None):
        symbol = cls.CLEANUP if symbol is None else symbol
        if callee == "resolve_shared_symbol":
            head = [
                (0x1000, "lea    0x5000(%rip),%rdi        # 5000 <anon>"),
                (0x1007, "xor    %esi,%esi"),
                (0x1009, "call   2000 <_RNdso_shared21resolve_shared_symbol>")
                ,
            ]
        elif callee == "dlsym":
            head = [
                (0x1000, "xor    %edi,%edi"),
                (0x1002, "lea    0x5000(%rip),%rsi        # 5000 <anon>"),
                (0x1009, "call   2000 <dlsym@plt>"),
            ]
        else:
            head = [
                (0x1000, "lea    0x5000(%rip),%rdi        # 5000 <anon>"),
                (0x1007, "xor    %esi,%esi"),
                (0x1009, "call   2000 <some_other_helper>"),
            ]
        tail = [
            (0x100e, "test   %rax,%rax"),
            (0x1011, "je     0x1020"),
            (0x1013, "mov    %s,0x9000(%%rip)        # %x <%s>"
             % (value, cell, symbol)),
            (0x101a, "movb   $0x2,0x9008(%%rip)        # %x <state>"
             % (cell + 8,)),
        ]
        return head + tail

    @classmethod
    def _graph(cls, **kw):
        symbol = kw.get("symbol") or cls.CLEANUP
        literal = kw.pop("literal", "OPENSSL_cleanup")
        return cls._Fake(cls._insns(**kw), symbol, literal)

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    def test_the_cleanup_cell_is_enumerated(self) -> None:
        graph = self._graph()
        cell = self.cc._e7dso_cell(graph, self.CELL)
        self.assertIsNotNone(cell)
        self.assertEqual(cell["export"], "OPENSSL_cleanup")

    def test_an_unlisted_cell_is_not_recognised(self) -> None:
        graph = self._graph(symbol=self.UNLISTED)
        self.assertIsNone(self.cc._e7dso_cell(graph, self.CELL))

    def test_the_resolve_helper_publication_is_a_writer(self) -> None:
        graph = self._graph(callee="resolve_shared_symbol")
        kind, info, why, _extra = self.cc._e7dso_store_signature(
            graph, graph.functions[0][1], 5)
        self.assertEqual(kind, "writer")
        self.assertEqual(info["export"], "OPENSSL_cleanup")
        self.assertEqual(why, "OPENSSL_cleanup")

    def test_the_inlined_dlsym_publication_is_a_writer(self) -> None:
        graph = self._graph(callee="dlsym")
        kind, info, why, _extra = self.cc._e7dso_store_signature(
            graph, graph.functions[0][1], 5)
        self.assertEqual(kind, "writer")
        self.assertEqual(why, info["export"])

    def test_a_different_callee_is_still_refused(self) -> None:
        graph = self._graph(callee="other")
        kind, _info, why, _extra = self.cc._e7dso_store_signature(
            graph, graph.functions[0][1], 5)
        self.assertEqual(kind, "refuse")
        self.assertEqual(why, "cell-store-caller-is-not-dlsym")

    def test_a_different_stored_register_is_still_refused(self) -> None:
        graph = self._graph(value="%rdx")
        kind, _info, why, _extra = self.cc._e7dso_store_signature(
            graph, graph.functions[0][1], 5)
        self.assertEqual(kind, "refuse")
        self.assertEqual(why, "cell-store-value-is-not-the-dlsym-return")

    def test_a_foreign_literal_is_a_writer_defect(self) -> None:
        graph = self._Fake(self._insns(callee="resolve_shared_symbol"),
                           self.CLEANUP, "EVP_something_else")
        writers, _artifacts, defects = self.cc._e7dso_cell_writers(
            graph, self.CELL)
        self.assertEqual(writers, [])
        self.assertTrue(any(d["reason"] == "dlsym-literal-is-not-the-export"
                            for d in defects), defects)


class _SynthGraph:
    """A minimal graph the witness helpers can run against.

    It carries exactly the attributes `_has_insns`, `_function_cfg`,
    `_reaching_table`, `_external_insn_index`, `_e7sf_installer_store` and
    `_e7sf_materialised_adapter` read, so the controls exercise the real code
    paths rather than a reimplementation.
    """

    def __init__(self, insns_by_func, funcs, *, source_root=None):
        self.precision = SimpleNamespace(insns_by_func=insns_by_func)
        self.funcs = dict(funcs)
        self.start_set = set(funcs)
        self.functions = [(f, list(v)) for f, v in insns_by_func.items()]
        self.source_root = source_root
        self.names_at = {}
        self.taken_code = set()
        self.taken_data = set()
        self.slot_func_targets = set()
        self.slot_funcs = {}
        self.dynamic_defs = {}
        self.dlsym_literals = {}

    def containing(self, a):
        return max((f for f in self.funcs if f <= a), default=None)

    def section_of(self, a):
        return ".text"

    def static_slot(self, a):
        return None


class ThreadCellEnumerationControls(unittest.TestCase):
    """The four project-internal thread LazySymbol cells, by name.

    The rule is image-derived: the cell is recognised by the symbol comment at
    the address the image presents, and every publication is still checked by
    `_e7dso_store_signature`.  A stale address (no such symbol in the image) and
    an unlisted cell are both refused.
    """

    CELLS = {
        0x91B520: ("dso_shared16THREAD_EVENT_KEY",
                   "openssl_rs_thread_event_key"),
        0x91B580: ("dso_shared21THREAD_EVENT_REGISTER",
                   "openssl_rs_thread_event_register"),
        0x91B550: ("dso_shared19THREAD_GET_LOCAL_EX",
                   "openssl_rs_thread_local_get_ex"),
        0x91B560: ("dso_shared19THREAD_SET_LOCAL_EX",
                   "openssl_rs_thread_local_set_ex"),
    }

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    @staticmethod
    def _graph(addr, symbol):
        return SimpleNamespace(
            funcs={}, names_at={addr: [symbol + ".llvm.1"]},
            cstring_at=lambda a: None)

    def test_each_thread_cell_is_enumerated(self) -> None:
        for addr, (frag, export) in self.CELLS.items():
            graph = self._graph(addr, frag)
            cell = self.cc._e7dso_cell(graph, addr)
            self.assertIsNotNone(cell, frag)
            self.assertEqual(cell["export"], export)
            self.assertEqual(cell["fragment"], frag)

    def test_a_stale_image_address_is_refused(self) -> None:
        # The same absolute address in an image that does not carry the symbol
        # is not a cell: the rule reads the symbol, not a recorded address.
        graph = self._graph(0xDEAD0000,
                            "dso_shared16THREAD_EVENT_KEY")
        self.assertIsNone(self.cc._e7dso_cell(graph, 0x91B520))

    def test_an_unlisted_thread_cell_is_refused(self) -> None:
        graph = self._graph(0x91B520, "dso_shared12THREAD_OTHER")
        self.assertIsNone(self.cc._e7dso_cell(graph, 0x91B520))


class SiblingAllocatorRuleControls(unittest.TestCase):
    """The `dso_shared::allocator()` seam is image- and shape-derived.

    A positive site reads a member of the `Allocator` returned by the in-image
    `allocator()` and is guarded by `is_shared`.  A load from another base, a
    member outside the triple, or a missing guard is not selected, so an
    unrelated frame-loaded call is never absorbed.
    """

    FSTART = 0x1000
    CALL = 0x1018
    ALLOC = ("call   2000 <_RNvNtNtCshtNhG5WbMty_10openssl_rs7runtime10"
             "dso_shared9allocator.llvm.1>")

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    def _graph(self, *, out_off=8, load_off=8, base="%rsp", guard=True):
        insns = [
            (0x1000, f"lea    {out_off:#x}(%rsp),%rdi"),
            (0x1007, self.ALLOC),
            (0x100C, f"mov    {load_off:#x}({base}),%rax"),
        ]
        if guard:
            insns.append((0x1010, "test   %rax,%rax"))
            insns.append((0x1013, "je     1020 <join>"))
        insns.append((self.CALL, "call   *%rax"))
        insns.append((0x1020, "ret"))
        funcs = {self.FSTART: "malloc_request"}
        return _SynthGraph({self.FSTART: insns}, funcs)

    def _site(self):
        return {"kind": "call", "func": self.FSTART, "addr": self.CALL,
                "text": "call   *%rax"}

    def _witness(self, **kw):
        g = self._graph(**kw)
        return self.cc.sibling_allocator_witness(
            g, self._site(), g.funcs[self.FSTART])

    def test_a_member_load_on_the_allocator_return_resolves(self) -> None:
        w = self._witness()
        self.assertIsNotNone(w)
        self.assertEqual(w["class"], self.cc.ABI_CONTRACT_SIBLING_ALLOCATOR)
        self.assertIn("Allocator.malloc", w["slot"])

    def test_the_member_offset_is_derived_from_the_image(self) -> None:
        # The out-pointer and the load move together; the rule follows the
        # image's offsets instead of a literal 0x8.
        w = self._witness(out_off=0x10, load_off=0x10)
        self.assertIsNotNone(w)
        self.assertIn("Allocator.malloc", w["slot"])
        w2 = self._witness(out_off=0x10, load_off=0x18)
        self.assertIsNotNone(w2)
        self.assertIn("Allocator.realloc", w2["slot"])

    def test_a_load_from_another_base_is_refused(self) -> None:
        self.assertIsNone(self._witness(out_off=8, load_off=8, base="%rbp"))

    def test_a_member_outside_the_triple_is_refused(self) -> None:
        self.assertIsNone(self._witness(out_off=0, load_off=0x18))

    def test_a_missing_is_shared_guard_is_refused(self) -> None:
        self.assertIsNone(self._witness(guard=False))

    def _tail_graph(self, *, open_target=False):
        # The load and the is_shared guard sit in a predecessor block; the site
        # block ends in the indirect tail jump and contains no definition.  The
        # source block's predecessors are closed, so the load still dominates
        # the jump.  `open_target` inserts an earlier jump to an unaccounted
        # address, which makes the site block a known fallthrough of an open
        # source block; its incoming state is then not proven and it must
        # refuse.
        insns = [
            (0x1000, "lea    0x8(%rsp),%rdi"),
            (0x1007, self.ALLOC),
        ]
        if open_target:
            insns += [
                (0x100C, "je     9000 <outside>"),
                (0x100E, "mov    0x8(%rsp),%rax"),
                (0x1012, "test   %rax,%rax"),
                (0x1015, "je     1030 <join>"),
                (0x1017, "mov    %rbx,%rcx"),
                (0x101A, "jmp    *%rax"),
                (0x1030, "ret"),
            ]
            site = 0x101A
        else:
            insns += [
                (0x100C, "mov    0x8(%rsp),%rax"),
                (0x1010, "test   %rax,%rax"),
                (0x1013, "je     1030 <join>"),
                (0x1015, "mov    %rbx,%rcx"),
                (0x1018, "jmp    *%rax"),
                (0x1030, "ret"),
            ]
            site = 0x1018
        g = _SynthGraph({self.FSTART: insns},
                        {self.FSTART: "malloc_request"})
        text = [t for a, t in insns if a == site][0]
        return g, {"kind": "jmp", "func": self.FSTART, "addr": site,
                   "text": text}

    def test_a_tail_call_with_the_load_in_a_predecessor_resolves(self) -> None:
        g, site = self._tail_graph()
        w = self.cc.sibling_allocator_witness(
            g, site, g.funcs[self.FSTART])
        self.assertIsNotNone(w)
        self.assertIn("Allocator.malloc", w["slot"])

    def test_a_tail_call_site_reached_from_an_open_edge_is_refused(self) -> None:
        # The site block is the known fallthrough of a jump to an unaccounted
        # address, so its incoming state is not proven; the load above it must
        # not be credited.
        g, site = self._tail_graph(open_target=True)
        self.assertIsNone(self.cc.sibling_allocator_witness(
            g, site, g.funcs[self.FSTART]))

    def test_a_tail_call_on_a_non_frame_load_register_is_refused(self) -> None:
        insns = [
            (0x1000, "lea    0x8(%rsp),%rdi"),
            (0x1007, self.ALLOC),
            (0x100C, "mov    0x8(%rsp),%rax"),
            (0x1010, "test   %rax,%rax"),
            (0x1013, "je     1030 <join>"),
            (0x1015, "jmp    *%rdx"),
            (0x1030, "ret"),
        ]
        g = _SynthGraph({self.FSTART: insns},
                        {self.FSTART: "malloc_request"})
        site = {"kind": "jmp", "func": self.FSTART, "addr": 0x1015,
                "text": "jmp    *%rdx"}
        self.assertIsNone(self.cc.sibling_allocator_witness(
            g, site, g.funcs[self.FSTART]))


class ComposedSeamSiblingWitnessControls(unittest.TestCase):
    """The two-arm seam+sibling merge admits only its exact shape.

    One arm is proved by the seam predicate (the same one
    ``allocator_seam_from_operand`` applies) and the other by the sibling-member
    identity read from the callee's own bytes: the returned ``Allocator`` field
    is stored from the ``ALLOC_ROUTING`` slot at the same offset, and that slot
    is written by ``resolve_shared_symbol(<documented export>, local)``.  A
    third reaching definition, a wrong function-table member, a non-
    ``CRYPTO_free`` export, or a missing identity proof returns None, so the
    site keeps its resolver (materialised) class.  Both real target sites use
    the register-copied out-pointer shape exercised here.
    """

    FSTART = 0x1000
    CALL = 0x1044
    CALLEE = 0x2000
    RESOLVE = 0x4000
    LIT = 0x6000
    SLOT = 0x7000
    LOCAL = 0x8000

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    def _callee(self, *, slot_off=0x10):
        slot = self.SLOT + slot_off
        return [
            (0x2000, "mov    %rdi,%rbx"),
            (0x2004, f"lea    0x3500(%rip),%rdi        # {self.LIT:x} <lit>"),
            (0x2008, f"mov    0x3600(%rip),%rsi        # {self.LOCAL:x} <local>"),
            (0x200c, f"call   {self.RESOLVE:x} <_RNv21resolve_shared_symbol.llvm.1>"),
            (0x2010, "mov    %rax,%rcx"),
            (0x2014, f"mov    0x3700(%rip),%rdx        # {slot:x} "
                     f"<ALLOC_ROUTING+{hex(slot_off)}>"),
            (0x2018, f"mov    %rcx,0x3700(%rip)        # {slot:x} "
                     f"<ALLOC_ROUTING+{hex(slot_off)}>"),
            (0x201c, "mov    %rdx,0x10(%rbx)"),
            (0x2020, "ret"),
        ]

    def _caller(self, reg="%r12"):
        return [
            (0x1000, f"lea    0x10(%rsp),{reg}"),
            (0x1004, f"mov    {reg},%rdi"),
            (0x1008, f"call   {self.CALLEE:x} <_RNv10dso_shared9allocator.llvm.1>"),
            (0x100c, "cmpq   $0x0,0x10(%rsp)"),
            (0x1010, "je     1028 <fallback>"),
            (0x1014, "mov    0x20(%rsp),%rax"),
            (0x1018, "cmp    0x9080(%rip),%rax"),
            (0x101c, "je     1028 <fallback>"),
            (0x1020, "test   %rax,%rax"),
            (0x1024, "jne    1038 <use>"),
            (0x1028, "mov    0x9100(%rip),%rax        # 9000 <FREE_FN>"),
            (0x102c, "test   %rax,%rax"),
            (0x1030, "lea    0x9200(%rip),%rcx        # 5000 <default_free>"),
            (0x1034, "cmove  %rcx,%rax"),
            (0x1038, f"mov    {reg},%rdi"),
            (0x103c, "mov    0x9300(%rip),%rsi"),
            (0x1040, "mov    $0x1,%edx"),
            (0x1044, "call   *%rax"),
            (0x1048, "ret"),
        ]

    def _caller_third_arm(self):
        # Two routes to the same use block from the sibling test: the fallback
        # seam block and a third frame load.  With the sibling-equal arm, the
        # operand has three reaching definitions.
        insns = [
            (0x1000, "lea    0x10(%rsp),%r12"),
            (0x1004, "mov    %r12,%rdi"),
            (0x1008, f"call   {self.CALLEE:x} <_RNv10dso_shared9allocator.llvm.1>"),
            (0x100c, "cmpq   $0x0,0x10(%rsp)"),
            (0x1010, "je     1028 <fallback>"),
            (0x1014, "mov    0x20(%rsp),%rax"),
            (0x1018, "cmp    0x9080(%rip),%rax"),
            (0x101c, "je     103c <third>"),
            (0x1020, "test   %rax,%rax"),
            (0x1024, "jne    1044 <use>"),
            (0x1028, "mov    0x9100(%rip),%rax        # 9000 <FREE_FN>"),
            (0x102c, "test   %rax,%rax"),
            (0x1030, "lea    0x9200(%rip),%rcx        # 5000 <default_free>"),
            (0x1034, "cmove  %rcx,%rax"),
            (0x1038, "jmp    1044 <use>"),
            (0x103c, "mov    0x30(%rsp),%rax"),
            (0x1040, "jmp    1044 <use>"),
            (0x1044, "mov    %r12,%rdi"),
            (0x1048, "mov    0x9300(%rip),%rsi"),
            (0x104c, "mov    $0x1,%edx"),
            (0x1050, "call   *%rax"),
            (0x1054, "ret"),
        ]
        return insns, 0x1050

    def _graph(self, *, caller=None, slot_off=0x10, literal="CRYPTO_free",
               cstring=True):
        caller = caller if caller is not None else self._caller()
        callee = self._callee(slot_off=slot_off)
        syms = {
            0x9000: "_RNvNtNtC_10openssl_rs7runtime3mem7FREE_FN.0",
            0x9010: "CRYPTO_set_mem_functions",
            0x5000: "_RNvNtNtC_10openssl_rs7runtime3mem12default_free.0",
        }
        g = _SynthGraph(
            {self.FSTART: caller, self.CALLEE: callee},
            {self.FSTART: "app_params_new_from_opts",
             self.CALLEE: "_RNvNtNtC_10openssl_rs7runtime10dso_shared9allocator.llvm.1"})
        g.all_syms = syms
        g.symbol_at = lambda a: syms.get(a)
        lits = {self.LIT: literal} if (cstring and literal) else {}
        g.cstring_at = lambda a: lits.get(a)
        return g

    def _site(self, addr=None):
        return {"kind": "call", "func": self.FSTART,
                "addr": self.CALL if addr is None else addr,
                "text": "call   *%rax"}

    def _witness(self, *, addr=None, **kw):
        g = self._graph(**kw)
        return self.cc.composed_seam_sibling_witness(
            g, self._site(addr), g.funcs[self.FSTART])

    def test_both_real_shapes_resolve_with_both_arms_named(self) -> None:
        # `%r12` is the kdf site's out-pointer register, `%rbx` the mac site's.
        for reg in ("%r12", "%rbx"):
            with self.subTest(reg=reg):
                w = self._witness(caller=self._caller(reg))
                self.assertIsNotNone(w)
                self.assertEqual(w["class"],
                                 self.cc.ABI_CONTRACT_ALLOCATOR)
                self.assertIs(w["contract_bounded"], True)
                self.assertNotIn("resolved", w)
                self.assertEqual(set(w["arms"]), {"seam", "sibling"})
                self.assertEqual(w["arms"]["seam"]["name"], "FREE_FN")
                self.assertEqual(w["arms"]["seam"]["default"], "default_free")
                self.assertEqual(w["arms"]["sibling"]["member"], "free")
                self.assertEqual(w["arms"]["sibling"]["offset"], "0x10")
                self.assertEqual(w["arms"]["sibling"]["export"], "CRYPTO_free")
                self.assertIn("same resolved-once ALLOC_ROUTING",
                              w["pairing_invariant"])

    def test_a_third_reaching_definition_is_refused(self) -> None:
        insns, call = self._caller_third_arm()
        g = self._graph(caller=insns)
        self.assertIsNone(self.cc.composed_seam_sibling_witness(
            g, self._site(call), g.funcs[self.FSTART]))

    def test_a_wrong_function_table_member_is_refused(self) -> None:
        # The struct field is at 0x10 but the routing slot it is copied from is
        # 0x8 (realloc), so the field/member identity is not established.
        self.assertIsNone(self._witness(slot_off=0x8))

    def test_a_non_crypto_free_export_is_refused(self) -> None:
        self.assertIsNone(self._witness(literal="CRYPTO_malloc"))

    def test_removing_the_identity_proof_falls_back(self) -> None:
        # No readable resolve literal: the sibling identity is not established,
        # so no composed claim is made, and the pure seam predicate still
        # refuses this merged operand (it is not a pure seam call).
        g = self._graph(cstring=False)
        self.assertIsNone(self.cc.composed_seam_sibling_witness(
            g, self._site(), g.funcs[self.FSTART]))
        self.assertIsNone(self.cc.allocator_seam_from_operand(g, self._site()))

    def test_a_pure_seam_call_still_resolves_from_the_operand(self) -> None:
        insns = [
            (0x1000, "mov    0x9100(%rip),%rax        # 9000 <FREE_FN>"),
            (0x1004, "test   %rax,%rax"),
            (0x1008, "lea    0x9200(%rip),%rcx        # 5000 <default_free>"),
            (0x100c, "cmove  %rcx,%rax"),
            (0x1010, "call   *%rax"),
            (0x1014, "ret"),
        ]
        g = _SynthGraph({self.FSTART: insns},
                        {self.FSTART: "ordinary_drop_glue"})
        g.all_syms = {0x9000: "_RNvNtNtC_10openssl_rs7runtime3mem7FREE_FN.0",
                      0x9010: "CRYPTO_set_mem_functions",
                      0x5000: "_RNvNtNtC_10openssl_rs7runtime3mem12default_free.0"}
        g.symbol_at = lambda a: g.all_syms.get(a)
        site = {"kind": "call", "func": self.FSTART, "addr": 0x1010,
                "text": "call   *%rax"}
        self.assertEqual(self.cc.allocator_seam_from_operand(g, site),
                         "FREE_FN")
        self.assertIsNone(self.cc.composed_seam_sibling_witness(
            g, site, g.funcs[self.FSTART]))

    def test_a_later_resolved_site_is_not_pre_empted(self) -> None:
        # A composed-shape site whose function is a rust-runtime `Drop` must
        # keep the stronger `rust-std-core` resolution: the composed fallback
        # is evaluated after every rule and only fills still-materialised
        # sites, so a later resolver wins.
        rust = ("_RNvXs_NtNtNtCshtNhG5WbMty_10openssl_rs7runtime4conf8conf_ssl"
                "NtB4_10OwnedStoreNtNtNtCsgxBkk5gSRhY_4core3ops4drop4Drop4drop")
        target = 0x3000
        g = self._graph(caller=self._caller())
        g.funcs[self.FSTART] = rust
        g.funcs[target] = rust + ".target"
        g.start_set = {self.FSTART, self.CALLEE, target}
        g.taken_code = {target}
        g.slot_syms = {}
        g.slot_data = {}
        g.sym_sizes = {}
        g.field_stores = {}
        g.unknown_call_arg_targets = set()
        g.evidence_classes = {}
        site = {"kind": "call", "func": self.FSTART, "addr": self.CALL,
                "text": "call   *%rax", "targets": set(),
                "unresolved": True, "reason": "self-test",
                "class": "materialised", "field_offsets": set(),
                "seam": None, "arg_deps": set(), "arg_targets": set()}
        g.sites = {(self.FSTART, self.CALL, "call"): site}
        # The composed predicate does fire on this operand shape ...
        self.assertIsNotNone(self.cc.composed_seam_sibling_witness(
            g, site, rust))
        # ... yet the later rust rule resolves it and the fallback skips it.
        self.cc.apply_evidence_classes(g, set(), None)
        self.assertEqual(site["class"], "rust-std-core")
        self.assertIs(site["unresolved"], False)
        self.assertNotIn("_o1composed_eligible", site)


class E7SFShapeSelectionControls(unittest.TestCase):
    """`Inner.free_thunk` selection is shape-derived, not a call-site pin.

    A site is selected only when the operand is a field load at the installer's
    *measured* store offset, NULL-guarded, with a materialised adapter that the
    source passes to `OPENSSL_sk_pop_free`.  A different register-set pattern
    on the same function is not selected.
    """

    FSTART = 0x1000
    CALL = 0x1010
    INSTALLER = 0x4000
    ADAPTER = 0x2000

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    def _graph(self, *, installer_off=0x20, load_off=0x20, guard=True,
               adapter="conf_value_free_thunk"):
        cand = [
            (0x1000, f"mov    {load_off:#x}(%r14),%r12"),
            (0x1004, "test   %r12,%r12"),
        ]
        if guard:
            cand.append((0x1007, "je     1020 <join>"))
        cand += [
            (0x1009, f"lea    {self.ADAPTER:#x}(%rip),%rdi        "
                     f"# {self.ADAPTER:x} <thunk>"),
            (self.CALL, "call   *%r12"),
            (0x1020, "ret"),
        ]
        installer = [(self.INSTALLER,
                      f"mov    %rsi,{installer_off:#x}(%rax)")]
        funcs = {self.FSTART: "do_ext_nconf",
                 self.INSTALLER: "OPENSSL_sk_set_thunks",
                 self.ADAPTER: adapter}
        return _SynthGraph({self.FSTART: cand, self.INSTALLER: installer},
                           funcs, source_root=str(REPO))

    def _site(self):
        return {"kind": "call", "func": self.FSTART, "addr": self.CALL,
                "text": "call   *%r12"}

    def _selected(self, **kw):
        g = self._graph(**kw)
        return self.cc._e7sf_selected(g, self._site(),
                                      g.funcs[self.FSTART])

    def test_the_free_thunk_shape_is_selected(self) -> None:
        self.assertIsNotNone(self._selected())

    def test_the_installer_offset_is_image_derived(self) -> None:
        # Move the installer store and the load together: the site follows the
        # measured offset, so this is not a literal 0x20 pin.
        self.assertIsNotNone(self._selected(installer_off=0x28,
                                            load_off=0x28))

    def test_a_load_at_a_stale_offset_is_refused(self) -> None:
        # The installer still writes 0x20 but the call reads 0x28.
        self.assertIsNone(self._selected(installer_off=0x20, load_off=0x28))

    def test_an_unguarded_load_is_refused(self) -> None:
        self.assertIsNone(self._selected(guard=False))

    def test_a_non_pop_free_adapter_is_refused(self) -> None:
        self.assertIsNone(self._selected(adapter="some_other_thunk"))

    def test_a_guard_in_a_later_block_is_accepted(self) -> None:
        # The inlined `sk_pop_free` detaches the stack between the `free_thunk`
        # load and the NULL guard, so the two are in different blocks.  The
        # guard is still on the loaded value: no redefinition between them.
        cand = [
            (0x1000, "mov    0x20(%r14),%r12"),
            (0x1004, "mov    0x8(%r14),%r13"),
            (0x1008, "test   %r13,%r13"),
            (0x100B, "je     1030 <detach>"),
            (0x100D, "test   %r12,%r12"),
            (0x1010, "je     1020 <join>"),
            (0x1012, f"lea    {self.ADAPTER:#x}(%rip),%rdi        "
                     f"# {self.ADAPTER:x} <thunk>"),
            (0x1019, "call   *%r12"),
            (0x1020, "ret"),
            (0x1030, "ret"),
        ]
        installer = [(self.INSTALLER, "mov    %rsi,0x20(%rax)")]
        funcs = {self.FSTART: "do_ext_nconf",
                 self.INSTALLER: "OPENSSL_sk_set_thunks",
                 self.ADAPTER: "conf_value_free_thunk"}
        g = _SynthGraph({self.FSTART: cand, self.INSTALLER: installer},
                        funcs, source_root=str(REPO))
        site = {"kind": "call", "func": self.FSTART, "addr": 0x1019,
                "text": "call   *%r12"}
        self.assertIsNotNone(self.cc._e7sf_selected(
            g, site, g.funcs[self.FSTART]))

    def test_a_null_edge_that_reaches_the_call_is_refused(self) -> None:
        # A `test` whose NULL edge falls into the call is not a guard: the
        # null value would be called.
        cand = [
            (0x1000, "mov    0x20(%r14),%r12"),
            (0x1004, "test   %r12,%r12"),
            (0x1007, "je     100d <skip>"),
            (0x1009, "jmp    1030 <elsewhere>"),
            (0x100D, "lea    0x2000(%rip),%rdi        "
                     "# 2000 <conf_value_free_thunk>"),
            (0x1014, "call   *%r12"),
            (0x1030, "ret"),
        ]
        installer = [(self.INSTALLER, "mov    %rsi,0x20(%rax)")]
        funcs = {self.FSTART: "do_ext_nconf",
                 self.INSTALLER: "OPENSSL_sk_set_thunks",
                 self.ADAPTER: "conf_value_free_thunk"}
        g = _SynthGraph({self.FSTART: cand, self.INSTALLER: installer},
                        funcs, source_root=str(REPO))
        site = {"kind": "call", "func": self.FSTART, "addr": 0x1014,
                "text": "call   *%r12"}
        self.assertIsNone(self.cc._e7sf_selected(g, site,
                                                g.funcs[self.FSTART]))


class PrivateParameterSelectionControls(unittest.TestCase):
    """E7-PKCS12 selects by symbol leaf, not a literal call-site offset.

    The previous literal (function, call-site, reload) pins retired the
    witness on a re-freeze.  A call at a *new* offset in `pkcs12_gen_mac` is
    now selected; a call in another function is not.
    """

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    @staticmethod
    def _graph():
        return SimpleNamespace(
            precision=SimpleNamespace(insns_by_func={0x1000: []}))

    @staticmethod
    def _site():
        return {"kind": "call", "func": 0x1000, "addr": 0x1ABC,
                "text": "call   *%r10"}

    def test_a_new_call_offset_is_selected(self) -> None:
        self.assertTrue(self.cc._e7pk12_site_selected(
            self._graph(), self._site(),
            "_RNvNtNtCshtNhG5WbMty_10openssl_rs6pkcs128p12_mutl"
            "14pkcs12_gen_mac.llvm.1"))

    def test_a_different_function_is_not_selected(self) -> None:
        self.assertFalse(self.cc._e7pk12_site_selected(
            self._graph(), self._site(), "openssl_rs::other::function"))

    def test_a_same_leaf_in_another_module_is_not_selected(self) -> None:
        self.assertFalse(self.cc._e7pk12_site_selected(
            self._graph(), self._site(),
            "_RNvNtCs1234_10openssl_rs6other14pkcs12_gen_mac"))


class PrivateParameterChainControls(unittest.TestCase):
    """The parameter load may be copied through a register before the call.

    The current codegen loads the incoming parameter from its entry slot, tests
    that register for NULL, copies it to the call register, then reuses the
    load register.  The witness must follow the copy and accept the guard on
    the load register, while the zero edge still cannot reach the call.
    """

    FSTART = 0x1000
    CALL = 0x1017

    def setUp(self) -> None:
        self.cc = cd._closure_engine()

    def _graph(self):
        insns = [
            (0x1000, "mov    0x10(%rsp),%rdx"),
            (0x1007, "test   %rdx,%rdx"),
            (0x100A, "je     1020 <join>"),
            (0x100C, "mov    %rdx,%r10"),
            (0x100F, "mov    0x98(%rsp),%rdx"),
            (self.CALL, "call   *%r10"),
            (0x1020, "ret"),
        ]
        return _SynthGraph({self.FSTART: insns},
                           {self.FSTART: "pkcs12_gen_mac"})

    def test_the_copy_chain_reaches_the_parameter_load(self) -> None:
        g = self._graph()
        param = {"kind": "param", "index": 7, "stack_offset": 0x10,
                 "provenance": []}
        with mock.patch.object(self.cc, "_stack_param",
                               mock.Mock(return_value=param)):
            got, reason, _detail = self.cc._e7pk12_parameter(
                g, self.FSTART, 5, "%r10")
        self.assertIsNotNone(got, reason)
        self.assertEqual(got["index"], 7)
        self.assertEqual(got["load_register"], "%rdx")
        self.assertEqual(got["def_index"], 0)
        self.assertTrue(got.get("copy_chain"))

    def test_the_guard_on_the_load_register_is_accepted(self) -> None:
        # The call operand is a copy; the load register is reused before the
        # call, but the guard still dominates the call and the zero edge does
        # not reach it.
        g = self._graph()
        guard = self.cc._e7pk12_null_guard(g, self.FSTART, 0, 5, "%rdx")
        self.assertIsNotNone(guard)
        self.assertEqual(guard["test"], "0x1007")

    def _separated_graph(self, gap):
        # The scheduled code places a `mov` between the NULL test and the
        # branch that consumes its flags; `gap` lets a control substitute a
        # flag-clobbering instruction or remove the conditional branch.
        insns = [
            (0x1000, "mov    0x10(%rsp),%rdx"),
            (0x1007, "test   %rdx,%rdx"),
            (0x100A, gap),
            (0x100D, "je     1020 <join>"),
            (0x100F, "mov    %rdx,%r10"),
            (0x1012, "call   *%r10"),
            (0x1020, "ret"),
        ]
        return _SynthGraph({self.FSTART: insns},
                           {self.FSTART: "pkcs12_gen_mac"})

    def test_a_flag_preserving_move_between_test_and_branch_is_accepted(
            self) -> None:
        g = self._separated_graph("mov    %r15,%r13")
        guard = self.cc._e7pk12_null_guard(g, self.FSTART, 0, 5, "%rdx")
        self.assertIsNotNone(guard)
        self.assertEqual(guard["test"], "0x1007")
        self.assertEqual(guard["branch"], "0x100d")

    def test_a_flag_clobber_between_test_and_branch_is_refused(self) -> None:
        g = self._separated_graph("add    $0x1,%ebx")
        self.assertIsNone(
            self.cc._e7pk12_null_guard(g, self.FSTART, 0, 5, "%rdx"))

    def test_a_test_without_a_conditional_branch_is_refused(self) -> None:
        # `setne`/`cmov` records the comparison without branching; the call is
        # then not proven to lie on the non-NULL edge.
        insns = [
            (0x1000, "mov    0x10(%rsp),%rdx"),
            (0x1007, "test   %rdx,%rdx"),
            (0x100A, "setne  %al"),
            (0x100D, "mov    %rdx,%r10"),
            (0x1010, "call   *%r10"),
            (0x1020, "ret"),
        ]
        g = _SynthGraph({self.FSTART: insns},
                        {self.FSTART: "pkcs12_gen_mac"})
        self.assertIsNone(
            self.cc._e7pk12_null_guard(g, self.FSTART, 0, 4, "%rdx"))


class DSOExportEnumerationControls(unittest.TestCase):
    """The `dso_shared` enumeration and bounded copy-chain controls.

    These are the controls for the resolver that feeds the population-wide
    exclusion bar: the new cell rows and the register-copy follow are admitted
    only in the same per-cell publication shape, and a deeper chain, a copy
    from a foreign call or an unlisted/removed cell still refuses.
    """

    def test_the_dso_export_controls_pass(self) -> None:
        import consumer_closure as cc
        failures, matrix = cc.e7dso_enumeration_controls()
        self.assertEqual(failures, [])
        self.assertEqual(len(matrix), 8)
        self.assertEqual(
            sum(1 for row in matrix if row["expect"] == "bounded"), 4)
        self.assertEqual(
            sum(1 for row in matrix if row["expect"] == "refused"), 4)


class PemDefaultCallbackSiteResolution(unittest.TestCase):
    """The `pem::pem_pk8::do_pk8pkey` `cb` call resolves on its own witness.

    The site is a NULL-select merge: the callback register is defined once by a
    copy of the caller's `cb` stack parameter and once by the in-image
    `PEM_def_callback` load.  Before the repair, the broad E7-DSO rule counted
    the bare register copy as dso-cell evidence and consumed the site with a
    refusal before E7-ABI could run, leaving it target-bounded.  This control
    pins the exact site and asserts that (a) E7-DSO leaves it untouched and
    (b) the population classification resolves it under
    ``ABI_CONTRACT_EXPORT_CALLBACK_DEFAULT`` from `pem_password_default_witness`.

    It would fail if the PEM witness were removed from the external-ABI set, if
    its pin were keyed to the wrong function or offset (the pin falls back to a
    literal with no site there), or if E7-DSO again consumed the site.
    """

    def test_the_pkcs8_cb_site_resolves_by_its_own_witness(self) -> None:
        import re
        import consumer_closure as cc

        candidate = REPO / "artifacts/phase2/install/lib/libcrypto.so.3"
        install = REPO / "artifacts/phase2/install"
        if not candidate.is_file():
            self.skipTest("the candidate libcrypto is absent")
        for tool in ("nm", "objdump", "readelf"):
            if shutil.which(tool) is None:
                self.skipTest(f"binutils {tool} unavailable")

        saved_env = dict(cc._EVIDENCE_ENV)
        # A fresh analysis derives the pin by witness search, not from a stale
        # cache left by another control.
        cc._SITE_PIN_CACHE.clear()
        cc._PIN_MOVED.clear()
        cc._PIN_SEARCH_REFUSALS.clear()
        with tempfile.TemporaryDirectory() as tmp:
            g = cc.DsoGraph(candidate, Path(tmp))
            g.source_root = str(REPO)
            g.install_prefix = str(install)
            cc._EVIDENCE_ENV["repo"] = str(REPO)
            cc._EVIDENCE_ENV["install"] = str(install)
            try:
                g.precision = cc.PrecisionResolver(g, imports=set())
                fstart = cc._external_function_address(g, "do_pk8pkey")
                self.assertIsNotNone(fstart)
                pinned = cc._pinned_site("PEM_SITE", g)
                self.assertIsNotNone(pinned)
                g.precision.analyze_function(
                    fstart, g.precision.insns_by_func[fstart])
                g.precision.publish()
                site = next((s for (_f, a, _k), s in g.sites.items()
                             if a == pinned), None)
                if site is None:
                    self.fail(
                        "the PEM_SITE pin does not name an indirect transfer in "
                        "do_pk8pkey: the witness/pin is missing or mis-keyed")
                name = g.funcs.get(fstart, "")
                self.assertEqual(site["addr"], pinned)
                self.assertTrue(bool(re.match(r"call\s+\*%", site["text"])),
                                site["text"])
                self.assertTrue(site["unresolved"])

                # (a) The broad dso rule must not claim this merge.
                self.assertIsNone(
                    cc.dso_resolved_export_witness(g, dict(site), name),
                    "E7-DSO consumed the PEM default-callback merge")

                # (b) Its own per-call-site witness resolves it, naming the
                # caller-supplied cb argument (index 7) and the NULL-selected
                # PEM_def_callback default.
                ext = cc.external_abi_contract_witness(g, dict(site), name)
                self.assertIsNotNone(ext)
                ext_cls, witness, _refusal = ext
                self.assertEqual(ext_cls, cc.ABI_CONTRACT_EXPORT_CALLBACK_DEFAULT)
                self.assertIsNotNone(witness)
                self.assertIs(witness["contract_bounded"], True)
                self.assertEqual(witness["parameter"]["index"],
                                 cc.PEM_CB_STACK_INDEX)
                self.assertEqual(witness["default_target"]["symbol"],
                                 cc.PEM_DEFAULT)
                self.assertIn("cb", witness["slot"])
                self.assertIn(cc.PEM_DEFAULT, witness["slot"])

                # The population pass reaches the same decision.
                cc.apply_evidence_classes(g, set(), set())
                self.assertEqual(site["class"],
                                 cc.ABI_CONTRACT_EXPORT_CALLBACK_DEFAULT)
                self.assertIs(site["witness"]["contract_bounded"], True)
                self.assertTrue(site["unresolved"])
            finally:
                cc._EVIDENCE_ENV.clear()
                cc._EVIDENCE_ENV.update(saved_env)


class E7BSRcuPinControls(unittest.TestCase):
    """The rcu drain-call identity key names the live call offset.

    A stale ``+0x5A8`` key (and its old literal) selects no site in the live
    replay candidate, so the E7-BS row never fired.  This control pins the
    symbol-leaf + offset to ``+0x34B`` and checks that the key selects the
    drain-loop call while the stale offset does not.
    """

    def test_the_rcu_pin_selects_the_live_call_offset(self) -> None:
        import consumer_closure as cc

        self.assertEqual(cc.E7BS_RCU_SITE_PIN,
                         ("ossl_synchronize_rcu", 0x34B))
        fstart = 0x2967A0
        site = {"kind": "call", "func": fstart, "addr": fstart + 0x34B,
                "text": "call   *(%rbx)"}
        self.assertTrue(cc._e7bs_site_selected(
            site, "ossl_synchronize_rcu", cc.E7BS_RCU_SITE,
            cc.E7BS_RCU_SITE_PIN),
            "the re-pinned key does not select the +0x34B drain call")
        stale = {"kind": "call", "func": fstart, "addr": fstart + 0x5A8,
                 "text": "call   *(%rbx)"}
        self.assertFalse(cc._e7bs_site_selected(
            stale, "ossl_synchronize_rcu", cc.E7BS_RCU_SITE,
            cc.E7BS_RCU_SITE_PIN),
            "the stale +0x5A8 offset must not select a site")


CBC_DECRYPT_CALL_OFF = 0x2DD
CCM_DECRYPT_CALL_OFF = 0x13D


def _site_in_function(g, fstart, text_pattern):
    """The single published indirect site in ``fstart`` whose text matches."""
    import re as _re
    hits = [s for (_f, _a, _k), s in g.sites.items()
            if s.get("func") == fstart
            and _re.match(text_pattern, s.get("text", "").strip())]
    return hits


class PureEntryParameterCopyControls(unittest.TestCase):
    """A pure entry-parameter copy is not an E7-DSO cell.

    ``CRYPTO_cbc128_decrypt``'s tail ``call *%rax`` copies the sixth parameter
    through ``%r15``/``%rbp``.  E7-DSO used to record
    ``operand-definition-is-not-the-enumerated-cell`` and, because
    ``apply_evidence_classes`` continues on any non-None result, pre-empted the
    S2 export-callback witness.  This control asserts that (a) E7-DSO makes no
    claim at this exact site, (b) S2 resolves it with the header typedef, and
    (c) the population pass therefore classifies the site under
    ``ABI_CONTRACT_EXPORT_CALLBACK``.
    """

    def test_a_pure_entry_parameter_copy_is_not_claimed_by_e7dso(self) -> None:
        import consumer_closure as cc

        candidate = REPO / "artifacts/phase2/install/lib/libcrypto.so.3"
        install = REPO / "artifacts/phase2/install"
        if not candidate.is_file():
            self.skipTest("the candidate libcrypto is absent")
        for tool in ("nm", "objdump", "readelf"):
            if shutil.which(tool) is None:
                self.skipTest(f"binutils {tool} unavailable")

        saved_env = dict(cc._EVIDENCE_ENV)
        with tempfile.TemporaryDirectory() as tmp:
            g = cc.DsoGraph(candidate, Path(tmp))
            g.source_root = str(REPO)
            g.install_prefix = str(install)
            cc._EVIDENCE_ENV["repo"] = str(REPO)
            cc._EVIDENCE_ENV["install"] = str(install)
            try:
                g.precision = cc.PrecisionResolver(g, imports=set())
                fstart = cc._external_function_address(
                    g, "CRYPTO_cbc128_decrypt")
                self.assertIsNotNone(fstart)
                g.precision.analyze_function(
                    fstart, g.precision.insns_by_func[fstart])
                g.precision.publish()
                hits = _site_in_function(g, fstart, r"call\s+\*%rax$")
                self.assertEqual(len(hits), 1,
                                 f"expected one call *%rax in cbc, got {hits}")
                site = hits[0]
                self.assertEqual(site["addr"], fstart + CBC_DECRYPT_CALL_OFF,
                                 "the cbc tail site is not at +0x2DD")
                name = g.funcs.get(fstart, "")

                # (a) E7-DSO must make no claim: a refusal here pre-empts S2.
                self.assertIsNone(
                    cc.dso_resolved_export_witness(g, dict(site), name),
                    "E7-DSO still claims the pure entry-parameter copy")

                # (b) S2 resolves the entry parameter through the header.
                witness, refusal = cc.export_callback_witness(
                    g, dict(site), name)
                self.assertIsNone(refusal)
                self.assertIsNotNone(witness)
                self.assertEqual(witness["class"],
                                 cc.ABI_CONTRACT_EXPORT_CALLBACK)
                self.assertEqual(witness["call_site"], hex(site["addr"]))
                self.assertEqual(witness["parameter"]["index"], 5)

                # (c) The full resolver leaves this site unresolved; model
                # that state so the population pass must reach S2 rather than
                # stopping at E7-DSO.
                site["class"] = "unclassified"
                site["unresolved"] = True
                site["targets"] = set()
                cc.apply_evidence_classes(g, set(), set())
                self.assertEqual(site["class"],
                                 cc.ABI_CONTRACT_EXPORT_CALLBACK)
                self.assertEqual(site["witness"]["call_site"],
                                 hex(fstart + CBC_DECRYPT_CALL_OFF))
                self.assertTrue(site["unresolved"])
            finally:
                cc._EVIDENCE_ENV.clear()
                cc._EVIDENCE_ENV.update(saved_env)


class ExportCallbackHeaderAdmissionControls(unittest.TestCase):
    """S2 header admission is bound to the install, with a fail-closed tree.

    ``block128_f``/``ccm128_f`` are ABI typedefs in
    ``include/openssl/modes.h``.  When the bound install has no header tree the
    witness must refuse (never silently accept); when the candidate install (or
    the authority/repo install fallback) supplies the headers, the ccm site
    resolves to ``ABI_CONTRACT_EXPORT_CALLBACK``.
    """

    def test_an_empty_header_tree_refuses_and_the_bound_install_resolves_ccm(
            self) -> None:
        import consumer_closure as cc

        candidate = REPO / "artifacts/phase2/install/lib/libcrypto.so.3"
        install = REPO / "artifacts/phase2/install"
        if not candidate.is_file():
            self.skipTest("the candidate libcrypto is absent")
        for tool in ("nm", "objdump", "readelf"):
            if shutil.which(tool) is None:
                self.skipTest(f"binutils {tool} unavailable")

        saved_env = dict(cc._EVIDENCE_ENV)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)

            def prepare(graph_root, source_root, prefix):
                g = cc.DsoGraph(candidate, graph_root)
                g.source_root = str(source_root)
                g.install_prefix = str(prefix)
                cc._EVIDENCE_ENV["repo"] = str(source_root)
                cc._EVIDENCE_ENV["install"] = str(prefix)
                g.precision = cc.PrecisionResolver(g, imports=set())
                fstart = cc._external_function_address(
                    g, "CRYPTO_ccm128_decrypt_ccm64")
                self.assertIsNotNone(fstart)
                g.precision.analyze_function(
                    fstart, g.precision.insns_by_func[fstart])
                g.precision.publish()
                hits = _site_in_function(g, fstart, r"call\s+\*%r10$")
                self.assertEqual(len(hits), 1,
                                 f"expected one call *%r10 in ccm, got {hits}")
                return g, fstart, hits[0]

            try:
                # The bound install resolves the ccm callback site.
                g, fstart, site = prepare(tmp / "bound", REPO, install)
                self.assertEqual(site["addr"],
                                 fstart + CCM_DECRYPT_CALL_OFF,
                                 "the ccm tail site is not at +0x13D")
                witness, refusal = cc.export_callback_witness(
                    g, dict(site), g.funcs.get(fstart, ""))
                self.assertIsNone(refusal)
                self.assertIsNotNone(witness)
                self.assertEqual(witness["class"],
                                 cc.ABI_CONTRACT_EXPORT_CALLBACK)
                self.assertEqual(witness["call_site"], hex(site["addr"]))
                self.assertEqual(witness["parameter"]["index"], 4)

                # An empty install header tree and no repo fallback refuse.
                empty_install = tmp / "empty-install"
                (empty_install / "include" / "openssl").mkdir(parents=True)
                empty_repo = tmp / "empty-repo"
                (empty_repo / "artifacts" / "phase2" / "install").mkdir(
                    parents=True)
                g2, fstart2, site2 = prepare(
                    tmp / "empty", empty_repo, empty_install)
                witness2, refusal2 = cc.export_callback_witness(
                    g2, dict(site2), g2.funcs.get(fstart2, ""))
                self.assertIsNone(witness2)
                self.assertIn("no admitted install headers",
                              (refusal2 or {}).get("refusal", ""))
            finally:
                cc._EVIDENCE_ENV.clear()
                cc._EVIDENCE_ENV.update(saved_env)


if __name__ == "__main__":
    unittest.main()
