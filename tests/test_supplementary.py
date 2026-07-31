"""
Supplementary unattended tests required by the technical assessment contract's test
standard (positive, negative, malformed-input, clean-state) beyond what the published
fixture set covers. The published fixtures are almost entirely negative/malformed cases
by design (they exist to prove the pipeline catches broken evidence); these add explicit
positive ("this evidence is fine") cases and a clean-state, end-to-end reconciliation run.
"""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from validators import run_check  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class TestPositiveCases(unittest.TestCase):
    """Evidence that SHOULD pass -- the fixture set intentionally has almost none of these."""

    def test_tls_meets_minimum(self):
        r = run_check("tls.minimum", {"minimum": "TLSv1.2", "observed": "TLSv1.3"}, "rec-pos-1")
        self.assertEqual(r.status, "pass")
        self.assertEqual(r.code, "TLS_MEETS_MINIMUM")

    def test_mfa_present_on_privileged_event(self):
        r = run_check("access.mfa", {"privileged": True, "mfa": True}, "rec-pos-2")
        self.assertEqual(r.status, "pass")

    def test_hash_chain_links_correctly(self):
        r = run_check(
            "access.hash_chain",
            {"expected_previous_hash": "2d771", "previous_hash": "2d771"},
            "rec-pos-3",
        )
        self.assertEqual(r.status, "pass")

    def test_deletion_order_correct(self):
        r = run_check(
            "deletion.order",
            {"reported_at": "2026-06-21T12:00:00Z", "completed_at": "2026-06-21T11:58:00Z"},
            "rec-pos-4",
        )
        self.assertEqual(r.status, "pass")

    def test_backup_purge_confirmed(self):
        r = run_check(
            "deletion.backup",
            {"status": "success", "backup_purge_at": "2026-07-21T12:00:00Z"},
            "rec-pos-5",
        )
        self.assertEqual(r.status, "pass")

    def test_region_claim_matches(self):
        r = run_check("location.claim", {"claimed": "us-east-1", "observed": "us-east-1"}, "rec-pos-6")
        self.assertEqual(r.status, "pass")

    def test_recognized_assurance_framework(self):
        r = run_check(
            "subprocessor.assurance",
            {"subprocessor": "AWS", "assurance": "SOC 2 Type II"},
            "rec-pos-7",
        )
        self.assertEqual(r.status, "pass")

    def test_notification_clock_not_vendor_gated(self):
        r = run_check(
            "notification.clock",
            {"clock_basis": "incident_occurrence", "customer_awareness_dependency": False},
            "rec-pos-8",
        )
        self.assertEqual(r.status, "pass")

    def test_graph_parent_resolves(self):
        r = run_check(
            "graph.orphan",
            {"node": "SP-01", "parent": "PeopleFlow"},
            "rec-pos-9",
            known_nodes={"PeopleFlow", "SP-01"},
        )
        self.assertEqual(r.status, "pass")


class TestMalformedInput(unittest.TestCase):
    def test_unrecognized_tls_string_is_malformed_not_failed(self):
        r = run_check("tls.minimum", {"minimum": "TLSv1.2", "observed": "SSLv3"}, "rec-mal-1")
        self.assertEqual(r.status, "malformed")
        self.assertEqual(r.code, "TLS_VERSION_UNRECOGNIZED")

    def test_unknown_check_id_is_malformed(self):
        r = run_check("not.a.real.check", {}, "rec-mal-2")
        self.assertEqual(r.status, "malformed")
        self.assertEqual(r.code, "UNKNOWN_CHECK_ID")

    def test_insufficient_is_never_a_pass(self):
        r = run_check("deletion.backup", {"status": "success", "backup_purge_at": None}, "rec-mal-3")
        self.assertNotEqual(r.status, "pass")
        self.assertEqual(r.status, "insufficient")


class TestCleanStateEndToEnd(unittest.TestCase):
    """
    Runs the full reconciliation CLI against the real (non-fixture) evidence exports in
    data/, from a subprocess (i.e., a clean interpreter state each time), and checks the
    resulting evidence-verdicts.json is well-formed and internally consistent.
    """

    def test_reconcile_cli_runs_clean_and_produces_valid_json(self):
        out_path = os.path.join(ROOT, "tests", "_tmp-clean-state-verdicts.json")
        if os.path.exists(out_path):
            os.remove(out_path)
        try:
            result = subprocess.run(
                [sys.executable, os.path.join(ROOT, "src", "cli.py"), "reconcile", "--out", out_path],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertTrue(os.path.exists(out_path))
            with open(out_path) as f:
                data = json.load(f)
            self.assertIn("claim_dispositions", data)
            self.assertIn("technical_findings", data)
            statuses = {f["status"] for f in data["technical_findings"]}
            self.assertTrue(statuses.issubset({"pass", "fail", "insufficient", "malformed"}))
            # insufficient must never be silently promoted to pass anywhere downstream
            for cd in data["claim_dispositions"]:
                self.assertIn(cd["disposition"], {"supported", "contradicted", "insufficient"})
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
