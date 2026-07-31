"""
Runs every fixture in tests/fixtures/public-fixtures.json through src.validators.run_check
and asserts the produced status/code/locator match exactly what the fixture expects.

This same test file is re-pointed (via VENDOR_VERIFIER_FIXTURES env var) at the sealed
hidden-fixture file by staff during the artifact check; no code in src/ changes.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from validators import run_check  # noqa: E402

FIXTURE_PATH = os.environ.get(
    "VENDOR_VERIFIER_FIXTURES",
    os.path.join(os.path.dirname(__file__), "fixtures", "public-fixtures.json"),
)


def load_fixtures():
    with open(FIXTURE_PATH) as f:
        data = json.load(f)
    return data["fixtures"]


class TestPublicFixtures(unittest.TestCase):
    pass


def _make_test(fixture):
    def test(self):
        result = run_check(fixture["check_id"], fixture["input"], fixture["record_id"])
        self.assertEqual(
            result.status, fixture["expected_status"],
            f"{fixture['case_id']}: expected status {fixture['expected_status']!r}, got {result.status!r}",
        )
        self.assertEqual(
            result.code, fixture["expected_code"],
            f"{fixture['case_id']}: expected code {fixture['expected_code']!r}, got {result.code!r}",
        )
        self.assertEqual(
            result.locator, fixture["record_id"],
            f"{fixture['case_id']}: locator must equal the fixture record_id exactly",
        )
    return test


for _fixture in load_fixtures():
    _test_name = f"test_{_fixture['case_id'].replace('-', '_')}"
    setattr(TestPublicFixtures, _test_name, _make_test(_fixture))


if __name__ == "__main__":
    unittest.main(verbosity=2)
