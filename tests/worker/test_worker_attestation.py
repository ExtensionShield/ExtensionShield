"""How CI judges a worker attestation (tools/worker_attestation.py)."""

import importlib.util
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "tools" / "worker_attestation.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("worker_attestation_tool", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def entry(name, status):
    return {"id": name, "property": "filesystem", "status": status, "reason": "a reason"}


class JobResult(unittest.TestCase):
    def judge(self, *checks):
        lines, fails = _load_tool().summarise({"valid": False, "checks": list(checks)})
        return "\n".join(lines), fails

    def test_the_expected_unsupported_check_is_listed_and_passes(self):
        text, fails = self.judge(
            entry("read_outside", "passed"), entry("metadata_outside", "unsupported")
        )
        self.assertFalse(fails)
        self.assertIn("`metadata_outside`", text)

    def test_any_other_unsupported_check_fails(self):
        text, fails = self.judge(
            entry("read_outside", "unsupported"), entry("metadata_outside", "unsupported")
        )
        self.assertTrue(fails)
        self.assertIn("`read_outside`", text)

    def test_failed_and_inconclusive_checks_fail(self):
        for status in ("failed", "inconclusive"):
            for name in ("read_outside", "metadata_outside"):
                self.assertTrue(self.judge(entry(name, status))[1], (name, status))

    def test_no_checks_fail(self):
        self.assertTrue(self.judge()[1])


if __name__ == "__main__":
    unittest.main()
