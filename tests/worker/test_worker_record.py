"""Validation of a worker's run record (ADR 0007 §12.2)."""

import json
import unittest

from extension_shield.core import analyzer_runs
from extension_shield.worker import record

SEMGREP = next(a for a in analyzer_runs.ANALYZERS if a.analyzer_id == "semgrep.bundled")


def good(**changes):
    run = analyzer_runs.record(
        SEMGREP,
        "match",
        scope={"unit": "file", "expected": 3, "analyzed": 3, "unaccounted": 0},
        seconds=1.5,
    )
    run.update(changes)
    return run


def encode(document) -> bytes:
    return json.dumps(document).encode()


class ValidRecords(unittest.TestCase):
    def test_every_analyzer_and_outcome_round_trips(self):
        for analyzer in analyzer_runs.ANALYZERS:
            for outcome in analyzer_runs.OUTCOMES:
                extra = {}
                if outcome == "error":
                    extra = {
                        "error_class": "timeout",
                        "ended": "killed",
                        "exception": "TimeoutError",
                    }
                run = analyzer_runs.record(
                    analyzer, outcome, reason="no_manifest", seconds=40.0, **extra
                )
                checked, observations = record.validate(encode(run), analyzer)
                self.assertEqual(checked, run)
                self.assertIsNone(observations)

    def test_observations_are_returned_apart(self):
        checked, observations = record.validate(
            encode({**good(), "observations": {"findings": []}}), SEMGREP
        )
        self.assertEqual(checked, good())
        self.assertEqual(observations, {"findings": []})


class Malformed(unittest.TestCase):
    def refused(self, raw, reason, cap=record.DEFAULT_CAP_BYTES):
        with self.assertRaises(record.RecordInvalid) as caught:
            record.validate(raw, SEMGREP, cap)
        self.assertEqual(caught.exception.reason, reason)
        run, observations = record.run_or_error(raw, SEMGREP, cap, seconds=2.0)
        self.assertEqual(run["outcome"], "error")
        self.assertEqual(run["error"], {"class": "invalid_output", "ended": "returned"})
        self.assertEqual(run["reason"], reason)
        self.assertEqual(run["analyzer_id"], SEMGREP.analyzer_id)
        self.assertIsNone(observations)

    def test_size_is_checked_before_parsing(self):
        raw = encode(good())
        self.refused(raw, "record_too_large", cap=len(raw) - 1)
        self.refused(b"{" * 1000, "record_too_large", cap=999)

    def test_not_json(self):
        for raw in (b"{", b"\xff\xfe", b"[1,", b"{'a': 1}", b"{" * 100000 + b"}" * 100000):
            self.refused(raw, "record_not_json")
        self.refused(b"", "record_empty")
        self.refused(b"  \n", "record_empty")

    def test_constants_and_duplicate_keys(self):
        text = json.dumps(good()).replace('"duration_ms": 1500', '"duration_ms": NaN')
        self.refused(text.encode(), "record_not_json")
        self.refused(b'{"a": Infinity}', "record_not_json")
        self.refused(b'{"outcome": "match", "outcome": "error"}', "record_duplicate_key")
        nested = encode(good())[:-1] + b', "observations": {"x": 1, "x": 2}}'
        self.refused(nested, "record_duplicate_key")

    def test_not_an_object(self):
        for raw in (b"[]", b"1", b'"text"', b"null"):
            self.refused(raw, "record_not_object")

    def test_not_bytes(self):
        with self.assertRaises(record.RecordInvalid):
            record.parse("{}")  # type: ignore[arg-type]


class Schema(unittest.TestCase):
    def refused(self, document, reason="record_schema"):
        with self.assertRaises(record.RecordInvalid) as caught:
            record.validate(encode(document), SEMGREP)
        self.assertEqual(caught.exception.reason, reason)

    def test_keys(self):
        missing = good()
        del missing["late"]
        self.refused(missing)
        self.refused({**good(), "extra": 1})

    def test_another_analyzer(self):
        self.refused(good(analyzer_id="entropy"), "record_wrong_analyzer")
        self.refused(good(result_key="entropy_analysis"), "record_wrong_analyzer")
        self.refused(good(method="lookup"), "record_wrong_analyzer")
        self.refused(
            good(scope={"unit": "manifest", "expected": 1, "analyzed": 1, "unaccounted": 0}),
            "record_wrong_analyzer",
        )

    def test_outcome_and_reason(self):
        self.refused(good(outcome="maybe"))
        self.refused(good(reason="free text from a package"))
        self.refused(good(reason="x" * 65))
        self.refused(good(reason=7))

    def test_error(self):
        self.refused(good(error={"class": "timeout", "ended": "killed"}))
        self.refused(good(outcome="error", error=None))
        self.refused(good(outcome="error", error={"class": "nope", "ended": "killed"}))
        self.refused(good(outcome="error", error={"class": "timeout", "ended": "later"}))
        self.refused(
            good(outcome="error", error={"class": "timeout", "ended": "killed", "more": 1})
        )
        self.refused(
            good(
                outcome="error", error={"class": "timeout", "ended": "killed", "exception": "a b c"}
            )
        )

    def test_counts_and_times(self):
        self.refused(good(scope={"unit": "file", "expected": -1, "analyzed": 0, "unaccounted": 0}))
        self.refused(
            good(scope={"unit": "file", "expected": True, "analyzed": 0, "unaccounted": 0})
        )
        self.refused(good(scope={"unit": "file", "expected": 1, "analyzed": 1}))
        self.refused(good(duration_ms=1.5))
        self.refused(good(soft_deadline_ms=1))
        self.refused(good(late=1))
        self.refused(good(late=True))
        self.refused(good(duration_ms=31000, late=False))

    def test_observations_must_be_an_object(self):
        self.refused({**good(), "observations": []})


if __name__ == "__main__":
    unittest.main()
