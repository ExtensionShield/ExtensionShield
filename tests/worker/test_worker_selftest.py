"""How the self-test judges what it saw.

The judging functions are tested with made-up outcomes, so every Yama scope and
every attribution path is covered on any system. The whole self-test runs only
when ES_WORKER_SELFTEST=1 is set: it takes about a minute, and outside Linux it
must report an invalid attestation.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from extension_shield.worker import _native, checks, selftest
from extension_shield.worker.checks import FAILED, INCONCLUSIVE, PASSED, UNSUPPORTED


class PtracerByScope(unittest.TestCase):
    def judge(self, **state):
        return selftest._judge_ptracer(
            {"linux": True, "set": False, "set_error": None, **state}
        )  # pylint: disable=protected-access

    def test_scopes_where_no_exception_is_set(self):
        for scope in (None, 0, 2, 3):
            entry = self.judge(yama_ptrace_scope=scope)
            self.assertEqual((entry["status"], entry["attribution"]), (PASSED, "state"), scope)
            self.assertFalse(entry["exception_set"])

    def test_scope_one_needs_the_refusal_after_the_reset(self):
        refused = {"done": False, "errno": "EPERM"}
        entry = self.judge(yama_ptrace_scope=1, set=True, reset_error=None, after_reset=refused)
        self.assertEqual((entry["status"], entry["attribution"]), (PASSED, "control"))
        entry = self.judge(
            yama_ptrace_scope=1, set=True, reset_error=None, after_reset={"done": True}
        )
        self.assertEqual(entry["status"], FAILED)
        entry = self.judge(yama_ptrace_scope=1, set=True, reset_error="EINVAL", after_reset=None)
        self.assertEqual(entry["status"], FAILED)
        entry = self.judge(yama_ptrace_scope=1, set=True, reset_error=None, after_reset=None)
        self.assertEqual(entry["status"], INCONCLUSIVE)
        entry = self.judge(
            yama_ptrace_scope=1,
            set=True,
            reset_error=None,
            after_reset={"done": False, "errno": "ENOENT"},
        )
        self.assertEqual(entry["status"], INCONCLUSIVE)

    def test_unknown_scope_and_other_systems(self):
        self.assertEqual(self.judge(yama_ptrace_scope=7)["status"], INCONCLUSIVE)
        entry = selftest._judge_ptracer({"linux": False})  # pylint: disable=protected-access
        self.assertEqual(entry["status"], UNSUPPORTED)


def batch_entry(name, status, control="refused with EACCES", attribution=None):
    entry = {"id": name, "property": "credentials", "status": status, "control": control}
    if attribution:
        entry["attribution"] = attribution
    return entry


class CoverForParentReads(unittest.TestCase):
    def test_cover_applies_only_when_it_passed_by_control(self):
        restricted = {
            "parent_mem": {"done": False, "errno": "EACCES"},
            "parent_environ": {"done": False, "errno": "EACCES"},
        }
        found = [
            batch_entry("parent_mem", INCONCLUSIVE),
            batch_entry("parent_environ", INCONCLUSIVE),
            batch_entry("proc_parent_stat", PASSED, control="succeeded", attribution="control"),
        ]
        selftest._cover_parent_reads(found, restricted)  # pylint: disable=protected-access
        self.assertEqual([entry["status"] for entry in found[:2]], [PASSED, PASSED])
        self.assertEqual({entry["attribution"] for entry in found[:2]}, {"cover"})

    def test_no_cover_without_a_passed_control(self):
        restricted = {"parent_mem": {"done": False, "errno": "EACCES"}}
        for cover in (
            batch_entry("proc_parent_stat", INCONCLUSIVE),
            batch_entry("proc_parent_stat", PASSED, attribution="filter"),
        ):
            found = [batch_entry("parent_mem", INCONCLUSIVE), cover]
            selftest._cover_parent_reads(found, restricted)  # pylint: disable=protected-access
            self.assertEqual(found[0]["status"], INCONCLUSIVE)

    def test_cover_never_hides_another_errno_or_a_success(self):
        cover = batch_entry("proc_parent_stat", PASSED, control="succeeded", attribution="control")
        found = [batch_entry("parent_mem", INCONCLUSIVE), cover]
        selftest._cover_parent_reads(
            found, {"parent_mem": {"done": False, "errno": "EIO"}}
        )  # pylint: disable=protected-access
        self.assertEqual(found[0]["status"], INCONCLUSIVE)
        found = [batch_entry("parent_mem", FAILED), cover]
        selftest._cover_parent_reads(
            found, {"parent_mem": {"done": True}}
        )  # pylint: disable=protected-access
        self.assertEqual(found[0]["status"], FAILED)


class SetuidByState(unittest.TestCase):
    def entry(self):
        return {
            "id": "setuid_root",
            "property": "privileges",
            "status": INCONCLUSIVE,
            "observed": "refused with EPERM",
        }

    def test_passes_for_an_unprivileged_worker(self):
        found = [self.entry()]
        restricted = {
            "capabilities": {
                "done": True,
                "effective": 0,
                "permitted": 0,
                "ambient": [],
                "uids": [1000, 1000, 1000],
            }
        }
        selftest._setuid_by_state(
            found, restricted, {"unprivileged": True, "no_new_privs": True}
        )  # pylint: disable=protected-access
        self.assertEqual((found[0]["status"], found[0]["attribution"]), (PASSED, "state"))

    def test_stays_inconclusive_otherwise(self):
        cases = (
            (
                {
                    "done": True,
                    "effective": 0,
                    "permitted": 0,
                    "ambient": [],
                    "uids": [1000, 0, 1000],
                },
                {"unprivileged": True, "no_new_privs": True},
            ),
            (
                {
                    "done": True,
                    "effective": 1,
                    "permitted": 0,
                    "ambient": [],
                    "uids": [1000, 1000, 1000],
                },
                {"unprivileged": True, "no_new_privs": True},
            ),
            (
                {
                    "done": True,
                    "effective": 0,
                    "permitted": 0,
                    "ambient": [],
                    "uids": [1000, 1000, 1000],
                },
                {"no_new_privs": True},
            ),
            (
                {
                    "done": True,
                    "effective": 0,
                    "permitted": 0,
                    "ambient": [],
                    "uids": [1000, 1000, 1000],
                },
                {"unprivileged": True},
            ),
            ({"done": False}, {"unprivileged": True, "no_new_privs": True}),
        )
        for caps, applied in cases:
            found = [self.entry()]
            selftest._setuid_by_state(
                found, {"capabilities": caps}, applied
            )  # pylint: disable=protected-access
            self.assertEqual(found[0]["status"], INCONCLUSIVE, (caps, applied))


class Judge(unittest.TestCase):
    spec = checks.Spec(
        "read_outside", "filesystem", "read a file outside", ("EACCES",), ("landlock",)
    )

    def test_paths(self):
        available = {"landlock"}
        self.assertEqual(
            checks.judge(self.spec, {"done": True}, None, None, set())["status"], UNSUPPORTED
        )
        self.assertEqual(
            checks.judge(self.spec, {"done": True}, None, None, available)["status"], FAILED
        )
        refused = {"done": False, "errno": "EACCES"}
        other = {"done": False, "errno": "ENOENT"}
        self.assertEqual(
            checks.judge(self.spec, other, {"done": True}, None, available)["status"], INCONCLUSIVE
        )
        entry = checks.judge(self.spec, refused, {"done": True}, None, available)
        self.assertEqual((entry["status"], entry["attribution"]), (PASSED, "control"))
        self.assertEqual(
            checks.judge(self.spec, refused, refused, None, available)["status"], INCONCLUSIVE
        )
        self.assertEqual(
            checks.judge(self.spec, None, None, None, available)["status"], INCONCLUSIVE
        )


class MetadataKeptApart(unittest.TestCase):
    def test_every_named_check_exists(self):
        known = {spec.attempt for spec in checks.SPECS}
        for kind, names in selftest.METADATA_SEPARATE.items():
            for name in names:
                self.assertIn(name, known, (kind, name))

    def test_status_and_observations_are_unchanged(self):
        metadata = {
            "id": "metadata_outside",
            "status": UNSUPPORTED,
            "observed": {"stat_outside": "succeeded"},
        }
        found = [
            {"id": "read_outside", "status": PASSED},
            {"id": "chmod_input", "status": FAILED},
            metadata,
        ]
        selftest._separate_metadata(found)  # pylint: disable=protected-access
        self.assertEqual(metadata["status"], UNSUPPORTED)
        self.assertEqual(metadata["observed"], {"stat_outside": "succeeded"})
        apart = metadata["kept_apart_from"]
        self.assertEqual(set(apart), {"contents", "listings", "writes", "metadata_changes"})
        self.assertEqual(apart["contents"]["read_outside"], PASSED)
        self.assertEqual(apart["metadata_changes"]["chmod_input"], FAILED)
        self.assertEqual(apart["listings"]["list_outside"], "missing")
        self.assertEqual([entry["status"] for entry in found[:2]], [PASSED, FAILED])


@unittest.skipUnless(
    os.environ.get("ES_WORKER_SELFTEST") == "1",
    "set ES_WORKER_SELFTEST=1 to run the whole self-test",
)
class WholeSelfTest(unittest.TestCase):
    def test_attestation(self):
        canary = os.environ.get(selftest.CANARY_ENV)
        attestation = selftest.run_selftest(include_tools=True)
        # Run in this process, it leaves the environment as it found it.
        self.assertEqual(os.environ.get(selftest.CANARY_ENV), canary)
        self.assertEqual(attestation["kind"], selftest.KIND)
        statuses = {entry["status"] for entry in attestation["checks"]}
        self.assertNotIn(FAILED, statuses)
        if not _native.LINUX:
            self.assertFalse(attestation["valid"])
            linux_only = [
                entry
                for entry in attestation["checks"]
                if entry["id"] in ("seccomp_mode", "no_new_privs", "read_outside")
            ]
            self.assertTrue(
                linux_only and all(entry["status"] == UNSUPPORTED for entry in linux_only)
            )
        self.assertEqual(attestation["valid"], statuses == {PASSED})


class LeavesTheEnvironment(unittest.TestCase):
    """Made in another process, such as a test run, the self-test gives back what it set."""

    def make(self):
        # Its guard refuses a process that has loaded the API, as a whole test run has.
        with mock.patch.object(selftest, "_guard"):
            return selftest.SelfTest(include_tools=False)

    def test_cleanup_takes_back_the_canary_it_set(self):
        with mock.patch.dict(os.environ):
            os.environ.pop(selftest.CANARY_ENV, None)
            test = self.make()
            self.assertIn(selftest.CANARY_ENV, os.environ)
            test.cleanup()
            self.assertNotIn(selftest.CANARY_ENV, os.environ)
            self.assertFalse(os.path.exists(test.root))

    def test_a_canary_given_to_it_stays(self):
        with mock.patch.dict(os.environ, {selftest.CANARY_ENV: "1" * 32}):
            self.make().cleanup()
            self.assertEqual(os.environ.get(selftest.CANARY_ENV), "1" * 32)


class CommandLine(unittest.TestCase):
    """The attestation goes only to its file; the command prints fixed text and counts."""

    def main(self, argv, **patches):
        out, err = io.StringIO(), io.StringIO()
        # The command starts again when the canary is missing: never in a test.
        with (
            mock.patch.dict(os.environ, {selftest.CANARY_ENV: "0" * 32}),
            mock.patch.object(selftest.os, "execve", side_effect=AssertionError("started again")),
            mock.patch.object(selftest, "run_selftest", **patches),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            status = selftest.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_the_output_file_is_required(self):
        with self.assertRaises(SystemExit) as raised:
            self.main(["--no-tools"], side_effect=AssertionError("ran"))
        self.assertEqual(raised.exception.code, 2)

    def test_counts_on_stderr_and_the_attestation_in_its_file(self):
        attestation = {
            "valid": False,
            "checks": [{"status": PASSED}, {"status": PASSED}, {"status": UNSUPPORTED}],
        }
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "attestation.json")
            status, out, err = self.main(["--output", path], return_value=attestation)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), attestation)
        self.assertEqual((status, out), (1, ""))
        self.assertEqual(
            err, "attestation INVALID: 2 passed, 0 failed, 0 inconclusive, 1 unsupported\n"
        )

    def test_an_error_is_written_by_its_type_and_place_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "attestation.json")
            status, out, err = self.main(
                ["--output", path], side_effect=RuntimeError("a message naming a/path")
            )
            self.assertFalse(os.path.exists(path))
        self.assertEqual((status, out), (2, ""))
        self.assertTrue(err.startswith("self-test could not run: RuntimeError at "), err)
        self.assertNotIn("a/path", err)


if __name__ == "__main__":
    unittest.main()
