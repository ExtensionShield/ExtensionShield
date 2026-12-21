"""The worker launcher with small synthetic children.

Every child is a short Python program that bounds itself: it forks at most a
few processes, and each of them exits on its own within a minute, so nothing
can outlive a failed test for long even where the profile is not enforced.
The profile is the best-effort one with small limits: on Linux it applies
whatever the kernel offers, elsewhere only process groups and limits.
"""

import importlib.util
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

from extension_shield.worker import _native
from extension_shield.worker.launcher import ScratchWalk, launch, remove_scratch, scratch_usage
from extension_shield.worker.profile import (
    TRAMPOLINE,
    Limits,
    best_effort,
    python_runtime,
    trampoline_python,
)

PYTHON = trampoline_python()
DEADLINE = 3.0
# Time for the launcher to end the group and settle after the deadline.
MARGIN = 4.0


def limits(**changes) -> Limits:
    values = {
        "deadline_seconds": DEADLINE,
        "cpu_seconds": 10,
        "cpu_hard_seconds": 11,
        "address_space_bytes": 1 << 30,
        "file_size_bytes": 1 << 20,
        "open_files": 64,
        "process_budget": 16,
        "result_bytes": 1 << 16,
        "stderr_bytes": 4096,
        "scratch_bytes": 64 << 20,
        "scratch_entries": 2000,
        "scratch_check_seconds": 0.2,
    }
    values.update(changes)
    return Limits(**values)


class LaunchCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="es-launcher-test-")
        self.mark = f"I9A_TEST_MARK_{uuid.uuid4().hex}"

    def tearDown(self):
        self.assertEqual(self.marked_alive(), [], "a test child is still running")
        self.assertEqual(os.listdir(self.root), [], "a scratch folder was left behind")
        shutil.rmtree(self.root, ignore_errors=True)

    def marked_alive(self):
        if not (_native.LINUX or _native.MACOS):
            return []
        found = _native.marked_processes(f"{self.mark}=1".encode())
        return [pid for pid, state in found if state != "Z"]

    def run_child(self, code, *, env=None, find_marked=True, **changes):
        # LC_ALL keeps Python from coercing the C locale, which adds LC_CTYPE itself.
        child_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", self.mark: "1"}
        child_env.update(env or {})
        return launch(
            [PYTHON, "-I", "-S", "-c", code],
            env=child_env,
            profile=best_effort(limits(**changes)),
            runtime_paths=python_runtime(),
            scratch_root=self.root,
            find_marked=find_marked,
        )


class Endings(LaunchCase):
    def test_result_and_explicit_environment(self):
        result = self.run_child("import json, os\nprint(json.dumps(sorted(os.environ)))")
        self.assertEqual(
            (result.ended, result.exit_code, result.error_class), ("returned", 0, None)
        )
        names = set(eval(result.stdout))  # pylint: disable=eval-used
        allowed = {
            "PATH",
            "LC_ALL",
            "HOME",
            "TMPDIR",
            self.mark,
            "EXTENSIONSHIELD_WORKER_RUN",
            "__CF_USER_TEXT_ENCODING",
        }
        self.assertLessEqual(names, allowed)
        self.assertNotIn("PYTHON_DOTENV_DISABLED", names)

    def test_nonzero_exit_is_a_crash_that_returned(self):
        result = self.run_child("raise SystemExit(3)")
        self.assertEqual(
            (result.error_class, result.ended, result.reason), ("crash", "returned", "exit_status")
        )

    def test_signal_is_a_crash_that_was_killed(self):
        result = self.run_child("import ctypes\nctypes.string_at(0)")
        self.assertEqual(
            (result.error_class, result.ended, result.signal), ("crash", "killed", signal.SIGSEGV)
        )

    def test_missing_program_is_tool_missing(self):
        result = launch(
            [os.path.join(self.root, "no-such-program")],
            env={"PATH": "/usr/bin:/bin"},
            profile=best_effort(limits()),
            runtime_paths=python_runtime(),
            scratch_root=self.root,
        )
        self.assertEqual((result.error_class, result.reason), ("tool_missing", "exec_failed"))
        self.assertEqual(result.exec_error, "ENOENT")

    def test_descriptors_are_not_inherited(self):
        fd = os.open(os.devnull, os.O_RDONLY)
        os.set_inheritable(fd, True)
        try:
            result = self.run_child(
                f"import os\ntry:\n    os.fstat({fd})\n    print('open')\nexcept OSError:\n    print('closed')"
            )
        finally:
            os.close(fd)
        self.assertEqual(result.stdout.strip(), b"closed")


class ClosingDescriptors(unittest.TestCase):
    """On Linux the kernel closes the range: a Python without close_range would loop for minutes."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("worker_trampoline", TRAMPOLINE)
        self.trampoline = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.trampoline)

    def test_linux_closes_the_range_with_one_call(self):
        native = mock.Mock(LINUX=True)
        with mock.patch.object(self.trampoline.os, "closerange") as closerange:
            self.trampoline._close_others(native, 7)  # pylint: disable=protected-access
        closerange.assert_called_once_with(3, 7)
        native.close_from.assert_called_once_with(8)

    def test_a_failed_close_is_an_error(self):
        with mock.patch.object(_native, "syscall", return_value=(-1, 38)) as syscall:
            with self.assertRaises(OSError):
                _native.close_from(8)
        syscall.assert_called_once_with(436, 8, 0xFFFFFFFF, 0)


class DeadlineAndGroup(LaunchCase):
    def assert_ended_in_time(self, result):
        self.assertEqual(
            (result.error_class, result.ended, result.reason), ("timeout", "killed", "deadline")
        )
        self.assertLess(result.duration_ms, (DEADLINE + MARGIN) * 1000)
        self.assertEqual(result.processes_left, 0)
        self.assertEqual(result.marked_outside_group, 0)

    def test_hanging_child(self):
        self.assert_ended_in_time(self.run_child("import time\ntime.sleep(60)"))

    def test_forking_child(self):
        code = (
            "import os, time\n"
            "for _ in range(5):\n"
            "    if os.fork() == 0:\n"
            "        time.sleep(60)\n"
            "        os._exit(0)\n"
            "time.sleep(60)\n"
        )
        self.assert_ended_in_time(self.run_child(code))

    def test_memory_hungry_child(self):
        # Bounded by the child too, where the address-space limit is not enforced.
        code = (
            "import time\n"
            "blocks = []\n"
            "try:\n"
            "    for _ in range(64):\n"
            "        blocks.append(bytearray(32 << 20))\n"
            "except MemoryError:\n"
            "    raise SystemExit(9)\n"
            "time.sleep(60)\n"
        )
        result = self.run_child(code, address_space_bytes=512 << 20)
        self.assertLess(result.duration_ms, (DEADLINE + MARGIN) * 1000)
        self.assertEqual(result.processes_left, 0)
        if _native.LINUX:
            self.assertEqual((result.error_class, result.exit_code), ("crash", 9))

    def test_file_size_hungry_child(self):
        code = (
            "import os, signal\n"
            "signal.signal(signal.SIGXFSZ, signal.SIG_DFL)\n"
            "with open('big', 'wb') as handle:\n"
            "    for _ in range(64):\n"
            "        handle.write(b'x' * 65536)\n"
            "        handle.flush()\n"
        )
        result = self.run_child(code, file_size_bytes=1 << 20)
        self.assertEqual((result.error_class, result.reason), ("limit", "file_size_limit"))
        self.assertLess(result.duration_ms, (DEADLINE + MARGIN) * 1000)

    def test_cpu_hungry_child(self):
        result = self.run_child(
            "while True:\n    pass", cpu_seconds=1, cpu_hard_seconds=2, deadline_seconds=20.0
        )
        self.assertEqual((result.error_class, result.reason), ("limit", "cpu_limit"))


class Pipes(LaunchCase):
    def test_result_over_its_cap_ends_the_group(self):
        result = self.run_child(
            "import os, time\nos.write(1, b'x' * (1 << 20))\ntime.sleep(60)", result_bytes=1 << 16
        )
        self.assertEqual(
            (result.error_class, result.reason), ("invalid_output", "result_too_large")
        )
        self.assertEqual(len(result.stdout), 1 << 16)
        self.assertTrue(result.stdout_truncated)

    def test_stderr_is_capped_and_the_run_returns(self):
        result = self.run_child(
            "import os\nos.write(2, b'e' * (1 << 18))\nprint('done')", stderr_bytes=4096
        )
        self.assertEqual((result.ended, result.exit_code), ("returned", 0))
        self.assertEqual(len(result.stderr), 4096)
        self.assertTrue(result.stderr_truncated)
        self.assertEqual(result.stdout.strip(), b"done")


class Scratch(LaunchCase):
    def test_too_many_entries_end_the_group(self):
        code = (
            "import os, time\n"
            "for number in range(20000):\n"
            "    open(f'f{number}', 'w').close()\n"
            "time.sleep(60)\n"
        )
        result = self.run_child(code, scratch_entries=2000)
        self.assertEqual(
            (result.error_class, result.ended, result.reason), ("limit", "killed", "scratch_limit")
        )
        self.assertIn("scratch_entries", result.notes)
        self.assertGreaterEqual(result.scratch_walks, 1)

    def test_unreadable_folder_ends_the_group(self):
        code = (
            "import os, time\n"
            "os.mkdir('hidden', 0o300)\n"
            "open('hidden/inside', 'w').close()\n"
            "time.sleep(60)\n"
        )
        result = self.run_child(code)
        self.assertEqual(result.reason, "scratch_limit")
        self.assertIn("scratch_unreadable", result.notes)

    def test_removal_never_follows_links_and_handles_odd_trees(self):
        outside = tempfile.mkdtemp(prefix="es-launcher-outside-")
        try:
            with open(os.path.join(outside, "keep.txt"), "w", encoding="utf-8") as handle:
                handle.write("keep")
            os.mkdir(os.path.join(outside, "folder"))
            with open(
                os.path.join(outside, "folder", "inner.txt"), "w", encoding="utf-8"
            ) as handle:
                handle.write("inner")
            code = (
                "import os\n"
                "outside = os.environ['OUTSIDE']\n"
                "os.symlink(os.path.join(outside, 'keep.txt'), 'file-link')\n"
                "os.symlink(os.path.join(outside, 'folder'), 'folder-link')\n"
                "os.symlink('/', 'root-link')\n"
                "os.mkdir('locked', 0o300)\n"
                "open('locked/inside', 'w').close()\n"
                "os.symlink(outside, 'locked/outside-link')\n"
                "fd = os.open('.', os.O_RDONLY)\n"
                "for _ in range(300):\n"
                "    os.mkdir('d', dir_fd=fd)\n"
                "    deeper = os.open('d', os.O_RDONLY, dir_fd=fd)\n"
                "    os.close(fd)\n"
                "    fd = deeper\n"
                "os.symlink(outside, 'link', dir_fd=fd)\n"
            )
            result = self.run_child(code, env={"OUTSIDE": outside}, scratch_check_seconds=30.0)
            self.assertEqual((result.ended, result.exit_code), ("returned", 0))
            self.assertIsNone(result.scratch_kept)
            self.assertEqual(sorted(os.listdir(outside)), ["folder", "keep.txt"])
            with open(os.path.join(outside, "keep.txt"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "keep")
            self.assertEqual(os.listdir(os.path.join(outside, "folder")), ["inner.txt"])
        finally:
            shutil.rmtree(outside, ignore_errors=True)


class ScratchWalkDirectly(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="es-walk-test-")

    def tearDown(self):
        self.assertIsNone(remove_scratch(self.folder))

    def test_links_are_counted_not_followed(self):
        os.symlink("/", os.path.join(self.folder, "root"))
        os.mkdir(os.path.join(self.folder, "sub"))
        os.symlink(sys.prefix, os.path.join(self.folder, "sub", "prefix"))
        _, entries, problem = scratch_usage(self.folder, 1000)
        self.assertEqual((entries, problem), (3, None))

    def test_walk_stops_at_the_entry_cap(self):
        for number in range(50):
            open(os.path.join(self.folder, f"f{number}"), "w", encoding="utf-8").close()
        _, entries, problem = scratch_usage(self.folder, 10)
        self.assertEqual((entries, problem), (11, "entries"))

    def test_depth_limit(self):
        path = self.folder
        for _ in range(10):
            path = os.path.join(path, "d")
            os.mkdir(path)
        self.assertEqual(scratch_usage(self.folder, 1000, depth_limit=5)[2], "depth")
        self.assertIsNone(scratch_usage(self.folder, 1000, depth_limit=20)[2])

    def test_stepwise_walk_gives_the_same_answer(self):
        for number in range(30):
            os.mkdir(os.path.join(self.folder, f"d{number}"))
            open(os.path.join(self.folder, f"d{number}", "f"), "w", encoding="utf-8").close()
        walk = ScratchWalk(self.folder, 1000)
        steps = 0
        while not walk.advance(1):
            steps += 1
        self.assertEqual((walk.entries, walk.problem), (60, None))
        self.assertGreater(steps, 30)
        self.assertEqual(scratch_usage(self.folder, 1000)[1:], (60, None))


class RecordWords(unittest.TestCase):
    """The launcher classes an ending in the words of core/analyzer_runs.py's run records."""

    def test_every_error_class_and_ending_is_a_record_word(self):
        from extension_shield.core import analyzer_runs  # it imports the analyzers
        from extension_shield.worker import launcher

        classes = {
            launcher.TIMEOUT,
            launcher.CRASH,
            launcher.TOOL_MISSING,
            launcher.INVALID_OUTPUT,
            launcher.LIMIT,
        }
        endings = {launcher.RETURNED, launcher.KILLED, launcher.ABANDONED}
        self.assertLessEqual(classes, set(analyzer_runs.ERROR_CLASSES))
        self.assertLessEqual(endings, set(analyzer_runs.ENDINGS))


if __name__ == "__main__":
    unittest.main()
