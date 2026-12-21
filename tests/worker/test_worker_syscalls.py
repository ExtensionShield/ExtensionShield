"""The syscall tables the filter is built from.

The tables are generated from the Linux UAPI headers (tools/worker_syscalls.py).
They are checked here against headers found on this machine, when there are
any, and against the system's libseccomp, when it has one: two sources that do
not share code with the generator.
"""

import importlib.util
import os
import shutil
import sys
import unittest
from pathlib import Path

from extension_shield.worker import _native, _syscalls

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "worker_syscalls.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("worker_syscalls_tool", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TablesAreConsistent(unittest.TestCase):
    def test_numbers_and_names_are_unique(self):
        for table in (_syscalls.X86_64, _syscalls.AARCH64):
            self.assertEqual(len(set(table.values())), len(table))
            self.assertTrue(
                all(isinstance(number, int) and number >= 0 for number in table.values())
            )

    def test_reference_and_well_known_numbers(self):
        self.assertTrue(_syscalls.REFERENCE.startswith("linux-uapi-"))
        # From the kernel's tables: x86_64 syscall_64.tbl, asm-generic/unistd.h.
        for name, number in {
            "read": 0,
            "socket": 41,
            "clone": 56,
            "kill": 62,
            "setpriority": 141,
            "openat": 257,
            "clone3": 435,
            "landlock_create_ruleset": 444,
        }.items():
            self.assertEqual(_syscalls.X86_64[name], number, name)
        for name, number in {
            "read": 63,
            "socket": 198,
            "clone": 220,
            "kill": 129,
            "setpriority": 140,
            "openat": 56,
            "clone3": 435,
            "landlock_create_ruleset": 444,
        }.items():
            self.assertEqual(_syscalls.AARCH64[name], number, name)
        self.assertNotIn("open", _syscalls.AARCH64)


@unittest.skipUnless(shutil.which("cc"), "needs a C preprocessor")
class TablesMatchHeaders(unittest.TestCase):
    def test_against_headers_on_this_machine(self):
        include = Path(os.environ.get("ES_UAPI_INCLUDE", "/usr/include"))
        tool = _load_tool()
        try:
            x86, generic = tool.find_headers(include)
        except FileNotFoundError:
            self.skipTest("no x86_64 and generic UAPI headers here (set ES_UAPI_INCLUDE)")
        problems, _notes = tool.compare(
            {"x86_64": _syscalls.X86_64, "aarch64": _syscalls.AARCH64},
            tool.from_headers(x86, generic),
        )
        self.assertEqual(problems, [])


@unittest.skipUnless(sys.platform.startswith("linux"), "libseccomp is looked for on Linux")
class TablesMatchLibseccomp(unittest.TestCase):
    def test_every_name_libseccomp_knows_has_its_number(self):
        checked = 0
        for token, table in ((0xC000003E, _syscalls.X86_64), (0xC00000B7, _syscalls.AARCH64)):
            version, numbers = _native.libseccomp_numbers(token, table)
            if version is None:
                self.skipTest("no libseccomp on this system")
            for name, number in numbers.items():
                self.assertEqual(table[name], number, (hex(token), name, version))
            checked += len(numbers)
        self.assertGreater(checked, 500)


if __name__ == "__main__":
    unittest.main()
