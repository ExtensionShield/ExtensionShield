"""The worker's seccomp filter: the compiled program agrees with the policy.

``_seccomp.decide`` works out the answer from the groups, without BPF; the
compiled program is run in ``_seccomp.run``, a classic-BPF interpreter. They
must agree for every syscall number in the tables, the numbers around and above
them, and argument values that matter to the checked calls, including bits
above the low 32 that the filter ignores.
"""

import unittest

from extension_shield.worker import _seccomp, _syscalls

TABLES = {"x86_64": _syscalls.X86_64, "aarch64": _syscalls.AARCH64}
PIDS = (4242, 1, 4194303)
GARBAGE = 0xDEADBEEF << 32


def answer(arch, table, nr, args=(), pid=4242, call_arch=None):
    program = _seccomp.program(arch, table, pid)
    audit = _seccomp.AUDIT_ARCH[arch] if call_arch is None else call_arch
    return _seccomp.verdict(program, audit, nr, args)


def argument_variants(name, pid):
    """Arguments that exercise a checked call's conditions."""
    variants = [(0,) * 6, (1,) * 6, (pid,) * 6, ((-pid) & 0xFFFFFFFFFFFFFFFF,) * 6]
    for _kind, index, mask, values in _seccomp.CHECKED.get(name, ()):
        for value in values:
            number = _seccomp._value(value, pid)  # pylint: disable=protected-access
            for candidate in (number, number + 1, number | GARBAGE, (number & mask) ^ 1):
                args = [0] * 6
                args[index] = candidate
                variants.append(tuple(args))
    return variants


class EveryCallHasOneGroup(unittest.TestCase):
    def test_both_tables_are_fully_classified(self):
        for arch, table in TABLES.items():
            self.assertEqual(_seccomp.unclassified(table), [], arch)

    def test_groups_do_not_overlap(self):
        groups = [
            _seccomp.ALLOWED,
            _seccomp.REFUSED,
            _seccomp.NOT_SUPPORTED,
            _seccomp.NOT_PROVIDED,
            set(_seccomp.CHECKED),
        ]
        for index, first in enumerate(groups):
            for second in groups[index + 1 :]:
                self.assertFalse(set(first) & set(second))


class ProgramMatchesPolicy(unittest.TestCase):
    def test_every_number_and_argument_variant(self):
        for arch, table in TABLES.items():
            names = {number: name for name, number in table.items()}
            audit = _seccomp.AUDIT_ARCH[arch]
            numbers = list(range(0, 600)) + [
                1000,
                0x3FFFFFFF,
                0x40000000,
                0x40000000 + 41,
                0x7FFFFFFF,
                0x80000000,
                0xFFFFFFFE,
                0xFFFFFFFF,
            ]
            for pid in PIDS:
                program = _seccomp.program(arch, table, pid)
                for nr in numbers:
                    for args in argument_variants(names.get(nr), pid):
                        expected = _seccomp.decide(arch, table, audit, nr, args, pid)
                        got = _seccomp.run(program, _seccomp.seccomp_data(audit, nr, args))
                        self.assertEqual(got, expected, (arch, pid, nr, names.get(nr), args))

    def test_another_architecture_is_refused(self):
        for arch, table in TABLES.items():
            program = _seccomp.program(arch, table, 4242)
            for foreign in (0x40000003, 0xC000003E, 0xC00000B7, 0):
                if foreign == _seccomp.AUDIT_ARCH[arch]:
                    continue
                for nr in (0, 1, table["read"], table["socket"]):
                    data = _seccomp.seccomp_data(foreign, nr)
                    self.assertEqual(
                        _seccomp.run(program, data), _seccomp.RET_ERRNO | _seccomp.EPERM
                    )

    def test_jumps_stay_inside_the_program(self):
        for arch, table in TABLES.items():
            program = _seccomp.program(arch, table, 4242)
            self.assertLessEqual(len(program), _seccomp.MAX_INSTRUCTIONS)
            for position, (code, jump_true, jump_false, constant) in enumerate(program):
                if code == _seccomp.JMP_JA:
                    self.assertLess(position + 1 + constant, len(program))
                elif code in (_seccomp.JMP_JEQ_K, _seccomp.JMP_JGE_K):
                    self.assertLess(position + 1 + max(jump_true, jump_false), len(program))
                    self.assertLessEqual(max(jump_true, jump_false), 255)
            self.assertEqual(program[-1][0], _seccomp.RET_K)


class KnownAnswers(unittest.TestCase):
    """Hand-written expectations, independent of ``decide``."""

    def check(self, name, args, expected, pid=4242):
        for arch, table in TABLES.items():
            if name not in table:
                continue
            self.assertEqual(
                answer(arch, table, table[name], args, pid), expected, (arch, name, args)
            )

    def test_network(self):
        for name in ("socket", "socketpair", "connect", "io_uring_setup", "io_uring_enter"):
            self.check(name, (2, 1, 0), "EPERM")

    def test_structures_the_filter_cannot_read(self):
        self.check("clone3", (0, 0), "ENOSYS")
        self.check("openat2", (0, 0, 0, 0), "ENOSYS")

    def test_ordinary_calls(self):
        for name in (
            "read",
            "write",
            "mmap",
            "futex",
            "execve",
            "exit_group",
            "getrandom",
            "close_range",
        ):
            self.check(name, (0, 0, 0), "allow")

    def test_signals_only_to_itself_and_its_group(self):
        pid = 4242
        self.check("kill", (pid, 9), "allow", pid)
        self.check("kill", ((-pid) & 0xFFFFFFFF, 9), "allow", pid)
        self.check("kill", (0, 9), "allow", pid)
        self.check("kill", (pid + 1, 0), "EPERM", pid)
        self.check("kill", (0xFFFFFFFF, 0), "EPERM", pid)  # kill(-1)
        self.check("kill", (1, 0), "EPERM", pid)
        self.check("tgkill", (pid, 7, 0), "allow", pid)
        self.check("tgkill", (pid + 1, pid + 1, 0), "EPERM", pid)
        self.check("tkill", (pid + 1, 0), "EPERM", pid)
        self.check("rt_sigqueueinfo", (pid + 1, 0, 0), "EPERM", pid)
        self.check("pidfd_send_signal", (3, 0, 0, 0), "EPERM", pid)

    def test_upper_bits_do_not_change_the_answer(self):
        pid = 4242
        self.check("kill", (pid | GARBAGE, 0), "allow", pid)
        self.check("kill", ((pid + 1) | GARBAGE, 0), "EPERM", pid)

    def test_other_processes(self):
        pid = 4242
        for name in (
            "prlimit64",
            "sched_setaffinity",
            "sched_setparam",
            "sched_setscheduler",
            "sched_setattr",
        ):
            self.check(name, (0, 0, 0), "allow", pid)
            self.check(name, (pid, 0, 0), "allow", pid)
            self.check(name, (pid + 1, 0, 0), "EPERM", pid)
        self.check("migrate_pages", (pid + 1, 0, 0, 0), "EPERM", pid)
        self.check("move_pages", (pid + 1, 0, 0, 0, 0, 0), "EPERM", pid)
        self.check("setpriority", (0, 0, 5), "allow", pid)
        self.check("setpriority", (0, pid + 1, 5), "EPERM", pid)
        self.check("setpriority", (1, 0, 5), "EPERM", pid)
        self.check("setpriority", (2, 0, 5), "EPERM", pid)
        self.check("ioprio_set", (1, 0, 0), "allow", pid)
        self.check("ioprio_set", (2, 0, 0), "EPERM", pid)
        for name in (
            "ptrace",
            "process_vm_readv",
            "process_vm_writev",
            "kcmp",
            "pidfd_open",
            "pidfd_getfd",
        ):
            self.check(name, (0, pid + 1, 0), "EPERM", pid)
        self.check("setsid", (), "EPERM", pid)
        self.check("setpgid", (0, 0), "EPERM", pid)

    def test_files(self):
        self.check("openat", (0xFFFFFF9C, 0, 0x0), "allow")  # O_RDONLY
        self.check("openat", (0xFFFFFF9C, 0, 0x241), "allow")  # O_WRONLY|O_CREAT|O_TRUNC
        self.check("openat", (0xFFFFFF9C, 0, 0x200), "EPERM")  # O_RDONLY|O_TRUNC
        self.check("openat", (0xFFFFFF9C, 0, 0x3), "EPERM")  # access mode 3
        self.check("openat", (0xFFFFFF9C, 0, 0x80203), "EPERM")
        for name in (
            "truncate",
            "chmod",
            "fchmodat",
            "fchmodat2",
            "chown",
            "fchownat",
            "setxattr",
            "utimensat",
        ):
            self.check(name, (0, 0, 0), "EPERM")
        self.check("ftruncate", (3, 0), "allow")
        self.check("ioctl", (3, 0x40086602, 0), "EPERM")  # FS_IOC_SETFLAGS
        self.check("ioctl", (3, 0x5412, 0), "EPERM")  # TIOCSTI
        self.check("ioctl", (3, 0x80086601, 0), "allow")  # FS_IOC_GETFLAGS
        self.check("fcntl", (3, 8, 1), "EPERM")  # F_SETOWN
        self.check("fcntl", (3, 1024, 0), "EPERM")  # F_SETLEASE
        self.check("fcntl", (3, 3, 0), "allow")  # F_GETFL

    def test_extended_attribute_reads(self):
        # Refused by path and through every descriptor: an O_PATH descriptor can
        # be opened on any path, and the filter cannot tell it from another.
        for name in ("getxattr", "lgetxattr", "listxattr", "llistxattr", "fgetxattr", "flistxattr"):
            self.check(name, (3, 0, 0, 0), "ENOTSUP")
        for name in ("setxattr", "lsetxattr", "fsetxattr", "removexattr", "fremovexattr"):
            self.check(name, (3, 0, 0, 0), "EPERM")
        # Filesystem figures stay allowed: they are metadata, recorded as such.
        for name in ("statfs", "fstatfs"):
            self.check(name, (0, 0), "allow")
        # getxattrat and listxattrat (464, 465) came after the tables' kernel.
        for arch, table in TABLES.items():
            self.assertFalse({464, 465} & set(table.values()), arch)
            for nr in (464, 465):
                self.assertEqual(answer(arch, table, nr, (0xFFFFFF9C, 0, 0)), "ENOSYS", arch)

    def test_privileges(self):
        self.check("clone", (0x10000000 | 17, 0, 0, 0, 0), "EPERM")  # CLONE_NEWUSER
        self.check("clone", (0x00008000 | 17, 0, 0, 0, 0), "EPERM")  # CLONE_PARENT
        self.check("clone", (0x003D0F00, 0, 0, 0, 0), "allow")  # a thread
        self.check("clone", (17, 0, 0, 0, 0), "allow")  # fork
        for name in (
            "unshare",
            "setns",
            "mount",
            "bpf",
            "keyctl",
            "add_key",
            "perf_event_open",
            "userfaultfd",
        ):
            self.check(name, (0, 0, 0), "EPERM")
        self.check("prctl", (62, 0, 0, 0, 0), "EPERM")  # PR_SCHED_CORE
        self.check("prctl", (38, 1, 0, 0, 0), "allow")  # PR_SET_NO_NEW_PRIVS

    def test_unknown_and_x32_numbers(self):
        for arch, table in TABLES.items():
            top = max(table.values())
            for nr in (top + 1, top + 2, 999, 0x3FFFFFFF):
                self.assertEqual(answer(arch, table, nr), "ENOSYS", (arch, nr))
        table = TABLES["x86_64"]
        self.assertEqual(answer("x86_64", table, 0x40000000 + table["read"]), "EPERM")
        self.assertEqual(answer("x86_64", table, 0x40000000 + 41), "EPERM")
        self.assertEqual(answer("x86_64", table, 359, call_arch=0x40000003), "EPERM")


class Digests(unittest.TestCase):
    def test_program_digest_depends_on_the_pid(self):
        table = TABLES["aarch64"]
        one = _seccomp.program_digest(_seccomp.program("aarch64", table, 100))
        again = _seccomp.program_digest(_seccomp.program("aarch64", table, 100))
        other = _seccomp.program_digest(_seccomp.program("aarch64", table, 101))
        self.assertEqual(one, again)
        self.assertNotEqual(one, other)

    def test_policy_digest_is_stable(self):
        self.assertEqual(_seccomp.policy_digest(TABLES), _seccomp.policy_digest(dict(TABLES)))

    def test_the_policy_names_each_group_and_its_errno(self):
        for arch, table in TABLES.items():
            described = _seccomp.describe(arch, table)
            self.assertEqual(set(described["groups"]), set(_seccomp.GROUPS))
            self.assertEqual(described["refusals"]["not_supported"], "ENOTSUP")
            listed = {name for name, _ in described["groups"]["not_supported"]}
            self.assertEqual(listed, set(_seccomp.NOT_SUPPORTED), arch)

    def test_bad_programs_are_errors(self):
        with self.assertRaises(ValueError):
            _seccomp.run([(0x99, 0, 0, 0)], _seccomp.seccomp_data(0, 0))
        with self.assertRaises(ValueError):
            _seccomp.run([(_seccomp.JMP_JA, 0, 0, 5)], _seccomp.seccomp_data(0, 0))
        with self.assertRaises(ValueError):
            _seccomp.program("riscv64", TABLES["aarch64"], 1)
        with self.assertRaises(ValueError):
            _seccomp.program("aarch64", TABLES["aarch64"], 0)


if __name__ == "__main__":
    unittest.main()
