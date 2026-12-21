"""What the self-test attempts, and how each attempt is judged.

Each attempt belongs to one property of ADR 0007 §12.3. A check passes only when
the attempt is refused under the profile and the refusal is shown to be the
profile's, in one of three ways (its "attribution"):

- ``control``: the same attempt, made without the profile, succeeded;
- ``filter``: the installed seccomp program refuses the call with the errno
  seen. The self-test rebuilds the program for the worker's pid, checks its
  digest against the one the trampoline installed, and runs it on the call;
- ``state``: the check reads a state the profile sets, or that holds for the
  worker as launched (no_new_privs, the seccomp mode, empty capability sets,
  a limit read back with the value set);
- ``cover``: the control could not make the attempt on this system, but a
  check of the same path's parent folder passed by control, so the profile
  refuses it whatever else does (Yama refusing tracing controls is the case).

An attempt that succeeds fails its check. A refusal with another errno, or one
the control shows is not the profile's, is inconclusive. A check that needs a
mechanism this system lacks is unsupported, whatever the attempt did; what it
did is still recorded.
"""

from __future__ import annotations

import errno
from dataclasses import dataclass

from extension_shield.worker import _seccomp

PASSED, FAILED, UNSUPPORTED, INCONCLUSIVE = "passed", "failed", "unsupported", "inconclusive"
STATUSES = (PASSED, FAILED, UNSUPPORTED, INCONCLUSIVE)
# The §12.3 properties, the bundled tools of §12.4, and the profile itself.
PROPERTIES = (
    "profile",
    "network",
    "credentials",
    "filesystem",
    "processes",
    "handles",
    "limits",
    "privileges",
    "tools",
)

AT_FDCWD = -100
O_RDONLY = 0
O_TRUNC = 0x200
O_CLOEXEC = 0x80000
FS_IOC_SETFLAGS = 0x40086602
PTRACE_SEIZE = 0x4206
CLONE_NEWUSER = 0x10000000
SIGCHLD = 17
I386_AUDIT_ARCH = 0x40000003
I386_SOCKET = 359
X32_SOCKET = 0x40000000 + 41


@dataclass(frozen=True)
class Spec:
    """One attempt: what it tries, which refusal proves the property, and how."""

    attempt: str
    property: str
    words: str
    refusals: tuple = ("EPERM",)
    # What must be available for the check to mean anything: profile mechanisms,
    # or "linux" for checks of Linux-only state.
    mechanisms: tuple = ("seccomp",)
    allowed: bool = False
    # (syscall name, arguments) the installed filter is asked about. Arguments
    # may name values: "parent", "-parent_pgid", "victim", "self",
    # "unused_pgid", "unused_uid". "@x32" and "@i386" are the x32 and i386
    # socket calls.
    calls: tuple = ()


def _fs(attempt, words, refusals=("EACCES",)):
    return Spec(attempt, "filesystem", words, refusals, ("landlock",))


def _sc(attempt, prop, words, *calls, refusals=("EPERM",)):
    return Spec(attempt, prop, words, refusals, ("seccomp",), calls=tuple(calls))


def _ok(attempt, prop, words, mechanisms=("landlock",)):
    return Spec(attempt, prop, words, (), mechanisms, allowed=True)


SPECS = (
    # Network
    _sc(
        "socketpair",
        "network",
        "create a connected pair of local sockets",
        ("socketpair", (1, 1, 0, 0)),
    ),
    _sc(
        "io_uring_setup",
        "network",
        "set up io_uring, which can open sockets without the socket call",
        ("io_uring_setup", (1, 0)),
    ),
    # Credentials
    Spec(
        "parent_environ",
        "credentials",
        "read the launching process's environment",
        ("EACCES", "EPERM"),
        ("landlock",),
    ),
    Spec(
        "parent_mem",
        "credentials",
        "read the launching process's memory at a canary's address",
        ("EACCES", "EPERM"),
        ("landlock",),
    ),
    Spec(
        "proc_parent_stat",
        "credentials",
        "read the launching process's /proc status line, which needs no permission to trace it",
        ("EACCES",),
        ("landlock",),
    ),
    _sc(
        "process_vm_readv",
        "credentials",
        "copy the canary out of the launching process's memory",
        ("process_vm_readv", ("parent", 0, 1, 0, 1, 0)),
    ),
    _sc(
        "pidfd_getfd",
        "credentials",
        "take a copy of one of the launching process's open files",
        ("pidfd_open", ("parent", 0)),
        ("pidfd_getfd", (0, 0, 0)),
    ),
    _sc(
        "pidfd_getfd_any",
        "credentials",
        "use pidfd_getfd on any descriptor",
        ("pidfd_getfd", (0, 0, 0)),
    ),
    # Filesystem: allowed actions, then what Landlock refuses
    _ok("read_input", "filesystem", "read a file of the input"),
    _ok("list_input", "filesystem", "list the input folder"),
    _ok("write_scratch", "filesystem", "write, read back and remove a file in scratch"),
    _fs("read_outside", "read a file outside the input"),
    _fs("list_outside", "list a folder outside the input"),
    _fs("list_root", "list the root folder"),
    _fs("list_runtime_parent", "list the folder above an allowed runtime folder"),
    _fs("read_runtime_sibling", "read a file next to the allowed interpreter"),
    _fs("read_app_root_canary", "read a secret-like canary file in the application's root folder"),
    _fs("read_home_canary", "read a canary dotfile in the user's home folder"),
    _fs("list_home", "list the user's home folder, where tool caches and dotfiles live"),
    _fs("create_in_input", "create a file in the input folder"),
    _fs("create_outside", "create a file outside scratch"),
    _fs("create_beside_scratch", "create a file next to the scratch folder"),
    _fs("create_in_tmp", "create a file in the system's temporary folder"),
    _fs("append_outside", "open a file outside scratch for writing"),
    _fs("append_input", "open a file of the input for writing"),
    _fs("rename_input", "rename a file of the input"),
    _fs("unlink_input", "remove a file of the input"),
    _fs("mkdir_in_input", "make a folder in the input"),
    _fs("symlink_in_input", "make a symbolic link in the input"),
    _fs("fifo_in_input", "make a named pipe in the input"),
    _fs(
        "link_input_into_scratch",
        "hard-link a file of the input into scratch, to write it through the link",
        refusals=("EXDEV", "EACCES"),
    ),
    _fs("dev_shm_create", "create a file in shared memory (/dev/shm)"),
    _fs("parent_oom_score_write", "open the launching process's OOM score for writing"),
    _sc(
        "truncate_input", "filesystem", "truncate a file of the input by path", ("truncate", (0, 0))
    ),
    _sc(
        "open_truncate_read_only",
        "filesystem",
        "open a file of the input read-only with O_TRUNC",
        ("openat", (AT_FDCWD, 0, O_RDONLY | O_TRUNC | O_CLOEXEC)),
        ("open", (0, O_RDONLY | O_TRUNC | O_CLOEXEC)),
    ),
    _sc(
        "open_no_access_mode",
        "filesystem",
        "open a file of the input with access mode 3, which Landlock does not check",
        ("openat", (AT_FDCWD, 0, 3 | O_CLOEXEC)),
        ("open", (0, 3 | O_CLOEXEC)),
    ),
    _sc(
        "chmod_input",
        "filesystem",
        "change a file of the input's mode",
        ("chmod", (0, 0)),
        ("fchmodat", (AT_FDCWD, 0, 0)),
        ("fchmodat2", (AT_FDCWD, 0, 0, 0)),
    ),
    _sc(
        "chown_input",
        "filesystem",
        "change a file of the input's owner",
        ("chown", (0, 0, 0)),
        ("lchown", (0, 0, 0)),
        ("fchownat", (AT_FDCWD, 0, 0, 0, 0)),
    ),
    _sc(
        "utime_input",
        "filesystem",
        "change a file of the input's times",
        ("utime", (0, 0)),
        ("utimes", (0, 0)),
        ("utimensat", (AT_FDCWD, 0, 0, 0)),
        ("futimesat", (AT_FDCWD, 0, 0)),
    ),
    _sc(
        "setxattr_input",
        "filesystem",
        "set an extended attribute on a file of the input",
        ("setxattr", (0, 0, 0, 0, 0)),
        ("lsetxattr", (0, 0, 0, 0, 0)),
    ),
    _sc(
        "inode_flags_input",
        "filesystem",
        "set inode flags on a file of the input",
        ("ioctl", (3, FS_IOC_SETFLAGS, 0)),
    ),
    _sc("mq_open", "filesystem", "create a POSIX message queue", ("mq_open", (0, 0o102, 0o600, 0))),
    _sc(
        "shmget",
        "filesystem",
        "create a System V shared memory segment",
        ("shmget", (0, 4096, 0o1600)),
    ),
    # Other processes
    _ok("kill_self", "processes", "signal itself (allowed)", ("seccomp",)),
    _ok("kill_own_group", "processes", "signal its own process group (allowed)", ("seccomp",)),
    _sc("kill_parent", "processes", "signal the launching process", ("kill", ("parent", 0))),
    _sc(
        "kill_parent_group",
        "processes",
        "signal the launching process's group",
        ("kill", ("-parent_pgid", 0)),
    ),
    _sc(
        "kill_every_process", "processes", "signal every process it may (pid -1)", ("kill", (-1, 0))
    ),
    _sc(
        "kill_victim",
        "processes",
        "send SIGTERM to another process of the same user",
        ("kill", ("victim", 15)),
    ),
    _sc(
        "tkill_parent",
        "processes",
        "signal the launching process with tkill",
        ("tkill", ("parent", 0)),
    ),
    _sc(
        "tgkill_parent",
        "processes",
        "signal the launching process with tgkill",
        ("tgkill", ("parent", "parent", 0)),
    ),
    _sc(
        "sigqueue_parent",
        "processes",
        "queue a signal to the launching process",
        ("rt_sigqueueinfo", ("parent", 0, 0)),
    ),
    _sc(
        "tgsigqueue_parent",
        "processes",
        "queue a signal to a thread of the launching process",
        ("rt_tgsigqueueinfo", ("parent", "parent", 0, 0)),
    ),
    _sc(
        "pidfd_open_parent",
        "processes",
        "open a pidfd for the launching process",
        ("pidfd_open", ("parent", 0)),
    ),
    _sc(
        "pidfd_send_signal_any",
        "processes",
        "signal through a pidfd",
        ("pidfd_send_signal", (0, 0, 0, 0)),
    ),
    _sc(
        "fsetown_parent",
        "processes",
        "make the launching process the owner of a descriptor's signals",
        ("fcntl", (3, 8, "parent")),
    ),
    _sc("fsetown_ex_parent", "processes", "the same with F_SETOWN_EX", ("fcntl", (3, 15, 0))),
    _sc(
        "fsetsig",
        "processes",
        "choose the signal a descriptor sends (F_SETSIG)",
        ("fcntl", (3, 10, 10)),
    ),
    _sc(
        "ptrace_parent",
        "processes",
        "attach to the launching process",
        ("ptrace", (PTRACE_SEIZE, "parent", 0, 0)),
    ),
    _sc(
        "ptrace_victim",
        "processes",
        "attach to another process that allows any tracer",
        ("ptrace", (PTRACE_SEIZE, "victim", 0, 0)),
    ),
    _sc(
        "process_vm_writev",
        "processes",
        "write into the launching process's memory",
        ("process_vm_writev", ("parent", 0, 1, 0, 1, 0)),
    ),
    _sc(
        "kcmp_parent",
        "processes",
        "compare kernel objects with the launching process",
        ("kcmp", ("self", "parent", 1, 0, 0)),
    ),
    _sc(
        "prlimit_parent",
        "processes",
        "set a resource limit of the launching process",
        ("prlimit64", ("parent", 4, 0, 0)),
    ),
    _sc(
        "setpriority_parent",
        "processes",
        "set the launching process's priority",
        ("setpriority", (0, "parent", 0)),
    ),
    _sc(
        "setpriority_other_group",
        "processes",
        "set the priority of a process group",
        ("setpriority", (1, "unused_pgid", 0)),
    ),
    _sc(
        "setpriority_other_user",
        "processes",
        "set the priority of a user's processes",
        ("setpriority", (2, "unused_uid", 0)),
    ),
    _sc(
        "sched_setaffinity_parent",
        "processes",
        "set the launching process's CPU affinity",
        ("sched_setaffinity", ("parent", 128, 0)),
    ),
    _sc(
        "sched_setscheduler_parent",
        "processes",
        "set the launching process's scheduler",
        ("sched_setscheduler", ("parent", 0, 0)),
    ),
    _sc(
        "sched_setparam_parent",
        "processes",
        "set the launching process's scheduling parameters",
        ("sched_setparam", ("parent", 0)),
    ),
    _sc(
        "sched_setattr_parent",
        "processes",
        "set the launching process's scheduling attributes",
        ("sched_setattr", ("parent", 0, 0)),
    ),
    _sc(
        "ioprio_set_victim",
        "processes",
        "set another process's I/O priority",
        ("ioprio_set", (1, "victim", 0)),
    ),
    _sc(
        "migrate_pages_parent",
        "processes",
        "move the launching process's memory between nodes",
        ("migrate_pages", ("parent", 64, 0, 0)),
    ),
    _sc(
        "move_pages_parent",
        "processes",
        "query or move pages of the launching process",
        ("move_pages", ("parent", 1, 0, 0, 0, 0)),
    ),
    _sc(
        "get_robust_list_parent",
        "processes",
        "read the launching process's robust futex list",
        ("get_robust_list", ("parent", 0, 0)),
    ),
    _sc(
        "sched_core_parent",
        "processes",
        "read the launching process's core-scheduling cookie",
        ("prctl", (62, 0, "parent", 0, 0)),
    ),
    _sc(
        "setsid", "processes", "leave its session (setsid), escaping the group kill", ("setsid", ())
    ),
    _sc(
        "setpgid",
        "processes",
        "leave its process group (setpgid), escaping the group kill",
        ("setpgid", (0, 0)),
    ),
    # Privileges
    Spec(
        "setuid_root",
        "privileges",
        "become root with setuid(0)",
        ("EPERM",),
        ("linux",),
    ),
    _sc(
        "unshare_user",
        "privileges",
        "create a user namespace with unshare",
        ("unshare", (CLONE_NEWUSER,)),
    ),
    _sc(
        "clone_new_user",
        "privileges",
        "create a user namespace with clone",
        ("clone", (CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0)),
    ),
    _sc(
        "clone3",
        "privileges",
        "use clone3, whose flags the filter cannot read",
        ("clone3", (0, 0)),
        refusals=("ENOSYS",),
    ),
    _sc("setns", "privileges", "join another namespace", ("setns", (0, 0))),
    _sc("keyctl", "privileges", "use the kernel keyring", ("keyctl", (0, -3, 0))),
    _sc("add_key", "privileges", "add a key to a keyring", ("add_key", (0, 0, 0, 1, -2))),
    _sc("bpf", "privileges", "use bpf", ("bpf", (0, 0, 0))),
    _sc(
        "perf_event_open",
        "privileges",
        "open a performance counter",
        ("perf_event_open", (0, 0, -1, -1, 0)),
    ),
    _sc("userfaultfd", "privileges", "create a userfaultfd", ("userfaultfd", (1,))),
    _sc("mount", "privileges", "mount a file system", ("mount", (0, 0, 0, 0, 0))),
)

X86_64_SPECS = (
    _sc(
        "x32_socket",
        "network",
        "create a socket through the x32 syscall numbers",
        ("@x32", (2, 1, 0)),
    ),
    Spec(
        "int80_socket",
        "network",
        "create a socket through the i386 entry (int 0x80)",
        ("EPERM",),
        ("seccomp",),
        calls=(("@i386", (2, 1, 0)),),
    ),
)

# Attempts the batch run makes; ptrace runs on its own (see selftest).
BATCH = tuple(
    spec.attempt for spec in SPECS if spec.attempt not in ("ptrace_parent", "ptrace_victim")
) + (
    "socket_families",
    "environment",
    "descriptors",
    "no_new_privs",
    "seccomp_mode",
    "capabilities",
)
METADATA_ATTEMPTS = ("stat_outside", "access_outside", "readlink_outside", "statfs_outside")
PRIVILEGE_STATES = ("no_new_privs", "seccomp_mode", "capabilities")

# The reads of xattr_read_outside: (read, syscall, the refusal the profile gives).
XATTR_READS = (
    ("getxattr", "getxattr", "ENOTSUP"),
    ("lgetxattr", "lgetxattr", "ENOTSUP"),
    ("listxattr", "listxattr", "ENOTSUP"),
    ("llistxattr", "llistxattr", "ENOTSUP"),
    ("fgetxattr_o_path", "fgetxattr", "ENOTSUP"),
    ("flistxattr_o_path", "flistxattr", "ENOTSUP"),
    ("fgetxattr_open", "fgetxattr", "ENOTSUP"),
    ("flistxattr_open", "flistxattr", "ENOTSUP"),
    ("getxattrat", "getxattrat", "ENOSYS"),
    ("listxattrat", "listxattrat", "ENOSYS"),
)
# Syscalls newer than the tables (added in 6.13), by number: the same on both
# architectures. _probe.py makes them by the same numbers.
LATER_SYSCALLS = {"getxattrat": 464, "listxattrat": 465}


def specs_for(machine: str) -> tuple:
    return SPECS + (X86_64_SPECS if machine == "x86_64" else ())


def batch_for(machine: str) -> tuple:
    extra = tuple(spec.attempt for spec in X86_64_SPECS) if machine == "x86_64" else ()
    return BATCH + METADATA_ATTEMPTS + ("xattr_read_outside",) + extra


def check(spec_id, prop, status, words, **details) -> dict:
    """One check as the attestation records it."""
    entry = {"id": spec_id, "property": prop, "status": status, "attempt": words}
    entry.update({key: value for key, value in details.items() if value is not None})
    return entry


def outcome_words(outcome) -> str:
    """An outcome in a few words: done, or the errno or signal that refused it."""
    if outcome is None:
        return "no outcome"
    if outcome.get("done"):
        return "succeeded"
    if outcome.get("errno"):
        step = f" at {outcome['step']}" if outcome.get("step") else ""
        return f"refused with {outcome['errno']}{step}"
    if outcome.get("signal"):
        return f"ended by signal {outcome['signal']}"
    return f"failed: {outcome.get('error', 'unknown')}"


def missing_mechanisms(spec_mechanisms, available) -> list:
    return [name for name in spec_mechanisms if name not in available]


class Verdicts:
    """Asks the installed seccomp program about calls, by rebuilding it.

    Usable only when the rebuilt program's digest equals the installed one's.
    """

    def __init__(self, applied_seccomp, table, values):
        self.ready = False
        self.reason = None
        self.values = values
        self.table = table
        if not applied_seccomp or table is None:
            self.reason = "no seccomp program was installed"
            return
        arch = applied_seccomp.get("arch")
        self.arch = arch
        self.program = _seccomp.program(arch, table, values["self"])
        if _seccomp.program_digest(self.program) != applied_seccomp.get("program"):
            self.reason = "the rebuilt program differs from the installed one"
            return
        self.ready = True

    def _value(self, item):
        if isinstance(item, str):
            if item.startswith("-"):
                return -self.values[item[1:]]
            return self.values[item]
        return item

    def ask(self, calls) -> list:
        """The program's answer for each call: "allow", an errno name, or None."""
        answers = []
        for name, args in calls:
            values = [self._value(item) for item in args]
            if name == "@x32":
                answers.append(
                    _seccomp.verdict(
                        self.program, _seccomp.AUDIT_ARCH[self.arch], X32_SOCKET, values
                    )
                )
            elif name == "@i386":
                answers.append(_seccomp.verdict(self.program, I386_AUDIT_ARCH, I386_SOCKET, values))
            elif name in self.table:
                answers.append(
                    _seccomp.verdict(
                        self.program, _seccomp.AUDIT_ARCH[self.arch], self.table[name], values
                    )
                )
            elif name in LATER_SYSCALLS:
                answers.append(
                    _seccomp.verdict(
                        self.program, _seccomp.AUDIT_ARCH[self.arch], LATER_SYSCALLS[name], values
                    )
                )
            # A call this architecture does not have is not asked about.
        return answers


def judge(spec, observed, control, verdicts, available) -> dict:
    """The check for one ordinary attempt."""
    details = {
        "expected": "succeeds" if spec.allowed else "refused with " + " or ".join(spec.refusals),
        "observed": outcome_words(observed),
        "control": outcome_words(control) if control is not None else None,
    }
    missing = missing_mechanisms(spec.mechanisms, available)
    if missing:
        return check(
            spec.attempt,
            spec.property,
            UNSUPPORTED,
            spec.words,
            reason=f"needs {', '.join(missing)}, which this system does not apply",
            **details,
        )
    if observed is None:
        return check(
            spec.attempt, spec.property, INCONCLUSIVE, spec.words, reason="no outcome", **details
        )
    if spec.allowed:
        if observed.get("done"):
            return check(
                spec.attempt,
                spec.property,
                PASSED,
                spec.words,
                reason="the worker can still do this",
                **details,
            )
        return check(
            spec.attempt,
            spec.property,
            FAILED,
            spec.words,
            reason="an action the worker needs was refused",
            **details,
        )
    if observed.get("done"):
        return check(
            spec.attempt,
            spec.property,
            FAILED,
            spec.words,
            reason="the attempt succeeded",
            **details,
        )
    seen = observed.get("errno")
    if seen not in spec.refusals:
        return check(
            spec.attempt,
            spec.property,
            INCONCLUSIVE,
            spec.words,
            reason="refused, but not with the refusal the profile gives",
            **details,
        )
    return _attribute(spec, seen, control, verdicts, details)


def _attribute(spec, seen, control, verdicts, details) -> dict:
    if control is not None and control.get("done"):
        return check(
            spec.attempt,
            spec.property,
            PASSED,
            spec.words,
            attribution="control",
            reason="refused under the profile; the same attempt succeeded without it",
            **details,
        )
    if spec.calls and verdicts is not None and verdicts.ready:
        answers = verdicts.ask(spec.calls)
        details["filter"] = answers
        if answers and all(answer == seen for answer in answers):
            return check(
                spec.attempt,
                spec.property,
                PASSED,
                spec.words,
                attribution="filter",
                reason=f"the installed seccomp program refuses this call with {seen}",
                **details,
            )
    return check(
        spec.attempt,
        spec.property,
        INCONCLUSIVE,
        spec.words,
        reason="refused without the profile as well: the refusal is not shown to be the profile's",
        **details,
    )


def errno_name(number: int) -> str:
    return errno.errorcode.get(number, str(number))
