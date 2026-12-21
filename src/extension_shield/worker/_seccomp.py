"""The worker's seccomp filter: which syscalls it allows, refuses or checks.

Standard library only: the trampoline loads this file by path before it starts
a worker. Nothing here installs the filter; see ``_native.install_seccomp``.

Every syscall the tables in ``_syscalls`` know belongs to exactly one group:

- ``ALLOWED``: allowed.
- ``REFUSED``: refused with EPERM.
- ``NOT_SUPPORTED``: refused with ENOTSUP. They read extended attributes, by
  path or through any descriptor, and Landlock restricts neither: an O_PATH
  descriptor can be opened on any path, and the filter cannot tell it from
  another descriptor. ENOTSUP is what a file system without extended
  attributes answers, so programs carry on as if a file had none (Python's
  shutil does).
- ``NOT_PROVIDED``: refused with ENOSYS. Their arguments are structures the
  filter cannot read, and the C library falls back to a call it can check
  (clone3 to clone, openat2 to openat).
- ``CHECKED``: allowed only when every condition on its arguments holds, and
  refused with EPERM otherwise.

A number the tables do not know, including every number above the highest one,
is refused with ENOSYS, so a syscall added to the kernel later stays refused
until it is given a group here (getxattrat and listxattrat, added in 6.13, are
two). A call made for another architecture (an i386 call through int 0x80 on
x86_64, for example) and the x32 numbers on x86_64 are refused with EPERM.

A condition reads the low 32 bits of an argument: the kernel reads no more for
these arguments (pids, flags, commands and request numbers), so bits above
them cannot change what the call does. ``PID`` stands for the worker's own pid,
which is also its process group id; the program is built for that pid.
"""

from __future__ import annotations

import hashlib
import json
import struct

EPERM = 1
ENOSYS = 38
ENOTSUP = 95  # EOPNOTSUPP: one number on Linux, with two names

RET_ALLOW = 0x7FFF0000
RET_ERRNO = 0x00050000

AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
X32_SYSCALL_BIT = 0x40000000
MAX_INSTRUCTIONS = 4096

# Classic BPF opcodes the program uses.
LD_W_ABS = 0x20
JMP_JA = 0x05
JMP_JEQ_K = 0x15
JMP_JGE_K = 0x35
ALU_AND_K = 0x54
RET_K = 0x06

# Offsets in struct seccomp_data, little-endian.
OFFSET_NR = 0
OFFSET_ARCH = 4


def offset_of_argument(index: int) -> int:
    """Where the low 32 bits of argument ``index`` sit in seccomp_data."""
    return 16 + 8 * index


# Values the checked syscalls compare against.
PID = "pid"
MINUS_PID = "-pid"
ALL_BITS = 0xFFFFFFFF
PRIO_PROCESS = 0
IOPRIO_WHO_PROCESS = 1
F_SETOWN = 8
F_SETSIG = 10
F_SETOWN_EX = 15
F_SETLEASE = 1024
FS_IOC_SETFLAGS = 0x40086602
FS_IOC32_SETFLAGS = 0x40046602
FS_IOC_FSSETXATTR = 0x401C5820
TIOCSTI = 0x5412
PR_SCHED_CORE = 62
# CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER,
# CLONE_NEWPID, CLONE_NEWNET and CLONE_PARENT.
CLONE_REFUSED_FLAGS = 0x7E028000
O_ACCMODE = 0x3
O_TRUNC = 0x200
# Open modes refused: O_ACCMODE itself (an fd with no read or write right,
# which Landlock lets through on any path), and O_TRUNC without write access.
OPEN_MODES_REFUSED = (O_ACCMODE, O_TRUNC, O_TRUNC | O_ACCMODE)

ALLOWED = frozenset("""
    access alarm arch_prctl brk capget capset chdir clock_getres clock_gettime
    clock_nanosleep close close_range copy_file_range creat dup dup2 dup3
    epoll_create epoll_create1 epoll_ctl epoll_pwait epoll_pwait2 epoll_wait
    eventfd eventfd2 execve execveat exit exit_group faccessat faccessat2
    fadvise64 fallocate fchdir fdatasync flock fork
    fstat fstatfs fsync ftruncate futex futex_requeue futex_wait futex_waitv
    futex_wake get_mempolicy getcpu getcwd getdents getdents64 getegid
    geteuid getgid getgroups getitimer getpgid getpgrp getpid getppid
    getpriority getrandom getresgid getresuid getrlimit getrusage getsid
    gettid gettimeofday getuid ioprio_get landlock_add_rule
    landlock_create_ruleset landlock_restrict_self link linkat
    lseek lsm_get_self_attr lsm_list_modules lstat
    madvise map_shadow_stack mbind membarrier memfd_create memfd_secret
    mincore mkdir mkdirat mknod mknodat mlock mlock2 mlockall mmap mprotect
    mremap msync munlock munlockall munmap nanosleep newfstatat pause
    personality pipe pipe2 pkey_alloc pkey_free pkey_mprotect poll ppoll
    pread64 preadv preadv2 pselect6 pwrite64 pwritev pwritev2 read readahead
    readlink readlinkat readv remap_file_pages rename renameat renameat2
    restart_syscall rmdir rseq rt_sigaction rt_sigpending rt_sigprocmask
    rt_sigreturn rt_sigsuspend rt_sigtimedwait sched_get_priority_max
    sched_get_priority_min sched_getaffinity sched_getattr sched_getparam
    sched_getscheduler sched_rr_get_interval sched_yield seccomp select
    sendfile set_mempolicy set_mempolicy_home_node set_robust_list
    set_tid_address setfsgid setfsuid setgid setgroups setitimer setregid
    setresgid setresuid setreuid setrlimit setuid sigaltstack signalfd
    signalfd4 splice stat statfs statx symlink symlinkat sync_file_range
    sysinfo tee time timer_create timer_delete timer_getoverrun timer_gettime
    timer_settime timerfd_create timerfd_gettime timerfd_settime times umask uname
    unlink unlinkat vfork vmsplice wait4 waitid write writev
    """.split())

REFUSED = frozenset(
    # Sockets of every family, and the calls that use one.
    """
    accept accept4 bind connect getpeername getsockname getsockopt listen
    recvfrom recvmmsg recvmsg sendmmsg sendmsg sendto setsockopt shutdown
    socket socketpair
    """.split()
    # io_uring runs operations, sockets included, without these syscalls.
    + "io_uring_enter io_uring_register io_uring_setup".split()
    # Linux AIO: no worker needs it.
    + "io_cancel io_destroy io_getevents io_pgetevents io_setup io_submit".split()
    # Another process's memory, handles, robust list or identity.
    + """
    get_robust_list kcmp pidfd_getfd pidfd_open pidfd_send_signal
    process_madvise process_mrelease process_vm_readv process_vm_writev ptrace
    """.split()
    # Leaving the worker's session or process group.
    + "setpgid setsid".split()
    # Namespaces and mounts.
    + """
    chroot fsconfig fsmount fsopen fspick listmount mount mount_setattr
    move_mount open_tree pivot_root setns statmount umount2 unshare
    """.split()
    # File metadata, which Landlock does not cover, and truncate by path.
    + """
    chmod chown fchmod fchmodat fchmodat2 fchown fchownat fremovexattr
    fsetxattr futimesat lchown lremovexattr lsetxattr removexattr setxattr
    truncate utime utimensat utimes
    """.split()
    # Opening by file handle, around the path checks.
    + "name_to_handle_at open_by_handle_at".split()
    # System V and POSIX inter-process communication.
    + """
    mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedsend mq_unlink
    msgctl msgget msgrcv msgsnd semctl semget semop semtimedop shmat shmctl
    shmdt shmget
    """.split()
    # Keyrings, shared by every process of the user.
    + "add_key keyctl request_key".split()
    # Kernel interfaces no worker needs, and watches on other files.
    + """
    bpf cachestat fanotify_init fanotify_mark get_thread_area inotify_add_watch
    inotify_init inotify_init1 inotify_rm_watch ioperm iopl lookup_dcookie
    lsm_set_self_attr modify_ldt perf_event_open set_thread_area syslog uselib
    userfaultfd
    """.split()
    # State of the whole system.
    + """
    _sysctl acct adjtimex clock_adjtime clock_settime create_module
    delete_module finit_module get_kernel_syms init_module kexec_file_load
    kexec_load query_module quotactl quotactl_fd reboot setdomainname
    sethostname settimeofday swapoff swapon sync syncfs sysfs ustat vhangup
    """.split()
    # Never implemented, or removed.
    + """
    afs_syscall epoll_ctl_old epoll_wait_old getpmsg nfsservctl putpmsg
    security tuxcall vserver
    """.split()
)

# Extended attributes are read through these, by path or by descriptor.
NOT_SUPPORTED = frozenset("fgetxattr flistxattr getxattr lgetxattr listxattr llistxattr".split())

NOT_PROVIDED = frozenset({"clone3", "openat2"})

# name -> conditions; each condition is (kind, argument, mask, values), with
# kind "in" (the masked argument is one of the values) or "not_in".
SELF = (0, PID)
CHECKED = {
    "kill": (("in", 0, ALL_BITS, (0, PID, MINUS_PID)),),
    "tkill": (("in", 0, ALL_BITS, (PID,)),),
    "tgkill": (("in", 0, ALL_BITS, (PID,)),),
    "rt_sigqueueinfo": (("in", 0, ALL_BITS, (PID,)),),
    "rt_tgsigqueueinfo": (("in", 0, ALL_BITS, (PID,)),),
    "prlimit64": (("in", 0, ALL_BITS, SELF),),
    "sched_setaffinity": (("in", 0, ALL_BITS, SELF),),
    "sched_setparam": (("in", 0, ALL_BITS, SELF),),
    "sched_setscheduler": (("in", 0, ALL_BITS, SELF),),
    "sched_setattr": (("in", 0, ALL_BITS, SELF),),
    "migrate_pages": (("in", 0, ALL_BITS, SELF),),
    "move_pages": (("in", 0, ALL_BITS, SELF),),
    "setpriority": (("in", 0, ALL_BITS, (PRIO_PROCESS,)), ("in", 1, ALL_BITS, SELF)),
    "ioprio_set": (("in", 0, ALL_BITS, (IOPRIO_WHO_PROCESS,)), ("in", 1, ALL_BITS, SELF)),
    "fcntl": (("not_in", 1, ALL_BITS, (F_SETOWN, F_SETSIG, F_SETOWN_EX, F_SETLEASE)),),
    "ioctl": (
        ("not_in", 1, ALL_BITS, (FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS, FS_IOC_FSSETXATTR, TIOCSTI)),
    ),
    "prctl": (("not_in", 0, ALL_BITS, (PR_SCHED_CORE,)),),
    "clone": (("in", 0, CLONE_REFUSED_FLAGS, (0,)),),
    "open": (("not_in", 1, O_TRUNC | O_ACCMODE, OPEN_MODES_REFUSED),),
    "openat": (("not_in", 2, O_TRUNC | O_ACCMODE, OPEN_MODES_REFUSED),),
}

GROUPS = ("allowed", "refused", "not_supported", "not_provided", "checked")


def group_of(name: str) -> str:
    """The group a syscall name belongs to; KeyError when it has none."""
    found = [
        group
        for group, members in (
            ("allowed", ALLOWED),
            ("refused", REFUSED),
            ("not_supported", NOT_SUPPORTED),
            ("not_provided", NOT_PROVIDED),
            ("checked", CHECKED),
        )
        if name in members
    ]
    if len(found) != 1:
        raise KeyError(f"{name} is in {len(found)} groups")
    return found[0]


def unclassified(table: dict) -> list:
    """Names in a table that no group, or more than one, holds."""
    problems = []
    for name in table:
        try:
            group_of(name)
        except KeyError:
            problems.append(name)
    return problems


def _value(value, pid: int) -> int:
    if value == PID:
        return pid & ALL_BITS
    if value == MINUS_PID:
        return (-pid) & ALL_BITS
    return value


def decide(arch: str, table: dict, call_arch: int, nr: int, args, pid: int) -> int:
    """What the filter returns, worked out from the groups without BPF.

    The tests compare this with the compiled program, call by call.
    """
    if call_arch != AUDIT_ARCH[arch]:
        return RET_ERRNO | EPERM
    nr &= ALL_BITS
    if arch == "x86_64" and nr >= X32_SYSCALL_BIT:
        return RET_ERRNO | EPERM
    names = {number: name for name, number in table.items()}
    name = names.get(nr)
    if name is None:
        return RET_ERRNO | ENOSYS
    group = group_of(name)
    if group == "allowed":
        return RET_ALLOW
    if group == "refused":
        return RET_ERRNO | EPERM
    if group == "not_supported":
        return RET_ERRNO | ENOTSUP
    if group == "not_provided":
        return RET_ERRNO | ENOSYS
    for kind, index, mask, values in CHECKED[name]:
        low = args[index] & ALL_BITS & mask
        wanted = {_value(value, pid) for value in values}
        if (low in wanted) != (kind == "in"):
            return RET_ERRNO | EPERM
    return RET_ALLOW


def _ranges(arch: str, table: dict):
    """(first, last, action) covering every 32-bit number, in order."""
    actions = {}
    for name, number in table.items():
        group = group_of(name)
        if group == "allowed":
            actions[number] = ("ret", RET_ALLOW)
        elif group == "refused":
            actions[number] = ("ret", RET_ERRNO | EPERM)
        elif group == "not_supported":
            actions[number] = ("ret", RET_ERRNO | ENOTSUP)
        elif group == "not_provided":
            actions[number] = ("ret", RET_ERRNO | ENOSYS)
        else:
            actions[number] = ("check", name)
    unknown = ("ret", RET_ERRNO | ENOSYS)
    ranges = []
    for number in range(0, max(actions) + 1):
        action = actions.get(number, unknown)
        if ranges and ranges[-1][2] == action and action[0] == "ret":
            ranges[-1][1] = number
        else:
            ranges.append([number, number, action])
    top = max(actions) + 1
    if arch == "x86_64":
        tail = [
            [top, X32_SYSCALL_BIT - 1, unknown],
            [X32_SYSCALL_BIT, ALL_BITS, ("ret", RET_ERRNO | EPERM)],
        ]
    else:
        tail = [[top, ALL_BITS, unknown]]
    for first, last, action in tail:
        if ranges[-1][2] == action and action[0] == "ret":
            ranges[-1][1] = last
        else:
            ranges.append([first, last, action])
    return [tuple(item) for item in ranges]


def _tree(ranges):
    """Binary search over the ranges. Leaves return, or jump to a check."""
    if len(ranges) == 1:
        kind, value = ranges[0][2]
        if kind == "ret":
            return [(RET_K, 0, 0, value)]
        return [("to_check", value)]
    middle = len(ranges) // 2
    left = _tree(ranges[:middle])
    right = _tree(ranges[middle:])
    # A >= first number of the right half: run the jump to it. Otherwise skip
    # the jump and fall into the left half. Neither half falls through.
    return [(JMP_JGE_K, 0, 1, ranges[middle][0]), (JMP_JA, 0, 0, len(left))] + left + right


def _check_block(conditions, pid: int):
    """Instructions for one checked syscall, ending in allow, then refuse."""
    code = []
    for kind, index, mask, values in conditions:
        wanted = []
        for value in values:
            number = _value(value, pid) & mask
            if number not in wanted:
                wanted.append(number)
        code.append((LD_W_ABS, 0, 0, offset_of_argument(index)))
        if mask != ALL_BITS:
            code.append((ALU_AND_K, 0, 0, mask))
        for position, number in enumerate(wanted):
            last = position == len(wanted) - 1
            if kind == "in":
                # Match: go on to the next condition. No match on the last
                # value: refuse.
                code.append(("jeq", number, "next", "deny" if last else 0))
            else:
                code.append(("jeq", number, "deny", 0))
        code.append(("next",))
    code.append((RET_K, 0, 0, RET_ALLOW))
    code.append(("deny",))
    code.append((RET_K, 0, 0, RET_ERRNO | EPERM))
    # Resolve the labels: each "next" marks where its condition ends.
    resolved = []
    labels = []
    for item in code:
        if item[0] in ("next", "deny"):
            labels.append((item[0], len(resolved)))
        else:
            resolved.append(item)
    out = []
    for position, item in enumerate(resolved):
        if item[0] != "jeq":
            out.append(item)
            continue
        _, number, on_true, on_false = item

        def target(label, here=position):
            if label == 0:
                return 0
            if label == "deny":
                place = next(at for name, at in labels if name == "deny")
            else:
                place = next(at for name, at in labels if name == "next" and at > here)
            offset = place - here - 1
            if not 0 <= offset <= 255:
                raise ValueError("check block too long")
            return offset

        out.append((JMP_JEQ_K, target(on_true), target(on_false), number))
    return out


def program(arch: str, table: dict, pid: int) -> list:
    """The filter for one architecture and one worker pid, as instructions."""
    if arch not in AUDIT_ARCH:
        raise ValueError(f"no filter for {arch}")
    if pid <= 0:
        raise ValueError("the worker's pid must be positive")
    problems = unclassified(table)
    if problems:
        raise ValueError(f"syscalls without a group: {problems}")
    head = [
        (LD_W_ABS, 0, 0, OFFSET_ARCH),
        (JMP_JEQ_K, 1, 0, AUDIT_ARCH[arch]),
        (RET_K, 0, 0, RET_ERRNO | EPERM),
        (LD_W_ABS, 0, 0, OFFSET_NR),
    ]
    tree = _tree(_ranges(arch, table))
    checks = sorted({item[1] for item in tree if item[0] == "to_check"})
    blocks = {name: _check_block(CHECKED[name], pid) for name in checks}
    start = len(head) + len(tree)
    starts = {}
    for name in checks:
        starts[name] = start
        start += len(blocks[name])
    out = list(head)
    for item in tree:
        if item[0] == "to_check":
            here = len(out)
            out.append((JMP_JA, 0, 0, starts[item[1]] - here - 1))
        else:
            out.append(item)
    for name in checks:
        out.extend(blocks[name])
    if len(out) > MAX_INSTRUCTIONS:
        raise ValueError(f"the filter has {len(out)} instructions")
    return out


def encode(instructions) -> bytes:
    """struct sock_filter[] in the running machine's byte order."""
    return b"".join(struct.pack("=HBBI", code, jt, jf, k) for code, jt, jf, k in instructions)


def program_digest(instructions) -> str:
    """sha256 of the encoded program: what the trampoline installed."""
    return hashlib.sha256(encode(instructions)).hexdigest()


def seccomp_data(call_arch: int, nr: int, args=()) -> bytes:
    """struct seccomp_data for one call (little-endian, as on x86_64 and aarch64)."""
    values = [int(value) & 0xFFFFFFFFFFFFFFFF for value in args] + [0] * (6 - len(args))
    return struct.pack("<IIQ6Q", nr & ALL_BITS, call_arch & ALL_BITS, 0, *values)


def run(instructions, data: bytes) -> int:
    """Run the program over seccomp_data the way the kernel does; its return value.

    Only the opcodes ``program`` emits are known; any other one is an error, as
    are a load outside the data and a jump past the end.
    """
    accumulator = 0
    position = 0
    while True:
        if not 0 <= position < len(instructions):
            raise ValueError("the program ran off its end")
        code, jump_true, jump_false, constant = instructions[position]
        if code == LD_W_ABS:
            if constant % 4 or constant + 4 > len(data):
                raise ValueError("a load outside seccomp_data")
            accumulator = struct.unpack_from("<I", data, constant)[0]
            position += 1
        elif code == ALU_AND_K:
            accumulator &= constant
            position += 1
        elif code == JMP_JA:
            position += 1 + constant
        elif code == JMP_JEQ_K:
            position += 1 + (jump_true if accumulator == constant else jump_false)
        elif code == JMP_JGE_K:
            position += 1 + (jump_true if accumulator >= constant else jump_false)
        elif code == RET_K:
            return constant
        else:
            raise ValueError(f"unknown opcode {code:#x}")


def verdict(instructions, call_arch: int, nr: int, args=()) -> str:
    """ "allow", or the errno name the program returns for one call."""
    value = run(instructions, seccomp_data(call_arch, nr, args))
    if value == RET_ALLOW:
        return "allow"
    if value & 0xFFFF0000 == RET_ERRNO:
        return {EPERM: "EPERM", ENOSYS: "ENOSYS", ENOTSUP: "ENOTSUP"}.get(
            value & 0xFFFF, str(value & 0xFFFF)
        )
    return hex(value)


def describe(arch: str, table: dict) -> dict:
    """The policy for one architecture by syscall name and number."""
    groups = {group: [] for group in GROUPS}
    for name, number in sorted(table.items(), key=lambda item: item[1]):
        groups[group_of(name)].append([name, number])
    checks = {
        name: [[kind, index, mask, list(values)] for kind, index, mask, values in conditions]
        for name, conditions in sorted(CHECKED.items())
        if name in table
    }
    return {
        "arch": arch,
        "audit_arch": AUDIT_ARCH[arch],
        "refusals": {"refused": "EPERM", "not_supported": "ENOTSUP", "not_provided": "ENOSYS"},
        "unknown_numbers": "ENOSYS",
        "foreign_architecture": "EPERM",
        "x32": "EPERM" if arch == "x86_64" else None,
        "groups": groups,
        "checks": checks,
    }


def policy_digest(tables: dict) -> str:
    """A digest of the policy for every architecture, independent of the pid."""
    text = json.dumps(
        {arch: describe(arch, table) for arch, table in sorted(tables.items())}, sort_keys=True
    )
    return hashlib.sha256(text.encode()).hexdigest()
