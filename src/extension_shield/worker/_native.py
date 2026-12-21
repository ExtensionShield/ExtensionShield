"""Operating-system calls the worker needs, through ctypes. Standard library only.

The trampoline, the self-test's probe and the launcher use this file. The
trampoline and the probe load it by path (``python -I -S`` puts no package on
sys.path), so it imports nothing from the package.

Linux: no_new_privs, the seccomp filter, Landlock, the process tables in /proc,
and exit checks that do not reap. macOS: the same process questions through
libproc and sysctl, and nothing that restricts a process.
"""

from __future__ import annotations

import ctypes
import os
import platform
import select
import stat
import struct
import sys

LINUX = sys.platform.startswith("linux")
MACOS = sys.platform == "darwin"

# prctl options (include/uapi/linux/prctl.h) and seccomp.
PR_GET_DUMPABLE = 3
PR_GET_SECCOMP = 21
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
PR_SET_PTRACER = 0x59616D61
PR_SET_PTRACER_ANY = (1 << 64) - 1
SECCOMP_MODE_FILTER = 2

# Landlock (include/uapi/linux/landlock.h). Numbers are the same on x86_64
# and aarch64.
SYS_CLOSE_RANGE = 436
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_FS = {
    "execute": 1 << 0,
    "write_file": 1 << 1,
    "read_file": 1 << 2,
    "read_dir": 1 << 3,
    "remove_dir": 1 << 4,
    "remove_file": 1 << 5,
    "make_char": 1 << 6,
    "make_dir": 1 << 7,
    "make_reg": 1 << 8,
    "make_sock": 1 << 9,
    "make_fifo": 1 << 10,
    "make_block": 1 << 11,
    "make_sym": 1 << 12,
    "refer": 1 << 13,
    "truncate": 1 << 14,
    "ioctl_dev": 1 << 15,
}
# The ABI that introduced each right after the first.
LANDLOCK_FS_ABI = {"refer": 2, "truncate": 3, "ioctl_dev": 5}
LANDLOCK_NET = {"bind_tcp": 1 << 0, "connect_tcp": 1 << 1}
LANDLOCK_SCOPE = {"abstract_unix_socket": 1 << 0, "signal": 1 << 1}
# Rights a rule on a file (not a folder) may hold.
LANDLOCK_FILE_RIGHTS = ("execute", "write_file", "read_file", "truncate", "ioctl_dev")
# The newest ABI whose rights this file knows. A newer kernel may add rights
# that are then not handled; the report says which ABI the kernel has. ABI 7
# adds logging flags and ABI 8 a flag that applies the restriction to every
# thread; neither adds an access right, and the trampoline restricts itself
# while it runs one thread.
LANDLOCK_KNOWN_ABI = 8

PROC_PGRP_ONLY = 2
PROC_UID_ONLY = 4
PROC_RUID_ONLY = 5
PROC_PIDTBSDINFO = 3
PROC_BSDINFO_SIZE = 136
CTL_KERN = 1
KERN_PROCARGS2 = 49
MACOS_ARGMAX = 1 << 20

_LIBC = None
_LIBPROC = None


def libc():
    global _LIBC  # pylint: disable=global-statement  # loaded once, on first use
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
    return _LIBC


def _libproc():
    global _LIBPROC  # pylint: disable=global-statement  # loaded once, on first use
    if _LIBPROC is None:
        _LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    return _LIBPROC


def machine() -> str:
    """x86_64 or aarch64 (or what the platform calls anything else)."""
    name = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(name, name)


def _arg(value):
    pointer = ctypes._Pointer  # pylint: disable=protected-access  # the base of every pointer type
    if value is None or isinstance(value, (ctypes.Array, pointer, ctypes.c_void_p)):
        return value
    if isinstance(value, int):
        return ctypes.c_long(value)
    return value


def syscall(number: int, *args) -> tuple:
    """A raw Linux syscall: (result, errno), errno 0 when it succeeded."""
    function = libc().syscall
    function.restype = ctypes.c_long
    ctypes.set_errno(0)
    result = function(ctypes.c_long(number), *[_arg(value) for value in args])
    return result, (ctypes.get_errno() if result == -1 else 0)


def close_from(first: int) -> None:
    """Close every descriptor from ``first`` up, with close_range(2).

    os.closerange does this only in a Python built with close_range. Others,
    uv's among them, close each number in turn, which takes minutes.
    """
    result, error = syscall(SYS_CLOSE_RANGE, first, 0xFFFFFFFF, 0)
    if result != 0:
        raise OSError(error, "close_range")


def prctl(option: int, arg2: int = 0, arg3: int = 0, arg4: int = 0, arg5: int = 0) -> tuple:
    function = libc().prctl
    function.restype = ctypes.c_int
    function.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    ctypes.set_errno(0)
    result = function(option, arg2, arg3, arg4, arg5)
    return result, (ctypes.get_errno() if result == -1 else 0)


def set_no_new_privs() -> None:
    result, error = prctl(PR_SET_NO_NEW_PRIVS, 1)
    if result != 0:
        raise OSError(error, "prctl(PR_SET_NO_NEW_PRIVS)")


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def install_seccomp(encoded: bytes) -> None:
    """Install a filter for this thread and every process it starts."""
    count = len(encoded) // 8
    if count * 8 != len(encoded) or not 0 < count <= 4096:
        raise ValueError("not a seccomp program")
    instructions = (_SockFilter * count).from_buffer_copy(encoded)
    fprog = _SockFprog(count, ctypes.cast(instructions, ctypes.POINTER(_SockFilter)))
    result, error = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fprog))
    if result != 0:
        raise OSError(error, "prctl(PR_SET_SECCOMP)")


def landlock_abi() -> int:
    """The kernel's Landlock ABI version; 0 when Landlock is unavailable."""
    if not LINUX:
        return 0
    result, _ = syscall(SYS_LANDLOCK_CREATE_RULESET, None, 0, LANDLOCK_CREATE_RULESET_VERSION)
    return result if result > 0 else 0


def landlock_rights(abi: int) -> int:
    """Every filesystem right this file knows that the ABI handles."""
    mask = 0
    for name, bit in LANDLOCK_FS.items():
        if abi >= LANDLOCK_FS_ABI.get(name, 1):
            mask |= bit
    return mask


def rights_mask(names) -> int:
    mask = 0
    for name in names:
        mask |= LANDLOCK_FS[name]
    return mask


def rights_names(mask: int, table=None) -> list:
    table = table or LANDLOCK_FS
    return [name for name, bit in table.items() if mask & bit]


def landlock_restrict(rules, abi: int) -> dict:
    """Restrict this process to the rules: (role, path, right names) each.

    Handles every filesystem right the ABI has, TCP bind and connect from ABI 4
    (with no rule, so both are refused), and from ABI 6 scopes signals and
    abstract unix sockets to the new domain. no_new_privs must already be set.
    """
    handled_fs = landlock_rights(abi)
    handled_net = (LANDLOCK_NET["bind_tcp"] | LANDLOCK_NET["connect_tcp"]) if abi >= 4 else 0
    scoped = (LANDLOCK_SCOPE["abstract_unix_socket"] | LANDLOCK_SCOPE["signal"]) if abi >= 6 else 0
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    attr = ctypes.create_string_buffer(
        struct.pack("=QQQ", handled_fs, handled_net, scoped)[:size], size
    )
    ruleset, error = syscall(SYS_LANDLOCK_CREATE_RULESET, attr, size, 0)
    if ruleset < 0:
        raise OSError(error, "landlock_create_ruleset")
    applied = []
    try:
        for role, path, names in rules:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)  # pylint: disable=no-member  # Linux only
            try:
                is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
                mask = rights_mask(names) & handled_fs
                if not is_dir:
                    mask &= rights_mask(LANDLOCK_FILE_RIGHTS)
                if not mask:
                    continue
                beneath = ctypes.create_string_buffer(struct.pack("=Qi", mask, fd), 12)
                result, error = syscall(
                    SYS_LANDLOCK_ADD_RULE, ruleset, LANDLOCK_RULE_PATH_BENEATH, beneath, 0
                )
                if result != 0:
                    raise OSError(error, f"landlock_add_rule ({role})")
                applied.append(
                    {
                        "role": role,
                        "kind": "folder" if is_dir else "file",
                        "rights": rights_names(mask),
                    }
                )
            finally:
                os.close(fd)
        result, error = syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0)
        if result != 0:
            raise OSError(error, "landlock_restrict_self")
    finally:
        os.close(ruleset)
    return {
        "abi": abi,
        "abi_known": min(abi, LANDLOCK_KNOWN_ABI),
        "handled_fs": rights_names(handled_fs),
        "handled_net": rights_names(handled_net, LANDLOCK_NET),
        "scoped": rights_names(scoped, LANDLOCK_SCOPE),
        "rules": applied,
    }


def read_all(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def status_fields(text: str) -> dict:
    """/proc/<pid>/status as a dict of field to value text."""
    fields = {}
    for line in text.splitlines():
        name, _, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return fields


def raise_oom_score() -> bool:
    """Ask the OOM killer to pick this process (and its children) first."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
        return True
    except OSError:
        return False


# --- Processes --------------------------------------------------------------


def _linux_stat(pid: int):
    """(state, ppid, pgrp) of a process, or None when it is gone."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    fields = data[data.rfind(b")") + 2 :].split()
    return fields[0].decode(), int(fields[1]), int(fields[2])


def _linux_pids():
    for name in os.listdir("/proc"):
        if name.isdigit():
            yield int(name)


def _macos_pids(kind: int, value: int) -> list:
    size = 4096
    while True:
        buffer = (ctypes.c_int * size)()
        used = _libproc().proc_listpids(kind, ctypes.c_uint32(value), buffer, ctypes.sizeof(buffer))
        if used < 0:
            raise OSError(ctypes.get_errno(), "proc_listpids")
        count = used // ctypes.sizeof(ctypes.c_int)
        if count < size:
            return [pid for pid in buffer[:count] if pid > 0]
        size *= 2


def _macos_bsdinfo(pid: int):
    """(status, ppid) for a live process; None for a zombie or a gone one."""
    buffer = ctypes.create_string_buffer(PROC_BSDINFO_SIZE)
    used = _libproc().proc_pidinfo(
        pid, PROC_PIDTBSDINFO, ctypes.c_uint64(0), buffer, PROC_BSDINFO_SIZE
    )
    if used != PROC_BSDINFO_SIZE:
        return None
    _, status, _, _, ppid = struct.unpack_from("=5I", buffer.raw, 0)
    return status, ppid


def group_members(pgid: int) -> list:
    """(pid, state) of every process in a process group; state "Z" is a zombie."""
    members = []
    if LINUX:
        for pid in _linux_pids():
            found = _linux_stat(pid)
            if found and found[2] == pgid:
                members.append((pid, found[0]))
    elif MACOS:
        for pid in _macos_pids(PROC_PGRP_ONLY, pgid):
            members.append((pid, "R" if _macos_bsdinfo(pid) else "Z"))
    return members


def parent_of(pid: int):
    if LINUX:
        found = _linux_stat(pid)
        return found[1] if found else None
    if MACOS:
        found = _macos_bsdinfo(pid)
        return found[1] if found else None
    return None


def user_task_count() -> int:
    """Tasks of this real uid: threads on Linux, processes on macOS.

    That is what RLIMIT_NPROC counts against. On Linux the count covers only
    the processes this pid namespace shows.
    """
    uid = os.getuid()
    if MACOS:
        return len(_macos_pids(PROC_RUID_ONLY, uid))
    total = 0
    for pid in _linux_pids():
        try:
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
                fields = status_fields(handle.read())
        except OSError:
            continue
        if int(fields.get("Uid", "-1").split()[0]) == uid:
            total += int(fields.get("Threads", "1"))
    return total


def _environment_of(pid: int):
    if LINUX:
        try:
            with open(f"/proc/{pid}/environ", "rb") as handle:
                return handle.read().split(b"\0")
        except OSError:
            return None
    if MACOS:
        mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, pid)
        size = ctypes.c_size_t(MACOS_ARGMAX)
        buffer = ctypes.create_string_buffer(MACOS_ARGMAX)
        if libc().sysctl(mib, 3, buffer, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
            return None
        return buffer.raw[: size.value].split(b"\0")
    return None


def marked_processes(entry: bytes) -> list:
    """(pid, state) of this user's processes whose environment holds ``entry``.

    ``entry`` is one whole NAME=value item, so it matches no other text.
    """
    if LINUX:
        candidates = list(_linux_pids())
    elif MACOS:
        candidates = _macos_pids(PROC_UID_ONLY, os.getuid())
    else:
        return []
    found = []
    for pid in candidates:
        if pid == os.getpid():
            continue
        items = _environment_of(pid)
        if items and entry in items:
            if LINUX:
                state = (_linux_stat(pid) or ("?",))[0]
            else:
                state = "R" if _macos_bsdinfo(pid) else "Z"
            found.append((pid, state))
    return found


class _Siginfo(ctypes.Structure):
    # The macOS layout: si_signo, si_errno, si_code, si_pid, si_uid, si_status.
    _fields_ = [
        ("si_signo", ctypes.c_int),
        ("si_errno", ctypes.c_int),
        ("si_code", ctypes.c_int),
        ("si_pid", ctypes.c_int),
        ("si_uid", ctypes.c_uint),
        ("si_status", ctypes.c_int),
        ("rest", ctypes.c_byte * 104),
    ]


def ended_without_reaping(pid: int):
    """(si_code, si_status) once a child has ended, or None; never reaps it.

    si_code is os.CLD_EXITED (status is the exit code), or os.CLD_KILLED or
    os.CLD_DUMPED (status is the signal).
    """
    flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
    if hasattr(os, "waitid"):
        found = os.waitid(os.P_PID, pid, flags)
        if found is None or found.si_pid == 0:
            return None
        return found.si_code, found.si_status
    info = _Siginfo()
    if (
        libc().waitid(
            ctypes.c_int(os.P_PID), ctypes.c_uint(pid), ctypes.byref(info), ctypes.c_int(flags)
        )
        != 0
    ):
        raise OSError(ctypes.get_errno(), "waitid")
    if info.si_pid == 0:
        return None
    return info.si_code, info.si_status


class ExitWatch:
    """A file descriptor that becomes readable when a child ends.

    A pidfd on Linux, a kqueue on macOS. ``fileno`` is None when neither is
    available; the launcher then checks the child on a short timer instead.
    """

    def __init__(self, pid: int):
        self._fd = None
        self._queue = None
        if LINUX and hasattr(os, "pidfd_open"):
            try:
                self._fd = os.pidfd_open(pid)  # pylint: disable=no-member  # Linux only
            except OSError:
                self._fd = None
        elif MACOS:
            try:
                queue = select.kqueue()
                event = select.kevent(
                    pid,
                    filter=select.KQ_FILTER_PROC,
                    flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                    fflags=select.KQ_NOTE_EXIT,
                )
                queue.control([event], 0)
                self._queue = queue
            except OSError:
                self._queue = None

    def fileno(self):
        if self._fd is not None:
            return self._fd
        if self._queue is not None:
            return self._queue.fileno()
        return None

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._queue is not None:
            self._queue.close()
            self._queue = None


# --- libseccomp's tables, where the library is installed ----------------------


def libseccomp_numbers(arch_token: int, names) -> tuple:
    """(version, {name: number}) from the system's libseccomp, or (None, {}).

    Names libseccomp does not know, or knows only as a pseudo-syscall on this
    architecture (a negative number), are left out.
    """
    from ctypes import util  # pylint: disable=import-outside-toplevel

    found = util.find_library("seccomp")
    if not found:
        return None, {}
    try:
        library = ctypes.CDLL(found)
    except OSError:
        return None, {}

    class Version(ctypes.Structure):
        _fields_ = [("major", ctypes.c_uint), ("minor", ctypes.c_uint), ("micro", ctypes.c_uint)]

    library.seccomp_version.restype = ctypes.POINTER(Version)
    version = library.seccomp_version().contents
    resolve = library.seccomp_syscall_resolve_name_arch
    resolve.restype = ctypes.c_int
    resolve.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    numbers = {}
    for name in names:
        number = resolve(arch_token, name.encode())
        if number >= 0:
            numbers[name] = number
    return f"{version.major}.{version.minor}.{version.micro}", numbers
