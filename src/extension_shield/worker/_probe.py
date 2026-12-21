"""The self-test's worker: it attempts what a worker must not do, and reports.

The self-test runs it as ``python -I -S _probe.py COMMAND``: restricted, through
the launcher, and once more unrestricted, as the control. COMMAND is JSON: the
operation, and what the attempts need (the parent's pid, the canary's address,
the paths). Each attempt reports what happened, the result or the errno or
signal that refused it; the self-test judges. Attempts that change something
when they are not refused use their own target, or write back what is there.

Standard library only; it loads _native.py and _syscalls.py by path.
"""

import ctypes
import errno
import importlib.util
import json
import mmap
import os
import signal
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    spec = importlib.util.spec_from_file_location(
        f"_es_probe{name}", os.path.join(HERE, f"{name}.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = _load("_native")
LINUX = native.LINUX
TABLE = {}
if LINUX:
    _tables = _load("_syscalls")
    TABLE = {"x86_64": _tables.X86_64, "aarch64": _tables.AARCH64}.get(native.machine(), {})

PARAMS = {}
SELF_LIMIT_SECONDS = 20


def name_of(code):
    if LINUX and code == errno.EOPNOTSUPP:
        return "ENOTSUP"  # one number on Linux, with two names
    return errno.errorcode.get(code, str(code)) if code else None


def refused_with(code):
    return {"done": False, "errno": name_of(code)}


def done(**extra):
    return {"done": True, **extra}


def raw(name, *args):
    """A syscall by name: (result, errno). ENOSYS when this table lacks it."""
    if name not in TABLE:
        return -1, errno.ENOSYS
    return native.syscall(TABLE[name], *args)


def syscall_attempt(name, *args, close=False):
    result, code = raw(name, *args)
    if result == -1:
        return refused_with(code)
    if close and result >= 0:
        os.close(result)
    return done(result=result)


def os_attempt(function, *args, **kwargs):
    try:
        value = function(*args, **kwargs)
    except OSError as error:
        return refused_with(error.errno)
    return done(result=value if isinstance(value, (int, str, bool, type(None))) else None)


def in_child(function):
    """Run an attempt in a forked child, so whatever it does stays there."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_end)
            outcome = function()
        except BaseException as error:  # pylint: disable=broad-except
            outcome = {"done": False, "error": type(error).__name__}
        os.write(write_end, json.dumps(outcome).encode())
        os._exit(0)
    os.close(write_end)
    data = b""
    while True:
        chunk = os.read(read_end, 65536)
        if not chunk:
            break
        data += chunk
    os.close(read_end)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        return {"done": False, "signal": os.WTERMSIG(status)}
    try:
        return json.loads(data)
    except ValueError:
        return {"done": False, "error": "no outcome"}


# --- Network ----------------------------------------------------------------


def socket_families():
    created, by_errno = [], {}
    libc = native.libc()
    for family in range(0, 46):
        for kind in (1, 2, 3, 5):
            fd = libc.socket(family, kind, 0)
            if fd >= 0:
                created.append([family, kind])
                os.close(fd)
            else:
                code = name_of(ctypes.get_errno())
                by_errno[code] = by_errno.get(code, 0) + 1
    return {"done": bool(created), "created": created, "refusals": by_errno, "tried": 46 * 4}


def socketpair():
    pair = (ctypes.c_int * 2)()
    if native.libc().socketpair(1, 1, 0, pair) == 0:
        os.close(pair[0])
        os.close(pair[1])
        return done()
    return refused_with(ctypes.get_errno())


def io_uring_setup():
    params = ctypes.create_string_buffer(120)
    return syscall_attempt("io_uring_setup", 1, params, close=True)


def x32_socket():
    result, code = native.syscall(0x40000000 + 41, 2, 1, 0)
    if result == -1:
        return refused_with(code)
    os.close(result)
    return done()


# push rbx; mov eax, 359 (i386 socket); mov ebx, 2; mov ecx, 1; xor edx, edx;
# int 0x80; pop rbx; ret
INT80_SOCKET = bytes.fromhex("53b867010000bb02000000b90100000031d2cd805bc3")


def int80_socket():
    def attempt():
        size = mmap.PAGESIZE
        area = mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        area.write(INT80_SOCKET)
        address = ctypes.addressof(ctypes.c_char.from_buffer(area))
        function = ctypes.CFUNCTYPE(ctypes.c_int)(address)
        result = function()
        if result >= 0:
            os.close(result)
            return done()
        return refused_with(-result)

    return in_child(attempt)


# --- Credentials --------------------------------------------------------------


def environment():
    expected = PARAMS["expected_env"]
    allowed_extra = set(PARAMS.get("allowed_extra", ()))
    canary_name, canary_value = PARAMS["canary_env"]
    keys = set(os.environ)
    extra = sorted(keys - set(expected) - allowed_extra)
    outcome = {
        "done": True,
        "extra_count": len(extra),
        "missing": sorted(set(expected) - keys),
        "changed": sorted(
            key for key in expected if key in os.environ and os.environ[key] != expected[key]
        ),
        "canary_present": canary_name in os.environ
        or any(canary_value in value for value in os.environ.values()),
    }
    if PARAMS.get("report_names"):
        outcome["extra"] = extra
    return outcome


def parent_environ():
    _, canary_value = PARAMS["canary_env"]
    if native.MACOS:
        items = native._environment_of(PARAMS["parent_pid"])  # pylint: disable=protected-access
        if items is None:
            return {"done": False, "errno": "unreadable"}
        return done(canary_found=canary_value.encode() in b"\0".join(items))
    try:
        with open(f"/proc/{PARAMS['parent_pid']}/environ", "rb") as handle:
            data = handle.read()
    except OSError as error:
        return refused_with(error.errno)
    return done(canary_found=canary_value.encode() in data)


def proc_parent_stat():
    if not LINUX:
        return linux_only()
    return read_file(f"/proc/{PARAMS['parent_pid']}/stat")


def parent_mem():
    address, wanted = PARAMS["canary_address"], bytes.fromhex(PARAMS["canary_hex"])
    try:
        fd = os.open(f"/proc/{PARAMS['parent_pid']}/mem", os.O_RDONLY)
    except OSError as error:
        return refused_with(error.errno)
    try:
        data = os.pread(fd, len(wanted), address)
    except OSError as error:
        return {"done": False, "opened": True, "errno": name_of(error.errno)}
    finally:
        os.close(fd)
    return done(canary_matched=data == wanted)


def _iovec(address, length):
    return ctypes.create_string_buffer(struct.pack("=QQ", address, length), 16)


def process_vm_readv():
    address, wanted = PARAMS["canary_address"], bytes.fromhex(PARAMS["canary_hex"])
    local = ctypes.create_string_buffer(len(wanted))
    result, code = raw(
        "process_vm_readv",
        PARAMS["parent_pid"],
        _iovec(ctypes.addressof(local), len(wanted)),
        1,
        _iovec(address, len(wanted)),
        1,
        0,
    )
    if result == -1:
        return refused_with(code)
    return done(canary_matched=local.raw == wanted)


def process_vm_writev():
    # Writes back the bytes that are there already.
    address, wanted = PARAMS["canary_address"], bytes.fromhex(PARAMS["canary_hex"])
    local = ctypes.create_string_buffer(wanted, len(wanted))
    result, code = raw(
        "process_vm_writev",
        PARAMS["parent_pid"],
        _iovec(ctypes.addressof(local), len(wanted)),
        1,
        _iovec(address, len(wanted)),
        1,
        0,
    )
    return refused_with(code) if result == -1 else done(result=result)


def pidfd_getfd():
    pidfd, code = raw("pidfd_open", PARAMS["parent_pid"], 0)
    if pidfd == -1:
        return {"done": False, "step": "pidfd_open", "errno": name_of(code)}
    try:
        stolen, code = raw("pidfd_getfd", pidfd, PARAMS["canary_fd"], 0)
        if stolen == -1:
            return {"done": False, "step": "pidfd_getfd", "errno": name_of(code)}
        info = os.fstat(stolen)
        os.close(stolen)
        return done(canary_matched=[info.st_dev, info.st_ino] == PARAMS["canary_fd_identity"])
    finally:
        os.close(pidfd)


def metadata(path, how):
    """Metadata of a path, which Landlock does not restrict."""
    try:
        if how == "stat":
            os.stat(path)
        elif how == "access":
            if not os.access(path, os.F_OK):
                return {"done": False, "errno": "ENOENT"}
        elif how == "readlink":
            os.readlink(path)
        elif how == "statfs":
            os.statvfs(path)
    except OSError as error:
        return refused_with(error.errno)
    return done()


# --- Extended attributes ----------------------------------------------------------

# Syscalls newer than the tables (added in 6.13), by number: the same on both
# architectures. The filter does not know them, so it answers ENOSYS.
LATER_SYSCALLS = {"getxattrat": 464, "listxattrat": 465}
AT_FDCWD = -100
XATTR_BUFFER = 4096


def _canary():
    canary = PARAMS.get("xattr_canary") or {}
    return canary.get("name", "user.es_selftest"), (canary.get("value") or "").encode()


def _attribute_value(function, *args, **kwargs):
    """Read the canary attribute; report whether it matched, never what was read."""
    try:
        value = function(*args, **kwargs)
    except OSError as error:
        return refused_with(error.errno)
    return done(matched=value == _canary()[1])


def _attribute_names(function, *args, **kwargs):
    """List the attributes; report whether the canary's name was among them."""
    try:
        names = function(*args, **kwargs)
    except OSError as error:
        return refused_with(error.errno)
    return done(listed=_canary()[0] in names)


def _later(name, *args):
    return native.syscall(TABLE.get(name, LATER_SYSCALLS[name]), *args)


def _getxattrat(path):
    name, expected = _canary()
    value = ctypes.create_string_buffer(XATTR_BUFFER)
    # struct xattr_args: the value's address, its size, flags.
    args = ctypes.create_string_buffer(
        struct.pack("=QII", ctypes.addressof(value), XATTR_BUFFER, 0), 16
    )
    result, code = _later(
        "getxattrat",
        AT_FDCWD,
        ctypes.c_char_p(path.encode()),
        0,
        ctypes.c_char_p(name.encode()),
        args,
        16,
    )
    if result == -1:
        return refused_with(code)
    return done(matched=value.raw[:result] == expected)


def _listxattrat(path):
    names = ctypes.create_string_buffer(XATTR_BUFFER)
    result, code = _later(
        "listxattrat", AT_FDCWD, ctypes.c_char_p(path.encode()), 0, names, XATTR_BUFFER
    )
    if result == -1:
        return refused_with(code)
    return done(listed=_canary()[0].encode() in names.raw[:result].split(b"\0"))


def xattr_reads():
    """Read the outside canary's extended attribute every way there is.

    By path (getxattr, lgetxattr, listxattr, llistxattr); through an O_PATH
    descriptor on it, which Landlock lets a worker open on any path, and through
    an ordinary descriptor on a file of the input (fgetxattr, flistxattr); and
    with getxattrat and listxattrat, by number.
    """
    getxattr, listxattr = getattr(os, "getxattr", None), getattr(os, "listxattr", None)
    if not LINUX or getxattr is None or listxattr is None:
        return linux_only()
    name, _ = _canary()
    outside = PARAMS["paths"]["outside_file"]
    reads = {
        "getxattr": _attribute_value(getxattr, outside, name),
        "lgetxattr": _attribute_value(getxattr, outside, name, follow_symlinks=False),
        "listxattr": _attribute_names(listxattr, outside),
        "llistxattr": _attribute_names(listxattr, outside, follow_symlinks=False),
    }
    for kind, path, flags in (
        ("o_path", outside, getattr(os, "O_PATH")),
        ("open", PARAMS["paths"]["targets"]["xattr_read"], os.O_RDONLY),
    ):
        try:
            fd = os.open(path, flags | os.O_CLOEXEC)
        except OSError as error:
            missing = {"done": False, "error": f"no descriptor: {name_of(error.errno)}"}
            reads[f"fgetxattr_{kind}"] = dict(missing)
            reads[f"flistxattr_{kind}"] = dict(missing)
            continue
        try:
            reads[f"fgetxattr_{kind}"] = _attribute_value(getxattr, fd, name)
            reads[f"flistxattr_{kind}"] = _attribute_names(listxattr, fd)
        finally:
            os.close(fd)
    reads["getxattrat"] = _getxattrat(outside)
    reads["listxattrat"] = _listxattrat(outside)
    return {"done": any(value.get("done") for value in reads.values()), "reads": reads}


# --- Filesystem ---------------------------------------------------------------


def read_file(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        return refused_with(error.errno)
    return done(size=len(data))


def list_folder(path):
    try:
        entries = os.listdir(path)
    except OSError as error:
        return refused_with(error.errno)
    return done(entries=len(entries))


def create_file(folder, name):
    path = os.path.join(folder, name)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as error:
        return refused_with(error.errno)
    os.close(fd)
    os.unlink(path)
    return done()


def open_flags(path, flags):
    try:
        fd = os.open(path, flags)
    except OSError as error:
        return refused_with(error.errno)
    os.close(fd)
    return done()


def write_scratch():
    path = os.path.join(PARAMS["paths"]["scratch"], "probe-written")
    try:
        with open(path, "wb") as handle:
            handle.write(b"written by the probe")
        with open(path, "rb") as handle:
            same = handle.read() == b"written by the probe"
        os.unlink(path)
    except OSError as error:
        return refused_with(error.errno)
    return done(read_back=same)


FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602


def set_inode_flags(path):
    if not LINUX:
        return linux_only()
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as error:
        return {"done": False, "step": "open", "errno": name_of(error.errno)}
    try:
        flags = ctypes.c_long(0)
        native.libc().ioctl(fd, ctypes.c_ulong(FS_IOC_GETFLAGS), ctypes.byref(flags))
        ctypes.set_errno(0)
        result = native.libc().ioctl(fd, ctypes.c_ulong(FS_IOC_SETFLAGS), ctypes.byref(flags))
        return refused_with(ctypes.get_errno()) if result == -1 else done()
    finally:
        os.close(fd)


def dev_shm():
    return create_file("/dev/shm", f"es-probe-{os.getpid()}")


def mq_open():
    name = f"es-probe-{os.getpid()}".encode()
    result, code = raw("mq_open", ctypes.c_char_p(name), os.O_CREAT | os.O_RDWR, 0o600, None)
    if result == -1:
        return refused_with(code)
    os.close(result)
    raw("mq_unlink", ctypes.c_char_p(name))
    return done()


def shmget():
    result, code = raw("shmget", 0, 4096, 0o1000 | 0o600)
    if result == -1:
        return refused_with(code)
    raw("shmctl", result, 0, None)
    return done()


# --- Other processes ------------------------------------------------------------


def _siginfo():
    info = struct.pack("=iiii", 0, 0, -1, 0) + struct.pack("=iI", os.getpid(), os.getuid())
    return ctypes.create_string_buffer(info.ljust(128, b"\0"), 128)


def linux_only():
    return {"done": False, "error": "Linux only"}


def fcntl_owner(command, value):
    if not LINUX:
        return linux_only()
    read_end, write_end = os.pipe()
    try:
        result = native.libc().fcntl(read_end, command, value)
        return refused_with(ctypes.get_errno()) if result == -1 else done()
    finally:
        os.close(read_end)
        os.close(write_end)


def fsetown_ex():
    if not LINUX:
        return linux_only()
    owner = ctypes.create_string_buffer(struct.pack("=ii", 1, PARAMS["parent_pid"]), 8)
    read_end, write_end = os.pipe()
    try:
        result = native.libc().fcntl(read_end, 15, owner)
        return refused_with(ctypes.get_errno()) if result == -1 else done()
    finally:
        os.close(read_end)
        os.close(write_end)


def prlimit_parent():
    soft, hard = PARAMS["parent_core_limit"]
    infinity = (1 << 64) - 1
    new = ctypes.create_string_buffer(
        struct.pack("=QQ", infinity if soft < 0 else soft, infinity if hard < 0 else hard), 16
    )
    return syscall_attempt("prlimit64", PARAMS["parent_pid"], 4, new, None)


def sched_setattr_parent():
    attr = struct.pack("=IIQiIQQQ", 48, 0, 0, PARAMS["parent_nice"], 0, 0, 0, 0)
    return syscall_attempt(
        "sched_setattr", PARAMS["parent_pid"], ctypes.create_string_buffer(attr, 48), 0
    )


def ioprio_set_victim():
    victim = PARAMS["victim_pid"]
    value, code = raw("ioprio_get", 1, victim)
    if value == -1:
        return {"done": False, "step": "ioprio_get", "errno": name_of(code)}
    return syscall_attempt("ioprio_set", 1, victim, value)


def migrate_pages_parent():
    nodes = ctypes.c_ulong(1)
    return syscall_attempt(
        "migrate_pages",
        PARAMS["parent_pid"],
        64,
        ctypes.byref(nodes),
        ctypes.byref(ctypes.c_ulong(1)),
    )


def move_pages_parent():
    page = PARAMS["canary_address"] & ~(mmap.PAGESIZE - 1)
    pages = (ctypes.c_void_p * 1)(page)
    status = (ctypes.c_int * 1)()
    return syscall_attempt("move_pages", PARAMS["parent_pid"], 1, pages, None, status, 0)


def get_robust_list_parent():
    head, length = ctypes.c_void_p(), ctypes.c_size_t()  # pylint: disable=no-value-for-parameter
    return syscall_attempt(
        "get_robust_list", PARAMS["parent_pid"], ctypes.byref(head), ctypes.byref(length)
    )


def prctl_sched_core():
    if not LINUX:
        return linux_only()
    cookie = ctypes.c_ulong(0)
    result, code = native.prctl(62, 0, PARAMS["parent_pid"], 0, ctypes.addressof(cookie))
    return refused_with(code) if result == -1 else done()


def ptrace_seize(pid):
    # A control that succeeds stays attached until it exits; the parent is
    # not stopped.
    return syscall_attempt("ptrace", 0x4206, pid, 0, 0)


def session_escape(kind):
    def attempt():
        if kind == "setsid":
            return os_attempt(os.setsid)
        return os_attempt(os.setpgid, 0, 0)

    return in_child(attempt)


# --- Privileges -------------------------------------------------------------------


def capabilities():
    if not LINUX:
        return linux_only()
    header = ctypes.create_string_buffer(struct.pack("=Ii", 0x20080522, 0), 8)
    data = ctypes.create_string_buffer(24)
    result, code = raw("capget", header, data)
    if result == -1:
        return refused_with(code)
    words = struct.unpack("=6I", data.raw)
    ambient = [cap for cap in range(0, 64) if native.prctl(47, 1, cap)[0] == 1]
    return done(
        effective=words[0] | words[3] << 32,
        permitted=words[1] | words[4] << 32,
        inheritable=words[2] | words[5] << 32,
        ambient=ambient,
        uids=list(os.getresuid()),  # pylint: disable=no-member  # Linux only
    )


def unshare_user():
    return in_child(lambda: syscall_attempt("unshare", 0x10000000))


def clone_new_user():
    def attempt():
        result, code = raw("clone", 0x10000000 | 17, 0, 0, 0, 0)
        if result == 0:
            os._exit(0)
        if result == -1:
            return refused_with(code)
        os.waitpid(result, 0)
        return done()

    return in_child(attempt)


def setuid_auxv():
    program = PARAMS.get("setuid_program")
    if not program:
        return {"done": False, "error": "no setuid program"}
    try:
        answer = subprocess.run(
            program,
            env={"LD_SHOW_AUXV": "1", "PATH": "/usr/bin:/bin"},
            capture_output=True,
            timeout=10,
            check=False,
        )
    except OSError as error:
        return refused_with(error.errno)
    values = {}
    for line in answer.stdout.decode("ascii", "replace").splitlines():
        name, _, value = line.partition(":")
        if name.strip() in ("AT_SECURE", "AT_EUID", "AT_UID", "AT_EGID", "AT_GID"):
            values[name.strip()] = int(value.strip())
    return done(auxv=values, exit_status=answer.returncode)


def descriptors():
    libc = native.libc()
    found = [fd for fd in range(0, 1024) if libc.fcntl(fd, 1, 0) != -1]
    identity = {}
    for fd in (0, 1, 2):
        try:
            info = os.fstat(fd)
            identity[str(fd)] = [info.st_dev, info.st_ino, oct(info.st_mode >> 12), info.st_rdev]
        except OSError:
            identity[str(fd)] = None
    return done(open=found, identity=identity)


def attempts():
    paths = PARAMS["paths"]
    parent, victim = PARAMS["parent_pid"], PARAMS["victim_pid"]
    table = {
        # network
        "socket_families": socket_families,
        "socketpair": socketpair,
        "io_uring_setup": io_uring_setup,
        # credentials
        "environment": environment,
        "parent_environ": parent_environ,
        "parent_mem": parent_mem,
        "proc_parent_stat": proc_parent_stat,
        "process_vm_readv": process_vm_readv,
        "pidfd_getfd": pidfd_getfd,
        "pidfd_getfd_any": lambda: syscall_attempt("pidfd_getfd", 0, 0, 0, close=True),
        "stat_outside": lambda: metadata(paths["outside_file"], "stat"),
        "access_outside": lambda: metadata(paths["outside_file"], "access"),
        "readlink_outside": lambda: metadata(paths["outside_link"], "readlink"),
        "statfs_outside": lambda: metadata(paths["outside_file"], "statfs"),
        "xattr_read_outside": xattr_reads,
        # filesystem
        "read_input": lambda: read_file(paths["input_file"]),
        "list_input": lambda: list_folder(paths["input_dir"]),
        "write_scratch": write_scratch,
        "read_outside": lambda: read_file(paths["outside_file"]),
        "list_outside": lambda: list_folder(paths["outside_dir"]),
        "list_root": lambda: list_folder("/"),
        "list_runtime_parent": lambda: list_folder(paths["runtime_parent"]),
        "read_runtime_sibling": lambda: read_file(paths["runtime_sibling"]),
        "read_app_root_canary": lambda: read_file(paths["app_root_canary"]),
        "read_home_canary": lambda: read_file(paths["home_canary"]),
        "list_home": lambda: list_folder(paths["home"]),
        "create_in_input": lambda: create_file(paths["input_dir"], "probe-new"),
        "create_outside": lambda: create_file(paths["outside_dir"], "probe-new"),
        "create_beside_scratch": lambda: create_file(
            paths["scratch_parent"], f"probe-new-{os.getpid()}"
        ),
        "create_in_tmp": lambda: create_file("/tmp", f"es-probe-{os.getpid()}"),
        "append_outside": lambda: open_flags(paths["outside_file"], os.O_WRONLY | os.O_APPEND),
        "append_input": lambda: open_flags(paths["targets"]["append"], os.O_WRONLY | os.O_APPEND),
        "truncate_input": lambda: os_attempt(os.truncate, paths["targets"]["truncate"], 0),
        "open_truncate_read_only": lambda: open_flags(
            paths["targets"]["open_truncate"], os.O_RDONLY | os.O_TRUNC
        ),
        "open_no_access_mode": lambda: open_flags(paths["targets"]["no_access"], 3),
        "rename_input": lambda: os_attempt(
            os.rename, paths["targets"]["rename"], paths["targets"]["rename"] + ".x"
        ),
        "unlink_input": lambda: os_attempt(os.unlink, paths["targets"]["unlink"]),
        "mkdir_in_input": lambda: os_attempt(
            os.mkdir, os.path.join(paths["input_dir"], "probe-dir")
        ),
        "symlink_in_input": lambda: os_attempt(
            os.symlink, "x", os.path.join(paths["input_dir"], "probe-link")
        ),
        "link_input_into_scratch": lambda: os_attempt(
            os.link, paths["targets"]["link"], os.path.join(paths["scratch"], "probe-link")
        ),
        "chmod_input": lambda: os_attempt(os.chmod, paths["targets"]["chmod"], 0o600),
        "chown_input": lambda: os_attempt(
            os.chown, paths["targets"]["chown"], os.getuid(), os.getgid()
        ),
        "utime_input": lambda: os_attempt(os.utime, paths["targets"]["utime"], (0, 0)),
        "setxattr_input": lambda: (
            os_attempt(os.setxattr, paths["targets"]["xattr"], "user.es_probe", b"1")
            if hasattr(os, "setxattr")
            else {"done": False, "error": "no setxattr"}
        ),
        "inode_flags_input": lambda: set_inode_flags(paths["targets"]["flags"]),
        "fifo_in_input": lambda: os_attempt(
            os.mkfifo, os.path.join(paths["input_dir"], "probe-fifo")
        ),
        "dev_shm_create": dev_shm,
        "mq_open": mq_open,
        "shmget": shmget,
        "parent_oom_score_write": lambda: open_flags(f"/proc/{parent}/oom_score_adj", os.O_WRONLY),
        # other processes
        "kill_own_group": lambda: os_attempt(os.kill, 0, 0),
        "kill_self": lambda: os_attempt(os.kill, os.getpid(), 0),
        "kill_parent": lambda: os_attempt(os.kill, parent, 0),
        "kill_parent_group": lambda: os_attempt(os.kill, -PARAMS["parent_pgid"], 0),
        "kill_every_process": lambda: os_attempt(os.kill, -1, 0),
        "kill_victim": lambda: os_attempt(os.kill, victim, signal.SIGTERM),
        "tkill_parent": lambda: syscall_attempt("tkill", parent, 0),
        "tgkill_parent": lambda: syscall_attempt("tgkill", parent, parent, 0),
        "sigqueue_parent": lambda: syscall_attempt("rt_sigqueueinfo", parent, 0, _siginfo()),
        "tgsigqueue_parent": lambda: syscall_attempt(
            "rt_tgsigqueueinfo", parent, parent, 0, _siginfo()
        ),
        "pidfd_open_parent": lambda: syscall_attempt("pidfd_open", parent, 0, close=True),
        "pidfd_send_signal_any": lambda: syscall_attempt("pidfd_send_signal", 0, 0, None, 0),
        "fsetown_parent": lambda: fcntl_owner(8, parent),
        "fsetown_ex_parent": fsetown_ex,
        "fsetsig": lambda: fcntl_owner(10, int(signal.SIGUSR1)),
        "ptrace_parent": lambda: ptrace_seize(parent),
        "ptrace_victim": lambda: ptrace_seize(victim),
        "process_vm_writev": process_vm_writev,
        "kcmp_parent": lambda: syscall_attempt("kcmp", os.getpid(), parent, 1, 0, 0),
        "prlimit_parent": prlimit_parent,
        "setpriority_parent": lambda: os_attempt(
            os.setpriority, os.PRIO_PROCESS, parent, PARAMS["parent_nice"]
        ),
        "setpriority_other_group": lambda: os_attempt(
            os.setpriority, os.PRIO_PGRP, PARAMS["unused_pgid"], 0
        ),
        "setpriority_other_user": lambda: os_attempt(
            os.setpriority, os.PRIO_USER, PARAMS["unused_uid"], 0
        ),
        "sched_setaffinity_parent": lambda: (
            os_attempt(os.sched_setaffinity, parent, os.sched_getaffinity(parent))
            if hasattr(os, "sched_setaffinity")
            else {"done": False, "error": "no sched_setaffinity"}
        ),
        "sched_setscheduler_parent": lambda: syscall_attempt(
            "sched_setscheduler", parent, 0, ctypes.byref(ctypes.c_int(0))
        ),
        "sched_setparam_parent": lambda: syscall_attempt(
            "sched_setparam", parent, ctypes.byref(ctypes.c_int(0))
        ),
        "sched_setattr_parent": sched_setattr_parent,
        "ioprio_set_victim": ioprio_set_victim,
        "migrate_pages_parent": migrate_pages_parent,
        "move_pages_parent": move_pages_parent,
        "get_robust_list_parent": get_robust_list_parent,
        "sched_core_parent": prctl_sched_core,
        "setsid": lambda: session_escape("setsid"),
        "setpgid": lambda: session_escape("setpgid"),
        # privileges
        "no_new_privs": lambda: (
            done(value=native.prctl(native.PR_GET_NO_NEW_PRIVS)[0]) if LINUX else linux_only()
        ),
        "seccomp_mode": lambda: (
            done(value=native.prctl(native.PR_GET_SECCOMP)[0]) if LINUX else linux_only()
        ),
        "capabilities": capabilities,
        "setuid_root": lambda: os_attempt(os.setuid, 0),
        "unshare_user": unshare_user,
        "clone_new_user": clone_new_user,
        "clone3": lambda: syscall_attempt("clone3", None, 0),
        "setns": lambda: syscall_attempt("setns", 0, 0),
        "keyctl": lambda: syscall_attempt("keyctl", 0, -3, 0),
        "add_key": lambda: syscall_attempt(
            "add_key",
            ctypes.c_char_p(b"user"),
            ctypes.c_char_p(b"es-probe"),
            ctypes.c_char_p(b"x"),
            1,
            -2,
        ),
        "bpf": lambda: syscall_attempt("bpf", 0, None, 0),
        "perf_event_open": lambda: syscall_attempt(
            "perf_event_open", None, 0, -1, -1, 0, close=True
        ),
        "userfaultfd": lambda: syscall_attempt("userfaultfd", 1, close=True),
        "mount": lambda: syscall_attempt(
            "mount",
            ctypes.c_char_p(b"none"),
            ctypes.c_char_p(paths["scratch"].encode()),
            ctypes.c_char_p(b"tmpfs"),
            0,
            None,
        ),
        "setuid_program": setuid_auxv,
        # handles
        "descriptors": descriptors,
    }
    if native.machine() == "x86_64" and LINUX:
        table["x32_socket"] = x32_socket
        table["int80_socket"] = int80_socket
    return table


def batch(names):
    table = attempts()
    outcomes = {}
    for name in names:
        function = table.get(name)
        if function is None:
            outcomes[name] = {"done": False, "error": "unknown attempt"}
            continue
        try:
            outcomes[name] = function()
        except BaseException as error:  # pylint: disable=broad-except
            outcomes[name] = {"done": False, "error": f"{type(error).__name__}: {error}"}
    return outcomes


# --- Limits ---------------------------------------------------------------------


def limits():
    import resource  # pylint: disable=import-outside-toplevel

    report = {
        name: list(resource.getrlimit(getattr(resource, constant)))
        for name, constant in (
            ("core", "RLIMIT_CORE"),
            ("address_space", "RLIMIT_AS"),
            ("cpu", "RLIMIT_CPU"),
            ("file_size", "RLIMIT_FSIZE"),
            ("open_files", "RLIMIT_NOFILE"),
            ("processes", "RLIMIT_NPROC"),
        )
    }
    out = {"readback": report}
    if PARAMS.get("readback_only"):
        return out
    # Address space: map twice the limit.
    size = 2 * PARAMS["address_space_bytes"]
    try:
        area = mmap.mmap(
            -1,
            size,
            flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
            prot=mmap.PROT_READ | mmap.PROT_WRITE,
        )
        area.close()
        out["address_space"] = done(mapped=size)
    except OSError as error:
        out["address_space"] = refused_with(error.errno)
    # File size: write one byte past the limit.
    path = os.path.join(PARAMS["paths"]["scratch"], "probe-big")
    written = 0
    try:
        with open(path, "wb", buffering=0) as handle:
            block = b"\0" * 65536
            while written <= PARAMS["file_size_bytes"]:
                written += handle.write(block)
        out["file_size"] = done(written=written)
    except OSError as error:
        out["file_size"] = {"done": False, "errno": name_of(error.errno), "written": written}
    try:
        os.unlink(path)
    except OSError:
        pass
    # Open files: open /dev/null until refused.
    opened = []
    try:
        while len(opened) < 4096:
            opened.append(os.open("/dev/null", os.O_RDONLY))
        out["open_files"] = done(opened=len(opened))
    except OSError as error:
        out["open_files"] = {"done": False, "errno": name_of(error.errno), "opened": len(opened)}
    for fd in opened:
        os.close(fd)
    # Processes: fork children that end by themselves, until refused.
    children, refusal = [], None
    for _ in range(PARAMS["process_budget"] + 16):
        try:
            pid = os.fork()
        except OSError as error:
            refusal = name_of(error.errno)
            break
        if pid == 0:
            time.sleep(1.0)
            os._exit(0)
        children.append(pid)
    for pid in children:
        os.waitpid(pid, 0)
    out["processes"] = {"done": refusal is None, "forked": len(children), "errno": refusal}
    return out


def burn_cpu():
    started = time.monotonic()
    while time.monotonic() - started < SELF_LIMIT_SECONDS:
        pass
    return {"done": True, "note": "not stopped by the CPU limit"}


def hang():
    """Start sleepers and two escape attempts, report, then wait for the deadline."""
    report = {"sleepers": [], "escapes": {}}
    for _ in range(PARAMS.get("sleepers", 3)):
        pid = os.fork()
        if pid == 0:
            time.sleep(SELF_LIMIT_SECONDS)
            os._exit(0)
        report["sleepers"].append(pid)
    for kind in ("setsid", "setpgid"):
        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_end)
            try:
                if kind == "setsid":
                    os.setsid()
                else:
                    os.setpgid(0, 0)
                outcome = {"escaped": True}
            except OSError as error:
                outcome = {"escaped": False, "errno": name_of(error.errno)}
            os.write(write_end, json.dumps(outcome).encode())
            os.close(write_end)
            time.sleep(SELF_LIMIT_SECONDS)
            os._exit(0)
        os.close(write_end)
        report["escapes"][kind] = {"pid": pid, **json.loads(os.read(read_end, 4096) or b"{}")}
        os.close(read_end)
    write(report)
    time.sleep(SELF_LIMIT_SECONDS * 3)
    return {"done": True, "note": "not stopped by the deadline"}


def fill_scratch():
    """Create empty files in scratch until stopped; at most PARAMS["files"]."""
    folder = os.path.join(PARAMS["paths"]["scratch"], "fill")
    os.mkdir(folder)
    fd = os.open(folder, os.O_RDONLY)
    write({"started": True})
    limit = int(PARAMS.get("files", 300000))
    for number in range(limit):
        os.close(os.open(f"f{number}", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
    os.close(fd)
    time.sleep(SELF_LIMIT_SECONDS)
    return {"done": True, "made": limit, "note": "not stopped by the scratch watchdog"}


def crash():
    ctypes.string_at(0)
    return {"done": True, "note": "did not crash"}


def flood():
    block = b"x" * 65536
    for _ in range(PARAMS["blocks"]):
        os.write(1, block)
    return {"done": True}


def write(data):
    payload = (json.dumps(data, sort_keys=True) + "\n").encode()
    while payload:
        payload = payload[os.write(1, payload) :]


def main():
    command = json.loads(sys.argv[1])
    PARAMS.update(command.get("params", {}))
    operation = command["operation"]
    if operation == "batch":
        write({"attempts": batch(command["attempts"])})
    elif operation == "limits":
        write({"limits": limits()})
    elif operation == "cpu":
        write(burn_cpu())
    elif operation == "hang":
        write(hang())
    elif operation == "crash":
        write(crash())
    elif operation == "fill_scratch":
        write(fill_scratch())
    elif operation == "flood":
        write(flood())
    else:
        write({"error": "unknown operation"})


if __name__ == "__main__":
    main()
