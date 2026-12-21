"""Start one worker under its profile: the launcher's exec trampoline.

The launcher runs this file as ``python -I -S _trampoline.py FD`` with an
empty environment and in a new session, so the worker leads its own process
group. stdin is /dev/null, stdout the result pipe, stderr a bounded pipe, and
two more descriptors are inherited: FD, a pipe the configuration (JSON) is read
from to its end, and the setup pipe the configuration names. The configuration
is not on the command line, where other processes could read it.

In order, the trampoline:

1. checks that it leads its own session and process group;
2. opens /proc/self/status, to read back later what the kernel applied;
3. asks the kernel's OOM killer to pick it, and every process it starts, first;
4. counts the tasks of its user, for RLIMIT_NPROC;
5. sets no_new_privs;
6. applies Landlock;
7. installs the seccomp filter;
8. sets the resource limits;
9. checks, from the kernel's side, that each of them took effect;
10. closes every descriptor above stderr except the setup pipe, writes one JSON
    line to that pipe, resets every signal, and execs the worker with its own
    explicit environment. The setup pipe closes on exec.

A mechanism the profile requires that the system lacks, or a check that fails,
ends here with exit status 126 and nothing is executed. Any other failure ends
with 125. A failed exec ends with 127, after a second line saying why.
"""

import errno
import importlib.util
import json
import os
import resource
import signal
import sys

REFUSED = 126
SETUP_ERROR = 125
EXEC_FAILED = 127


class Refused(Exception):
    """A required mechanism is missing, or one did not take effect."""


def _load(name):
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        f"_es_worker{name}", os.path.join(here, f"{name}.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(fd, data):
    payload = (json.dumps(data, sort_keys=True) + "\n").encode()
    while payload:
        payload = payload[os.write(fd, payload) :]


LIMITS = (
    ("core", resource.RLIMIT_CORE),
    ("address_space", resource.RLIMIT_AS),
    ("cpu", resource.RLIMIT_CPU),
    ("file_size", resource.RLIMIT_FSIZE),
    ("open_files", resource.RLIMIT_NOFILE),
    ("processes", resource.RLIMIT_NPROC),
)


def _wanted_limits(limits, tasks):
    return {
        "core": (0, 0),
        "address_space": (limits["address_space_bytes"],) * 2,
        "cpu": (limits["cpu_seconds"], limits["cpu_hard_seconds"]),
        "file_size": (limits["file_size_bytes"],) * 2,
        "open_files": (limits["open_files"],) * 2,
        "processes": (tasks + limits["process_budget"],) * 2,
    }


def _set_limits(wanted, skip=()):
    """Set each limit; a hard limit above the current one is lowered to it, and said."""
    applied, clamped = {}, {}
    for name, number in LIMITS:
        if name in skip:
            continue
        soft, hard = wanted[name]
        _, current_hard = resource.getrlimit(number)
        if current_hard != resource.RLIM_INFINITY and hard > current_hard:
            clamped[name] = {"wanted": [soft, hard], "hard_limit": current_hard}
            hard = current_hard
            soft = min(soft, hard)
        resource.setrlimit(number, (soft, hard))
        applied[name] = list(resource.getrlimit(number))
    return applied, clamped


def _restrict(config, report, native, seccomp, tables):
    required = set(config["required"])
    applied = report["applied"]
    unavailable = report["unavailable"]
    pid = os.getpid()
    if os.getpgid(0) != pid or os.getsid(0) != pid:
        raise Refused(["process_group: the worker does not lead its own session"])
    applied["process_group"] = True

    status_fd = None
    if native.LINUX:
        status_fd = os.open("/proc/self/status", os.O_RDONLY | os.O_CLOEXEC)
        report["oom_score_adj_raised"] = native.raise_oom_score()

    tasks = native.user_task_count()
    report["user_tasks_at_start"] = tasks
    missing = []

    # Landlock and seccomp both need no_new_privs first, whatever the config says.
    wants_nnp = (
        config.get("no_new_privs", True)
        or config.get("landlock", True)
        or config.get("seccomp", True)
    )
    if wants_nnp:
        if native.LINUX:
            native.set_no_new_privs()
            applied["no_new_privs"] = True
        else:
            unavailable["no_new_privs"] = "not on this system"
    if native.LINUX and os.getuid() == 0:
        report["root"] = "RLIMIT_NPROC does not bind a root worker"

    if config.get("landlock", True):
        abi = native.landlock_abi()
        if abi:
            applied["landlock"] = native.landlock_restrict(config["rules"], abi)
        else:
            unavailable["landlock"] = (
                "not on this system" if not native.LINUX else "kernel has no Landlock"
            )

    if config.get("seccomp", True):
        arch = native.machine()
        table = {"x86_64": getattr(tables, "X86_64"), "aarch64": getattr(tables, "AARCH64")}.get(
            arch
        )
        if native.LINUX and table is not None:
            instructions = seccomp.program(arch, table, pid)
            native.install_seccomp(seccomp.encode(instructions))
            applied["seccomp"] = {
                "arch": arch,
                "instructions": len(instructions),
                "program": seccomp.program_digest(instructions),
                "tables": tables.REFERENCE,
                "policy": seccomp.policy_digest(
                    {"x86_64": tables.X86_64, "aarch64": tables.AARCH64}
                ),
            }
        else:
            unavailable["seccomp"] = (
                "not on this system" if not native.LINUX else f"no filter for {arch}"
            )

    # macOS neither enforces RLIMIT_AS nor accepts a finite hard limit for it.
    skip = ("address_space",) if native.MACOS else ()
    limits, clamped = _set_limits(_wanted_limits(config["limits"], tasks), skip)
    applied["rlimits"] = limits
    if skip:
        report["limits_unavailable"] = {name: "not enforced on this system" for name in skip}
    if clamped:
        report["limits_clamped"] = clamped

    # What the kernel says now.
    checks = report["checks"]
    fields = {}
    if status_fd is not None:
        fields = native.status_fields(native.read_all(status_fd).decode("ascii", "replace"))
        os.close(status_fd)
        checks["no_new_privs"] = fields.get("NoNewPrivs") == "1"
        checks["capabilities_effective"] = fields.get("CapEff")
        checks["capabilities_permitted"] = fields.get("CapPrm")
        checks["capabilities_ambient"] = fields.get("CapAmb")
        checks["seccomp_mode"] = fields.get("Seccomp")
        checks["seccomp_filters"] = fields.get("Seccomp_filters")
        if applied.get("no_new_privs") and not checks["no_new_privs"]:
            missing.append("no_new_privs: the kernel does not report it")
        if applied.get("seccomp") and fields.get("Seccomp") != "2":
            missing.append("seccomp: the kernel does not report filter mode")
    if applied.get("seccomp"):
        result = native.libc().socket(1, 1, 0)
        error = native.ctypes.get_errno()
        checks["socket_refused"] = result == -1 and error == errno.EPERM
        if result >= 0:
            os.close(result)
        if not checks["socket_refused"]:
            missing.append("seccomp: a socket was not refused")
    if applied.get("landlock"):
        try:
            fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except PermissionError:
            checks["root_folder_refused"] = True
        else:
            os.close(fd)
            checks["root_folder_refused"] = False
            missing.append("landlock: the root folder could be opened")
    # The profile cannot take root or a capability away, so it refuses a
    # worker that would start with either.
    uids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    held = ["root"] if 0 in uids else []
    if any(int(fields.get(key) or "0", 16) for key in ("CapEff", "CapPrm", "CapAmb")):
        held.append("a capability")
    if held:
        unavailable["unprivileged"] = "the worker would start with " + " and ".join(held)
    else:
        applied["unprivileged"] = True
    wanted = _wanted_limits(config["limits"], tasks)
    for name, values in limits.items():
        if name not in clamped and list(wanted[name]) != values:
            missing.append(f"rlimits: {name} reads back as {values}")

    for mechanism in sorted(required):
        if mechanism not in applied:
            missing.append(f"{mechanism}: {unavailable.get(mechanism, 'not applied')}")
    if missing:
        raise Refused(missing)


def _reset_signals():
    for number in range(1, signal.NSIG):
        if number in (signal.SIGKILL, signal.SIGSTOP):
            continue
        try:
            signal.signal(number, signal.SIG_DFL)
        except (OSError, ValueError):
            continue
    signal.pthread_sigmask(signal.SIG_SETMASK, set())


def _close_others(native, setup_fd):
    """Close every descriptor above stderr except the setup pipe."""
    os.closerange(3, setup_fd)
    if native.LINUX:
        native.close_from(setup_fd + 1)
    else:
        highest = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        os.closerange(setup_fd + 1, max(highest, setup_fd + 1))


def _read_config(fd):
    data = b""
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        data += chunk
    os.close(fd)
    return json.loads(data)


def main(argv):
    config = _read_config(int(argv[1]))
    setup_fd = config["setup_fd"]
    report = {"kind": "worker-setup", "applied": {}, "unavailable": {}, "checks": {}}
    try:
        native = _load("_native")
        seccomp = _load("_seccomp")
        tables = _load("_syscalls")
        report["machine"] = native.machine()
        if config.get("cwd"):
            os.chdir(config["cwd"])
        _restrict(config, report, native, seccomp, tables)
        _close_others(native, setup_fd)
    except Refused as refused:
        report["refused"] = refused.args[0]
        _write(setup_fd, report)
        os._exit(REFUSED)
    except BaseException as error:  # pylint: disable=broad-except
        report["error"] = f"{type(error).__name__}: {error}"
        _write(setup_fd, report)
        os._exit(SETUP_ERROR)
    _write(setup_fd, report)
    target = config["argv"]
    os.set_inheritable(setup_fd, False)
    _reset_signals()
    try:
        os.execve(target[0], target, config["env"])
    except OSError as error:
        _write(setup_fd, {"exec_error": errno.errorcode.get(error.errno, str(error.errno))})
    os._exit(EXEC_FAILED)


if __name__ == "__main__":
    main(sys.argv)
