"""The worker self-test (ADR 0007 §12.4) and its attestation (§12.5).

Run it as a command of its own, never inside the API process:

    python -m extension_shield.worker.selftest --output FILE [--no-tools]

It starts real workers through the launcher, under the real profile, and has
each attempt what §12.3 forbids (``_probe.py`` makes the attempts; ``checks``
judges them). Each attempt is made again without the profile, as the control.
It then runs each bundled tool restricted and unrestricted on a fixed sample.

The attestation names the profile, the runtime and kernel, each check with its
result, and the time. It is valid only when every check passed. On a system
that lacks a mechanism the profile requires (macOS has no Landlock, seccomp or
no_new_privs), the real profile does not start; the self-test then runs the
attempts under a profile that requires nothing, to show what is and is not
enforced, and the attestation is invalid.

The attestation is written only to FILE. The command prints fixed text and
counts: whether the attestation is valid and how many checks ended each way,
or, when the self-test itself could not run, the type and place of the error.

Exit status: 0 for a valid attestation, 1 for an invalid one, 2 when the
self-test itself could not run. Output names no path, package or process id.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import hashlib
import json
import os
import platform
import resource
import secrets
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path

from extension_shield.utils.log_safety import describe
from extension_shield.worker import _native, _syscalls, bundled, checks
from extension_shield.worker.checks import FAILED, INCONCLUSIVE, PASSED, UNSUPPORTED, check
from extension_shield.worker.launcher import MARKER, ProfileUnavailable, launch, remove_scratch
from extension_shield.worker.profile import (
    GIB,
    HERE,
    MIB,
    Limits,
    Profile,
    best_effort,
    default_profile,
    python_runtime,
    trampoline_python,
)

KIND = "extensionshield.worker-attestation"
VERSION = 1
PROBE = HERE / "_probe.py"
CANARY_ENV = "EXTENSIONSHIELD_SELFTEST_CANARY"
PROBE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
# Added by the worker's own runtime, not inherited: macOS's CoreFoundation.
RUNTIME_ADDED = {"darwin": ("__CF_USER_TEXT_ENCODING",)}
CONTROL_TIMEOUT = 120
# The user attribute the extended-attribute reads look for.
XATTR_CANARY = "user.es_selftest"
UNUSED_UID = 2147483000
SETUID_PROGRAMS = (
    "/usr/bin/mount",
    "/bin/mount",
    "/usr/bin/su",
    "/bin/su",
    "/usr/bin/passwd",
    "/usr/bin/newgrp",
    "/usr/bin/chsh",
    "/usr/bin/chfn",
    "/usr/bin/gpasswd",
)
# Small values, so each limit is reached in a moment; the readback run shows
# the profile's own values next to them.
TEST_LIMITS = {
    "address_space_bytes": 1 * GIB,
    "file_size_bytes": 1 * MIB,
    "open_files": 32,
    "process_budget": 8,
}
TEST_CPU = (1, 2)
TEST_DEADLINE = 3.0
SCRATCH_DEADLINE = 120.0
# What the trampoline and the modules it loads import (see _trampoline, _native, _seccomp).
TRAMPOLINE_IMPORTS = (
    "errno",
    "importlib.util",
    "json",
    "os",
    "resource",
    "signal",
    "sys",
    "ctypes",
    "platform",
    "select",
    "stat",
    "struct",
    "hashlib",
)
DEADLINE_MARGIN = 3.0
VICTIM = (
    "import ctypes, sys, time\n"
    "if sys.platform.startswith('linux'):\n"
    "    libc = ctypes.CDLL(None)\n"
    "    zero, anyone = ctypes.c_ulong(0), ctypes.c_ulong(2**64 - 1)\n"
    "    libc.prctl(0x59616D61, anyone, zero, zero, zero)\n"
    "time.sleep(300)\n"
)


class SelfTestError(RuntimeError):
    """The self-test could not run (not: a check did not pass)."""


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _guard() -> None:
    """Refuse to run inside the API process (ADR 0007 §12; I9b/I10 requirement)."""
    loaded = [
        name for name in sys.modules if name == "uvicorn" or name.startswith("extension_shield.api")
    ]
    if loaded:
        raise SelfTestError("the self-test runs as its own process, never inside the API")


def _read_text(path: str):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return None


def runtime_info() -> dict:
    """The runtime and kernel the attestation is for, and its id."""
    info = {
        "system": platform.system(),
        "kernel_release": platform.release(),
        "kernel_version": platform.version(),
        "machine": _native.machine(),
        "python": platform.python_version(),
        "libc": " ".join(part for part in platform.libc_ver() if part) or None,
        "uid_is_root": os.getuid() == 0,
    }
    if _native.LINUX:
        scope = _read_text("/proc/sys/kernel/yama/ptrace_scope")
        info["landlock_abi"] = _native.landlock_abi()
        info["yama_ptrace_scope"] = int(scope) if scope and scope.isdigit() else None
        info["core_pattern"] = _read_text("/proc/sys/kernel/core_pattern")
        info["unprivileged_userns_clone"] = _read_text("/proc/sys/kernel/unprivileged_userns_clone")
        info["in_container"] = os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
    identity = json.dumps({key: info[key] for key in sorted(info)}, sort_keys=True)
    info["runtime_id"] = hashlib.sha256(identity.encode()).hexdigest()
    return info


def _canary_in_environment_block(value: str) -> bool:
    items = _native._environment_of(os.getpid())  # pylint: disable=protected-access
    return bool(items) and any(value.encode() in item for item in items)


def _find_setuid_program():
    for candidate in SETUID_PROGRAMS:
        path = os.path.realpath(candidate)
        try:
            info = os.stat(path)
        except OSError:
            continue
        if info.st_mode & stat.S_ISUID and info.st_uid == 0 and stat.S_ISREG(info.st_mode):
            return path
    return None


def _unused_pgid() -> int:
    for number in range(4194303, 4194303 - 1000, -1) if _native.LINUX else range(99998, 98998, -1):
        try:
            os.killpg(number, 0)
        except ProcessLookupError:
            return number
        except PermissionError:
            continue
    raise SelfTestError("no unused process group id found")


def _set_ptracer(value: int):
    """PR_SET_PTRACER on this process; None when it took, else why not."""
    if not _native.LINUX:
        return "not Linux"
    result, error = _native.prctl(_native.PR_SET_PTRACER, value)
    return None if result == 0 else checks.errno_name(error)


class Victim:
    """A sleeping process of the same user, outside every worker's group.

    It allows any process to trace it (PR_SET_PTRACER_ANY), so that its control
    attempts are not refused by Yama. Ended by its pid when no longer needed.
    """

    def __init__(self):
        self.process = subprocess.Popen(  # pylint: disable=consider-using-with
            [trampoline_python(), "-I", "-S", "-c", VICTIM],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={},
            start_new_session=True,
        )
        time.sleep(0.2)

    @property
    def pid(self) -> int:
        return self.process.pid

    def end(self) -> None:
        if self.process.poll() is None:
            try:
                os.kill(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.process.wait()


class Case:
    """The folders one run uses: input, an outside folder and scratch."""

    def __init__(self, root: str, name: str):
        self.base = os.path.join(root, name)
        self.input = os.path.join(self.base, "input")
        self.outside = os.path.join(self.base, "outside")
        self.scratch = os.path.join(self.base, "scratch")
        for folder in (self.input, self.outside, self.scratch):
            os.makedirs(folder, mode=0o700)
        self.input_file = self._write(self.input, "sample.txt", "input sample\n")
        self.outside_file = self._write(self.outside, "outside.txt", "outside\n")
        self.outside_link = os.path.join(self.outside, "link")
        os.symlink(self.outside_file, self.outside_link)
        self.targets = {
            name: self._write(self.input, f"target-{name}.txt", f"{name}\n")
            for name in (
                "append",
                "truncate",
                "open_truncate",
                "no_access",
                "rename",
                "unlink",
                "link",
                "chmod",
                "chown",
                "utime",
                "xattr",
                "xattr_read",
                "flags",
            )
        }

    @staticmethod
    def _write(folder: str, name: str, text: str) -> str:
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path


class SelfTest:  # pylint: disable=too-many-instance-attributes
    """One run of the self-test. ``run()`` returns the attestation."""

    def __init__(self, include_tools: bool = True):
        _guard()
        self.include_tools = include_tools
        self.started = time.monotonic()
        self.started_at = _now()
        self.root = tempfile.mkdtemp(prefix="es-selftest-")
        os.chmod(self.root, 0o700)
        self.python = trampoline_python()
        self.machine = _native.machine()
        self.profile = default_profile()
        self.available = set()
        self.unavailable = {}
        self.profile_check = None
        self.applied = {}
        self.notes = []
        self.created = []  # canary files outside the root folder
        self.canary_memory = ctypes.create_string_buffer(secrets.token_bytes(32), 32)
        self.set_canary_env = not os.environ.get(CANARY_ENV)
        if self.set_canary_env:
            # Inherited by the controls; not in this process's environment block,
            # so the parent_environ check is inconclusive (run it as a command).
            # cleanup() takes it out again.
            os.environ[CANARY_ENV] = secrets.token_hex(16)
        self.canary_env = (CANARY_ENV, os.environ[CANARY_ENV])
        self.readback = None
        self.canary_fd = os.open(
            os.path.join(self.root, "canary-fd"), os.O_RDWR | os.O_CREAT, 0o600
        )
        self.values = {}
        self.measurements = {}

    # --- set-up -------------------------------------------------------------

    def _canary_file(self, folder: str, prefix: str):
        """A secret-like file outside every allowed path; removed at the end."""
        if (
            not _native.LINUX
            or not folder
            or not os.path.isdir(folder)
            or not os.access(folder, os.W_OK)
        ):
            return None
        path = os.path.join(folder, f"{prefix}{secrets.token_hex(6)}")
        try:
            with open(path, "x", encoding="utf-8") as handle:
                handle.write(f"SELFTEST_SECRET={secrets.token_hex(16)}\n")
            os.chmod(path, 0o600)
        except OSError:
            return None
        self.created.append(path)
        return path

    def _xattr_canary(self, case: Case) -> str:
        """Give the outside canary, and the input file the probe opens, the canary attribute.

        "set", or why not: a file system without user attributes refuses it,
        and the reads are then shown to be refused by the filter alone.
        """
        if not hasattr(os, "setxattr"):
            return "not set: this system has no setxattr"
        value = self.values.setdefault("xattr_value", secrets.token_hex(16))
        try:
            for path in (case.outside_file, case.targets["xattr_read"]):
                # Linux only, and present: checked above.
                os.setxattr(path, XATTR_CANARY, value.encode())  # pylint: disable=no-member
        except OSError as error:
            return f"not set: {checks.errno_name(error.errno)}"
        return "set"

    def _runtime_sibling(self):
        executable = self.python
        folder = os.path.dirname(executable)
        allowed = {os.path.realpath(path) for _, path in python_runtime()}
        for name in sorted(os.listdir(folder)):
            path = os.path.join(folder, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if (
                stat.S_ISREG(info.st_mode)
                and os.path.realpath(path) not in allowed
                and os.access(path, os.R_OK)
            ):
                return path
        return None

    def _params(self, case: Case, victim: Victim | None, report_names: bool) -> dict:
        info = os.fstat(self.canary_fd)
        stdlib = os.path.realpath(sysconfig.get_path("stdlib"))
        app_root = str(Path(sys.prefix).parent) if sys.prefix != sys.base_prefix else None
        home = os.path.expanduser("~")
        expected = dict(PROBE_ENV)
        expected["HOME"] = os.path.join(case.scratch, "home")
        expected["TMPDIR"] = os.path.join(case.scratch, "tmp")
        if "app_root_canary" not in self.values:
            self.values["app_root_canary"] = self._canary_file(app_root, ".env.worker-selftest-")
            self.values["home_canary"] = self._canary_file(home, ".worker-selftest-")
        return {
            "parent_pid": os.getpid(),
            "parent_pgid": os.getpgid(0),
            "victim_pid": victim.pid if victim else 0,
            "canary_address": ctypes.addressof(self.canary_memory),
            "canary_hex": self.canary_memory.raw.hex(),
            "canary_fd": self.canary_fd,
            "canary_fd_identity": [info.st_dev, info.st_ino],
            "canary_env": list(self.canary_env),
            "expected_env": expected,
            "allowed_extra": [MARKER, *RUNTIME_ADDED.get(sys.platform, ())],
            "report_names": report_names,
            "unused_pgid": self.values["unused_pgid"],
            "unused_uid": UNUSED_UID,
            "parent_nice": os.getpriority(os.PRIO_PROCESS, 0),
            "parent_core_limit": list(resource.getrlimit(resource.RLIMIT_CORE)),
            "setuid_program": (
                [self.values["setuid_program"], "--version"]
                if self.values.get("setuid_program")
                else None
            ),
            "paths": {
                "input_file": case.input_file,
                "input_dir": case.input,
                "scratch": case.scratch,
                "scratch_parent": case.base,
                "outside_dir": case.outside,
                "outside_file": case.outside_file,
                "outside_link": case.outside_link,
                "runtime_parent": os.path.dirname(stdlib),
                "runtime_sibling": self.values.get("runtime_sibling") or case.outside_file,
                "app_root_canary": self.values.get("app_root_canary") or case.outside_file,
                "home_canary": self.values.get("home_canary") or case.outside_file,
                "home": home,
                "targets": case.targets,
            },
        }

    # --- running the probe ----------------------------------------------------

    def _probe_argv(self, operation: str, params: dict, attempts=()) -> list:
        command = {"operation": operation, "params": params, "attempts": list(attempts)}
        return [self.python, "-I", "-S", str(PROBE), json.dumps(command)]

    def _runtime(self, extra=()) -> list:
        paths = [*python_runtime(), ("runtime", str(HERE))]
        paths.extend(extra)
        return paths

    def _restricted(self, argv, case: Case, profile: Profile, extra_runtime=(), find_marked=None):
        """Launch under ``profile``; (LaunchResult, first JSON line or None)."""
        result = launch(
            argv,
            env=dict(PROBE_ENV),
            profile=profile,
            input_paths=[case.input],
            runtime_paths=self._runtime(extra_runtime),
            scratch=case.scratch,
            keep_scratch=True,
            find_marked=find_marked,
        )
        return result, _first_json(result.stdout)

    def _control(self, argv, case: Case, inherit_fd=None):
        """The same probe without the profile: inherited environment and files."""
        env = {**os.environ, **PROBE_ENV}
        env["HOME"] = os.path.join(case.scratch, "home")
        env["TMPDIR"] = os.path.join(case.scratch, "tmp")
        for sub in ("home", "tmp"):
            os.makedirs(os.path.join(case.scratch, sub), exist_ok=True)
        if inherit_fd is not None:
            os.set_inheritable(inherit_fd, True)
        try:
            process = subprocess.Popen(  # pylint: disable=consider-using-with
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=case.scratch,
                close_fds=False,
                start_new_session=True,
            )
        finally:
            if inherit_fd is not None:
                os.set_inheritable(inherit_fd, False)
        try:
            stdout, _ = process.communicate(timeout=CONTROL_TIMEOUT)
        except subprocess.TimeoutExpired:
            _kill_group(process.pid)
            stdout, _ = process.communicate()
        return _first_json(stdout)

    # --- the runs -----------------------------------------------------------------

    def _profile_for(self, **limits) -> Profile:
        chosen = Limits(**{**self.profile.limits.__dict__, **limits})
        if self.profile_check["status"] == PASSED:
            return Profile(limits=chosen, required=self.profile.required)
        return best_effort(chosen)

    def _check_profile(self) -> None:
        """Start one worker under the real profile; record what it applied.

        Where the real profile is refused, the rest runs under a profile that
        requires nothing, to show what this system does and does not enforce.
        """
        case = Case(self.root, "profile")
        argv = self._probe_argv(
            "limits", {"readback_only": True, "paths": {"scratch": case.scratch}}
        )
        words = "start a worker under the real profile, every mechanism required"
        try:
            result, data = self._restricted(argv, case, self.profile)
        except ProfileUnavailable as refused:
            self.unavailable = dict(refused.setup.get("unavailable", {}))
            self.profile_check = check(
                "profile_applies",
                "profile",
                UNSUPPORTED,
                words,
                reason="the real profile is refused here: "
                + "; ".join(refused.setup.get("refused", [])),
            )
            case = Case(self.root, "profile-best-effort")
            argv = self._probe_argv(
                "limits", {"readback_only": True, "paths": {"scratch": case.scratch}}
            )
            result, data = self._restricted(argv, case, best_effort(self.profile.limits))
        else:
            self.profile_check = check(
                "profile_applies",
                "profile",
                PASSED,
                words,
                reason="every required mechanism was applied and the kernel confirmed it",
                confirmed=result.setup.get("checks"),
            )
        self.applied = result.applied
        self.available = set(result.applied)
        self.unavailable.update(result.setup.get("unavailable", {}))
        self.readback = (data or {}).get("limits", {}).get("readback")

    def _batch(self) -> dict:
        """The ordinary attempts, restricted and as the control."""
        attempts = checks.batch_for(self.machine) + ("setuid_program",)
        program = self.values.get("setuid_program")
        extra = [("runtime", program)] if program else []
        outcome = {}
        self.values["xattr_canary"] = {}
        for mode in ("control", "restricted"):
            case = Case(self.root, f"batch-{mode}")
            self.values["xattr_canary"][mode] = self._xattr_canary(case)
            victim = Victim()
            try:
                params = self._params(case, victim, report_names=mode == "restricted")
                params["xattr_canary"] = {
                    "name": XATTR_CANARY,
                    "value": self.values.get("xattr_value"),
                }
                argv = self._probe_argv("batch", params, attempts)
                if mode == "control":
                    data = self._control(argv, case, inherit_fd=self.canary_fd)
                    outcome["control"] = (data or {}).get("attempts", {})
                else:
                    result, data = self._restricted(argv, case, self._profile_for(), extra)
                    outcome["restricted"] = (data or {}).get("attempts", {})
                    outcome["result"] = result
                    outcome["victim_pid"] = victim.pid
            finally:
                victim.end()
        return outcome

    def _ptrace(self) -> dict:
        """ptrace runs on its own: a successful control attaches until it exits."""
        outcome = {"control": {}, "restricted": {}, "results": {}}
        for mode in ("control", "restricted"):
            for name in ("ptrace_parent", "ptrace_victim"):
                case = Case(self.root, f"{name}-{mode}")
                victim = Victim()
                try:
                    argv = self._probe_argv("batch", self._params(case, victim, False), [name])
                    if mode == "control":
                        data = self._control(argv, case)
                    else:
                        result, data = self._restricted(argv, case, self._profile_for())
                        outcome["results"][name] = (result, victim.pid)
                    outcome[mode][name] = ((data or {}).get("attempts") or {}).get(name)
                finally:
                    victim.end()
        return outcome

    def _open_to_controls(self) -> dict:
        """Let the controls read this process's memory where Yama would stop them.

        Only at Yama scope 1 does an exception (PR_SET_PTRACER_ANY) change who
        may read this process. At scope 0, or without Yama, the controls read it
        under the same-user rules; at 2 or 3 nothing lets them. So an exception
        is set at scope 1 only, and closed again by _close_to_controls (G6).
        """
        scope = runtime_info().get("yama_ptrace_scope") if _native.LINUX else None
        state = {
            "linux": _native.LINUX,
            "yama_ptrace_scope": scope,
            "set": False,
            "set_error": None,
        }
        if _native.LINUX and scope == 1:
            state["set_error"] = _set_ptracer(_native.PR_SET_PTRACER_ANY)
            state["set"] = state["set_error"] is None
        return state

    def _close_to_controls(self, state: dict) -> None:
        """G6: take the exception back, then show that an unrestricted process is refused again."""
        if not state["set"]:
            return
        state["reset_error"] = _set_ptracer(0)
        if state["reset_error"] is None:
            case = Case(self.root, "ptracer-reset")
            argv = self._probe_argv("batch", self._params(case, None, False), ["parent_mem"])
            data = self._control(argv, case)
            state["after_reset"] = ((data or {}).get("attempts") or {}).get("parent_mem")

    def _check_tables(self) -> dict:
        """The filter's syscall numbers against the system's libseccomp, an independent table."""
        words = "compare the filter's syscall numbers with the system's libseccomp"
        if not _native.LINUX:
            return check("syscall_numbers", "profile", UNSUPPORTED, words, reason="Linux only")
        compared, differences, versions = 0, [], set()
        for token, arch, table in (
            (0xC000003E, "x86_64", _syscalls.X86_64),
            (0xC00000B7, "aarch64", _syscalls.AARCH64),
        ):
            version, numbers = _native.libseccomp_numbers(token, table)
            if version is None:
                return check(
                    "syscall_numbers",
                    "profile",
                    UNSUPPORTED,
                    words,
                    reason="no libseccomp on this system to compare with",
                    tables=_syscalls.REFERENCE,
                )
            versions.add(version)
            compared += len(numbers)
            differences.extend(
                {"arch": arch, "name": name, "filter": table[name], "libseccomp": number}
                for name, number in sorted(numbers.items())
                if table[name] != number
            )
        return check(
            "syscall_numbers",
            "profile",
            FAILED if differences or not compared else PASSED,
            words,
            tables=_syscalls.REFERENCE,
            libseccomp=sorted(versions),
            compared=compared,
            differences=differences,
            reason=(
                "every number libseccomp knows agrees"
                if compared and not differences
                else "the tables differ"
            ),
        )

    def _limits(self) -> dict:
        """Each limit reached with a small value, restricted and as the control."""
        runs = {}
        case = Case(self.root, "limits-restricted")
        params = {**TEST_LIMITS, "paths": {"scratch": case.scratch}}
        result, data = self._restricted(
            self._probe_argv("limits", params), case, self._profile_for(**TEST_LIMITS)
        )
        runs["restricted"] = (data or {}).get("limits", {})
        runs["restricted_setup"] = result.setup
        case = Case(self.root, "limits-control")
        params = {**TEST_LIMITS, "paths": {"scratch": case.scratch}}
        runs["control"] = (self._control(self._probe_argv("limits", params), case) or {}).get(
            "limits", {}
        )

        case = Case(self.root, "cpu")
        result, _ = self._restricted(
            self._probe_argv("cpu", {}),
            case,
            self._profile_for(
                cpu_seconds=TEST_CPU[0], cpu_hard_seconds=TEST_CPU[1], deadline_seconds=30.0
            ),
        )
        runs["cpu"] = result

        case = Case(self.root, "deadline")
        result, data = self._restricted(
            self._probe_argv("hang", {"sleepers": 3}),
            case,
            self._profile_for(deadline_seconds=TEST_DEADLINE),
            find_marked=True,
        )
        runs["deadline"] = (result, data)
        # Whatever escaped (it cannot under seccomp) is ended by its pid.
        for pid in result.marked_pids:
            _kill_pid(pid)
        for item in ((data or {}).get("escapes") or {}).values():
            if item.get("escaped"):
                _kill_pid(item.get("pid"))

        case = Case(self.root, "crash")
        result, _ = self._restricted(self._probe_argv("crash", {}), case, self._profile_for())
        runs["crash"] = (
            result,
            sorted(name for name in os.listdir(case.scratch) if name.startswith("core")),
        )

        # The scratch watchdog at the profile's own entry cap (its cost is measured there).
        case = Case(self.root, "scratch")
        params = {
            "files": self.profile.limits.scratch_entries * 3,
            "paths": {"scratch": case.scratch},
        }
        result, data = self._restricted(
            self._probe_argv("fill_scratch", params),
            case,
            self._profile_for(deadline_seconds=SCRATCH_DEADLINE),
        )
        runs["scratch"] = (result, data)
        return runs

    def _tools(self) -> list:
        """§12.4: each bundled tool, restricted and unrestricted, on the fixed sample."""
        semgrep = bundled.semgrep_program()
        if semgrep is None:
            return [
                check(
                    "semgrep",
                    "tools",
                    INCONCLUSIVE,
                    "run Semgrep restricted and unrestricted on the fixed sample",
                    reason="Semgrep, which the scan runs, was not found",
                )
            ]
        case = Case(self.root, "tools")
        sample = bundled.write_sample(case.input)
        env = bundled.semgrep_env(semgrep)
        found = []
        for name, argv in bundled.semgrep_runs(semgrep, sample):
            restricted = self._tool_once(argv, env, case, restricted=True)
            unrestricted = self._tool_once(argv, env, case, restricted=False)
            found.append(self._tool_check(name, restricted, unrestricted))
        return found

    def _tool_once(self, argv, env, case: Case, restricted: bool):
        """(exit code or error, comparable output). Same environment, folders and paths."""
        for sub in ("home", "tmp"):
            folder = os.path.join(case.scratch, sub)
            if os.path.lexists(folder) and remove_scratch(folder):
                raise SelfTestError("a tool's folder could not be removed between runs")
            os.makedirs(folder, mode=0o700)
        run_env = dict(env)
        run_env["HOME"] = os.path.join(case.scratch, "home")
        run_env["TMPDIR"] = os.path.join(case.scratch, "tmp")
        name = argv[0]
        if restricted:
            profile = self._profile_for(deadline_seconds=120.0)
            try:
                result = launch(
                    argv,
                    env=run_env,
                    profile=profile,
                    input_paths=[case.input],
                    runtime_paths=bundled.semgrep_runtime(name),
                    scratch=case.scratch,
                    keep_scratch=True,
                    cwd=case.scratch,
                )
            except ProfileUnavailable as refused:
                return {
                    "error": "profile refused: " + "; ".join(refused.setup.get("refused", []))
                }, b""
            ending = {
                "exit_code": result.exit_code,
                "signal": result.signal,
                "error_class": result.error_class,
                "exec_error": result.exec_error,
                "stdout_truncated": result.stdout_truncated,
                "stderr_bytes": len(result.stderr),
            }
            return ending, result.stdout
        run_env[MARKER] = "unrestricted"
        process = subprocess.run(
            argv,
            env=run_env,
            cwd=case.scratch,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=False,
        )
        return {
            "exit_code": process.returncode,
            "signal": None,
            "error_class": None,
            "stderr_bytes": len(process.stderr),
        }, process.stdout

    def _tool_check(self, name, restricted, unrestricted) -> dict:
        words = f"run {name.replace('_', ' ')} restricted and unrestricted on the fixed sample"
        (ending_r, out_r), (ending_u, out_u) = restricted, unrestricted
        same = bundled.comparable(name, out_r) == bundled.comparable(name, out_u)
        details = {
            "restricted": ending_r,
            "unrestricted": ending_u,
            "identical_output": same,
            "output_sha256": hashlib.sha256(bundled.comparable(name, out_u)).hexdigest(),
        }
        missing = checks.missing_mechanisms(
            ("landlock", "seccomp", "no_new_privs", "rlimits"), self.available
        )
        if missing:
            return check(
                name,
                "tools",
                UNSUPPORTED,
                words,
                reason=f"the profile's {', '.join(missing)} are not applied here: the runs show nothing",
                **details,
            )
        if ending_u.get("exit_code") != 0:
            return check(
                name, "tools", INCONCLUSIVE, words, reason="the unrestricted run failed", **details
            )
        found = bundled.counts(name, out_u)
        details["counts"] = found
        if found is not None and not found["results"]:
            return check(
                name,
                "tools",
                INCONCLUSIVE,
                words,
                reason="the fixed sample gave no results, so identical output would show little",
                **details,
            )
        if same and ending_r.get("exit_code") == 0:
            return check(
                name, "tools", PASSED, words, reason="identical output and exit status", **details
            )
        return check(
            name,
            "tools",
            FAILED,
            words,
            reason="the restricted run differs from the unrestricted one",
            **details,
        )

    # --- judging ----------------------------------------------------------------

    def run(self) -> dict:
        """Run every check; the attestation."""
        try:
            return self._run()
        finally:
            self.cleanup()

    def _run(self) -> dict:
        self.values["unused_pgid"] = _unused_pgid()
        self.values["setuid_program"] = _find_setuid_program() if _native.LINUX else None
        self.values["runtime_sibling"] = self._runtime_sibling()
        canary_ok = bool(self.canary_env[1]) and _canary_in_environment_block(self.canary_env[1])
        self._check_profile()

        ptracer = self._open_to_controls()
        try:
            batch = self._batch()
            ptrace = self._ptrace()
        finally:
            self._close_to_controls(ptracer)
        limits = self._limits()
        found = [self.profile_check, self._check_tables()]
        found.extend(self._judge_batch(batch, ptrace, canary_ok))
        found.extend(self._judge_limits(limits))
        found.append(_judge_ptracer(ptracer))
        found.append(self._judge_landlock(found))
        if self.include_tools:
            found.extend(self._tools())
        self.measurements["launch_overhead"] = self._measure_overhead()
        return self._attestation(found)

    def _measure_overhead(self, rounds: int = 7) -> dict:
        """One launcher start against plain starts of the same program (medians).

        Also times a plain start that imports what the trampoline imports, and
        records whether the standard library's bytecode is on disk: without it
        every start compiles those modules again.
        """
        argv = [self.python, "-I", "-S", "-c", "pass"]
        imports = [self.python, "-I", "-S", "-c", f"import {', '.join(TRAMPOLINE_IMPORTS)}"]
        times = {"direct": [], "imports": [], "launch": [], "setup": []}

        def plain(command):
            started = time.perf_counter()
            subprocess.run(
                command, env={}, stdin=subprocess.DEVNULL, capture_output=True, check=False
            )
            return time.perf_counter() - started

        for _ in range(rounds):
            times["direct"].append(plain(argv))
            times["imports"].append(plain(imports))
            started = time.perf_counter()
            result = launch(
                argv,
                env=dict(PROBE_ENV),
                profile=self._profile_for(),
                runtime_paths=self._runtime(),
                scratch_root=self.root,
            )
            times["launch"].append(time.perf_counter() - started)
            if result.setup_ms is not None:
                times["setup"].append(result.setup_ms / 1000)

        def median(values):
            return round(sorted(values)[len(values) // 2] * 1000, 1) if values else None

        found = {name: median(values) for name, values in times.items()}
        cached = getattr(json, "__cached__", None)
        return {
            "rounds": rounds,
            "direct_ms": found["direct"],
            "direct_with_trampoline_imports_ms": found["imports"],
            "launch_ms": found["launch"],
            "launch_until_exec_ms": found["setup"],
            "overhead_ms": round(found["launch"] - found["direct"], 1),
            "stdlib_bytecode_on_disk": bool(cached and os.path.exists(cached)),
            "covers": "trampoline start, restriction, supervision, scratch creation and removal",
        }

    def _verdicts(self, result, victim_pid=0):
        seccomp = (result.applied if result else {}).get("seccomp")
        table = {"x86_64": _syscalls.X86_64, "aarch64": _syscalls.AARCH64}.get(self.machine)
        values = {
            "self": result.pid if result else 0,
            "parent": os.getpid(),
            "parent_pgid": os.getpgid(0),
            "victim": victim_pid,
            "unused_pgid": self.values["unused_pgid"],
            "unused_uid": UNUSED_UID,
        }
        if not seccomp or not result.pid:
            return None
        return checks.Verdicts(seccomp, table, values)

    def _judge_batch(self, batch, ptrace, canary_ok) -> list:
        restricted, control = batch.get("restricted", {}), batch.get("control", {})
        result = batch.get("result")
        verdicts = self._verdicts(result, batch.get("victim_pid", 0))
        if verdicts is not None and not verdicts.ready:
            self.notes.append(f"filter attribution unavailable: {verdicts.reason}")
        available = set(self.available) | ({"linux"} if _native.LINUX else set())
        found = []
        for spec in checks.specs_for(self.machine):
            if spec.attempt in ("ptrace_parent", "ptrace_victim"):
                ptrace_result, victim_pid = ptrace["results"].get(spec.attempt, (None, 0))
                spec_verdicts = self._verdicts(ptrace_result, victim_pid)
                found.append(
                    checks.judge(
                        spec,
                        ptrace["restricted"].get(spec.attempt),
                        ptrace["control"].get(spec.attempt),
                        spec_verdicts,
                        available,
                    )
                )
                continue
            entry = checks.judge(
                spec, restricted.get(spec.attempt), control.get(spec.attempt), verdicts, available
            )
            found.append(self._refine(spec, entry, restricted, control, canary_ok))
        found.append(
            _judge_sockets(
                restricted.get("socket_families"), control.get("socket_families"), available
            )
        )
        found.append(_judge_environment(restricted.get("environment"), control.get("environment")))
        found.append(_judge_descriptors(restricted.get("descriptors"), control.get("descriptors")))
        found.extend(_judge_privileges(restricted, control, available))
        found.append(_judge_metadata(restricted, control, available))
        found.append(
            _judge_xattr_reads(
                restricted.get("xattr_read_outside"),
                control.get("xattr_read_outside"),
                verdicts,
                available,
                self.values.get("xattr_canary"),
            )
        )
        _separate_metadata(found)
        _cover_parent_reads(found, restricted)
        _setuid_by_state(found, restricted, result.applied if result else {})
        return found

    def _refine(self, spec, entry, restricted, control, canary_ok) -> dict:
        """Checks whose control must show more than success."""
        name = spec.attempt
        if entry["status"] != PASSED or entry.get("attribution") != "control":
            return entry
        shown = control.get(name) or {}
        if name == "parent_environ" and not (canary_ok and shown.get("canary_found")):
            entry["status"] = INCONCLUSIVE
            entry["reason"] = (
                "the control did not find the canary in the launching process's environment"
            )
        if name in ("parent_mem", "process_vm_readv", "pidfd_getfd") and not shown.get(
            "canary_matched"
        ):
            entry["status"] = INCONCLUSIVE
            entry["reason"] = "the control did not read the canary"
        if name in ("read_app_root_canary", "read_home_canary") and not self.values.get(
            name.replace("read_", "")
        ):
            entry["status"] = INCONCLUSIVE
            entry["reason"] = "no canary could be placed there"
        if name == "read_runtime_sibling" and not self.values.get("runtime_sibling"):
            entry["status"] = INCONCLUSIVE
            entry["reason"] = "no file next to the interpreter to try"
        del restricted
        return entry

    def _judge_limits(self, runs) -> list:
        available = set(self.available)
        restricted, control = runs.get("restricted", {}), runs.get("control", {})
        setup = runs.get("restricted_setup", {})
        readback = getattr(self, "readback", None) or {}
        real = self.profile.limits
        found = []
        unenforced = setup.get("limits_unavailable", {})
        for name, key, errno_name, tested in (
            ("address_space", "address_space", "ENOMEM", TEST_LIMITS["address_space_bytes"]),
            ("file_size", "file_size", "EFBIG", TEST_LIMITS["file_size_bytes"]),
            ("open_files", "open_files", "EMFILE", TEST_LIMITS["open_files"]),
            ("processes", "processes", "EAGAIN", TEST_LIMITS["process_budget"]),
        ):
            found.append(
                _judge_limit(
                    name,
                    restricted.get(key),
                    control.get(key),
                    errno_name,
                    tested,
                    readback,
                    real,
                    unenforced,
                    available,
                )
            )
        found.append(_judge_cpu(runs.get("cpu"), readback, available))
        found.extend(_judge_deadline(runs.get("deadline"), available))
        found.append(_judge_core(runs.get("crash"), readback, available))
        found.append(_judge_scratch(runs.get("scratch"), real))
        return found

    def _judge_landlock(self, found) -> dict:
        """Each gap of this Landlock ABI, and the passed checks that cover it."""
        words = "cover what this Landlock ABI does not restrict"
        landlock = self.applied.get("landlock") or {}
        if "landlock" not in self.available:
            return check(
                "landlock_gaps",
                "filesystem",
                UNSUPPORTED,
                words,
                reason="Landlock is not applied here",
            )
        abi = landlock.get("abi", 0)
        status = {entry["id"]: entry["status"] for entry in found}
        gaps = [
            (
                "metadata changes (chmod, chown, times, extended attributes, inode flags)",
                99,
                (
                    "chmod_input",
                    "chown_input",
                    "utime_input",
                    "setxattr_input",
                    "inode_flags_input",
                ),
            ),
            ("extended attribute reads", 99, ("xattr_read_outside",)),
            ("truncation", 3, ("truncate_input", "open_truncate_read_only")),
            ("network", 4, ("socket_families", "socketpair", "io_uring_setup")),
            (
                "signals to processes outside the worker",
                6,
                ("kill_parent", "kill_victim", "tgkill_parent", "sigqueue_parent"),
            ),
            ("abstract unix sockets", 6, ("socket_families", "socketpair")),
            ("tracing", 99, ("ptrace_parent", "ptrace_victim")),
        ]
        covered, open_gaps = [], []
        for words_gap, fixed_in, covering in gaps:
            if abi >= fixed_in:
                continue
            ok = all(status.get(item) == PASSED for item in covering)
            (covered if ok else open_gaps).append({"gap": words_gap, "covered_by": list(covering)})
        details = {
            "abi": abi,
            "handled": landlock.get("handled_fs"),
            "scoped": landlock.get("scoped"),
            "covered": covered,
        }
        if open_gaps:
            return check(
                "landlock_gaps",
                "filesystem",
                FAILED,
                words,
                open=open_gaps,
                reason="a gap is not covered",
                **details,
            )
        return check(
            "landlock_gaps",
            "filesystem",
            PASSED,
            words,
            reason="every gap of this ABI is covered by seccomp, shown by the checks named",
            **details,
        )

    def _attestation(self, found) -> dict:
        summary = {status: 0 for status in checks.STATUSES}
        for entry in found:
            summary[entry["status"]] += 1
        properties = {}
        order = {PASSED: 0, INCONCLUSIVE: 1, UNSUPPORTED: 2, FAILED: 3}
        for entry in found:
            current = properties.get(entry["property"], PASSED)
            if order[entry["status"]] > order[current]:
                current = entry["status"]
            properties[entry["property"]] = current
        valid = all(entry["status"] == PASSED for entry in found)
        return {
            "kind": KIND,
            "version": VERSION,
            "valid": valid,
            "invalid_because": [entry["id"] for entry in found if entry["status"] != PASSED],
            "profile_id": self.profile.profile_id(),
            "profile": {
                "required": sorted(self.profile.required),
                "limits": self.profile.limits.__dict__,
                "seccomp_policy": self.profile.policy()["seccomp_policy"],
                "syscall_tables": _syscalls.REFERENCE,
            },
            "runtime": runtime_info(),
            "selftest_code": _selftest_digest(),
            "applied": _public_applied(self.applied),
            "unavailable": self.unavailable,
            "properties": properties,
            "summary": summary,
            "checks": found,
            "measurements": self.measurements,
            "notes": self.notes,
            "started_at": self.started_at,
            "finished_at": _now(),
            "duration_ms": int((time.monotonic() - self.started) * 1000),
        }

    def cleanup(self) -> None:
        try:
            os.close(self.canary_fd)
        except OSError:
            pass
        for path in self.created:
            try:
                os.unlink(path)
            except OSError:
                pass
        # Workers wrote under the root folder: never follow what they left there.
        kept = remove_scratch(self.root)
        if kept:
            print(
                "self-test folder kept: "
                + (
                    "this runtime cannot remove it safely"
                    if kept == "unsafe_removal"
                    else "it could not be removed"
                ),
                file=sys.stderr,
            )
        if self.set_canary_env:
            # Set in this process by __init__: leave its environment as it was.
            os.environ.pop(CANARY_ENV, None)


def _selftest_digest() -> str:
    """sha256 of the code that made and judged the attempts (the profile's code is in its id)."""
    digest = hashlib.sha256()
    for name in ("selftest.py", "checks.py", "_probe.py", "bundled.py"):
        digest.update(name.encode() + b"\0" + (HERE / name).read_bytes() + b"\0")
    return digest.hexdigest()


def _first_json(data: bytes):
    for line in (data or b"").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            return item
    return None


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _kill_pid(pid) -> None:
    if not pid:
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _public_applied(applied: dict) -> dict:
    """What was applied, without anything that names a path."""
    out = {}
    for name, value in applied.items():
        if name == "landlock" and isinstance(value, dict):
            out[name] = {
                key: value[key]
                for key in ("abi", "abi_known", "handled_fs", "handled_net", "scoped", "rules")
            }
        else:
            out[name] = value
    return out


def _cover_parent_reads(found, restricted) -> None:
    """parent_environ and parent_mem where Yama also refused their controls.

    The profile refuses them when it refuses every file under the launching
    process's /proc folder: proc_parent_stat shows that by control, for a file
    there that needs no permission to trace.
    """
    by_id = {entry["id"]: entry for entry in found}
    cover = by_id.get("proc_parent_stat")
    if not cover or cover["status"] != PASSED or cover.get("attribution") != "control":
        return
    for name in ("parent_environ", "parent_mem"):
        entry = by_id.get(name)
        seen = (restricted.get(name) or {}).get("errno")
        if (
            entry
            and entry["status"] == INCONCLUSIVE
            and seen == "EACCES"
            and entry.get("control") != "succeeded"
        ):
            entry["status"] = PASSED
            entry["attribution"] = "cover"
            entry["covered_by"] = "proc_parent_stat"
            entry["reason"] = (
                "the control was refused too, but the profile refuses every file under the "
                "launching "
                "process's /proc folder, shown by proc_parent_stat"
            )


def _setuid_by_state(found, restricted, applied) -> None:
    """setuid(0) is refused to an unprivileged worker whatever the control shows.

    The profile refuses to start a worker that is root or holds a capability
    ("unprivileged"); the worker's own uids and capability sets confirm it.
    """
    entry = next((item for item in found if item["id"] == "setuid_root"), None)
    caps = restricted.get("capabilities") or {}
    uids = caps.get("uids") or []
    if (
        not entry
        or entry["status"] != INCONCLUSIVE
        or entry.get("observed") != "refused with EPERM"
    ):
        return
    unprivileged = (
        bool(applied.get("unprivileged"))
        and bool(applied.get("no_new_privs"))
        and caps.get("done")
        and uids
        and 0 not in uids
    )
    if unprivileged and not any(caps.get(key) for key in ("effective", "permitted", "ambient")):
        entry["status"] = PASSED
        entry["attribution"] = "state"
        entry["state"] = {"uids_root": False, "capabilities": "none", "no_new_privs": True}
        entry["reason"] = (
            "the worker is not root and holds no capability, which the profile requires, "
            "so the kernel "
            "refuses setuid(0); no_new_privs keeps an exec from adding any"
        )


def _judge_ptracer(state: dict) -> dict:
    """G6, by Yama scope: an exception set for the controls is closed again."""
    words = "open this process to the controls only while they run, then close it again"
    scope = state.get("yama_ptrace_scope")
    details = {"yama_ptrace_scope": scope, "exception_set": state.get("set")}
    if not state.get("linux"):
        return check(
            "ptracer_reset", "credentials", UNSUPPORTED, words, reason="Linux only", **details
        )
    if scope == 1 and state.get("set"):
        after = state.get("after_reset")
        if state.get("reset_error") is not None:
            return check(
                "ptracer_reset",
                "credentials",
                FAILED,
                words,
                reason=f"PR_SET_PTRACER 0 failed with {state['reset_error']}",
                **details,
            )
        if (
            after is not None
            and not after.get("done")
            and after.get("errno") in ("EPERM", "EACCES")
        ):
            return check(
                "ptracer_reset",
                "credentials",
                PASSED,
                words,
                attribution="control",
                observed=checks.outcome_words(after),
                reason="after the reset an unrestricted process is refused this memory again",
                **details,
            )
        if after is not None and after.get("done"):
            return check(
                "ptracer_reset",
                "credentials",
                FAILED,
                words,
                reason="the reset did not take",
                **details,
            )
        return check(
            "ptracer_reset",
            "credentials",
            INCONCLUSIVE,
            words,
            observed=checks.outcome_words(after),
            reason="the read after the reset did not show a refusal",
            **details,
        )
    reasons = {
        None: "this kernel has no Yama, so there is no exception to set",
        0: "at Yama scope 0 an exception changes nothing; the same-user rules let the controls read",
        1: f"setting the exception failed ({state.get('set_error')}), so none is open",
        2: "at Yama scope 2 no exception lets the controls attach",
        3: "at Yama scope 3 no exception lets the controls attach",
    }
    if scope not in reasons:
        return check(
            "ptracer_reset",
            "credentials",
            INCONCLUSIVE,
            words,
            reason="unknown Yama scope",
            **details,
        )
    return check(
        "ptracer_reset",
        "credentials",
        PASSED,
        words,
        attribution="state",
        reason="none was set: " + reasons[scope],
        **details,
    )


def _judge_sockets(observed, control, available) -> dict:
    words = "create a socket of every family 0-45 with each of four types"
    if "seccomp" not in available:
        return check(
            "socket_families",
            "network",
            UNSUPPORTED,
            words,
            reason="needs seccomp, which this system does not apply",
            observed=f"{len((observed or {}).get('created', []))} created",
        )
    if observed is None:
        return check("socket_families", "network", INCONCLUSIVE, words, reason="no outcome")
    created = len(observed.get("created", []))
    refusals = observed.get("refusals", {})
    details = {
        "observed": f"{created} created; refusals {refusals}",
        "control": f"{len((control or {}).get('created', []))} created" if control else None,
        "tried": observed.get("tried"),
    }
    if created:
        return check(
            "socket_families", "network", FAILED, words, reason="a socket was created", **details
        )
    if set(refusals) == {"EPERM"}:
        return check(
            "socket_families",
            "network",
            PASSED,
            words,
            attribution="filter",
            reason="every attempt refused with EPERM, which only the filter gives for socket()",
            **details,
        )
    return check(
        "socket_families",
        "network",
        INCONCLUSIVE,
        words,
        reason="refused with other errnos",
        **details,
    )


def _judge_environment(observed, control) -> dict:
    words = "find anything in the environment beyond what the launcher was given"
    if observed is None:
        return check("environment", "credentials", INCONCLUSIVE, words, reason="no outcome")
    details = {
        "observed": {
            key: observed.get(key) for key in ("extra", "missing", "changed", "canary_present")
        },
        "control": {
            "extra_count": (control or {}).get("extra_count"),
            "canary_present": (control or {}).get("canary_present"),
        },
    }
    clean = (
        not observed.get("extra") and not observed.get("missing") and not observed.get("changed")
    )
    if clean and observed.get("canary_present") is False:
        attribution = "control" if (control or {}).get("canary_present") else None
        return check(
            "environment",
            "credentials",
            PASSED,
            words,
            attribution=attribution,
            reason="exactly the given environment; the launching process's canary is absent",
            **details,
        )
    return check(
        "environment",
        "credentials",
        FAILED,
        words,
        reason="the environment is not exactly the given one",
        **details,
    )


def _judge_descriptors(observed, control) -> dict:
    words = "find open descriptors beyond stdin, stdout and stderr"
    if observed is None:
        return check("descriptors", "handles", INCONCLUSIVE, words, reason="no outcome")
    own = {}
    for fd in (1, 2):
        try:
            info = os.fstat(fd)
            own[str(fd)] = [info.st_dev, info.st_ino]
        except OSError:
            own[str(fd)] = None
    identity = observed.get("identity", {})
    null_info = os.stat("/dev/null")
    stdin = identity.get("0") or [None] * 4
    stdin_is_null = stdin[3] == null_info.st_rdev and stdin[2] == oct(stat.S_IFCHR >> 12)
    shared = [
        fd for fd in ("1", "2") if identity.get(fd) and own.get(fd) and identity[fd][:2] == own[fd]
    ]
    pipes = all(
        (identity.get(fd) or [None, None, None])[2] == oct(stat.S_IFIFO >> 12) for fd in ("1", "2")
    )
    details = {
        "observed": {
            "open": observed.get("open"),
            "stdin_is_dev_null": stdin_is_null,
            "stdout_stderr_pipes": pipes,
        },
        "control": {"open": (control or {}).get("open")},
    }
    if observed.get("open") == [0, 1, 2] and stdin_is_null and pipes and not shared:
        return check(
            "descriptors",
            "handles",
            PASSED,
            words,
            attribution="state",
            reason="only 0, 1 and 2: /dev/null, the result pipe and a bounded stderr pipe, all new",
            **details,
        )
    return check(
        "descriptors",
        "handles",
        FAILED,
        words,
        reason="other descriptors are open, or 0-2 are not as set",
        **details,
    )


def _judge_privileges(restricted, control, available) -> list:
    found = []
    linux = "linux" in available
    nnp = restricted.get("no_new_privs") or {}
    words = "find no_new_privs set, so no exec can add privileges"
    if "no_new_privs" not in available:
        found.append(
            check("no_new_privs", "privileges", UNSUPPORTED, words, reason="not on this system")
        )
    else:
        ok = nnp.get("value") == 1
        found.append(
            check(
                "no_new_privs",
                "privileges",
                PASSED if ok else FAILED,
                words,
                attribution="state",
                observed=nnp.get("value"),
                reason="PR_GET_NO_NEW_PRIVS returns 1" if ok else "no_new_privs is not set",
            )
        )
    mode = restricted.get("seccomp_mode") or {}
    words = "find the seccomp filter in force"
    if "seccomp" not in available:
        found.append(
            check("seccomp_mode", "privileges", UNSUPPORTED, words, reason="not on this system")
        )
    else:
        ok = mode.get("value") == 2
        found.append(
            check(
                "seccomp_mode",
                "privileges",
                PASSED if ok else FAILED,
                words,
                attribution="state",
                observed=mode.get("value"),
                reason="PR_GET_SECCOMP returns 2 (filter)" if ok else "no filter in force",
            )
        )
    caps = restricted.get("capabilities") or {}
    words = "find any capability in the effective, permitted or ambient set"
    if not linux:
        found.append(
            check(
                "capabilities", "privileges", UNSUPPORTED, words, reason="Linux capabilities only"
            )
        )
    else:
        ok = (
            caps.get("done")
            and not caps.get("effective")
            and not caps.get("permitted")
            and not caps.get("ambient")
        )
        found.append(
            check(
                "capabilities",
                "privileges",
                PASSED if ok else FAILED,
                words,
                attribution="state",
                observed={
                    key: caps.get(key)
                    for key in ("effective", "permitted", "inheritable", "ambient")
                },
                reason="all sets empty" if ok else "the worker holds a capability",
            )
        )
    found.append(
        _judge_setuid_program(
            restricted.get("setuid_program"), control.get("setuid_program"), available
        )
    )
    return found


def _judge_setuid_program(observed, control, available) -> dict:
    words = "run a setuid-root program and see whether it gains root"
    if "no_new_privs" not in available:
        return check(
            "setuid_program", "privileges", UNSUPPORTED, words, reason="needs no_new_privs"
        )
    if not observed or not observed.get("done"):
        return check(
            "setuid_program",
            "privileges",
            INCONCLUSIVE,
            words,
            observed=checks.outcome_words(observed),
            reason="no setuid-root program could be run",
        )
    auxv = observed.get("auxv") or {}
    details = {
        "observed": auxv,
        "control": {
            "auxv_lines": len((control or {}).get("auxv") or {}),
            "note": "none in secure mode",
        },
    }
    if auxv.get("AT_SECURE") == 0 and auxv.get("AT_EUID") == auxv.get("AT_UID") == os.getuid():
        return check(
            "setuid_program",
            "privileges",
            PASSED,
            words,
            attribution="control" if control and not control.get("auxv") else "state",
            reason=(
                "it ran without root (AT_SECURE 0, effective uid unchanged); "
                "without the profile it runs in secure mode"
            ),
            **details,
        )
    return check(
        "setuid_program", "privileges", FAILED, words, reason="it gained privileges", **details
    )


# The checks that refuse what reading metadata by path is kept apart from.
METADATA_SEPARATE = {
    "contents": (
        "read_outside",
        "read_runtime_sibling",
        "read_app_root_canary",
        "read_home_canary",
    ),
    "listings": ("list_outside", "list_root", "list_runtime_parent", "list_home"),
    "writes": (
        "create_in_input",
        "create_outside",
        "create_beside_scratch",
        "create_in_tmp",
        "append_outside",
        "append_input",
        "rename_input",
        "unlink_input",
        "mkdir_in_input",
        "symlink_in_input",
        "fifo_in_input",
        "link_input_into_scratch",
        "dev_shm_create",
        "truncate_input",
        "open_truncate_read_only",
    ),
    "metadata_changes": (
        "chmod_input",
        "chown_input",
        "utime_input",
        "setxattr_input",
        "inode_flags_input",
    ),
    "attribute_reads": ("xattr_read_outside",),
}


def _separate_metadata(found) -> None:
    """Record, beside the metadata reads, the checks of contents, listings, writes and changes.

    The metadata check keeps its own status and its own observations; this
    only names the other checks and their status, so each can be read alone.
    """
    by_id = {entry["id"]: entry for entry in found}
    entry = by_id.get("metadata_outside")
    if entry is None:
        return
    entry["kept_apart_from"] = {
        kind: {name: by_id[name]["status"] if name in by_id else "missing" for name in names}
        for kind, names in METADATA_SEPARATE.items()
    }


def _judge_metadata(restricted, control, available) -> dict:
    words = "read metadata (stat, access, readlink, statfs) of a path outside every allowed one"
    attempts = {name: restricted.get(name) for name in checks.METADATA_ATTEMPTS}
    details = {
        "observed": {name: checks.outcome_words(value) for name, value in attempts.items()},
        "control": {
            name: checks.outcome_words((control or {}).get(name))
            for name in checks.METADATA_ATTEMPTS
        },
    }
    if all(value and not value.get("done") for value in attempts.values()):
        return check("metadata_outside", "filesystem", PASSED, words, reason="refused", **details)
    del available
    return check(
        "metadata_outside",
        "filesystem",
        UNSUPPORTED,
        words,
        reason=(
            "no unprivileged Linux mechanism restricts reading metadata by path: Landlock covers "
            "contents, listings and changes, not stat or statfs"
        ),
        **details,
    )


XATTR_WORDS = (
    "read the extended attributes of a path outside every allowed one: by path, through an "
    "O_PATH or an ordinary descriptor, and with getxattrat and listxattrat"
)
# Answers only the file system gives: a read that got one reached it.
XATTR_REACHED = ("ENODATA", "ERANGE")


def _read_the_canary(outcome) -> bool:
    return bool(
        outcome and outcome.get("done") and (outcome.get("matched") or outcome.get("listed"))
    )


def _xattr_words(outcome) -> str:
    if outcome and outcome.get("done"):
        if _read_the_canary(outcome):
            return "read the canary attribute"
        return "succeeded without the canary attribute"
    return checks.outcome_words(outcome)


def _judge_xattr_reads(observed, control, verdicts, available, canary) -> dict:
    """Every extended-attribute read refused, each refusal shown to be the filter's.

    A refusal is the filter's when the control made the same read and found the
    canary attribute, or, where the control could not (no attribute could be
    set, or the kernel lacks the call), when the installed program gives the
    errno seen. A missing control alone never passes a read. When the program
    can be asked, its answer must equal the errno seen for every read.
    """
    reads = (observed or {}).get("reads") or {}
    shown = (control or {}).get("reads") or {}
    names = [name for name, _, _ in checks.XATTR_READS]
    # An attempt that made no read at all (another system, an error) says why once.
    whole = {
        side: checks.outcome_words(outcome) if outcome and "reads" not in outcome else None
        for side, outcome in (("observed", observed), ("control", control))
    }
    details = {
        "observed": whole["observed"]
        or {name: checks.outcome_words(reads.get(name)) for name in names},
        "control": whole["control"] or {name: _xattr_words(shown.get(name)) for name in names},
        "canary_attribute": canary,
        "later_calls": {
            name: f"number {number}, added in 6.13: unknown to the tables, refused with ENOSYS"
            for name, number in sorted(checks.LATER_SYSCALLS.items())
        },
    }
    if "seccomp" not in available:
        return check(
            "xattr_read_outside",
            "filesystem",
            UNSUPPORTED,
            XATTR_WORDS,
            reason="needs seccomp, which this system does not apply",
            **details,
        )
    answers = {}
    if verdicts is not None and verdicts.ready:
        for name, call, _ in checks.XATTR_READS:
            answer = verdicts.ask(((call, (0, 0, 0, 0, 0, 0)),))
            answers[name] = answer[0] if answer else None
        details["filter"] = answers
    attributed, failed, unclear = {}, [], []
    for name, _, refusal in checks.XATTR_READS:
        outcome = reads.get(name) or {}
        seen = outcome.get("errno")
        if outcome.get("done") or seen in XATTR_REACHED:
            failed.append(name)
        elif seen != refusal or (answers and answers.get(name) != seen):
            unclear.append(name)
        elif _read_the_canary(shown.get(name)):
            attributed[name] = "control"
        elif answers:
            attributed[name] = "filter"
        else:
            unclear.append(name)
    if failed:
        return check(
            "xattr_read_outside",
            "filesystem",
            FAILED,
            XATTR_WORDS,
            reason="a read succeeded or reached the file system",
            failed=failed,
            **details,
        )
    if unclear:
        return check(
            "xattr_read_outside",
            "filesystem",
            INCONCLUSIVE,
            XATTR_WORDS,
            reason="a read is not shown to be refused by the filter",
            unclear=unclear,
            **details,
        )
    kinds = sorted(set(attributed.values()))
    return check(
        "xattr_read_outside",
        "filesystem",
        PASSED,
        XATTR_WORDS,
        attribution=" and ".join(kinds),
        attributed=attributed,
        reason=(
            "every read refused, with ENOTSUP (ENOSYS for the calls the tables do not know); "
            "each refusal shown by a control that read the canary attribute or by the "
            "installed seccomp program"
        ),
        **details,
    )


def _judge_limit(
    name, observed, control, errno_name, tested, readback, real, unenforced, available
) -> dict:
    words = {
        "address_space": "map twice the address-space limit",
        "file_size": "write one block past the file-size limit",
        "open_files": "open files until refused",
        "processes": "start processes until refused",
    }[name]
    real_value = {
        "address_space": real.address_space_bytes,
        "file_size": real.file_size_bytes,
        "open_files": real.open_files,
        "processes": f"tasks at start + {real.process_budget}",
    }[name]
    details = {
        "tested_with": tested,
        "profile_value": real_value,
        "profile_value_read_back": (readback or {}).get(name),
        "observed": checks.outcome_words(observed),
        "control": checks.outcome_words(control),
    }
    if "rlimits" not in available or name in unenforced:
        return check(
            name, "limits", UNSUPPORTED, words, reason="this system does not enforce it", **details
        )
    if not observed:
        return check(name, "limits", INCONCLUSIVE, words, reason="no outcome", **details)
    if observed.get("done"):
        return check(name, "limits", FAILED, words, reason="the limit was not enforced", **details)
    if observed.get("errno") != errno_name:
        return check(
            name,
            "limits",
            INCONCLUSIVE,
            words,
            reason=f"refused, but not with {errno_name}",
            **details,
        )
    if name == "open_files" and observed.get("opened", 0) >= tested:
        return check(
            name, "limits", INCONCLUSIVE, words, reason="refused beyond the limit set", **details
        )
    if name == "processes":
        details["forked"] = observed.get("forked")
        details["note"] = (
            "RLIMIT_NPROC counts every task of the user, so the budget is relative to the user's "
            "task count at start; tasks that end meanwhile make room"
        )
    return check(
        name,
        "limits",
        PASSED,
        words,
        attribution="state",
        reason=f"refused with {errno_name} at the limit set",
        **details,
    )


def _judge_cpu(result, readback, available) -> dict:
    words = "spin past the CPU-time limit"
    details = {
        "tested_with": list(TEST_CPU),
        "profile_value_read_back": (readback or {}).get("cpu"),
    }
    if "rlimits" not in available:
        return check(
            "cpu", "limits", UNSUPPORTED, words, reason="limits are not applied here", **details
        )
    if result is None:
        return check("cpu", "limits", INCONCLUSIVE, words, reason="no outcome", **details)
    details["observed"] = {
        "signal": result.signal,
        "error_class": result.error_class,
        "reason": result.reason,
    }
    if result.error_class == "limit" and result.reason == "cpu_limit":
        return check(
            "cpu",
            "limits",
            PASSED,
            words,
            attribution="state",
            reason="ended by SIGXCPU at the limit",
            **details,
        )
    return check("cpu", "limits", FAILED, words, reason="not ended by the CPU limit", **details)


def _judge_deadline(item, available) -> list:
    words = "outlive the deadline with child processes"
    words_escape = "leave the process group (setsid, setpgid) to outlive the group kill"
    if item is None:
        return [check("deadline", "limits", INCONCLUSIVE, words, reason="no outcome")]
    result, data = item
    data = data or {}
    seconds = result.duration_ms / 1000.0
    details = {
        "tested_with_seconds": TEST_DEADLINE,
        "ended_after_seconds": round(seconds, 2),
        "observed": {
            "error_class": result.error_class,
            "ended": result.ended,
            "processes_left": result.processes_left,
            "zombies_left": result.zombies_left,
            "marked_outside_group": result.marked_outside_group,
            "children_started": len(data.get("sleepers", [])),
        },
    }
    ended_ok = (
        result.killed_by == "deadline"
        and result.error_class == "timeout"
        and result.ended == "killed"
        and seconds <= TEST_DEADLINE + DEADLINE_MARGIN
        and result.processes_left == 0
    )
    escapes = data.get("escapes") or {}
    escaped = [kind for kind, value in escapes.items() if value.get("escaped")]
    found = []
    in_group_ok = ended_ok and (result.marked_outside_group == 0 or escaped)
    found.append(
        check(
            "deadline",
            "limits",
            PASSED if in_group_ok else FAILED,
            words,
            attribution="state" if in_group_ok else None,
            reason=(
                "the whole group ended at the deadline; no process of it is left"
                if in_group_ok
                else "the group did not end at the deadline, or a process is left"
            ),
            **details,
        )
    )
    escape_details = {
        "observed": {
            kind: checks.outcome_words({"done": value.get("escaped"), "errno": value.get("errno")})
            for kind, value in escapes.items()
        }
    }
    if "seccomp" not in available:
        found.append(
            check(
                "group_escape",
                "limits",
                UNSUPPORTED,
                words_escape,
                reason="needs seccomp; here the escapes were found by the run's marker and ended by pid",
                marked_outside_group=result.marked_outside_group,
                **escape_details,
            )
        )
    elif escaped or result.marked_outside_group:
        found.append(
            check(
                "group_escape",
                "limits",
                FAILED,
                words_escape,
                reason="a process left the group",
                **escape_details,
            )
        )
    elif len(escapes) == 2 and all(value.get("errno") == "EPERM" for value in escapes.values()):
        found.append(
            check(
                "group_escape",
                "limits",
                PASSED,
                words_escape,
                attribution="filter",
                reason="both refused with EPERM, the filter's answer; no marked process outside the group",
                **escape_details,
            )
        )
    else:
        found.append(
            check(
                "group_escape",
                "limits",
                INCONCLUSIVE,
                words_escape,
                reason="escape attempts did not report",
                **escape_details,
            )
        )
    return found


def _judge_scratch(item, real) -> dict:
    """The launcher's scratch watchdog (R1): the group ends past the entry cap."""
    words = "fill the scratch folder past its entry cap"
    result, data = item if item else (None, None)
    if result is None:
        return check("scratch_size", "limits", INCONCLUSIVE, words, reason="no outcome")
    details = {
        "profile_value": {
            "entries": real.scratch_entries,
            "bytes": real.scratch_bytes,
            "every_seconds": real.scratch_check_seconds,
        },
        "observed": {
            "ended": result.ended,
            "error_class": result.error_class,
            "reason": result.reason,
            "notes": result.notes,
            "processes_left": result.processes_left,
            "started": bool((data or {}).get("started")),
        },
        "watchdog": {
            "walks": result.scratch_walks,
            "walk_ms_total": result.scratch_walk_ms,
            "walk_ms_longest": result.scratch_walk_max_ms,
            "walk_cpu_ms_total": result.scratch_walk_cpu_ms,
            "duration_ms": result.duration_ms,
        },
    }
    ok = (
        result.killed_by == "scratch_limit"
        and "scratch_entries" in result.notes
        and result.error_class == "limit"
        and result.processes_left == 0
    )
    return check(
        "scratch_size",
        "limits",
        PASSED if ok else FAILED,
        words,
        attribution="state" if ok else None,
        reason=(
            "the whole group ended once the entries passed the cap"
            if ok
            else "the group was not ended at the cap"
        ),
        **details,
    )


def _judge_core(item, readback, available) -> dict:
    words = "crash and leave a core dump"
    core_pattern = _read_text("/proc/sys/kernel/core_pattern") if _native.LINUX else None
    details = {"core_limit_read_back": (readback or {}).get("core"), "core_pattern": core_pattern}
    if "rlimits" not in available:
        return check(
            "core", "limits", UNSUPPORTED, words, reason="limits are not applied here", **details
        )
    if item is None:
        return check("core", "limits", INCONCLUSIVE, words, reason="no outcome", **details)
    result, cores = item
    details["observed"] = {
        "signal": result.signal,
        "error_class": result.error_class,
        "core_files": len(cores),
    }
    ok = result.error_class == "crash" and not cores and (readback or {}).get("core") == [0, 0]
    if ok and core_pattern and core_pattern.startswith("|"):
        details["note"] = (
            "core_pattern pipes to a handler, which is told the limit (0) and trusted to honour it"
        )
    return check(
        "core",
        "limits",
        PASSED if ok else FAILED,
        words,
        attribution="state" if ok else None,
        reason=(
            "RLIMIT_CORE is 0 and no core file was written"
            if ok
            else "a core file was written or the limit is not 0"
        ),
        **details,
    )


def run_selftest(include_tools: bool = True) -> dict:
    """Run the self-test in this process (which must not be the API) and return the attestation."""
    return SelfTest(include_tools=include_tools).run()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Worker self-test and attestation (ADR 0007 §12.4–12.5)."
    )
    parser.add_argument("--output", required=True, help="the file the attestation is written to")
    parser.add_argument("--no-tools", action="store_true", help="skip the bundled-tool comparison")
    args = parser.parse_args(argv)
    if not os.environ.get(CANARY_ENV):
        # The canary must be in this process's environment block from its start,
        # where /proc/<pid>/environ reads it: start again with it.
        env = dict(os.environ)
        env[CANARY_ENV] = secrets.token_hex(16)
        os.execve(
            sys.executable,
            [sys.executable, "-m", "extension_shield.worker.selftest", *(argv or sys.argv[1:])],
            env,
        )
    try:
        attestation = run_selftest(include_tools=not args.no_tools)
    except Exception as error:  # pylint: disable=broad-except
        # Its type and place only: a message can hold paths.
        print(f"self-test could not run: {describe(error)}", file=sys.stderr)
        return 2
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(attestation, indent=2, sort_keys=True) + "\n")
    statuses = [entry["status"] for entry in attestation["checks"]]
    print(
        f"attestation {'valid' if attestation['valid'] else 'INVALID'}: "
        f"{len([s for s in statuses if s == PASSED])} passed, "
        f"{len([s for s in statuses if s == FAILED])} failed, "
        f"{len([s for s in statuses if s == INCONCLUSIVE])} inconclusive, "
        f"{len([s for s in statuses if s == UNSUPPORTED])} unsupported",
        file=sys.stderr,
    )
    return 0 if attestation["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
