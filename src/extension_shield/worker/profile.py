"""The worker profile: its limits, the mechanisms it requires, and its paths.

A profile is a policy, the same on every machine; the paths a launch may use are
given per launch, by role. Its id is a digest of the limits, the mechanisms,
the rights of each path role, the seccomp policy and the code that applies
them, so a change to any of them is a new profile.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import sysconfig
from dataclasses import asdict, dataclass, field
from pathlib import Path

from extension_shield.worker import _seccomp, _syscalls

KIB = 1 << 10
MIB = 1 << 20
GIB = 1 << 30

HERE = Path(__file__).resolve().parent
TRAMPOLINE = HERE / "_trampoline.py"
CODE_FILES = (
    "_native.py",
    "_seccomp.py",
    "_syscalls.py",
    "_trampoline.py",
    "launcher.py",
    "profile.py",
)

# Every mechanism a launch can apply. A profile requires some of them: a launch
# that cannot apply one it requires starts nothing.
MECHANISMS = ("process_group", "no_new_privs", "landlock", "seccomp", "rlimits", "unprivileged")

# What each path role may do under Landlock. Rights the running kernel's ABI
# does not have are left out, and a file (not a folder) keeps only file rights.
ROLE_RIGHTS = {
    # The worker's own program, its interpreter and libraries.
    "runtime": ("read_file", "read_dir", "execute"),
    # What the worker analyses.
    "input": ("read_file", "read_dir"),
    # The worker's own folder: everything except running what it writes there.
    "scratch": (
        "read_file",
        "read_dir",
        "write_file",
        "remove_dir",
        "remove_file",
        "make_dir",
        "make_reg",
        "make_sym",
        "make_fifo",
        "refer",
        "truncate",
    ),
    "device_read_write": ("read_file", "write_file", "truncate"),
    "read_only_file": ("read_file",),
}

# Files every worker may use, when they exist.
SYSTEM_FILES = (
    ("device_read_write", "/dev/null"),
    ("read_only_file", "/dev/urandom"),
    ("read_only_file", "/etc/ld.so.cache"),
)


@dataclass(frozen=True)
class Limits:
    """Per-process limits, and the wall-clock deadline for the whole group.

    The defaults are a first guess for real analyzers; I9b calibrates them.
    """

    deadline_seconds: float = 300.0
    cpu_seconds: int = 1200
    cpu_hard_seconds: int = 1210
    address_space_bytes: int = 4 * GIB
    file_size_bytes: int = 256 * MIB
    open_files: int = 256
    process_budget: int = 64
    result_bytes: int = 8 * MIB
    stderr_bytes: int = 64 * KIB
    # The whole scratch folder, checked by the launcher every scratch_check_seconds:
    # the file-size limit binds one file, this binds them all.
    scratch_bytes: int = 1 * GIB
    scratch_entries: int = 100_000
    scratch_check_seconds: float = 1.0

    def for_trampoline(self) -> dict:
        return {
            "cpu_seconds": self.cpu_seconds,
            "cpu_hard_seconds": self.cpu_hard_seconds,
            "address_space_bytes": self.address_space_bytes,
            "file_size_bytes": self.file_size_bytes,
            "open_files": self.open_files,
            "process_budget": self.process_budget,
        }


@dataclass(frozen=True)
class Profile:
    limits: Limits = field(default_factory=Limits)
    # Mechanisms that must be applied, or nothing starts.
    required: tuple = MECHANISMS

    def policy(self) -> dict:
        return {
            "limits": asdict(self.limits),
            "required": sorted(self.required),
            "mechanisms": list(MECHANISMS),
            "role_rights": {role: list(rights) for role, rights in ROLE_RIGHTS.items()},
            "seccomp_policy": _seccomp.policy_digest(
                {"x86_64": _syscalls.X86_64, "aarch64": _syscalls.AARCH64}
            ),
            "syscall_tables": _syscalls.REFERENCE,
            "code": code_digest(),
        }

    def profile_id(self) -> str:
        text = json.dumps(self.policy(), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()


def default_profile() -> Profile:
    """The profile scans will use: every mechanism required."""
    return Profile()


def best_effort(limits: Limits | None = None) -> Profile:
    """A profile that requires nothing, for the self-test and for macOS tests.

    What it applies is still reported per launch; nothing is claimed for it.
    """
    return Profile(limits=limits or Limits(), required=())


def code_digest() -> str:
    digest = hashlib.sha256()
    for name in CODE_FILES:
        digest.update(name.encode() + b"\0" + (HERE / name).read_bytes() + b"\0")
    return digest.hexdigest()


def trampoline_python() -> str:
    """The interpreter that runs the trampoline: the base one, not a venv's."""
    candidate = getattr(sys, "_base_executable", None) or sys.executable
    return os.path.realpath(candidate)


def library_folders() -> list:
    """Folders of the C library and the dynamic loader this process uses."""
    folders = []
    try:
        with open("/proc/self/maps", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return folders
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) < 6 or not parts[5].startswith("/"):
            continue
        name = os.path.basename(parts[5])
        if name.startswith(("libc.so", "ld-linux", "libc-", "ld-musl")):
            folder = os.path.dirname(os.path.realpath(parts[5]))
            if folder not in folders:
                folders.append(folder)
    return folders


def python_runtime() -> list:
    """(role, path) the base interpreter needs to run a stdlib-only script."""
    paths = [("runtime", trampoline_python())]
    for key in ("stdlib", "platstdlib"):
        folder = os.path.realpath(sysconfig.get_path(key))
        if ("runtime", folder) not in paths:
            paths.append(("runtime", folder))
    library = sysconfig.get_config_var("LDLIBRARY")
    libdir = sysconfig.get_config_var("LIBDIR")
    if sysconfig.get_config_var("Py_ENABLE_SHARED") and library and libdir:
        candidate = os.path.realpath(os.path.join(libdir, library))
        if os.path.isfile(candidate):
            paths.append(("runtime", candidate))
    for folder in library_folders():
        paths.append(("runtime", folder))
    return paths


def system_paths() -> list:
    return [(role, path) for role, path in SYSTEM_FILES if os.path.exists(path)]


def program_path(name: str) -> str | None:
    """An executable's real path, found on PATH; None when there is none."""
    found = shutil.which(name)
    return os.path.realpath(found) if found else None
