"""Write, or check, the syscall numbers the worker's seccomp filter knows.

    python tools/worker_syscalls.py write --x86-64 FILE --generic FILE [--version V]
    python tools/worker_syscalls.py check --x86-64 FILE --generic FILE
    python tools/worker_syscalls.py check --include DIR

The numbers come from the kernel's exported (UAPI) headers: asm/unistd_64.h for
x86_64, and asm-generic/unistd.h read with the selections arm64 makes for
aarch64. The C preprocessor reads them, so `cc` must be on PATH. `--include`
finds both files under a folder such as /usr/include, where a distribution's
linux-libc-dev puts them; the x86_64 file is taken only from an x86_64 folder.

`write` replaces src/extension_shield/worker/_syscalls.py. `check` compares that
file with the headers. It fails when a name has another number in the headers,
or when the file names a syscall the headers do not know at a number inside
their range. Syscalls the headers know and the file does not are listed and do
not fail the check: the filter refuses every number it does not know.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLES = ROOT / "src" / "extension_shield" / "worker" / "_syscalls.py"

# What arch/arm64/include/uapi/asm/unistd.h selects before it includes
# asm-generic/unistd.h (Linux 6.8).
ARM64_SELECTIONS = (
    "__ARCH_WANT_RENAMEAT",
    "__ARCH_WANT_NEW_STAT",
    "__ARCH_WANT_SET_GET_RLIMIT",
    "__ARCH_WANT_TIME32_SYSCALLS",
    "__ARCH_WANT_SYS_CLONE3",
    "__ARCH_WANT_MEMFD_SECRET",
)
# Macros with the __NR_ prefix that are not syscalls.
NOT_SYSCALLS = {"__NR_syscalls", "__NR_arch_specific_syscall"}
_DEFINE = re.compile(r"#define (\w+) (.+)")


def _macros(header: Path, selections: tuple[str, ...]) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp, "asm")
        stub.mkdir()
        # __BITS_PER_LONG is given on the command line instead.
        (stub / "bitsperlong.h").write_text("", encoding="ascii")
        source = Path(tmp, "numbers.c")
        source.write_text(f'#include "{header.resolve()}"\n', encoding="ascii")
        command = ["cc", "-E", "-dM", "-undef", "-nostdinc", "-I", tmp, "-D__BITS_PER_LONG=64"]
        command += [f"-D{name}" for name in selections]
        command.append(str(source))
        out = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    macros = {}
    for line in out.splitlines():
        match = _DEFINE.fullmatch(line.strip())
        if match:
            macros[match.group(1)] = match.group(2).strip()
    return macros


def numbers(header: Path, selections: tuple[str, ...] = ()) -> dict[str, int]:
    """Syscall name to number, as the header defines them."""
    macros = _macros(header, selections)
    table = {}
    for name, value in macros.items():
        if not name.startswith("__NR_") or name in NOT_SYSCALLS:
            continue
        seen = set()
        while not value.isdigit():
            if value in seen or value not in macros:
                raise ValueError(f"{name} does not resolve to a number")
            seen.add(value)
            value = macros[value]
        table[name[len("__NR_") :]] = int(value)
    by_number: dict[int, str] = {}
    for name, number in table.items():
        if number in by_number:
            raise ValueError(f"{name} and {by_number[number]} share number {number}")
        by_number[number] = name
    return dict(sorted(table.items(), key=lambda item: item[1]))


def find_headers(include: Path) -> tuple[Path, Path]:
    """The x86_64 and generic syscall headers under an include folder."""
    generic = include / "asm-generic" / "unistd.h"
    x86 = sorted(include.glob("x86_64*/asm/unistd_64.h"))
    if not generic.is_file() or not x86:
        raise FileNotFoundError("no x86_64 asm/unistd_64.h or asm-generic/unistd.h")
    return x86[0], generic


def header_version(include: Path) -> str | None:
    """The kernel version the headers carry in linux/version.h, if any."""
    try:
        text = (include / "linux" / "version.h").read_text(encoding="ascii")
    except OSError:
        return None
    match = re.search(r"LINUX_VERSION_CODE (\d+)", text)
    if not match:
        return None
    code = int(match.group(1))
    return f"{code >> 16}.{(code >> 8) & 0xFF}.{code & 0xFF}"


def from_headers(x86: Path, generic: Path) -> dict[str, dict[str, int]]:
    return {"x86_64": numbers(x86), "aarch64": numbers(generic, ARM64_SELECTIONS)}


def sources(x86: Path, generic: Path, include: Path | None) -> dict[str, tuple[str, str]]:
    """The header each table comes from: its path under the include folder, and its sha256."""
    found = {}
    for arch, header in (("x86_64", x86), ("aarch64", generic)):
        name = str(header.resolve().relative_to(include.resolve())) if include else header.name
        found[arch] = (name, hashlib.sha256(header.read_bytes()).hexdigest())
    return found


def render(
    tables: dict[str, dict[str, int]], version: str, origin: dict[str, tuple[str, str]]
) -> str:
    lines = [
        '"""Linux syscall numbers the worker\'s seccomp filter knows, by architecture.',
        "",
        f"Generated by tools/worker_syscalls.py from the Linux {version} UAPI headers:",
        "asm/unistd_64.h for x86_64, and asm-generic/unistd.h with arm64's selections",
        "for aarch64 (SOURCES names each file and its sha256). Do not edit by hand.",
        "The filter refuses every number that is not here, so a syscall added to the",
        "kernel later is refused until this file is regenerated and the syscall is",
        "given a rule.",
        '"""',
        "",
        f'REFERENCE = "linux-uapi-{version}"',
        "SOURCES = {",
    ]
    for arch, (name, digest) in origin.items():
        lines.extend([f'    "{arch}": (', f'        "{name}",', f'        "{digest}",', "    ),"])
    lines.extend(["}", ""])
    for arch, constant in (("x86_64", "X86_64"), ("aarch64", "AARCH64")):
        lines.append(f"{constant} = {{")
        for name, number in tables[arch].items():
            lines.append(f'    "{name}": {number},')
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def compare(file_tables: dict[str, dict[str, int]], header_tables: dict[str, dict[str, int]]):
    """Problems (fail the check) and notes (syscalls only the headers know)."""
    problems, notes = [], []
    for arch, headers in header_tables.items():
        known = file_tables[arch]
        top = max(headers.values())
        for name, number in known.items():
            if name in headers and headers[name] != number:
                problems.append(f"{arch}: {name} is {number} here, {headers[name]} in the headers")
            elif name not in headers and number <= top:
                problems.append(f"{arch}: {name} ({number}) is not in the headers")
        for name, number in headers.items():
            if name not in known:
                notes.append(f"{arch}: {name} ({number}) is only in the headers; it is refused")
    return problems, notes


def _file_tables() -> dict[str, dict[str, int]]:
    spec = importlib.util.spec_from_file_location("worker_syscall_tables", TABLES)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {"x86_64": module.X86_64, "aarch64": module.AARCH64}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("action", choices=("write", "check"))
    parser.add_argument("--include", type=Path)
    parser.add_argument("--x86-64", dest="x86", type=Path)
    parser.add_argument("--generic", type=Path)
    parser.add_argument("--version")
    args = parser.parse_args(argv)
    if args.include:
        x86, generic = find_headers(args.include)
        version = args.version or header_version(args.include)
    else:
        if not (args.x86 and args.generic):
            parser.error("give --include, or both --x86-64 and --generic")
        x86, generic, version = args.x86, args.generic, args.version
    tables = from_headers(x86, generic)
    if args.action == "write":
        if not version:
            parser.error("give --version: the headers do not say which kernel they are from")
        TABLES.write_text(
            render(tables, version, sources(x86, generic, args.include)), encoding="utf-8"
        )
        print(f"wrote {len(tables['x86_64'])} x86_64 and {len(tables['aarch64'])} aarch64 numbers")
        return 0
    problems, notes = compare(_file_tables(), tables)
    for note in notes:
        print(note)
    for problem in problems:
        print(problem)
    print(
        f"headers: linux {version or 'unknown'}; {len(problems)} problem(s), {len(notes)} note(s)"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
