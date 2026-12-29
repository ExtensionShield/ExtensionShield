"""How many processor cores this process may use."""

import os
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

_ROOT = Path("/")


def usable_cores(root: Path = _ROOT) -> int:
    """The whole processor cores this process may use, at least one.

    In a container the system can report every core of the computer, while the
    container gets only a share of their time. The share is a limit of its control
    group (cgroup), and the smallest limit counts. ``root`` is where the system's
    files are.
    """
    try:
        cores = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):  # only Linux says which cores a process may run on
        cores = os.cpu_count() or 1
    return max(1, min([cores, *(quota // period for quota, period in _limits(root))]))


def _limits(root: Path) -> Iterator[Tuple[int, int]]:
    """The limit of each control group this process is in, and of the groups around
    it: so many microseconds of processor time in a period of so many."""
    for line in _words(root / "proc/self/cgroup", "\n"):
        _, _, rest = line.partition(":")
        controllers, _, path = rest.partition(":")
        if not controllers:  # version 2 has one tree for everything
            top, names = root / "sys/fs/cgroup", ("cpu.max",)
        elif "cpu" in controllers.split(","):
            top, names = root / "sys/fs/cgroup/cpu", ("cpu.cfs_quota_us", "cpu.cfs_period_us")
        else:
            continue
        # A container often sees its own group as the top of the tree, whatever its path says.
        parts = [part for part in path.split("/") if part not in ("", "..")]
        for depth in range(len(parts), -1, -1):
            folder = top.joinpath(*parts[:depth])
            limit = [word for name in names for word in _words(folder / name)]
            # "max" and -1 say that there is no limit.
            if len(limit) == 2 and all(word.isdecimal() and int(word) for word in limit):
                yield int(limit[0]), int(limit[1])


def _words(path: Path, separator: Optional[str] = None) -> List[str]:
    """The parts of a small text file; none when it cannot be read."""
    try:
        return path.read_text(encoding="utf-8").strip().split(separator)
    except (OSError, UnicodeDecodeError):
        return []
