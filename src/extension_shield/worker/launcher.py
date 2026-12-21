"""Start a worker process under a profile, wait for it, and end its whole group.

``launch`` starts the trampoline (``_trampoline.py``) with an empty environment,
in a new session, with stdin on /dev/null, stdout on the result pipe, stderr on
a bounded pipe, every other descriptor closed and one setup pipe. The
trampoline restricts itself and execs the worker. The launcher then:

- reads the result and stderr, each up to its cap. A result over its cap ends
  the group; stderr past its cap is read and dropped. Neither is logged;
- measures the scratch folder every second and ends the group when it holds
  more bytes or entries than the limits allow, nests folders too deeply, or
  cannot be read. The walk never follows a symbolic link, stays on the
  folder's device and stops at the entry cap; a walk that took long spaces
  the next one out, so the watchdog costs the launching process at most a
  small share of one core. Between two walks a worker can overshoot the
  limits by what it writes in that time;
- ends the whole process group at the deadline, with SIGKILL;
- notices the worker's exit without reaping it, so its process group id cannot
  be given to another group; then kills whatever is left of the group, waits
  until no member runs, and only then reaps the worker;
- reports what the trampoline applied, how the worker ended, and whether any
  process of the group, or any process carrying the run's marker, is left;
- removes the scratch folder only when no such process is left, without
  following symbolic links (shutil.rmtree's descriptor-based variant), and
  keeps it, saying why, otherwise.

Nothing is logged here: what a worker writes may hold package content.
"""

from __future__ import annotations

import errno
import json
import os
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field

from extension_shield.worker import _native
from extension_shield.worker.profile import (
    ROLE_RIGHTS,
    TRAMPOLINE,
    Limits,
    Profile,
    default_profile,
    system_paths,
    trampoline_python,
)

MARKER = "EXTENSIONSHIELD_WORKER_RUN"
READ_CHUNK = 65536
CONFIG_BYTES = 60000
POLL_SECONDS = 0.1
SETTLE_SECONDS = 2.0
UNKILLABLE_SECONDS = 10.0
# A scratch folder nested deeper than this counts as over the limit. The walk
# holds one descriptor per level.
SCRATCH_DEPTH = 64
# The next scratch walk waits at least this many times the last walk's length.
SCRATCH_SPACING = 20
# Entries a walk reads between two looks at the pipes and the deadline.
SCRATCH_STEP = 2000
_FOLDER_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

# The words of core/analyzer_runs.py's run records (ERROR_CLASSES, ENDINGS).
TIMEOUT, CRASH, TOOL_MISSING, INVALID_OUTPUT, LIMIT = (
    "timeout",
    "crash",
    "tool_missing",
    "invalid_output",
    "limit",
)
RETURNED, KILLED, ABANDONED = "returned", "killed", "abandoned"


class WorkerSetupError(RuntimeError):
    """The trampoline failed before the worker started."""

    def __init__(self, message: str, setup: dict | None = None):
        super().__init__(message)
        self.setup = setup or {}


class ProfileUnavailable(WorkerSetupError):
    """A mechanism the profile requires is missing, or did not take effect."""


@dataclass
class LaunchResult:
    """What happened to one worker. Bytes are the worker's own; never log them."""

    ended: str  # "returned" (it exited), "killed" (by a signal) or "abandoned"
    exit_code: int | None
    signal: int | None
    # "deadline", "result_limit" or "scratch_limit" when the launcher ended it
    killed_by: str | None
    error_class: str | None
    reason: str | None
    stdout: bytes
    stdout_truncated: bool
    stderr: bytes
    stderr_truncated: bool
    setup: dict
    exec_error: str | None
    duration_ms: int
    cpu_ms: int | None
    max_rss_kb: int | None
    left_running_at_exit: int
    processes_left: int
    zombies_left: int
    marked_outside_group: int
    scratch: str | None = None
    notes: list = field(default_factory=list)
    # For the self-test and for cleanup only; never logged or recorded.
    pid: int | None = None
    marked_pids: list = field(default_factory=list)
    scratch_peak_bytes: int = 0
    scratch_walks: int = 0
    scratch_walk_ms: float = 0.0
    scratch_walk_max_ms: float = 0.0
    scratch_walk_cpu_ms: float = 0.0
    # From the start until the setup pipe closed: the worker's exec, or the trampoline's end.
    setup_ms: float | None = None
    # None when the scratch folder was removed or kept on request; else why it was kept.
    scratch_kept: str | None = None

    @property
    def applied(self) -> dict:
        return self.setup.get("applied", {})


def _rules(input_paths, runtime_paths, scratch) -> list:
    rules = []
    for role, path in [*runtime_paths, *system_paths()]:
        rules.append([role, path, list(ROLE_RIGHTS[role])])
    for path in input_paths:
        rules.append(["input", path, list(ROLE_RIGHTS["input"])])
    rules.append(["scratch", scratch, list(ROLE_RIGHTS["scratch"])])
    return rules


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # Gone, or (macOS) only an unreaped zombie leader is left.
        pass


def _live(members) -> list:
    return [pid for pid, state in members if state != "Z"]


def _ms(seconds: float) -> int:
    return int(round(seconds * 1000))


def _classify(result: LaunchResult, limits: Limits):
    """(error class, ending, reason) in the run-record vocabulary."""
    if result.exec_error:
        return TOOL_MISSING, RETURNED, "exec_failed"
    if result.ended == ABANDONED:
        return TIMEOUT, ABANDONED, "unkillable"
    if result.killed_by == "deadline":
        return TIMEOUT, KILLED, "deadline"
    if result.killed_by == "result_limit":
        return INVALID_OUTPUT, KILLED, "result_too_large"
    if result.killed_by == "scratch_limit":
        return LIMIT, KILLED, "scratch_limit"
    if result.signal == signal.SIGXCPU:
        return LIMIT, KILLED, "cpu_limit"
    if result.signal == signal.SIGXFSZ:
        return LIMIT, KILLED, "file_size_limit"
    if result.signal == signal.SIGKILL and result.cpu_ms is not None:
        if result.cpu_ms >= (limits.cpu_hard_seconds - 1) * 1000:
            return LIMIT, KILLED, "cpu_limit"
    if result.signal is not None:
        return CRASH, KILLED, "signal"
    if result.exit_code:
        return CRASH, RETURNED, "exit_status"
    return None, RETURNED, None


def launch(
    argv,
    *,
    env,
    profile: Profile | None = None,
    input_paths=(),
    runtime_paths=(),
    scratch: str | None = None,
    keep_scratch: bool = False,
    scratch_root: str | None = None,
    cwd: str | None = None,
    find_marked: bool | None = None,
) -> LaunchResult:
    """Run ``argv`` as a worker and return how it ended.

    argv[0] is the absolute path of the program. ``env`` is its whole
    environment; the launcher adds only the run's marker, and HOME and TMPDIR
    inside the scratch folder when ``env`` has none. ``input_paths`` are
    readable; ``runtime_paths`` are (role, path) pairs, readable and runnable;
    the scratch folder is the only writable place. Raises ProfileUnavailable
    when a required mechanism cannot be applied, and WorkerSetupError when the
    trampoline fails; nothing runs in either case.
    """
    profile = profile or default_profile()
    limits = profile.limits
    if not argv or not os.path.isabs(argv[0]):
        raise ValueError("argv[0] must be an absolute path")
    made_scratch = scratch is None
    if made_scratch:
        scratch = tempfile.mkdtemp(prefix="es-worker-", dir=scratch_root)
    os.chmod(scratch, 0o700)
    for sub in ("home", "tmp"):
        os.makedirs(os.path.join(scratch, sub), mode=0o700, exist_ok=True)
    marker = uuid.uuid4().hex
    child_env = {str(key): str(value) for key, value in env.items()}
    child_env.setdefault("HOME", os.path.join(scratch, "home"))
    child_env.setdefault("TMPDIR", os.path.join(scratch, "tmp"))
    child_env[MARKER] = marker
    if find_marked is None:
        find_marked = _native.LINUX

    setup_read, setup_write = os.pipe()
    config_read, config_write = os.pipe()
    config = {
        "argv": [str(part) for part in argv],
        "env": child_env,
        "cwd": cwd or scratch,
        "setup_fd": setup_write,
        "required": list(profile.required),
        "rules": _rules(input_paths, runtime_paths, scratch),
        "limits": limits.for_trampoline(),
        "no_new_privs": True,
        "landlock": True,
        "seccomp": True,
    }
    payload = json.dumps(config).encode()
    if len(payload) > CONFIG_BYTES:
        for fd in (setup_read, setup_write, config_read, config_write):
            os.close(fd)
        raise ValueError("the worker's configuration is too large")
    python = trampoline_python()
    started = time.monotonic()
    try:
        process = subprocess.Popen(  # pylint: disable=consider-using-with
            [python, "-I", "-S", str(TRAMPOLINE), str(config_read)],
            executable=python,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            pass_fds=(setup_write, config_read),
            cwd=scratch,
            env={},
            start_new_session=True,
            restore_signals=True,
            umask=0o077,
        )
    except BaseException:
        for fd in (setup_read, setup_write, config_read, config_write):
            os.close(fd)
        if made_scratch and not keep_scratch:
            remove_scratch(scratch)
        raise
    os.close(setup_write)
    os.close(config_read)
    try:
        # Smaller than a pipe's buffer, so this never waits for the child.
        os.write(config_write, payload)
    except OSError:
        pass  # The trampoline is gone; supervision reports how it ended.
    finally:
        os.close(config_write)
    result = None
    try:
        result = _supervise(
            process,
            setup_read,
            started,
            limits,
            marker,
            scratch,
            find_marked,
            keep_scratch or not made_scratch,
        )
        return result
    finally:
        if made_scratch and not keep_scratch:
            # Only once nothing that could still write there is left.
            marker_entry = f"{MARKER}={marker}".encode() if find_marked else None
            kept = (
                "workers_left"
                if _workers_left(process.pid, marker_entry)
                else remove_scratch(scratch)
            )
            if result is not None and kept:
                result.scratch_kept = kept
                result.scratch = scratch


def _open_folder(name, dir_fd=None):
    """A descriptor for a folder, never through a symbolic link; None when ``name`` is none now."""
    try:
        return os.open(name, _FOLDER_FLAGS, dir_fd=dir_fd)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            return None
        raise


def _allocated(info) -> int:
    blocks = getattr(info, "st_blocks", None)
    return blocks * 512 if blocks else info.st_size


class ScratchWalk:
    """One measurement of a worker's scratch folder, made a few entries at a time.

    Each folder is opened relative to its parent with O_NOFOLLOW and its
    entries are read with lstat semantics, so a symbolic link, or a folder
    swapped for one during the walk, is never followed; folders on another
    device are not entered. The walk ends early with a ``problem`` when the
    entries pass ``entry_limit`` ("entries"), when folders nest deeper than
    ``depth_limit`` ("depth"), or when a folder cannot be read ("unreadable");
    the launcher ends the group on any problem. It holds one descriptor per
    level. ``advance`` reads a bounded number of entries, so the launcher keeps
    enforcing the deadline while a large folder is measured.
    """

    def __init__(self, folder: str, entry_limit: int, depth_limit: int = SCRATCH_DEPTH):
        self.allocated = 0
        self.entries = 0
        self.problem = None
        self.finished = False
        self._limits = (entry_limit, depth_limit)
        self._stack = []  # [descriptor, names of subfolders not yet visited]
        self._iterator = None
        self._subfolders = []
        try:
            self._current = _open_folder(folder)
        except OSError:
            self._current = None
        if self._current is None:
            self._finish("unreadable")
            return
        self._device = os.fstat(self._current).st_dev

    def advance(self, budget: int) -> bool:
        """Read up to ``budget`` more entries; True once the walk has finished."""
        while not self.finished and budget > 0:
            if self._current is None:
                self._next_folder()
                continue
            if self._iterator is None:
                try:
                    self._iterator = os.scandir(self._current)
                except OSError:
                    self._finish("unreadable")
                    break
                self._subfolders = []
            try:
                entry = next(self._iterator, None)
            except OSError:
                self._finish("unreadable")
                break
            if entry is None:
                self._iterator.close()
                self._iterator = None
                self._stack.append([self._current, self._subfolders])
                self._current = None
                continue
            budget -= 1
            self._count(entry)
        return self.finished

    def _count(self, entry) -> None:
        self.entries += 1
        if self.entries > self._limits[0]:
            self._finish("entries")
            return
        try:
            info = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError:
            self._finish("unreadable")
            return
        self.allocated += _allocated(info)
        if stat.S_ISDIR(info.st_mode) and info.st_dev == self._device:
            self._subfolders.append(entry.name)

    def _next_folder(self) -> None:
        if not self._stack:
            self._finish(None)
            return
        parent, pending = self._stack[-1]
        if not pending:
            os.close(parent)
            self._stack.pop()
            return
        if len(self._stack) > self._limits[1]:
            self._finish("depth")
            return
        try:
            opened = _open_folder(pending.pop(), parent)
        except OSError:
            self._finish("unreadable")
            return
        if opened is not None and os.fstat(opened).st_dev != self._device:
            os.close(opened)
            opened = None
        self._current = opened

    def _finish(self, problem) -> None:
        self.problem = problem
        self.finished = True
        self.close()

    def close(self) -> None:
        """Release every descriptor the walk holds."""
        if self._iterator is not None:
            self._iterator.close()
            self._iterator = None
        if getattr(self, "_current", None) is not None:
            os.close(self._current)
            self._current = None
        for parent, _ in self._stack:
            os.close(parent)
        self._stack = []


def scratch_usage(folder: str, entry_limit: int, depth_limit: int = SCRATCH_DEPTH) -> tuple:
    """(bytes allocated, entries, problem) under a scratch folder, in one go (see ScratchWalk)."""
    walk = ScratchWalk(folder, entry_limit, depth_limit)
    while not walk.advance(1 << 20):
        pass
    return walk.allocated, walk.entries, walk.problem


def _flatten(folder: str) -> None:
    """Give each folder under ``folder`` back to its owner and move it to the top.

    Used before removal, once no process of the worker's group is left, so the
    tree no longer changes. A worker may leave folders without read or search
    permission, or nested deeper than a recursive removal can go; afterwards
    every folder is directly under ``folder`` and has its owner's rights. Only
    entries that are folders by lstat are touched, each opened with O_NOFOLLOW
    relative to its parent: a symbolic link is never followed or changed.
    """
    root = _open_folder(folder)
    if root is None:
        return
    try:
        device = os.fstat(root).st_dev
        queue = [None]  # None is the top folder itself; names are folders directly under it
        while queue:
            name = queue.pop()
            current = root if name is None else _open_owned(root, name)
            if current is None:
                continue
            try:
                with os.scandir(current) as found:
                    children = [
                        entry.name for entry in found if entry.is_dir(follow_symlinks=False)
                    ]
                for child in children:
                    try:
                        info = os.stat(child, dir_fd=current, follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISDIR(info.st_mode) or info.st_dev != device:
                        continue
                    if name is None:
                        queue.append(child)
                        continue
                    target = f".es-flat-{uuid.uuid4().hex}"
                    os.rename(child, target, src_dir_fd=current, dst_dir_fd=root)
                    queue.append(target)
            finally:
                if current != root:
                    os.close(current)
    finally:
        os.close(root)


def _open_owned(parent: int, name: str):
    """Open the folder ``name`` under ``parent``, first giving its owner full rights."""
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode):
        return None
    if info.st_mode & stat.S_IRWXU != stat.S_IRWXU:
        try:
            os.chmod(name, stat.S_IMODE(info.st_mode) | stat.S_IRWXU, dir_fd=parent)
        except OSError:
            return None
    try:
        return _open_folder(name, parent)
    except OSError:
        return None


def remove_scratch(folder: str) -> str | None:
    """Remove a scratch folder whose workers have all ended; None when it is gone, else why not.

    Nothing is removed unless shutil.rmtree is its descriptor-based variant on
    this runtime (shutil.rmtree.avoids_symlink_attacks), which removes a
    symbolic link and never what it points to.
    """
    if not getattr(shutil.rmtree, "avoids_symlink_attacks", False):
        return "unsafe_removal"
    try:
        _flatten(folder)
    except OSError:
        pass  # what is left is found below
    shutil.rmtree(folder, ignore_errors=True)
    return "not_removed" if os.path.lexists(folder) else None


def _workers_left(pgid: int, marker_entry: bytes | None) -> bool:
    """Whether any process of the group, or carrying the run's marker, still runs."""
    if _live(_native.group_members(pgid)):
        return True
    if marker_entry is not None:
        return any(state != "Z" for _, state in _native.marked_processes(marker_entry))
    return False


def _supervise(
    process, setup_read, started, limits, marker, scratch, find_marked, keep
) -> LaunchResult:
    pid = pgid = process.pid
    buffers = {"setup": bytearray(), "stdout": bytearray(), "stderr": bytearray()}
    caps = {"setup": 1 << 20, "stdout": limits.result_bytes, "stderr": limits.stderr_bytes}
    truncated = {"setup": False, "stdout": False, "stderr": False}
    selector = selectors.DefaultSelector()
    streams = {
        "setup": setup_read,
        "stdout": process.stdout.fileno(),
        "stderr": process.stderr.fileno(),
    }
    for name, fd in streams.items():
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ, name)
    watch = _native.ExitWatch(pid)
    if watch.fileno() is not None:
        selector.register(watch.fileno(), selectors.EVENT_READ, "exit")
    deadline = started + limits.deadline_seconds
    killed_by = None
    killed_at = None
    ended = None
    ended_at = None
    notes = []
    next_scratch_check = started + limits.scratch_check_seconds
    scratch_peak = 0
    walks = {"count": 0, "seconds": 0.0, "longest": 0.0, "cpu": 0.0}
    walk = None
    walk_started = walk_cpu = 0.0
    setup_closed = []

    def read(name, fd) -> bool:
        """Read what is there; False at end of file."""
        try:
            chunk = os.read(fd, READ_CHUNK)
        except BlockingIOError:
            return True
        if not chunk:
            if name == "setup":
                setup_closed.append(time.monotonic())
            return False
        room = caps[name] - len(buffers[name])
        if len(chunk) > room:
            truncated[name] = True
        buffers[name] += chunk[: max(room, 0)]
        return True

    open_streams = set(streams)
    try:
        # Until the worker ends: read, and enforce the deadline and the cap.
        while ended is None:
            now = time.monotonic()
            if killed_by is None and now >= deadline:
                killed_by, killed_at = "deadline", now
                _kill_group(pgid)
            if killed_at is not None and now - killed_at > UNKILLABLE_SECONDS:
                break
            if killed_by is not None and walk is not None:
                walk.close()  # the group is being ended; the measurement no longer matters
                walk = None
            if killed_by is None and walk is None and now >= next_scratch_check:
                walk, walk_started, walk_cpu = (
                    ScratchWalk(scratch, limits.scratch_entries),
                    now,
                    0.0,
                )
            if killed_by is None and walk is not None:
                cpu_before = time.thread_time()
                finished = walk.advance(SCRATCH_STEP)
                walk_cpu += time.thread_time() - cpu_before
                if walk.problem or walk.allocated > limits.scratch_bytes:
                    killed_by, killed_at = "scratch_limit", time.monotonic()
                    notes.append(f"scratch_{walk.problem or 'bytes'}")
                    _kill_group(pgid)
                    finished = True
                if finished:
                    walk.close()
                    walks["count"] += 1
                    walks["seconds"] += time.monotonic() - walk_started
                    walks["cpu"] += walk_cpu
                    walks["longest"] = max(walks["longest"], time.monotonic() - walk_started)
                    scratch_peak = max(scratch_peak, walk.allocated)
                    walk = None
                    # A costly walk spaces the next one out: the watchdog's share of a core
                    # stays below 1 / SCRATCH_SPACING.
                    next_scratch_check = time.monotonic() + max(
                        limits.scratch_check_seconds, walk_cpu * SCRATCH_SPACING
                    )
            timeout = POLL_SECONDS if killed_by else max(0.0, min(POLL_SECONDS, deadline - now))
            if walk is not None:
                timeout = 0.0  # a walk is under way: only look at the pipes
            for key, _ in selector.select(timeout):
                name = key.data
                if name == "exit":
                    continue
                if not read(name, key.fd):
                    selector.unregister(key.fd)
                    open_streams.discard(name)
                elif name == "stdout" and truncated["stdout"] and killed_by is None:
                    killed_by, killed_at = "result_limit", time.monotonic()
                    _kill_group(pgid)
            ended = _native.ended_without_reaping(pid)
        ended_at = time.monotonic()
        if watch.fileno() is not None:
            selector.unregister(watch.fileno())

        # The worker has ended (or would not die). Its group id is still held,
        # so this kills only its own group.
        left_running = len(_live(_native.group_members(pgid)))
        _kill_group(pgid)
        drain_until = time.monotonic() + SETTLE_SECONDS
        while open_streams and time.monotonic() < drain_until:
            for key, _ in selector.select(POLL_SECONDS):
                name = key.data
                if name == "exit":
                    continue
                if not read(name, key.fd):
                    selector.unregister(key.fd)
                    open_streams.discard(name)
        if open_streams:
            notes.append("pipes_still_open")
        settle_until = time.monotonic() + SETTLE_SECONDS
        while _live(_native.group_members(pgid)) and time.monotonic() < settle_until:
            time.sleep(0.01)
            _kill_group(pgid)

        status = rusage = None
        if ended is not None:
            _, status, rusage = os.wait4(pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        else:
            notes.append("worker_would_not_die")
    finally:
        if walk is not None:
            walk.close()
        selector.close()
        watch.close()
        for name in ("stdout", "stderr"):
            stream = getattr(process, name)
            if stream is not None:
                stream.close()
        os.close(setup_read)
        if process.returncode is None:
            _end_and_reap(process, pgid)

    members = _native.group_members(pgid)
    marked = []
    if find_marked:
        group = {member for member, _ in members}
        marked = [
            found
            for found in _native.marked_processes(f"{MARKER}={marker}".encode())
            if found[0] not in group
        ]
    exit_code = signal_number = None
    ending = ABANDONED
    if status is not None:
        if os.WIFSIGNALED(status):
            signal_number, ending = os.WTERMSIG(status), KILLED
        else:
            exit_code, ending = os.WEXITSTATUS(status), RETURNED

    setup, exec_error = _setup_report(bytes(buffers["setup"]))
    result = LaunchResult(
        ended=ending,
        exit_code=exit_code,
        signal=signal_number,
        killed_by=killed_by,
        error_class=None,
        reason=None,
        stdout=bytes(buffers["stdout"]),
        stdout_truncated=truncated["stdout"],
        stderr=bytes(buffers["stderr"]),
        stderr_truncated=truncated["stderr"],
        setup=setup,
        exec_error=exec_error,
        duration_ms=_ms((ended_at or time.monotonic()) - started),
        cpu_ms=_ms(rusage.ru_utime + rusage.ru_stime) if rusage else None,
        max_rss_kb=(rusage.ru_maxrss // (1024 if _native.MACOS else 1)) if rusage else None,
        left_running_at_exit=left_running,
        processes_left=len(_live(members)),
        zombies_left=len([pid_ for pid_, state in members if state == "Z"]),
        marked_outside_group=len(marked),
        scratch=scratch if keep else None,
        notes=notes,
        pid=pid,
        marked_pids=[found for found, _ in marked],
        scratch_peak_bytes=scratch_peak,
        scratch_walks=walks["count"],
        scratch_walk_ms=round(walks["seconds"] * 1000, 3),
        scratch_walk_max_ms=round(walks["longest"] * 1000, 3),
        scratch_walk_cpu_ms=round(walks["cpu"] * 1000, 3),
        setup_ms=round((setup_closed[0] - started) * 1000, 3) if setup_closed else None,
    )
    if "refused" in setup:
        raise ProfileUnavailable("; ".join(setup["refused"]), setup)
    if "error" in setup or not setup:
        raise WorkerSetupError(setup.get("error", "no setup report"), setup)
    result.error_class, result.ended, result.reason = _classify(result, limits)
    return result


def _end_and_reap(process, pgid: int) -> None:
    """Kill the group, wait for its members to stop, then reap the leader.

    Used when supervision stops early (an exception, or a worker that would not
    die). The leader stays unreaped until its group has no running member.
    """
    pid = process.pid
    give_up = time.monotonic() + UNKILLABLE_SECONDS
    _kill_group(pgid)
    while _native.ended_without_reaping(pid) is None and time.monotonic() < give_up:
        time.sleep(0.01)
    if _native.ended_without_reaping(pid) is None:
        return
    while _live(_native.group_members(pgid)) and time.monotonic() < give_up:
        _kill_group(pgid)
        time.sleep(0.01)
    _, status, _ = os.wait4(pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)


def _setup_report(data: bytes):
    setup, exec_error = {}, None
    for line in data.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if "exec_error" in item:
            exec_error = str(item["exec_error"])
        elif not setup:
            setup = item
    return setup, exec_error
