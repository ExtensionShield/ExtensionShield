"""One command for the parity checks that every refactoring PR must keep green.

    python tools/parity.py [CHECK ...] [--bundles DIR] [--site URL]

Checks (all of them when none is named):

    P  Python tests (pytest tests/), including the v1 wire-contract snapshot
    V  web/: lint, typecheck and unit tests
    H  web/: production build, served locally, then the raw-HTML check
    B  frozen evidence bundles: verify, replay, table and serve on every bundle
       set under --bundles (or ES_FROZEN_BUNDLES), for example cohort96 and
       trusted60. Skipped when no folder is given.
    C  the independent verifier's tests and the public conformance cases
       (tools/verifier/test). Needs Node, and no package.
    R  routing rules against a live site (--site or ES_PARITY_SITE).
       Skipped when no site is given, so nothing touches the network by default.

Run it from anywhere; paths are relative to the repository. P and B use the
Python that runs this script, so run it as `uv run python tools/parity.py`.
V and H expect `npm ci` to have been run in web/. CI calls this script for P,
V and H, and runs C's tests itself. The exit status is 1 when any check fails.
"""

from __future__ import annotations

import argparse
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
HARNESS = ROOT / "scripts" / "scoring" / "evidence_bundles.py"
VERIFIER_TESTS = ROOT / "tools" / "verifier" / "test"
BUNDLE_COMMANDS = ("verify", "replay", "table", "serve")


@dataclass
class Outcome:
    check: str
    status: str  # pass, fail or skip
    detail: str = ""
    seconds: float = 0.0
    steps: List[str] = field(default_factory=list)


def _run(cmd: Sequence[str], cwd: Path, env: Optional[Dict[str, str]] = None) -> tuple[int, str]:
    """Run a command, stream its output, and return its exit status and last lines."""
    print(f"\n$ {' '.join(cmd)}   (in {cwd.relative_to(ROOT) if cwd != ROOT else '.'})", flush=True)
    proc = subprocess.Popen(
        list(cmd),
        cwd=cwd,
        env={**os.environ, **(env or {})},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    tail: List[str] = []
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        tail = (tail + [line.rstrip()])[-20:]
    return proc.wait(), "\n".join(tail)


def _steps(check: str, steps: Sequence[tuple[str, Sequence[str], Path]], env=None) -> Outcome:
    outcome = Outcome(check, "pass")
    for label, cmd, cwd in steps:
        code, tail = _run(cmd, cwd, env)
        outcome.steps.append(f"{label} {'ok' if code == 0 else 'FAILED'}")
        if code != 0:
            outcome.status = "fail"
            break
        outcome.detail = _summary_line(tail) or outcome.detail
    return outcome


def _summary_line(tail: str) -> str:
    for pattern in (
        r"\d+ passed[^\n]*",  # pytest
        r"Tests\s+\d+ passed[^\n]*",  # vitest
        r"\d+/\d+ (?:rules|checks)[^\n]*",  # check:routes, check:html
        r"(?:ℹ|#) pass \d+",  # node --test
    ):
        found = re.findall(pattern, tail)
        if found:
            return found[-1].strip()
    return ""


def check_python(_: argparse.Namespace) -> Outcome:
    return _steps(
        "P", [("pytest", [sys.executable, "-m", "pytest", "tests/", "-q", "--tb=short"], ROOT)]
    )


def _needs_node_modules() -> Optional[Outcome]:
    if not (WEB / "node_modules").is_dir():
        return Outcome("", "fail", "web/node_modules is missing: run `npm ci` in web/")
    return None


def check_web(_: argparse.Namespace) -> Outcome:
    missing = _needs_node_modules()
    if missing:
        missing.check = "V"
        return missing
    return _steps(
        "V",
        [
            ("lint", ["npm", "run", "lint"], WEB),
            ("typecheck", ["npm", "run", "typecheck"], WEB),
            ("test", ["npm", "test"], WEB),
        ],
    )


def _free_port() -> int:
    """A port nothing listens on, so a server left running elsewhere is never checked."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_for(url: str, server: subprocess.Popen, seconds: int = 60) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and server.poll() is None:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status < 500:
                    return True
        except OSError:
            pass
        time.sleep(1)
    return False


def check_html(_: argparse.Namespace) -> Outcome:
    missing = _needs_node_modules()
    if missing:
        missing.check = "H"
        return missing
    outcome = _steps("H", [("build", ["npm", "run", "build"], WEB)])
    if outcome.status == "fail":
        return outcome
    port = _free_port()
    base = f"http://localhost:{port}"
    server = subprocess.Popen(
        ["npx", "next", "start", "-p", str(port)],
        cwd=WEB,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        if not _wait_for(f"{base}/robots.txt", server):
            outcome.status = "fail"
            outcome.steps.append("serve FAILED")
            return outcome
        outcome.steps.append("serve ok")
        code, tail = _run(["npm", "run", "check:html"], WEB, {"BASE": base})
        outcome.steps.append(f"check:html {'ok' if code == 0 else 'FAILED'}")
        outcome.detail = _summary_line(tail)
        if code != 0:
            outcome.status = "fail"
    finally:
        os.killpg(server.pid, signal.SIGTERM)
        server.wait(timeout=30)
    return outcome


def check_bundles(args: argparse.Namespace) -> Outcome:
    root = args.bundles or os.environ.get("ES_FROZEN_BUNDLES")
    if not root:
        return Outcome("B", "skip", "no bundle folder (--bundles or ES_FROZEN_BUNDLES)")
    sets = sorted(p for p in Path(root).iterdir() if (p / "MANIFEST.json").is_file())
    if not sets:
        return Outcome("B", "fail", f"no bundle set with a MANIFEST.json under {root}")
    env = {
        "PYTHONPATH": os.pathsep.join(
            filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")])
        )
    }
    outcome = Outcome("B", "pass")
    served = []
    for bundle_set in sets:
        for command in BUNDLE_COMMANDS:
            code, tail = _run([sys.executable, str(HARNESS), command, str(bundle_set)], ROOT, env)
            outcome.steps.append(f"{bundle_set.name} {command} {'ok' if code == 0 else 'FAILED'}")
            if code != 0:
                outcome.status = "fail"
        checked = re.findall(r'"checked": (\d+)', tail)
        total = re.findall(r'"bundles": (\d+)', tail)
        count = f" {checked[-1]}/{total[-1]}" if checked and total else ""
        served.append(f"{bundle_set.name}{count}")
    outcome.detail = ", ".join(served) + " (serve: checked/bundles)"
    return outcome


def check_conformance(_: argparse.Namespace) -> Outcome:
    tests = [str(p.relative_to(ROOT)) for p in sorted(VERIFIER_TESTS.glob("*.test.js"))]
    if not tests:
        return Outcome("C", "fail", f"no tests under {VERIFIER_TESTS.relative_to(ROOT)}")
    return _steps("C", [("verifier", ["node", "--test", *tests], ROOT)])


def check_routes(args: argparse.Namespace) -> Outcome:
    site = args.site or os.environ.get("ES_PARITY_SITE")
    if not site:
        return Outcome("R", "skip", "no site (--site or ES_PARITY_SITE)")
    missing = _needs_node_modules()
    if missing:
        missing.check = "R"
        return missing
    return _steps("R", [("check:routes", ["npm", "run", "check:routes", "--", site], WEB)])


CHECKS: Dict[str, Callable[[argparse.Namespace], Outcome]] = {
    "P": check_python,
    "V": check_web,
    "H": check_html,
    "B": check_bundles,
    "C": check_conformance,
    "R": check_routes,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "checks", nargs="*", metavar="CHECK", help="any of P V H B C R (default: all)"
    )
    parser.add_argument("--bundles", help="folder holding frozen bundle sets")
    parser.add_argument(
        "--site", help="live site for the routing check, e.g. https://extensionshield.com"
    )
    args = parser.parse_args(argv)

    names = [c.upper() for c in args.checks] or list(CHECKS)
    unknown = [c for c in names if c not in CHECKS]
    if unknown:
        parser.error(f"unknown check: {', '.join(unknown)}")

    outcomes = []
    for name in names:
        started = time.monotonic()
        outcome = CHECKS[name](args)
        outcome.seconds = time.monotonic() - started
        outcomes.append(outcome)

    print("\nParity summary")
    for o in outcomes:
        line = f"  {o.check}  {o.status.upper():4}  {o.seconds:6.1f}s"
        if o.detail:
            line += f"  {o.detail}"
        print(line)
        failed = [s for s in o.steps if s.endswith("FAILED")]
        for step in failed:
            print(f"           {step}")
    return 1 if any(o.status == "fail" for o in outcomes) else 0


if __name__ == "__main__":
    sys.exit(main())
