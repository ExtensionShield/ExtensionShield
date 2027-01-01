"""Semgrep scan of an extension's code, with a coverage record.

Every script in the package is scanned with the bundled rules
(config/custom_semgrep_rules.yaml); only files over the size limit are left
out. The result lists findings per file, says whether the scan failed, and
records how much of the package's code Semgrep actually read. A failed or
partial scan is reported as such, never as a clean one.

Semgrep is started with a short, fixed environment (``semgrep_environment``)
and nothing else of the API's own.

The data-flow rules (config/flow_semgrep_rules.yaml) run in a second Semgrep run
over the same scripts, each up to a size cap. Their findings and their own
coverage are returned apart (``flow_findings``, ``flow_coverage``), so a flow
rule that times out on a large file never makes the main scan incomplete.

A file that a rule ran out of time on is read a second time, on its own and with
more time for each rule. What this finds is added; the file still counts as not
finished. All second tries of a scan together have a time limit.

``rule_timeouts`` says which rule ran out of time on which file, apart for the
two runs, and ``flow_coverage["traced"]`` how far the data-flow rules read each
script. Both are records: coverage, the gates and the verdict do not read them.

The data-flow rule for the value of a password field (core/analyzers/password_run.py)
has a rule file and a Semgrep call of its own, after the data-flow rules and over the
scripts that it needs. Its matches join theirs. How its call ended is recorded in
``flow_coverage["password_run"]`` and changes nothing else.

Data-flow rules on trial (core/analyzers/trial_run.py) get a last run of their own when
the settings turn them on. What they match is noted in ``flow_coverage["on_trial"]`` and
nowhere else.
"""

import atexit
import functools
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import yaml
from dotenv import load_dotenv

from extension_shield.core.analyzers import (
    BaseAnalyzer,
    bundle_modules,
    outside_calls,
    password_run,
    rule_timeouts,
    trace_record,
    trial_run,
)
from extension_shield.core.analyzers.code_inventory import (
    INVENTORY_VERSION,
    SCRIPT_SUFFIXES,
    UNSAID,
    CodeInventory,
    build_inventory,
    relative,
)
from extension_shield.utils.cores import usable_cores
from extension_shield.utils.extension import archive_anomalies
from extension_shield.utils.log_safety import describe

load_dotenv()
logger = logging.getLogger(__name__)

COVERAGE_EXAMPLE_LIMIT = 20
# Beside the findings by file, a scan returns what it has to say about the run under
# keys of its own. These start with a slash; a file's key, its path in the package, never does.
# Key under which a scan returns the files Semgrep was given but did not finish.
INCOMPLETE_KEY = "/incomplete"
# Key under which a scan returns the rules that ran out of time.
TIMEOUTS_KEY = "/rule-timeouts"
# Key under which a scan returns how many files had a second try, and how many of these it finished.
SECOND_TRY_KEY = "/second-try"
# Key under which a scan returns why it failed.
ERROR_KEY = "/error"
# Semgrep skips targets over 1 MB unless told otherwise; 0 removes that limit so
# a file handed to it is a file it reads. The rules alone decide what it reports.
SEMGREP_TARGET_ARGS = ("--max-target-bytes", "0", "--disable-nosem")
# The second try reads one file, with more time for each rule and no end after a few that run out.
SECOND_TRY_ARGS = ("--timeout", "30", "--timeout-threshold", "0")
SECOND_TRIES_AT_ONCE = 2
# sast_config.json can set both: the seconds that all second tries of a scan may add to it
# (0 is none), and the memory in MB at which Semgrep gives up on the file.
SECOND_TRY_SECONDS = 30
SECOND_TRY_MEMORY_MB = 3000
BUNDLED_RULES_PATH = Path(__file__).parent.parent.parent / "config" / "custom_semgrep_rules.yaml"
SETTINGS_PATH = Path(__file__).parent.parent.parent / "config" / "sast_config.json"
FLOW_RULES_PATH = Path(__file__).parent.parent.parent / "config" / "flow_semgrep_rules.yaml"
# Every data-flow rule id starts with this.
FLOW_RULE_PREFIX = "flow."
# Files larger than this are not traced, which bounds the flow run's time
# (sast_config.json can set it).
FLOW_MAX_FILE_SIZE_KB = 256

# Semgrep reads code nobody here wrote. It is started with these variables and
# no others: where to find programs, a home, a temp folder and the locale.
# Nothing else the API holds in its environment is handed to it.
SEMGREP_ENV_PASSED = ("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE")
# What a program needs to start at all on Windows.
SEMGREP_ENV_PASSED_ON_WINDOWS = ("SYSTEMROOT", "SYSTEMDRIVE", "USERPROFILE", "PATHEXT", "COMSPEC")
# Always set: Semgrep sends no usage metrics and does not look for a newer version.
SEMGREP_ENV_SET = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "false"}

# What the installed Semgrep last answered to ``--version``.
_semgrep_version: Optional[str] = None  # pylint: disable=invalid-name


def semgrep_version_seen() -> Optional[str]:
    """The version the installed Semgrep reported at its last check, if any."""
    return _semgrep_version


_own_home_lock = threading.Lock()
_own_home: Optional[str] = None  # pylint: disable=invalid-name


def _writable_home(home: Optional[str]) -> str:
    """``home`` when Semgrep can write its settings there, else a folder made for it.

    Semgrep writes a settings folder under its home when it starts. An account
    without a usable home gets a private folder under the temp folder, made
    once for this process and removed when it exits.
    """
    global _own_home  # pylint: disable=global-statement
    if home and os.path.isdir(home) and os.access(home, os.W_OK | os.X_OK):
        return home
    with _own_home_lock:
        if _own_home is None or not os.path.isdir(_own_home):
            _own_home = tempfile.mkdtemp(prefix="semgrep-home-")
            atexit.register(shutil.rmtree, _own_home, ignore_errors=True)
        return _own_home


def semgrep_environment() -> Dict[str, str]:
    """The whole environment Semgrep is started with."""
    passed = SEMGREP_ENV_PASSED + (SEMGREP_ENV_PASSED_ON_WINDOWS if os.name == "nt" else ())
    env = {name: os.environ[name] for name in passed if os.environ.get(name)}
    env.setdefault("PATH", os.defpath)
    env["HOME"] = _writable_home(env.get("HOME"))
    env.update(SEMGREP_ENV_SET)
    return env


# How a failure reported here is classed in the scan's run record
# (core/analyzer_runs.py): what its detail starts with, its class, and how the
# work ended. A batch that timed out had the Semgrep process it started killed.
# A detail that is not listed is a crash.
_ERROR_CLASSES = (
    ("batch scan timed out", "timeout", "killed"),
    ("semgrep executable not found", "tool_missing", "returned"),
    ("Semgrep executable unavailable", "tool_missing", "returned"),
    ("Bundled Semgrep rules", "tool_missing", "returned"),
    ("Semgrep returned", "invalid_output", "returned"),
    ("Semgrep did not analyze every requested file", "invalid_output", "returned"),
    ("Manifest contains invalid script references", "invalid_input", "returned"),
)

THIRD_PARTY_RULE = "banking.third_party.external_api_calls"
# A fetch() whose address is written out, with a dotted name as its host.
_FETCH_TO_HOST = re.compile(
    r'fetch\s*\(\s*["\']https?://[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}[^\s"\'`)]*["\']', re.IGNORECASE
)
# Such a call to the computer itself. The host ends in .localhost, and the code after
# the address can only add to its path: names, plain calls and quoted text.
_FETCH_TO_SELF = re.compile(
    r"""fetch\s*\(\s*(["'])https?://(?:[a-z0-9-]+\.)+localhost\.?(?::[0-9]*)?"""
    r"""(?:\1|[/?#][^\s"'`)\\]*\1(?:\s*\+\s*(?:[\w$.]+(?:\([\w$.]*\))?|"[^"\\\n]*"|'[^'\\\n]*'))*)\s*[,)]""",
    re.IGNORECASE | re.ASCII,
)
# A call to another host with one of these in its address is taken when there is no other.
LOCAL_NAMES = ("chrome://", "chrome-extension://", "localhost", "127.0.0.1")


def error_class(detail: Optional[str]) -> tuple[str, str]:
    """(class, how the work ended) for a ``scan_error_detail`` this module wrote."""
    for start, name, ended in _ERROR_CLASSES:
        if isinstance(detail, str) and detail.startswith(start):
            return name, ended
    return "crash", "returned"


def rule_ids(config: str) -> frozenset:
    """The ids of the rules in a Semgrep rule file; empty when it cannot be read."""
    try:
        stat = os.stat(config)
    except (OSError, TypeError, ValueError):
        return frozenset()
    return _rule_ids(os.path.abspath(config), stat.st_mtime_ns, stat.st_size)


@functools.lru_cache(maxsize=8)
def _rule_ids(path: str, _mtime_ns: int, _size: int) -> frozenset:
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return frozenset()
    rules = document.get("rules") if isinstance(document, dict) else None
    return frozenset(
        rule["id"]
        for rule in rules or []
        if isinstance(rule, dict) and isinstance(rule.get("id"), str)
    )


def own_rule_id(reported: str, known: frozenset) -> Optional[str]:
    """The rule-file id Semgrep reported as ``reported``, or None when there is no single one.

    When the rule file lies under the folder Semgrep was started in, Semgrep puts
    the dotted path from that folder to the rule file's folder in front of each
    id, so one rule is reported under different ids depending on where the
    scanner starts. Rule ids hold dots themselves, so the id is found by
    matching the rule file's ids, not by cutting a fixed prefix.
    """
    if reported in known:
        return reported
    candidates = [rule for rule in known if reported.endswith("." + rule)]
    return candidates[0] if len(candidates) == 1 else None


def _record_own_rule_ids(findings: List[Dict], known: frozenset) -> int:
    """Set each finding's ``check_id`` to its rule-file id; return how many named none."""
    if not known:
        return 0
    unmatched = 0
    for finding in findings:
        own = own_rule_id(finding["check_id"], known)
        if own is None:
            unmatched += 1
        else:
            finding["check_id"] = own
    if unmatched:
        logger.warning("%d Semgrep finding(s) named no rule of the rule file", unmatched)
    return unmatched


def _is_third_party(finding: Dict) -> bool:
    check_id = finding.get("check_id", "").lower()
    return "third_party" in check_id or "external_api" in check_id


def _has_third_party(findings_by_file: Dict[str, List]) -> bool:
    return any(_is_third_party(finding) for findings in findings_by_file.values() for finding in findings)


def _not_finished(path: str, kind: str, extension_dir: str) -> Dict[str, str]:
    return {
        "file": JavaScriptAnalyzer._get_relative_path(path, extension_dir),
        "reason": f"Semgrep did not finish this file ({kind})",
    }


def _place(finding: Dict) -> str:
    """The rule of a finding, and where in the file it is."""
    return json.dumps([finding["check_id"], finding.get("start"), finding.get("end")], sort_keys=True)


def _add_findings(found: Dict[str, List], more: Dict[str, List]) -> None:
    """Add the findings of the second tries that the first ones do not have."""
    for rel, findings in more.items():
        first = found.get(rel, [])
        places = {_place(finding) for finding in first}
        found[rel] = first + [finding for finding in findings if _place(finding) not in places]


class JavaScriptAnalyzer(BaseAnalyzer):
    """Scans an unpacked extension's scripts with Semgrep."""

    def __init__(self):
        super().__init__(name="JavaScriptAnalyzer")
        self.sast_config = self._load_sast_config()
        self.semgrep_config = self._get_semgrep_config()

    @staticmethod
    def _load_sast_config() -> Dict:
        """Scan settings (size limit, batching); {} uses the defaults."""
        try:
            with open(SETTINGS_PATH, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            logger.warning("The bundled SAST settings are missing; using defaults")
        except json.JSONDecodeError as exc:
            logger.error("The SAST settings are not valid JSON: %s", describe(exc))
        return {}


    def _get_semgrep_config(self) -> Optional[str]:
        """Return the bundled Semgrep rules file, or None when it is missing or invalid.

        Only the bundled rules run. Registry rule packs (p/..., auto) are never
        used as a fallback: they carry their own license terms and need network
        access, and a scan without the bundled rules is a SAST failure.
        """
        self.semgrep_config_error: Optional[str] = None
        path = BUNDLED_RULES_PATH
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.semgrep_config_error = "Bundled Semgrep rules are missing"
        except (OSError, yaml.YAMLError):
            self.semgrep_config_error = "Bundled Semgrep rules could not be read"
        else:
            rules = document.get("rules") if isinstance(document, dict) else None
            if not isinstance(rules, list) or not rules or not all(
                isinstance(rule, dict) and isinstance(rule.get("id"), str) and rule["id"]
                for rule in rules
            ):
                self.semgrep_config_error = "Bundled Semgrep rules are invalid"
        if self.semgrep_config_error:
            logger.error("%s", self.semgrep_config_error)
            return None
        logger.info("Using the bundled Semgrep rules")
        return str(path)

    @staticmethod
    def _extract_javascript_files(extension_dir: str, manifest: Dict) -> tuple[List[str], bool]:
        """Collect declared scripts and flag incomplete or out-of-scope manifest evidence."""
        root = Path(extension_dir).resolve()
        paths = []
        invalid_reference = False
        # The manifest parser stores a missing background as None and a missing
        # service worker or script list as None; neither is an invalid reference.
        background = manifest.get("background") or {}
        if isinstance(background, dict):
            if background.get("service_worker") is not None:
                paths.append([background["service_worker"]])
            if background.get("scripts") is not None:
                paths.append(background["scripts"])
        else:
            invalid_reference = True

        content_scripts = manifest.get("content_scripts") or []
        if isinstance(content_scripts, list):
            for script in content_scripts:
                if not isinstance(script, dict):
                    invalid_reference = True
                elif "js" in script:
                    paths.append(script["js"])
        else:
            invalid_reference = True

        scripts = set()
        for group in paths:
            if not isinstance(group, list):
                invalid_reference = True
                continue
            for filename in group:
                if not isinstance(filename, str) or not filename.strip():
                    invalid_reference = True
                    continue
                file_path = f"{extension_dir}/{filename}"
                try:
                    if Path(file_path).resolve().is_relative_to(root):
                        scripts.add(file_path)
                    else:
                        invalid_reference = True
                except (OSError, RuntimeError, ValueError):
                    invalid_reference = True

        logger.info("Extracted %d unique JavaScript files from manifest", len(scripts))
        return sorted(scripts), invalid_reference

    @staticmethod
    def _coverage_record(
        extension_dir: str,
        inventory: CodeInventory,
        files_to_scan: List[str],
        skipped: List[Dict],
        scan_error: bool,
        untraced: Sequence[str] = (),
    ) -> Dict:
        """Describe which of the package's code Semgrep analyzed.

        Coverage is complete only when every file in the code inventory was
        handed to Semgrep, the scan finished without an error, the data-flow
        rules left none of their scripts out (``untraced``), and the package
        has no inline, remote, or unresolved code that a file scan cannot cover.
        """
        analyzed = relative(files_to_scan, extension_dir)
        skipped_rel = relative(
            (os.path.join(extension_dir, item["file"]) for item in skipped), extension_dir
        )
        untraced_rel = relative((os.path.join(extension_dir, name) for name in untraced), extension_dir)
        unanalyzed = sorted((inventory.files - analyzed) | skipped_rel | untraced_rel) + inventory.unaccounted
        if scan_error:
            state = "failed"
        elif inventory.total == len(inventory.text_only):
            # Text that could run but that nothing names is scanned, yet alone
            # it is not code the package is known to run.
            state = "no_code"
        elif not analyzed:
            state = "not_analyzed"
        elif unanalyzed:
            state = "partial"
        else:
            state = "complete"
        return {
            "inventory_version": INVENTORY_VERSION,
            "state": state,
            "code_files": inventory.total,
            "analyzed_files": len(analyzed - untraced_rel),
            "unanalyzed_files": len(unanalyzed),
            "unanalyzed_examples": unanalyzed[:COVERAGE_EXAMPLE_LIMIT],
            "skipped_files": skipped[:COVERAGE_EXAMPLE_LIMIT],
            "inline_code": len(inventory.inline),
            "unresolved_references": len(inventory.unresolved),
            "absent_references": len(inventory.absent),
            "pattern_references": len(inventory.patterns),
            "remote_references": len(inventory.remote),
            "unreadable_files": len(inventory.unreadable),
            "archive_anomalies": len(inventory.archive_anomalies),
            "nested_archives": len(inventory.nested_archives),
        }

    @staticmethod
    def _resolve_semgrep_executable() -> Optional[str]:
        """
        Resolve the Semgrep executable the same way local and production runs expect it.

        Resolution order:
        1. `SEMGREP_BIN` override
        2. `semgrep` on PATH
        3. sibling binary next to the active Python interpreter (e.g. `.venv/bin/semgrep`)
        4. binary inside the active Python prefix (e.g. `/app/.venv/bin/semgrep`)
        """
        candidates: List[Path] = []

        env_override = os.getenv("SEMGREP_BIN")
        if env_override:
            candidates.append(Path(env_override).expanduser())

        path_hit = shutil.which("semgrep")
        if path_hit:
            candidates.append(Path(path_hit))

        bin_name = "semgrep.exe" if os.name == "nt" else "semgrep"
        python_sibling = Path(sys.executable).parent / bin_name
        candidates.append(python_sibling)

        prefix_bin_dir = Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")
        candidates.append(prefix_bin_dir / bin_name)

        seen: set[str] = set()
        for candidate in candidates:
            candidate_str = str(candidate)
            if candidate_str in seen:
                continue
            seen.add(candidate_str)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate_str

        return None

    @staticmethod
    def _alias_targets(file_paths: List[str], alias_dir: str, as_script=frozenset()) -> tuple:
        """Give files Semgrep skips by name a neutral name it will read.

        Semgrep silently leaves out any target called ``*.min.js``, and reads a
        file as JavaScript only by its extension. An extension can name its
        background script that way, so each such file is passed through a
        symlink with a plain name. A file in ``as_script`` (code found by its
        text under another extension) is passed with a ``.js`` name. Returns
        the targets to pass and a map from each alias back to the real path.
        """
        targets: List[str] = []
        aliases: Dict[str, str] = {}
        for index, path in enumerate(file_paths):
            name = os.path.basename(path).lower()
            suffix = os.path.splitext(name)[1]
            renamed = suffix not in SCRIPT_SUFFIXES and path in as_script
            if ".min." not in name and not renamed:
                targets.append(path)
                continue
            if suffix not in SCRIPT_SUFFIXES:
                suffix = ".js"
            alias = os.path.join(alias_dir, f"m{index}{suffix}")
            try:
                os.symlink(os.path.abspath(path), alias)
            except OSError:
                targets.append(path)
                continue
            targets.append(alias)
            aliases[os.path.abspath(alias)] = path
        return targets, aliases

    @staticmethod
    def _restore_aliases(payload: Dict, aliases: Dict[str, str]) -> None:
        """Put the real path back wherever Semgrep reported an alias."""

        def real(path):
            if not isinstance(path, str):
                return path
            return aliases.get(os.path.abspath(path), path)

        for key in ("results", "errors"):
            items = payload.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and "path" in item:
                        item["path"] = real(item["path"])
        paths = payload.get("paths")
        if isinstance(paths, dict) and isinstance(paths.get("scanned"), list):
            paths["scanned"] = [real(path) for path in paths["scanned"]]

    @staticmethod
    def _decode_semgrep_result(
        result: subprocess.CompletedProcess,
        targets: List[str],
        aliases: Optional[Dict[str, str]] = None,
        known_rules: frozenset = frozenset(),
    ) -> Dict:
        """Keep reported findings and identify incomplete scanner coverage.

        Each finding is recorded under its own id from the rule file
        (``known_rules``), whatever folder Semgrep was started in. An id that
        matches no single rule is kept as reported, and counted. A rule that ran
        out of time on a file is recorded under its own id in the same way.
        """
        try:
            payload = json.loads(result.stdout) if result.stdout else None
        except json.JSONDecodeError:
            payload = None
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            return {"results": [], "scan_error": "Semgrep returned no valid findings document"}
        if aliases:
            JavaScriptAnalyzer._restore_aliases(payload, aliases)

        findings = [
            item
            for item in payload["results"]
            if isinstance(item, dict)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("check_id"), str)
            and item["check_id"]
            and isinstance(item.get("extra", {}), dict)
        ]
        paths = payload.get("paths")
        scanned = paths.get("scanned") if isinstance(paths, dict) else None
        covered = (
            isinstance(scanned, list)
            and all(isinstance(path, str) for path in scanned)
            and {os.path.abspath(path) for path in targets}
            <= {os.path.abspath(path) for path in scanned}
        )
        errors = payload.get("errors")
        # A rule timeout or a partial parse is a warning about ONE file: Semgrep
        # finished, but did not fully read that file. Those files are returned as
        # incomplete so coverage counts them as not analyzed. Any other error, or
        # one that names no requested file, still fails the scan.
        incomplete: Dict[str, str] = {}
        timeouts: List[tuple] = []
        unplaced_errors = False
        requested = {os.path.abspath(path): path for path in targets}
        if isinstance(errors, list):
            for error in errors:
                path = error.get("path") if isinstance(error, dict) else None
                target = requested.get(os.path.abspath(path)) if isinstance(path, str) else None
                if target is None or error.get("level") != "warn":
                    unplaced_errors = True
                    continue
                kind = error.get("type")
                if isinstance(kind, list) and kind:
                    kind = kind[0]
                incomplete.setdefault(target, str(kind or "scan warning"))
                rule = error.get("rule_id")
                if kind == "Timeout" and isinstance(rule, str) and rule:
                    timeouts.append((rule_timeouts.TIMEOUT, target, rule))
        timeouts += rule_timeouts.fixpoint(payload, {**requested, **(aliases or {})})
        detail = None
        if result.returncode != 0 and (result.returncode != 1 or not findings):
            detail = f"Semgrep exited with status {result.returncode}"
        elif len(findings) != len(payload["results"]) or not isinstance(errors, list):
            detail = "Semgrep returned invalid evidence"
        elif unplaced_errors:
            detail = "Semgrep reported scan errors"
        elif not covered:
            detail = "Semgrep did not analyze every requested file"
        return {
            "results": findings,
            "scan_error": detail,
            "incomplete": incomplete,
            "timeouts": [
                (limit, path, own_rule_id(rule, known_rules) or rule)
                for limit, path, rule in timeouts
            ],
            "unmatched_rule_ids": _record_own_rule_ids(findings, known_rules),
        }

    @staticmethod
    def _batch_timeout(file_paths: List[str], timeout_per_file: int) -> int:
        """Seconds allowed for one Semgrep run: per file, plus per megabyte."""
        size_mb = 0.0
        for path in file_paths:
            try:
                size_mb += os.path.getsize(path) / (1024 * 1024)
            except OSError:
                pass
        return int(len(file_paths) * timeout_per_file + size_mb * 20 + 60)

    def _too_large(self, file_path: str) -> tuple[bool, Optional[str]]:
        """Whether a file is over the size Semgrep is asked to read."""
        max_size_kb = self.sast_config.get("sast_max_file_size_kb", 20480)
        try:
            size_kb = os.path.getsize(file_path) / 1024
        except OSError:
            return False, None
        if size_kb > max_size_kb:
            return True, f"file size ({size_kb:.1f}KB) exceeds threshold ({max_size_kb}KB)"
        return False, None

    @staticmethod
    def _is_semgrep_installed() -> bool:
        """Whether a Semgrep executable is found and answers ``--version``."""
        semgrep = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep:
            logger.error(
                "Semgrep is not installed or not reachable from the current environment. "
                "Use the project venv (`uv run`) or set SEMGREP_BIN."
            )
            return False
        global _semgrep_version  # pylint: disable=global-statement
        try:
            answer = subprocess.run(
                [semgrep, "--version"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
                env=semgrep_environment(),
            )
            reported = (getattr(answer, "stdout", None) or "").strip().splitlines()
            _semgrep_version = reported[-1].strip()[:64] if reported else None
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            logger.error("Semgrep does not run: %s", describe(exc))
            return False

    @staticmethod
    def _invoke_semgrep(
        semgrep: str, file_paths: List[str], config: str, timeout: float, as_script, jobs: int = 1,
        limits: Sequence[str] = (),
    ) -> Dict:
        """Run Semgrep once over ``file_paths``, ``jobs`` files at a time, and decode its report."""
        with tempfile.TemporaryDirectory(prefix="sast-targets-") as alias_dir:
            targets, aliases = JavaScriptAnalyzer._alias_targets(file_paths, alias_dir, as_script)
            result = subprocess.run(
                [semgrep, "--config", config, "--json", "--jobs", str(jobs), *SEMGREP_TARGET_ARGS, *limits, *targets],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,  # exit status 1 means findings
                env=semgrep_environment(),
            )
        return JavaScriptAnalyzer._decode_semgrep_result(
            result, file_paths, aliases, rule_ids(config)
        )

    @staticmethod
    def _run_semgrep_scan(file_path: str, config: str, as_script=frozenset()) -> Optional[Dict]:
        """One file on its own (used when batching is off); None when Semgrep cannot run."""
        semgrep = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep:
            logger.error("No Semgrep executable for a file")
            return None
        try:
            return JavaScriptAnalyzer._invoke_semgrep(semgrep, [file_path], config, 300, as_script)
        except subprocess.TimeoutExpired:
            logger.error("Semgrep timed out on a file")
        except Exception as exc:
            logger.error("Semgrep failed on a file: %s", describe(exc))
        return None

    @staticmethod
    def _get_relative_path(file_path: str, base_dir: str) -> str:
        """``file_path`` relative to ``base_dir``, or its name alone; never starts with a slash."""
        if file_path.startswith(base_dir):
            return file_path[len(base_dir):].lstrip("/")
        return file_path.split("/")[-1]

    @staticmethod
    def _scan_file_for_third_party_api(
        file_path: str, extension_dir: str, local_name: bool = False
    ) -> Optional[Dict]:
        """A third-party finding for the first fetch() to a remote host in the file, read as text.

        Semgrep's text patterns can miss such calls in minified code, so this
        stands in when the scan found none. The address of the call says where it
        goes. ``local_name`` asks for a call whose address has one of ``LOCAL_NAMES``
        in it, else for one without.
        """
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
                text = handle.read()
            for match in _FETCH_TO_HOST.finditer(text):
                call = match.group(0)
                if any(name in call for name in LOCAL_NAMES) is not local_name:
                    continue
                if _FETCH_TO_SELF.match(text, match.start()):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                source_lines = text.split("\n")
                return {
                    "check_id": THIRD_PARTY_RULE,
                    "path": JavaScriptAnalyzer._get_relative_path(file_path, extension_dir),
                    "start": {"line": line, "col": match.start(), "offset": match.start()},
                    "end": {"line": line, "col": match.end(), "offset": match.end()},
                    "offset_unit": "character",
                    "extra": {
                        "severity": "ERROR",
                        "message": f"Third-party API call: the extension calls an external domain with fetch: {call[:80]}",
                        "metadata": {
                            "category": "third-party-api",
                            "mitre": ["T1041", "T1071"],
                            "owasp": ["A01-Broken Access Control", "A05-Security Misconfiguration"],
                        },
                        "lines": source_lines[line - 1][:200] if line <= len(source_lines) else "",
                    },
                }
        except Exception as exc:
            logger.debug("Text check for third-party calls failed on a file: %s", describe(exc))
        return None

    @staticmethod
    def _run_semgrep_batch_scan(
        file_paths: List[str],
        extension_dir: str,
        config: str,
        timeout: int = 300,
        as_script=frozenset(),
        jobs: int = 1,
    ) -> Dict[str, List]:
        """One Semgrep run over a batch: relative path → findings, plus this module's own keys."""
        if not file_paths:
            return {}
        semgrep = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep:
            logger.error("No Semgrep executable for the batch scan")
            return {ERROR_KEY: [{"detail": "semgrep executable not found"}]}
        try:
            evidence = JavaScriptAnalyzer._invoke_semgrep(semgrep, file_paths, config, timeout, as_script, jobs)
        except subprocess.TimeoutExpired:
            logger.error("Semgrep timed out after %ds on %d files", timeout, len(file_paths))
            return {ERROR_KEY: [{"detail": f"batch scan timed out after {timeout}s"}]}
        except Exception as exc:
            logger.error("Semgrep batch scan failed: %s", describe(exc))
            return {ERROR_KEY: [{"detail": str(exc)}]}

        by_file: Dict[str, List] = {
            JavaScriptAnalyzer._get_relative_path(path, extension_dir): [] for path in file_paths
        }
        for finding in evidence["results"]:
            rel = JavaScriptAnalyzer._get_relative_path(finding["path"], extension_dir)
            if rel in by_file:
                by_file[rel].append(finding)
        _add_third_party_from_text(by_file, file_paths, extension_dir, JavaScriptAnalyzer._scan_file_for_third_party_api)

        if evidence["scan_error"]:
            by_file[ERROR_KEY] = [{"detail": evidence["scan_error"]}]
        if evidence.get("incomplete"):
            by_file[INCOMPLETE_KEY] = [
                _not_finished(path, kind, extension_dir) for path, kind in sorted(evidence["incomplete"].items())
            ]
        if evidence.get("timeouts"):
            by_file[TIMEOUTS_KEY] = [
                (limit, JavaScriptAnalyzer._get_relative_path(path, extension_dir), rule)
                for limit, path, rule in evidence["timeouts"]
            ]
        return by_file

    def _run_parallel_batch_scans(
        self,
        file_paths: List[str],
        extension_dir: str,
        config: str,
        max_workers: int = 4,
        as_script=frozenset(),
        jobs: int = 1,
    ) -> Dict[str, List]:
        """Split the files into about ``max_workers`` batches and scan them side by side,
        at most ``jobs`` files at a time in all. The split does not depend on ``jobs``."""
        if not file_paths:
            return {}
        per_file = self.sast_config.get("scanning", {}).get("batch_timeout_per_file_seconds", 10)
        size = max(1, len(file_paths) // max_workers)
        batches = [file_paths[start:start + size] for start in range(0, len(file_paths), size)]
        side_by_side = min(max_workers, jobs)
        logger.info("Scanning %d files in %d batches", len(file_paths), len(batches))

        merged: Dict[str, List] = {}
        with ThreadPoolExecutor(max_workers=side_by_side) as pool:
            running = {
                pool.submit(
                    self._run_semgrep_batch_scan,
                    batch,
                    extension_dir,
                    config,
                    self._batch_timeout(batch, per_file),
                    as_script,
                    jobs // side_by_side,
                ): batch
                for batch in batches
            }
            for future in as_completed(running):
                try:
                    found = future.result()
                except Exception as exc:
                    # A lost batch is a failed scan, never a clean one.
                    logger.error("A batch of %d files failed: %s", len(running[future]), describe(exc))
                    merged[ERROR_KEY] = [{"detail": f"parallel batch scan failed: {exc}"}]
                    continue
                unfinished = found.pop(INCOMPLETE_KEY, [])
                timeouts = found.pop(TIMEOUTS_KEY, [])
                merged.update(found)
                if unfinished:
                    merged.setdefault(INCOMPLETE_KEY, []).extend(unfinished)
                if timeouts:
                    merged.setdefault(TIMEOUTS_KEY, []).extend(timeouts)
        return merged

    def _filter_files(self, file_paths: List[str], extension_dir: str) -> tuple[List[str], List[Dict]]:
        """Leave out only files too large to scan.

        Files are not skipped by name or folder. A file called jquery.min.js or
        sitting under lib/ is whatever its author put there, and code that is
        not read cannot be cleared.
        """
        scan, skipped = [], []
        for path in file_paths:
            too_large, reason = self._too_large(path)
            if too_large:
                skipped.append({"file": self._get_relative_path(path, extension_dir), "reason": reason})
            else:
                scan.append(path)
        logger.info("%d scripts: %d to scan, %d too large", len(file_paths), len(scan), len(skipped))
        return scan, skipped

    @staticmethod
    def _aggregate_findings(all_findings: Dict[str, List]) -> Dict:
        """Counts by severity."""
        counts = {"CRITICAL": 0, "ERROR": 0, "WARNING": 0, "INFO": 0}
        total = 0
        files = set()
        for rel, findings in all_findings.items():
            if findings:
                files.add(rel)
                for finding in findings:
                    total += 1
                    severity = finding.get("extra", {}).get("severity", "INFO")
                    counts[severity if severity in counts else "WARNING"] += 1
        return {"total_findings": total, "by_severity": counts, "files_with_findings": len(files)}

    def _summarize_sast_findings(self, all_findings: Dict[str, List]) -> Optional[str]:
        """A fixed line when the scan found nothing, else None."""
        try:
            stats = self._aggregate_findings(all_findings)
        except Exception as exc:
            logger.error("Could not summarise the SAST findings: %s", describe(exc))
            return None
        if stats["total_findings"] == 0:
            return "[RISK: LOW] No security findings detected in SAST analysis."
        return None

    def _jobs(self) -> int:
        """How many files a scan reads at the same time at most: as set, or one per usable core."""
        asked = self.sast_config.get("scanning", {}).get("semgrep_jobs", 0)
        return asked if type(asked) is int and asked > 0 else usable_cores()

    def _second_try_seconds(self) -> float:
        """The seconds for all second tries of a scan: as set, or the default when that is no number."""
        asked = self.sast_config.get("scanning", {}).get("second_try_seconds")
        return asked if type(asked) in (int, float) else SECOND_TRY_SECONDS

    def _second_try_memory_mb(self) -> int:
        """The memory limit of one second try: as set, or the default when that is no number above 0."""
        asked = self.sast_config.get("scanning", {}).get("second_try_memory_mb")
        return asked if type(asked) is int and asked > 0 else SECOND_TRY_MEMORY_MB

    def _scan(
        self, files: List[str], extension_dir: str, as_script, config: Optional[str] = None
    ) -> Dict[str, List]:
        """Scan in parallel batches, one batch, or file by file, as the settings say."""
        config = config or self.semgrep_config
        scanning = self.sast_config.get("scanning", {})
        workers = scanning.get("max_parallel_workers", 4)
        jobs = self._jobs()
        if scanning.get("parallel_enabled", True) and len(files) > workers:
            return self._run_parallel_batch_scans(
                file_paths=files,
                extension_dir=extension_dir,
                config=config,
                max_workers=workers,
                as_script=as_script,
                jobs=jobs,
            )
        if scanning.get("batch_enabled", True):
            return self._run_semgrep_batch_scan(
                file_paths=files,
                extension_dir=extension_dir,
                config=config,
                timeout=self._batch_timeout(files, scanning.get("batch_timeout_per_file_seconds", 10)),
                as_script=as_script,
                jobs=jobs,
            )
        found: Dict[str, List] = {}
        for path in files:
            evidence = self._run_semgrep_scan(file_path=path, config=config, as_script=as_script)
            rel = self._get_relative_path(path, extension_dir)
            found[rel] = evidence["results"] if evidence else []
            error = evidence["scan_error"] if evidence else "Sequential Semgrep scan failed"
            if error:
                found[ERROR_KEY] = [{"detail": error}]
            if evidence and evidence.get("incomplete"):
                kind = next(iter(evidence["incomplete"].values()))
                found.setdefault(INCOMPLETE_KEY, []).append(
                    {"file": rel, "reason": f"Semgrep did not finish this file ({kind})"}
                )
            for limit, _, rule in (evidence or {}).get("timeouts") or []:
                found.setdefault(TIMEOUTS_KEY, []).append((limit, rel, rule))
        return found

    def _second_try(
        self, found: Dict[str, List], files: List[str], extension_dir: str, as_script, config: str, seconds: float
    ) -> Tuple[Dict[str, List], float, Dict[str, Dict]]:
        """Read each file that a rule ran out of time on once more: what each of these
        second tries finds, the seconds left, and Semgrep's answer for each that ended.

        The smallest file comes first. A file stays listed as incomplete, also when its
        second try reads it to the end. One that fails, that needs too much memory, or that
        the time is up for, finds nothing.
        """
        slow = {rel for limit, rel, _ in found.get(TIMEOUTS_KEY, []) if limit == rule_timeouts.TIMEOUT}
        semgrep = self._resolve_semgrep_executable() if slow and seconds > 0 else None
        if not semgrep or ERROR_KEY in found:
            return {}, seconds, {}
        paths = [path for path in files if self._get_relative_path(path, extension_dir) in slow]
        paths.sort(key=lambda path: (_file_size(path), path))
        limits = (*SECOND_TRY_ARGS, "--max-memory", str(self._second_try_memory_mb()))
        end = time.monotonic() + seconds
        started = []

        def read(path: str) -> Optional[Dict]:
            left = end - time.monotonic()
            if left <= 0:
                return None
            started.append(path)
            try:
                evidence = self._invoke_semgrep(semgrep, [path], config, left, as_script, limits=limits)
            except subprocess.TimeoutExpired:
                return None
            except Exception as exc:
                logger.error("The second try of a file failed: %s", describe(exc))
                return None
            return None if evidence["scan_error"] else evidence

        with ThreadPoolExecutor(max_workers=min(SECOND_TRIES_AT_ONCE, self._jobs())) as pool:
            tries = list(pool.map(read, paths))
        ended = [(self._get_relative_path(path, extension_dir), a) for path, a in zip(paths, tries) if a]
        finished = [rel for rel, evidence in ended if not evidence["incomplete"]]
        found[SECOND_TRY_KEY] = [{"files": len(started), "finished": len(finished)}]
        logger.info("Second try: %d of %d files, %d finished", len(started), len(paths), len(finished))
        more = {rel: evidence["results"] for rel, evidence in ended}
        return more, max(0.0, end - time.monotonic()), dict(ended)

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        if manifest is None:
            return None

        inventory = build_inventory(extension_dir, manifest, archive_anomalies(extension_dir))
        if not self.semgrep_config:
            unavailable = getattr(self, "semgrep_config_error", None) or "Bundled Semgrep rules are missing"
        elif not self._is_semgrep_installed():
            unavailable = "Semgrep executable unavailable"
        else:
            unavailable = None
        if unavailable:
            return {
                "sast_analysis": None,
                "sast_findings": {},
                "scan_error": True,
                "scan_error_detail": unavailable,
                "coverage": self._coverage_record(extension_dir, inventory, [], [], True),
            }

        # Every script in the package is scanned, not only those the manifest
        # names: popup, options and side-panel pages run with the same
        # privileges, as does anything they import. Code found by its text under
        # another name is scanned as a script too.
        declared, invalid_reference = self._extract_javascript_files(extension_dir, manifest)
        packaged = [
            os.path.join(extension_dir, rel)
            for rel in inventory.files
            if os.path.splitext(rel)[1].lower() in SCRIPT_SUFFIXES or rel in inventory.text_only
        ]
        scripts = sorted({os.path.normpath(path) for path in (*declared, *packaged)})
        files, skipped = self._filter_files(scripts, extension_dir)
        too_large = [item["file"] for item in skipped]
        as_script = frozenset(os.path.normpath(os.path.join(extension_dir, rel)) for rel in inventory.text_only)
        error_detail = "Manifest contains invalid script references" if invalid_reference else None

        if not files:
            coverage = self._coverage_record(extension_dir, inventory, [], skipped, bool(error_detail))
            if error_detail:
                return {"sast_findings": {}, "scan_error": True, "scan_error_detail": error_detail, "coverage": coverage}
            return {"sast_findings": {}, "coverage": coverage}

        findings = self._scan(files, extension_dir, as_script)
        more, seconds, _ = self._second_try(
            findings, files, extension_dir, as_script, self.semgrep_config, self._second_try_seconds()
        )

        # A Semgrep failure is not a clean scan: it is reported, and coverage says so.
        if ERROR_KEY in findings:
            problem = findings.pop(ERROR_KEY)
            if isinstance(problem, list) and problem and isinstance(problem[0], dict):
                error_detail = error_detail or problem[0].get("detail", "SAST scan failed")
            else:
                error_detail = error_detail or "SAST scan failed"
            logger.error("SAST scan error; the scan reports it and its coverage says so")

        # Files Semgrep did not finish keep their findings but count as not analyzed.
        timeouts = rule_timeouts.record(findings.pop(TIMEOUTS_KEY, []), findings.pop(SECOND_TRY_KEY, None))
        unfinished = findings.pop(INCOMPLETE_KEY, [])
        unfinished_rel = {item["file"] for item in unfinished}
        analyzed = [path for path in files if self._get_relative_path(path, extension_dir) not in unfinished_rel]
        skipped = skipped + sorted(unfinished, key=lambda item: item["file"])

        _add_third_party_from_text(findings, files, extension_dir, self._scan_file_for_third_party_api)
        _add_outside_call(findings, files, extension_dir)
        # Last, so that the text checks still find what they find without a second try.
        _add_findings(findings, more)
        flow_findings, flow_coverage, flow_timeouts = self._flow_scan(
            files, extension_dir, as_script, seconds, too_large
        )
        # Before the scan says where each script with a finding runs, so that a script
        # with a match of this rule alone is among them.
        password_findings, password_record = self._password_scan(files, extension_dir, as_script, flow_coverage)
        if password_record is not None:
            flow_coverage[password_run.KEY] = password_record
        flow_findings = password_run.joined(flow_findings, password_findings)
        if flow_findings:
            flow_coverage["roles"] = _roles(inventory, findings, flow_findings)
        modules = _bundle_modules(findings, extension_dir)
        if modules:
            flow_coverage["bundle_modules"] = modules
        # Last of all, so that the rules on trial take no time and no match from a run that
        # counts.
        on_trial = self._trial_scan(files, extension_dir, as_script)
        if on_trial is not None:
            flow_coverage[trial_run.KEY] = on_trial
        # A script they left out keeps its findings but counts as not analyzed.
        untraced = flow_coverage.get("too_large", [])
        return {
            "sast_analysis": self._summarize_sast_findings(all_findings=findings),
            "sast_findings": findings,
            "scan_error": error_detail is not None,
            "scan_error_detail": error_detail,
            "coverage": self._coverage_record(
                extension_dir, inventory, analyzed, skipped, error_detail is not None, untraced
            ),
            "flow_findings": flow_findings,
            "flow_coverage": flow_coverage,
            "rule_timeouts": {"code": timeouts, "flow": flow_timeouts},
        }

    def _flow_scan(
        self, files: List[str], extension_dir: str, as_script, seconds: float, left_out: Sequence[str] = ()
    ) -> tuple:
        """The data-flow rules over ``files``: findings per file, their own coverage, and
        their own timeouts (None when they did not run).

        A file over the size cap is listed in ``too_large`` and not scanned, which
        bounds the run's time. ``seconds`` is what is left for second tries. ``left_out``
        names the scripts that no run gets. ``traced`` says how far each script was read.
        Kept apart from the main scan: a flow rule that times out or fails is
        recorded here and nowhere else. Only flow rule ids are kept, so findings
        the batch scan adds from file text never enter this result.
        """
        scanning = self.sast_config.get("scanning", {})
        names = {path: self._get_relative_path(path, extension_dir) for path in files}
        read = trace_record.left_out(left_out, trace_record.TOO_LARGE)
        off = None
        if not scanning.get("flow_rules_enabled", True):
            off = "data-flow rules are turned off"
        elif not FLOW_RULES_PATH.is_file():
            off = "data-flow rules are missing"
        if off:
            read.update(trace_record.left_out(names.values(), trace_record.NOT_RUN))
            return {}, {"ran": False, "reason": off, "traced": trace_record.record(read)}, None
        cap = scanning.get("flow_max_file_size_kb", FLOW_MAX_FILE_SIZE_KB) * 1024
        sizes = {path: _file_size(path) for path in files}
        too_large = sorted(names[path] for path in files if sizes[path] > cap)
        read.update(trace_record.left_out(too_large, trace_record.TOO_LARGE))
        files = [path for path in files if sizes[path] <= cap]
        if not files:
            reason = "every script is over the size cap"
            return {}, {
                "ran": False, "reason": reason, "too_large": too_large, "traced": trace_record.record(read),
            }, None
        config = str(FLOW_RULES_PATH)
        found = self._scan(files, extension_dir, as_script, config=config)
        more, _, second_tries = self._second_try(found, files, extension_dir, as_script, config, seconds)
        error = _flow_error(found.pop(ERROR_KEY, None))
        unfinished = sorted(item["file"] for item in found.pop(INCOMPLETE_KEY, []))
        late = found.pop(TIMEOUTS_KEY, [])
        timeouts = rule_timeouts.record(late, found.pop(SECOND_TRY_KEY, None))
        read.update(trace_record.of_run(
            [names[path] for path in files], found, late, unfinished, error is not None, second_tries, rule_ids(config)
        ))
        _add_findings(found, more)
        flows = {}
        for rel, items in sorted(found.items()):
            kept = [f for f in items or [] if str(f.get("check_id", "")).startswith(FLOW_RULE_PREFIX)]
            if kept:
                flows[rel] = kept
        return flows, {
            "ran": True,
            "files": len(files),
            "incomplete": unfinished,
            "too_large": too_large,
            "error": error,
            "traced": trace_record.record(read),
        }, timeouts

    def _password_scan(self, files: List[str], extension_dir: str, as_script, flow_coverage: Dict) -> tuple:
        """The data-flow rule for the value of a password field over the scripts that it
        needs: its matches per file, and the record of its call (None when the data-flow
        rules did not run).

        One call with the rule file, without a second try, and none when the rule needs no
        script of the package. A call that fails or does not finish says so in its own
        record, and nothing else in the scan's result changes with it.
        """
        if not flow_coverage.get("ran"):
            return {}, None
        config = str(password_run.RULES_PATH)
        found: Dict[str, List] = {}
        known: frozenset = frozenset()
        scripts: List[str] = []
        try:
            known = rule_ids(config)
            cap = self.sast_config.get("scanning", {}).get("flow_max_file_size_kb", FLOW_MAX_FILE_SIZE_KB) * 1024
            files = [path for path in files if _file_size(path) <= cap]
            scripts = password_run.given(config, files)
            if scripts:
                found = self._scan(scripts, extension_dir, as_script, config=config)
            failed = ERROR_KEY in found
        except Exception as exc:  # whatever happens in this call, the rest of the scan stands
            logger.error("The call of the rule for a password value failed: %s", describe(exc))
            found, failed = {}, True
        unfinished = found.get(INCOMPLETE_KEY, []) if not failed else []
        flows = {}
        for rel, items in sorted(found.items()):
            if rel in (ERROR_KEY, INCOMPLETE_KEY, TIMEOUTS_KEY, SECOND_TRY_KEY):
                continue
            kept = [
                password_run.finding(f) for f in items or []
                if isinstance(f, dict) and f.get("check_id") in known
                and str(f["check_id"]).startswith(FLOW_RULE_PREFIX)
            ]
            if kept:
                flows[rel] = kept
        return flows, password_run.record(
            files=len(files),
            scripts=len(scripts),
            incomplete=sorted({item["file"] for item in unfinished}),
            failed=failed,
        )

    def _trial_scan(self, files: List[str], extension_dir: str, as_script) -> Optional[Dict]:
        """The data-flow rules on trial over the scripts that the data-flow rules get: what
        they noted and how their run ended. None when they are turned off or missing.

        One run, without a second try: one Semgrep call, or one for each part of the run
        when a rule says which scripts it needs (trial_run.parts). A run that fails or does
        not finish says so in its own record, and nothing else in the scan's result changes
        with it.
        """
        if not trial_run.enabled(self.sast_config) or not trial_run.RULES_PATH.is_file():
            return None
        config, started = str(trial_run.RULES_PATH), time.monotonic()
        found: Dict[str, List] = {}
        known: frozenset = frozenset()
        asked: Optional[List[trial_run.Part]] = None
        told_apart = 0.0
        try:
            known = rule_ids(config)
            scanning = self.sast_config["scanning"]
            cap = scanning.get("flow_max_file_size_kb", FLOW_MAX_FILE_SIZE_KB) * 1024
            files = [path for path in files if _file_size(path) <= cap]
            if files:
                asked = trial_run.parts(config, files)
                told_apart = time.monotonic() - started
                found = self._trial_calls(asked, files, extension_dir, as_script, config)
            failed = ERROR_KEY in found
        except Exception as exc:  # a rule on trial must never fail a scan
            logger.error("The run of the rules on trial failed: %s", describe(exc))
            found, failed = {}, True
        unfinished = found.get(INCOMPLETE_KEY, []) if not failed else []
        incomplete = sorted({item["file"] for item in unfinished})
        return trial_run.record(
            found,
            known,
            files=len(files),
            seconds=time.monotonic() - started,
            failed=failed,
            incomplete=incomplete,
            asked=asked,
            check_seconds=told_apart,
        )

    def _trial_calls(
        self,
        asked: Optional[List[trial_run.Part]],
        files: List[str],
        extension_dir: str,
        as_script,
        config: str,
    ) -> Dict[str, List]:
        """What Semgrep finds with the rules on trial: in one call with the rule file, or,
        when a rule says which scripts it needs, in one call for each part of the run. A
        part without scripts starts no call, as any scan without scripts."""
        if asked is None:
            return self._scan(files, extension_dir, as_script, config=config)
        found: Dict[str, List] = {}
        with tempfile.TemporaryDirectory(prefix="sast-trial-rules-") as folder:
            for number, part in enumerate(asked):
                rules = trial_run.write(part.rules, Path(folder) / f"part-{number}.yaml")
                ended = self._scan(part.files, extension_dir, as_script, config=rules)
                for key, items in ended.items():
                    found.setdefault(key, []).extend(items or [])
        return found


def _file_size(path: str) -> int:
    """The file's size in bytes, or 0 when it cannot be read."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _roles(inventory: CodeInventory, *runs: Dict[str, List]) -> Dict[str, List[str]]:
    """Where each script with a finding in one of the ``runs`` runs: the code inventory's
    ``roles``. The purpose-mismatch gate joins a read and a send in two scripts by it."""
    named = {rel for found in runs for rel, items in found.items() if items}
    return {rel: sorted(inventory.roles.get(rel, {UNSAID})) for rel in sorted(named)}


def _bundle_modules(findings_by_file: Dict[str, List], extension_dir: str) -> Dict[str, List]:
    """For each bundled file with matches in more than one module, each match with the
    module that holds it, both as [start, end] in bytes. The purpose-mismatch gate counts
    the modules as files."""
    held = {}
    for rel, findings in sorted(findings_by_file.items()):
        if len(findings) < 2:
            continue
        try:
            with open(os.path.join(extension_dir, rel), "rb") as handle:
                script = handle.read()
            modules = bundle_modules.holding(_places_in_bytes(findings, script), script)
        except Exception as exc:  # the file then counts as one part
            logger.debug("The modules of a file could not be read: %s", describe(exc))
            continue
        if len(set(modules.values())) > 1:
            held[rel] = [[list(place), list(module)] for place, module in sorted(modules.items())]
    return held


def _places_in_bytes(findings: List[Dict], script: bytes) -> set:
    """Where the matches start and end, as Semgrep counts, in bytes. The text checks count
    the characters of the text they read. Theirs are left out, unless both are the same."""
    alike = script.isascii() and b"\r" not in script
    places, others = set(), set()
    for finding in findings:
        start, end = (finding.get(edge, {}).get("offset") for edge in ("start", "end"))
        if isinstance(start, int) and isinstance(end, int):
            (places if alike or "offset_unit" not in finding else others).add((start, end))
    return places - others


def _flow_error(error) -> Optional[str]:
    """What went wrong in the flow run, from the batch scan's error entry, or None."""
    if isinstance(error, list) and error and isinstance(error[0], dict):
        return error[0].get("detail") or "data-flow scan failed"
    return "data-flow scan failed" if error else None


def _add_third_party_from_text(findings_by_file: Dict[str, List], file_paths: List[str], extension_dir: str, read) -> None:
    """When the scan reported no third-party call, add at most one that ``read`` finds in the text."""
    if _has_third_party(findings_by_file):
        return
    for local_name in (False, True):
        for path in file_paths:
            finding = read(path, extension_dir, local_name)
            if finding:
                rel = JavaScriptAnalyzer._get_relative_path(path, extension_dir)
                findings_by_file.setdefault(rel, []).append(finding)
                return


def _add_outside_call(
    findings_by_file: Dict[str, List], file_paths: List[str], extension_dir: str
) -> None:
    """Add the text check's finding for a call to an address on another host."""
    if _has_third_party(findings_by_file):
        return
    for path in file_paths:
        rel = JavaScriptAnalyzer._get_relative_path(path, extension_dir)
        finding = outside_calls.finding(path, rel)
        if finding:
            findings_by_file.setdefault(rel, []).append(finding)
            return
