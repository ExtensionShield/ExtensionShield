"""Static Application Security Testing (SAST) Analyzer"""

import json
import logging
import re
from typing import Dict, Optional, List
import subprocess
import os
import fnmatch
import shutil
import sys
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import yaml
from dotenv import load_dotenv
from extension_shield.core.analyzers import BaseAnalyzer
from extension_shield.utils.extension import archive_anomalies
from extension_shield.core.analyzers.code_inventory import (
    INVENTORY_VERSION,
    SCRIPT_SUFFIXES,
    CodeInventory,
    build_inventory,
    relative,
)

load_dotenv()
logger = logging.getLogger(__name__)

COVERAGE_EXAMPLE_LIMIT = 20
# Key under which a scan returns the files Semgrep was given but did not finish.
INCOMPLETE_KEY = "__sast_incomplete__"
# Semgrep skips targets over 1 MB unless told otherwise; 0 removes that limit so
# a file handed to it is a file it reads.
SEMGREP_TARGET_ARGS = ("--max-target-bytes", "0")
BUNDLED_RULES_PATH = Path(__file__).parent.parent.parent / "config" / "custom_semgrep_rules.yaml"


class JavaScriptAnalyzer(BaseAnalyzer):
    """Analyzes JavaScript files in Chrome extensions using SAST techniques."""

    def __init__(self):
        """Initialize the JavaScriptAnalyzer."""
        super().__init__(name="JavaScriptAnalyzer")
        self.sast_config = self._load_sast_config()
        self.semgrep_config = self._get_semgrep_config()

    @staticmethod
    def _load_sast_config() -> Dict:
        """Load SAST configuration from JSON file."""
        config_path = Path(__file__).parent.parent.parent / "config" / "sast_config.json"
        try:
            with open(config_path, "r", encoding="utf-8") as file:
                config = json.load(file)
                logger.info("Loaded SAST configuration from %s", config_path)
                return config
        except FileNotFoundError:
            logger.warning("SAST config file not found at %s, using default settings", config_path)
            return {"enabled": False, "exclusion_patterns": {}, "max_file_size_kb": 500}
        except json.JSONDecodeError as exc:
            logger.error("Error parsing SAST config file: %s", exc)
            return {"enabled": False, "exclusion_patterns": {}, "max_file_size_kb": 500}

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
            logger.error("%s: %s", self.semgrep_config_error, path)
            return None
        logger.info("Using bundled Semgrep rules: %s", path)
        return str(path)

    def _should_skip_file(self, file_path: str) -> tuple[bool, Optional[str]]:
        """
        Check if a file should be skipped based on exclusion patterns.

        Returns:
            tuple: (should_skip: bool, reason: str or None)
        """
        if not self.sast_config.get("enabled", True):
            return False, None

        # Extract filename and path components
        file_name = file_path.split("/")[-1]
        file_path_lower = file_path.lower()

        exclusion_patterns = self.sast_config.get("exclusion_patterns", {})

        # Check path segments (e.g., lib/, vendor/, node_modules/)
        path_segments = exclusion_patterns.get("path_segments", [])
        for segment in path_segments:
            if f"/{segment}" in file_path_lower or file_path_lower.startswith(segment):
                return True, f"path contains '{segment}'"

        # Check file patterns (e.g., *.min.js, *.bundle.js, chunk-*.js)
        file_patterns = exclusion_patterns.get("file_patterns", [])
        for pattern in file_patterns:
            # Use fnmatch for full glob pattern support
            if fnmatch.fnmatch(file_name.lower(), pattern.lower()):
                return True, f"matches pattern '{pattern}'"

        # Check library names (e.g., jquery, bootstrap)
        library_names = exclusion_patterns.get("library_names", [])
        for lib_name in library_names:
            if lib_name.lower() in file_name.lower():
                return True, f"matches library name '{lib_name}'"

        # Check file size if file exists
        max_size_kb = self.sast_config.get("max_file_size_kb", 500)
        if os.path.exists(file_path):
            file_size_kb = os.path.getsize(file_path) / 1024
            if file_size_kb > max_size_kb:
                return True, f"file size ({file_size_kb:.1f}KB) exceeds threshold ({max_size_kb}KB)"

        return False, None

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
    ) -> Dict:
        """Describe which of the package's code Semgrep analyzed.

        Coverage is complete only when every file in the code inventory was
        handed to Semgrep, the scan finished without an error, and the package
        has no inline, remote, or unresolved code that a file scan cannot cover.
        """
        analyzed = relative(files_to_scan, extension_dir)
        skipped_rel = relative(
            (os.path.join(extension_dir, item["file"]) for item in skipped), extension_dir
        )
        unanalyzed = sorted(((inventory.files - analyzed) | skipped_rel)) + inventory.unaccounted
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
            "analyzed_files": len(analyzed),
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
    def _is_semgrep_installed() -> bool:
        """Check if Semgrep is installed."""
        semgrep_bin = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep_bin:
            logger.error(
                "Semgrep is not installed or not reachable from the current environment. "
                "Use the project venv (`uv run` / `make analyze`) or set SEMGREP_BIN."
            )
            return False
        try:
            subprocess.run(
                [semgrep_bin, "--version"], capture_output=True, text=True, check=True, timeout=10
            )
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            logger.error(
                "Semgrep executable check failed for %s: %s",
                semgrep_bin,
                exc,
            )
            return False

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
    ) -> Dict:
        """Keep reported findings and identify incomplete scanner coverage."""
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
        unplaced_errors = False
        if isinstance(errors, list):
            requested = {os.path.abspath(path): path for path in targets}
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
        detail = None
        if result.returncode != 0 and (result.returncode != 1 or not findings):
            detail = f"Semgrep exited with status {result.returncode}"
        elif len(findings) != len(payload["results"]) or not isinstance(errors, list):
            detail = "Semgrep returned invalid evidence"
        elif unplaced_errors:
            detail = "Semgrep reported scan errors"
        elif not covered:
            detail = "Semgrep did not analyze every requested file"
        return {"results": findings, "scan_error": detail, "incomplete": incomplete}

    @staticmethod
    def _run_semgrep_scan(
        file_path: str, config: str = "auto", as_script=frozenset()
    ) -> Optional[Dict]:
        """Run Semgrep scan on a single JavaScript file."""
        semgrep_bin = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep_bin:
            logger.error("Semgrep executable could not be resolved for scan of %s", file_path)
            return None
        try:
            logger.info("Running SAST scan on file: %s with rule %s", file_path, config)
            with tempfile.TemporaryDirectory(prefix="sast-targets-") as alias_dir:
                targets, aliases = JavaScriptAnalyzer._alias_targets(
                    [file_path], alias_dir, as_script
                )
                cmd = [
                    semgrep_bin,
                    "--config",
                    config,
                    "--json",
                    *SEMGREP_TARGET_ARGS,
                    *targets,
                ]
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,  # 5 minute timeout
                    check=False,
                )

            return JavaScriptAnalyzer._decode_semgrep_result(result, [file_path], aliases)

        except subprocess.TimeoutExpired:
            logger.error("Semgrep scan timed out for file: %s", file_path)
            return None
        except Exception as exc:
            logger.error("Error running Semgrep scan on file %s: %s", file_path, exc)
            return None

    @staticmethod
    def _get_relative_path(file_path: str, base_dir: str) -> str:
        """Get relative path from base directory."""
        if file_path.startswith(base_dir):
            # Remove base_dir and leading slash
            rel_path = file_path[len(base_dir) :].lstrip("/")
            return rel_path
        # Fallback to just filename if path doesn't start with base_dir
        return file_path.split("/")[-1]

    @staticmethod
    def _scan_file_for_third_party_api(file_path: str, extension_dir: str) -> Optional[Dict]:
        """
        Directly scan a file for third-party API calls using regex.

        This is a fallback when Semgrep pattern-regex doesn't work on minified code.
        Returns a finding dict if detected, None otherwise.
        """
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            pattern = r'fetch\s*\(\s*["\']https?://[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}[^\s"\'`)]*["\']'
            matches = list(re.finditer(pattern, content, re.IGNORECASE))

            for match in matches:
                url = match.group(0)
                # Exclude chrome://, chrome-extension://, localhost
                if (
                    "chrome://" not in url
                    and "chrome-extension://" not in url
                    and "localhost" not in url
                    and "127.0.0.1" not in url
                ):
                    line_num = content.count("\n", 0, match.start()) + 1
                    lines = content.split("\n")
                    rel_path = JavaScriptAnalyzer._get_relative_path(file_path, extension_dir)
                    return {
                        "check_id": "banking.third_party.external_api_calls",
                        "path": rel_path,
                        "start": {"line": line_num, "col": match.start(), "offset": match.start()},
                        "end": {"line": line_num, "col": match.end(), "offset": match.end()},
                        "extra": {
                            "severity": "ERROR",
                            "message": f"Third-party API call detected—extension communicating with external domains via fetch: {url[:80]}",
                            "metadata": {
                                "category": "third-party-api",
                                "mitre": ["T1041", "T1071"],
                                "owasp": [
                                    "A01-Broken Access Control",
                                    "A05-Security Misconfiguration",
                                ],
                            },
                            "lines": lines[line_num - 1][:200] if line_num <= len(lines) else "",
                        },
                    }
        except Exception as exc:
            logger.debug("Error in direct third-party scan for %s: %s", file_path, exc)
        return None

    @staticmethod
    def _run_semgrep_batch_scan(
        file_paths: List[str],
        extension_dir: str,
        config: str = "auto",
        timeout: int = 300,
        as_script=frozenset(),
    ) -> Dict[str, List]:
        """Run Semgrep scan on multiple JavaScript files in a single batch."""
        if not file_paths:
            return {}

        semgrep_bin = JavaScriptAnalyzer._resolve_semgrep_executable()
        if not semgrep_bin:
            logger.error("Semgrep executable could not be resolved for batch scan")
            return {"__sast_error__": [{"detail": "semgrep executable not found"}]}

        try:
            logger.info("Running batch SAST scan on %d files with rule %s", len(file_paths), config)
            with tempfile.TemporaryDirectory(prefix="sast-targets-") as alias_dir:
                targets, aliases = JavaScriptAnalyzer._alias_targets(
                    file_paths, alias_dir, as_script
                )
                cmd = [
                    semgrep_bin,
                    "--config",
                    config,
                    "--json",
                    *SEMGREP_TARGET_ARGS,
                    *targets,  # Pass all files to Semgrep
                ]
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    # Don't raise on non-zero exit (Semgrep returns non-zero if findings)
                    check=False,
                )

            evidence = JavaScriptAnalyzer._decode_semgrep_result(result, file_paths, aliases)
            # Map findings back to individual files using relative paths
            findings_by_file = {}
            for file_path in file_paths:
                rel_path = JavaScriptAnalyzer._get_relative_path(file_path, extension_dir)
                findings_by_file[rel_path] = []

            for finding in evidence["results"]:
                rel_path = JavaScriptAnalyzer._get_relative_path(finding["path"], extension_dir)
                if rel_path in findings_by_file:
                    findings_by_file[rel_path].append(finding)

            # Fallback: If no third-party API findings detected, scan files directly
            # This handles cases where Semgrep pattern-regex doesn't work on minified code
            third_party_found = any(
                "third_party" in f.get("check_id", "").lower()
                or "external_api" in f.get("check_id", "").lower()
                for findings_list in findings_by_file.values()
                for f in findings_list
            )

            if not third_party_found:
                # Only add ONE finding total, not one per file
                for file_path in file_paths:
                    rel_path = JavaScriptAnalyzer._get_relative_path(file_path, extension_dir)
                    finding = JavaScriptAnalyzer._scan_file_for_third_party_api(
                        file_path, extension_dir
                    )
                    if finding:
                        if rel_path not in findings_by_file:
                            findings_by_file[rel_path] = []
                        findings_by_file[rel_path].append(finding)
                        logger.debug("Fallback scan found third-party API in %s", rel_path)
                        break  # Only add ONE finding per analysis, not per file

            logger.info(
                "Batch scan completed: found findings in %d/%d files",
                sum(1 for f in findings_by_file.values() if f),
                len(file_paths),
            )
            if evidence["scan_error"]:
                findings_by_file["__sast_error__"] = [{"detail": evidence["scan_error"]}]
            if evidence.get("incomplete"):
                findings_by_file[INCOMPLETE_KEY] = [
                    {
                        "file": JavaScriptAnalyzer._get_relative_path(path, extension_dir),
                        "reason": f"Semgrep did not finish this file ({kind})",
                    }
                    for path, kind in sorted(evidence["incomplete"].items())
                ]
            return findings_by_file

        except subprocess.TimeoutExpired:
            logger.error(
                "Batch Semgrep scan timed out after %d seconds for %d files",
                timeout,
                len(file_paths),
            )
            return {"__sast_error__": [{"detail": f"batch scan timed out after {timeout}s"}]}
        except Exception as exc:
            logger.error("Error running batch Semgrep scan: %s", exc)
            return {"__sast_error__": [{"detail": str(exc)}]}

    def _run_parallel_batch_scans(
        self,
        file_paths: List[str],
        extension_dir: str,
        config: str = "auto",
        max_workers: int = 4,
        as_script=frozenset(),
    ) -> Dict[str, List]:
        """Run Semgrep scans on files in parallel batches."""
        if not file_paths:
            return {}

        # Calculate timeout per batch based on files per batch
        scanning_config = self.sast_config.get("scanning", {})
        timeout_per_file = scanning_config.get("batch_timeout_per_file_seconds", 10)

        # Split files into batches for parallel processing
        batch_size = max(1, len(file_paths) // max_workers)
        batches = [file_paths[i : i + batch_size] for i in range(0, len(file_paths), batch_size)]

        logger.info(
            "Splitting %d files into %d batches for parallel scanning",
            len(file_paths),
            len(batches),
        )

        all_findings = {}

        # Run batches in parallel
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all batches
            future_to_batch = {
                executor.submit(
                    self._run_semgrep_batch_scan,
                    batch,
                    extension_dir,
                    config,
                    self._batch_timeout(batch, timeout_per_file),
                    as_script,
                ): batch
                for batch in batches
            }

            # Collect results as they complete
            for future in as_completed(future_to_batch):
                batch = future_to_batch[future]
                try:
                    batch_findings = future.result()
                    incomplete = batch_findings.pop(INCOMPLETE_KEY, [])
                    all_findings.update(batch_findings)
                    if incomplete:
                        all_findings.setdefault(INCOMPLETE_KEY, []).extend(incomplete)
                    logger.info("Completed parallel batch scan of %d files", len(batch))
                except Exception as exc:
                    logger.error(
                        "Parallel batch scan failed for batch of %d files: %s", len(batch), exc
                    )
                    # Propagate as an explicit scan error so a failed batch is
                    # never silently dropped into a clean result (D2).
                    all_findings["__sast_error__"] = [
                        {"detail": f"parallel batch scan failed: {exc}"}
                    ]

        # Fallback: Check if third-party API was detected, if not scan directly
        third_party_found = any(
            "third_party" in f.get("check_id", "").lower()
            or "external_api" in f.get("check_id", "").lower()
            for findings_list in all_findings.values()
            for f in findings_list
        )

        if not third_party_found:
            # Only add ONE finding total, not one per file
            for file_path in file_paths:
                rel_path = self._get_relative_path(file_path, extension_dir)
                finding = self._scan_file_for_third_party_api(file_path, extension_dir)
                if finding:
                    if rel_path not in all_findings:
                        all_findings[rel_path] = []
                    all_findings[rel_path].append(finding)
                    logger.debug("Fallback scan found third-party API in %s", rel_path)
                    break  # Only add ONE finding per analysis, not per file

        return all_findings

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

    def _filter_files(
        self, file_paths: List[str], extension_dir: str
    ) -> tuple[List[str], List[Dict]]:
        """Leave out only files too large to scan.

        Files are not skipped by name or folder. A file called jquery.min.js or
        sitting under lib/ is whatever its author put there, and code that is
        not read cannot be cleared.
        """
        files_to_scan = []
        skipped_files = []

        for file_path in file_paths:
            should_skip, reason = self._too_large(file_path)
            if should_skip:
                rel_path = self._get_relative_path(file_path, extension_dir)
                skipped_files.append({"file": rel_path, "reason": reason})
            else:
                files_to_scan.append(file_path)

        logger.info(
            "Filtered %d JavaScript files: %d to scan, %d skipped (libraries/large files)",
            len(file_paths),
            len(files_to_scan),
            len(skipped_files),
        )

        return files_to_scan, skipped_files

    @staticmethod
    def _aggregate_findings(all_findings: Dict[str, List]) -> Dict:
        """
        Aggregate SAST findings by severity and count.

        Also filters third-party API findings to exclude chrome://, chrome-extension://,
        and localhost (Semgrep pattern-regex has limited regex support).
        """
        severity_counts = {"CRITICAL": 0, "ERROR": 0, "WARNING": 0, "INFO": 0}
        total_findings = 0
        files_with_findings = set()
        excluded_patterns = [
            "chrome://",
            "chrome-extension://",
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
        ]

        for file_path, findings in all_findings.items():
            if findings:
                # Filter third-party API findings to remove false positives from pattern-regex
                filtered_findings = []
                for finding in findings:
                    check_id = finding.get("check_id", "")
                    if "third_party" in check_id.lower() or "external_api" in check_id.lower():
                        # Check if this is a false positive (chrome://, localhost, etc.)
                        message = finding.get("extra", {}).get("message", "")
                        lines = finding.get("extra", {}).get("lines", "")
                        should_exclude = any(
                            pattern in message.lower() or pattern in lines.lower()
                            for pattern in excluded_patterns
                        )
                        if not should_exclude:
                            filtered_findings.append(finding)
                    else:
                        filtered_findings.append(finding)
                all_findings[file_path] = filtered_findings
                findings = filtered_findings

            if findings:
                files_with_findings.add(file_path)
                for finding in findings:
                    total_findings += 1
                    severity = finding.get("extra", {}).get("severity", "INFO")
                    if severity in severity_counts:
                        severity_counts[severity] += 1
                    else:
                        # Handle unknown severity as WARNING
                        severity_counts["WARNING"] += 1

        return {
            "total_findings": total_findings,
            "by_severity": severity_counts,
            "files_with_findings": len(files_with_findings),
        }

    @staticmethod
    def _format_findings_for_llm(all_findings: Dict[str, List], top_n: int = 10) -> str:
        """Format top N findings for LLM prompt."""
        # Flatten all findings with file context
        formatted_findings = []

        for file_path, findings in all_findings.items():
            for finding in findings:
                severity = finding.get("extra", {}).get("severity", "INFO")
                message = finding.get("extra", {}).get("message", "No message")
                line = finding.get("start", {}).get("line", "?")
                category = finding.get("extra", {}).get("metadata", {}).get("category", "unknown")

                formatted_findings.append(
                    {
                        "severity": severity,
                        "file": file_path,
                        "line": line,
                        "message": message,
                        "category": category,
                    }
                )

        # Sort by severity priority (CRITICAL > ERROR > WARNING > INFO)
        severity_order = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 3}
        formatted_findings.sort(key=lambda x: severity_order.get(x["severity"], 4))

        # Take top N and format as text
        top_findings = formatted_findings[:top_n]
        if not top_findings:
            return "No findings detected."

        findings_text = []
        for finding in top_findings:
            findings_text.append(
                f"{finding['file']}:{finding['line']} - "
                f"[{finding['severity']}] {finding['message']} (category: {finding['category']})"
            )

        return "\n".join(findings_text)

    def _summarize_sast_findings(
        self, all_findings: Dict[str, List], files_scanned: int, metadata: Optional[Dict] = None
    ) -> Optional[str]:
        """Generate LLM-based summary of SAST findings."""
        from extension_shield.llm.prompts import get_prompts
        from extension_shield.llm.clients.fallback import invoke_with_fallback
        from langchain_core.prompts import PromptTemplate

        try:
            # Aggregate findings
            stats = self._aggregate_findings(all_findings)

            # If no findings, return simple message
            if stats["total_findings"] == 0:
                return "[RISK: LOW] No security findings detected in SAST analysis."

            # Format findings for LLM
            findings_details = self._format_findings_for_llm(all_findings, top_n=10)

            # Get extension name from metadata
            extension_name = "Unknown Extension"
            if metadata:
                extension_name = metadata.get("name", "Unknown Extension")

            # Load prompt
            prompts = get_prompts("sast_analysis.yaml")
            template = PromptTemplate.from_template(prompts["sast_analysis_prompt"])

            # Get LLM configuration
            model_name = os.getenv("LLM_MODEL", "meta-llama/llama-3-3-70b-instruct")
            model_parameters = {"max_tokens": 500, "temperature": 0.1}

            # Format prompt to messages. PromptTemplate.format_prompt expects
            # keyword arguments, not a positional dict — passing a dict raised
            # "format_prompt() takes 1 positional argument but 2 were given" and
            # silently failed the SAST summary. Unpack the variables.
            formatted_prompt = template.format_prompt(
                extension_name=extension_name,
                files_scanned=files_scanned,
                files_with_findings=stats["files_with_findings"],
                critical_count=stats["by_severity"]["CRITICAL"],
                error_count=stats["by_severity"]["ERROR"],
                warning_count=stats["by_severity"]["WARNING"],
                info_count=stats["by_severity"]["INFO"],
                findings_details=findings_details,
            )
            messages = formatted_prompt.to_messages()

            # Invoke with fallback
            response = invoke_with_fallback(
                messages=messages,
                model_name=model_name,
                model_parameters=model_parameters,
            )

            # Parse string response
            summary = response.content if hasattr(response, "content") else str(response)

            logger.info("Generated SAST summary with LLM")
            return summary.strip()

        except Exception as exc:
            logger.error("Error generating SAST summary: %s", exc)
            return None

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        """Analyze JavaScript files in the extension directory using SAST."""

        if manifest is None:
            return None

        inventory = build_inventory(extension_dir, manifest, archive_anomalies(extension_dir))
        unavailable = None
        if not self.semgrep_config:
            unavailable = getattr(self, "semgrep_config_error", None) or "Bundled Semgrep rules are missing"
        elif not self._is_semgrep_installed():
            unavailable = "Semgrep executable unavailable"
        if unavailable:
            return {
                "sast_analysis": None,
                "sast_findings": {},
                "scan_error": True,
                "scan_error_detail": unavailable,
                "coverage": self._coverage_record(extension_dir, inventory, [], [], True),
            }

        declared, invalid_reference = self._extract_javascript_files(extension_dir, manifest)
        # Every script in the package is scanned, not only the background and
        # content scripts the manifest names. Popup, options and side-panel
        # pages run with the same extension privileges, and so does anything
        # they import.
        # Code found by its text under another name is scanned as a script too.
        packaged = [
            os.path.join(extension_dir, rel)
            for rel in inventory.files
            if os.path.splitext(rel)[1].lower() in SCRIPT_SUFFIXES or rel in inventory.text_only
        ]
        js_files = sorted({os.path.normpath(path) for path in (*declared, *packaged)})
        files_to_scan, skipped_files = self._filter_files(js_files, extension_dir)
        as_script = frozenset(
            os.path.normpath(os.path.join(extension_dir, rel)) for rel in inventory.text_only
        )
        scan_error_detail = (
            "Manifest contains invalid script references" if invalid_reference else None
        )
        if not files_to_scan:
            logger.info("No files to scan after filtering")
            coverage = self._coverage_record(
                extension_dir, inventory, [], skipped_files, bool(scan_error_detail)
            )
            if scan_error_detail:
                return {
                    "sast_findings": {},
                    "scan_error": True,
                    "scan_error_detail": scan_error_detail,
                    "coverage": coverage,
                }
            return {"sast_findings": {}, "coverage": coverage}

        all_findings = {}

        # Get scanning configuration
        scanning_config = self.sast_config.get("scanning", {})
        batch_enabled = scanning_config.get("batch_enabled", True)
        parallel_enabled = scanning_config.get("parallel_enabled", True)
        max_workers = scanning_config.get("max_parallel_workers", 4)
        timeout_per_file = scanning_config.get("batch_timeout_per_file_seconds", 10)

        # Choose scanning strategy based on configuration
        if parallel_enabled and len(files_to_scan) > max_workers:
            # Use parallel batch scanning for better performance
            logger.info("Using parallel batch scanning with %d workers", max_workers)
            all_findings = self._run_parallel_batch_scans(
                file_paths=files_to_scan,
                extension_dir=extension_dir,
                config=self.semgrep_config,
                max_workers=max_workers,
                as_script=as_script,
            )
        elif batch_enabled:
            # Use single batch scan
            logger.info("Using batch scanning for %d files", len(files_to_scan))
            timeout = self._batch_timeout(files_to_scan, timeout_per_file)
            all_findings = self._run_semgrep_batch_scan(
                file_paths=files_to_scan,
                extension_dir=extension_dir,
                config=self.semgrep_config,
                timeout=timeout,
                as_script=as_script,
            )
        else:
            # Fall back to sequential scanning
            logger.info("Using sequential scanning (batch/parallel disabled)")
            for file_path in files_to_scan:
                security_findings = self._run_semgrep_scan(
                    file_path=file_path, config=self.semgrep_config, as_script=as_script
                )
                rel_path = self._get_relative_path(file_path, extension_dir)
                all_findings[rel_path] = security_findings["results"] if security_findings else []
                error = (
                    security_findings["scan_error"]
                    if security_findings
                    else "Sequential Semgrep scan failed"
                )
                if error:
                    all_findings["__sast_error__"] = [{"detail": error}]
                if security_findings and security_findings.get("incomplete"):
                    kind = next(iter(security_findings["incomplete"].values()))
                    all_findings.setdefault(INCOMPLETE_KEY, []).append(
                        {"file": rel_path, "reason": f"Semgrep did not finish this file ({kind})"}
                    )

        # D2: detect a genuine Semgrep execution failure (distinct from a clean
        # scan that found nothing). A failed scan must NOT be reported as clean;
        # strip the sentinel here and propagate scan_error downstream so the
        # coverage reports the failure and the scan needs review instead of clearing.
        if isinstance(all_findings, dict) and "__sast_error__" in all_findings:
            err = all_findings.pop("__sast_error__")
            if isinstance(err, list) and err and isinstance(err[0], dict):
                scan_error_detail = scan_error_detail or err[0].get("detail", "SAST scan failed")
            else:
                scan_error_detail = scan_error_detail or "SAST scan failed"
            logger.error("SAST scan error detected: %s", scan_error_detail)
        scan_error = scan_error_detail is not None

        # Files Semgrep was given but did not finish. Their findings are kept;
        # coverage counts them as not analyzed.
        incomplete_files = all_findings.pop(INCOMPLETE_KEY, [])
        incomplete_rel = {item["file"] for item in incomplete_files}
        analyzed_files = [
            path for path in files_to_scan
            if self._get_relative_path(path, extension_dir) not in incomplete_rel
        ]
        skipped_files = skipped_files + sorted(incomplete_files, key=lambda item: item["file"])

        # Fallback: Check if third-party API was detected, if not scan directly
        third_party_found = any(
            "third_party" in f.get("check_id", "").lower()
            or "external_api" in f.get("check_id", "").lower()
            for findings_list in all_findings.values()
            for f in findings_list
        )

        if not third_party_found:
            # Only add ONE finding total, not one per file
            for file_path in files_to_scan:
                rel_path = self._get_relative_path(file_path, extension_dir)
                finding = self._scan_file_for_third_party_api(file_path, extension_dir)
                if finding:
                    if rel_path not in all_findings:
                        all_findings[rel_path] = []
                    all_findings[rel_path].append(finding)
                    logger.debug("Fallback scan found third-party API in %s", rel_path)
                    break  # Only add ONE finding per analysis, not per file

        # Generate LLM summary of findings
        sast_analysis = self._summarize_sast_findings(
            all_findings=all_findings, files_scanned=len(files_to_scan), metadata=metadata
        )

        return {
            "sast_analysis": sast_analysis,
            "sast_findings": all_findings,
            "scan_error": scan_error,
            "scan_error_detail": scan_error_detail,
            "coverage": self._coverage_record(
                extension_dir, inventory, analyzed_files, skipped_files, scan_error
            ),
        }
