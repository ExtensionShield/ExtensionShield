"""Every log line, print and warning in the package writes its values by rule.

A line's text is a constant. Each value it writes is safe by its form (see
``log_statements.py``) or is listed below for its module, with why it is safe.
No line passes extra fields, and nothing writes a traceback with its messages.
A planted line of each kind makes the check fail, and an entry nothing uses
anymore must be removed.
"""

from pathlib import Path

import pytest

import extension_shield
from tests.privacy.log_statements import check

PACKAGE = Path(extension_shield.__file__).resolve().parent
ROOT = PACKAGE.parent

COUNT = "a count"
FLAG = "yes or no"
SECONDS = "a duration"
CODE = "a name the code sets"
BUNDLED = "from the rule files the package ships with"

ALLOWED = {
    "extension_shield/api/access_log.py": {
        "method": "a method from the fixed list, or OTHER",
        "route": "a route template, or a fixed category",
        "status": "a status code",
        "outcome_of(status, raised, route)": "one of the fixed outcomes",
        "started": "a clock reading",
    },
    "extension_shield/api/csp_middleware.py": {
        "mode": "DEV or PROD",
        "report_mode": "a fixed suffix, or nothing",
    },
    "extension_shield/api/database.py": {
        "flags.mode": "oss or cloud; the setting is checked against that list",
        "settings.env": "dev, local or prod; the setting is checked against that list",
    },
    "extension_shield/api/main.py": {
        "context": "a fixed text each caller passes",
        "error_id": "a random reference made for this error and given to the client",
        "cutoff_stale": FLAG,
        "failed_stale": FLAG,
        "force_allowed": FLAG,
        "held": FLAG,
        "stale": FLAG,
        "suppressed_by_cooldown": FLAG,
        "system_refresh": FLAG,
        "save_success": FLAG,
        "final_state.get('status')": "one of the workflow's fixed statuses",
        "outcome.get('pointer')": "one of the history writer's fixed outcomes",
        "limit": "a count, held to a fixed range",
        "startup_line()": "the scan path's fixed name",
        "status_counts": "rows counting scans by their fixed status",
        "workflow_duration": SECONDS,
    },
    "extension_shield/api/payload_helpers.py": {
        "path": "memory, db or file, as each caller passes it",
        "payload_keys": "the names of the payload's top-level fields, which the code sets",
        "rvm_keys": "the names of the report view's top-level fields, which the code sets",
        "rvm_type": "a type name",
        "has_consumer_insights": FLAG,
        "has_report_view_model": FLAG,
        "has_scoring_v2": FLAG,
    },
    "extension_shield/api/visitor_address.py": {
        "EDGE_SECRET_ENV": "the setting's name, not its value",
        "MIN_EDGE_SECRET_LENGTH": "a constant",
        "message": "the notice helper; each caller passes a constant text",
        "args": "the notice helper; each caller passes the setting's name or nothing",
        "*args": "the notice helper; each caller passes the setting's name or nothing",
    },
    "extension_shield/core/analyzer_runs.py": {
        "key": "an analyzer's fixed key",
        "seconds": SECONDS,
        "SOFT_DEADLINE_SECONDS": "a constant",
    },
    "extension_shield/core/analyzers/sast.py": {
        "self.semgrep_config_error": "one of the fixed texts this module sets",
        "timeout": "seconds worked out from the batch's file count and size",
        "unmatched": COUNT,
    },
    "extension_shield/core/chrome_stats.py": {"size": "a size"},
    "extension_shield/core/narration.py": {"what": "a fixed step name each caller passes"},
    "extension_shield/core/store_download.py": {"size": "a size"},
    "extension_shield/core/store_page.py": {"reader.__name__": "a function's name"},
    "extension_shield/governance/evidence_index_builder.py": {"entropy_evidence_count": COUNT},
    "extension_shield/governance/report_generator.py": {
        "decision.verdict": "one of the fixed verdicts",
        "stats['total']": COUNT,
        "stats['triggered']": COUNT,
    },
    "extension_shield/governance/rules_engine.py": {
        "err": "a problem in a rule file, as the validator words it; " + BUNDLED,
        "operator": "a condition's operator; " + BUNDLED,
        "rid": "a rule id; " + BUNDLED,
        "rule_id": "a rule id; " + BUNDLED,
        "rulepack.get('rulepack_id')": "a rule pack id; " + BUNDLED,
        "rulepack_ids": "rule pack ids; " + BUNDLED,
        "yaml_file.name": "a rule file's name; " + BUNDLED,
    },
    "extension_shield/governance/signal_extractor.py": {
        "[s.type for s in signals_list]": "the signals' fixed types",
    },
    "extension_shield/governance/tool_adapters.py": {
        "confidence": "a number",
        "counts_by_severity['CRITICAL']": COUNT,
        "counts_by_severity['ERROR']": COUNT,
        "enabled": FLAG,
        "files_analyzed": COUNT,
        "files_scanned": COUNT,
        "payload_key": "one of the adapter's fixed result keys",
    },
    "extension_shield/llm/clients/fallback.py": {
        "', '.join((p.value for p in fallback_chain))": "providers from the fixed set the client supports",
        "provider_name": "a provider from the fixed set the client supports",
        "attempt": COUNT,
        "max_retries": COUNT,
        "error_type": "an exception's type name",
    },
    "extension_shield/pipeline/compare.py": {
        "json.dumps(summary(comparison), sort_keys=True)": "the comparison line: hashes, counts and fixed fields",
    },
    "extension_shield/pipeline/select.py": {"SETTING": "the setting's name, not its value"},
    "extension_shield/workflow/governance_nodes.py": {
        "final_decision.authority": CODE,
        "final_verdict": "one of the fixed verdicts",
        "report.decision.verdict": "one of the fixed verdicts",
        "report.rules_triggered": COUNT,
        "report.total_rules_evaluated": COUNT,
    },
    "extension_shield/workflow/nodes.py": {"step": "a step's fixed name"},
}

# The check covers what runs while a scan is requested, run, stored, served or
# deleted. These functions are not part of a scan.
OUTSIDE_SCANS = {
    "extension_shield/api/main.py": {
        "_send_careers_apply_email",
        "track_custom_event",
        "diagnostic_scans",
        "health_check",
    },
    "extension_shield/api/database.py": {
        "save_feedback",
        "get_statistics",
        "clear_all_results",
        "get_user_karma",
        "increment_page_view",
        "get_page_view_summary",
        "get_review_queue",
        "claim_review_queue_item",
        "upsert_review_vote",
    },
}


def _modules():
    return sorted(PACKAGE.rglob("*.py"))


@pytest.fixture(scope="module")
def checked():
    results = {}
    for path in _modules():
        rel = path.relative_to(ROOT).as_posix()
        results[rel] = check(path.read_text(encoding="utf-8"), rel, ALLOWED.get(rel), OUTSIDE_SCANS.get(rel, ()))
    return results


def test_every_line_writes_its_values_by_rule(checked):
    problems = [problem for module in checked.values() for problem in module.problems]
    assert problems == []


def test_every_listed_value_is_still_written(checked):
    unused = {
        rel: sorted(set(allowed) - checked[rel].used)
        for rel, allowed in ALLOWED.items()
        if set(allowed) - checked[rel].used
    }
    assert unused == {}


def test_every_listed_function_still_exists():
    for rel, names in OUTSIDE_SCANS.items():
        source = (ROOT / rel).read_text(encoding="utf-8")
        missing = [name for name in names if f"def {name}(" not in source]
        assert missing == [], rel


PLANTED = {
    "a value in a log line": 'logger.info("Scanning %s", extension_id)\n',
    "a value in a debug line": 'logger.debug("Saved to %s", file_path)\n',
    "a value in a print": 'print(f"Scanning {extension_id}")\n',
    "a text that is not a constant": 'logger.warning(f"Failed: {error}")\n',
    "an exception as the text": "logger.error(error)\n",
    "an exception's message": 'logger.error("Failed: %s", error)\n',
    "an exception's message in a print": 'print(f"Failed: {error}")\n',
    "extra fields": 'logger.info("Saved", extra={"path": file_path})\n',
    "a traceback with its messages": "traceback.print_exc()\n",
    "a formatted traceback": 'logger.error("%s", traceback.format_exc())\n',
    "a warning with a value": 'warnings.warn(f"Odd manifest {manifest}")\n',
    "a value written to standard error": "sys.stderr.write(file_path)\n",
    "a helper bound again": "from extension_shield.utils.log_safety import describe\n\ndef describe(x):\n    return x\n",
}


@pytest.mark.parametrize("name", list(PLANTED))
def test_a_planted_line_is_found(name):
    source = "import logging, sys, traceback, warnings\nlogger = logging.getLogger(__name__)\n" + PLANTED[name]
    assert check(source, "extension_shield/planted.py").problems, name


def test_the_same_lines_written_safely_pass():
    source = (
        "import logging\n"
        "from extension_shield.utils.log_safety import describe, kind\n"
        "logger = logging.getLogger(__name__)\n"
        'logger.info("Scanned %d files in %.1fs", len(files), time.monotonic() - time.monotonic())\n'
        'logger.warning("Failed: %s", describe(error), exc_info=True)\n'
        'logger.error("Failed: %s", kind(error))\n'
        'print(f"Failed: {type(error).__name__}", file=sys.stderr)\n'
        'logger.info("Cached: %s", "yes" if cached else "no")\n'
    )
    assert check(source, "extension_shield/planted.py").problems == []


def test_a_planted_line_in_a_real_module_fails_the_check():
    """The check reads each module's file as it is: a line added to one is found."""
    rel = "extension_shield/workflow/nodes.py"
    source = (ROOT / rel).read_text(encoding="utf-8")
    planted = source + '\n\ndef _planted(state):\n    logger.info("Unpacked to %s", state["extracted_path"])\n'
    module = check(planted, rel, ALLOWED.get(rel), OUTSIDE_SCANS.get(rel, ()))
    assert [p for p in module.problems if "extracted_path" in p]
