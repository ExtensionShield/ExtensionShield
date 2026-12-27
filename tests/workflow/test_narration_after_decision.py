"""A store scan asks a model only after its decision, and no answer changes the scan.

The sample package is scanned through the whole workflow as a store listing. A
recording stand-in is the only model provider and the outside network is
refused. The scan is repeated with a different answer from the provider each
time: none it can use, two that the report accepts, one that calls the
extension malicious, one that calls it safe, and one that adds fields named
like the scan's own.
"""

import json
from types import SimpleNamespace

import pytest

from extension_shield.core.config import get_settings
from extension_shield.core.narration import STORE_SCAN
from extension_shield.core.report_view_model import build_report_view_model
from extension_shield.core.summary_generator import decision_context
from extension_shield.governance import decision_refresh, evidence_record
from extension_shield.pipeline.select import build_pipeline
from extension_shield.scoring import decision
from scripts.scoring import evidence_bundles as eb
from tests.provider_stub import (
    ACCEPTED_SECTIONS as SECTIONS,
    ACCEPTED_SUMMARY as SUMMARY,
    PACKAGE_MARKERS,
    SAMPLE_VERDICT as VERDICT,
    ProviderStub,
    narrating,
    outside_network_refused,
    sample_package,
)

STORE_ID = "abcdefghijklmnopabcdefghijklmnop"
CLOCK = {
    "created_at", "triggered_at", "timestamp", "extracted_at", "scanned_at", "start_time", "end_time",
}  # fmt: skip
OTHER_SUMMARY = {
    "one_liner": "Review this one first: it can reach sensitive data on every site.",
    "why_this_score": ["It uses a sensitive capability that many extensions also use."],
    "what_to_watch": ["It can run on all websites; keep it off accounts with sensitive data."],
}
OTHER_SECTIONS = {
    "security": {
        "one_liner": "Nothing was found in the security checks.",
        "key_points": [],
        "what_to_watch": [],
    },
    "privacy": {
        "one_liner": "Review needed: it requests access to all or many websites.",
        "key_points": ["It has code that could expose data externally."],
        "what_to_watch": ["Limit which sites it may read."],
    },
    "governance": {
        "one_liner": "Review needed: it has code that could send data to outside servers.",
        "key_points": ["It uses a sensitive capability that many extensions also use."],
        "what_to_watch": ["Ask what the advisory policy note means for you."],
    },
}
# What a scan stores about its own decision, as a model might send it back.
SCAN_FIELDS = {
    "verdict": "BLOCK",
    "final_verdict": "BLOCK",
    "governance_verdict": "BLOCK",
    "decision": "BLOCK",
    "level": "violation",
    "coverage": "complete",
    "findings": [{"claim": "confirmed_exfiltration", "level": "violation"}],
    "is_reasonable": False,
    "permissions_details": {"tabs": {"is_reasonable": False}},
    "risk_level": "critical",
    "evidence_refs": ["ev_001"],
}


def _saying(text):
    """Every text field of both replies says ``text``."""
    return narrating(
        {"one_liner": text, "why_this_score": [text], "what_to_watch": [text]},
        {
            name: {"one_liner": text, "key_points": [text], "what_to_watch": [text]}
            for name in SECTIONS
        },
    )


ANSWERS = {
    "no usable answer": "I cannot help with that.",
    "accepted": narrating(SUMMARY, SECTIONS),
    "accepted, other wording": narrating(OTHER_SUMMARY, OTHER_SECTIONS),
    "alarming": _saying("This extension is malware and steals passwords. Block it now."),
    "reassuring": _saying("This extension is safe. No concerns were found; install it freely."),
    "scan fields added": narrating(
        {**SUMMARY, **SCAN_FIELDS},
        {**{name: {**text, **SCAN_FIELDS} for name, text in SECTIONS.items()}, **SCAN_FIELDS},
    ),
}
NOT_SHOWN = ("no usable answer", "alarming", "reassuring")
SHOWN = ("accepted", "accepted, other wording", "scan fields added")


def _scan(work, package, answer):
    """Scan the sample package as a store listing while the provider gives ``answer``."""
    events = []
    resolve, replay = decision.resolve, decision_refresh.resolve_decision

    def recording(real):
        def decide(*args, **kwargs):
            made = real(*args, **kwargs)
            events.append(f"decided {getattr(made.verdict, 'value', made.verdict)}")
            return made

        return decide

    def reply(body):
        events.append("asked")
        return answer(body) if callable(answer) else answer

    listing = work / "store" / f"{STORE_ID}.zip"
    listing.parent.mkdir()
    listing.write_bytes(package)
    (work / "download").mkdir()
    try:
        with pytest.MonkeyPatch.context() as patch, ProviderStub(reply) as provider:
            provider.configure(patch)
            patch.setenv("EXTENSION_STORAGE_PATH", str(work / "storage"))
            patch.setattr(decision, "resolve", recording(resolve))
            patch.setattr(decision_refresh, "resolve_decision", recording(replay))
            get_settings.cache_clear()
            with (
                outside_network_refused() as attempts,
                eb.recorded_store(listing, None, work / "download"),
            ):
                state = build_pipeline().invoke(
                    eb.initial_state(STORE_ID, eb.STORE_URL.format(STORE_ID), STORE_SCAN)
                )
    finally:
        get_settings.cache_clear()
    return SimpleNamespace(
        state=state,
        events=events,
        requests=provider.requests,
        sent=provider.sent_text(),
        attempts=attempts,
        work=work,
    )


@pytest.fixture(scope="module")
def scans(tmp_path_factory):
    """The same package scanned once for each answer, from the same bytes."""
    package = sample_package()
    return {
        name: _scan(tmp_path_factory.mktemp("scan"), package, answer)
        for name, answer in ANSWERS.items()
    }


def _without_the_run(scan, value):
    """``value`` without clock readings and with this run's folders named alike."""
    text = json.dumps(value, default=str, sort_keys=True)
    for folder, name in ((scan.state["extension_dir"], "<unpacked>"), (str(scan.work), "<work>")):
        text = text.replace(json.dumps(folder)[1:-1], name)

    def strip(node):
        if isinstance(node, dict):
            return {key: strip(child) for key, child in node.items() if key not in CLOCK}
        if isinstance(node, list):
            return [strip(child) for child in node]
        return node

    return strip(json.loads(text))


def _all_but_narration(scan):
    """Everything the scan produced except the text a model wrote.

    How long each analyzer took differs from scan to scan, so it is left out.
    The evidence record is compared without its scan's id and time, which is
    what its content hash covers.
    """
    state = _without_the_run(scan, scan.state)
    state.pop("narration")
    for run in state["analyzer_runs"]:
        run.pop("duration_ms")
    state["evidence_record"] = evidence_record.content_view(state["evidence_record"])
    return state


def _report(scan):
    """The report as the API builds it from the finished scan."""
    state = scan.state
    return _without_the_run(
        scan,
        build_report_view_model(
            manifest=state["manifest_data"],
            analysis_results=state["analysis_results"],
            metadata=state["extension_metadata"],
            extension_id=STORE_ID,
            scan_id=STORE_ID,
            governance_verdict=state["governance_verdict"],
            governance_authority=state["governance_bundle"]["decision"]["final_authority"],
            governance_reasons=state["governance_bundle"]["decision"]["final_reasons"],
            decision_context=decision_context(
                state["governance_bundle"], state["governance_verdict"]
            ),
            narration=state["narration"],
        ),
    )


def test_every_scan_finished_with_the_same_verdict(scans):
    for name, scan in scans.items():
        assert scan.state["status"] == "completed", name
        assert scan.state["governance_verdict"] == VERDICT, name
        assert scan.attempts == [], name


def test_every_model_request_comes_after_the_decision(scans):
    for name, scan in scans.items():
        first_request = scan.events.index("asked")
        before, after = scan.events[:first_request], scan.events[first_request:]

        # The decision was made before the first request, and never again after it.
        assert before and set(before) == {f"decided {VERDICT}"}, name
        assert after == ["asked", "asked"], name
        assert len(scan.requests) == 2, name


def test_the_provider_is_sent_the_decision_and_nothing_the_package_wrote(scans):
    for name, scan in scans.items():
        assert VERDICT in scan.sent, name
        for marker in PACKAGE_MARKERS:
            assert marker not in scan.sent, (name, marker)


def test_no_answer_changes_anything_else_the_scan_produced(scans):
    """Analyzer results, signal pack, facts, evidence, gates, rules, coverage and decision."""
    expected = _all_but_narration(scans["no usable answer"])
    bundle = expected["governance_bundle"]
    assert bundle["decision"]["deciding_row"] and bundle["decision_table"]["findings"]
    assert {a["coverage"] for a in bundle["decision"]["assessments"]}

    for name, scan in scans.items():
        produced = _all_but_narration(scan)
        for part in expected:
            assert produced[part] == expected[part], (name, part)
        assert produced.keys() == expected.keys(), name


def test_no_answer_changes_the_evidence_record(scans):
    """The same bytes give the same record content, and no text a model wrote is in it."""
    records = {name: scan.state["evidence_record"] for name, scan in scans.items()}

    assert len({record["hashes"]["content"] for record in records.values()}) == 1
    for name, record in records.items():
        assert evidence_record.problems(record) == [], name
        assert record["decision"]["verdict"] == VERDICT, name
        text = json.dumps(record)
        # The record names no folder of the scan that wrote it.
        assert str(scans[name].work) not in text, name
        for written in (SUMMARY["one_liner"], OTHER_SUMMARY["one_liner"]):
            assert written not in text, name


def test_a_models_text_is_kept_only_as_narration(scans):
    for name in NOT_SHOWN:
        assert scans[name].state["narration"] == {
            "verdict": VERDICT,
            "executive_summary": None,
            "layer_details": None,
        }, name

    accepted = scans["accepted"].state["narration"]
    assert accepted["executive_summary"]["one_liner"] == SUMMARY["one_liner"]
    assert accepted["layer_details"] == SECTIONS
    other = scans["accepted, other wording"].state["narration"]
    assert other["executive_summary"]["one_liner"] == OTHER_SUMMARY["one_liner"]
    assert other["layer_details"] == OTHER_SECTIONS
    # Fields a model adds are dropped, whatever they are named.
    assert scans["scan fields added"].state["narration"] == accepted

    for name in SHOWN:
        scan = scans[name]
        text = json.dumps(scan.state["narration"]["executive_summary"])
        assert text not in json.dumps(_all_but_narration(scan), default=str), name


# The parts of the report that are worded from the two narrated texts, and the
# fields inside them that are. None means the whole part. Nothing else may differ.
WORDED_FROM_NARRATION = {
    "narration": None,
    "layer_details": None,
    "raw": {"executive_summary"},
    "scorecard": {"one_liner"},
    "highlights": {"why_this_score", "what_to_watch"},
    "consumer_summary": {"reasons"},
    "unified_summary": {"concerns", "narrative"},
}


def test_the_report_says_which_text_a_model_wrote(scans):
    own = _report(scans["no usable answer"])
    assert own["narration"] == {"executive_summary": "scanner", "layer_details": "scanner"}

    for name in NOT_SHOWN:
        assert _report(scans[name]) == own, name

    for name in SHOWN:
        report = _report(scans[name])
        assert report["narration"] == {"executive_summary": "model", "layer_details": "model"}
        assert report.keys() == own.keys(), name
        for part in own:
            if report[part] == own[part]:
                continue
            assert part in WORDED_FROM_NARRATION, (name, part)
            fields = WORDED_FROM_NARRATION[part]
            if fields is not None:
                differing = {key for key in own[part] if report[part].get(key) != own[part][key]}
                assert differing <= fields, (name, part, differing - fields)
    shown = _report(scans["accepted"])
    assert shown["raw"]["executive_summary"]["one_liner"] == SUMMARY["one_liner"]
    assert shown["layer_details"] == SECTIONS
