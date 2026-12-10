"""
Regression tests for the PDF report authoritative-verdict banner (audit #14, Fix #3).

The PDF must display the single authoritative verdict (BLOCK / NEEDS_REVIEW /
ALLOW) from governance_bundle.decision.final_verdict and its reasons, and must
NOT recompute or imply a conflicting verdict from the score. A high-scoring BLOCK
must render as BLOCK, never as a clean/safe-looking report.

These tests assert on the generated ReportLab flowables (no PDF-text-parsing
dependency). An optional deep-text check runs only if pdfminer.six is installed.
"""

import pytest

pytest.importorskip("reportlab")

from reportlab.platypus import Paragraph, Table

from extension_shield.core.report_generator import ReportGenerator


def _collect_text(flowables) -> str:
    """Recursively collect plain text from Paragraph / Table flowables."""
    parts = []
    for f in flowables or []:
        if isinstance(f, Paragraph):
            parts.append(f.getPlainText())
        elif isinstance(f, Table):
            for row in getattr(f, "_cellvalues", []) or []:
                for cell in row:
                    if isinstance(cell, (list, tuple)):
                        parts.append(_collect_text(cell))
                    else:
                        parts.append(_collect_text([cell]))
        elif isinstance(f, (str, int, float)):
            parts.append(str(f))
    return "\n".join(parts)


def _results(verdict, reasons, *, overall_score=92, risk_level="low"):
    return {
        "extension_id": "abcdefghabcdefghabcdefghabcdefgh",
        "extension_name": "Test Extension",
        "overall_security_score": overall_score,
        "risk_level": risk_level,
        "governance_verdict": verdict,
        "governance_bundle": {
            "decision": {
                "final_verdict": verdict,
                "final_authority": "hard_gate",
                "final_reasons": reasons,
            }
        },
        "summary": {"summary": "Test summary."},
        "sast_results": {},
        "virustotal_analysis": {},
        "entropy_analysis": {},
        "permissions_analysis": {},
    }


class TestVerdictResolution:
    def test_resolve_prefers_bundle_decision(self):
        payload = _results("BLOCK", ["Gate evidence"])
        payload.update(final_verdict="ALLOW", final_authority="score_pass", final_reasons=["Stale"])
        info = ReportGenerator._resolve_authoritative_verdict(payload)
        assert info == {"verdict": "BLOCK", "authority": "hard_gate", "reasons": ["Gate evidence"]}

    def test_resolve_falls_back_to_top_level(self):
        info = ReportGenerator._resolve_authoritative_verdict(
            {"governance_verdict": "needs_review"}
        )
        assert info["verdict"] == "NEEDS_REVIEW"

    def test_resolve_none_when_absent(self):
        info = ReportGenerator._resolve_authoritative_verdict({})
        assert info["verdict"] is None


class TestVerdictSection:
    def test_high_score_block_section_shows_block_and_reason(self):
        """A BLOCK with a high score (92) must render BLOCK + reason, not Safe."""
        gen = ReportGenerator()
        section = gen._create_verdict_section(
            _results("BLOCK", ["Visa-slot automation detected"], overall_score=92, risk_level="low")
        )
        text = _collect_text(section)
        assert "BLOCK" in text
        assert "Visa-slot automation detected" in text
        assert "No blocking issues found" not in text  # the ALLOW label must not appear

    def test_needs_review_section(self):
        gen = ReportGenerator()
        text = _collect_text(
            gen._create_verdict_section(
                _results("NEEDS_REVIEW", ["Insufficient analysis coverage"])
            )
        )
        assert "NEEDS REVIEW" in text
        assert "Insufficient analysis coverage" in text

    def test_allow_section(self):
        gen = ReportGenerator()
        text = _collect_text(gen._create_verdict_section(_results("ALLOW", ["All checks passed"])))
        assert "ALLOW" in text

    def test_missing_verdict_does_not_imply_pass(self):
        gen = ReportGenerator()
        text = _collect_text(gen._create_verdict_section({"extension_id": "x" * 32}))
        assert "Not available" in text
        assert "No blocking issues found" not in text


def _table_decided(verdict, assessments, **kw):
    results = _results(verdict, ["Decided by the table"], **kw)
    results["final_verdict"] = verdict
    results["governance_bundle"]["decision"].update(deciding_row="R4", assessments=assessments)
    return results


_ASSESSMENTS = [
    {"dimension": "security", "level": "concern", "coverage": "complete", "deciding": True},
    {"dimension": "privacy", "level": "note", "coverage": "partial"},
    {"dimension": "governance", "level": "none", "coverage": "none"},
]


class TestAssessmentSection:
    def test_shows_the_three_assessments_and_no_score(self):
        gen = ReportGenerator()
        results = _table_decided("NEEDS_REVIEW", _ASSESSMENTS, overall_score=77, risk_level="low")
        results["scoring_v2"] = {
            "overall_score": 77,
            "overall_confidence": 0.86,
            "risk_level": "low",
            "security_layer": {"score": 81, "risk_level": "low", "confidence": 0.95},
        }

        text = _collect_text(gen._create_assessment_section(results))

        assert "Assessments" in text
        for word in (
            "Security",
            "Concern",
            "Complete",
            "Privacy",
            "Note",
            "Partial",
            "Governance",
            "None",
            "Not analyzed",
        ):
            assert word in text
        for word in ("77", "81", "Score", "Confidence", "LOW", "86%"):
            assert word not in text

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d.update(replay_status="incomplete"),
            lambda d: d.pop("deciding_row"),
            lambda d: d.update(final_verdict="BLOCK"),
            lambda d: d.update(assessments=[{"dimension": "security", "level": 3}]),
        ],
    )
    def test_no_assessments_unless_the_table_decided_the_served_verdict(self, change):
        gen = ReportGenerator()
        results = _table_decided("NEEDS_REVIEW", [dict(a) for a in _ASSESSMENTS])
        change(results["governance_bundle"]["decision"])

        text = _collect_text(gen._create_assessment_section(results))

        assert "not available" in text
        assert "Concern" not in text

    def test_old_report_without_table_shows_no_score_either(self):
        gen = ReportGenerator()
        results = _results("BLOCK", ["Policy block"], overall_score=86, risk_level="low")
        results["scoring_v2"] = {"overall_score": 86, "risk_level": "low"}

        text = _collect_text(gen._create_assessment_section(results))

        assert "not available" in text
        assert "86" not in text and "LOW" not in text

    def test_whole_pdf_has_no_score_section(self, monkeypatch):
        import extension_shield.core.report_generator as module

        built = []
        real = module.SimpleDocTemplate

        class _Recording(real):
            def build(self, flowables, *args, **kwargs):
                built.extend(flowables)
                return super().build(flowables, *args, **kwargs)

        monkeypatch.setattr(module, "SimpleDocTemplate", _Recording)
        gen = ReportGenerator()
        results = _table_decided("ALLOW", _ASSESSMENTS, overall_score=87)
        results["timestamp"] = "2026-12-10T00:00:00Z"
        results["scoring_v2"] = {
            "overall_score": 87,
            "risk_level": "low",
            "overall_confidence": 0.9,
        }

        assert gen.generate_pdf(results).startswith(b"%PDF")
        text = _collect_text(built)
        assert "ALLOW" in text and "Concern" in text
        assert "Overall Score" not in text and "Layer Overview" not in text
        assert "87" not in text and "90%" not in text and "Overall Risk" not in text


class TestHeader:
    def test_header_is_extension_risk_report_not_security_only(self):
        gen = ReportGenerator()
        text = _collect_text(gen._create_header("Example", "a" * 32, "2026-06-24T00:00:00Z"))
        assert "Extension Risk Analysis Report" in text
        assert "Security Analysis Report" not in text


class TestGeneratePdfSmoke:
    @pytest.mark.parametrize("verdict", ["BLOCK", "NEEDS_REVIEW", "ALLOW"])
    def test_generate_pdf_returns_pdf_bytes(self, verdict):
        gen = ReportGenerator()
        pdf = gen.generate_pdf(_results(verdict, ["reason one"]))
        assert isinstance(pdf, bytes) and pdf.startswith(b"%PDF")


class TestPdfDeepText:
    """Optional: verify the rendered PDF text if pdfminer.six is installed."""

    def test_block_appears_in_rendered_pdf(self):
        high_level = pytest.importorskip("pdfminer.high_level")
        import io

        gen = ReportGenerator()
        pdf = gen.generate_pdf(
            _results("BLOCK", ["Visa-slot automation detected"], overall_score=92)
        )
        text = high_level.extract_text(io.BytesIO(pdf))
        assert "BLOCK" in text


class TestCoverageSection:
    def test_no_score_wording_from_the_engine(self):
        gen = ReportGenerator()
        results = _table_decided("NEEDS_REVIEW", _ASSESSMENTS)
        results["scoring_v2"] = {
            "coverage_review_reasons": ["SAST coverage missing; score capped at 80"]
        }

        text = _collect_text(gen._create_coverage_section(results))

        assert "capped" not in text and "80" not in text and "score" not in text.lower()

    def test_code_coverage_and_dimension_gaps(self):
        gen = ReportGenerator()
        results = _table_decided("NEEDS_REVIEW", _ASSESSMENTS)
        results["code_coverage"] = {"status": "partial", "code_files": 40, "unanalyzed_files": 3}

        text = _collect_text(gen._create_coverage_section(results))

        assert "3 of 40 code files were not analyzed." in text
        assert "Privacy: partly analyzed." in text
        assert "Governance: not analyzed." in text
        assert "Security:" not in text

    @pytest.mark.parametrize(
        "status, expected",
        [
            ("complete", "All code files were analyzed."),
            ("outdated", "a rescan is needed"),
            ("failed", "The code analysis failed."),
        ],
    )
    def test_code_coverage_status_text(self, status, expected):
        gen = ReportGenerator()
        results = _results("ALLOW", ["ok"])
        results["code_coverage"] = {"status": status}

        assert expected in _collect_text(gen._create_coverage_section(results))

    def test_unknown_coverage_status_prints_nothing(self):
        gen = ReportGenerator()
        results = _results("ALLOW", ["ok"])
        results["code_coverage"] = {"status": "<b>injected</b>"}

        assert "injected" not in _collect_text(gen._create_coverage_section(results))


class TestOrganizationDecisions:
    @pytest.mark.parametrize("where", ["payload", "decision", "summary"])
    @pytest.mark.parametrize("authority", ["org_block", "org_allow_exception"])
    def test_no_assessments_when_an_organization_decided(self, where, authority):
        from extension_shield.utils.verdict_risk import decision_assessments

        results = _table_decided("BLOCK", [dict(a) for a in _ASSESSMENTS])
        target = {
            "payload": results,
            "decision": results["governance_bundle"]["decision"],
            "summary": results.setdefault("summary", {}),
        }[where]
        target["final_authority"] = authority

        assert decision_assessments(results) is None
        text = _collect_text(ReportGenerator()._create_assessment_section(results))
        assert "not available" in text and "Concern" not in text


@pytest.mark.parametrize(
    "code",
    [
        {"status": ["partial"]},
        {"status": {"x": 1}},
        {"status": "partial", "code_files": 3, "unanalyzed_files": -1},
        {"status": "partial", "code_files": 3, "unanalyzed_files": 9},
        {"status": "partial", "code_files": True, "unanalyzed_files": 1},
    ],
)
def test_malformed_code_coverage_never_breaks_the_pdf(code):
    gen = ReportGenerator()
    results = _results("ALLOW", ["ok"])
    results["code_coverage"] = code

    text = _collect_text(gen._create_coverage_section(results))

    assert "-1" not in text and "9 of 3" not in text
    assert gen.generate_pdf(results).startswith(b"%PDF")
