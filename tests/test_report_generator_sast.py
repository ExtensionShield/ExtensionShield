"""
Regression tests for D3: PDF SAST section read the wrong keys and always
rendered "No security findings were recorded", silently dropping CRITICAL findings.

The analyzer emits findings under "sast_findings" as {file_path: [finding, ...]}
where each finding uses Semgrep's shape (check_id / start.line / extra.severity).
The PDF section must surface those findings, not claim the scan was clean.
"""

from reportlab.platypus import Table

from extension_shield.core.report_generator import ReportGenerator


def _semgrep_finding(check_id, line, severity, message="bad"):
    return {
        "check_id": check_id,
        "path": "background.js",
        "start": {"line": line},
        "extra": {"severity": severity, "message": message, "lines": "evil()"},
    }


def _table_text(elements):
    """Flatten all reportlab Table cell values in the section to one string."""
    out = []
    for el in elements:
        if isinstance(el, Table):
            for row in getattr(el, "_cellvalues", []) or []:
                out.extend(str(c) for c in row)
    return " ".join(out)


def _has_no_findings_paragraph(elements):
    for el in elements:
        text = getattr(el, "text", "") or ""
        if "No security findings were recorded" in text:
            return True
    return False


def test_sast_section_renders_findings_from_sast_findings_dict():
    """CRITICAL findings under sast_findings must appear in the table, not be lost."""
    sast_results = {
        "sast_findings": {
            "background.js": [
                _semgrep_finding("c2.exfiltration.websocket_connection", 12, "CRITICAL"),
                _semgrep_finding("cookie.theft.document_cookie_access", 30, "ERROR"),
            ]
        }
    }

    elements = ReportGenerator()._create_sast_section(sast_results)

    assert not _has_no_findings_paragraph(elements), (
        "SAST section falsely reported no findings despite CRITICAL findings present"
    )
    text = _table_text(elements)
    assert "CRITICAL" in text
    # Rule column is truncated to 25 chars in the table; assert the check_id prefix
    # reached the row (proving the finding was surfaced, not dropped).
    assert "c2.exfiltration.websocket" in text
    assert "background.js" in text
    assert "12" in text  # line number surfaced


def test_sast_section_distinguishes_missing_coverage_from_no_findings():
    report = ReportGenerator()
    missing = report._create_sast_section({"sast_findings": {}})
    assert any("No code analysis coverage was recorded" in getattr(item, "text", "") for item in missing)
    assert not _has_no_findings_paragraph(missing)
    covered = report._create_sast_section({"sast_findings": {}, "files_scanned": 2})
    assert _has_no_findings_paragraph(covered)


def test_sast_section_ignores_empty_file_lists():
    """Files scanned with empty finding lists are not findings."""
    elements = ReportGenerator()._create_sast_section(
        {"sast_findings": {"a.js": [], "b.js": []}, "files_scanned": 2}
    )
    assert _has_no_findings_paragraph(elements)


def test_pdf_uses_saved_independent_code_findings_when_raw_findings_are_unavailable():
    sections = ReportGenerator()._create_sast_section(
        {},
        {
            "files_scanned": 1,
            "deduped_findings": [
                {"file_path": "fixture.js", "line_number": 5, "severity": "CRITICAL", "check_id": "fixture-rule"},
            ],
        },
    )
    rendered_rows = [element._cellvalues for element in sections if isinstance(element, Table)]
    assert rendered_rows[0][1] == ["fixture.js", "5", "CRITICAL", "fixture-rule"]
