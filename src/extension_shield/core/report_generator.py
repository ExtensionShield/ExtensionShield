"""The downloadable PDF report for one scan, drawn with ReportLab.

The report leads with the governance verdict exactly as the decision authority
gave it, then the assessments behind it, the model's summary, what the scan
covered, and the analyzer sections. Nothing in it is worked out from a score.
"""

import io
import logging
from datetime import datetime
from html import escape
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from extension_shield.utils.verdict_risk import decision_assessments, resolve_authoritative_decision

logger = logging.getLogger(__name__)

GREY = "#6b7280"
HEADER_FILL = colors.HexColor("#f3f4f6")
RULE = colors.HexColor("#e5e7eb")
FAINT = colors.HexColor("#9ca3af")
RED, AMBER, GREEN = "#dc2626", "#f59e0b", "#22c55e"

# name, parent, settings
STYLES = (
    ("ReportTitle", "Heading1", {"fontSize": 24, "spaceAfter": 30, "alignment": TA_CENTER, "textColor": "#1e40af"}),
    ("SectionHeader", "Heading2", {"fontSize": 14, "spaceBefore": 20, "spaceAfter": 10, "textColor": "#1f2937"}),
    ("BodyTextCustom", "Normal", {"fontSize": 10, "spaceAfter": 8, "leading": 14}),
    ("SmallText", "Normal", {"fontSize": 8, "textColor": GREY}),
)

RISK_COLORS = {
    "high": RED,
    "malicious": RED,
    "medium": AMBER,
    "suspicious": AMBER,
    "low": GREEN,
    "normal": GREEN,
    "clean": GREEN,
}

FALLBACK_RECOMMENDATIONS = (
    "- Review all high-risk findings before installation",
    "- Verify the extension developer's reputation",
    "- Monitor extension behavior after installation",
)

PERMISSION_ROWS = 15
FINDING_ROWS = 20


def _all(command: str, value) -> tuple:
    return (command, (0, 0), (-1, -1), value)


def _grid(font_size: int, padding: int, *extra: tuple) -> List[tuple]:
    """Bold shaded header row, thin grid, even padding; ``extra`` goes after the shading."""
    return [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        _all("FONTSIZE", font_size),
        *extra,
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_FILL),
        ("GRID", (0, 0), (-1, -1), 0.5, RULE),
        _all("TOPPADDING", padding),
        _all("BOTTOMPADDING", padding),
    ]


def _table(rows: List[List], widths: List[float], commands: List[tuple]) -> Table:
    table = Table(rows, colWidths=widths)
    table.setStyle(TableStyle(commands))
    return table


def _flatten_findings(sast_results: Dict) -> List[tuple]:
    """(file, finding) pairs from ``{file: [finding, ...]}``, or from an older flat list."""
    by_file = sast_results.get("sast_findings")
    if isinstance(by_file, dict):
        return [(path, finding) for path, found in by_file.items() for finding in found or []]
    flat = sast_results.get("findings") or sast_results.get("javascript_analysis") or []
    if not isinstance(flat, list):
        return []
    return [
        (finding.get("file", finding.get("path", "Unknown")) if isinstance(finding, dict) else "Unknown", finding)
        for finding in flat
    ]


def _finding_row(path, finding) -> List[str]:
    finding = finding if isinstance(finding, dict) else {}
    extra = finding.get("extra", {}) or {}
    start = finding.get("start", {}) or {}
    severity = extra.get("severity") or finding.get("risk_level") or finding.get("severity") or "medium"
    line = start.get("line") or finding.get("line_number") or finding.get("line") or "-"
    rule = finding.get("check_id") or finding.get("pattern_name") or finding.get("rule") or "-"
    return [str(path or finding.get("file", "Unknown"))[:30], str(line), str(severity).upper(), str(rule)[:25]]


def _dimension_name(entry: Dict) -> str:
    return entry["dimension"].replace("_", " ").capitalize()


class ReportGenerator:
    """Builds the PDF report from a stored scan result."""

    # The banner shows governance_bundle.decision.final_verdict as decided by the
    # decision authority. It is never worked out again from a score (ADR 0001).
    _VERDICT_COLORS = {"BLOCK": RED, "NEEDS_REVIEW": AMBER, "ALLOW": GREEN}
    _VERDICT_LABELS = {
        "BLOCK": "BLOCK — Do not install",
        "NEEDS_REVIEW": "NEEDS REVIEW — Manual review required",
        "ALLOW": "ALLOW — No blocking issues found",
    }
    _LEVEL_LABELS = {"none": "None", "note": "Note", "concern": "Concern", "violation": "Violation"}
    _COVERAGE_LABELS = {"complete": "Complete", "partial": "Partial", "none": "Not analyzed"}
    _CODE_COVERAGE_TEXT = {
        "complete": "All code files were analyzed.",
        "partial": "Some code files were not analyzed.",
        "not_analyzed": "The code was not analyzed.",
        "no_code": "The extension has no code files to analyze.",
        "failed": "The code analysis failed.",
        "outdated": "The code analysis was recorded by an older scanner version; a rescan is needed.",
        "not_recorded": "Code analysis coverage was not recorded for this report.",
    }
    _DIMENSION_COVERAGE_TEXT = {"partial": "partly analyzed", "none": "not analyzed"}

    def __init__(self):
        self.enabled = True
        self.styles = getSampleStyleSheet()
        for name, parent, settings in STYLES:
            settings = dict(settings)
            if "textColor" in settings:
                settings["textColor"] = colors.HexColor(settings["textColor"])
            self.styles.add(ParagraphStyle(name=name, parent=self.styles[parent], **settings))

    def _body(self, text: str) -> Paragraph:
        return Paragraph(text, self.styles["BodyTextCustom"])

    def _small(self, text: str) -> Paragraph:
        return Paragraph(text, self.styles["SmallText"])

    def _heading(self, text: str) -> Paragraph:
        return Paragraph(text, self.styles["SectionHeader"])

    @staticmethod
    def _get_risk_color(risk_level: str) -> colors.Color:
        return colors.HexColor(RISK_COLORS.get(risk_level.lower(), GREY))

    @staticmethod
    def _coerce_int(value: Any) -> Optional[int]:
        """``value`` as an int, or None when it is missing or not a number."""
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _resolve_authoritative_verdict(scan_results: Dict) -> Dict[str, Any]:
        """The governance decision with its reasons and deciding authority."""
        decision = resolve_authoritative_decision(scan_results, include_scoring=False)
        if not decision:
            return {"verdict": None, "reasons": [], "authority": None}
        return {"verdict": decision.verdict, "reasons": list(decision.reasons), "authority": decision.authority}

    def _create_verdict_section(self, scan_results: Dict) -> List:
        """The verdict banner that heads the report, with the reasons for it."""
        info = self._resolve_authoritative_verdict(scan_results)
        verdict = info["verdict"]
        if not verdict:
            # Say plainly that there is none rather than suggest a pass.
            return [
                self._body(
                    "<b>Verdict:</b> Not available (governance decision did not run). "
                    "This report is informational only."
                ),
                Spacer(1, 20),
            ]

        label_style = ParagraphStyle(
            "VerdictStyle", fontSize=18, textColor=colors.white, alignment=TA_CENTER, leading=22
        )
        label = Paragraph(f"<b>{self._VERDICT_LABELS.get(verdict, verdict)}</b>", label_style)
        banner = _table(
            [[label]],
            [6.5 * inch],
            [
                _all("BACKGROUND", colors.HexColor(self._VERDICT_COLORS.get(verdict, GREY))),
                _all("ALIGN", "CENTER"),
                _all("VALIGN", "MIDDLE"),
                _all("TOPPADDING", 14),
                _all("BOTTOMPADDING", 14),
            ],
        )
        elements: List = [banner, Spacer(1, 10)]
        if info["reasons"]:
            elements.append(self._body("Why this verdict:"))
            elements.extend(self._small(f"  - {escape(reason)}") for reason in info["reasons"])
        if info["authority"]:
            elements += [Spacer(1, 4), self._small(f"Deciding authority: {info['authority']}")]
        elements.append(Spacer(1, 20))
        return elements

    def _create_header(self, extension_name: str, extension_id: str, timestamp: str) -> List:
        """Title and the extension's name, id and report time."""
        details = _table(
            [["Extension:", extension_name], ["ID:", extension_id], ["Generated:", timestamp]],
            [1.5 * inch, 5 * inch],
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                _all("FONTSIZE", 10),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(GREY)),
                ("ALIGN", (0, 0), (0, -1), "RIGHT"),
                ("ALIGN", (1, 0), (1, -1), "LEFT"),
                _all("BOTTOMPADDING", 8),
            ],
        )
        return [
            Paragraph("ExtensionShield", self.styles["ReportTitle"]),
            Paragraph("Extension Risk Analysis Report", self.styles["Heading2"]),
            Spacer(1, 20),
            details,
            Spacer(1, 30),
        ]

    def _create_assessment_section(self, scan_results: Dict) -> List:
        """Level and coverage for each dimension behind the verdict.

        Read with the same function that serves ``assessments`` on API rows, so
        they appear exactly when the decision table decided the verdict. No
        score, score-derived risk level or confidence is shown.
        """
        assessments = decision_assessments(scan_results)
        if not assessments:
            return [
                self._heading("Assessments"),
                self._body("Assessments by dimension are not available for this report. The verdict above stands."),
                Spacer(1, 20),
            ]
        rows = [["Dimension", "Level", "Coverage"]] + [
            [
                _dimension_name(entry),
                self._LEVEL_LABELS.get(entry["level"], entry["level"]),
                self._COVERAGE_LABELS.get(entry["coverage"], entry["coverage"]),
            ]
            for entry in assessments
        ]
        table = _table(rows, [2.4 * inch, 2.0 * inch, 2.0 * inch], _grid(9, 7) + [("ALIGN", (1, 1), (-1, -1), "CENTER")])
        return [self._heading("Assessments"), table, Spacer(1, 20)]

    def _create_executive_summary(self, summary: Dict) -> List:
        text = summary.get("summary", "No executive summary available.").replace("\n", "<br/>")
        return [self._heading("1. Executive Summary"), self._body(text), Spacer(1, 15)]

    def _create_coverage_section(self, scan_results: Dict) -> List:
        """What the scan covered, from the code coverage record and the assessments."""
        pack = (scan_results.get("governance_bundle") or {}).get("signal_pack") or {}
        if (pack.get("network") or {}).get("enabled") is True:
            lines = ["Network analysis results available."]
        else:
            lines = ["Independent network analysis was unavailable for this report."]

        code = scan_results.get("code_coverage")
        status = code.get("status") if isinstance(code, dict) else None
        if isinstance(status, str) and status in self._CODE_COVERAGE_TEXT:
            total, missed = code.get("code_files"), code.get("unanalyzed_files")
            counted = type(total) is int and type(missed) is int and 0 <= missed <= total
            if status == "partial" and counted:
                lines.append(f"{missed} of {total} code files were not analyzed.")
            else:
                lines.append(self._CODE_COVERAGE_TEXT[status])
        for entry in decision_assessments(scan_results) or []:
            gap = self._DIMENSION_COVERAGE_TEXT.get(entry["coverage"])
            if gap:
                lines.append(f"{_dimension_name(entry)}: {gap}.")

        return [
            self._heading("2. Analysis Coverage"),
            self._body(escape(lines[0])),
            *(self._small(escape(line)) for line in lines[1:]),
            Spacer(1, 15),
        ]

    def _create_entropy_section(self, entropy_analysis: Dict) -> List:
        elements: List = [self._heading("3. Obfuscation Analysis")]
        if not entropy_analysis:
            elements.append(self._body("Entropy analysis not available."))
            return elements

        summary = entropy_analysis.get("summary", {})
        risk = summary.get("overall_risk", "normal")
        counts = [
            str(entropy_analysis.get(key, 0))
            for key in ("files_analyzed", "files_skipped", "obfuscated_files", "suspicious_files")
        ]
        elements += [
            _table(
                [["Files Analyzed", "Skipped", "Obfuscated", "Suspicious"], counts],
                [1.5 * inch] * 4,
                _grid(9, 8, _all("ALIGN", "CENTER")),
            ),
            Spacer(1, 10),
            self._body(
                f"Obfuscation Risk: <b><font color='{self._get_risk_color(risk).hexval()}'>{risk.upper()}</font></b>"
            ),
        ]
        dense = summary.get("high_entropy_files", [])
        if dense:
            elements.append(self._body("High Entropy Files:"))
            elements.extend(
                self._small(f"  - {item.get('file', 'Unknown')}: Entropy {item.get('entropy', 0):.2f}")
                for item in dense[:5]
            )
        if summary.get("recommendation", ""):
            elements += [Spacer(1, 5), self._small(summary["recommendation"])]
        elements.append(Spacer(1, 15))
        return elements

    def _create_permissions_section(self, permissions_analysis: Dict) -> List:
        elements: List = [self._heading("4. Permissions Analysis")]
        details = permissions_analysis.get("permissions_details", {})
        if not details:
            elements.append(self._body("No permissions data available."))
            return elements

        # Three states: True and False are the model's answer; anything else means
        # the review did not happen, shown as unknown and never as a pass.
        answers = {True: ("Yes", "Low"), False: ("No", "High")}
        rows = [["Permission", "Reasonable", "Risk"]]
        for name, info in list(details.items())[:PERMISSION_ROWS]:
            reasonable = info.get("is_reasonable", None)
            cells = answers[reasonable] if reasonable is True or reasonable is False else ("Unknown", "Not analyzed")
            rows.append([name, *cells])
        elements.append(_table(rows, [3 * inch, 1.5 * inch, 1 * inch], _grid(9, 6)))
        if len(details) > PERMISSION_ROWS:
            elements.append(self._small(f"... and {len(details) - PERMISSION_ROWS} more permissions"))
        elements.append(Spacer(1, 15))
        return elements

    def _create_sast_section(self, sast_results: Dict, saved_sast: Optional[Dict] = None) -> List:
        """Code-analysis findings; the saved signal pack stands in when the raw ones are gone."""
        elements: List = [self._heading("5. SAST Findings")]
        saved_sast = saved_sast or {}
        findings = _flatten_findings(sast_results)
        if not findings:
            findings = [
                (finding.get("file_path"), finding)
                for finding in saved_sast.get("deduped_findings", [])
                if isinstance(finding, dict)
            ]
        scanned = self._coerce_int(saved_sast.get("files_scanned"))
        if scanned is None:
            scanned = self._coerce_int(sast_results.get("files_scanned"))
        failed = saved_sast.get("scan_error") or sast_results.get("scan_error")

        if failed:
            elements.append(self._body("Code analysis did not complete."))
        elif scanned:
            elements.append(self._body(f"Code analysis ran on {scanned} files."))
        elif not findings:
            elements.append(self._body("No code analysis coverage was recorded."))
        if not findings:
            if scanned and not failed:
                elements.append(self._body("No security findings were recorded."))
            return elements

        rows = [["File", "Line", "Severity", "Rule"]] + [
            _finding_row(path, finding) for path, finding in findings[:FINDING_ROWS]
        ]
        elements.append(_table(rows, [2 * inch, 0.6 * inch, 0.8 * inch, 2 * inch], _grid(8, 5)))
        if len(findings) > FINDING_ROWS:
            elements.append(self._small(f"... and {len(findings) - FINDING_ROWS} more findings"))
        elements.append(Spacer(1, 15))
        return elements

    def _create_recommendations_section(self, summary: Dict) -> List:
        recommendations = summary.get("recommendations", [])
        lines = [f"- {item}" for item in recommendations] if recommendations else FALLBACK_RECOMMENDATIONS
        return [self._heading("6. Recommendations"), *(self._body(line) for line in lines), Spacer(1, 30)]

    @staticmethod
    def _create_footer() -> List:
        return [
            Paragraph(
                "Generated by ExtensionShield - Chrome Extension Security Analyzer",
                ParagraphStyle("Footer", fontSize=9, textColor=FAINT, alignment=TA_CENTER),
            ),
            Paragraph(
                "This report is for informational purposes only.",
                ParagraphStyle("Footer2", fontSize=8, textColor=FAINT, alignment=TA_CENTER),
            ),
        ]

    def generate_pdf(self, scan_results: Dict, output_path: Optional[str] = None) -> bytes:
        """The PDF as bytes; also written to ``output_path`` when one is given."""
        name = scan_results.get("extension_name", scan_results.get("metadata", {}).get("title", "Unknown Extension"))
        sast_results = scan_results.get("sast_results", scan_results.get("javascript_analysis", {}))
        summary = scan_results.get("summary", {})
        saved_pack = (scan_results.get("governance_bundle") or {}).get("signal_pack") or {}

        elements = [
            *self._create_header(
                name,
                scan_results.get("extension_id", "Unknown"),
                scan_results.get("timestamp", datetime.now().isoformat()),
            ),
            *self._create_verdict_section(scan_results),
            *self._create_assessment_section(scan_results),
            *self._create_executive_summary(summary),
            *self._create_coverage_section(scan_results),
            *self._create_entropy_section(scan_results.get("entropy_analysis", {})),
            *self._create_permissions_section(scan_results.get("permissions_analysis", {})),
            *self._create_sast_section(sast_results, saved_pack.get("sast")),
            *self._create_recommendations_section(summary),
            *self._create_footer(),
        ]

        margin = 0.75 * inch
        with io.BytesIO() as buffer:
            SimpleDocTemplate(
                buffer,
                pagesize=letter,
                rightMargin=margin,
                leftMargin=margin,
                topMargin=margin,
                bottomMargin=margin,
            ).build(elements)
            pdf = buffer.getvalue()

        if output_path:
            with open(output_path, "wb") as handle:
                handle.write(pdf)
            logger.info("PDF report saved to: %s", output_path)
        return pdf
