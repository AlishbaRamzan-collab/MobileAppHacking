import json
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import Finding, Scan
from app.services.remediation import SEVERITY_ORDER


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.cvss_score, f.title),
    )


def _severity_summary(findings: list[Finding]) -> dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def render_markdown_report(scan: Scan, findings: list[Finding]) -> str:
    ordered = _sorted_findings(findings)
    counts = _severity_summary(ordered)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines: list[str] = [
        "# APK Security Assessment & Remediation Report",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Target APK:** `{scan.sanitized_filename}`",
        f"- **Package Name:** `{scan.package_name or 'Unknown'}`",
        f"- **Version:** `{scan.version_name or 'Unknown'}`",
        f"- **SHA-256:** `{scan.sha256_hash}`",
        f"- **Scan ID:** `{scan.id}`",
        f"- **Analyzer Engine:** `{scan.analyzer_used or 'N/A'}`",
        f"- **Generated At:** {generated_at}",
        "",
        "### Authorization & Ethical Scope Attestation",
        f"> Confirmed (`{scan.authorization_confirmed}`): {scan.confirmation_text}",
        "",
        "### Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        (
            f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} | "
            f"{counts['Low']} | {counts['Info']} | {len(ordered)} |"
        ),
        "",
        "## 2. Findings Summary Table",
        "",
        "| # | Severity | CVSS | Vulnerability | CWE | OWASP MASVS / MASTG | Location |",
        "|---:|---|---:|---|---|---|---|",
    ]

    if not ordered:
        lines.append("| - | Info | 0.0 | No static findings detected | - | - | - |")
    else:
        for idx, f in enumerate(ordered, start=1):
            loc = f.file_path or "APK Archive"
            if f.line_number:
                loc = f"{loc}:{f.line_number}"
            lines.append(
                f"| {idx} | **{f.severity}** | {f.cvss_score:.1f} | {f.title} | "
                f"{f.cwe_id} | {f.masvs_id} | `{loc}` |"
            )

    lines.extend(["", "## 3. Detailed Findings & Remediation Advice", ""])

    if not ordered:
        lines.append("No vulnerabilities matched the configured static analysis rules.")
    else:
        for idx, f in enumerate(ordered, start=1):
            loc = f.file_path or "APK Archive"
            if f.line_number:
                loc = f"{loc}:{f.line_number}"
            steps = json.loads(f.remediation_steps) if f.remediation_steps else []

            lines.extend(
                [
                    f"### {idx}. {f.title}",
                    "",
                    f"- **Severity:** {f.severity} (CVSS {f.cvss_score:.1f})",
                    f"- **CWE:** {f.cwe_id}",
                    f"- **OWASP Mapping:** {f.masvs_id}",
                    f"- **Location:** `{loc}`",
                    f"- **Evidence:** `{f.evidence}`",
                    "",
                    "**What the problem is:**",
                    f.remediation_summary,
                    "",
                    "**Why it matters:**",
                    f.remediation_why,
                    "",
                    "**Concrete fix steps:**",
                ]
            )
            for s_idx, step in enumerate(steps, start=1):
                lines.append(f"{s_idx}. {step}")

            if f.code_example:
                lines.extend(["", "**Recommended code / config example:**", "```", f.code_example, "```"])
            if f.llm_suggestion:
                lines.extend(["", "**Optional AI Patch Suggestion:**", f.llm_suggestion])
            lines.append("")

    return "\n".join(lines)


def write_markdown_report(scan: Scan, findings: list[Finding], output_path: Path) -> tuple[Path, str]:
    content = render_markdown_report(scan, findings)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path, content


def write_pdf_report(scan: Scan, findings: list[Finding], output_path: Path) -> Path:
    """Render a structured PDF report using ReportLab."""
    ordered = _sorted_findings(findings)
    counts = _severity_summary(ordered)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=LETTER,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"APK Security Report - {scan.sanitized_filename}",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1Custom", parent=styles["Heading1"], fontSize=18, spaceAfter=10, textColor=colors.HexColor("#0F172A"))
    h2 = ParagraphStyle("H2Custom", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6, textColor=colors.HexColor("#1E293B"))
    h3 = ParagraphStyle("H3Custom", parent=styles["Heading3"], fontSize=11, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#0F172A"))
    body = ParagraphStyle("BodyCustom", parent=styles["BodyText"], fontSize=9.5, leading=13, spaceAfter=4)
    code_style = ParagraphStyle("CodeCustom", fontName="Courier", fontSize=8, leading=10, backColor=colors.HexColor("#F1F5F9"))

    story = [
        Paragraph("APK Security Assessment &amp; Remediation Report", h1),
        Paragraph(
            f"<b>Target APK:</b> {escape(scan.sanitized_filename)} &nbsp;|&nbsp; "
            f"<b>Package:</b> {escape(scan.package_name or 'Unknown')} &nbsp;|&nbsp; "
            f"<b>Engine:</b> {escape(scan.analyzer_used or 'N/A')}",
            body,
        ),
        Paragraph(
            f"<b>SHA-256:</b> {escape(scan.sha256_hash)}<br/>"
            f"<b>Scan ID:</b> {escape(scan.id)} &nbsp;|&nbsp; <b>Generated:</b> {escape(generated_at)}",
            body,
        ),
        Paragraph(
            f"<b>Authorization Attestation ({scan.authorization_confirmed}):</b> {escape(scan.confirmation_text)}",
            body,
        ),
        Spacer(1, 8),
        Paragraph("1. Severity Summary", h2),
    ]

    summary_table = Table(
        [
            ["Critical", "High", "Medium", "Low", "Info", "Total"],
            [
                str(counts["Critical"]),
                str(counts["High"]),
                str(counts["Medium"]),
                str(counts["Low"]),
                str(counts["Info"]),
                str(len(ordered)),
            ],
        ],
        colWidths=[1.1 * inch] * 6,
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F8FAFC")),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 10), Paragraph("2. Findings Table", h2)])

    table_rows = [["#", "Severity", "CVSS", "Vulnerability", "CWE / MASVS", "Location"]]
    for idx, f in enumerate(ordered, start=1):
        loc = f.file_path or "APK"
        if f.line_number:
            loc = f"{loc}:{f.line_number}"
        table_rows.append(
            [
                str(idx),
                f.severity,
                f"{f.cvss_score:.1f}",
                Paragraph(escape(f.title), body),
                Paragraph(escape(f"{f.cwe_id}\n{f.masvs_id}"), body),
                Paragraph(escape(loc), body),
            ]
        )
    if len(table_rows) == 1:
        table_rows.append(["-", "Info", "0.0", "No findings detected", "-", "-"])

    findings_table = Table(
        table_rows,
        colWidths=[0.35 * inch, 0.75 * inch, 0.5 * inch, 2.3 * inch, 1.65 * inch, 1.75 * inch],
        repeatRows=1,
    )
    findings_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ]
        )
    )
    story.extend([findings_table, Spacer(1, 12), Paragraph("3. Detailed Findings &amp; Remediation", h2)])

    for idx, f in enumerate(ordered, start=1):
        loc = f.file_path or "APK Archive"
        if f.line_number:
            loc = f"{loc}:{f.line_number}"
        steps = json.loads(f.remediation_steps) if f.remediation_steps else []

        story.append(Paragraph(f"{idx}. {escape(f.title)} [{escape(f.severity)} / CVSS {f.cvss_score:.1f}]", h3))
        story.append(
            Paragraph(
                f"<b>CWE:</b> {escape(f.cwe_id)} &nbsp;|&nbsp; <b>OWASP:</b> {escape(f.masvs_id)}<br/>"
                f"<b>Location:</b> {escape(loc)}<br/>"
                f"<b>Evidence:</b> {escape(f.evidence)}",
                body,
            )
        )
        story.append(Paragraph(f"<b>Problem:</b> {escape(f.remediation_summary)}", body))
        story.append(Paragraph(f"<b>Why it matters:</b> {escape(f.remediation_why)}", body))
        for s_idx, step in enumerate(steps, start=1):
            story.append(Paragraph(f"&nbsp;&nbsp;{s_idx}. {escape(step)}", body))
        if f.code_example:
            story.append(Preformatted(f.code_example, code_style))
        story.append(Spacer(1, 6))

    doc.build(story)
    return output_path
