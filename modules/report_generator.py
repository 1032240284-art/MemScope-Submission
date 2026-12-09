
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from datetime import datetime


def generate_report(threat_result, output_path="results/memscope_report.pdf"):

    document = SimpleDocTemplate(
        output_path,
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    content = []

    # Report heading
    content.append(
        Paragraph("MemScope - Memory Forensics Report", styles["Title"])
    )
    content.append(Spacer(1, 0.2 * inch))

    # Report information
    content.append(
        Paragraph(
            f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 0.3 * inch))

    # Threat assessment
    content.append(
        Paragraph("Threat Assessment Summary", styles["Heading2"])
    )

    table_data = [
        ["Metric", "Result"],
        ["Risk Score", f'{threat_result["risk_score"]}/100'],
        ["Risk Level", threat_result["risk_level"]]
    ]

    table = Table(table_data, colWidths=[2.2 * inch, 2.2 * inch])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 1, colors.black),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    content.append(table)
    content.append(Spacer(1, 0.3 * inch))

    # Findings
    content.append(
        Paragraph("Forensic Findings", styles["Heading2"])
    )

    for finding in threat_result["findings"]:
        content.append(
            Paragraph(f"- {finding}", styles["Normal"])
        )
        content.append(Spacer(1, 0.1 * inch))

    # Disclaimer
    content.append(Spacer(1, 0.3 * inch))
    content.append(
        Paragraph(
            "Disclaimer: Risk scores are rule-based investigation "
            "indicators. They do not prove malicious activity.",
            styles["Italic"]
        )
    )

    document.build(content)

    return output_path
