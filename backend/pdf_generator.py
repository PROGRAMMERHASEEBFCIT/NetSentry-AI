import os
import tempfile

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.styles import ParagraphStyle

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

from reportlab.graphics.shapes import Drawing, Rect, String

from ai_engine.prompt_builder import load_report

# Section 1: Project configuration

project_root = Path(__file__).resolve().parent.parent

reports_directory = project_root / "reports"

NAVY = colors.HexColor("#0F172A")

BLUE = colors.HexColor("#0891B2")

LIGHT = colors.HexColor("#F1F5F9")

GRAY = colors.HexColor("#475569")


# Section 2: Document styles


def create_styles():

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="NetSentryTitle",
            fontName="Helvetica-Bold",
            fontSize=26,
            leading=32,
            textColor=NAVY,
            spaceAfter=10,
        )
    )

    styles.add(
        ParagraphStyle(
            name="NetSentryHeading",
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=BLUE,
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True,
        )
    )

    styles.add(
        ParagraphStyle(
            name="NetSentryBody",
            fontName="Helvetica",
            fontSize=10,
            leading=15,
            textColor=GRAY,
            spaceAfter=7,
        )
    )

    return styles


# Section 3: Create formatted tables


def create_table(rows, widths):

    styles = create_styles()

    formatted_rows = []

    for row in rows:

        formatted_rows.append(
            [Paragraph(escape(str(value)), styles["NetSentryBody"]) for value in row]
        )

    table = Table(formatted_rows, colWidths=widths, repeatRows=1, hAlign="LEFT")

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCEAF0")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LINEBELOW", (0, 0), (-1, 0), 1, BLUE),
                ("LINEBELOW", (0, -1), (-1, -1), 0.5, GRAY),
            ]
        )
    )

    return table


# Section 4: Protocol distribution chart


def create_protocol_chart(protocols):

    items = sorted(protocols.items(), key=lambda item: item[1], reverse=True)[:8]

    height = max(len(items) * 27 + 25, 55)

    drawing = Drawing(450, height)

    if not items:

        drawing.add(
            String(10, 20, "No protocol data available.", fontSize=10, fillColor=GRAY)
        )

        return drawing

    maximum = max(count for _, count in items)

    maximum = max(maximum, 1)

    for index, (protocol, count) in enumerate(items):

        y = height - 30 - index * 27

        bar_width = (count / maximum) * 270

        drawing.add(String(5, y + 5, str(protocol)[:18], fontSize=9, fillColor=NAVY))

        drawing.add(Rect(110, y, bar_width, 16, fillColor=BLUE, strokeColor=None))

        drawing.add(
            String(117 + bar_width, y + 4, str(count), fontSize=9, fillColor=GRAY)
        )

    return drawing


# Section 5: Page header and footer


def add_page_details(canvas, document):

    canvas.saveState()

    width, height = A4

    canvas.setFillColor(NAVY)

    canvas.rect(0, height - 12, width, 12, fill=1, stroke=0)

    canvas.setStrokeColor(colors.HexColor("#CBD5E1"))

    canvas.line(40, 40, width - 40, 40)

    canvas.setFont("Helvetica", 9)

    canvas.setFillColor(GRAY)

    canvas.drawString(40, 25, "NetSentry AI | Network Security Intelligence")

    canvas.drawRightString(width - 40, 25, f"Page {document.page}")

    canvas.restoreState()


# Section 6: Generate complete PDF report


def generate_pdf(report, output_path):

    output_path = Path(output_path).expanduser()

    output_path.parent.mkdir(parents=True, exist_ok=True)

    styles = create_styles()

    network = report["network_analysis"]

    security = report["security_summary"]

    packets = network["packet_analysis"]

    dns = network["dns_analysis"]

    ports = network["port_analysis"]

    icmp = report["security_analysis"]["icmp_analysis"]

    story = []

    # Helper functions

    def heading(text):

        story.append(Paragraph(escape(str(text)), styles["NetSentryHeading"]))

    def body(text):

        story.append(Paragraph(escape(str(text)), styles["NetSentryBody"]))

    # Section 7: Report heading

    story.append(Paragraph("NetSentry AI", styles["NetSentryTitle"]))

    heading("Network Security Assessment Report")

    body(f"Capture file: {report['capture_file']}")

    body(f"Report timestamp: {report['timestamp']}")

    body(f"Application version: {report['version']}")

    story.append(Spacer(1, 10))

    # Section 8: Executive summary

    heading("1. Executive Summary")

    body(f"Security status: {security['status']}")

    body(
        f"The monitoring session analyzed "
        f"{packets['total_packets']:,} packets "
        f"and generated "
        f"{security['total_alerts']} security alerts."
    )

    # Section 9: Network statistics

    heading("2. Network Overview")

    overview_rows = [
        ["Metric", "Observed Value"],
        ["Total packets", f"{packets['total_packets']:,}"],
        ["Total traffic", f"{packets['total_bytes']:,} bytes"],
        ["TCP packets", ports["tcp_packets"]],
        ["UDP packets", ports["udp_packets"]],
        ["DNS queries", dns["total_queries"]],
        ["Unique domains", dns["unique_domains"]],
        ["ICMP packets", icmp["icmp_packets"]],
        ["ICMP percentage", f"{icmp['icmp_percentage']}%"],
    ]

    story.append(create_table(overview_rows, [240, 255]))

    # Section 10: Protocol distribution

    heading("3. Protocol Distribution")

    body("Top eight observed protocol labels.")

    story.append(create_protocol_chart(packets["protocol_distribution"]))

    protocol_rows = [["Protocol", "Packets"]]

    for protocol, count in sorted(
        packets["protocol_distribution"].items(), key=lambda item: item[1], reverse=True
    ):

        protocol_rows.append([protocol, count])

    story.append(create_table(protocol_rows, [240, 255]))

    # Section 11: IP version analysis

    heading("4. IP Version Analysis")

    ip_analysis = packets["ip_analysis"]

    ip_rows = [
        ["IP Category", "Packets"],
        ["IPv4", ip_analysis["ipv4_packets"]],
        ["IPv6", ip_analysis["ipv6_packets"]],
        ["Non-IP", ip_analysis["non_ip_packets"]],
    ]

    story.append(create_table(ip_rows, [240, 255]))

    # Section 12: DNS analysis

    heading("5. DNS Activity")

    body(f"Total DNS queries: {dns['total_queries']}")

    body(f"Unique domains: {dns['unique_domains']}")

    body(
        "DNS queries do not necessarily represent "
        "websites intentionally visited by the user."
    )

    domain_rows = [["Domain", "Queries"]]

    for domain, count in sorted(
        dns["domain_counts"].items(), key=lambda item: item[1], reverse=True
    )[:10]:

        domain_rows.append([domain, count])

    if len(domain_rows) > 1:

        story.append(create_table(domain_rows, [385, 110]))

    # Section 13: Security findings

    heading("6. Security Findings")

    body(f"Total alerts: {security['total_alerts']}")

    if packets["total_packets"] == 0:

        body("Insufficient capture data for " "security assessment.")

    elif not security["alerts"]:

        body("No configured detection thresholds " "were exceeded during this capture.")

    else:

        for alert in security["alerts"]:

            heading(alert["type"])

            body(f"Severity: {alert['severity']}")

            body(alert.get("description", ""))

            for key, value in alert.items():

                if key not in ("type", "severity", "description"):

                    label = key.replace("_", " ").title()

                    body(f"{label}: {value}")

    # Section 14: Recommendations

    heading("7. Security Recommendations")

    body(
        "Review generated alerts and their supporting "
        "evidence before drawing security conclusions."
    )

    body("Compare monitoring results against established " "network traffic baselines.")

    body("Maintain updated operating systems, " "applications and security controls.")

    # Section 15: Detection limitations

    heading("8. Detection Limitations")

    body("NetSentry AI uses experimental rule-based " "security detection thresholds.")

    body(
        "The absence of alerts does not guarantee " "the absence of malicious activity."
    )

    body(
        "Encrypted traffic, limited capture duration "
        "and incomplete network visibility may "
        "restrict detection capabilities."
    )

    body(
        "This document contains network information "
        "and should be handled confidentially."
    )

    # Section 16: Build PDF safely

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            dir=output_path.parent, suffix=".pdf", delete=False
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)

        document = SimpleDocTemplate(
            str(temporary_path),
            pagesize=A4,
            rightMargin=40,
            leftMargin=40,
            topMargin=40,
            bottomMargin=55,
            title="NetSentry AI Security Report",
            author="NetSentry AI",
        )

        document.build(
            story, onFirstPage=add_page_details, onLaterPages=add_page_details
        )

        os.replace(temporary_path, output_path)

    finally:

        if temporary_path is not None:

            temporary_path.unlink(missing_ok=True)

    return output_path


# Section 17: Independent testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - PDF Report Generator")

    print("=" * 50)

    try:

        report = load_report()

        output_path = reports_directory / "NetSentry_Security_Report.pdf"

        print("\nGenerating PDF report...")

        result = generate_pdf(report, output_path)

        print("\nPDF generated successfully:")

        print(result)

        print("File size:", result.stat().st_size, "bytes")

    except Exception as error:

        print("PDF Generation Error:", error)

        raise SystemExit(1)
