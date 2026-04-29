from flask import Flask, render_template, request, jsonify, send_file
from scanner import scan_headers
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfbase import pdfmetrics
import tempfile
import os

app = Flask(__name__)


def register_pdf_font():
    possible_fonts = [
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    ]

    for font_path in possible_fonts:
        if os.path.exists(font_path):
            pdfmetrics.registerFont(TTFont("CustomFont", font_path))
            return "CustomFont"

    return "Helvetica"


@app.route("/", methods=["GET", "POST"])
def index():
    report = None

    if request.method == "POST":
        url = request.form.get("url")
        report = scan_headers(url)

    return render_template("index.html", report=report)


@app.route("/api/scan", methods=["GET"])
def api_scan():
    url = request.args.get("url")

    if not url:
        return jsonify({
            "error": {
                "tr": "URL parametresi eksik.",
                "en": "URL parameter is missing."
            }
        }), 400

    report = scan_headers(url)
    return jsonify(report)


@app.route("/download-pdf", methods=["GET"])
def download_pdf():
    url = request.args.get("url")

    if not url:
        return "URL parametresi eksik.", 400

    report = scan_headers(url)

    if "error" in report:
        return report["error"]["tr"], 400

    font_name = register_pdf_font()

    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    pdf_path = temp_file.name
    temp_file.close()

    doc = SimpleDocTemplate(pdf_path, pagesize=A4)
    styles = getSampleStyleSheet()

    title_style = styles["Title"]
    title_style.fontName = font_name

    normal_style = styles["Normal"]
    normal_style.fontName = font_name

    elements = []

    elements.append(Paragraph("HTTP Güvenlik Başlığı Tarama Raporu", title_style))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"<b>Taranan Adres:</b> {report['url']}", normal_style))
    elements.append(Paragraph(f"<b>Durum Kodu:</b> {report['status_code']}", normal_style))
    elements.append(Paragraph(f"<b>Güvenlik Puanı:</b> {report['score']}/100", normal_style))
    elements.append(Paragraph(f"<b>Genel Not:</b> {report['grade']}", normal_style))
    elements.append(Paragraph(f"<b>Genel Risk Seviyesi:</b> {report['risk_level']['tr']}", normal_style))
    elements.append(Spacer(1, 18))

    table_data = [
        ["Başlık", "Durum", "Risk", "Kalite", "Öneri"]
    ]

    for item in report["results"]:
        fix_text = item["fix"]["tr"] if item["fix"] else "Düzeltme gerekmiyor"

        table_data.append([
            item["header"],
            item["status"]["tr"],
            item["severity"]["tr"],
            item["quality"]["tr"],
            fix_text
        ])

    table = Table(table_data, colWidths=[120, 55, 55, 55, 210])

    table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), font_name),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
    ]))

    elements.append(table)

    doc.build(elements)

    return send_file(
        pdf_path,
        as_attachment=True,
        download_name="guvenlik_basligi_raporu.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    app.run(debug=True)