from flask import Flask, render_template, request, jsonify, send_file, after_this_request
from scanner import scan_headers
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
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

# Font tescil işlemini uygulama ayağa kalkarken 1 kez yapıyoruz.
FONT_NAME = register_pdf_font()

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

    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    pdf_path = temp_file.name
    temp_file.close()

    # Dosya indirme işlemi bittikten sonra sunucudan silme callback'i
    @after_this_request
    def remove_file(response):
        try:
            if os.path.exists(pdf_path):
                os.remove(pdf_path)
        except Exception:
            pass
        return response

    doc = SimpleDocTemplate(pdf_path, pagesize=A4, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
    styles = getSampleStyleSheet()

    title_style = styles["Title"]
    title_style.fontName = FONT_NAME

    normal_style = styles["Normal"]
    normal_style.fontName = FONT_NAME
    
    # Tablo hücreleri için özel küçük fontlu stil (Metin kaymalarını önlemek için)
    table_cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName=FONT_NAME,
        fontSize=8,
        leading=10
    )
    
    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName=FONT_NAME,
        fontSize=9,
        textColor=colors.white,
        leading=11
    )

    elements = []

    elements.append(Paragraph("HTTP Güvenlik Başlığı Tarama Raporu", title_style))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"<b>Taranan Adres:</b> {report['url']}", normal_style))
    elements.append(Paragraph(f"<b>Durum Kodu:</b> {report['status_code']}", normal_style))
    elements.append(Paragraph(f"<b>Güvenlik Puanı:</b> {report['score']}/100", normal_style))
    elements.append(Paragraph(f"<b>Genel Not:</b> {report['grade']}", normal_style))
    elements.append(Paragraph(f"<b>Genel Risk Seviyesi:</b> {report['risk_level']['tr']}", normal_style))
    
    # SSL Bilgilerini PDF raporuna ekliyoruz
    ssl_status = report['ssl']['status']['tr']
    ssl_days = report['ssl']['remaining_days']
    elements.append(Paragraph(f"<b>SSL Sertifikası:</b> {ssl_status} (Kalan Gün: {ssl_days})", normal_style))
    
    elements.append(Spacer(1, 18))

    # Tablo başlıkları (Metin kaymasını önlemek için Paragraph yapıldı)
    table_data = [[
        Paragraph("<b>Başlık</b>", table_header_style),
        Paragraph("<b>Durum</b>", table_header_style),
        Paragraph("<b>Risk</b>", table_header_style),
        Paragraph("<b>Kalite</b>", table_header_style),
        Paragraph("<b>Öneri</b>", table_header_style)
    ]]

    # Satır verileri ekleniyor (Hepsi Paragraph nesnesi yapıldı, böylece taşma yapmazlar)
    for item in report["results"]:
        fix_text = item["fix"]["tr"] if item["fix"] else "Düzeltme gerekmiyor"
        table_data.append([
            Paragraph(item["header"], table_cell_style),
            Paragraph(item["status"]["tr"], table_cell_style),
            Paragraph(item["severity"]["tr"], table_cell_style),
            Paragraph(item["quality"]["tr"], table_cell_style),
            Paragraph(fix_text, table_cell_style)
        ])

    # A4 genişliği hesaba katılarak sütun genişlikleri optimize edildi (Toplam ~535pt)
    table = Table(table_data, colWidths=[120, 50, 50, 55, 260])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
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
