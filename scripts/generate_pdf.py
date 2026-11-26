"""
Script tự động biên dịch Báo cáo Kỹ thuật Mạng (M1) sang tệp PDF chuẩn học
thuật. Sử dụng ReportLab kết hợp font Arial và Courier New từ hệ thống Windows.
"""

import os

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def build_pdf(pdf_path: str) -> None:
    # 1. Đăng ký fonts Unicode
    fonts_dir = r"C:\Windows\Fonts"
    pdfmetrics.registerFont(
        TTFont("Arial", os.path.join(fonts_dir, "arial.ttf"))
    )
    pdfmetrics.registerFont(
        TTFont("Arial-Bold", os.path.join(fonts_dir, "arialbd.ttf"))
    )
    pdfmetrics.registerFont(
        TTFont("Courier", os.path.join(fonts_dir, "cour.ttf"))
    )
    pdfmetrics.registerFont(
        TTFont("Courier-Bold", os.path.join(fonts_dir, "courbd.ttf"))
    )

    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        leftMargin=40,
        rightMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    title_style = ParagraphStyle(
        "DocTitle",
        fontName="Arial-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#1A365D"),
        alignment=1,  # Center
        spaceAfter=8,
    )

    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        fontName="Arial",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#4A5568"),
        alignment=1,
        spaceAfter=15,
    )

    h1_style = ParagraphStyle(
        "Heading1_Custom",
        fontName="Arial-Bold",
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#2B6CB0"),
        spaceBefore=12,
        spaceAfter=6,
    )

    body_style = ParagraphStyle(
        "Body_Custom",
        fontName="Arial",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#2D3748"),
        spaceAfter=6,
    )

    code_style = ParagraphStyle(
        "Code_Custom",
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1A202C"),
    )

    table_cell_style = ParagraphStyle(
        "TableCell",
        fontName="Arial",
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#2D3748"),
    )

    table_header_style = ParagraphStyle(
        "TableHeader",
        fontName="Arial-Bold",
        fontSize=7,
        leading=9,
        textColor=colors.white,
    )

    story = []

    # Title & Metadata
    story.append(
        Paragraph("BÁO CÁO KỸ THUẬT MẠNG CHUYÊN SÂU (M1)", title_style)
    )
    story.append(
        Paragraph(
            "<b>Đồ án:</b> OPENGUARD KIDS (OGK) | "
            "<b>Môn học:</b> Mạng máy tính (CTT105)<br/>"
            "<b>Thành viên phụ trách:</b> TV2 (Phú) — Kỹ sư Mạng, "
            "DNS Proxy & Phân tích Lưu lượng<br/>"
            "<b>Mốc hoàn thành:</b> 23/11/2026 | "
            "<b>Môi trường:</b> Windows 11 x64, Wireshark, Npcap",
            subtitle_style,
        )
    )

    # M1.1
    story.append(
        Paragraph("M1.1. Mục tiêu và Môi trường Thực nghiệm", h1_style)
    )
    story.append(
        Paragraph(
            "Thực nghiệm nhằm phân tích sâu cơ chế đánh chặn và xử lý gói "
            "tin DNS ở Tầng Ứng dụng "
            "(Application Layer - RFC 1035 qua UDP cổng 53). Hệ thống "
            "OpenGuard Kids vận hành DNS Proxy "
            "nội bộ tại <b>127.0.0.1:53</b> để thực thi nguyên tắc NT6 "
            "(Whitelist cứu nạn khẩn cấp 111 bất biến), "
            "cưỡng chế Google SafeSearch (216.239.38.120), và kích hoạt "
            "DNS Sinkhole (0.0.0.0) ngắt kết nối web cấm.<br/>"
            "<b>Cấu hình mạng:</b> Npcap Loopback Adapter "
            "(<code>\\Device\\NPF_Loopback</code>), Upstream Resolver "
            "8.8.8.8:53.",
            body_style,
        )
    )

    # M1.2
    story.append(
        Paragraph("M1.2. Kịch bản Thực nghiệm & File Bằng chứng", h1_style)
    )
    story.append(
        Paragraph(
            "Toàn bộ gói tin kiểm thử được bắt trực tiếp và lưu trữ nguyên "
            "vẹn tại: "
            "<b><code>demo/capture_m1_wireshark.pcapng</code></b> "
            "(Bộ lọc: <code>udp.port == 53</code>).<br/>"
            "Năm kịch bản truy vấn chuẩn tắc qua tiện ích "
            "<code>nslookup</code> bao gồm: "
            "1) <b>111.vn / tongdai111.vn</b> (NT6 Forward 8.8.8.8); "
            "2) <b>tiktok.com</b> (F2 Sinkhole 0.0.0.0); "
            "3) <b>www.google.com</b> (F2 SafeSearch 216.239.38.120); "
            "4) <b>hcmus.edu.vn</b> (Giáo dục ALLOW Forward); "
            "5) <b>khong-ton-tai.openguard.invalid</b> "
            "(Phân tích mã lỗi RCODE=3 NXDOMAIN).",
            body_style,
        )
    )

    # M1.3
    story.append(
        Paragraph("M1.3. Phân tích Cấu trúc Gói tin DNS (RFC 1035)", h1_style)
    )
    story.append(
        Paragraph(
            "Bảng đối chiếu kỹ thuật chi tiết các trường của gói tin DNS "
            "Header (12 bytes), Question Section "
            "và Answer Section trích xuất từ Wireshark:",
            body_style,
        )
    )

    table_data = [
        [
            Paragraph("Trường kỹ thuật", table_header_style),
            Paragraph("Query (tiktok.com)", table_header_style),
            Paragraph("Response Chặn Sinkhole (tiktok)", table_header_style),
            Paragraph("Response SafeSearch (google)", table_header_style),
            Paragraph("Response Upstream (hcmus)", table_header_style),
            Paragraph("Response NXDOMAIN (invalid)", table_header_style),
        ],
        [
            Paragraph("<b>Transaction ID</b>", table_cell_style),
            Paragraph("0x6c33", table_cell_style),
            Paragraph("0x6c33 (Khớp 100%)", table_cell_style),
            Paragraph("0xc0c5 (Khớp 100%)", table_cell_style),
            Paragraph("0x9542 (Khớp 100%)", table_cell_style),
            Paragraph("0xd748 (Khớp 100%)", table_cell_style),
        ],
        [
            Paragraph("<b>QR (0=Q, 1=R)</b>", table_cell_style),
            Paragraph("0 (Query)", table_cell_style),
            Paragraph("1 (Response)", table_cell_style),
            Paragraph("1 (Response)", table_cell_style),
            Paragraph("1 (Response)", table_cell_style),
            Paragraph("1 (Response)", table_cell_style),
        ],
        [
            Paragraph("<b>AA (Authoritative)</b>", table_cell_style),
            Paragraph("0", table_cell_style),
            Paragraph("1 (Từ Proxy cục bộ)", table_cell_style),
            Paragraph("1 (Từ Proxy cục bộ)", table_cell_style),
            Paragraph("0 (Non-auth từ Upstream)", table_cell_style),
            Paragraph("0 (Non-auth từ Upstream)", table_cell_style),
        ],
        [
            Paragraph("<b>RCODE</b>", table_cell_style),
            Paragraph("0 (NOERROR)", table_cell_style),
            Paragraph("0 (NOERROR)", table_cell_style),
            Paragraph("0 (NOERROR)", table_cell_style),
            Paragraph("0 (NOERROR)", table_cell_style),
            Paragraph("<b>3 (NXDOMAIN)</b>", table_cell_style),
        ],
        [
            Paragraph("<b>QD / AN Count</b>", table_cell_style),
            Paragraph("1 / 0", table_cell_style),
            Paragraph("1 / 1", table_cell_style),
            Paragraph("1 / 1", table_cell_style),
            Paragraph("1 / 1", table_cell_style),
            Paragraph("1 / 0", table_cell_style),
        ],
        [
            Paragraph("<b>Question Section</b>", table_cell_style),
            Paragraph("tiktok.com (A, IN)", table_cell_style),
            Paragraph("tiktok.com (A, IN)", table_cell_style),
            Paragraph("www.google.com (A, IN)", table_cell_style),
            Paragraph("hcmus.edu.vn (A, IN)", table_cell_style),
            Paragraph("khong-ton-tai... (A, IN)", table_cell_style),
        ],
        [
            Paragraph("<b>Answer RDATA</b>", table_cell_style),
            Paragraph("-(ANCOUNT=0)", table_cell_style),
            Paragraph("<b>0.0.0.0</b> (TTL 60s)", table_cell_style),
            Paragraph("<b>216.239.38.120</b> (TTL 60s)", table_cell_style),
            Paragraph("<b>123.21.32.1</b> (TTL 600s)", table_cell_style),
            Paragraph("-(ANCOUNT=0, Name Error)", table_cell_style),
        ],
    ]

    col_widths = [82, 85, 93, 92, 90, 90]
    t = Table(table_data, colWidths=col_widths)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2B6CB0")),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [colors.white, colors.HexColor("#F7FAFC")],
                ),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 10))

    # M1.4
    story.append(
        Paragraph("M1.4. Trích xuất Hex Dump Đối chứng Nguyên bản", h1_style)
    )
    story.append(
        Paragraph(
            "Đoạn mã nhị phân trích xuất trực tiếp từ khung Hex Pane của "
            "Wireshark đối với cặp gói tin <code>tiktok.com</code>:",
            body_style,
        )
    )

    hex_dump_text = (
        "=== GÓI TIN 1: DNS STANDARD QUERY (tiktok.com) - 28 BYTES ===\n"
        "0000   6c 33 01 00 00 01 00 00 00 00 00 00 06 74 69 6b"
        "    l3...........tik\n"
        "0010   74 6f 6b 03 63 6f 6d 00 00 01 00 01"
        "                tok.com.....\n"
        "[Phân tích]: ID=0x6c33 | Flags=0x0100 (QR=0, RD=1) | QDCOUNT=1"
        " | QNAME='tiktok.com' | QTYPE=A(1)\n\n"
        "=== GÓI TIN 2: DNS RESPONSE SINKHOLE (tiktok.com -> 0.0.0.0)"
        " - 44 BYTES ===\n"
        "0000   6c 33 85 80 00 01 00 01 00 00 00 00 06 74 69 6b"
        "    l3...........tik\n"
        "0010   74 6f 6b 03 63 6f 6d 00 00 01 00 01 c0 0c 00 01"
        "    tok.com.........\n"
        "0020   00 01 00 00 00 3c 00 04 00 00 00 00"
        "                .....<......\n"
        "[Phân tích]: ID=0x6c33 | Flags=0x8580 (QR=1, AA=1, RCODE=0)"
        " | ANCOUNT=1\n"
        "             Con trỏ nén c0 0c (trỏ Offset 12) | TYPE=A(1)"
        " | TTL=0x3c(60s) | RDATA=00 00 00 00 (0.0.0.0)"
    )
    story.append(Preformatted(hex_dump_text, code_style))
    story.append(Spacer(1, 10))

    # M1.5
    story.append(
        Paragraph(
            "M1.5. Giải thích Kiến trúc DNS Proxy & Nguyên tắc Đạo đức "
            "(NT2, NT6)",
            h1_style,
        )
    )
    story.append(
        Paragraph(
            "<b>1. Tại sao trả về 0.0.0.0 thay vì 127.0.0.1 hay Drop gói "
            "tin?</b><br/>"
            "• Nếu Drop gói tin: Trình duyệt tưởng mạng chập chờn, chờ "
            "Timeout 2–5 giây rồi gửi lại, gây treo ứng dụng.<br/>"
            "• Nếu trả về 127.0.0.1: Trình duyệt gửi TCP SYN vào máy trẻ, "
            "gây xung đột cổng nếu trẻ mở web server nội bộ.<br/>"
            "• Trả về 0.0.0.0: Windows Network Stack nhận diện ngay là "
            "non-routable, hủy kết nối socket trong < 1ms.<br/><br/>"
            "<b>2. Quyền miễn trừ tối thượng NT6:</b><br/>"
            "Danh sách 7 tên miền khẩn cấp (111.vn, tongdai111.vn, "
            "hoctructuyen.tongdai111.vn, bocongan.gov.vn, moh.gov.vn, "
            "khonggianmang.vn, unicef.org) "
            "được đặt ở nhánh ưu tiên số 1, bảo đảm không bao giờ bị chặn "
            "dù phụ huynh có cấu hình nhầm danh sách đen.<br/><br/>"
            "<b>3. Tối thiểu hóa dữ liệu NT2:</b><br/>"
            "Hệ thống chỉ phân giải FQDN thuần, không lưu vết URL path "
            "hay từ khóa tìm kiếm, bảo vệ quyền riêng tư của trẻ.",
            body_style,
        )
    )

    doc.build(story)
    print(f"Xuat file PDF thanh cong tai: {os.path.basename(pdf_path)}")


if __name__ == "__main__":
    out_file = os.path.join(
        os.path.dirname(__file__), "..", "docs", "BaoCaoKyThuatMang.pdf"
    )
    build_pdf(out_file)
