"""
Script tự động biên dịch Báo cáo Kỹ thuật Mạng (M1) sang tệp PDF chuẩn học
thuật. Phân hệ: scripts/generate_pdf.py (TV2 - Phú).

Tính năng:
- Trích xuất & kiểm chứng trực tiếp các gói tin DNS (UDP port 53) từ tệp
  `demo/capture_m1_wireshark.pcapng` (hỗ trợ chuẩn PCAPNG Npcap Loopback /
  Ethernet II, không cần cài thêm thư viện ngoài ngoài dnslib/reportlab).
- Đối chiếu 4 kịch bản bắt buộc (111.vn NT6, tiktok.com -> 0.0.0.0 / ::,
  www.google.com -> CNAME forcesafesearch.google.com,
  use-application-dns.net -> NXDOMAIN) cùng hcmus.edu.vn.
- Fallback font Helvetica/Courier an toàn trên môi trường không có Windows
  Fonts (Linux CI), ưu tiên Arial/Courier New Unicode trên Windows.
"""

from __future__ import annotations

import argparse
import os
import struct
from dataclasses import dataclass
from pathlib import Path

from dnslib import QTYPE, RCODE, DNSRecord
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

PCAPNG_BLOCK_EPB: int = 0x00000006
PCAPNG_BLOCK_IDB: int = 0x00000001
LINKTYPE_NULL: int = 0
LINKTYPE_ETHERNET: int = 1
REQUIRED_M1_DOMAINS: tuple[str, ...] = (
    "111.vn",
    "tiktok.com",
    "www.google.com",
    "use-application-dns.net",
)


@dataclass(frozen=True)
class CapturedDnsPacket:
    """Thông tin tóm tắt một gói DNS trích xuất từ tệp .pcapng."""

    frame_index: int
    raw_dns: bytes
    txid: int
    qr: int
    aa: int
    tc: int
    rcode: int
    qdcount: int
    ancount: int
    qname: str
    qtype: str
    answers: tuple[str, ...]


def _extract_udp_dns_payload(
    frame: bytes,
    link_type: int,
) -> bytes | None:
    """Bóc tách payload DNS UDP cổng 53 từ frame Null/Loopback hoặc Eth."""
    if link_type == LINKTYPE_NULL:
        if len(frame) < 4:
            return None
        family = int(struct.unpack("<I", frame[:4])[0])
        if family != 2:  # AF_INET (IPv4)
            return None
        ip_offset = 4
    elif link_type == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = int(struct.unpack("!H", frame[12:14])[0])
        if ethertype != 0x0800:  # IPv4
            return None
        ip_offset = 14
    else:
        return None

    if len(frame) < ip_offset + 20:
        return None
    ihl = (frame[ip_offset] & 0x0F) * 4
    proto = frame[ip_offset + 9]
    if proto != 17 or len(frame) < ip_offset + ihl + 8:
        return None
    udp_offset = ip_offset + ihl
    src_port, dst_port, udp_len = struct.unpack(
        "!HHH", frame[udp_offset:udp_offset + 6]
    )
    if 53 not in (src_port, dst_port) or udp_len < 8:
        return None
    dns_start = udp_offset + 8
    dns_end = min(len(frame), udp_offset + udp_len)
    return frame[dns_start:dns_end]


def parse_pcapng_dns_packets(
    pcapng_path: str | Path,
) -> list[CapturedDnsPacket]:
    """Đọc các gói tin DNS (UDP 53) từ tệp PCAPNG chuẩn."""
    path = Path(pcapng_path)
    if not path.is_file():
        return []
    raw = path.read_bytes()
    packets: list[CapturedDnsPacket] = []
    iface_linktypes: list[int] = []
    offset = 0
    frame_no = 0
    total = len(raw)

    while offset + 12 <= total:
        block_type, block_len = struct.unpack("<II", raw[offset:offset + 8])
        if block_len < 12 or offset + block_len > total:
            break
        body = raw[offset + 8:offset + block_len - 4]
        if block_type == PCAPNG_BLOCK_IDB and len(body) >= 2:
            link_type = int(struct.unpack("<H", body[:2])[0])
            iface_linktypes.append(link_type)
        elif block_type == PCAPNG_BLOCK_EPB and len(body) >= 20:
            frame_no += 1
            iface_id, _hi, _lo, cap_len, _orig_len = struct.unpack(
                "<IIIII", body[:20]
            )
            link_type = (
                iface_linktypes[iface_id]
                if iface_id < len(iface_linktypes)
                else LINKTYPE_NULL
            )
            frame_bytes = body[20:20 + cap_len]
            dns_bytes = _extract_udp_dns_payload(frame_bytes, link_type)
            if dns_bytes:
                try:
                    rec = DNSRecord.parse(dns_bytes)
                except Exception:  # noqa: BLE001
                    rec = None
                if rec is not None and rec.questions:
                    qname = str(rec.q.qname).rstrip(".").lower()
                    qtype = str(QTYPE.get(rec.q.qtype, str(rec.q.qtype)))
                    ans = tuple(
                        f"{QTYPE.get(rr.rtype, rr.rtype)} {rr.rdata} "
                        f"(TTL {rr.ttl}s)"
                        for rr in rec.rr
                    )
                    packets.append(
                        CapturedDnsPacket(
                            frame_index=frame_no,
                            raw_dns=dns_bytes,
                            txid=int(rec.header.id),
                            qr=int(rec.header.qr),
                            aa=int(rec.header.aa),
                            tc=int(rec.header.tc),
                            rcode=int(rec.header.rcode),
                            qdcount=len(rec.questions),
                            ancount=len(rec.rr),
                            qname=qname,
                            qtype=qtype,
                            answers=ans,
                        )
                    )
        offset += block_len
    return packets


def format_hex_dump(data: bytes, width: int = 16) -> str:
    """Định dạng chuỗi byte DNS thành Hex + ASCII dump kiểu Wireshark."""
    lines: list[str] = []
    for base in range(0, len(data), width):
        chunk = data[base:base + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base:04x}   {hex_part}   {ascii_part}")
    return "\n".join(lines)


def _register_fonts() -> tuple[str, str, str]:
    """Đăng ký font Unicode Windows nếu có, fallback font chuẩn ReportLab."""
    fonts_dir = r"C:\Windows\Fonts"
    candidates = (
        ("Arial", "arial.ttf"),
        ("Arial-Bold", "arialbd.ttf"),
        ("CourierNew", "cour.ttf"),
    )
    if all(
        os.path.isfile(os.path.join(fonts_dir, fn)) for _, fn in candidates
    ):
        for font_name, filename in candidates:
            pdfmetrics.registerFont(
                TTFont(font_name, os.path.join(fonts_dir, filename))
            )
        return "Arial", "Arial-Bold", "CourierNew"
    return "Helvetica", "Helvetica-Bold", "Courier"


def _find_response(
    packets: list[CapturedDnsPacket],
    domain: str,
) -> CapturedDnsPacket | None:
    """Tìm gói DNS Response đầu tiên ứng với tên miền mục tiêu."""
    target = domain.lower()
    for pkt in packets:
        if pkt.qr == 1 and pkt.qname == target:
            return pkt
    return None


def _summarize_column(
    pkt: CapturedDnsPacket | None,
    fallback: dict[str, str],
) -> dict[str, str]:
    """Tạo dữ liệu cột bảng đối chiếu từ gói pcapng thật hoặc đặc tả mẫu."""
    if pkt is None:
        return fallback
    rcode_name = RCODE.get(pkt.rcode, str(pkt.rcode))
    ans_text = "; ".join(pkt.answers) if pkt.answers else "-(ANCOUNT=0)"
    return {
        "txid": f"0x{pkt.txid:04x} (pcapng #{pkt.frame_index})",
        "qr": f"{pkt.qr} ({'Response' if pkt.qr else 'Query'})",
        "aa": f"{pkt.aa} ({'Local Proxy' if pkt.aa else 'Upstream'})",
        "rcode": f"{pkt.rcode} ({rcode_name})",
        "counts": f"{pkt.qdcount} / {pkt.ancount}",
        "question": f"{pkt.qname} ({pkt.qtype}, IN)",
        "answer": ans_text,
    }


def build_pdf(
    pdf_path: str,
    pcapng_path: str | Path | None = None,
) -> None:
    """Biên dịch Báo cáo Kỹ thuật Mạng (M1) chuẩn hóa ra tệp PDF."""
    font_reg, font_bold, font_mono = _register_fonts()

    default_pcap = (
        Path(__file__).resolve().parent.parent
        / "demo"
        / "capture_m1_wireshark.pcapng"
    )
    resolved_pcap = default_pcap if pcapng_path is None else Path(pcapng_path)
    packets = parse_pcapng_dns_packets(resolved_pcap)
    captured_responses = {
        dom: _find_response(packets, dom) for dom in REQUIRED_M1_DOMAINS
    }
    missing = [dom for dom, pkt in captured_responses.items() if pkt is None]

    out_parent = Path(pdf_path).resolve().parent
    out_parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
    )

    title_style = ParagraphStyle(
        "DocTitle",
        fontName=font_bold,
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#1A365D"),
        alignment=1,
        spaceAfter=8,
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        fontName=font_reg,
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#4A5568"),
        alignment=1,
        spaceAfter=14,
    )
    h1_style = ParagraphStyle(
        "Heading1Custom",
        fontName=font_bold,
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#2B6CB0"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        fontName=font_reg,
        fontSize=8.8,
        leading=12.8,
        textColor=colors.HexColor("#2D3748"),
        spaceAfter=6,
    )
    code_style = ParagraphStyle(
        "CodeCustom",
        fontName=font_mono,
        fontSize=7.2,
        leading=9.2,
        textColor=colors.HexColor("#1A202C"),
    )
    cell_style = ParagraphStyle(
        "TableCell",
        fontName=font_reg,
        fontSize=6.9,
        leading=8.8,
        textColor=colors.HexColor("#2D3748"),
    )
    hdr_style = ParagraphStyle(
        "TableHeader",
        fontName=font_bold,
        fontSize=6.9,
        leading=8.8,
        textColor=colors.white,
    )

    pcap_status = (
        f"Đã trích xuất {len(packets)} gói DNS UDP/53 từ "
        f"<code>{resolved_pcap.name}</code> (đủ 4/4 kịch bản M1)."
        if not missing
        else (
            f"Tệp <code>{resolved_pcap.name}</code> hiện có {len(packets)} "
            f"gói DNS; <b>còn thiếu capture thật</b> cho: "
            f"{', '.join(missing)}. Các cột thiếu hiển thị giá trị kỳ vọng "
            "theo đặc tả để đối chiếu sau khi bắt lại bằng Wireshark "
            "(Npcap Loopback)."
        )
    )

    col_111 = _summarize_column(
        captured_responses["111.vn"],
        {
            "txid": "Kỳ vọng (khớp Q)",
            "qr": "1 (Response)",
            "aa": "0 (Upstream)",
            "rcode": "0 (NOERROR)",
            "counts": "1 / >=1",
            "question": "111.vn (A, IN)",
            "answer": "Forward 8.8.8.8 (NT6)",
        },
    )
    col_tiktok = _summarize_column(
        captured_responses["tiktok.com"],
        {
            "txid": "Kỳ vọng (khớp Q)",
            "qr": "1 (Response)",
            "aa": "1 (Local Proxy)",
            "rcode": "0 (NOERROR)",
            "counts": "1 / 1",
            "question": "tiktok.com (A/AAAA)",
            "answer": "A 0.0.0.0 / AAAA :: (TTL 60s)",
        },
    )
    col_google = _summarize_column(
        captured_responses["www.google.com"],
        {
            "txid": "Kỳ vọng (khớp Q)",
            "qr": "1 (Response)",
            "aa": "1 (Local Proxy)",
            "rcode": "0 (NOERROR)",
            "counts": "1 / >=1",
            "question": "www.google.com (A, IN)",
            "answer": "CNAME forcesafesearch.google.com. (+ CNAME/A chain)",
        },
    )
    col_canary = _summarize_column(
        captured_responses["use-application-dns.net"],
        {
            "txid": "Kỳ vọng (khớp Q)",
            "qr": "1 (Response)",
            "aa": "1 (Local Proxy)",
            "rcode": "3 (NXDOMAIN)",
            "counts": "1 / 0",
            "question": "use-application-dns.net (A/AAAA)",
            "answer": "-(ANCOUNT=0, tắt DoH Firefox)",
        },
    )

    story = [
        Paragraph("BÁO CÁO KỸ THUẬT MẠNG CHUYÊN SÂU (M1)", title_style),
        Paragraph(
            "<b>Đồ án:</b> OPENGUARD KIDS (OGK) | "
            "<b>Môn học:</b> Mạng máy tính (CTT105)<br/>"
            "<b>Thành viên phụ trách:</b> TV2 (Phú) — Kỹ sư Mạng, "
            "DNS Proxy &amp; Phân tích Lưu lượng<br/>"
            "<b>Cập nhật chuẩn hóa:</b> 02/12/2026 | "
            "<b>Môi trường:</b> Windows 11 x64, Wireshark, Npcap Loopback",
            subtitle_style,
        ),
        Paragraph("M1.1. Mục tiêu và Môi trường Thực nghiệm", h1_style),
        Paragraph(
            "Phân tích cơ chế đánh chặn và xử lý gói tin DNS ở Tầng Ứng dụng "
            "(RFC 1035, UDP/53 kèm TCP fallback khi <code>TC=1</code>). "
            "Local DNS Proxy chạy tại <b>127.0.0.1:53</b> thực thi: "
            "(1) Whitelist khẩn cấp NT6 đúng 7 miền bất biến &amp; tự động "
            "miễn chặn tên miền/IP Cloud VPS (<code>OGK_SERVER_URL</code>); "
            "(2) Chặn DoH Canary (<code>NXDOMAIN</code>) &amp; DoH resolver; "
            "(3) DNS Sinkhole (<code>A -&gt; 0.0.0.0</code>, "
            "<code>AAAA -&gt; ::</code>); "
            "(4) SafeSearch CNAME Rewrite (<code>*.google.com -&gt; "
            "forcesafesearch.google.com</code>, giữ CNAME chain).",
            body_style,
        ),
        Paragraph(
            "M1.2. Kịch bản Thực nghiệm &amp; File Bằng chứng", h1_style
        ),
        Paragraph(
            "Tệp bằng chứng Wireshark: "
            "<b><code>demo/capture_m1_wireshark.pcapng</code></b> "
            "(Npcap Loopback Adapter <code>\\Device\\NPF_Loopback</code>, "
            "bộ lọc <code>udp.port == 53 || tcp.port == 53</code>).<br/>"
            f"<b>Trạng thái trích xuất:</b> {pcap_status}<br/>"
            "4 kịch bản bắt buộc: "
            "1) <b>111.vn</b> (NT6 Forward 8.8.8.8); "
            "2) <b>tiktok.com</b> (Sinkhole <code>0.0.0.0</code> / "
            "<code>::</code>); "
            "3) <b>www.google.com</b> (CNAME "
            "<code>forcesafesearch.google.com</code>); "
            "4) <b>use-application-dns.net</b> (DoH Canary "
            "<code>RCODE=3 NXDOMAIN</code>).",
            body_style,
        ),
        Paragraph(
            "M1.3. Đối chiếu Cấu trúc Gói tin DNS (RFC 1035)", h1_style
        ),
    ]

    cols = [col_111, col_tiktok, col_google, col_canary]
    rows = [
        [
            Paragraph("Trường RFC 1035", hdr_style),
            Paragraph("111.vn (NT6 Allow)", hdr_style),
            Paragraph("tiktok.com (Sinkhole)", hdr_style),
            Paragraph("www.google.com (SafeSearch)", hdr_style),
            Paragraph("use-application-dns.net", hdr_style),
        ],
        [
            Paragraph("<b>Transaction ID</b>", cell_style),
            *[Paragraph(c["txid"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>QR</b>", cell_style),
            *[Paragraph(c["qr"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>AA</b>", cell_style),
            *[Paragraph(c["aa"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>RCODE</b>", cell_style),
            *[Paragraph(c["rcode"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>QD / AN Count</b>", cell_style),
            *[Paragraph(c["counts"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>Question</b>", cell_style),
            *[Paragraph(c["question"], cell_style) for c in cols],
        ],
        [
            Paragraph("<b>Answer RDATA</b>", cell_style),
            *[Paragraph(c["answer"], cell_style) for c in cols],
        ],
    ]
    table = Table(rows, colWidths=[80, 115, 115, 120, 110])
    table.setStyle(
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
    story.append(table)
    story.append(Spacer(1, 10))
    story.append(
        Paragraph("M1.4. Hex Dump Trích xuất từ PCAPNG", h1_style)
    )

    sample_blocks: list[str] = []
    for pkt in packets[:4]:
        kind = "RESPONSE" if pkt.qr else "QUERY"
        sample_blocks.append(
            f"=== FRAME #{pkt.frame_index}: DNS {kind} "
            f"({pkt.qname}, {pkt.qtype}) - {len(pkt.raw_dns)} BYTES ===\n"
            f"{format_hex_dump(pkt.raw_dns)}\n"
            f"[ID=0x{pkt.txid:04x} | QR={pkt.qr} | AA={pkt.aa} | "
            f"TC={pkt.tc} | RCODE={pkt.rcode} | "
            f"QD={pkt.qdcount} | AN={pkt.ancount}]"
        )
    hex_text = (
        "\n\n".join(sample_blocks)
        if sample_blocks
        else (
            "Chưa có gói DNS UDP/53 hợp lệ trong tệp capture_m1_wireshark."
            "pcapng.\nHãy bắt lại gói tin thật bằng Wireshark (Npcap "
            "Loopback) rồi chạy lại: python scripts/generate_pdf.py"
        )
    )
    story.append(Preformatted(hex_text, code_style))
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "M1.5. Kiến trúc DNS Proxy, Bảo mật &amp; Đạo đức (NT2, NT6)",
            h1_style,
        )
    )
    story.append(
        Paragraph(
            "<b>1. Sinkhole 0.0.0.0 (IPv4) &amp; :: (IPv6):</b> Non-routable "
            "giúp hệ điều hành từ chối socket trong &lt; 1ms, không treo "
            "timeout như drop gói và không xung đột dịch vụ nội bộ như "
            "127.0.0.1.<br/>"
            "<b>2. Quyền miễn trừ tối thượng NT6 (đúng 7 miền):</b> "
            "<code>111.vn</code>, <code>tongdai111.vn</code>, "
            "<code>hoctructuyen.tongdai111.vn</code>, "
            "<code>bocongan.gov.vn</code>, <code>moh.gov.vn</code>, "
            "<code>khonggianmang.vn</code>, <code>unicef.org</code> luôn ở "
            "nhánh ưu tiên số 1, không thể bị xóa/chặn qua API "
            "<code>/api/v1/domains</code>.<br/>"
            "<b>3. Bảo vệ định dạng RFC 1035:</b> Từ chối "
            "<code>QDCOUNT != 1</code> và QNAME lỗi bằng "
            "<code>RCODE=FORMERR</code>; tự chuyển TCP fallback khi "
            "upstream đặt <code>TC=1</code>.<br/>"
            "<b>4. Tối thiểu hóa dữ liệu NT2:</b> Chỉ lưu FQDN thuần, tuyệt "
            "đối không thu thập URL path, query string hay từ khóa tìm kiếm.",
            body_style,
        )
    )
    doc.build(story)


def main(argv: list[str] | None = None) -> int:
    """Điểm nhập CLI xuất docs/BaoCaoKyThuatMang.pdf từ file pcapng."""
    parser = argparse.ArgumentParser(
        description="Xuất Báo cáo Kỹ thuật Mạng M1 (PDF) từ tệp PCAPNG."
    )
    repo_root = Path(__file__).resolve().parent.parent
    parser.add_argument(
        "--pcap",
        default=str(repo_root / "demo" / "capture_m1_wireshark.pcapng"),
        help="Đường dẫn tới tệp Wireshark .pcapng",
    )
    parser.add_argument(
        "--out",
        default=str(repo_root / "docs" / "BaoCaoKyThuatMang.pdf"),
        help="Đường dẫn tệp PDF đầu ra",
    )
    args = parser.parse_args(argv)
    build_pdf(args.out, pcapng_path=args.pcap)
    print(f"Xuat file PDF thanh cong tai: {os.path.basename(args.out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
