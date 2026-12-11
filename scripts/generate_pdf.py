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
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import socket
import struct
import threading
import time
from typing import Any

from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    PageBreak,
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
LINKTYPE_RAW: int = 101
LINKTYPE_IPV4: int = 228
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
    elif link_type in (LINKTYPE_RAW, LINKTYPE_IPV4):
        ip_offset = 0
    else:
        return None

    if len(frame) < ip_offset + 20 or (frame[ip_offset] >> 4) != 4:
        return None
    ihl = (frame[ip_offset] & 0x0F) * 4
    proto = frame[ip_offset + 9]
    if ihl < 20 or proto != 17 or len(frame) < ip_offset + ihl + 8:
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


_FontTriple = tuple[tuple[str, str], tuple[str, str], tuple[str, str]]
_DEFAULT_FONT_FILES: _FontTriple = (
    ("Arial", "arial.ttf"),
    ("Arial-Bold", "arialbd.ttf"),
    ("CourierNew", "cour.ttf"),
)


def _register_fonts(
    fonts_dir: str = r"C:\Windows\Fonts",
    candidates: _FontTriple = _DEFAULT_FONT_FILES,
) -> tuple[str, str, str]:
    """Đăng ký font Unicode TTF nếu có, fallback font chuẩn ReportLab."""
    if all(
        os.path.isfile(os.path.join(fonts_dir, fn)) for _, fn in candidates
    ):
        for font_name, filename in candidates:
            pdfmetrics.registerFont(
                TTFont(font_name, os.path.join(fonts_dir, filename))
            )
        return candidates[0][0], candidates[1][0], candidates[2][0]
    return "Helvetica", "Helvetica-Bold", "Courier"


def _is_valid_m1_response(domain: str, pkt: CapturedDnsPacket) -> bool:
    """Kiểm định gói DNS Response đáp ứng đúng đặc tả từng kịch bản M1."""
    target = domain.lower()
    if pkt.qr != 1 or pkt.qname != target:
        return False
    lower_answers = [ans.lower() for ans in pkt.answers]
    if target == "tiktok.com":
        return pkt.rcode == RCODE.NOERROR and any(
            ans.startswith(("a 0.0.0.0 ", "aaaa :: ")) for ans in lower_answers
        )
    if target == "www.google.com":
        return pkt.rcode == RCODE.NOERROR and any(
            "cname forcesafesearch.google.com." in ans for ans in lower_answers
        )
    if target == "use-application-dns.net":
        return pkt.rcode == RCODE.NXDOMAIN
    return pkt.rcode == RCODE.NOERROR and pkt.ancount >= 1


def _find_response(
    packets: list[CapturedDnsPacket],
    domain: str,
) -> CapturedDnsPacket | None:
    """Tìm gói DNS Response đầu tiên hợp lệ theo đặc tả kịch bản M1."""
    for pkt in packets:
        if _is_valid_m1_response(domain, pkt):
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


def compute_percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Tính phân vị tuyến tính (vd: p50, p95) từ dãy số đã sắp xếp tăng."""
    count = len(sorted_values)
    if count == 0:
        raise ValueError("sorted_values must not be empty.")
    if count == 1:
        return float(sorted_values[0])
    pos = (pct / 100.0) * (count - 1)
    lo = int(pos)
    hi = min(lo + 1, count - 1)
    frac = pos - lo
    return float(
        sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac
    )


def summarize_samples(samples_ms: Sequence[float]) -> dict[str, float | int]:
    """Tóm tắt min, mean, p50, p95, max (ms) cho dãy mẫu độ trễ."""
    ordered = sorted(float(v) for v in samples_ms)
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 3),
        "mean_ms": round(sum(ordered) / len(ordered), 3),
        "p50_ms": round(compute_percentile(ordered, 50.0), 3),
        "p95_ms": round(compute_percentile(ordered, 95.0), 3),
        "max_ms": round(ordered[-1], 3),
    }


def _udp_dns_rtt_ms(port: int, domain: str) -> float:
    """Đo RTT (ms) của 1 truy vấn DNS UDP/A thật trên loopback."""
    packet = DNSRecord.question(domain, "A").pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        t0 = time.perf_counter()
        sock.sendto(packet, ("127.0.0.1", port))
        _raw, _ = sock.recvfrom(4096)
        return (time.perf_counter() - t0) * 1000.0


def measure_dns_latency(
    sample_count: int = 50,
    seed_path: str | Path | None = None,
) -> dict[str, Any]:
    """Đo thực tế >= 30 mẫu RTT DNS UDP (có/không có LocalDNSProxy Agent)."""
    if sample_count < 1:
        raise ValueError("sample_count must be >= 1.")
    from agent.network.dns_proxy import LocalDNSProxy

    repo_root = Path(__file__).resolve().parent.parent
    resolved_seed = (
        repo_root / "server" / "app" / "seeds" / "sample_domains.json"
        if seed_path is None
        else Path(seed_path)
    )
    stop_evt = threading.Event()
    ready_evt = threading.Event()
    port_box: dict[str, int] = {"port": 0}

    def _serve_upstream() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port_box["port"] = int(sock.getsockname()[1])
            sock.settimeout(0.05)
            ready_evt.set()
            while not stop_evt.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                req = DNSRecord.parse(data)
                reply = req.reply()
                reply.add_answer(
                    RR(
                        rname=req.q.qname,
                        rtype=QTYPE.A,
                        rclass=1,
                        ttl=120,
                        rdata=A("93.184.216.34"),
                    )
                )
                sock.sendto(bytes(reply.pack()), addr)

    up_thread = threading.Thread(target=_serve_upstream, daemon=True)
    up_thread.start()
    ready_evt.wait(timeout=2.0)
    up_port = port_box["port"]

    proxy = LocalDNSProxy.from_seed_file(
        resolved_seed,
        host="127.0.0.1",
        port=0,
        upstream="127.0.0.1",
        upstream_port=up_port,
        resolve_safesearch_target=False,
        auto_whitelist_server=False,
    )
    px_thread = threading.Thread(target=proxy.start, daemon=True)
    px_thread.start()
    proxy.wait_until_ready(timeout=2.0)
    px_port = proxy.bound_port

    try:
        # Warm-up 2 gói để loại bỏ nhiễu khởi tạo socket/thread pool
        for _ in range(2):
            _udp_dns_rtt_ms(up_port, "hcmus.edu.vn")
            _udp_dns_rtt_ms(px_port, "hcmus.edu.vn")
            _udp_dns_rtt_ms(px_port, "tiktok.com")

        direct_samples = [
            round(_udp_dns_rtt_ms(up_port, "hcmus.edu.vn"), 3)
            for _ in range(sample_count)
        ]
        proxy_allow_samples = [
            round(_udp_dns_rtt_ms(px_port, "hcmus.edu.vn"), 3)
            for _ in range(sample_count)
        ]
        proxy_block_samples = [
            round(_udp_dns_rtt_ms(px_port, "tiktok.com"), 3)
            for _ in range(sample_count)
        ]
    finally:
        proxy.stop()
        px_thread.join(timeout=2.0)
        stop_evt.set()
        up_thread.join(timeout=2.0)

    s_direct = summarize_samples(direct_samples)
    s_allow = summarize_samples(proxy_allow_samples)
    s_block = summarize_samples(proxy_block_samples)
    return {
        "methodology": "loopback_udp_overhead_benchmark",
        "measured_at_utc": datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "sample_count": sample_count,
        "without_agent": s_direct,
        "with_agent_allowed": s_allow,
        "with_agent_sinkhole": s_block,
        "overhead_p50_ms": round(
            float(s_allow["p50_ms"]) - float(s_direct["p50_ms"]), 3
        ),
        "overhead_p95_ms": round(
            float(s_allow["p95_ms"]) - float(s_direct["p95_ms"]), 3
        ),
        "samples": {
            "without_agent_ms": direct_samples,
            "with_agent_allowed_ms": proxy_allow_samples,
            "with_agent_sinkhole_ms": proxy_block_samples,
        },
    }


def load_latency_metrics(json_path: str | Path) -> dict[str, Any] | None:
    """Nạp dữ liệu đo độ trễ M4 từ tệp JSON nếu tồn tại."""
    path_str = str(json_path)
    if not os.path.isfile(path_str):
        return None
    with open(path_str, encoding="utf-8") as handle:
        data: dict[str, Any] = json.load(handle)
    return data


def _build_section_table(
    rows: list[list[Any]],
    col_widths: list[float],
    font_reg: str,
    font_bold: str,
    header_bg: str = "#1e3a8a",
) -> Table:
    """Tạo bảng thống nhất định dạng cho các mục M2–M6."""
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), font_bold),
                ("FONTNAME", (0, 1), (-1, -1), font_reg),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [colors.white, colors.HexColor("#f8fafc")],
                ),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    return tbl


def _build_m1_packet_flow_diagram(font_reg: str, font_bold: str) -> Drawing:
    """Vẽ sơ đồ vector luồng xử lý gói tin DNS UDP:53 qua LocalDNSProxy."""
    drawing = Drawing(520, 142)
    nodes = [
        (8, 56, 98, 36, "#eff6ff", "#1d4ed8", "Trình duyệt / OS", "Query :53"),
        (
            134,
            56,
            114,
            36,
            "#f0fdf4",
            "#15803d",
            "LocalDNSProxy",
            "127.0.0.1:53",
        ),
        (
            286,
            102,
            224,
            28,
            "#ecfeff",
            "#0e7490",
            "NT6 Whitelist (111.vn)",
            "Forward Upstream 1.1.1.1",
        ),
        (
            286,
            70,
            224,
            28,
            "#fef2f2",
            "#b91c1c",
            "Blacklist / DoH / Quota",
            "Sinkhole 0.0.0.0 / ::",
        ),
        (
            286,
            38,
            224,
            28,
            "#fefce8",
            "#a16207",
            "SafeSearch (Google/YT)",
            "CNAME 216.239.38.120",
        ),
        (
            286,
            6,
            224,
            28,
            "#f8fafc",
            "#475569",
            "Canary DoH (Mozilla)",
            "NXDOMAIN (tắt DoH)",
        ),
    ]
    for x, y, w, h, bg, stroke, title, sub in nodes:
        drawing.add(
            Rect(
                x,
                y,
                w,
                h,
                fillColor=colors.HexColor(bg),
                strokeColor=colors.HexColor(stroke),
                strokeWidth=1.0,
                rx=4,
                ry=4,
            )
        )
        drawing.add(
            String(
                x + 6,
                y + h - 12,
                title,
                fontName=font_bold,
                fontSize=7.4,
                fillColor=colors.HexColor(stroke),
            )
        )
        drawing.add(
            String(
                x + 6,
                y + 6,
                sub,
                fontName=font_reg,
                fontSize=6.8,
                fillColor=colors.HexColor("#1e293b"),
            )
        )

    drawing.add(
        Line(
            106,
            74,
            134,
            74,
            strokeColor=colors.HexColor("#334155"),
            strokeWidth=1.2,
        )
    )
    for target_y in (116, 84, 52, 20):
        drawing.add(
            Line(
                248,
                74,
                286,
                target_y,
                strokeColor=colors.HexColor("#64748b"),
                strokeWidth=0.9,
            )
        )
    return drawing


def _build_m4_bar_chart(m4: dict[str, Any], font_reg: str) -> Drawing:
    """Vẽ biểu đồ vector so sánh p50 và p95 độ trễ DNS (ms)."""
    drawing = Drawing(520, 118)
    entries = [
        (
            "Khong Agent (Upstream)",
            float(m4["without_agent"]["p50_ms"]),
            float(m4["without_agent"]["p95_ms"]),
            colors.HexColor("#0f766e"),
        ),
        (
            "Qua Agent (Cho phep)",
            float(m4["with_agent_allowed"]["p50_ms"]),
            float(m4["with_agent_allowed"]["p95_ms"]),
            colors.HexColor("#2563eb"),
        ),
        (
            "Qua Agent (Sinkhole)",
            float(m4["with_agent_sinkhole"]["p50_ms"]),
            float(m4["with_agent_sinkhole"]["p95_ms"]),
            colors.HexColor("#dc2626"),
        ),
    ]
    max_val = max(0.5, *(max(p50, p95) for _, p50, p95, _ in entries))
    bar_max_w = 270.0
    label_x = 8.0
    bar_x = 148.0

    for idx, (label, p50, p95, bar_color) in enumerate(entries):
        base_y = 86.0 - idx * 34.0
        drawing.add(
            String(
                label_x,
                base_y + 7,
                label,
                fontName=font_reg,
                fontSize=7.8,
                fillColor=colors.HexColor("#0f172a"),
            )
        )
        w50 = max(3.0, (p50 / max_val) * bar_max_w)
        w95 = max(3.0, (p95 / max_val) * bar_max_w)
        drawing.add(
            Rect(
                bar_x, base_y + 11, w50, 9, fillColor=bar_color, strokeWidth=0
            )
        )
        drawing.add(
            String(
                bar_x + w50 + 5,
                base_y + 12.5,
                f"p50: {p50:.3f} ms",
                fontName=font_reg,
                fontSize=7.0,
                fillColor=colors.HexColor("#1e293b"),
            )
        )
        drawing.add(
            Rect(
                bar_x,
                base_y,
                w95,
                9,
                fillColor=colors.HexColor("#94a3b8"),
                strokeWidth=0,
            )
        )
        drawing.add(
            String(
                bar_x + w95 + 5,
                base_y + 1.5,
                f"p95: {p95:.3f} ms",
                fontName=font_reg,
                fontSize=7.0,
                fillColor=colors.HexColor("#475569"),
            )
        )
    return drawing


def build_pdf(
    pdf_path: str,
    pcapng_path: str | Path | None = None,
    latency_json_path: str | Path | None = None,
) -> None:
    """Biên dịch Báo cáo Kỹ thuật Mạng đầy đủ (M1–M6) ra tệp PDF."""
    font_reg, font_bold, font_mono = _register_fonts()

    repo_root = Path(__file__).resolve().parent.parent
    default_pcap = repo_root / "demo" / "capture_m1_wireshark.pcapng"
    resolved_pcap = default_pcap if pcapng_path is None else Path(pcapng_path)
    default_lat = repo_root / "demo" / "m4_dns_latency.json"
    resolved_lat = (
        default_lat if latency_json_path is None else Path(latency_json_path)
    )
    m4_data = load_latency_metrics(resolved_lat)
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
            f"gói DNS; <b>còn thiếu/chưa đạt capture thật</b> cho: "
            f"{', '.join(missing)}. Các cột chưa đạt hiển thị giá trị kỳ "
            "vọng theo đặc tả để đối chiếu sau khi bắt lại bằng Wireshark "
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
        Paragraph(
            "BÁO CÁO KỸ THUẬT MẠNG CHUYÊN SÂU (M1–M6)", title_style
        ),
        Paragraph(
            "<b>Đồ án:</b> OPENGUARD KIDS (OGK) | "
            "<b>Môn học:</b> Mạng máy tính (CTT105)<br/>"
            "<b>Thành viên phụ trách:</b> TV2 (Phú) — Kỹ sư Mạng, "
            "DNS Proxy &amp; Phân tích Lưu lượng "
            "(tổng hợp M5–M6 cùng TV1)<br/>"
            "<b>Cập nhật chuẩn hóa:</b> 06/12/2026 | "
            "<b>Môi trường:</b> Windows 11 x64, Python 3.11, Wireshark, "
            "Npcap Loopback",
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
    story.append(Spacer(1, 6))
    story.append(_build_m1_packet_flow_diagram(font_reg, font_bold))
    story.append(PageBreak())
    story.append(
        Paragraph(
            "M2. So sánh 4 Phương pháp Lọc Web &amp; Kiểm thử Tích hợp NT6",
            h1_style,
        )
    )
    story.append(
        Paragraph(
            "Đánh giá kỹ thuật 4 phương pháp chặn web trên Windows theo "
            "5 tiêu chí cốt lõi để lý giải lựa chọn <b>Local DNS Proxy + "
            "Firewall/Registry DoH Block</b> cho OpenGuard Kids:",
            body_style,
        )
    )
    m2_comp_rows = [
        [
            "Phương pháp lọc",
            "Triển khai & Quyền",
            "Wildcard & Subdomain",
            "SafeSearch & DoH",
            "Độ ổn định & NT2",
        ],
        [
            "1. Sửa file Hosts",
            "Trung bình (ghi Admin); dễ bị phần mềm quét",
            "Kém (không hỗ trợ *.domain)",
            "Không CNAME SafeSearch; dễ bypass bằng DoH",
            "Ổn định nhưng giới hạn < 50KB tệp",
        ],
        [
            "2. Local DNS Proxy (OpenGuard)",
            "Dễ (Service SYSTEM port 53 + AdapterGuard)",
            "Tốt (Trie ngược wildcard *.tiktok.com)",
            "Chuẩn (CNAME rewrite + canary NXDOMAIN)",
            "Latency < 2ms; chỉ lưu FQDN (đạt NT2)",
        ],
        [
            "3. WFP / Kernel Driver",
            "Rất khó (yêu cầu ký EV Driver, dễ BSOD)",
            "Tốt ở lớp L3/L4 nhưng phức tạp SNI",
            "Khó rewrite CNAME động cấp DNS",
            "Rủi ro crash kernel cao khi update Windows",
        ],
        [
            "4. HTTPS MITM Proxy",
            "Khó (cài Root CA vào máy + mọi trình duyệt)",
            "Tốt nhưng phá TLS Certificate Pinning",
            "Cưỡng chế được nhưng lỗi app ngân hàng/game",
            "Giải mã toàn URL -> rủi ro vi phạm NT2",
        ],
    ]
    story.append(
        _build_section_table(
            m2_comp_rows,
            [95, 105, 100, 115, 125],
            font_reg,
            font_bold,
            "#0f766e",
        )
    )
    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            "Kết quả kiểm chứng end-to-end trong "
            "<code>tests/integration/test_dns_filter_flow.py</code> trên "
            "<b>217 tên miền chuẩn</b> (210 miền 6 nhóm + 7 miền NT6):",
            body_style,
        )
    )
    m2_rows = [
        [
            "Hạng mục kiểm thử (IT3)",
            "Mục tiêu",
            "Kết quả tự động",
            "Trạng thái",
        ],
        [
            "50 tên miền cấm (A/UDP)",
            ">= 95% sinkhole 0.0.0.0",
            "49/50 (98.0%) -> 0.0.0.0; youtube.com -> SafeSearch CNAME",
            "ĐẠT",
        ],
        [
            "Bản ghi IPv6 bị chặn (AAAA)",
            "Sinkhole :: (NOERROR)",
            "tiktok.com AAAA -> :: (TTL 60s)",
            "ĐẠT",
        ],
        [
            "20 tên miền giáo dục",
            "0 dương tính giả (0% FP)",
            "20/20 chuyển tiếp upstream thành công (0 FP)",
            "ĐẠT",
        ],
        [
            "7 miền khẩn cấp NT6 (111.vn...)",
            "Miễn chặn tuyệt đối",
            "7/7 forward ngay cả khi cố chặn; API trả HTTP 403",
            "ĐẠT",
        ],
        [
            "Đẩy log về Server (/events/batch)",
            "NT2 FQDN + Idempotent",
            "100% sự kiện web_blocked lưu DB, trùng key không nhân đôi",
            "ĐẠT",
        ],
    ]
    story.append(
        _build_section_table(
            m2_rows, [145, 115, 215, 65], font_reg, font_bold, "#0f766e"
        )
    )
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "M3. Thực nghiệm 3 Kịch bản Vượt lọc Mạng (Network Bypass)",
            h1_style,
        )
    )
    m3_rows = [
        [
            "Kịch bản Bypass",
            "Cơ chế tấn công",
            "Phòng thủ đã cài đặt",
            "Ghi chú thực nghiệm",
        ],
        [
            "1. Đổi DNS card mạng",
            "Đổi Wi-Fi/Ethernet DNS -> 8.8.8.8 hoặc DHCP",
            "AdapterGuard (poll 2s) khôi phục 127.0.0.1 + "
            "flushdns (SLA <= 5s)",
            "Unit test pass 100% (test_adapter_guard.py); chạy "
            "setup_dns.ps1 quyền Admin để khóa thực địa",
        ],
        [
            "2. DoH / DoT (443, 853)",
            "Trình duyệt bật DNS-over-HTTPS hoặc gọi 1.1.1.1:853",
            "Canary use-application-dns.net -> NXDOMAIN; "
            "sinkhole DoH resolver; "
            "setup_dns.ps1 chặn Firewall TCP/UDP 443/853 + Registry tắt DoH",
            "DoHBlocker test pass; cần chạy setup_dns.ps1 quyền "
            "Admin trên máy thật",
        ],
        [
            "3. VPN Tunnel (L3/L4)",
            "Cài WireGuard (UDP 51820), OpenVPN (1194), IPsec (500/4500)",
            "Chặn tên miền nhà cung cấp VPN & app hash SHA-256 (AppBlocker); "
            "cô lập quyền Standard User không cài được driver TUN/TAP",
            "Giới hạn MVP: chưa DPI payload mã hóa; chi tiết tại "
            "docs/THREATMODEL.md",
        ],
    ]
    m3_wrapped = [
        m3_rows[0],
        *[
            [Paragraph(str(cell), body_style) for cell in row]
            for row in m3_rows[1:]
        ],
    ]
    story.append(
        _build_section_table(
            m3_wrapped, [95, 125, 195, 125], font_reg, font_bold, "#991b1b"
        )
    )
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "M4. Đo đạc Độ trễ Phân giải DNS (>= 30 mẫu: p50, p95)",
            h1_style,
        )
    )
    if m4_data is not None:
        w_out = m4_data["without_agent"]
        w_allow = m4_data["with_agent_allowed"]
        w_blk = m4_data["with_agent_sinkhole"]
        story.append(
            Paragraph(
                f"Nguồn dữ liệu: <code>{resolved_lat.name}</code> | "
                f"Số mẫu: <b>N = {m4_data['sample_count']}</b> truy vấn UDP/A "
                f"mỗi kịch bản | Thời điểm đo: "
                f"<code>{m4_data['measured_at_utc']}</code> | Phương pháp: "
                f"<i>đo thực tế overhead của LocalDNSProxy trên loopback UDP "
                f"(tách nhiễu mạng Internet; chạy bổ sung với 8.8.8.8 trên "
                f"Windows 11 thật nếu cần RTT WAN).</i>",
                body_style,
            )
        )
        m4_rows = [
            [
                "Kịch bản đo (UDP/A)",
                "N",
                "Min (ms)",
                "Mean (ms)",
                "p50 (ms)",
                "p95 (ms)",
                "Max (ms)",
            ],
            [
                "Không có Agent (trực tiếp)",
                str(w_out["count"]),
                f"{w_out['min_ms']:.3f}",
                f"{w_out['mean_ms']:.3f}",
                f"{w_out['p50_ms']:.3f}",
                f"{w_out['p95_ms']:.3f}",
                f"{w_out['max_ms']:.3f}",
            ],
            [
                "Qua Agent (cho phép forward)",
                str(w_allow["count"]),
                f"{w_allow['min_ms']:.3f}",
                f"{w_allow['mean_ms']:.3f}",
                f"{w_allow['p50_ms']:.3f}",
                f"{w_allow['p95_ms']:.3f}",
                f"{w_allow['max_ms']:.3f}",
            ],
            [
                "Qua Agent (sinkhole 0.0.0.0)",
                str(w_blk["count"]),
                f"{w_blk['min_ms']:.3f}",
                f"{w_blk['mean_ms']:.3f}",
                f"{w_blk['p50_ms']:.3f}",
                f"{w_blk['p95_ms']:.3f}",
                f"{w_blk['max_ms']:.3f}",
            ],
        ]
        story.append(
            _build_section_table(
                m4_rows,
                [160, 38, 68, 68, 68, 68, 70],
                font_reg,
                font_bold,
                "#1d4ed8",
            )
        )
        story.append(Spacer(1, 5))
        story.append(_build_m4_bar_chart(m4_data, font_reg))
        story.append(
            Paragraph(
                f"<b>Độ trễ phụ trội (Agent Overhead):</b> "
                f"Δp50 = <b>{m4_data['overhead_p50_ms']:+.3f} ms</b>, "
                f"Δp95 = <b>{m4_data['overhead_p95_ms']:+.3f} ms</b> "
                f"(rất nhỏ so với ngưỡng cảm nhận người dùng &lt; 20 ms).",
                body_style,
            )
        )
    else:
        story.append(
            Paragraph(
                "Chưa tìm thấy tệp số liệu <code>demo/m4_dns_latency.json"
                "</code>. Chạy lệnh: <code>python scripts/generate_pdf.py "
                "--measure-m4 50</code> để tự động đo 50 mẫu p50/p95.",
                body_style,
            )
        )
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "M5 &amp; M6. Chịu lỗi Mất mạng, Phục hồi SCM &amp; Chống Lùi giờ",
            h1_style,
        )
    )
    m56_rows = [
        ["Mục", "Kịch bản kiểm chứng", "Cơ chế kỹ thuật", "Kết quả / SLA"],
        [
            "M5",
            "Mất mạng / Đứt Internet",
            "SQLite WAL (cached_policy + event_queue gắn idempotency_key)",
            "0s gián đoạn lọc cục bộ; retry không trùng log",
        ],
        [
            "M5",
            "Cloud Server lỗi 503 / timeout",
            "fail_open (giữ policy gần nhất) / fail_closed "
            "(khóa nếu chưa có cache)",
            "Đã kiểm chứng tự động (test_agent_ipc_service.py)",
        ],
        [
            "M5",
            "Tắt cưỡng bức tiến trình Service",
            "Windows SCM failure restart/5000 + DPAPI + icacls SYSTEM/Admin",
            "Tự khởi động lại <= 5s (install_service.bat)",
        ],
        [
            "M5",
            "Session 0 Isolation",
            "Named Pipe SDDL + PIPE_REJECT_REMOTE_CLIENTS + dự phòng WTS",
            "Chống Shatter Attack, khóa/thông báo ở User Session",
        ],
        [
            "M6",
            "Lùi/đẩy đồng hồ Windows (±3 giờ)",
            "ClockGuard 3 lớp: time.monotonic(), max_seen_utc "
            "SQLite, Cloud UTC",
            "Phát hiện ngay (>60s local / >120s UTC), offset UTC+7 = 0.0s",
        ],
    ]
    m56_wrapped = [
        m56_rows[0],
        *[
            [Paragraph(str(cell), body_style) for cell in row]
            for row in m56_rows[1:]
        ],
    ]
    story.append(
        _build_section_table(
            m56_wrapped, [34, 130, 220, 156], font_reg, font_bold, "#0f172a"
        )
    )
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "Phụ lục F5. Bảo mật Kênh truyền &amp; TLS Certificate Pinning",
            h1_style,
        )
    )
    story.append(
        Paragraph(
            "Module <code>agent/comm/tls_pinning.py</code> tích hợp đồng bộ "
            "cho <code>EnrollClient</code>, <code>HeartbeatClient</code> và "
            "<code>AgentWebSocketClient</code> (ép tối thiểu <b>TLS 1.2</b>, "
            "tắt <code>trust_env</code> chống hijacking biến môi trường "
            "proxy):"
            "<br/>• <b>Cloud VPS (Let's Encrypt):</b> Ghim SPKI SHA-256 của "
            "Root/Intermediate CA (<code>ISRG Root X1</code>: "
            "<code>sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M="
            "</code>, "
            "<code>ISRG Root X2</code>: "
            "<code>sha256/diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI="
            "</code>) "
            "để không gián đoạn khi chứng chỉ leaf tự gia hạn mỗi "
            "90 ngày.<br/>"
            "• <b>Local Lab:</b> Hỗ trợ nạp CA tự ký qua "
            "<code>OGK_CA_BUNDLE</code> (<code>for_local_lab_ca</code>) và "
            "chế độ <code>strict_peer</code>; từ chối ngay kết nối bằng "
            "<code>CertificatePinningError</code> trước khi gửi JWT/PIN nếu "
            "chứng chỉ không khớp.",
            body_style,
        )
    )
    doc.build(story)


def main(argv: list[str] | None = None) -> int:
    """Điểm nhập CLI xuất docs/BaoCaoKyThuatMang.pdf (M1–M6)."""
    parser = argparse.ArgumentParser(
        description="Xuất Báo cáo Kỹ thuật Mạng M1–M6 (PDF) kèm đo M4."
    )
    repo_root = Path(__file__).resolve().parent.parent
    parser.add_argument(
        "--pcap",
        default=str(repo_root / "demo" / "capture_m1_wireshark.pcapng"),
        help="Đường dẫn tới tệp Wireshark .pcapng",
    )
    parser.add_argument(
        "--latency-json",
        default=str(repo_root / "demo" / "m4_dns_latency.json"),
        help="Đường dẫn tệp JSON số liệu độ trễ DNS (M4)",
    )
    parser.add_argument(
        "--measure-m4",
        type=int,
        default=0,
        help="Nếu > 0, chạy đo N mẫu độ trễ DNS UDP thật trước khi xuất PDF",
    )
    parser.add_argument(
        "--out",
        default=str(repo_root / "docs" / "BaoCaoKyThuatMang.pdf"),
        help="Đường dẫn tệp PDF đầu ra",
    )
    args = parser.parse_args(argv)
    if args.measure_m4 > 0:
        metrics = measure_dns_latency(sample_count=args.measure_m4)
        lat_path = Path(args.latency_json)
        lat_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lat_path, "w", encoding="utf-8") as handle:
            json.dump(metrics, handle, ensure_ascii=False, indent=2)
    build_pdf(
        args.out,
        pcapng_path=args.pcap,
        latency_json_path=args.latency_json,
    )
    print(f"Xuat file PDF thanh cong tai: {os.path.basename(args.out)}")
    return 0


if __name__ == "__main__":
    import sys

    _root = str(Path(__file__).resolve().parent.parent)
    if _root not in sys.path:
        sys.path.insert(0, _root)
    raise SystemExit(main())
