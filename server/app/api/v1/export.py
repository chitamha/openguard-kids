"""
API Xuất Báo cáo Hoạt động Tuần/Ngày dạng CSV và PDF (ReportLab) (F3).
Phân hệ: server/app/api/v1/export.py (TV2 - Phú).

Tuân thủ:
- F3 (Nên có): Xuất báo cáo thống kê tuần/ngày ra CSV (UTF-8 BOM cho Excel)
  và PDF (ReportLab có hỗ trợ font tiếng Việt + fallback Helvetica an toàn).
- Bảo mật: Chống CSV Formula Injection (=, +, -, @, TAB, CR), chống IDOR,
  tên tệp Content-Disposition chỉ dùng ASCII an toàn.
- NT2 & NT5: Chỉ xuất FQDN thuần / tên file thực thi; ghi audit_logs mỗi lần
  phụ huynh xuất báo cáo.
"""

from __future__ import annotations

import csv
import io
import json
import os
import unicodedata
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal
from xml.sax.saxutils import escape as xml_escape

from fastapi import APIRouter, Depends, Query, Request, Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.reports import build_child_report
from server.app.core.config import settings
from server.app.core.rate_limit import limiter
from server.app.core.security import extract_client_ip
from server.app.db.session import get_db
from server.app.models.user import User
from server.app.schemas.report import ChildReportResponse, TopSubjectItem

_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_BUNDLED_FONT_DIR = (
    Path(__file__).resolve().parents[4]
    / "dashboard"
    / "static"
    / "fonts"
    / "be-vietnam-pro"
)
_DEFAULT_FONT_CANDIDATES: tuple[tuple[str, str, str], ...] = (
    (
        "OGKReportBeVietnamPro",
        str(_BUNDLED_FONT_DIR / "BeVietnamPro-Regular.ttf"),
        str(_BUNDLED_FONT_DIR / "BeVietnamPro-Bold.ttf"),
    ),
    (
        "OGKReportArial",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
    ),
    (
        "OGKReportDejaVu",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
)

router = APIRouter(prefix="/export", tags=["Report Export PDF/CSV (F3)"])


def sanitize_csv_cell(value: Any) -> str:
    """Chống CSV/Formula Injection khi mở tệp báo cáo bằng bảng tính."""
    text = str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _ascii_safe(text: str) -> str:
    """Loại bỏ dấu tiếng Việt khi PDF fallback về font chuẩn Helvetica."""
    replaced = text.replace("đ", "d").replace("Đ", "D")
    norm = unicodedata.normalize("NFKD", replaced)
    return norm.encode("ascii", "ignore").decode("ascii")


def register_report_fonts(
    candidates: Sequence[tuple[str, str, str]] = _DEFAULT_FONT_CANDIDATES,
) -> tuple[str, str, bool]:
    """Đăng ký font TTF tiếng Việt cho ReportLab; fallback Helvetica."""
    registered = set(pdfmetrics.getRegisteredFontNames())
    for family, reg_path, bold_path in candidates:
        if os.path.isfile(reg_path) and os.path.isfile(bold_path):
            bold_name = f"{family}-Bold"
            if family not in registered:
                pdfmetrics.registerFont(TTFont(family, reg_path))
            if bold_name not in registered:
                pdfmetrics.registerFont(TTFont(bold_name, bold_path))
            return family, bold_name, True
    return "Helvetica", "Helvetica-Bold", False


def render_report_csv(report: ChildReportResponse) -> bytes:
    """Biên dịch ChildReportResponse thành CSV (UTF-8 kèm BOM cho Excel)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")

    writer.writerow(["SECTION", "METRIC_OR_DATE", "VALUE_1", "VALUE_2", "V3"])
    writer.writerow(
        [
            "SUMMARY",
            "child_name",
            sanitize_csv_cell(report.child_name),
            report.start_date,
            report.end_date,
        ]
    )
    writer.writerow(
        [
            "SUMMARY",
            "total_active_minutes",
            report.total_active_minutes,
            f"avg_daily={report.avg_daily_active_minutes}",
            f"days={report.days}",
        ]
    )
    writer.writerow(
        [
            "SUMMARY",
            "total_blocked",
            report.total_blocked,
            f"web_blocked={report.web_blocked_count}",
            f"app_blocked={report.app_blocked_count}",
        ]
    )
    writer.writerow(
        [
            "SUMMARY",
            "total_events",
            report.total_events,
            f"daily_limit_min={report.daily_limit_minutes}",
            f"weekend_limit_min={report.weekend_limit_minutes}",
        ]
    )

    writer.writerow([])
    writer.writerow(
        [
            "DAILY_USAGE",
            "date",
            "active_minutes",
            "web_blocked_count",
            "app_blocked_count",
        ]
    )
    for point in report.daily_usage:
        writer.writerow(
            [
                "DAILY_USAGE",
                point.date,
                point.active_minutes,
                point.web_blocked_count,
                point.app_blocked_count,
            ]
        )

    def _write_top_section(
        section: str, items: Sequence[TopSubjectItem]
    ) -> None:
        writer.writerow([])
        writer.writerow(
            [section, "subject", "total_minutes", "event_count", "blocked"]
        )
        for item in items:
            writer.writerow(
                [
                    section,
                    sanitize_csv_cell(item.subject),
                    item.total_minutes,
                    item.event_count,
                    item.blocked_count,
                ]
            )

    _write_top_section("TOP_APPS", report.top_apps)
    _write_top_section("TOP_DOMAINS", report.top_domains)
    _write_top_section("TOP_BLOCKED_DOMAINS", report.top_blocked_domains)

    return buf.getvalue().encode("utf-8-sig")


def _build_styled_table(
    rows: list[list[str]],
    col_widths: list[float],
    font_reg: str,
    font_bold: str,
    header_bg: str = "#0f172a",
) -> Table:
    """Tạo bảng ReportLab thống nhất màu sắc thương hiệu OpenGuard Kids."""
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), font_bold),
                ("FONTNAME", (0, 1), (-1, -1), font_reg),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [colors.white, colors.HexColor("#f8fafc")],
                ),
                ("ALIGN", (1, 0), (-1, -1), "RIGHT"),
                ("ALIGN", (0, 0), (0, -1), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def render_report_pdf(
    report: ChildReportResponse,
    *,
    font_candidates: Sequence[tuple[str, str, str]] = _DEFAULT_FONT_CANDIDATES,
) -> bytes:
    """Biên dịch ChildReportResponse thành tệp PDF bằng ReportLab."""
    font_reg, font_bold, unicode_ok = register_report_fonts(font_candidates)

    def _txt(raw: str) -> str:
        return raw if unicode_ok else _ascii_safe(raw)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        topMargin=1.4 * cm,
        bottomMargin=1.4 * cm,
        title=f"OpenGuard Kids Report - Child {report.child_id}",
    )
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "OGKTitle",
        parent=base_styles["Heading1"],
        fontName=font_bold,
        fontSize=15,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "OGKSub",
        parent=base_styles["Normal"],
        fontName=font_reg,
        fontSize=9,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "OGKSec",
        parent=base_styles["Heading2"],
        fontName=font_bold,
        fontSize=11,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=10,
        spaceAfter=4,
    )
    note_style = ParagraphStyle(
        "OGKNote",
        parent=base_styles["Normal"],
        fontName=font_reg,
        fontSize=8,
        textColor=colors.HexColor("#475569"),
        spaceBefore=10,
    )

    story: list[Any] = [
        Paragraph(
            _txt("BÁO CÁO HOẠT ĐỘNG — OPENGUARD KIDS (F3)"), title_style
        ),
        Paragraph(
            xml_escape(
                _txt(
                    f"Hồ sơ trẻ: {report.child_name} (ID: {report.child_id}) "
                    f"| Khoảng thời gian: {report.start_date} -> "
                    f"{report.end_date} ({report.days} ngày)"
                )
            ),
            subtitle_style,
        ),
    ]

    summary_rows = [
        [_txt("Chỉ số tổng hợp"), _txt("Giá trị")],
        [
            _txt("Tổng thời lượng sử dụng (phút)"),
            f"{report.total_active_minutes:.2f}",
        ],
        [
            _txt("Trung bình mỗi ngày (phút/ngày)"),
            f"{report.avg_daily_active_minutes:.2f}",
        ],
        [
            _txt("Hạn mức ngày thường / cuối tuần (phút)"),
            f"{report.daily_limit_minutes} / {report.weekend_limit_minutes}",
        ],
        [
            _txt("Tổng lượt bị chặn (Web / Ứng dụng)"),
            (
                f"{report.total_blocked} "
                f"({report.web_blocked_count} / {report.app_blocked_count})"
            ),
        ],
        [_txt("Tổng bản ghi sự kiện NT2"), str(report.total_events)],
    ]
    story.append(
        _build_styled_table(
            summary_rows,
            [11.5 * cm, 6.5 * cm],
            font_reg,
            font_bold,
            header_bg="#1d4ed8",
        )
    )

    story.append(
        Paragraph(
            _txt("1. Thời lượng sử dụng & lượt chặn theo ngày"),
            section_style,
        )
    )
    daily_rows = [
        [
            _txt("Ngày (UTC)"),
            _txt("Hoạt động (phút)"),
            _txt("Chặn Web"),
            _txt("Chặn App"),
            _txt("Tổng chặn"),
        ]
    ]
    for point in report.daily_usage:
        daily_rows.append(
            [
                point.date,
                f"{point.active_minutes:.2f}",
                str(point.web_blocked_count),
                str(point.app_blocked_count),
                str(point.blocked_count),
            ]
        )
    story.append(
        _build_styled_table(
            daily_rows,
            [4.5 * cm, 4.0 * cm, 3.1 * cm, 3.1 * cm, 3.3 * cm],
            font_reg,
            font_bold,
        )
    )

    def _append_top_table(
        heading: str,
        col_label: str,
        items: Sequence[TopSubjectItem],
        header_bg: str,
    ) -> None:
        story.append(Paragraph(_txt(heading), section_style))
        rows = [
            [
                _txt(col_label),
                _txt("Thời lượng (phút)"),
                _txt("Số sự kiện"),
                _txt("Lượt chặn"),
            ]
        ]
        if items:
            for item in items:
                rows.append(
                    [
                        _txt(item.subject),
                        f"{item.total_minutes:.2f}",
                        str(item.event_count),
                        str(item.blocked_count),
                    ]
                )
        else:
            rows.append(
                [_txt("(Chưa có dữ liệu trong khoảng này)"), "-", "-", "-"]
            )
        story.append(
            _build_styled_table(
                rows,
                [8.5 * cm, 3.5 * cm, 3.0 * cm, 3.0 * cm],
                font_reg,
                font_bold,
                header_bg=header_bg,
            )
        )

    _append_top_table(
        "2. Top 10 ứng dụng sử dụng nhiều nhất",
        "Tên file thực thi (NT2)",
        report.top_apps,
        "#0f766e",
    )
    _append_top_table(
        "3. Top 10 tên miền cấp hai truy cập nhiều nhất",
        "Tên miền cấp hai (NT2)",
        report.top_domains,
        "#0f172a",
    )
    _append_top_table(
        "4. Top 10 tên miền bị chặn (DNS Sinkhole)",
        "Tên miền bị chặn",
        report.top_blocked_domains,
        "#b91c1c",
    )

    story.append(
        Paragraph(
            _txt(
                "Cam kết NT2 & Nghị định 13/2023/NĐ-CP: Báo cáo chỉ chứa tên "
                "tệp thực thi và tên miền FQDN thuần — tuyệt đối không lưu "
                "URL chi tiết, tiêu đề cửa sổ, ảnh chụp màn hình hay phím gõ. "
                "Dữ liệu nhật ký tự động xóa vĩnh viễn sau 90 ngày."
            ),
            note_style,
        )
    )
    doc.build(story)
    return buf.getvalue()


@router.get("/children/{child_id}/csv")
@limiter.limit(settings.EXPORT_RATE_LIMIT)
def export_child_report_csv(
    child_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    period: Annotated[Literal["day", "week"], Query()] = "week",
    target_date: Annotated[date | None, Query()] = None,
    days: Annotated[int | None, Query(ge=1, le=90)] = None,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
) -> Response:
    """Xuất báo cáo hoạt động của trẻ ra tệp CSV (UTF-8 BOM)."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    report = build_child_report(
        db,
        child,
        period=period,
        target_date=target_date,
        days=days,
        tz_offset_minutes=tz_offset_minutes,
    )
    payload = render_report_csv(report)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        target_child_id=child.id,
        action="EXPORT_REPORT_CSV",
        new_value=json.dumps(
            {
                "start_date": report.start_date,
                "end_date": report.end_date,
                "days": report.days,
            }
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    filename = (
        f"ogk_report_child_{child.id}_{report.start_date}_"
        f"{report.end_date}.csv"
    )
    return Response(
        content=payload,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/children/{child_id}/pdf")
@limiter.limit(settings.EXPORT_RATE_LIMIT)
def export_child_report_pdf(
    child_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    period: Annotated[Literal["day", "week"], Query()] = "week",
    target_date: Annotated[date | None, Query()] = None,
    days: Annotated[int | None, Query(ge=1, le=90)] = None,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
) -> Response:
    """Xuất báo cáo hoạt động của trẻ ra tệp PDF (ReportLab)."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    report = build_child_report(
        db,
        child,
        period=period,
        target_date=target_date,
        days=days,
        tz_offset_minutes=tz_offset_minutes,
    )
    payload = render_report_pdf(report)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        target_child_id=child.id,
        action="EXPORT_REPORT_PDF",
        new_value=json.dumps(
            {
                "start_date": report.start_date,
                "end_date": report.end_date,
                "days": report.days,
            }
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    filename = (
        f"ogk_report_child_{child.id}_{report.start_date}_"
        f"{report.end_date}.pdf"
    )
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
