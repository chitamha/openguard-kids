"""
Pydantic schema cho API Thống kê & Xuất báo cáo hoạt động (F3, NT2).
Phân hệ: server/app/schemas/report.py (TV2 - Phú).

Tuân thủ:
- F3: Thống kê thời lượng theo ngày/tuần, Top 10 ứng dụng, Top 10 tên miền,
  tổng lượt chặn web/ứng dụng.
- NT2: Chỉ biểu diễn metadata tối thiểu (tên file thực thi & FQDN thuần),
  tuyệt đối không có URL đầy đủ, tiêu đề cửa sổ hay nội dung màn hình.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

ReportPeriod = Literal["day", "week", "custom"]


class DailyUsagePoint(BaseModel):
    """Một điểm dữ liệu tổng hợp theo từng ngày UTC (YYYY-MM-DD)."""

    date: str = Field(..., description="Ngày định dạng YYYY-MM-DD (UTC)")
    active_seconds: int = Field(default=0, ge=0)
    active_minutes: float = Field(default=0.0, ge=0.0)
    blocked_count: int = Field(default=0, ge=0)
    web_blocked_count: int = Field(default=0, ge=0)
    app_blocked_count: int = Field(default=0, ge=0)


class TopSubjectItem(BaseModel):
    """Một mục trong bảng xếp hạng Top N ứng dụng hoặc tên miền (NT2)."""

    subject: str = Field(..., min_length=1, max_length=255)
    total_seconds: int = Field(default=0, ge=0)
    total_minutes: float = Field(default=0.0, ge=0.0)
    event_count: int = Field(default=0, ge=0)
    blocked_count: int = Field(default=0, ge=0)


class ChildReportResponse(BaseModel):
    """Báo cáo thống kê chi tiết theo ngày/tuần của một hồ sơ trẻ (F3)."""

    child_id: int
    child_name: str
    period: ReportPeriod
    start_date: str
    end_date: str
    days: int = Field(..., ge=1, le=90)
    total_active_seconds: int = Field(default=0, ge=0)
    total_active_minutes: float = Field(default=0.0, ge=0.0)
    avg_daily_active_minutes: float = Field(default=0.0, ge=0.0)
    total_blocked: int = Field(default=0, ge=0)
    web_blocked_count: int = Field(default=0, ge=0)
    app_blocked_count: int = Field(default=0, ge=0)
    tamper_alert_count: int = Field(default=0, ge=0)
    total_events: int = Field(default=0, ge=0)
    daily_limit_minutes: int = Field(default=120, ge=0)
    weekend_limit_minutes: int = Field(default=180, ge=0)
    bonus_minutes: int = Field(default=0, ge=0)
    effective_daily_limit_minutes: int = Field(default=120, ge=0)
    parent_break_until: str | None = None
    daily_usage: list[DailyUsagePoint] = Field(default_factory=list)
    top_apps: list[TopSubjectItem] = Field(default_factory=list)
    top_domains: list[TopSubjectItem] = Field(default_factory=list)
    top_blocked_domains: list[TopSubjectItem] = Field(default_factory=list)
    nt2_compliant: bool = True
