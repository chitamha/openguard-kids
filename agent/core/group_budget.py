"""
Ngân sách thời gian độc lập theo nhóm ứng dụng (vd: học tập không giới hạn,
trò chơi 45 phút).
Tuân thủ NT2: chỉ theo dõi tên tệp thực thi (basename) và tổng số giây.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GroupBudgetConfig:
    """Cấu hình ngân sách ngày cho một nhóm ứng dụng."""

    group_name: str
    label: str
    daily_limit_sec: float | None
    apps: frozenset[str]


def _normalize_exe_name(raw_name: str) -> str:
    return os.path.basename(str(raw_name).strip()).lower()


class AppGroupBudgetTracker:
    """Theo dõi độc lập nhiều bộ đếm thời gian theo nhóm ứng dụng."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._groups: dict[str, GroupBudgetConfig] = {}
        self._usage_sec: dict[str, float] = {}
        self._paused: bool = False

    def configure(self, raw_budgets: Iterable[Mapping[str, Any]]) -> None:
        """Nạp danh sách nhóm ngân sách từ Policy, giữ nguyên số giây đã đếm."""
        parsed: dict[str, GroupBudgetConfig] = {}
        for item in raw_budgets:
            if not isinstance(item, Mapping):
                continue
            gname = str(item.get("group_name") or "").strip().lower()
            if not gname:
                continue
            label = str(item.get("label") or gname).strip() or gname
            raw_limit = item.get("daily_limit_minutes")
            if raw_limit is None or raw_limit == "":
                limit_sec: float | None = None
            else:
                mins = int(raw_limit)
                limit_sec = float(max(0, mins)) * 60.0
            apps = frozenset(
                _normalize_exe_name(a)
                for a in (item.get("apps") or ())
                if _normalize_exe_name(a)
            )
            parsed[gname] = GroupBudgetConfig(
                group_name=gname,
                label=label,
                daily_limit_sec=limit_sec,
                apps=apps,
            )
        with self._lock:
            self._groups = parsed
            # Giữ số giây của nhóm còn tồn tại, dọn nhóm đã xóa
            self._usage_sec = {
                name: self._usage_sec.get(name, 0.0) for name in parsed
            }

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng cộng dồn mọi bộ đếm nhóm (chế độ tạm nghỉ phụ huynh)."""
        with self._lock:
            self._paused = bool(paused)

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def tick(
        self,
        foreground_app: str,
        delta_sec: float,
        *,
        is_active: bool = True,
    ) -> list[str]:
        """Cộng delta_sec vào ĐÚNG nhóm chứa ứng dụng đang mở (nếu active)."""
        clean_app = _normalize_exe_name(foreground_app)
        with self._lock:
            if (
                not self._paused
                and is_active
                and delta_sec > 0.0
                and clean_app
            ):
                for gname, cfg in self._groups.items():
                    if clean_app in cfg.apps:
                        self._usage_sec[gname] = (
                            self._usage_sec.get(gname, 0.0) + float(delta_sec)
                        )
            return self._exceeded_group_names_locked()

    def _exceeded_group_names_locked(self) -> list[str]:
        exceeded: list[str] = []
        for gname, cfg in self._groups.items():
            if cfg.daily_limit_sec is None:
                continue
            if self._usage_sec.get(gname, 0.0) >= cfg.daily_limit_sec:
                exceeded.append(gname)
        return exceeded

    def get_blocked_apps(self) -> set[str]:
        """Trả về tập ứng dụng thuộc các nhóm ĐÃ vượt ngân sách ngày."""
        with self._lock:
            if self._paused:
                return set()
            blocked: set[str] = set()
            for gname in self._exceeded_group_names_locked():
                blocked.update(self._groups[gname].apps)
            return blocked

    def get_exceeded_reasons(self) -> dict[str, str]:
        """Trả về lý do NT4 cho từng ứng dụng đang bị giới hạn nhóm."""
        with self._lock:
            if self._paused:
                return {}
            reasons: dict[str, str] = {}
            for gname in self._exceeded_group_names_locked():
                cfg = self._groups[gname]
                limit_mins = (
                    int(cfg.daily_limit_sec // 60)
                    if cfg.daily_limit_sec is not None
                    else 0
                )
                msg = (
                    f"Nhóm '{cfg.label}' đã dùng hết ngân sách "
                    f"{limit_mins} phút hôm nay."
                )
                for app in cfg.apps:
                    reasons[app] = msg
            return reasons

    def dump_usage(self) -> dict[str, float]:
        """Xuất số giây đã dùng theo từng nhóm để lưu agent_state."""
        with self._lock:
            return {
                name: round(float(val), 2)
                for name, val in self._usage_sec.items()
            }

    def restore_usage(self, mapping: Mapping[str, Any]) -> None:
        """Khôi phục số giây đã dùng trong ngày sau khi restart Agent."""
        with self._lock:
            for key, raw_val in mapping.items():
                gname = str(key).strip().lower()
                try:
                    val = max(0.0, float(raw_val))
                except (TypeError, ValueError):
                    continue
                if gname in self._groups or not self._groups:
                    self._usage_sec[gname] = val

    def reset_daily(self) -> None:
        """Đặt lại toàn bộ bộ đếm nhóm khi sang ngày mới."""
        with self._lock:
            self._usage_sec = {name: 0.0 for name in self._groups}

    def snapshot(self) -> list[dict[str, Any]]:
        """Trả về ảnh chụp trạng thái các nhóm ngân sách cho Tray/UI."""
        with self._lock:
            rows: list[dict[str, Any]] = []
            for gname, cfg in self._groups.items():
                used = round(self._usage_sec.get(gname, 0.0), 1)
                if cfg.daily_limit_sec is None:
                    limit_min: int | None = None
                    rem_sec: float | None = None
                    exceeded = False
                else:
                    limit_min = round(cfg.daily_limit_sec / 60.0)
                    rem_sec = round(max(0.0, cfg.daily_limit_sec - used), 1)
                    exceeded = used >= cfg.daily_limit_sec
                rows.append(
                    {
                        "group_name": gname,
                        "label": cfg.label,
                        "daily_limit_minutes": limit_min,
                        "used_seconds": used,
                        "remaining_seconds": rem_sec,
                        "exceeded": exceeded,
                        "apps": sorted(cfg.apps),
                    }
                )
            return rows
