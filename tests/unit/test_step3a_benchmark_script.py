"""Unit tests cho scripts/benchmark_agent_m4.py đạt 100% coverage."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from scripts import benchmark_agent_m4 as bm


def _make_metric(val: float, count: int = 3) -> dict[str, float | int]:
    return {
        "count": count,
        "min": val,
        "mean": val,
        "p50": val,
        "p95": val,
        "max": val,
    }


def _make_stats(base: float, count: int = 3) -> dict[str, Any]:
    return {
        "cpu_single_core_pct": _make_metric(base, count),
        "cpu_system_normalized_pct": _make_metric(base / 4.0, count),
        "rss_mb": _make_metric(base * 10.0, count),
        "uss_mb": _make_metric(base * 8.0, count),
        "threads": _make_metric(base + 1.0, count),
        "workload_dns_queries": 100,
        "workload_ipc_wal_ops": 20,
        "samples": {
            "cpu_single_core_pct": [base, base + 0.5, base + 1.0],
            "cpu_system_normalized_pct": [base / 4.0] * 3,
            "rss_mb": [base * 10.0, base * 10.5, base * 11.0],
            "uss_mb": [base * 8.0] * 3,
        },
    }


def test_percentile_summarize_and_combine() -> None:
    """Kiểm thử tính phân vị, tóm tắt thống kê & cộng gộp Service + Tray."""
    with pytest.raises(ValueError, match="empty"):
        bm.percentile([], 50.0)
    with pytest.raises(ValueError, match="empty"):
        bm.summarize([])

    assert bm.percentile([42.0], 95.0) == 42.0
    assert bm.percentile([10.0, 20.0, 30.0, 40.0], 50.0) == 25.0
    assert bm.percentile([10.0, 20.0, 30.0], 50.0) == 20.0

    summary = bm.summarize([1.0, 2.0, 3.0, 4.0])
    assert summary["count"] == 4
    assert summary["min"] == 1.0
    assert summary["max"] == 4.0
    assert summary["p50"] == 2.5

    svc = _make_stats(2.0, count=35)
    tray = _make_stats(1.0, count=35)
    combined = bm.combine_service_and_tray(svc, tray)
    assert combined["rss_mb"]["p50"] == 30.0
    assert combined["cpu_single_core_pct"]["max"] == 3.0
    assert combined["threads"]["p50"] == 5.0


def test_render_m4_chart_with_arial_and_fallback_font(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử vẽ biểu đồ PNG cả nhánh font Arial lẫn fallback Linux CI."""
    payload = {
        "measured_at_utc": "2026-12-20T08:00:00Z",
        "sample_count": 3,
        "host": {
            "os": "Windows 11",
            "logical_cpus": 16,
            "total_ram_gb": 16.0,
        },
        "idle": _make_stats(1.0),
        "peak": _make_stats(3.0),
        "tray_ui": _make_stats(0.5),
        "combined_peak": bm.combine_service_and_tray(
            _make_stats(3.0), _make_stats(0.5)
        ),
        "m5_process_kill_restart_ms": _make_metric(850.0, count=10),
    }

    out1 = bm.render_m4_chart(payload, tmp_path / "chart_arial.png")
    assert out1.is_file() and out1.stat().st_size > 1000

    orig_truetype = bm.ImageFont.truetype

    def _no_arial(font: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(font, str) and font.startswith("arial"):
            raise OSError("no arial")
        return orig_truetype(font, *args, **kwargs)

    monkeypatch.setattr(bm.ImageFont, "truetype", _no_arial)
    out2 = bm.render_m4_chart(payload, tmp_path / "chart_fallback.png")
    assert out2.is_file() and out2.stat().st_size > 1000
