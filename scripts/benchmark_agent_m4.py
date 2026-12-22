"""Benchmark tái lập M4 (Service + Tray UI) & M5 (hard-kill/restart).

Phân hệ: scripts/benchmark_agent_m4.py (TV1 - Thức).

Cách chạy đo lại trên Windows 11:
    .\\.venv\\Scripts\\python.exe -m scripts.benchmark_agent_m4
"""

from __future__ import annotations

import json
import logging
import math
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

logger = logging.getLogger(__name__)
SAMPLE_COUNT: int = 35
M5_KILL_ITERATIONS: int = 10


def percentile(values: Sequence[float], pct: float) -> float:
    """Tính phân vị tuyến tính cho dãy số thực không rỗng."""
    if not values:
        raise ValueError("values must not be empty.")
    ordered = sorted(float(v) for v in values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 3)
    weight = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * weight, 3)


def summarize(values: Sequence[float]) -> dict[str, float | int]:
    """Tổng hợp count, min, mean, p50, p95, max cho dãy mẫu đo."""
    if not values:
        raise ValueError("values must not be empty.")
    nums = [float(v) for v in values]
    return {
        "count": len(nums),
        "min": round(min(nums), 3),
        "mean": round(statistics.fmean(nums), 3),
        "p50": percentile(nums, 50.0),
        "p95": percentile(nums, 95.0),
        "max": round(max(nums), 3),
    }


def combine_service_and_tray(
    service_stats: Mapping[str, Any],
    tray_stats: Mapping[str, Any],
) -> dict[str, Any]:
    """Cộng gộp chỉ số Service + Tray UI để phản ánh tổng RAM/CPU thực tế."""
    keys = (
        "cpu_single_core_pct",
        "cpu_system_normalized_pct",
        "rss_mb",
        "uss_mb",
        "threads",
    )
    combined: dict[str, Any] = {}
    for metric in keys:
        svc_m = service_stats[metric]
        try_m = tray_stats[metric]
        combined[metric] = {
            "count": int(min(svc_m["count"], try_m["count"])),
            "min": round(float(svc_m["min"]) + float(try_m["min"]), 3),
            "mean": round(float(svc_m["mean"]) + float(try_m["mean"]), 3),
            "p50": round(float(svc_m["p50"]) + float(try_m["p50"]), 3),
            "p95": round(float(svc_m["p95"]) + float(try_m["p95"]), 3),
            "max": round(float(svc_m["max"]) + float(try_m["max"]), 3),
        }
    return combined


def _load_chart_fonts() -> tuple[Any, Any, Any, Any]:
    """Nạp font Arial trên Windows, fallback font mặc định trên Linux CI."""
    try:
        return (
            ImageFont.truetype("arialbd.ttf", 22),
            ImageFont.truetype("arial.ttf", 14),
            ImageFont.truetype("arialbd.ttf", 14),
            ImageFont.truetype("arial.ttf", 12),
        )
    except OSError:
        default_font = ImageFont.load_default()
        return default_font, default_font, default_font, default_font


def _draw_panel(
    draw: Any,
    box: tuple[int, int, int, int],
    title: str,
    unit: str,
    s_idle: Sequence[float],
    s_peak: Sequence[float],
    font_bold: Any,
    font_small: Any,
) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle(
        box, radius=10, fill="#FFFFFF", outline="#CBD5E1", width=2
    )
    draw.text((x0 + 18, y0 + 12), title, fill="#1E293B", font=font_bold)
    px0, py0, px1, py1 = x0 + 58, y0 + 48, x1 - 24, y1 - 38
    max_v = max(max(s_idle), max(s_peak), 1.0) * 1.2
    min_v = (
        0.0
        if unit == "%"
        else max(0.0, min(min(s_idle), min(s_peak)) * 0.85)
    )
    span = max(max_v - min_v, 0.1)

    for i in range(5):
        gy = py0 + (py1 - py0) * i / 4
        val = max_v - span * i / 4
        draw.line([(px0, gy), (px1, gy)], fill="#E2E8F0", width=1)
        draw.text(
            (x0 + 10, gy - 7), f"{val:.1f}", fill="#64748B", font=font_small
        )

    draw.line([(px0, py0), (px0, py1)], fill="#64748B", width=1)
    draw.line([(px0, py1), (px1, py1)], fill="#64748B", width=1)

    def _plot(series: Sequence[float], color: str) -> None:
        denom = max(1, len(series) - 1)
        pts = [
            (
                px0 + (px1 - px0) * idx / denom,
                py1 - (py1 - py0) * ((v - min_v) / span),
            )
            for idx, v in enumerate(series)
        ]
        if len(pts) > 1:
            draw.line(pts, fill=color, width=3)
        for cx, cy in pts[::5]:
            draw.ellipse((cx - 3, cy - 3, cx + 3, cy + 3), fill=color)

    _plot(s_idle, "#10B981")
    _plot(s_peak, "#6D4AFF")

    draw.text((px0, py1 + 10), "Sample #1", fill="#64748B", font=font_small)
    draw.text(
        (px1 - 68, py1 + 10),
        f"Sample #{len(s_idle)}",
        fill="#64748B",
        font=font_small,
    )
    lx = x1 - 150
    draw.rectangle((lx, y0 + 14, lx + 14, y0 + 26), fill="#10B981")
    draw.text((lx + 20, y0 + 12), "Idle", fill="#334155", font=font_small)
    draw.rectangle((lx + 64, y0 + 14, lx + 78, y0 + 26), fill="#6D4AFF")
    draw.text((lx + 84, y0 + 12), "Peak", fill="#334155", font=font_small)


def render_m4_chart(m4_data: Mapping[str, Any], out_path: Path) -> Path:
    """Xuất biểu đồ PNG so sánh CPU/RAM rảnh, cao điểm và tổng hợp Tray UI."""
    w, h = 1280, 790
    img = Image.new("RGB", (w, h), "#F8FAFC")
    draw = ImageDraw.Draw(img)
    font_title, font_sub, font_bold, font_small = _load_chart_fonts()

    host = m4_data["host"]
    draw.text(
        (40, 24),
        "OpenGuard Kids — M4: Agent CPU & RAM Benchmark (Windows 11)",
        fill="#0F172A",
        font=font_title,
    )
    draw.text(
        (40, 56),
        f"Host: {host['os']} | {host['logical_cpus']} logical CPUs | "
        f"{host['total_ram_gb']} GB RAM | n = {m4_data['sample_count']} "
        f"samples/mode | Measured: {m4_data['measured_at_utc']}",
        fill="#475569",
        font=font_sub,
    )

    idle = m4_data["idle"]
    peak = m4_data["peak"]
    _draw_panel(
        draw,
        (40, 96, 620, 444),
        "Service CPU — Single Core % (psutil)",
        "%",
        idle["samples"]["cpu_single_core_pct"],
        peak["samples"]["cpu_single_core_pct"],
        font_bold,
        font_small,
    )
    _draw_panel(
        draw,
        (660, 96, 1240, 444),
        "Service Memory — RSS (MB)",
        "MB",
        idle["samples"]["rss_mb"],
        peak["samples"]["rss_mb"],
        font_bold,
        font_small,
    )

    tx0, ty0, tx1, ty1 = 40, 470, 1240, 760
    draw.rounded_rectangle(
        (tx0, ty0, tx1, ty1),
        radius=10,
        fill="#FFFFFF",
        outline="#CBD5E1",
        width=2,
    )
    draw.text(
        (tx0 + 20, ty0 + 14),
        "Summary Statistics — Service, Tray UI & Combined Peak",
        fill="#0F172A",
        font=font_bold,
    )
    headers = [
        "Metric",
        "Svc Idle p50",
        "Svc Peak p50",
        "Svc Peak p95",
        "Tray UI p50",
        "Total Peak p50",
        "Total Peak p95",
    ]
    col_x = [
        tx0 + 20,
        tx0 + 330,
        tx0 + 475,
        tx0 + 620,
        tx0 + 765,
        tx0 + 910,
        tx0 + 1060,
    ]
    for cx, hd in zip(col_x, headers):
        draw.text((cx, ty0 + 46), hd, fill="#475569", font=font_bold)
    draw.line([(tx0 + 16, ty0 + 70), (tx1 - 16, ty0 + 70)], fill="#CBD5E1")

    tray = m4_data["tray_ui"]
    combined = m4_data["combined_peak"]
    rows = [
        ("CPU single-core (%)", "cpu_single_core_pct"),
        ("CPU TaskMgr norm (%)", "cpu_system_normalized_pct"),
        ("RAM RSS (MB)", "rss_mb"),
        ("RAM USS / Private (MB)", "uss_mb"),
        ("Threads", "threads"),
    ]
    for r_idx, (label, key) in enumerate(rows):
        ry = ty0 + 84 + r_idx * 26
        draw.text((col_x[0], ry), label, fill="#1E293B", font=font_small)
        vals = [
            f"{idle[key]['p50']:.2f}",
            f"{peak[key]['p50']:.2f}",
            f"{peak[key]['p95']:.2f}",
            f"{tray[key]['p50']:.2f}",
            f"{combined[key]['p50']:.2f}",
            f"{combined[key]['p95']:.2f}",
        ]
        for cx, val in zip(col_x[1:], vals):
            draw.text((cx, ry), val, fill="#0F172A", font=font_small)

    m5_stats = m4_data.get("m5_process_kill_restart_ms")
    m5_note = (
        f" | M5 hard-kill cold restart p50={m5_stats['p50']:.1f}ms"
        f" (n={m5_stats['count']})"
        if m5_stats
        else ""
    )
    draw.text(
        (tx0 + 20, ty1 - 30),
        f"Peak load: {peak['workload_dns_queries']} DNS queries + "
        f"{peak['workload_ipc_wal_ops']} IPC/WAL ops / 35s{m5_note}.",
        fill="#64748B",
        font=font_small,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")
    return out_path


if __name__ == "__main__":
    import psutil
    from dnslib import QTYPE, RR, A, DNSRecord

    from agent.core.config import AgentConfig, AgentConfigManager
    from agent.enforcers.app_blocker import AppBlocker
    from agent.enforcers.lock import ScreenLocker
    from agent.ipc.pipe_client import NamedPipeClient
    from agent.network.dns_proxy import LocalDNSProxy
    from agent.service import AgentServiceCoordinator
    from agent.storage.local_cache import LocalCache

    def _start_stub_dns() -> tuple[
        socket.socket, int, threading.Event, threading.Thread
    ]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.2)
        port = sock.getsockname()[1]
        stop = threading.Event()

        def _serve() -> None:
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    req = DNSRecord.parse(data)
                    rep = req.reply()
                    rep.add_answer(
                        RR(
                            str(req.q.qname),
                            QTYPE.A,
                            rdata=A("93.184.216.34"),
                            ttl=60,
                        )
                    )
                    sock.sendto(rep.pack(), addr)
                except Exception:
                    logger.debug("DNS reply failed", exc_info=True)
                    continue

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        return sock, port, stop, th

    def _measure_service(tmp: Path) -> tuple[dict[str, Any], dict[str, Any]]:
        up_sock, up_port, up_stop, up_th = _start_stub_dns()
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        dns_port = probe.getsockname()[1]
        probe.close()

        data_dir = tmp / "m4_service"
        data_dir.mkdir(parents=True, exist_ok=True)
        mgr = AgentConfigManager(data_dir / "config.json", env={})
        mgr.save(AgentConfig(server_url="http://127.0.0.1:8000"))
        cache = LocalCache(data_dir / "agent.db")
        dns_proxy = LocalDNSProxy(
            host="127.0.0.1",
            port=dns_port,
            upstream="127.0.0.1",
            upstream_port=up_port,
            host_v6=None,
            blacklist={"tiktok.com", "roblox.com", "facebook.com"},
            auto_whitelist_server=False,
            resolve_safesearch_target=False,
        )
        coord = AgentServiceCoordinator(
            data_dir=data_dir,
            config_manager=mgr,
            cache=cache,
            dns_proxy=dns_proxy,
            app_blocker=AppBlocker(),
            screen_locker=ScreenLocker(lock_fn=lambda: True),
            acl_applier=lambda _p: None,
            manage_dns_proxy=True,
            manage_comm=False,
            manage_adapter_guard=False,
            fallback_lock_fn=lambda: True,
        )
        coord.bootstrap()
        coord.apply_policy(
            {
                "policy_version": 1,
                "daily_limit_minutes": 180,
                "weekend_limit_minutes": 240,
                "safesearch_enforced": True,
                "blocked_domains": [
                    "tiktok.com",
                    "roblox.com",
                    "facebook.com",
                ],
                "blocked_app_hashes": ["0" * 64],
                "whitelist_domains": ["111.vn", "khanacademy.org"],
            },
            persist=True,
        )
        coord.start_dns_proxy()
        pipe_cli = NamedPipeClient(
            transport=coord.pipe_server.handle_raw_message
        )
        proc = psutil.Process(os.getpid())
        logical_cpus = psutil.cpu_count(logical=True) or 1

        for _ in range(2):
            coord.run_once()
            pipe_cli.sync_user_state(idle_seconds=5.0)
        proc.cpu_percent(interval=None)
        time.sleep(0.5)

        def _collect(
            mode: str, load_flag: threading.Event | None
        ) -> dict[str, Any]:
            cpu_s: list[float] = []
            cpu_n: list[float] = []
            rss: list[float] = []
            uss: list[float] = []
            thr: list[float] = []
            dns_cnt = 0
            ipc_cnt = 0
            lock = threading.Lock()
            workers: list[threading.Thread] = []

            if load_flag is not None:
                domains = [
                    "tiktok.com",
                    "111.vn",
                    "www.google.com",
                    "use-application-dns.net",
                    "khanacademy.org",
                ]

                def _dns_load() -> None:
                    nonlocal dns_cnt
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.settimeout(0.2)
                    idx = 0
                    try:
                        while load_flag.is_set():
                            dom = domains[idx % len(domains)]
                            idx += 1
                            pkt = DNSRecord.question(dom, qtype="A").pack()
                            try:
                                s.sendto(pkt, ("127.0.0.1", dns_port))
                                s.recvfrom(4096)
                            except OSError:
                                pass
                            with lock:
                                dns_cnt += 1
                            time.sleep(0.02)
                    finally:
                        s.close()

                def _ipc_load() -> None:
                    nonlocal ipc_cnt
                    while load_flag.is_set():
                        try:
                            pipe_cli.sync_user_state(idle_seconds=0.0)
                            ts_now = (
                                datetime.now(UTC)
                                .isoformat()
                                .replace("+00:00", "Z")
                            )
                            cache.enqueue_event(
                                "app_usage",
                                "scratch.exe",
                                duration_sec=1,
                                timestamp=ts_now,
                            )
                        except Exception:
                            logger.debug("IPC load failed", exc_info=True)
                        with lock:
                            ipc_cnt += 1
                        time.sleep(0.1)

                for fn in (_dns_load, _ipc_load):
                    t = threading.Thread(target=fn, daemon=True)
                    t.start()
                    workers.append(t)

            proc.cpu_percent(interval=None)
            for _ in range(SAMPLE_COUNT):
                t0 = time.perf_counter()
                coord.run_once()
                if mode == "idle":
                    pipe_cli.sync_user_state(idle_seconds=120.0)
                time.sleep(max(0.0, 1.0 - (time.perf_counter() - t0)))
                c_raw = proc.cpu_percent(interval=None)
                mem = proc.memory_full_info()
                cpu_s.append(round(c_raw, 3))
                cpu_n.append(round(c_raw / logical_cpus, 3))
                rss.append(round(mem.rss / (1024 * 1024), 3))
                uss.append(round(mem.uss / (1024 * 1024), 3))
                thr.append(float(proc.num_threads()))

            if load_flag is not None:
                load_flag.clear()
                for w in workers:
                    w.join(timeout=2.0)

            return {
                "cpu_single_core_pct": summarize(cpu_s),
                "cpu_system_normalized_pct": summarize(cpu_n),
                "rss_mb": summarize(rss),
                "uss_mb": summarize(uss),
                "threads": summarize(thr),
                "workload_dns_queries": dns_cnt,
                "workload_ipc_wal_ops": ipc_cnt,
                "samples": {
                    "cpu_single_core_pct": cpu_s,
                    "cpu_system_normalized_pct": cpu_n,
                    "rss_mb": rss,
                    "uss_mb": uss,
                },
            }

        try:
            idle_out = _collect("idle", None)
            peak_evt = threading.Event()
            peak_evt.set()
            peak_out = _collect("peak", peak_evt)
        finally:
            coord.stop_dns_proxy(timeout_sec=2.0)
            up_stop.set()
            up_sock.close()
            up_th.join(timeout=2.0)
        return idle_out, peak_out

    def _measure_tray_ui() -> dict[str, Any]:
        logical_cpus = psutil.cpu_count(logical=True) or 1
        pipe_name = f"\\\\.\\pipe\\OGK-Bench-{os.getpid()}"
        cpu_s: list[float] = []
        cpu_n: list[float] = []
        rss: list[float] = []
        uss: list[float] = []
        thr: list[float] = []
        with subprocess.Popen(
            [
                sys.executable,
                "-m",
                "agent.tray_app",
                "--pipe-name",
                pipe_name,
                "--poll-interval",
                "2.0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc_sub:
            try:
                time.sleep(2.5)
                root_proc = psutil.Process(proc_sub.pid)
                children = root_proc.children(recursive=True)
                # Windows .venv python.exe spawns a child interpreter process
                p = children[-1] if children else root_proc
                p.cpu_percent(interval=None)
                for _ in range(SAMPLE_COUNT):
                    time.sleep(1.0)
                    c_raw = p.cpu_percent(interval=None)
                    mem = p.memory_full_info()
                    cpu_s.append(round(c_raw, 3))
                    cpu_n.append(round(c_raw / logical_cpus, 3))
                    rss.append(round(mem.rss / (1024 * 1024), 3))
                    uss.append(round(mem.uss / (1024 * 1024), 3))
                    thr.append(float(p.num_threads()))
            finally:
                try:
                    for ch in psutil.Process(proc_sub.pid).children(
                        recursive=True
                    ):
                        ch.terminate()
                except psutil.NoSuchProcess:
                    pass
                proc_sub.terminate()
                try:
                    proc_sub.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc_sub.kill()
                    proc_sub.wait(timeout=5.0)

        return {
            "cpu_single_core_pct": summarize(cpu_s),
            "cpu_system_normalized_pct": summarize(cpu_n),
            "rss_mb": summarize(rss),
            "uss_mb": summarize(uss),
            "threads": summarize(thr),
            "samples": {
                "cpu_single_core_pct": cpu_s,
                "cpu_system_normalized_pct": cpu_n,
                "rss_mb": rss,
                "uss_mb": uss,
            },
        }

    def _measure_m5_hard_kill(tmp: Path) -> dict[str, float | int]:
        kill_dir = tmp / "m5_kill"
        kill_dir.mkdir(parents=True, exist_ok=True)
        mgr = AgentConfigManager(kill_dir / "config.json", env={})
        mgr.save(AgentConfig(server_url="http://127.0.0.1:8000"))
        restart_ms: list[float] = []
        for _ in range(M5_KILL_ITERATIONS):
            with subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "agent.service",
                    "--console",
                    "--data-dir",
                    str(kill_dir),
                    "--cycles",
                    "500",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as svc_proc:
                time.sleep(0.6)
                try:
                    for ch in psutil.Process(svc_proc.pid).children(
                        recursive=True
                    ):
                        ch.kill()
                except psutil.NoSuchProcess:
                    pass
                svc_proc.kill()
                svc_proc.wait(timeout=5.0)

            t0 = time.perf_counter()
            check = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agent.service",
                    "--once",
                    "--data-dir",
                    str(kill_dir),
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if check.returncode != 0:
                raise RuntimeError(f"Service restart failed: {check.stderr}")
            restart_ms.append(round(dt_ms, 3))
        return summarize(restart_ms)

    with tempfile.TemporaryDirectory() as td:
        tmp_path = Path(td)
        svc_idle, svc_peak = _measure_service(tmp_path)
        tray_stats = _measure_tray_ui()
        m5_kill_stats = _measure_m5_hard_kill(tmp_path)

    logical = psutil.cpu_count(logical=True) or 1
    result = {
        "methodology": "service_plus_tray_subprocess_psutil_benchmark",
        "measured_at_utc": (
            datetime.now(UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "host": {
            "os": (
                f"{platform.system()} {platform.release()} "
                f"({platform.version()})"
            ),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": logical,
            "total_ram_gb": round(
                psutil.virtual_memory().total / (1024**3), 2
            ),
        },
        "sample_count": SAMPLE_COUNT,
        "idle": svc_idle,
        "peak": svc_peak,
        "tray_ui": tray_stats,
        "combined_peak": combine_service_and_tray(svc_peak, tray_stats),
        "m5_process_kill_restart_ms": m5_kill_stats,
    }
    Path("demo/m4_agent_cpu_ram.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    render_m4_chart(result, Path("demo/m4_agent_cpu_ram_chart.png"))
    summary_out = {
        "host": result["host"],
        "idle": {k: v for k, v in svc_idle.items() if k != "samples"},
        "peak": {k: v for k, v in svc_peak.items() if k != "samples"},
        "tray_ui": {k: v for k, v in tray_stats.items() if k != "samples"},
        "combined_peak": result["combined_peak"],
        "m5_process_kill_restart_ms": m5_kill_stats,
    }
    print(json.dumps(summary_out, indent=2, ensure_ascii=False))
