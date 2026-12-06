"""
OpenGuard Kids - Dịch vụ nền Windows Service & Bộ điều phối Agent (M5).
Phân hệ: agent/service.py (TV1 - Thức).

Tuân thủ:
- Lắp ghép hoàn chỉnh LocalDNSProxy + TimeTracker + ScheduleMatrix +
  WarningManager + AppBlocker + ClockGuard + LocalCache + NamedPipeServer
  và kết nối tới /server trên Cloud VPS qua OGK_SERVER_URL.
- Vượt rào Session 0 Isolation: ủy quyền thao tác phiên user qua Named Pipe
  và dự phòng WTSDisconnectSession khi không có phiên UI đang mở.
- Chịu lỗi M5: vận hành offline theo cached_policy trong SQLite khi mất
  mạng/Server ngừng hoạt động và hỗ trợ chạy dưới quyền SYSTEM của SCM.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib
import json
import logging
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence

import requests

# Đảm bảo thư mục gốc repo luôn nằm trong sys.path khi pythonservice.exe
# của Windows SCM nạp trực tiếp tệp agent/service.py từ C:\Windows\System32.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:  # pragma: no cover
    sys.path.insert(0, _REPO_ROOT)

from agent.core.clock_guard import ClockCheckResult, ClockGuard  # noqa: E402
from agent.core.config import (  # noqa: E402
    DEFAULT_SERVER_URL,
    AgentConfig,
    AgentConfigManager,
    normalize_server_url,
)
from agent.core.schedule_matrix import ScheduleMatrix  # noqa: E402
from agent.core.time_tracker import TimeTracker  # noqa: E402
from agent.core.warning import WarningManager  # noqa: E402
from agent.enforcers.app_blocker import AppBlocker  # noqa: E402
from agent.enforcers.lock import LockResult, ScreenLocker  # noqa: E402
from agent.ipc.pipe_server import (  # noqa: E402
    IpcNotification,
    NamedPipeServer,
)
from agent.network.dns_proxy import LocalDNSProxy  # noqa: E402
from agent.storage.acl_manager import apply_directory_acl  # noqa: E402
from agent.storage.local_cache import (  # noqa: E402
    LocalCache,
    default_data_dir,
)

logger = logging.getLogger("OGK-Service")

SERVICE_NAME: str = "OpenGuardKidsAgent"
SERVICE_DISPLAY_NAME: str = "OpenGuard Kids Protection Service"
SERVICE_DESCRIPTION: str = (
    "Dich vu bao ve tre em va quan ly thoi gian OpenGuard Kids."
)

STATE_KEY_ACTIVE_DATE: str = "active_usage_date"
STATE_KEY_ACTIVE_SECONDS: str = "active_usage_seconds"
_INVALID_SESSION_ID: int = 0xFFFFFFFF


def _get_windll() -> Any:
    """Trả về ctypes.windll trên Windows hoặc None ở hệ điều hành khác."""
    return getattr(ctypes, "windll", None)


def wts_disconnect_active_session(*, windll: Any | None = None) -> bool:
    """Ngắt phiên Console đang hoạt động để khóa màn hình từ Session 0."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    session_id = int(dll.kernel32.WTSGetActiveConsoleSessionId())
    if session_id == _INVALID_SESSION_ID:
        return False
    ok = int(dll.wtsapi32.WTSDisconnectSession(0, session_id, False))
    return ok != 0


class AgentServiceCoordinator:
    """Bộ điều phối trung tâm của OpenGuard Kids Windows Service."""

    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        config_manager: AgentConfigManager | None = None,
        cache: LocalCache | None = None,
        clock_guard: ClockGuard | None = None,
        time_tracker: TimeTracker | None = None,
        schedule: ScheduleMatrix | None = None,
        warning_manager: WarningManager | None = None,
        app_blocker: AppBlocker | None = None,
        dns_proxy: LocalDNSProxy | None = None,
        pipe_server: NamedPipeServer | None = None,
        screen_locker: ScreenLocker | None = None,
        http_get: Callable[..., Any] | None = None,
        comm_sync_fn: (
            Callable[[AgentConfig], Mapping[str, Any] | None] | None
        ) = None,
        fallback_lock_fn: Callable[[], bool] = wts_disconnect_active_session,
        acl_applier: Callable[[str | Path], Any] = apply_directory_acl,
    ) -> None:
        """Khởi tạo bộ điều phối Service với đầy đủ phân hệ hoặc mock."""
        self._data_dir = (
            default_data_dir() if data_dir is None else Path(data_dir)
        )
        self._config_manager = (
            config_manager
            if config_manager is not None
            else AgentConfigManager(self._data_dir / "config.json")
        )
        self._cache = (
            cache
            if cache is not None
            else LocalCache(self._data_dir / "agent.db")
        )
        self._clock_guard = (
            clock_guard
            if clock_guard is not None
            else ClockGuard(cache=self._cache)
        )
        self._schedule = (
            schedule if schedule is not None else ScheduleMatrix.allow_all()
        )
        self._warning_manager = (
            warning_manager
            if warning_manager is not None
            else WarningManager()
        )
        self._app_blocker = (
            app_blocker if app_blocker is not None else AppBlocker()
        )
        self._dns_proxy = (
            dns_proxy if dns_proxy is not None else LocalDNSProxy()
        )
        self._http_get = requests.get if http_get is None else http_get
        self._comm_sync_fn = comm_sync_fn
        self._fallback_lock_fn = fallback_lock_fn
        self._acl_applier = acl_applier

        self._lock = threading.RLock()
        self._config: AgentConfig | None = None
        self._latest_user_idle_sec: float = 0.0
        self._user_session_active: bool = False
        self._server_online: bool = False
        self._manual_locked: bool = False
        self._last_clock_tamper_notified: bool = False
        self._pending_lock_reason: str = "Time limit reached"
        self._pending_command_id: str = ""
        self._active_date: str = (
            self._clock_guard.effective_local_now().date().isoformat()
        )
        self._loop_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        self._time_tracker = (
            time_tracker
            if time_tracker is not None
            else TimeTracker(idle_provider=self._read_user_idle)
        )
        self._pipe_server = (
            pipe_server
            if pipe_server is not None
            else NamedPipeServer(
                cache=self._cache,
                status_provider=self.get_status_snapshot,
                on_user_idle=self._update_user_idle,
                on_lock_ack=self._handle_user_lock_ack,
            )
        )
        self._screen_locker = (
            screen_locker
            if screen_locker is not None
            else ScreenLocker(lock_fn=self._perform_lock)
        )

    @property
    def config(self) -> AgentConfig | None:
        """Trả về cấu hình Agent hiện hành sau bootstrap."""
        return self._config

    @property
    def cache(self) -> LocalCache:
        """Trả về đối tượng LocalCache (agent.db) của Service."""
        return self._cache

    @property
    def pipe_server(self) -> NamedPipeServer:
        """Trả về NamedPipeServer dùng cho giao tiếp Session 0."""
        return self._pipe_server

    @property
    def dns_proxy(self) -> LocalDNSProxy:
        """Trả về LocalDNSProxy đang tích hợp trong Service."""
        return self._dns_proxy

    @property
    def server_online(self) -> bool:
        """Trả về True nếu nhịp kiểm tra /health gần nhất thành công."""
        return self._server_online

    def _read_user_idle(self) -> float:
        """Đọc thời gian nhàn rỗi gần nhất do User Session báo cáo."""
        with self._lock:
            return self._latest_user_idle_sec

    def _update_user_idle(self, idle_seconds: float) -> None:
        """Cập nhật thời gian nhàn rỗi nhận qua Named Pipe."""
        with self._lock:
            self._latest_user_idle_sec = max(0.0, float(idle_seconds))
            self._user_session_active = True

    def _handle_user_lock_ack(self, command_id: str, locked: bool) -> None:
        """Ghi nhận kết quả khóa màn hình từ phiên User Session."""
        logger.info(
            "User session lock ACK: command_id=%s locked=%s",
            command_id,
            locked,
        )

    def _perform_lock(self) -> bool:
        """Ủy quyền khóa qua Named Pipe hoặc dự phòng WTSDisconnect."""
        with self._lock:
            user_active = self._user_session_active
            reason = self._pending_lock_reason
            cmd_id = self._pending_command_id

        if user_active:
            self._pipe_server.request_user_lock(reason, command_id=cmd_id)
            return True
        return bool(self._fallback_lock_fn())

    def _trigger_lock(
        self,
        reason: str,
        *,
        command_id: str = "",
    ) -> LockResult:
        """Thực thi khóa máy, lưu sự kiện screen_locked và trả LockResult."""
        with self._lock:
            self._pending_lock_reason = reason
            self._pending_command_id = command_id
        result = self._screen_locker.lock_now(reason, command_id=command_id)
        payload = result.to_event_payload()
        self._cache.enqueue_event(
            str(payload["event_type"]),
            str(payload["subject"]),
            duration_sec=0,
            timestamp=str(payload["timestamp"]),
        )
        return result

    def _handle_clock_tamper(self, clock_res: ClockCheckResult) -> None:
        """Xử lý phát hiện chỉnh đồng hồ: không cộng quota & khóa máy ngay."""
        with self._lock:
            already_notified = self._last_clock_tamper_notified
            self._last_clock_tamper_notified = True

        if not already_notified:
            ev = clock_res.to_event_payload()
            self._cache.enqueue_event(
                str(ev["event_type"]),
                str(ev["subject"]),
                duration_sec=0,
                timestamp=str(ev["timestamp"]),
            )
            self._pipe_server.push_block_reason(
                subject="system_clock",
                block_type="Bảo vệ đồng hồ",
                reason=clock_res.reason,
                actor="Hệ thống OpenGuard Kids",
            )
            self._trigger_lock(clock_res.reason)

    def _sync_daily_limit_for_day(self, policy: Mapping[str, Any]) -> None:
        """Chọn hạn mức ngày thường hoặc cuối tuần dựa vào giờ tin cậy."""
        now_local = self._clock_guard.effective_local_now()
        is_weekend = now_local.weekday() >= 5
        minutes = int(
            policy["weekend_limit_minutes"]
            if is_weekend
            else policy["daily_limit_minutes"]
        )
        self._time_tracker.set_daily_limit(float(minutes) * 60.0)

    def bootstrap(self) -> AgentConfig:
        """Khởi tạo ACL, nạp config Cloud/Local và khôi phục cache offline."""
        self._acl_applier(self._data_dir)
        cfg = self._config_manager.load()
        self._config = cfg

        # Miễn chặn tên miền Cloud VPS trong DNS Proxy để Agent luôn kết nối
        self._dns_proxy.replace_whitelisted_domains([cfg.server_hostname])

        cached_policy = self._cache.load_policy()
        if cached_policy is not None:
            self.apply_policy(cached_policy, persist=False)

        today_str = self._clock_guard.effective_local_now().date().isoformat()
        self._active_date = today_str
        saved_date = self._cache.get_state(STATE_KEY_ACTIVE_DATE)
        saved_secs = self._cache.get_float_state(STATE_KEY_ACTIVE_SECONDS)
        if (
            saved_date == today_str
            and saved_secs is not None
            and saved_secs > 0
        ):
            self._time_tracker._active_seconds = saved_secs

        return cfg

    def apply_policy(
        self,
        policy: Mapping[str, Any],
        *,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Áp dụng chính sách lên Tracker, Schedule, Blocker và DNS Proxy."""
        normalized = (
            self._cache.save_policy(policy) if persist else dict(policy)
        )
        self._sync_daily_limit_for_day(normalized)

        matrix_raw = str(normalized["schedule_matrix"])
        self._schedule = ScheduleMatrix.from_encoded(matrix_raw)
        self._app_blocker.update_blocked_hashes(
            normalized.get("blocked_app_hashes", [])
        )

        whitelist: list[str] = []
        if self._config is not None:
            whitelist.append(self._config.server_hostname)
        for domain in normalized.get("whitelist_domains", []):
            clean = str(domain).strip().lower()
            if clean:
                whitelist.append(clean)
        self._dns_proxy.replace_whitelisted_domains(whitelist)

        if "blocked_domains" in policy:
            blocked = [
                str(domain).strip().lower()
                for domain in normalized.get("blocked_domains", [])
                if str(domain).strip()
            ]
            self._dns_proxy.replace_blocked_domains(blocked)

        return normalized

    def sync_cloud_health(self) -> bool:
        """Kiểm tra /health từ Cloud VPS, đồng bộ UTC và kích hoạt comm."""
        cfg = (
            self._config
            if self._config is not None
            else self._config_manager.load()
        )
        self._config = cfg
        health_url = f"{cfg.server_url}/health"

        try:
            resp = self._http_get(health_url, timeout=5.0)
            if int(resp.status_code) != 200:
                raise OSError(f"Unexpected status code: {resp.status_code}")
            payload = resp.json()
        except (requests.RequestException, OSError, ValueError) as exc:
            logger.warning(
                "Cloud server unreachable (%s): %s", health_url, exc
            )
            self._server_online = False
            if (
                cfg.fail_mode == "fail_closed"
                and self._cache.load_policy() is None
            ):
                self._trigger_lock(
                    "Mất kết nối máy chủ ở chế độ fail_closed và chưa có "
                    "chính sách cục bộ."
                )
            return False

        self._server_online = True
        if isinstance(payload, Mapping) and payload.get("timestamp"):
            clock_res = self._clock_guard.sync_server_time(
                str(payload["timestamp"])
            )
            if clock_res.tampered:
                self._handle_clock_tamper(clock_res)

        if self._comm_sync_fn is not None:
            new_policy = self._comm_sync_fn(cfg)
            if new_policy is not None:
                self.apply_policy(new_policy, persist=True)

        return True

    def get_status_snapshot(self) -> dict[str, Any]:
        """Trả về trạng thái thời gian & chính sách minh bạch cho Tray UI."""
        now_local = self._clock_guard.effective_local_now()
        cfg = self._config
        return {
            "device_id": cfg.device_id if cfg is not None else None,
            "server_url": (
                cfg.server_url if cfg is not None else DEFAULT_SERVER_URL
            ),
            "server_online": self._server_online,
            "policy_version": self._cache.get_policy_version(),
            "active_seconds": round(self._time_tracker.active_seconds, 1),
            "remaining_seconds": self._time_tracker.remaining_seconds,
            "curfew_remaining_seconds": (
                self._schedule.seconds_until_curfew(now_local)
            ),
            "is_curfew_now": not self._schedule.is_allowed_at(now_local),
            "is_idle": self._time_tracker.is_idle,
            "manual_locked": self._manual_locked,
            "pending_events": self._cache.count_pending_events(),
            "pending_requests": len(self._cache.list_pending_requests()),
        }

    def run_once(self) -> dict[str, Any]:
        """Chạy một chu kỳ giám sát đồng hồ, thời lượng, cảnh báo & app."""
        clock_res = self._clock_guard.check()
        if clock_res.tampered:
            self._handle_clock_tamper(clock_res)
            return {
                "clock_tampered": True,
                "locked": True,
                "warnings": 0,
                "blocked_apps": 0,
                "active_seconds": self._time_tracker.active_seconds,
            }
        with self._lock:
            self._last_clock_tamper_notified = False

        now_local = self._clock_guard.effective_local_now()
        today_str = now_local.date().isoformat()
        if today_str != self._active_date:
            self._active_date = today_str
            self._time_tracker.reset_daily()
            self._warning_manager.reset()
            cached = self._cache.load_policy()
            if cached is not None:
                self._sync_daily_limit_for_day(cached)

        snapshot = self._time_tracker.tick()
        self._cache.set_state(STATE_KEY_ACTIVE_DATE, self._active_date)
        self._cache.set_float_state(
            STATE_KEY_ACTIVE_SECONDS, snapshot.active_seconds
        )

        events = self._warning_manager.evaluate_policy(
            schedule=self._schedule,
            quota_remaining_sec=snapshot.remaining_seconds,
            now_dt=now_local,
        )
        locked = False
        for ev in events:
            self._pipe_server.push_warning(ev)
            if ev.event_kind == "lock_due":
                self._trigger_lock(ev.reason)
                locked = True

        violations = self._app_blocker.scan_once()
        for rec in violations:
            ev_payload = rec.to_event_payload()
            self._cache.enqueue_event(
                str(ev_payload["event_type"]),
                str(ev_payload["subject"]),
                duration_sec=0,
                timestamp=str(ev_payload["timestamp"]),
                sha256=str(ev_payload["sha256"]),
            )
            self._pipe_server.push_block_reason(
                subject=rec.subject,
                block_type="Ứng dụng",
                reason=(
                    f"Ứng dụng '{rec.subject}' nằm trong danh sách cấm của "
                    "Phụ huynh."
                ),
                actor="Phụ huynh",
            )

        return {
            "clock_tampered": False,
            "locked": locked,
            "warnings": len(events),
            "blocked_apps": len(violations),
            "active_seconds": snapshot.active_seconds,
        }

    def handle_remote_command(
        self,
        message: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Thực thi lệnh khẩn cấp từ WebSocket Server và trả bản tin ACK."""
        start = time.perf_counter()
        action = str(message.get("action", "")).strip().upper()
        raw_params = message.get("params")
        params: Mapping[str, Any] = (
            raw_params if isinstance(raw_params, Mapping) else {}
        )
        command_id = str(
            message.get("command_id") or params.get("command_id") or ""
        )

        if action == "LOCK_NOW":
            reason = str(
                message.get("reason")
                or params.get("reason")
                or "Phụ huynh yêu cầu khóa màn hình ngay lập tức."
            )
            with self._lock:
                self._manual_locked = True
            self._pipe_server.push_block_reason(
                subject="workstation",
                block_type="Lệnh khẩn cấp",
                reason=reason,
                actor="Phụ huynh",
            )
            lock_res = self._trigger_lock(reason, command_id=command_id)
            return lock_res.to_ack_payload()

        if action == "UNLOCK":
            with self._lock:
                self._manual_locked = False
            self._warning_manager.reset()
            self._pipe_server.push_notification(
                IpcNotification(
                    kind="unlocked",
                    title="Đã mở khóa thiết bị",
                    message="Phụ huynh đã cho phép tiếp tục sử dụng máy.",
                )
            )
            status = "EXECUTED"
        elif action in {"GRANT_TIME", "EXTEND_TIME"}:
            mins_raw = params.get(
                "extra_minutes",
                params.get(
                    "minutes", message.get("extra_minutes", 15)
                ),
            )
            extra_minutes = int(mins_raw)
            if extra_minutes <= 0:
                status = "FAILED"
            else:
                self._time_tracker.grant_extra_time(
                    float(extra_minutes) * 60.0
                )
                with self._lock:
                    self._manual_locked = False
                self._warning_manager.reset()
                self._pipe_server.push_notification(
                    IpcNotification(
                        kind="grant_time",
                        title=f"Được thưởng thêm {extra_minutes} phút",
                        message=(
                            f"Phụ huynh vừa cộng thêm {extra_minutes} phút "
                            "thời gian sử dụng."
                        ),
                    )
                )
                status = "EXECUTED"
        elif action == "SYNC_POLICY":
            status = "EXECUTED" if self.sync_cloud_health() else "FAILED"
        else:
            status = "FAILED"

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "type": "ACK",
            "command_id": command_id,
            "status": status,
            "execution_latency_ms": latency_ms,
            "timestamp": self._clock_guard.effective_utc_now()
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        }

    def run_loop(
        self,
        *,
        interval_sec: float = 1.0,
        health_interval_sec: float = 60.0,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
    ) -> int:
        """Vòng lặp chính của Service điều phối giám sát và đồng bộ Cloud."""
        if interval_sec < 0 or health_interval_sec <= 0:
            raise ValueError("Invalid loop interval configuration.")

        self.bootstrap()
        evt = self._stop_event if stop_event is None else stop_event
        cycles = 0
        last_health = -health_interval_sec

        while not evt.is_set():
            now_mono = time.monotonic()
            if now_mono - last_health >= health_interval_sec:
                self.sync_cloud_health()
                last_health = now_mono

            self.run_once()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            evt.wait(interval_sec)

        return cycles

    def start_background(self, *, interval_sec: float = 1.0) -> None:
        """Khởi chạy Pipe Server và vòng lặp điều phối trên luồng nền."""
        with self._lock:
            if self._loop_thread is not None and self._loop_thread.is_alive():
                return
            self._stop_event.clear()
            self._pipe_server.start()
            self._loop_thread = threading.Thread(
                target=self.run_loop,
                kwargs={
                    "interval_sec": interval_sec,
                    "stop_event": self._stop_event,
                },
                name="OGK-ServiceLoop",
                daemon=True,
            )
            self._loop_thread.start()

    def stop_background(self, timeout_sec: float = 3.0) -> None:
        """Dừng vòng lặp điều phối và Named Pipe Server an toàn."""
        self._stop_event.set()
        with self._lock:
            thread = self._loop_thread
            self._loop_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
        self._pipe_server.stop(timeout_sec=timeout_sec)


class WindowsServiceRunner:
    """Lớp bọc tách logic điều phối SvcDoRun/SvcStop khỏi pywin32."""

    def __init__(
        self,
        coordinator: AgentServiceCoordinator | None = None,
    ) -> None:
        """Khởi tạo bộ chạy dịch vụ gắn với AgentServiceCoordinator."""
        self._coordinator = (
            coordinator
            if coordinator is not None
            else AgentServiceCoordinator()
        )
        self._stop_event = threading.Event()

    @property
    def coordinator(self) -> AgentServiceCoordinator:
        """Trả về AgentServiceCoordinator đang được quản lý."""
        return self._coordinator

    def stop(self) -> None:
        """Xử lý tín hiệu SvcStop từ Windows Service Control Manager."""
        self._stop_event.set()
        self._coordinator.stop_background()

    def run(
        self,
        *,
        interval_sec: float = 1.0,
        max_cycles: int | None = None,
    ) -> int:
        """Chạy dịch vụ trong SvcDoRun tới khi nhận tín hiệu SvcStop."""
        self._stop_event.clear()
        self._coordinator.pipe_server.start()
        try:
            cycles = self._coordinator.run_loop(
                interval_sec=interval_sec,
                stop_event=self._stop_event,
                max_cycles=max_cycles,
            )
        finally:
            self._coordinator.pipe_server.stop()
        return cycles


def create_win32_service_class(
    *,
    win32serviceutil_mod: Any | None = None,
    win32service_mod: Any | None = None,
    servicemanager_mod: Any | None = None,
) -> type[Any]:
    """Tạo động lớp win32serviceutil.ServiceFramework cho Windows SCM."""
    if (
        win32serviceutil_mod is None
        or win32service_mod is None
        or servicemanager_mod is None
    ):
        try:
            util_mod: Any = importlib.import_module("win32serviceutil")
            svc_mod: Any = importlib.import_module("win32service")
            mgr_mod: Any = importlib.import_module("servicemanager")
        except ImportError as exc:
            raise OSError(
                "pywin32 service modules are unavailable on this platform."
            ) from exc
    else:
        util_mod = win32serviceutil_mod
        svc_mod = win32service_mod
        mgr_mod = servicemanager_mod

    base_cls: type[Any] = util_mod.ServiceFramework

    class OpenGuardKidsService(base_cls):  # type: ignore[valid-type, misc]
        """Windows Service chính thức của OpenGuard Kids Agent."""

        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args: Any) -> None:
            """Khởi tạo ServiceFramework và bộ chạy WindowsServiceRunner."""
            super().__init__(args)
            self._runner = WindowsServiceRunner()

        def SvcStop(self) -> None:
            """Báo SCM trạng thái STOP_PENDING và dừng coordinator."""
            self.ReportServiceStatus(svc_mod.SERVICE_STOP_PENDING)
            self._runner.stop()

        def SvcDoRun(self) -> None:
            """Ghi Event Log khởi động và chạy vòng lặp bảo vệ chính."""
            mgr_mod.LogMsg(
                mgr_mod.EVENTLOG_INFORMATION_TYPE,
                mgr_mod.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self._runner.run()

    OpenGuardKidsService.__qualname__ = "OpenGuardKidsService"
    return OpenGuardKidsService


def _try_build_win32_service_class() -> type[Any] | None:
    """Khởi tạo lớp Win32 Service ở mức module để Windows SCM nạp được."""
    try:
        return create_win32_service_class()
    except OSError:
        return None


OpenGuardKidsService: type[Any] | None = _try_build_win32_service_class()


def main(argv: Sequence[str] | None = None) -> int:
    """Điểm nhập dòng lệnh hỗ trợ --console, --once và lệnh Win32 SCM."""
    parser = argparse.ArgumentParser(
        description="OpenGuard Kids Windows Service Agent"
    )
    parser.add_argument(
        "--console",
        action="store_true",
        help="Chạy trực tiếp trên console thay vì SCM",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Chạy đúng 1 chu kỳ bootstrap + sync + giám sát rồi thoát",
    )
    parser.add_argument(
        "--cycles",
        type=int,
        default=1,
        help="Số chu kỳ tối đa khi chạy --console",
    )
    parser.add_argument(
        "--server-url",
        default=None,
        help="Ghi đè OGK_SERVER_URL (Cloud VPS https://... hoặc Local)",
    )
    parser.add_argument(
        "--configure-url",
        default=None,
        help="Lưu OGK_SERVER_URL vào config.json cục bộ rồi thoát",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Thư mục dữ liệu cục bộ thay cho ProgramData",
    )
    args, remaining = parser.parse_known_args(list(argv) if argv else None)

    if args.configure_url:
        cfg_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
        url_cfg_mgr = AgentConfigManager(cfg_dir / "config.json")
        current = url_cfg_mgr.load()
        current.server_url = normalize_server_url(args.configure_url)
        url_cfg_mgr.save(current)
        return 0

    if args.console or args.once:
        data_dir = Path(args.data_dir) if args.data_dir else None
        env_override = (
            {"OGK_SERVER_URL": args.server_url}
            if args.server_url
            else None
        )
        cfg_mgr = (
            AgentConfigManager(
                (data_dir or default_data_dir()) / "config.json",
                env=env_override,
            )
            if env_override is not None or data_dir is not None
            else None
        )
        coordinator = AgentServiceCoordinator(
            data_dir=data_dir,
            config_manager=cfg_mgr,
        )
        if args.once:
            coordinator.bootstrap()
            online = coordinator.sync_cloud_health()
            summary = coordinator.run_once()
            summary["server_online"] = online
            print(json.dumps(summary, ensure_ascii=False))
            return 0
        coordinator.run_loop(interval_sec=0.0, max_cycles=args.cycles)
        return 0

    try:
        util_mod = importlib.import_module("win32serviceutil")
        service_cls = (
            OpenGuardKidsService
            if OpenGuardKidsService is not None
            else create_win32_service_class()
        )
    except (ImportError, OSError) as exc:
        logger.error("Windows SCM command unavailable: %s", exc)
        return 1

    sys.argv = [sys.argv[0], *remaining]
    util_mod.HandleCommandLine(service_cls)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
