"""
OpenGuard Kids - Dịch vụ nền Windows Service & Bộ điều phối Agent (M5).
Phân hệ: agent/service.py (TV1 - Thức).

Tuân thủ:
- Lắp ghép hoàn chỉnh LocalDNSProxy + TimeTracker + ScheduleMatrix +
  WarningManager + AppBlocker + ClockGuard + LocalCache + NamedPipeServer
  và kết nối tới /server trên Cloud VPS qua OGK_SERVER_URL.
- Vượt rào Session 0 Isolation: ủy quyền thao tác phiên user qua Named Pipe
  có TTL và dự phòng WTSDisconnectSession khi Tray UI bị tắt/không kết nối.
- Chịu lỗi M5 & M6: vận hành offline theo cached_policy, xử lý hết hạn sau
  offline_max_days (fail_open / fail_closed), tiếp tục đếm monotonic & khóa
  lặp lại khi trẻ lùi đồng hồ, hỗ trợ LocalSystem của Windows SCM.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib
import inspect
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import requests

# SCM chạy trực tiếp service.py từ System32 với Python ở chế độ cô lập.
if (_REPO_ROOT := str(Path(__file__).resolve().parents[1])) not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from agent.comm import (
    AgentWebSocketClient,
    EnrollClient,
    EnrollmentError,
    HeartbeatClient,
    TlsPinningConfig,
    build_pinned_requests_session,
    compute_device_fingerprint,
    resolve_default_tls_config,
)
from agent.core.clock_guard import ClockCheckResult, ClockGuard
from agent.core.config import (
    DEFAULT_SERVER_URL,
    AgentConfig,
    AgentConfigManager,
    hash_uninstall_recovery_code,
    normalize_server_url,
    parse_spki_pins,
)
from agent.core.group_budget import AppGroupBudgetTracker
from agent.core.schedule_matrix import ScheduleMatrix
from agent.core.time_tracker import TimeTracker
from agent.core.warning import WarningManager
from agent.enforcers.app_blocker import (
    AppBlocker,
    normalize_sha256,
)
from agent.enforcers.lock import LockResult, ScreenLocker
from agent.ipc.pipe_server import (
    IpcNotification,
    NamedPipeServer,
)
from agent.network.adapter_guard import (
    AdapterCheckRecord,
    AdapterGuard,
)
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.http_proxy import LocalHTTPProxy
from agent.storage.acl_manager import apply_directory_acl
from agent.storage.local_cache import (
    DEFAULT_SCHEDULE_MATRIX,
    LocalCache,
    default_data_dir,
    normalize_app_subject,
    to_second_level_domain,
)

logger = logging.getLogger("OGK-Service")
_DEFAULT_REQUESTS_GET = requests.get
_DEFAULT_REQUESTS_POST = requests.post

SERVICE_NAME: str = "OpenGuardKidsAgent"
SERVICE_DISPLAY_NAME: str = "OpenGuard Kids Protection Service"
SERVICE_DESCRIPTION: str = (
    "Dich vu bao ve tre em va quan ly thoi gian OpenGuard Kids."
)

STATE_KEY_ACTIVE_DATE: str = "active_usage_date"
STATE_KEY_ACTIVE_SECONDS: str = "active_usage_seconds"
STATE_KEY_BONUS_SECONDS: str = "active_bonus_seconds"
STATE_KEY_CACHED_REQUESTS: str = "cached_child_requests"
STATE_KEY_CACHED_AUDIT: str = "cached_child_audit_logs"
_TRANSPARENCY_CACHE_TTL_SEC: float = 15.0
STATE_KEY_LAST_ONLINE_UTC: str = "last_online_utc"
STATE_KEY_PARENT_BREAK_UNTIL: str = "parent_break_until_utc"
STATE_KEY_GROUP_USAGE: str = "app_group_usage_seconds"
STATE_KEY_PENDING_TASK_COMPLETIONS: str = "pending_task_completions"

DEFAULT_USER_SESSION_TTL_SEC: float = 15.0
DEFAULT_TAMPER_RELOCK_COOLDOWN_SEC: float = 5.0
DEFAULT_STATE_FLUSH_INTERVAL_SEC: float = 15.0
DEFAULT_BLOCK_NOTICE_COOLDOWN_SEC: float = 20.0
_SECONDS_PER_DAY: float = 86_400.0
_INVALID_SESSION_ID: int = 0xFFFFFFFF


def _is_child_request_validation_error(response: Any) -> bool:
    """Treat only FastAPI request-body validation errors as permanent."""
    try:
        payload = response.json()
    except (AttributeError, ValueError):
        return False
    if not isinstance(payload, dict):
        return False
    errors = payload.get("detail")
    return isinstance(errors, list) and bool(errors) and all(
        isinstance(error, dict)
        and isinstance(error.get("loc"), list)
        and error["loc"][:1] == ["body"]
        # A missing body can be a broken route binding. Keep it for retry.
        and not (
            error.get("type") == "missing" and error["loc"] == ["body"]
        )
        for error in errors
    )


def _get_windll() -> Any:
    """Trả về ctypes.windll trên Windows hoặc None ở hệ điều hành khác."""
    return getattr(ctypes, "windll", None)


def _format_dt_utc_iso(dt: Any) -> str:
    """Định dạng datetime UTC sang chuỗi ISO 8601 đuôi 'Z'."""
    return (
        dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )


def _parse_non_negative_int(raw: Any) -> int | None:
    """Chuyển đổi nguyên không âm an toàn (từ chối bool và chuỗi lỗi)."""
    if isinstance(raw, bool):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _parse_positive_int(raw: Any) -> int | None:
    """Chuyển đổi nguyên dương an toàn (từ chối bool và chuỗi lỗi)."""
    value = _parse_non_negative_int(raw)
    return value if value is not None and value > 0 else None


def _parse_iso_to_epoch(raw: Any) -> float | None:
    """Chuyển chuỗi ISO UTC sang epoch giây (hoặc None nếu lỗi/trống)."""
    if not raw or not isinstance(raw, str):
        return None
    from datetime import UTC, datetime

    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return float(dt.timestamp())


def _epoch_to_utc_iso(epoch: float) -> str:
    from datetime import UTC, datetime

    return _format_dt_utc_iso(datetime.fromtimestamp(epoch, tz=UTC))


def wts_disconnect_active_session(*, windll: Any | None = None) -> bool:
    """Ngắt phiên Console đang hoạt động để khóa màn hình từ Session 0."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    session_id = int(dll.kernel32.WTSGetActiveConsoleSessionId())
    if session_id == _INVALID_SESSION_ID:
        return False
    ok = int(dll.wtsapi32.WTSDisconnectSession(0, session_id, True))
    return ok != 0


def _apply_acl_or_warn(
    applier: Callable[[str | Path], Any],
    target_dir: str | Path,
) -> Any:
    """Áp dụng ACL và ghi cảnh báo rõ ràng nếu AclResult.applied là False."""
    res = applier(target_dir)
    if getattr(res, "applied", True) is False:
        logger.warning(
            "ACL not applied to %s: %s",
            target_dir,
            getattr(res, "message", "unknown"),
        )
    return res


def resolve_tls_config_for_agent(
    agent_config: AgentConfig | None = None,
    *,
    tls_config: TlsPinningConfig | None = None,
    verify_tls: bool = True,
    env: Mapping[str, str] | None = None,
) -> TlsPinningConfig:
    """Ưu tiên tls_config, sau đó AgentConfig (config.json), rồi env/LE."""
    if tls_config is not None:
        return tls_config
    if not verify_tls:
        return TlsPinningConfig(verify_tls=False)
    if agent_config is not None and agent_config.has_tls_pinning_settings:
        return resolve_default_tls_config(
            verify_tls=verify_tls,
            env=agent_config.to_tls_env_overrides(),
        )
    return resolve_default_tls_config(verify_tls=verify_tls, env=env)


@dataclass(frozen=True)
class ChildRequestFlushResult:
    """Tổng hợp kết quả đồng bộ yêu cầu NT3 lên POST /api/v1/requests."""

    requests_synced: int
    requests_dropped: int
    stopped_on_error: bool
    error: str = ""


class _ServiceWebSocketClient(AgentWebSocketClient):
    """Mở rộng AgentWebSocketClient của TV2 để bắt CHILD_REQUEST_RESPONSE."""

    def __init__(
        self,
        *args: Any,
        on_server_event: Callable[[Mapping[str, Any]], Any] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_server_event = on_server_event

    async def process_raw_message(self, raw_data: str | bytes) -> str | None:
        """Chuyển CHILD_REQUEST_RESPONSE; ủy quyền frame khác cho lớp cha."""
        text = (
            raw_data.decode("utf-8", errors="replace")
            if isinstance(raw_data, bytes)
            else raw_data
        )
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return await super().process_raw_message(raw_data)

        msg_type = (
            str(parsed.get("type", "")).strip().upper()
            if isinstance(parsed, Mapping)
            else ""
        )
        if msg_type in {
            "CHILD_REQUEST_RESPONSE",
            "TASK_ASSIGNED",
            "TASK_COMPLETED",
            "TASK_RESOLVED",
        }:
            if self._on_server_event is not None:
                try:
                    ev_res = self._on_server_event(parsed)
                    if inspect.isawaitable(ev_res):
                        await ev_res
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Server event handler failed (%s): %s",
                        msg_type,
                        exc,
                    )
            return None
        return await super().process_raw_message(raw_data)


_DNS_REASON_NT4_MAP: dict[str, tuple[str, str]] = {
    "blacklist": (
        "Trang web này nằm trong danh sách tạm khóa do Phụ huynh cài đặt.",
        "Quy tắc danh sách chặn của Phụ huynh",
    ),
    "quota_limited": (
        "Trang web này tạm khóa vì hôm nay em đã dùng hết thời gian cho phép.",
        "Quy tắc hạn mức thời gian của Phụ huynh",
    ),
    "schedule_limited": (
        "Trang web này tạm khóa vì đang ngoài khung giờ học/chơi cho phép.",
        "Quy tắc lịch sinh hoạt của Phụ huynh",
    ),
    "doh_resolver": (
        "Máy chủ DNS mã hóa (DoH) bị chặn để bảo vệ bộ lọc an toàn.",
        "Hệ thống bảo vệ bộ lọc OpenGuard Kids",
    ),
    "url_path": (
        "Đường dẫn trang web này đang được Phụ huynh tạm hạn chế.",
        "Quy tắc lọc đường dẫn (HTTP Proxy) của Phụ huynh",
    ),
    "quota_exceeded": (
        "Trang web này tạm khóa vì hôm nay em đã dùng hết thời gian cho phép.",
        "Quy tắc hạn mức thời gian của Phụ huynh",
    ),
    "schedule_restricted": (
        "Trang web này tạm khóa vì đang ngoài khung giờ học/chơi cho phép.",
        "Quy tắc lịch sinh hoạt của Phụ huynh",
    ),
}


def has_logged_in_console_user(wts_module: Any | None = None) -> bool:
    """Kiểm tra có phiên người dùng Windows đang đăng nhập tại console."""
    try:
        wts = (
            importlib.import_module("win32ts")
            if wts_module is None
            else wts_module
        )
        sid = int(wts.WTSGetActiveConsoleSessionId())
        if sid == 0xFFFFFFFF:
            return False
        user = wts.WTSQuerySessionInformation(0, sid, wts.WTSUserName)
        return bool(str(user or "").strip())
    except (ImportError, OSError):
        return False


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
        http_proxy: LocalHTTPProxy | None = None,
        pipe_server: NamedPipeServer | None = None,
        screen_locker: ScreenLocker | None = None,
        http_get: Callable[..., Any] | None = None,
        http_post: Callable[..., Any] | None = None,
        comm_sync_fn: (
            Callable[[AgentConfig], Mapping[str, Any] | None] | None
        ) = None,
        tls_config: TlsPinningConfig | None = None,
        enroll_client: EnrollClient | None = None,
        heartbeat_client: HeartbeatClient | None = None,
        ws_client: AgentWebSocketClient | None = None,
        adapter_guard: AdapterGuard | None = None,
        manage_comm: bool = True,
        manage_adapter_guard: bool = False,
        require_tray: bool = False,
        tray_startup_timeout_sec: float = 30.0,
        console_user_checker: Callable[[], bool] = has_logged_in_console_user,
        device_fingerprint: str | None = None,
        fallback_lock_fn: Callable[[], bool] = wts_disconnect_active_session,
        acl_applier: Callable[[str | Path], Any] | None = None,
        manage_dns_proxy: bool = True,
        manage_http_proxy: bool = False,
        user_session_ttl_sec: float = DEFAULT_USER_SESSION_TTL_SEC,
        tamper_relock_cooldown_sec: float = (
            DEFAULT_TAMPER_RELOCK_COOLDOWN_SEC
        ),
        state_flush_interval_sec: float = DEFAULT_STATE_FLUSH_INTERVAL_SEC,
        block_notice_cooldown_sec: float = DEFAULT_BLOCK_NOTICE_COOLDOWN_SEC,
        mono_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Khởi tạo bộ điều phối Service với đầy đủ phân hệ hoặc mock."""
        if (
            user_session_ttl_sec < 0
            or tamper_relock_cooldown_sec < 0
            or state_flush_interval_sec < 0
            or block_notice_cooldown_sec < 0
        ):
            raise ValueError("Service timing intervals must be non-negative.")

        self._data_dir = (
            default_data_dir() if data_dir is None else Path(data_dir)
        )
        self._acl_applier = (
            apply_directory_acl if acl_applier is None else acl_applier
        )
        self._config_manager = (
            config_manager
            if config_manager is not None
            else AgentConfigManager(
                self._data_dir / "config.json",
                acl_applier=self._acl_applier,
            )
        )
        if cache is not None:
            self._cache = cache
        else:
            db_path = self._data_dir / "agent.db"
            try:
                self._cache = LocalCache(db_path)
            except sqlite3.OperationalError:
                self._acl_applier(self._data_dir)
                self._cache = LocalCache(db_path)
        self._state_flush_interval_sec = float(state_flush_interval_sec)
        self._clock_guard = (
            clock_guard
            if clock_guard is not None
            else ClockGuard(
                cache=self._cache,
                persist_interval_sec=self._state_flush_interval_sec,
            )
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
        self._group_tracker = AppGroupBudgetTracker()
        self._dns_proxy = (
            dns_proxy if dns_proxy is not None else LocalDNSProxy()
        )
        self._http_proxy = http_proxy
        self._manage_http_proxy = bool(manage_http_proxy)
        self._http_get = (
            _DEFAULT_REQUESTS_GET if http_get is None else http_get
        )
        self._http_post = (
            _DEFAULT_REQUESTS_POST if http_post is None else http_post
        )
        self._child_request_flush_lock = threading.Lock()
        self._comm_sync_fn = comm_sync_fn
        self._explicit_tls_config = tls_config is not None
        self._tls_config = resolve_default_tls_config(tls_config)
        self._enroll_client = enroll_client
        self._heartbeat_client = heartbeat_client
        self._ws_client = ws_client
        self._adapter_guard = adapter_guard
        self._manage_comm = bool(manage_comm)
        self._manage_adapter_guard = bool(manage_adapter_guard)
        self._device_fingerprint = (
            device_fingerprint.strip().lower()
            if device_fingerprint
            else None
        )
        self._fallback_lock_fn = fallback_lock_fn
        self._manage_dns_proxy = bool(manage_dns_proxy)
        self._user_session_ttl_sec = float(user_session_ttl_sec)
        self._tamper_relock_cooldown_sec = float(tamper_relock_cooldown_sec)
        self._mono_clock = mono_clock

        self._lock = threading.RLock()
        self._config: AgentConfig | None = None
        self._config_mtime_ns: int | None = None
        self._bound_owner: tuple[str | None, int | None] = (None, None)
        self._ws_device_id: str | None = None
        self._require_tray = require_tray
        self._tray_startup_timeout_sec = float(tray_startup_timeout_sec)
        self._console_user_checker = console_user_checker
        self._visible = threading.Event()
        self._tray_failed = threading.Event()
        self._tray_visible_ok: bool = False
        self._session_locked: bool = False
        self._commands = threading.RLock()
        self._profile_removed = threading.Event()
        self._refresh_lock = threading.Lock()
        self._lock_serial = threading.Lock()
        self._lock_ack = threading.Event()
        self._lock_success = False
        self._ack_id = ""
        self._ack_timeout = 2.5
        self._policy_lock_recorded: bool = False
        self._last_policy_lock_mono: float | None = None
        self._next_activity_cleanup = 0.0
        self._sync_thread: threading.Thread | None = None
        self._latest_user_idle_sec: float = 0.0
        self._foreground_app = ""
        self._user_session_active: bool = False
        self._last_user_sync_mono: float | None = None
        self._server_online: bool = False
        self._manual_locked: bool = False
        self._manual_lock_reason: str = (
            "Thiết bị đang ở trạng thái khóa từ xa của Phụ huynh."
        )
        self._last_manual_lock_mono: float | None = None
        self._pending_remote_lock: tuple[float, str, str] | None = None
        self._last_clock_tamper_notified: bool = False
        self._last_tamper_lock_mono: float | None = None
        self._last_state_flush_mono: float | None = None
        self._offline_expiry_notified: bool = False
        self._offline_fail_closed_locked: bool = False
        self._offline_fail_closed_reason: str = ""
        self._last_offline_lock_mono: float | None = None
        self._block_notice_cooldown_sec: float = float(
            block_notice_cooldown_sec
        )
        self._recent_block_notices: dict[tuple[str, str], float] = {}
        self._tray_disconnect_logged: bool = False
        self._pending_lock_reason: str = "Time limit reached"
        self._active_date: str = (
            self._clock_guard.effective_local_now().date().isoformat()
        )
        self._loop_thread: threading.Thread | None = None
        self._dns_thread: threading.Thread | None = None
        self._last_req_flush_thread: threading.Thread | None = None
        self._parent_break_until: float | None = None
        self._tasks: list[dict[str, Any]] = []
        self._notified_task_ids: set[int] = set()
        self._pending_task_completions: list[dict[str, Any]] = []
        self._transparency_cache_lock = threading.Lock()
        self._last_transparency_fetch_mono: float = -9999.0
        self._stop_event = threading.Event()

        self._time_tracker = (
            time_tracker
            if time_tracker is not None
            else TimeTracker(
                idle_provider=self._read_user_idle, clock=self._mono_clock
            )
        )
        self._pipe_server = (
            pipe_server
            if pipe_server is not None
            else NamedPipeServer(
                cache=self._cache,
                status_provider=self.get_status_snapshot,
                on_session=self._update_session,
                on_user_idle=self._update_user_idle,
                on_foreground_app=self._update_foreground_app,
                on_lock_ack=self._handle_user_lock_ack,
                on_child_request=self._on_child_request_enqueued,
                on_complete_task=self._on_complete_task_ipc,
                transparency_data_provider=self.get_transparency_data,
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
    def group_tracker(self) -> AppGroupBudgetTracker:
        """Trả về bộ theo dõi ngân sách theo nhóm ứng dụng."""
        return self._group_tracker

    @property
    def http_proxy(self) -> LocalHTTPProxy | None:
        """Trả về LocalHTTPProxy tùy chọn (lọc theo đường dẫn URL)."""
        return self._http_proxy

    def is_parent_break_active(self) -> bool:
        """Kiểm tra chế độ tạm nghỉ của phụ huynh còn hiệu lực hay không."""
        with self._lock:
            until = self._parent_break_until
        if until is None:
            return False
        now_utc = self._clock_guard.effective_utc_now().timestamp()
        if now_utc < until:
            return True
        with self._lock:
            self._parent_break_until = None
        self._cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, "")
        return False

    @property
    def server_online(self) -> bool:
        """Trả về True nếu nhịp kiểm tra /health gần nhất thành công."""
        return self._server_online

    def _effective_utc_iso(self) -> str:
        """Trả về chuỗi ISO UTC tin cậy từ ClockGuard (chống giả mạo)."""
        return _format_dt_utc_iso(self._clock_guard.effective_utc_now())

    def _is_session_unlocked(self) -> bool:
        """Kiểm tra phiên người dùng đang mở khóa và mẫu IPC còn hiệu lực."""
        with self._lock:
            if not self._is_user_session_alive() or self._session_locked:
                return False
            return self._tray_visible_ok or not self._require_tray

    def _read_user_idle(self) -> float:
        """Đọc thời gian nhàn rỗi có cộng tuổi mẫu; khóa phiên dừng ngay."""
        with self._lock:
            if not self._is_session_unlocked():
                return float("inf")
            last_sync = self._last_user_sync_mono
            age = (
                0.0
                if last_sync is None
                else max(0.0, float(self._mono_clock()) - last_sync)
            )
            return self._latest_user_idle_sec + age

    def _update_session(self, visible: bool | None, active: bool) -> None:
        with self._lock:
            self._tray_visible_ok = visible is True
            self._session_locked = not active
            if visible is False:
                self._tray_failed.set()

    def _update_foreground_app(self, name: str) -> None:
        try:
            subject = normalize_app_subject(name) if name else ""
        except ValueError:
            subject = ""
        with self._lock:
            prev = self._foreground_app
            self._foreground_app = subject
        if prev != subject:
            ts = self._effective_utc_iso()
            if prev:
                self._cache.enqueue_event(
                    "app_stop", prev, duration_sec=0, timestamp=ts
                )
            if subject:
                self._cache.enqueue_event(
                    "app_start", subject, duration_sec=0, timestamp=ts
                )

    def _update_user_idle(self, idle_seconds: float) -> None:
        """Cập nhật thời gian nhàn rỗi và gia hạn TTL phiên User Session."""
        now_mono = float(self._mono_clock())
        with self._lock:
            self._latest_user_idle_sec = max(0.0, float(idle_seconds))
            self._user_session_active = True
            self._last_user_sync_mono = now_mono
            self._tray_disconnect_logged = False
            if self._tray_visible_ok:
                self._visible.set()

    def _is_user_session_alive(self) -> bool:
        """Kiểm tra Tray UI có còn đồng bộ trong hạn TTL hay đã bị tắt."""
        now_mono = float(self._mono_clock())
        disconnected = False
        with self._lock:
            if (
                not self._user_session_active
                or self._last_user_sync_mono is None
            ):
                return False
            elapsed = now_mono - self._last_user_sync_mono
            if elapsed > self._user_session_ttl_sec:
                self._user_session_active = False
                if not self._tray_disconnect_logged:
                    self._tray_disconnect_logged = True
                    disconnected = True
        if disconnected:
            logger.warning(
                "User Session Tray UI disconnected (TTL %.1fs).",
                self._user_session_ttl_sec,
            )
            return False
        return True

    def _handle_user_lock_ack(self, command_id: str, locked: bool) -> None:
        """Ghi nhận kết quả khóa màn hình từ phiên User Session."""
        with self._lock:
            if command_id and command_id == self._ack_id:
                self._lock_success = locked
                self._lock_ack.set()
        logger.info(
            "User session lock ACK: command_id=%s locked=%s",
            command_id,
            locked,
        )

    def _perform_lock(self) -> bool:
        """Ủy quyền khóa qua Named Pipe (còn TTL) hoặc WTSDisconnect."""
        with self._lock:
            reason = self._pending_lock_reason

        if self._is_user_session_alive():
            cmd_id = uuid.uuid4().hex
            with self._lock:
                self._ack_id = cmd_id
                self._lock_success = False
                self._lock_ack.clear()
            try:
                self._pipe_server.request_user_lock(reason, command_id=cmd_id)
                confirmed = (
                    self._lock_ack.wait(self._ack_timeout)
                    and self._lock_success
                )
                if confirmed:
                    with self._lock:
                        self._session_locked = True
                return confirmed
            finally:
                with self._lock:
                    self._ack_id = ""
                self._pipe_server.cancel_user_lock(cmd_id)
        return bool(self._fallback_lock_fn())

    def _trigger_lock(
        self,
        reason: str,
        *,
        command_id: str = "",
        record_event: bool = True,
    ) -> LockResult:
        """Thực thi khóa máy, chỉ lưu sự kiện screen_locked khi đã xác nhận."""
        with self._lock_serial:
            with self._lock:
                self._pending_lock_reason = reason
            result = self._screen_locker.lock_now(
                reason, command_id=command_id
            )
        if record_event and result.locked:
            payload = result.to_event_payload()
            self._cache.enqueue_event(
                str(payload["event_type"]),
                str(payload["subject"]),
                duration_sec=0,
                timestamp=self._effective_utc_iso(),
            )
        return result

    def _handle_clock_tamper(self, clock_res: ClockCheckResult) -> bool:
        """Ghi sự kiện 1 lần nhưng vẫn khóa lặp lại theo cooldown khi lùi."""
        now_mono = float(self._mono_clock())
        with self._lock:
            already_notified = self._last_clock_tamper_notified
            last_lock = self._last_tamper_lock_mono
            should_relock = (
                not already_notified
                or last_lock is None
                or (now_mono - last_lock) >= self._tamper_relock_cooldown_sec
            )
            self._last_clock_tamper_notified = True
            if should_relock:
                self._last_tamper_lock_mono = now_mono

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

        if should_relock:
            return self._trigger_lock(
                clock_res.reason, record_event=not already_notified
            ).locked
        return False

    def _sync_daily_limit_for_day(self, policy: Mapping[str, Any]) -> None:
        """Chọn hạn mức ngày thường hoặc cuối tuần dựa vào giờ chính sách."""
        now_local = self._clock_guard.effective_local_now()
        is_weekend = now_local.weekday() >= 5
        minutes = int(
            policy["weekend_limit_minutes"]
            if is_weekend
            else policy["daily_limit_minutes"]
        )
        self._time_tracker.set_daily_limit(float(minutes) * 60.0)

    def _flush_runtime_state(
        self, *, force: bool = False, receipt: str = "", bonus: float = 0.0
    ) -> None:
        """Ghi active_date, active_seconds & bonus_seconds có tiết chế I/O."""
        now_mono = float(self._mono_clock())
        with self._lock:
            last_flush = self._last_state_flush_mono
            if (
                not force
                and self._state_flush_interval_sec > 0.0
                and last_flush is not None
                and (now_mono - last_flush) < self._state_flush_interval_sec
            ):
                return
            self._last_state_flush_mono = now_mono
            active_date = self._active_date

            data = {
                STATE_KEY_ACTIVE_DATE: active_date,
                STATE_KEY_ACTIVE_SECONDS: repr(
                    self._time_tracker.active_seconds
                ),
                STATE_KEY_BONUS_SECONDS: repr(
                    self._time_tracker.bonus_seconds + bonus
                ),
                STATE_KEY_GROUP_USAGE: json.dumps(
                    self._group_tracker.dump_usage(), ensure_ascii=False
                ),
                STATE_KEY_PARENT_BREAK_UNTIL: (
                    _epoch_to_utc_iso(self._parent_break_until)
                    if self._parent_break_until is not None
                    else ""
                ),
            }
            if receipt:
                data[receipt] = "1"
            self._cache.save_runtime(data)

    def flush_state(self) -> None:
        """Đẩy ngay toàn bộ trạng thái đồng hồ & thời gian xuống SQLite."""
        self._clock_guard.flush()
        self._flush_runtime_state(force=True)

    def _run_dns_proxy_thread(self) -> None:
        """Chạy LocalDNSProxy UDP loop an toàn trong luồng nền riêng."""
        try:
            self._dns_proxy.start()
        except OSError as exc:
            logger.warning(
                "LocalDNSProxy unavailable on %s:%s: %s",
                self._dns_proxy.host,
                self._dns_proxy.port,
                exc,
            )

    def start_dns_proxy(self, *, ready_timeout_sec: float = 0.5) -> None:
        """Khởi động LocalDNSProxy trên luồng nền và đợi bind socket xong."""
        if not self._manage_dns_proxy:
            return
        with self._lock:
            if self._dns_thread is not None and self._dns_thread.is_alive():
                return
            self._dns_thread = threading.Thread(
                target=self._run_dns_proxy_thread,
                name="OGK-DNSProxy",
                daemon=True,
            )
            thread = self._dns_thread
        thread.start()

        deadline = time.monotonic() + max(0.01, float(ready_timeout_sec))
        while thread.is_alive():
            if self._dns_proxy.wait_until_ready(timeout=0.02):
                break
            if time.monotonic() >= deadline:
                break

    def stop_dns_proxy(self, timeout_sec: float = 2.0) -> None:
        """Dừng LocalDNSProxy và đợi luồng UDP thoát hoàn toàn."""
        if not self._manage_dns_proxy:
            return
        self._dns_proxy.stop()
        with self._lock:
            thread = self._dns_thread
            self._dns_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)

    def _sync_tls_config_from_cfg(self, cfg: AgentConfig) -> None:
        """Đồng bộ _tls_config từ AgentConfig nếu caller không truyền cứng."""
        if not self._explicit_tls_config:
            self._tls_config = resolve_tls_config_for_agent(cfg)

    def _read_config_mtime_ns(self) -> int | None:
        try:
            return os.stat(self._config_manager.config_path).st_mtime_ns
        except OSError:
            return None

    def _reset_profile_runtime(self) -> None:
        self._manual_locked = False
        self._pending_remote_lock = None
        self._last_manual_lock_mono = None
        self._foreground_app = ""
        self._offline_fail_closed_locked = False
        self._time_tracker.reset_daily()
        self._time_tracker.set_daily_limit(None)
        self._group_tracker.reset_daily()
        self._group_tracker.configure(())
        self._parent_break_until = None
        self._tasks = []
        self._notified_task_ids.clear()
        self._pending_task_completions.clear()
        self._warning_manager.reset()
        self._policy_lock_recorded = False
        self._last_policy_lock_mono = None
        self._schedule = ScheduleMatrix.allow_all()
        self._app_blocker.configure_policy(
            mode="blocklist", blocked_hashes=(), app_rules=()
        )
        self._app_blocker.set_dynamic_blocked_names(())
        self._dns_proxy.drain_allowed_queries()
        self._dns_proxy.drain_blocked_events()
        self._dns_proxy.safesearch.enabled = True
        self._dns_proxy.replace_whitelisted_domains([])
        self._dns_proxy.replace_blocked_domains([])
        self._dns_proxy.replace_quota_limited_domains([])
        self._dns_proxy.replace_schedule_limited_domains([])
        if self._http_proxy is not None:
            self._http_proxy.drain_blocked_events()
            self._http_proxy.set_url_rules(())
            self._http_proxy.replace_whitelisted_domains([])
            self._http_proxy.replace_blocked_domains([])
            self._http_proxy.replace_quota_limited_domains([])
            self._http_proxy.replace_schedule_limited_domains([])

    def _apply_loaded_config(
        self, cfg: AgentConfig, *, start_live_comm: bool = False
    ) -> None:
        prev_owner = self._bound_owner
        new_owner = (cfg.device_id, cfg.child_id)
        self._config = cfg
        self._config_mtime_ns = self._read_config_mtime_ns()
        self._sync_tls_config_from_cfg(cfg)
        self._clock_guard.set_policy_timezone(cfg.policy_timezone)
        self._dns_proxy.set_server_url(cfg.server_url)
        if prev_owner != new_owner or not start_live_comm:
            self._dns_proxy.replace_whitelisted_domains([cfg.server_hostname])

        owner_changed = bool(
            prev_owner != (None, None)
            and prev_owner != new_owner
            and (prev_owner[0] is not None or prev_owner[1] is not None)
        )
        db_switched = (
            self._cache.bind_device(cfg.device_id, cfg.child_id)
            if cfg.device_id
            else False
        )
        if owner_changed or db_switched:
            if owner_changed and cfg.device_id and not db_switched:
                self._cache.purge_all_data()
                self._cache.bind_device(cfg.device_id, cfg.child_id)
            self._reset_profile_runtime()
        self._bound_owner = new_owner

        if (
            start_live_comm
            and self._manage_comm
            and self._comm_sync_fn is None
            and cfg.is_enrolled
        ):
            if (
                self._ws_client is not None
                and self._ws_device_id != cfg.device_id
            ):
                self._ws_client.stop(timeout_sec=1.0)
                self._ws_client = None
            self._ws_device_id = cfg.device_id
            self._get_ws_client().start()

    def _reload_config_if_changed(self) -> AgentConfig:
        mtime_ns = self._read_config_mtime_ns()
        if self._config is None or mtime_ns != self._config_mtime_ns:
            cfg = self._config_manager.load()
            self._apply_loaded_config(cfg, start_live_comm=True)
            return cfg
        return self._config

    def bootstrap(self) -> AgentConfig:
        """Khởi tạo ACL, nạp config Cloud/Local và khôi phục cache offline."""
        _apply_acl_or_warn(self._acl_applier, self._data_dir)
        cfg = self._config_manager.load()
        self._apply_loaded_config(cfg, start_live_comm=False)

        cached_policy = self._cache.load_policy()
        if cached_policy is not None:
            try:
                self.apply_policy(cached_policy, persist=False)
            except (ValueError, KeyError, TypeError) as exc:
                logger.warning(
                    "Ignored corrupted cached_policy during bootstrap: %s",
                    exc,
                )

        today_str = self._clock_guard.effective_local_now().date().isoformat()
        self._active_date = today_str
        saved_date = self._cache.get_state(STATE_KEY_ACTIVE_DATE)
        saved_secs = self._cache.get_float_state(STATE_KEY_ACTIVE_SECONDS)
        saved_bonus = self._cache.get_float_state(STATE_KEY_BONUS_SECONDS)
        if saved_date == today_str:
            active_val = saved_secs if saved_secs and saved_secs > 0 else 0.0
            bonus_val = (
                saved_bonus if saved_bonus and saved_bonus > 0 else 0.0
            )
            if active_val > 0 or bonus_val > 0:
                self._time_tracker.restore_state(
                    active_seconds=active_val,
                    bonus_seconds=bonus_val,
                )
            raw_group_usage = self._cache.get_state(STATE_KEY_GROUP_USAGE)
            if raw_group_usage:
                try:
                    loaded_groups = json.loads(raw_group_usage)
                    if isinstance(loaded_groups, Mapping):
                        self._group_tracker.restore_usage(loaded_groups)
                except ValueError:
                    pass

        saved_break = _parse_iso_to_epoch(
            self._cache.get_state(STATE_KEY_PARENT_BREAK_UNTIL)
        )
        if saved_break is not None:
            now_utc = self._clock_guard.effective_utc_now().timestamp()
            if saved_break > now_utc:
                self._parent_break_until = saved_break
            else:
                self._cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, "")

        raw_pending_tasks = self._cache.get_state(
            STATE_KEY_PENDING_TASK_COMPLETIONS
        )
        if raw_pending_tasks:
            try:
                loaded_pending = json.loads(raw_pending_tasks)
                if isinstance(loaded_pending, list):
                    self._pending_task_completions = [
                        dict(item)
                        for item in loaded_pending
                        if isinstance(item, Mapping)
                    ]
            except ValueError:
                pass

        return cfg

    def apply_policy(
        self,
        policy: Mapping[str, Any],
        *,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Kiểm định trước rồi lưu & áp dụng lên toàn bộ các phân hệ."""
        matrix_raw = str(
            policy.get("schedule_matrix", DEFAULT_SCHEDULE_MATRIX)
        )
        parsed_schedule = ScheduleMatrix.from_encoded(matrix_raw)
        validated_hashes = [
            normalize_sha256(str(item))
            for item in policy.get("blocked_app_hashes", [])
        ]
        app_mode = (
            str(policy.get("app_control_mode", "blocklist")).strip().lower()
            or "blocklist"
        )
        raw_app_rules = [
            r
            for r in policy.get("app_rules", [])
            if isinstance(r, Mapping)
        ]

        normalized = (
            self._cache.save_policy(policy) if persist else dict(policy)
        )
        self._sync_daily_limit_for_day(normalized)
        self._schedule = parsed_schedule
        self._app_blocker.configure_policy(
            mode=app_mode,
            blocked_hashes=validated_hashes,
            app_rules=raw_app_rules,
        )
        raw_budgets = normalized.get("app_group_budgets") or []
        if isinstance(raw_budgets, list):
            self._group_tracker.configure(raw_budgets)
        self._dns_proxy.safesearch.enabled = bool(
            normalized.get("safesearch_enforced", True)
        )

        whitelist: list[str] = []
        if self._config is not None:
            whitelist.append(self._config.server_hostname)
        for domain in normalized.get("whitelist_domains", []):
            clean = str(domain).strip().lower()
            if clean:
                whitelist.append(clean)
        self._dns_proxy.replace_whitelisted_domains(whitelist)

        blocked_domains = normalized.get("blocked_domains")
        blocked_clean: list[str] | None = None
        if blocked_domains is not None:
            blocked_clean = [
                str(domain).strip().lower()
                for domain in blocked_domains
                if str(domain).strip()
            ]
            self._dns_proxy.replace_blocked_domains(blocked_clean)
        quota_domains = normalized.get("quota_limited_domains")
        quota_clean: list[str] | None = None
        if quota_domains is not None:
            quota_clean = [
                str(d).strip().lower()
                for d in quota_domains
                if str(d).strip()
            ]
            self._dns_proxy.replace_quota_limited_domains(quota_clean)
        sched_domains = normalized.get("schedule_limited_domains")
        sched_clean: list[str] | None = None
        if sched_domains is not None:
            sched_clean = [
                str(d).strip().lower()
                for d in sched_domains
                if str(d).strip()
            ]
            self._dns_proxy.replace_schedule_limited_domains(sched_clean)
        sched_restricted = not self._schedule.is_allowed_at(
            self._clock_guard.effective_local_now()
        )
        self._dns_proxy.set_schedule_restricted(sched_restricted)
        if self._http_proxy is not None:
            self._http_proxy.replace_whitelisted_domains(whitelist)
            if blocked_clean is not None:
                self._http_proxy.replace_blocked_domains(blocked_clean)
            if quota_clean is not None:
                self._http_proxy.replace_quota_limited_domains(quota_clean)
            if sched_clean is not None:
                self._http_proxy.replace_schedule_limited_domains(sched_clean)
            self._http_proxy.set_schedule_restricted(sched_restricted)
            url_rules = normalized.get("url_filter_rules") or []
            if isinstance(url_rules, list):
                self._http_proxy.set_url_rules(url_rules)

        return normalized

    def _handle_cloud_offline(
        self,
        cfg: AgentConfig,
        health_url: str,
        exc: Exception,
    ) -> None:
        """Xử lý mất kết nối Cloud & quá hạn offline_max_days."""
        logger.warning("Cloud server unreachable (%s): %s", health_url, exc)
        self._server_online = False

        last_online = self._cache.get_float_state(STATE_KEY_LAST_ONLINE_UTC)
        now_utc = self._clock_guard.effective_utc_now().timestamp()
        offline_expired = cfg.is_offline_policy_expired(last_online, now_utc)

        lock_reason: str | None = None
        if cfg.fail_mode == "fail_closed":
            if self._cache.load_policy() is None:
                lock_reason = (
                    "Mất kết nối máy chủ ở chế độ fail_closed và chưa có "
                    "chính sách cục bộ."
                )
            elif offline_expired:
                lock_reason = (
                    f"Chính sách ngoại tuyến đã quá hạn {cfg.offline_max_days}"
                    " ngày mất kết nối máy chủ (fail_closed)."
                )

        if lock_reason is not None:
            now_mono = float(self._mono_clock())
            with self._lock:
                already_locked = self._offline_fail_closed_locked
                self._offline_fail_closed_locked = True
                self._offline_fail_closed_reason = lock_reason
                self._last_offline_lock_mono = now_mono
            if not already_locked:
                self._pipe_server.push_block_reason(
                    subject="offline_policy",
                    block_type="Chính sách ngoại tuyến",
                    reason=lock_reason,
                    actor="Hệ thống OpenGuard Kids",
                )
            self._trigger_lock(lock_reason, record_event=not already_locked)
        else:
            with self._lock:
                self._offline_fail_closed_locked = False
                self._last_offline_lock_mono = None
            if offline_expired and not self._offline_expiry_notified:
                self._offline_expiry_notified = True
                logger.warning(
                    "Offline policy exceeded %d days; continuing in "
                    "fail_open.",
                    cfg.offline_max_days,
                )
                self._pipe_server.push_notification(
                    IpcNotification(
                        kind="offline_expired",
                        title="Chính sách ngoại tuyến quá hạn",
                        message=(
                            "Thiết bị đã mất kết nối máy chủ quá "
                            f"{cfg.offline_max_days} ngày; tiếp tục áp dụng "
                            "chính sách đệm gần nhất (fail_open)."
                        ),
                        actor="Hệ thống OpenGuard Kids",
                    )
                )

    def _get_device_fingerprint(self) -> str:
        if self._device_fingerprint is None:
            self._device_fingerprint = compute_device_fingerprint()
        return self._device_fingerprint

    def _get_enroll_client(self) -> EnrollClient:
        if self._enroll_client is None:
            self._enroll_client = EnrollClient(
                self._config_manager, tls_config=self._tls_config
            )
        return self._enroll_client

    def _refresh_tokens(self) -> AgentConfig:
        with self._refresh_lock:
            cfg = self._config_manager.load()
            try:
                return self._get_enroll_client().refresh_tokens()
            except EnrollmentError as exc:
                if (
                    exc.status_code == 410
                    and exc.error_code == "PROFILE_REMOVED"
                    and self._config_manager.load().device_id == cfg.device_id
                ):
                    self._profile_removed.set()
                    self._cache.purge_all_data()
                    self._reset_profile_runtime()
                    self._config_manager.save(replace(
                        cfg, device_id=None, child_id=None, access_token=None,
                        refresh_token=None, hmac_secret=None,
                    ))
                raise

    def _on_hb_policy_updated(self, policy: dict[str, Any]) -> None:
        self.apply_policy(policy, persist=True)

    def _get_heartbeat_client(self) -> HeartbeatClient:
        if self._heartbeat_client is None:
            if self._config is not None:
                self._sync_tls_config_from_cfg(self._config)
            self._heartbeat_client = HeartbeatClient(
                self._config_manager,
                self._cache,
                clock_guard=self._clock_guard,
                tls_config=self._tls_config,
                device_fingerprint=self._get_device_fingerprint(),
                refresh_token_fn=self._refresh_tokens,
                on_policy_updated=self._on_hb_policy_updated,
            )
        return self._heartbeat_client

    def _post_child_request_http(
        self,
        cfg: AgentConfig,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, Any],
    ) -> Any:
        if self._http_post is _DEFAULT_REQUESTS_POST:
            if cfg.is_https and self._tls_config.has_custom_tls:
                with build_pinned_requests_session(self._tls_config) as sess:
                    return sess.post(
                        url, headers=headers, json=body, timeout=10.0
                    )
            return self._http_post(
                url,
                headers=headers,
                json=body,
                timeout=10.0,
                verify=self._tls_config.verify_tls,
            )
        return self._http_post(
            url, headers=headers, json=body, timeout=10.0
        )

    def flush_child_requests(
        self,
        config: AgentConfig | None = None,
        *,
        limit: int = 50,
        drop_invalid: bool = True,
    ) -> ChildRequestFlushResult:
        """Đồng bộ hàng đợi yêu cầu NT3 lên POST /api/v1/requests (TV1)."""
        with self._child_request_flush_lock:
            cfg = self._config_manager.load() if config is None else config
            if not cfg.is_enrolled:
                return ChildRequestFlushResult(0, 0, False)

            pending = self._cache.list_pending_requests(limit=limit)
            if not self._cache.belongs_to(cfg.device_id, cfg.child_id):
                return ChildRequestFlushResult(0, 0, True, "Device changed")
            if not pending:
                return ChildRequestFlushResult(0, 0, False)

            url = f"{cfg.api_base_url}/requests"
            active_cfg = cfg
            synced = 0
            dropped = 0
            last_error = ""

            def _headers(c: AgentConfig) -> dict[str, str]:
                return {
                    "Authorization": f"Bearer {c.access_token}",
                    "X-Device-Fingerprint": self._get_device_fingerprint(),
                }

            for row in pending:
                row_id = int(row["id"])
                req_type = str(row["request_type"])
                minutes = (
                    0
                    if req_type == "unblock"
                    else int(row["requested_minutes"])
                )
                body = {
                    "request_type": req_type,
                    "reason": str(row["reason"]),
                    "requested_minutes": minutes,
                    "target_subject": str(row["target_subject"]),
                }
                try:
                    resp = self._post_child_request_http(
                        active_cfg, url, _headers(active_cfg), body
                    )
                    if int(resp.status_code) == 401:
                        active_cfg = self._refresh_tokens()
                        if not cfg.same_binding(active_cfg):
                            raise EnrollmentError("Device changed")
                        resp = self._post_child_request_http(
                            active_cfg, url, _headers(active_cfg), body
                        )
                except Exception as exc:
                    logger.warning("Child request flush error: %s", exc)
                    logger.debug("Child request failure", exc_info=True)
                    return ChildRequestFlushResult(
                        synced, dropped, True, str(exc)
                    )

                code = int(resp.status_code)
                if code in (200, 201):
                    self._cache.mark_request_synced(row_id)
                    synced += 1
                elif (
                    code == 422
                    and drop_invalid
                    and _is_child_request_validation_error(resp)
                ):
                    logger.error(
                        "Dropped invalid child request (HTTP 422, id=%s)",
                        row_id,
                    )
                    self._cache.mark_request_synced(row_id)
                    dropped += 1
                    last_error = (
                        f"Child request rejected with HTTP 422 (id={row_id})"
                    )
                    self._pipe_server.push_notification(
                        IpcNotification(
                            kind="child_request_response",
                            title="Yêu cầu chưa hợp lệ",
                            message=(
                                "Yêu cầu em vừa gửi không đúng định dạng nên "
                                "máy chủ chưa tiếp nhận. Em hãy kiểm tra lại "
                                "tên trang/ứng dụng và lý do rồi gửi lại nhé."
                            ),
                            actor="Hệ thống OpenGuard Kids",
                            metadata={
                                "request_id": row_id,
                                "request_type": req_type,
                                "status": "invalid",
                            },
                        )
                    )
                else:
                    msg = f"Child request rejected with HTTP {code}"
                    logger.warning("%s (id=%s)", msg, row_id)
                    return ChildRequestFlushResult(synced, dropped, True, msg)

            return ChildRequestFlushResult(synced, dropped, False, last_error)

    def _flush_child_requests_once(self) -> None:
        """Xả hàng đợi yêu cầu NT3 lên Server an toàn (không làm lỗi Pipe)."""
        try:
            self.flush_child_requests()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Immediate child request flush failed: %s", exc)

    def _on_child_request_enqueued(self, req_info: dict[str, Any]) -> None:
        """Ghi sự kiện unlock_request (F3) và đẩy ngay yêu cầu NT3."""
        raw_subj = str(req_info.get("target_subject") or "").strip()
        if "." in raw_subj and not raw_subj.lower().endswith(".exe"):
            ev_subj = to_second_level_domain(raw_subj)
        else:
            ev_subj = raw_subj if raw_subj else "quota"
        self._cache.enqueue_event(
            "unlock_request",
            ev_subj,
            duration_sec=0,
            timestamp=self._effective_utc_iso(),
        )
        cfg = self._reload_config_if_changed()
        if self._manage_comm and self._comm_sync_fn is None and (
            cfg.is_enrolled
        ):
            thread = threading.Thread(
                target=self._flush_child_requests_once,
                name="OGK-ReqFlush",
                daemon=True,
            )
            self._last_req_flush_thread = thread
            thread.start()

    def _persist_pending_task_completions(self) -> None:
        with self._lock:
            raw = json.dumps(
                self._pending_task_completions, ensure_ascii=False
            )
        self._cache.set_state(STATE_KEY_PENDING_TASK_COMPLETIONS, raw)

    def _on_complete_task_ipc(self, task_id: int, child_note: str) -> None:
        """Nhận sự kiện trẻ bấm 'Đã hoàn thành' qua Named Pipe IPC."""
        with self._lock:
            for item in self._tasks:
                if int(item.get("id") or 0) == task_id:
                    item["status"] = "completed_pending"
                    item["child_note"] = child_note
            if not any(
                int(p.get("task_id") or 0) == task_id
                for p in self._pending_task_completions
            ):
                self._pending_task_completions.append(
                    {"task_id": task_id, "child_note": child_note}
                )
        self._persist_pending_task_completions()
        cfg = self._reload_config_if_changed()
        if (
            self._manage_comm
            and self._comm_sync_fn is None
            and cfg.is_enrolled
        ):
            threading.Thread(
                target=self._flush_task_completions_safe,
                name="OGK-TaskFlush",
                daemon=True,
            ).start()

    def _flush_task_completions_safe(self) -> None:
        try:
            self.flush_task_completions()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Task completion flush failed: %s", exc)

    def flush_task_completions(
        self, config: AgentConfig | None = None
    ) -> int:
        """Gửi các nhiệm vụ vừa hoàn thành lên POST /tasks/{id}/complete."""
        cfg = self._config_manager.load() if config is None else config
        if not cfg.is_enrolled:
            return 0
        with self._lock:
            queue_copy = list(self._pending_task_completions)
        if not queue_copy:
            return 0
        sent = 0
        remaining: list[dict[str, Any]] = []
        active_cfg = cfg
        for item in queue_copy:
            tid = int(item.get("task_id") or 0)
            if tid <= 0:
                continue
            url = f"{active_cfg.api_base_url}/tasks/{tid}/complete"
            headers = {
                "Authorization": f"Bearer {active_cfg.access_token}",
                "X-Device-Fingerprint": self._get_device_fingerprint(),
            }
            body = {"child_note": str(item.get("child_note") or "")}
            try:
                resp = self._post_child_request_http(
                    active_cfg, url, headers, body
                )
                if int(resp.status_code) == 401:
                    active_cfg = self._refresh_tokens()
                    headers["Authorization"] = (
                        f"Bearer {active_cfg.access_token}"
                    )
                    resp = self._post_child_request_http(
                        active_cfg, url, headers, body
                    )
                if int(resp.status_code) in (200, 201, 404, 409):
                    sent += 1
                else:
                    remaining.append(item)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Task complete POST error: %s", exc)
                remaining.append(item)
        with self._lock:
            self._pending_task_completions = remaining
        self._persist_pending_task_completions()
        return sent

    def _upsert_local_task(
        self, task_data: Mapping[str, Any], *, notify_if_new: bool = False
    ) -> None:
        raw_id = task_data.get("task_id") or task_data.get("id")
        try:
            task_id = int(raw_id)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return
        clean = {
            "id": task_id,
            "child_id": int(task_data.get("child_id") or 0),
            "title": str(task_data.get("title") or "").strip(),
            "description": str(task_data.get("description") or "").strip(),
            "reward_minutes": int(task_data.get("reward_minutes") or 15),
            "granted_minutes": task_data.get("granted_minutes"),
            "status": str(task_data.get("status") or "assigned").strip(),
            "child_note": str(task_data.get("child_note") or "").strip(),
            "parent_note": str(task_data.get("parent_note") or "").strip(),
        }
        should_notify = False
        with self._lock:
            replaced = False
            for idx, existing in enumerate(self._tasks):
                if int(existing.get("id") or 0) == task_id:
                    self._tasks[idx] = clean
                    replaced = True
                    break
            if not replaced:
                self._tasks.insert(0, clean)
            if (
                notify_if_new
                and clean["status"] == "assigned"
                and task_id not in self._notified_task_ids
            ):
                self._notified_task_ids.add(task_id)
                should_notify = True
        if should_notify:
            self._pipe_server.push_notification(
                IpcNotification(
                    kind="task_assigned",
                    title=f"Nhiệm vụ mới: {clean['title']}",
                    message=(
                        f"{clean['description'] or clean['title']}\n"
                        f"Phần thưởng: +{clean['reward_minutes']} phút"
                    ),
                    actor="Phụ huynh",
                    metadata=dict(clean),
                )
            )

    def handle_server_event(self, message: Mapping[str, Any]) -> None:
        """Chuyển tiếp sự kiện WS từ Server xuống Tray UI."""
        msg_type = str(message.get("type", "")).strip().upper()
        if msg_type == "TASK_ASSIGNED":
            self._upsert_local_task(message, notify_if_new=True)
            return
        if msg_type == "TASK_COMPLETED":
            self._upsert_local_task(message, notify_if_new=False)
            return
        if msg_type == "TASK_RESOLVED":
            self._upsert_local_task(message, notify_if_new=False)
            decision = str(message.get("status") or "").strip().lower()
            granted = _parse_non_negative_int(
                message.get("granted_minutes")
            ) or 0
            title_txt = str(message.get("title") or "nhiệm vụ").strip()
            p_note = str(message.get("parent_note") or "").strip()
            if decision == "approved":
                t_head = f"Hoàn thành xuất sắc! +{granted} phút"
                t_body = (
                    f"Ba mẹ đã đồng ý nhiệm vụ '{title_txt}' "
                    f"và thưởng +{granted} phút."
                )
            else:
                t_head = "Nhiệm vụ cần cố gắng thêm"
                t_body = f"Ba mẹ chưa duyệt nhiệm vụ '{title_txt}'."
            if p_note:
                t_body = f"{t_body} Lời nhắn: {p_note}"
            self._pipe_server.push_notification(
                IpcNotification(
                    kind="task_resolved",
                    title=t_head,
                    message=t_body,
                    actor="Phụ huynh",
                    metadata=dict(message),
                )
            )
            return
        if msg_type != "CHILD_REQUEST_RESPONSE":
            return
        decision = str(
            message.get("decision") or message.get("status") or ""
        ).strip().lower()
        approved = decision == "approved"
        req_type = str(message.get("request_type", "")).strip().lower()
        granted = _parse_non_negative_int(message.get("granted_minutes")) or 0
        subject = str(message.get("target_subject", "")).strip()
        parent_msg = str(message.get("parent_response", "")).strip()

        if approved and req_type == "more_time":
            title = f"Phụ huynh đã đồng ý +{granted} phút"
            detail = f"Yêu cầu xin thêm giờ đã được duyệt ({granted} phút)."
        elif approved:
            title = "Phụ huynh đã mở chặn"
            detail = f"Yêu cầu mở chặn '{subject}' đã được duyệt."
        elif req_type == "more_time":
            title = "Phụ huynh chưa duyệt thêm giờ"
            detail = "Yêu cầu xin thêm giờ đã bị từ chối."
        else:
            title = "Phụ huynh chưa duyệt mở chặn"
            detail = f"Yêu cầu mở chặn '{subject}' đã bị từ chối."
        if parent_msg:
            detail = f"{detail} Lời nhắn: {parent_msg}"

        self._pipe_server.push_notification(
            IpcNotification(
                kind="child_request_response",
                title=title,
                message=detail,
                actor="Phụ huynh",
                metadata={
                    "request_id": message.get("request_id"),
                    "request_type": req_type,
                    "status": decision,
                    "granted_minutes": granted,
                    "target_subject": subject,
                },
            )
        )

    def _get_ws_client(self) -> AgentWebSocketClient:
        if self._ws_client is None:
            if self._config is not None:
                self._sync_tls_config_from_cfg(self._config)
            self._ws_client = _ServiceWebSocketClient(
                self._config_manager,
                self.handle_remote_command,
                clock_guard=self._clock_guard,
                tls_config=self._tls_config,
                device_fingerprint=self._get_device_fingerprint(),
                refresh_token_fn=self._refresh_tokens,
                on_server_event=self.handle_server_event,
            )
        return self._ws_client

    def _on_dns_tamper(self, record: AdapterCheckRecord) -> None:
        """Ghi sự kiện dns_tampered (NT4) và đẩy cảnh báo tới Tray UI."""
        payload = record.to_event_payload()
        self._cache.enqueue_event(
            str(payload["event_type"]),
            str(payload["subject"]),
            duration_sec=0,
            timestamp=str(payload["timestamp"]),
        )
        self._pipe_server.push_notification(
            IpcNotification(
                kind="dns_tampered",
                title="Cảnh báo DNS bị thay đổi",
                message=(
                    f"Phát hiện DNS trên {record.adapter_name} bị đổi "
                    "trái phép và đã tự khôi phục về 127.0.0.1."
                ),
                actor="Hệ thống OpenGuard Kids",
            )
        )

    def _get_adapter_guard(self) -> AdapterGuard:
        if self._adapter_guard is None:
            self._adapter_guard = AdapterGuard(on_tamper=self._on_dns_tamper)
        return self._adapter_guard

    def _probe_health_response(
        self, cfg: AgentConfig, health_url: str
    ) -> Any:
        if self._http_get is _DEFAULT_REQUESTS_GET:
            if cfg.is_https and self._tls_config.has_custom_tls:
                with build_pinned_requests_session(self._tls_config) as sess:
                    return sess.get(health_url, timeout=5.0)
            return self._http_get(
                health_url,
                timeout=5.0,
                verify=self._tls_config.verify_tls,
            )
        return self._http_get(health_url, timeout=5.0)

    def _reconcile_commands(
        self, cfg: AgentConfig
    ) -> tuple[AgentConfig, bool, bool]:
        client = self._get_heartbeat_client()
        used = int(self._time_tracker.active_seconds)
        status = "active" if self._is_session_unlocked() else "inactive"
        cfg, data = client.exchange(cfg, used, status, [])
        done: list[str] = []
        can_upload = True
        for command in data.get("pending_commands", []):
            result = self.handle_remote_command(command)
            if result["status"] == "EXECUTED":
                done.append(str(command["command_id"]))
            elif command.get("action") == "PURGE_LOCAL_DATA":
                can_upload = False
        if done:
            cfg, data = client.exchange(cfg, used, status, done)
        if "bonus_minutes_today" in data:
            server_bonus_mins = (
                _parse_non_negative_int(data.get("bonus_minutes_today")) or 0
            )
            server_bonus_sec = float(server_bonus_mins) * 60.0
            with self._lock:
                if server_bonus_sec > self._time_tracker.bonus_seconds:
                    self._time_tracker.set_bonus_seconds(server_bonus_sec)
            self._flush_runtime_state(force=True)
        if "parent_break_until" in data:
            parsed_break = _parse_iso_to_epoch(data.get("parent_break_until"))
            with self._lock:
                self._parent_break_until = parsed_break
            self._cache.set_state(
                STATE_KEY_PARENT_BREAK_UNTIL,
                _epoch_to_utc_iso(parsed_break)
                if parsed_break is not None
                else "",
            )
        assigned_tasks = data.get("assigned_tasks")
        if isinstance(assigned_tasks, list):
            for t_item in assigned_tasks:
                if isinstance(t_item, Mapping):
                    self._upsert_local_task(t_item, notify_if_new=True)
        pending_after = data.get("pending_commands", [])
        if any(c.get("action") == "PURGE_LOCAL_DATA" for c in pending_after):
            can_upload = False
        policy_changed = bool(data.get("policy_changed", True))
        return cfg, policy_changed, can_upload

    def sync_cloud_health(self) -> bool:
        """Kiểm tra /health từ Cloud VPS, đồng bộ UTC và kích hoạt comm."""
        cfg = self._reload_config_if_changed()
        now_mono = float(self._mono_clock())
        if now_mono >= self._next_activity_cleanup:
            self._cache.expire_activity(self._clock_guard.effective_utc_now())
            self._next_activity_cleanup = now_mono + 3600
        health_url = f"{cfg.server_url}/health"

        try:
            resp = self._probe_health_response(cfg, health_url)
            if int(resp.status_code) != 200:
                raise OSError(f"Unexpected status code: {resp.status_code}")
            payload = resp.json()
            if (
                isinstance(payload, Mapping)
                and str(payload.get("status", "")).strip().lower()
                == "unhealthy"
            ):
                raise OSError("Cloud server reported unhealthy status.")
        except (requests.RequestException, OSError, ValueError) as exc:
            self._handle_cloud_offline(cfg, health_url, exc)
            return False

        self._server_online = True
        self._offline_expiry_notified = False
        with self._lock:
            self._offline_fail_closed_locked = False
            self._last_offline_lock_mono = None
        if isinstance(payload, Mapping) and payload.get("timestamp"):
            clock_res = self._clock_guard.sync_server_time(
                str(payload["timestamp"])
            )
            if clock_res.tampered:
                self._handle_clock_tamper(clock_res)

        online_utc = self._clock_guard.effective_utc_now().timestamp()
        self._cache.set_float_state(STATE_KEY_LAST_ONLINE_UTC, online_utc)

        new_policy: Mapping[str, Any] | None = None
        can_upload = True
        if self._comm_sync_fn is not None:
            new_policy = self._comm_sync_fn(cfg)
        elif cfg.is_enrolled:
            hb_client = self._get_heartbeat_client()
            if hasattr(hb_client, "exchange"):
                try:
                    cfg, pol_changed, can_upload = self._reconcile_commands(
                        cfg
                    )
                    cached_pol = self._cache.load_policy()
                    need_pol = (
                        pol_changed
                        or cached_pol is None
                        or (
                            cfg.child_id is not None
                            and cached_pol.get("child_id") != cfg.child_id
                        )
                    )
                    if need_pol:
                        new_policy = hb_client.sync_policy(cfg)
                    if can_upload:
                        hb_client.flush_events(cfg)
                except (
                    requests.RequestException,
                    OSError,
                    ValueError,
                    RuntimeError,
                ) as exc:
                    logger.warning("Heartbeat reconcile error: %s", exc)
                    can_upload = False
            else:
                new_policy = hb_client.as_comm_sync_callback()(cfg)
        if new_policy is not None:
            self.apply_policy(new_policy, persist=True)
        if cfg.is_enrolled and self._comm_sync_fn is None and can_upload:
            self.flush_child_requests(cfg)
            self.flush_task_completions(cfg)

        return True

    def _get_json_http(
        self,
        cfg: AgentConfig,
        url: str,
        headers: Mapping[str, str],
    ) -> Any:
        if self._http_get is _DEFAULT_REQUESTS_GET:
            if cfg.is_https and self._tls_config.has_custom_tls:
                with build_pinned_requests_session(self._tls_config) as sess:
                    return sess.get(url, headers=headers, timeout=8.0)
            return self._http_get(
                url,
                headers=headers,
                timeout=8.0,
                verify=self._tls_config.verify_tls,
            )
        return self._http_get(url, headers=headers, timeout=8.0)

    def _compact_audit_entry(self, entry: Mapping[str, Any]) -> dict[str, Any]:
        """Giữ gọn bản ghi AuditLog khi truyền qua Named Pipe (NT5)."""
        return {
            "id": entry.get("id"),
            "action": str(entry.get("action") or ""),
            "actor_email": str(entry.get("actor_email") or ""),
            "timestamp": str(entry.get("timestamp") or ""),
            "old_value": str(entry.get("old_value") or "")[:400],
            "new_value": str(entry.get("new_value") or "")[:400],
        }

    def _compact_request_entry(
        self, entry: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Giữ gọn yêu cầu trẻ em khi truyền qua Named Pipe (NT3)."""
        return {
            "id": entry.get("id"),
            "request_type": str(entry.get("request_type") or "more_time"),
            "reason": str(entry.get("reason") or "")[:255],
            "requested_minutes": int(entry.get("requested_minutes") or 0),
            "granted_minutes": entry.get("granted_minutes"),
            "target_subject": str(entry.get("target_subject") or "")[:255],
            "status": str(entry.get("status") or "pending"),
            "parent_response": str(entry.get("parent_response") or "")[:255],
            "created_at": str(entry.get("created_at") or ""),
            "resolved_at": entry.get("resolved_at"),
            "synced": True,
        }

    def _load_cached_json_list(self, state_key: str) -> list[dict[str, Any]]:
        raw = self._cache.get_state(state_key)
        if not raw:
            return []
        try:
            loaded = json.loads(raw)
        except ValueError:
            return []
        if not isinstance(loaded, list):
            return []
        return [dict(item) for item in loaded if isinstance(item, Mapping)]

    def get_transparency_data(
        self,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Lấy yêu cầu & nhật ký NT5 (từ server có cache fallback offline)."""
        source = "cache"
        server_requests: list[dict[str, Any]] = []
        audit_logs: list[dict[str, Any]] = []
        with self._transparency_cache_lock:
            now_mono = float(self._mono_clock())
            should_fetch = bool(
                refresh
                or (
                    now_mono - self._last_transparency_fetch_mono
                    >= _TRANSPARENCY_CACHE_TTL_SEC
                )
            )
            cfg = self._config or self._config_manager.load()
            if should_fetch and cfg.is_enrolled:
                active_cfg = cfg
                fetched_any = False
                headers = {
                    "Authorization": f"Bearer {active_cfg.access_token}",
                    "X-Device-Fingerprint": self._get_device_fingerprint(),
                }
                try:
                    req_resp = self._get_json_http(
                        active_cfg,
                        f"{active_cfg.api_base_url}/requests?limit=25",
                        headers,
                    )
                    if int(req_resp.status_code) == 401:
                        active_cfg = self._refresh_tokens()
                        if not cfg.same_binding(active_cfg):
                            raise EnrollmentError("Device changed")
                        headers = {
                            "Authorization": (
                                f"Bearer {active_cfg.access_token}"
                            ),
                            "X-Device-Fingerprint": (
                                self._get_device_fingerprint()
                            ),
                        }
                        req_resp = self._get_json_http(
                            active_cfg,
                            f"{active_cfg.api_base_url}/requests?limit=25",
                            headers,
                        )
                    if int(req_resp.status_code) == 200:
                        req_data = req_resp.json()
                        raw_items = (
                            req_data.get("items")
                            if isinstance(req_data, Mapping)
                            else []
                        )
                        if isinstance(raw_items, list):
                            server_requests = [
                                self._compact_request_entry(it)
                                for it in raw_items[:25]
                                if isinstance(it, Mapping)
                            ]
                            self._cache.set_state(
                                STATE_KEY_CACHED_REQUESTS,
                                json.dumps(
                                    server_requests, ensure_ascii=False
                                ),
                            )
                            fetched_any = True
                    aud_resp = self._get_json_http(
                        active_cfg,
                        f"{active_cfg.api_base_url}/audit?limit=30",
                        headers,
                    )
                    if int(aud_resp.status_code) == 200:
                        aud_data = aud_resp.json()
                        raw_aud = (
                            aud_data.get("items")
                            if isinstance(aud_data, Mapping)
                            else []
                        )
                        if isinstance(raw_aud, list):
                            audit_logs = [
                                self._compact_audit_entry(it)
                                for it in raw_aud[:30]
                                if isinstance(it, Mapping)
                            ]
                            self._cache.set_state(
                                STATE_KEY_CACHED_AUDIT,
                                json.dumps(audit_logs, ensure_ascii=False),
                            )
                            fetched_any = True
                    if fetched_any:
                        self._last_transparency_fetch_mono = now_mono
                        source = "live"
                except (
                    OSError,
                    ValueError,
                    RuntimeError,
                    EnrollmentError,
                    requests.RequestException,
                ) as exc:
                    logger.debug("Transparency fetch fallback: %s", exc)
            if not server_requests:
                server_requests = self._load_cached_json_list(
                    STATE_KEY_CACHED_REQUESTS
                )
            if not audit_logs:
                audit_logs = self._load_cached_json_list(
                    STATE_KEY_CACHED_AUDIT
                )

        unsynced = [
            {**row, "id": f"local-{row['id']}"}
            for row in self._cache.list_recent_requests(limit=25)
            if not row.get("synced")
        ]
        merged_requests = [*unsynced, *server_requests][:25]
        return {
            "requests": merged_requests,
            "audit_logs": audit_logs[:30],
            "source": source,
        }

    def get_status_snapshot(self) -> dict[str, Any]:
        """Trả về trạng thái thời gian & chính sách minh bạch cho Tray UI."""
        now_local = self._clock_guard.effective_local_now()
        cfg = self._config
        break_active = self.is_parent_break_active()
        with self._lock:
            break_until = self._parent_break_until
            tasks_copy = [dict(t) for t in self._tasks]
        return {
            "device_id": cfg.device_id if cfg is not None else None,
            "server_url": (
                cfg.server_url if cfg is not None else DEFAULT_SERVER_URL
            ),
            "server_online": self._server_online,
            "policy_version": self._cache.get_policy_version(),
            "active_seconds": round(self._time_tracker.active_seconds, 1),
            "bonus_seconds": round(self._time_tracker.bonus_seconds, 1),
            "effective_limit_seconds": (
                self._time_tracker.effective_limit_seconds
            ),
            "remaining_seconds": self._time_tracker.remaining_seconds,
            "safesearch_enforced": bool(self._dns_proxy.safesearch.enabled),
            "curfew_remaining_seconds": (
                self._schedule.seconds_until_curfew(now_local)
            ),
            "is_curfew_now": (
                False
                if break_active
                else not self._schedule.is_allowed_at(now_local)
            ),
            "is_idle": self._time_tracker.is_idle,
            "manual_locked": False if break_active else self._manual_locked,
            "parent_break_active": break_active,
            "parent_break_until": (
                _epoch_to_utc_iso(break_until)
                if break_active and break_until is not None
                else None
            ),
            "app_group_budgets": self._group_tracker.snapshot(),
            "tasks": tasks_copy,
            "pending_events": self._cache.count_pending_events(),
            "pending_requests": self._cache.count_pending_requests(),
            "policy_tz_offset_minutes": int(
                (
                    cfg.policy_timezone_offset_hours
                    if cfg is not None
                    else 7
                )
                * 60
            ),
        }

    def _enforce_remote_locks(self) -> bool:
        """Thực thi khóa chờ grace_period hoặc duy trì _manual_locked."""
        now_mono = float(self._mono_clock())
        lock_to_fire: tuple[str, str, bool] | None = None
        with self._lock:
            if self._pending_remote_lock is not None:
                deadline, reason, cmd_id = self._pending_remote_lock
                if now_mono >= deadline:
                    self._pending_remote_lock = None
                    self._manual_locked = True
                    self._manual_lock_reason = reason
                    self._last_manual_lock_mono = now_mono
                    lock_to_fire = (reason, cmd_id, True)
            elif self._manual_locked:
                last_manual = self._last_manual_lock_mono
                if (
                    last_manual is None
                    or (now_mono - last_manual)
                    >= self._tamper_relock_cooldown_sec
                ):
                    self._last_manual_lock_mono = now_mono
                    lock_to_fire = (self._manual_lock_reason, "", False)
            elif self._offline_fail_closed_locked:
                last_off = self._last_offline_lock_mono
                if (
                    last_off is None
                    or (now_mono - last_off)
                    >= self._tamper_relock_cooldown_sec
                ):
                    self._last_offline_lock_mono = now_mono
                    lock_to_fire = (
                        self._offline_fail_closed_reason,
                        "",
                        False,
                    )

        if lock_to_fire is not None:
            result = self._trigger_lock(
                lock_to_fire[0],
                command_id=lock_to_fire[1],
                record_event=lock_to_fire[2],
            )
            if result.locked and lock_to_fire[1]:
                self._cache.set_state(f"executed:{lock_to_fire[1]}", "1")
            return result.locked
        return False

    def _collect_app_violations(self) -> int:
        """Quét AppBlocker, chuẩn hóa NT2 và gửi cảnh báo xuống Tray UI."""
        violations = self._app_blocker.scan_once()
        group_reasons = self._group_tracker.get_exceeded_reasons()
        for rec in violations:
            ev_payload = rec.to_event_payload()
            clean_subject = normalize_app_subject(str(ev_payload["subject"]))
            self._cache.enqueue_event(
                str(ev_payload["event_type"]),
                clean_subject,
                duration_sec=0,
                timestamp=self._effective_utc_iso(),
            )
            if self._should_push_block_notice("Ứng dụng", clean_subject):
                reason_text = group_reasons.get(
                    rec.subject.strip().lower(),
                    (
                        f"Ứng dụng '{rec.subject}' nằm trong danh sách cấm "
                        "của Phụ huynh."
                    ),
                )
                self._pipe_server.push_block_reason(
                    subject=rec.subject,
                    block_type="Ứng dụng",
                    reason=reason_text,
                    actor="Phụ huynh",
                )
        return len(violations)

    def _should_push_block_notice(
        self,
        block_type: str,
        subject: str,
    ) -> bool:
        """Khử trùng cảnh báo chặn theo cooldown chống bão popup."""
        if self._block_notice_cooldown_sec <= 0.0:
            return True
        now_mono = float(self._mono_clock())
        key = (block_type.strip().lower(), subject.strip().lower())
        with self._lock:
            expired = [
                k
                for k, ts in self._recent_block_notices.items()
                if (now_mono - ts) >= self._block_notice_cooldown_sec
            ]
            for k in expired:
                del self._recent_block_notices[k]
            if key in self._recent_block_notices:
                return False
            self._recent_block_notices[key] = now_mono
            return True

    def _collect_dns_blocked_events(self) -> int:
        """Rút sự kiện web_blocked từ DNS/HTTP Proxy đẩy vào cache & NT4."""
        blocked_events = list(self._dns_proxy.drain_blocked_events())
        if self._http_proxy is not None:
            blocked_events.extend(self._http_proxy.drain_blocked_events())
        for ev in blocked_events:
            ev_payload = ev.to_event_payload()
            self._cache.enqueue_event(
                str(ev_payload["event_type"]),
                str(ev_payload["subject"]),
                duration_sec=0,
                timestamp=self._effective_utc_iso(),
            )
            if self._should_push_block_notice(
                f"web:{ev.reason}", ev.subject
            ):
                mapped = _DNS_REASON_NT4_MAP.get(ev.reason)
                msg_text, actor_label = (
                    mapped if mapped is not None else (ev.reason, "Phụ huynh")
                )
                self._pipe_server.push_block_reason(
                    subject=ev.subject,
                    block_type="Trang web",
                    reason=msg_text,
                    actor=actor_label,
                )
        return len(blocked_events)

    def _record_usage(self, elapsed: int) -> None:
        """Ghi thời lượng đúng một lần, kể cả khi Tray mất kết nối."""
        timestamp = self._effective_utc_iso()
        if elapsed > 0:
            with self._lock:
                alive = self._is_user_session_alive()
                app = self._foreground_app if alive else ""
            self._cache.enqueue_event(
                "app_usage" if app else "device_usage",
                app or "device",
                duration_sec=min(elapsed, 86400),
                timestamp=timestamp,
                merge_usage=True,
            )
        self._cache.enqueue_domain_queries(
            self._dns_proxy.drain_allowed_queries(), timestamp
        )

    def run_once(self) -> dict[str, Any]:
        """Chạy một chu kỳ giám sát đồng hồ, thời lượng, app & DNS Proxy."""
        self._reload_config_if_changed()
        clock_res = self._clock_guard.check()
        tamper_locked = False
        if clock_res.tampered:
            tamper_locked = self._handle_clock_tamper(clock_res)
        else:
            with self._lock:
                self._last_clock_tamper_notified = False
                self._last_tamper_lock_mono = None
            now_local = self._clock_guard.effective_local_now()
            today_str = now_local.date().isoformat()
            if today_str != self._active_date:
                self._active_date = today_str
                self._time_tracker.reset_daily()
                self._group_tracker.reset_daily()
                self._app_blocker.set_dynamic_blocked_names(())
                self._warning_manager.reset()
                self._policy_lock_recorded = False
                self._last_policy_lock_mono = None
                cached = self._cache.load_policy()
                if cached is not None:
                    self._sync_daily_limit_for_day(cached)
                self._flush_runtime_state(force=True)

        break_active = self.is_parent_break_active()
        self._time_tracker.set_paused(break_active)
        self._group_tracker.set_paused(break_active)
        self._dns_proxy.set_paused(break_active)
        if self._http_proxy is not None:
            self._http_proxy.set_paused(break_active)

        if break_active:
            self._app_blocker.set_dynamic_blocked_names(())
            self._flush_runtime_state(force=False)
            return {
                "clock_tampered": clock_res.tampered,
                "locked": False,
                "warnings": 0,
                "blocked_apps": 0,
                "active_seconds": self._time_tracker.active_seconds,
                "parent_break_active": True,
            }

        # Difference of cumulative whole seconds retains fractional ticks.
        prev_active_float = self._time_tracker.active_seconds
        previous_seconds = int(prev_active_float)
        snapshot = self._time_tracker.tick()
        delta_active = max(0.0, snapshot.active_seconds - prev_active_float)
        with self._lock:
            fg_app = self._foreground_app
        self._group_tracker.tick(
            fg_app, delta_active, is_active=not snapshot.is_idle
        )
        self._app_blocker.set_dynamic_blocked_names(
            self._group_tracker.get_blocked_apps()
        )
        now_local = self._clock_guard.effective_local_now()
        is_curfew = not self._schedule.is_allowed_at(now_local)
        self._dns_proxy.set_quota_exceeded(snapshot.is_limit_exceeded)
        self._dns_proxy.set_schedule_restricted(is_curfew)
        if self._http_proxy is not None:
            self._http_proxy.set_quota_exceeded(snapshot.is_limit_exceeded)
            self._http_proxy.set_schedule_restricted(is_curfew)

        events = self._warning_manager.evaluate_policy(
            schedule=self._schedule,
            quota_remaining_sec=snapshot.remaining_seconds,
            now_dt=now_local,
        )
        locked = tamper_locked
        for ev in events:
            self._pipe_server.push_warning(ev)
            if ev.event_kind in ("warning", "grace_started"):
                w_subj = (
                    f"quota_{ev.threshold_minutes}m"
                    if ev.threshold_minutes
                    else "grace_60s"
                )
                self._cache.enqueue_event(
                    "quota_warning",
                    w_subj,
                    duration_sec=0,
                    timestamp=self._effective_utc_iso(),
                )
        now = float(self._mono_clock())
        if not self._warning_manager.is_lock_due:
            self._policy_lock_recorded = False
            self._last_policy_lock_mono = None
        elif not locked:
            unlocked_now = self._is_session_unlocked()
            session_absent = not self._is_user_session_alive()
            need_lock = (
                not self._policy_lock_recorded
                or unlocked_now
                or session_absent
            )
            if need_lock:
                cooldown = (
                    min(2.0, self._tamper_relock_cooldown_sec)
                    if (not self._policy_lock_recorded or is_curfew)
                    else self._tamper_relock_cooldown_sec
                )
                last_pol = self._last_policy_lock_mono
                if last_pol is None or (now - last_pol) >= cooldown:
                    reason = (
                        "Ngoài khung giờ cho phép"
                        if is_curfew
                        else "Đã hết hạn mức ngày"
                    )
                    lock_res = self._trigger_lock(
                        reason,
                        record_event=not self._policy_lock_recorded,
                    )
                    self._last_policy_lock_mono = now
                    if lock_res.locked:
                        self._policy_lock_recorded = True
                        locked = True

        if self._enforce_remote_locks():
            locked = True

        self._flush_runtime_state(force=locked or clock_res.tampered)

        blocked_apps = self._collect_app_violations()
        self._collect_dns_blocked_events()
        self._record_usage(int(snapshot.active_seconds) - previous_seconds)

        return {
            "clock_tampered": clock_res.tampered,
            "locked": locked,
            "warnings": len(events),
            "blocked_apps": blocked_apps,
            "active_seconds": snapshot.active_seconds,
        }

    def handle_remote_command(
        self, message: Mapping[str, Any]
    ) -> dict[str, Any]:
        if message.get("action") == "SYNC_POLICY":
            return self._execute_command(message)
        with self._commands:
            return self._execute_command(message)

    def _execute_command(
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

        receipt = f"executed:{command_id}" if command_id else ""
        if receipt and self._cache.get_state(receipt):
            return {
                "type": "ACK",
                "status": "EXECUTED",
                "command_id": command_id,
            }

        if action == "LOCK_NOW":
            reason = str(
                message.get("reason")
                or params.get("reason")
                or "Phụ huynh yêu cầu khóa màn hình ngay lập tức."
            )
            grace_raw = params.get(
                "grace_period_sec", message.get("grace_period_sec", 0)
            )
            grace_sec = (
                0
                if grace_raw is None
                else _parse_non_negative_int(grace_raw)
            )
            if grace_sec is None:
                status = "FAILED"
            elif grace_sec > 0:
                now_mono = float(self._mono_clock())
                with self._lock:
                    if self._pending_remote_lock and (
                        self._pending_remote_lock[2] == command_id
                    ):
                        return {
                            "type": "ACK",
                            "status": "SCHEDULED",
                            "command_id": command_id,
                        }
                    self._pending_remote_lock = (
                        now_mono + float(grace_sec),
                        reason,
                        command_id,
                    )
                self._pipe_server.push_notification(
                    IpcNotification(
                        kind="grace_started",
                        title=f"Còn {grace_sec}s để lưu bài",
                        message=reason,
                        actor="Phụ huynh",
                        metadata={
                            "grace_remaining_sec": float(grace_sec),
                            "command_id": command_id,
                        },
                    )
                )
                status = "SCHEDULED"
            else:
                with self._lock:
                    self._pending_remote_lock = None
                    self._manual_locked = True
                    self._manual_lock_reason = reason
                    self._last_manual_lock_mono = float(self._mono_clock())
                self._pipe_server.push_block_reason(
                    subject="workstation",
                    block_type="Lệnh khẩn cấp",
                    reason=reason,
                    actor="Phụ huynh",
                )
                lock_res = self._trigger_lock(reason, command_id=command_id)
                if lock_res.locked and receipt:
                    self._cache.set_state(receipt, "1")
                return lock_res.to_ack_payload()
        elif action == "UNLOCK":
            with self._lock:
                self._pending_remote_lock = None
                self._manual_locked = False
                self._last_manual_lock_mono = None
                self._policy_lock_recorded = False
                self._last_policy_lock_mono = None
            self._warning_manager.reset()
            self._cache.enqueue_event(
                "override_granted",
                "workstation",
                duration_sec=0,
                timestamp=self._effective_utc_iso(),
            )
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
                    "minutes",
                    message.get(
                        "extra_minutes", message.get("minutes", 15)
                    ),
                ),
            )
            extra_minutes = _parse_positive_int(mins_raw)
            if extra_minutes is None:
                status = "FAILED"
            else:
                with self._lock:
                    # Commit the new balance and receipt before publishing it.
                    bonus = float(extra_minutes) * 60.0
                    self._flush_runtime_state(
                        force=True, receipt=receipt, bonus=bonus
                    )
                    self._time_tracker.grant_extra_time(bonus)
                    self._pending_remote_lock = None
                    self._manual_locked = False
                    self._last_manual_lock_mono = None
                    self._policy_lock_recorded = False
                    self._last_policy_lock_mono = None
                self._warning_manager.reset()
                self._cache.enqueue_event(
                    "override_granted",
                    "quota",
                    duration_sec=int(extra_minutes) * 60,
                    timestamp=self._effective_utc_iso(),
                )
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
        elif action == "PAUSE_CONTROLS":
            dur_mins = _parse_positive_int(
                params.get("duration_minutes", 120)
            )
            until_ts = _parse_iso_to_epoch(params.get("until"))
            if until_ts is None:
                eff_mins = dur_mins if dur_mins is not None else 120
                until_ts = (
                    self._clock_guard.effective_utc_now().timestamp()
                    + eff_mins * 60.0
                )
            until_iso = _epoch_to_utc_iso(until_ts)
            with self._lock:
                self._parent_break_until = until_ts
                self._pending_remote_lock = None
                self._manual_locked = False
                self._last_manual_lock_mono = None
                self._policy_lock_recorded = False
                self._last_policy_lock_mono = None
            self._time_tracker.set_paused(True)
            self._group_tracker.set_paused(True)
            self._dns_proxy.set_paused(True)
            if self._http_proxy is not None:
                self._http_proxy.set_paused(True)
            self._app_blocker.set_dynamic_blocked_names(())
            self._warning_manager.reset()
            self._cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, until_iso)
            self._cache.enqueue_event(
                "override_granted",
                "parent_break",
                duration_sec=int(dur_mins or 120) * 60,
                timestamp=self._effective_utc_iso(),
            )
            self._pipe_server.push_notification(
                IpcNotification(
                    kind="parent_break",
                    title="Chế độ tạm nghỉ của phụ huynh",
                    message=(
                        "Toàn bộ kiểm soát đang tạm dừng đến "
                        f"{until_iso}."
                    ),
                    actor="Phụ huynh",
                    metadata={"until": until_iso},
                )
            )
            status = "EXECUTED"
        elif action == "RESUME_CONTROLS":
            with self._lock:
                self._parent_break_until = None
            self._time_tracker.set_paused(False)
            self._group_tracker.set_paused(False)
            self._dns_proxy.set_paused(False)
            if self._http_proxy is not None:
                self._http_proxy.set_paused(False)
            self._cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, "")
            self._cache.enqueue_event(
                "override_granted",
                "parent_break_end",
                duration_sec=0,
                timestamp=self._effective_utc_iso(),
            )
            self._pipe_server.push_notification(
                IpcNotification(
                    kind="unlocked",
                    title="Đã bật lại kiểm soát",
                    message="Phụ huynh đã kết thúc sớm chế độ tạm nghỉ.",
                    actor="Phụ huynh",
                )
            )
            status = "EXECUTED"
        elif action == "SYNC_POLICY":
            status = "EXECUTED" if self.sync_cloud_health() else "FAILED"
        elif action == "PURGE_LOCAL_DATA":
            scope = (
                str(params.get("scope", message.get("scope", "queues_only")))
                .strip()
                .lower()
            )
            if scope in ("all", "queues_only"):
                self._dns_proxy.drain_allowed_queries()
                self._dns_proxy.drain_blocked_events()
            if scope == "all":
                self._cache.purge_all_data(receipt)
                self._reset_profile_runtime()
                status = "EXECUTED"
            elif scope == "queues_only":
                self._cache.purge_queues(receipt)
                status = "EXECUTED"
            else:
                status = "FAILED"
        else:
            status = "FAILED"

        if status == "EXECUTED" and action in {
            "UNLOCK",
            "PAUSE_CONTROLS",
            "RESUME_CONTROLS",
        } and receipt:
            self._cache.set_state(receipt, "1")
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "type": "ACK",
            "command_id": command_id,
            "status": status,
            "execution_latency_ms": latency_ms,
            "timestamp": self._effective_utc_iso(),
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
        if self._require_tray:
            timeout_s = max(0.05, self._tray_startup_timeout_sec)
            wait_step = min(0.25, timeout_s)
            deadline = float(self._mono_clock()) + timeout_s
            while not self._visible.wait(wait_step):
                if evt.is_set() or self._tray_failed.is_set():
                    return 0
                now_wait = float(self._mono_clock())
                if now_wait >= deadline:
                    if self._console_user_checker():
                        logger.error("Tray startup timeout (F5 fail-safe).")
                        return 0
                    deadline = now_wait + timeout_s
            if self._tray_failed.is_set():
                return 0
            self._start_monitoring()
            self._time_tracker.rebase()
        cycles = 0
        last_health = -health_interval_sec

        try:
            while not evt.is_set() and not self._profile_removed.is_set():
                now_mono = float(self._mono_clock())
                try:
                    if self._require_tray:
                        if self._tray_failed.is_set():
                            logger.error("Tray icon failed, stopping service.")
                            break
                        if (
                            not self._is_user_session_alive()
                            and self._console_user_checker()
                        ):
                            logger.error(
                                "Tray exited in active session, stopping."
                            )
                            break
                    if now_mono - last_health >= health_interval_sec:
                        sync_alive = (
                            self._sync_thread is not None
                            and self._sync_thread.is_alive()
                        )
                        if not sync_alive:
                            self._sync_thread = threading.Thread(
                                target=self._sync_background,
                                daemon=True,
                                name="OGK-Heartbeat",
                            )
                            self._sync_thread.start()
                            last_health = now_mono
                    self.run_once()
                except Exception:
                    logger.exception("Unhandled error in service loop cycle.")
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break
                evt.wait(interval_sec)
        finally:
            self.flush_state()

        return cycles

    def _sync_background(self) -> None:
        try:
            self.sync_cloud_health()
        except Exception:
            logger.exception("Heartbeat failed")

    def _start_auxiliary_services(self) -> None:
        cfg = (
            self._config
            if self._config is not None
            else self._config_manager.load()
        )
        self._config = cfg
        self._sync_tls_config_from_cfg(cfg)
        self._pipe_server.start()
        if not self._require_tray:
            self._start_monitoring()

    def _start_monitoring(self) -> None:
        cfg = self._config or self._config_manager.load()
        self.start_dns_proxy()
        if self._manage_http_proxy and self._http_proxy is not None:
            try:
                self._http_proxy.start(background=True)
            except OSError as exc:
                logger.warning("LocalHTTPProxy unavailable: %s", exc)
        if (
            self._manage_comm
            and self._comm_sync_fn is None
            and cfg.is_enrolled
        ):
            self._ws_device_id = cfg.device_id
            self._get_ws_client().start()
        if self._manage_adapter_guard:
            if self._manage_dns_proxy and not self._dns_proxy.wait_until_ready(
                timeout=0.5
            ):
                logger.error("DNS proxy not ready, keeping adapter DNS")
                return
            self._get_adapter_guard().start()

    def _stop_auxiliary_services(self, timeout_sec: float = 3.0) -> None:
        if self._adapter_guard is not None:
            self._adapter_guard.stop(timeout_sec=timeout_sec)
            if self._require_tray or self._manage_adapter_guard:
                self._adapter_guard.release_local_dns()
        if self._ws_client is not None:
            self._ws_client.stop(timeout_sec=timeout_sec)
        self._pipe_server.stop(timeout_sec=timeout_sec)
        self.stop_dns_proxy(timeout_sec=timeout_sec)
        if self._manage_http_proxy and self._http_proxy is not None:
            self._http_proxy.stop(timeout_sec=timeout_sec)
        if self._profile_removed.is_set():
            self._cache.purge_all_data()
        else:
            self.flush_state()

    def start_background(self, *, interval_sec: float = 1.0) -> None:
        """Khởi chạy DNS Proxy, Pipe Server, WS/AdapterGuard & vòng lặp."""
        with self._lock:
            if self._loop_thread is not None and self._loop_thread.is_alive():
                return
            self._stop_event.clear()
            self._start_auxiliary_services()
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
        """Dừng vòng lặp, Named Pipe Server, DNS Proxy & flush SQLite."""
        self._stop_event.set()
        with self._lock:
            thread = self._loop_thread
            self._loop_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
        self._stop_auxiliary_services(timeout_sec=timeout_sec)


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
        self._coordinator._start_auxiliary_services()
        try:
            cycles = self._coordinator.run_loop(
                interval_sec=interval_sec,
                stop_event=self._stop_event,
                max_cycles=max_cycles,
            )
        finally:
            self._coordinator._stop_auxiliary_services()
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
        # Dùng đúng môi trường đã cài pywin32, không phụ thuộc PATH của SYSTEM.
        _exe_name_ = sys.executable
        _exe_args_ = f'-I -B "{Path(__file__).resolve()}" --scm'

        def __init__(self, args: Any) -> None:
            """Khởi tạo ServiceFramework và bộ chạy WindowsServiceRunner."""
            super().__init__(args)
            self._runner = WindowsServiceRunner(
                AgentServiceCoordinator(
                    manage_adapter_guard=True,
                    require_tray=True,
                )
            )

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
    parser.add_argument("--scm", action="store_true", help=argparse.SUPPRESS)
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
        default=None,
        help="Giới hạn chu kỳ chẩn đoán. Mặc định chạy cùng Tray.",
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
        "--spki-pin",
        default=None,
        help="Lưu server_spki_pin (SPKI SHA-256) khi dùng --configure-url",
    )
    parser.add_argument(
        "--ca-bundle",
        default=None,
        help="Lưu đường dẫn ca_bundle_path khi dùng --configure-url",
    )
    parser.add_argument(
        "--recovery-code",
        default=None,
        help="Đặt mã khôi phục gỡ cài đặt offline khi dùng --configure-url",
    )
    parser.add_argument(
        "--pair",
        default=None,
        help="Ghép đôi thiết bị bằng mã PIN 8 số từ Dashboard rồi thoát",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Thư mục dữ liệu cục bộ thay cho ProgramData",
    )
    args, remaining = parser.parse_known_args(
        list(argv) if argv is not None else None
    )

    if args.scm:
        manager = importlib.import_module("servicemanager")
        manager.Initialize()
        manager.PrepareToHostSingle(
            OpenGuardKidsService or create_win32_service_class()
        )
        manager.StartServiceCtrlDispatcher()
        return 0

    if args.configure_url:
        cfg_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
        _apply_acl_or_warn(apply_directory_acl, cfg_dir)
        url_cfg_mgr = AgentConfigManager(
            cfg_dir / "config.json",
            acl_applier=apply_directory_acl,
        )
        current = url_cfg_mgr.load(apply_env=False)
        current.server_url = normalize_server_url(args.configure_url)
        if args.spki_pin is not None:
            pins = parse_spki_pins(args.spki_pin)
            current.server_spki_pin = ",".join(pins) if pins else None
        if args.ca_bundle is not None:
            current.ca_bundle_path = args.ca_bundle.strip() or None
        if args.recovery_code is not None:
            cleaned_code = args.recovery_code.strip()
            current.uninstall_recovery_hash = (
                hash_uninstall_recovery_code(cleaned_code)
                if cleaned_code
                else None
            )
        url_cfg_mgr.save(current)
        return 0

    if args.pair:
        cfg_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
        _apply_acl_or_warn(apply_directory_acl, cfg_dir)
        env_override = (
            {**os.environ, "OGK_SERVER_URL": args.server_url}
            if args.server_url
            else None
        )
        pair_cfg_mgr = AgentConfigManager(
            cfg_dir / "config.json",
            env=env_override,
            acl_applier=apply_directory_acl,
        )
        enroll = EnrollClient(
            pair_cfg_mgr,
            tls_config=resolve_tls_config_for_agent(pair_cfg_mgr.load()),
        )
        try:
            pair_res = enroll.pair(args.pair, server_url=args.server_url)
        except EnrollmentError as exc:
            print(f"Pair failed: {exc}", file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "status": "paired",
                    "device_id": pair_res.device_id,
                    "child_id": pair_res.child_id,
                    "server_url": pair_res.server_url,
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.console or args.once:
        data_dir = Path(args.data_dir) if args.data_dir else None
        env_override = (
            {**os.environ, "OGK_SERVER_URL": args.server_url}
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
        effective_cfg = (
            cfg_mgr.load()
            if cfg_mgr is not None
            else AgentConfigManager(
                default_data_dir() / "config.json"
            ).load()
        )
        coordinator = AgentServiceCoordinator(
            data_dir=data_dir,
            config_manager=cfg_mgr,
            manage_dns_proxy=not args.once,
            require_tray=not args.once and args.cycles is None,
            manage_adapter_guard=bool(
                not args.once and effective_cfg.is_enrolled
            ),
        )
        if args.once:
            coordinator.bootstrap()
            online = coordinator.sync_cloud_health()
            summary = coordinator.run_once()
            summary["server_online"] = online
            coordinator.flush_state()
            print(json.dumps(summary, ensure_ascii=False))
            return 0
        coordinator._start_auxiliary_services()
        try:
            coordinator.run_loop(interval_sec=1.0, max_cycles=args.cycles)
        finally:
            coordinator._stop_auxiliary_services()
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
