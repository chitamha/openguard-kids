"""
OpenGuard Kids - WebSocket Client thường trực xuyên NAT/Firewall (F4).
Phân hệ: agent/comm/ws_client.py (TV2 - Phú).

Tuân thủ:
- Duy trì kết nối WebSocket (wss:// cho Cloud VPS HTTPS, ws:// cho Local)
  tới /ws/commands?client_type=agent&device_id=...
- Tự động kết nối lại bằng exponential backoff khi đổi Wi-Fi, mất mạng hoặc
  máy tính sleep/wake.
- Giữ NAT mapping bằng frame JSON {"type": "PING"} định kỳ; đồng bộ đồng hồ
  Cloud UTC từ PONG (nếu gắn ClockGuard).
- Nhận lệnh LOCK_NOW, UNLOCK, GRANT_TIME, EXTEND_TIME, SYNC_POLICY và trả
  bản tin ACK kèm execution_latency_ms (< 5000ms).
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import logging
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from agent.comm.tls_pinning import (
    TlsPinningConfig,
    build_pinned_ws_connection_class,
    build_ssl_context,
    resolve_default_tls_config,
    verify_websocket_tls_pin,
)
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager

logger = logging.getLogger("OGK-WSClient")

SUPPORTED_REMOTE_ACTIONS: frozenset[str] = frozenset(
    {
        "LOCK_NOW",
        "UNLOCK",
        "GRANT_TIME",
        "EXTEND_TIME",
        "SYNC_POLICY",
        "PURGE_LOCAL_DATA",
        "PAUSE_CONTROLS",
        "RESUME_CONTROLS",
    }
)
_WS_AUTH_HTTP_CODES: frozenset[int] = frozenset({401, 403})
_WS_AUTH_CLOSE_CODES: frozenset[int] = frozenset({1008, 4401, 4403})
DEFAULT_PING_INTERVAL_SEC: float = 30.0
DEFAULT_BACKOFF_BASE_SEC: float = 1.0
DEFAULT_BACKOFF_MAX_SEC: float = 60.0
DEFAULT_BACKOFF_FACTOR: float = 2.0
ACK_SLA_MS: float = 5000.0

CommandHandler = Callable[
    [Mapping[str, Any]],
    Mapping[str, Any] | Awaitable[Mapping[str, Any]],
]


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC ISO 8601 đuôi 'Z'."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def compute_backoff_seconds(
    attempt: int,
    *,
    base_delay: float = DEFAULT_BACKOFF_BASE_SEC,
    max_delay: float = DEFAULT_BACKOFF_MAX_SEC,
    factor: float = DEFAULT_BACKOFF_FACTOR,
) -> float:
    """Tính thời gian chờ nối lại theo exponential backoff bị chặn trần."""
    if attempt < 0:
        raise ValueError("attempt must be non-negative.")
    try:
        delay = base_delay * (factor**attempt)
    except OverflowError:
        return float(max_delay)
    return float(min(delay, max_delay))


def _default_ws_connect(url: str, **kwargs: Any) -> Any:
    """Mở kết nối WebSocket chuẩn RFC 6455 qua thư viện `websockets`."""
    ws_mod = importlib.import_module("websockets")
    return ws_mod.connect(url, **kwargs)


def _is_ws_auth_error(exc: Exception) -> bool:
    """Nhận diện lỗi JWT hết hạn/từ chối (HTTP 401/403 hoặc WS 1008/4401)."""
    if getattr(exc, "status_code", None) in _WS_AUTH_HTTP_CODES:
        return True
    response = getattr(exc, "response", None)
    if getattr(response, "status_code", None) in _WS_AUTH_HTTP_CODES:
        return True
    rcvd = getattr(exc, "rcvd", None)
    if getattr(rcvd, "code", None) in _WS_AUTH_CLOSE_CODES:
        return True
    return getattr(exc, "code", None) in _WS_AUTH_CLOSE_CODES


class AgentWebSocketClient:
    """Client WebSocket thường trực nhận lệnh khẩn cấp từ Cloud VPS."""

    def __init__(
        self,
        config_manager: AgentConfigManager,
        command_handler: CommandHandler,
        *,
        clock_guard: ClockGuard | None = None,
        connect_fn: Callable[..., Any] | None = None,
        ping_interval_sec: float = DEFAULT_PING_INTERVAL_SEC,
        backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        backoff_max_sec: float = DEFAULT_BACKOFF_MAX_SEC,
        backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
        verify_tls: bool = True,
        tls_config: TlsPinningConfig | None = None,
        device_fingerprint: str | None = None,
        refresh_token_fn: Callable[[], AgentConfig] | None = None,
        on_status_change: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        """Khởi tạo WebSocket client với backoff & handler lệnh khẩn cấp."""
        if ping_interval_sec <= 0:
            raise ValueError("ping_interval_sec must be positive.")
        if backoff_base_sec <= 0 or backoff_max_sec < backoff_base_sec:
            raise ValueError("Invalid backoff delay configuration.")
        if backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1.0.")

        self._config_manager = config_manager
        self._command_handler = command_handler
        self._clock_guard = clock_guard
        self._custom_connect = connect_fn is not None
        self._connect_fn = (
            _default_ws_connect if connect_fn is None else connect_fn
        )
        self._ping_interval_sec = float(ping_interval_sec)
        self._backoff_base_sec = float(backoff_base_sec)
        self._backoff_max_sec = float(backoff_max_sec)
        self._backoff_factor = float(backoff_factor)
        self._explicit_tls_config = tls_config is not None
        self._tls_config = resolve_default_tls_config(
            tls_config, verify_tls=bool(verify_tls)
        )
        self._verify_tls = self._tls_config.verify_tls
        self._device_fingerprint = (
            device_fingerprint.strip().lower()
            if device_fingerprint
            else None
        )
        self._refresh_token_fn = refresh_token_fn
        self._on_status_change = on_status_change
        self._clock = clock

        self._status: str = "DISCONNECTED"
        self._reconnect_count: int = 0
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread_stop_event: asyncio.Event | None = None
        self._stop_requested = False

    @property
    def status(self) -> str:
        """Trả về trạng thái kết nối hiện tại (CONNECTED/DISCONNECTED...)."""
        with self._lock:
            return self._status

    @property
    def reconnect_count(self) -> int:
        """Trả về số lần đã thử kết nối lại sau sự cố mạng."""
        with self._lock:
            return self._reconnect_count

    @property
    def is_running(self) -> bool:
        """Trả về True khi luồng WebSocket nền đang chạy."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _set_status(self, new_status: str) -> None:
        with self._lock:
            self._status = new_status
        if self._on_status_change is not None:
            self._on_status_change(new_status)

    def build_connect_kwargs(
        self,
        cfg: AgentConfig,
        ws_url: str,
    ) -> dict[str, Any]:
        """Chuẩn bị tham số TLS và Header Authorization cho wss:// / ws://."""
        kwargs: dict[str, Any] = {
            "ping_interval": self._ping_interval_sec,
            "ping_timeout": self._ping_interval_sec,
            "proxy": None,
        }
        if cfg.access_token:
            headers: dict[str, str] = {
                "Authorization": f"Bearer {cfg.access_token}"
            }
            if self._device_fingerprint:
                headers["X-Device-Fingerprint"] = self._device_fingerprint
            kwargs["additional_headers"] = headers
        if ws_url.startswith("wss://"):
            ssl_ctx = build_ssl_context(self._tls_config)
            kwargs["ssl"] = ssl_ctx
            if ssl_ctx._verify_peer_pin:
                kwargs["create_connection"] = build_pinned_ws_connection_class(
                    self._tls_config
                )
        return kwargs

    async def process_raw_message(self, raw_data: str | bytes) -> str | None:
        """Giải mã frame nhận được, gọi command_handler và dựng JSON ACK."""
        text = (
            raw_data.decode("utf-8", errors="replace")
            if isinstance(raw_data, bytes)
            else raw_data
        )
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            logger.warning("Ignored invalid JSON WebSocket frame.")
            return None

        if not isinstance(msg, Mapping):
            return None

        msg_type = str(msg.get("type", "")).strip().upper()
        if msg_type == "PONG":
            server_time = msg.get("server_time")
            if server_time and self._clock_guard is not None:
                self._clock_guard.sync_server_time(str(server_time))
            return None

        action = str(msg.get("action", "")).strip().upper()
        if not action:
            return None

        raw_params = msg.get("params")
        params: Mapping[str, Any] = (
            raw_params if isinstance(raw_params, Mapping) else {}
        )
        command_id = str(msg.get("command_id") or params.get("command_id", ""))
        start = float(self._clock())

        if action not in SUPPORTED_REMOTE_ACTIONS:
            latency_ms = max(
                0.0, round((float(self._clock()) - start) * 1000, 3)
            )
            ack = {
                "type": "ACK",
                "command_id": command_id,
                "status": "FAILED",
                "error": f"Unsupported action: {action}",
                "execution_latency_ms": latency_ms,
                "timestamp": _utc_now_iso(),
            }
            return json.dumps(ack, ensure_ascii=False)

        try:
            result = self._command_handler(msg)
            if inspect.isawaitable(result):
                ack_obj = dict(await result)
            else:
                ack_obj = dict(result)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Command handler failed (%s): %s", action, exc)
            ack_obj = {"status": "FAILED", "error": str(exc)}

        elapsed_ms = max(0.0, round((float(self._clock()) - start) * 1000, 3))
        ack_obj["type"] = "ACK"
        ack_obj.setdefault("command_id", command_id)
        ack_obj.setdefault("status", "EXECUTED")
        ack_obj.setdefault("execution_latency_ms", elapsed_ms)
        ack_obj.setdefault("timestamp", _utc_now_iso())

        if float(ack_obj["execution_latency_ms"]) >= ACK_SLA_MS:
            logger.warning(
                "Command %s exceeded SLA 5s: %.2fms",
                action,
                float(ack_obj["execution_latency_ms"]),
            )
        return json.dumps(ack_obj, ensure_ascii=False)

    async def _serve_connection(
        self,
        ws: Any,
        stop_event: asyncio.Event,
    ) -> None:
        """Đọc lệnh liên tục và gửi frame PING định kỳ giữ kết nối NAT."""
        while not stop_event.is_set():
            recv_task = asyncio.create_task(ws.recv())
            stop_task = asyncio.create_task(stop_event.wait())
            done, pending = await asyncio.wait(
                {recv_task, stop_task},
                timeout=self._ping_interval_sec,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

            if stop_task in done:
                return
            if not done:
                ping_frame = json.dumps(
                    {"type": "PING", "timestamp": _utc_now_iso()}
                )
                await ws.send(ping_frame)
                continue

            raw_msg = recv_task.result()
            ack_frame = await self.process_raw_message(raw_msg)
            if ack_frame is not None:
                await ws.send(ack_frame)

    async def _try_refresh_token(self) -> bool:
        """Làm mới JWT qua refresh_token_fn khi WS bị từ chối xác thực."""
        if self._refresh_token_fn is None:
            return False
        try:
            await asyncio.to_thread(self._refresh_token_fn)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("WebSocket JWT refresh failed: %s", exc)
            return False

    async def run(
        self,
        *,
        stop_event: asyncio.Event | None = None,
        max_attempts: int | None = None,
    ) -> int:
        """Chạy vòng lặp kết nối WSS/WS với exponential backoff tự nối lại."""
        evt = asyncio.Event() if stop_event is None else stop_event
        attempt = 0
        total_attempts = 0
        auth_refreshed = False

        while not evt.is_set():
            if max_attempts is not None and total_attempts >= max_attempts:
                break
            total_attempts += 1

            cfg = self._config_manager.load()
            ws_url = cfg.ws_commands_url()
            kwargs = self.build_connect_kwargs(cfg, ws_url)
            self._set_status("CONNECTING")

            try:
                async with self._connect_fn(ws_url, **kwargs) as ws:
                    if ws_url.startswith("wss://") and (
                        not self._custom_connect or self._explicit_tls_config
                    ):
                        verify_websocket_tls_pin(ws, self._tls_config)
                    attempt = 0
                    self._set_status("CONNECTED")
                    await self._serve_connection(ws, evt)
                    auth_refreshed = False
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "WebSocket connection error (%s): %s", ws_url, exc
                )
                if (
                    _is_ws_auth_error(exc)
                    and not auth_refreshed
                    and await self._try_refresh_token()
                ):
                    auth_refreshed = True
                    attempt = 0
                    continue
                auth_refreshed = False

            if evt.is_set():
                break
            if max_attempts is not None and total_attempts >= max_attempts:
                break

            delay = compute_backoff_seconds(
                attempt,
                base_delay=self._backoff_base_sec,
                max_delay=self._backoff_max_sec,
                factor=self._backoff_factor,
            )
            attempt += 1
            with self._lock:
                self._reconnect_count += 1
            self._set_status("RECONNECTING")
            try:
                await asyncio.wait_for(evt.wait(), timeout=delay)
            except TimeoutError:
                continue

        self._set_status("DISCONNECTED")
        return total_attempts

    def _run_thread(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        stop_evt = asyncio.Event()
        with self._lock:
            self._loop = loop
            self._thread_stop_event = stop_evt
            if self._stop_requested:
                stop_evt.set()
        try:
            loop.run_until_complete(self.run(stop_event=stop_evt))
        finally:
            with self._lock:
                self._loop = None
                self._thread_stop_event = None
            loop.close()

    def start(self) -> None:
        """Khởi chạy WebSocket client trên luồng nền riêng."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_requested = False
            self._thread = threading.Thread(
                target=self._run_thread,
                name="OGK-WSClient",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_sec: float = 3.0) -> None:
        """Dừng an toàn luồng nền WebSocket client."""
        with self._lock:
            loop = self._loop
            stop_evt = self._thread_stop_event
            thread = self._thread
            # A stop may arrive before the worker publishes its event loop.
            self._stop_requested = True
            if loop is not None and stop_evt is not None:
                loop.call_soon_threadsafe(stop_evt.set)
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
