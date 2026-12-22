"""
OpenGuard Kids - Bộ đồng bộ nhịp tim 60s, Policy HMAC & Event Batch (F4, F5).
Phân hệ: agent/comm/heartbeat.py (TV2 - Phú).

Tuân thủ:
- Gửi nhịp tim 60s qua HTTPS/HTTP (GET /health), cập nhật server_time UTC
  cho ClockGuard để chống lùi giờ & lệch múi giờ Cloud (M6).
- Đối chiếu policy_version, tải GET /api/v1/policy/current và **xác thực
  chữ ký HMAC-SHA256** (khớp canonical JSON của server/app/schemas/policy.py)
  trước khi lưu vào agent/storage/local_cache.py.
- Đẩy lô sự kiện lên POST /api/v1/events/batch kèm idempotency_key bền vững
  khi mạng chập chờn; tự động làm mới JWT 1 lần khi gặp HTTP 401.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import requests

from agent.comm.tls_pinning import (
    TlsPinningConfig,
    build_pinned_requests_session,
    resolve_default_tls_config,
)
from agent.core.clock_guard import ClockCheckResult, ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager
from agent.storage.local_cache import LocalCache

logger = logging.getLogger("OGK-Heartbeat")

DEFAULT_HEARTBEAT_INTERVAL_SEC: float = 60.0
DEFAULT_HTTP_TIMEOUT_SEC: float = 10.0
DEFAULT_BATCH_LIMIT: int = 100
DEFAULT_MAX_BATCHES_PER_TICK: int = 10
_HEX_CHARS = frozenset("0123456789abcdef")


def _policy_object(payload: Any) -> Mapping[str, Any]:
    if isinstance(payload, Mapping):
        return payload
    raise ValueError("Policy payload must be a JSON object.")


class PolicyIntegrityError(ValueError):
    """Ngoại lệ khi chính sách tải về sai hoặc thiếu chữ ký HMAC-SHA256."""


@dataclass(frozen=True)
class EventFlushResult:
    """Tổng hợp kết quả đẩy các lô sự kiện lên POST /api/v1/events/batch."""

    batches_sent: int
    events_acked: int
    deduplicated_batches: int
    stopped_on_error: bool
    error: str = ""
    events_dropped: int = 0


@dataclass(frozen=True)
class HeartbeatResult:
    """Kết quả đầy đủ của một chu kỳ nhịp tim 60s."""

    server_online: bool
    clock_result: ClockCheckResult | None
    policy_updated: bool
    policy_version: int
    policy_rejected: bool
    flush_result: EventFlushResult
    error: str = ""


def build_policy_signing_payload(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Dựng payload chuẩn khớp server/app/schemas/policy.py để verify HMAC."""
    version_raw = policy.get("policy_version", policy.get("version", 0))
    payload: dict[str, Any] = {
        "child_id": int(policy["child_id"]),
        "policy_version": int(version_raw),
        "daily_limit_minutes": int(policy["daily_limit_minutes"]),
        "weekend_limit_minutes": int(policy["weekend_limit_minutes"]),
        "schedule_matrix": str(policy["schedule_matrix"]),
        "blocked_app_hashes": [
            str(item) for item in policy.get("blocked_app_hashes", [])
        ],
        "blocked_domains": [
            str(item) for item in policy.get("blocked_domains", [])
        ],
        "whitelist_domains": [
            str(item) for item in policy.get("whitelist_domains", [])
        ],
        "quota_limited_domains": [
            str(item) for item in policy.get("quota_limited_domains", [])
        ],
        "schedule_limited_domains": [
            str(item) for item in policy.get("schedule_limited_domains", [])
        ],
        "safesearch_enforced": bool(policy["safesearch_enforced"]),
    }
    app_mode = (
        str(policy.get("app_control_mode") or "blocklist").strip().lower()
    )
    raw_rules = policy.get("app_rules") or []
    app_rules = [
        {
            "name": str(r.get("name") or "").strip().lower(),
            "sha256": (
                str(r.get("sha256")).strip().lower()
                if r.get("sha256")
                else None
            ),
            "mode": str(r.get("mode") or "block").strip().lower(),
        }
        for r in raw_rules
        if isinstance(r, Mapping)
    ]
    if app_mode != "blocklist" or app_rules:
        payload["app_control_mode"] = app_mode
        payload["app_rules"] = app_rules
    raw_budgets = policy.get("app_group_budgets") or []
    canon_budgets = [
        {
            "group_name": str(b.get("group_name") or "").strip().lower(),
            "label": str(b.get("label") or "").strip(),
            "daily_limit_minutes": (
                int(b["daily_limit_minutes"])
                if b.get("daily_limit_minutes") is not None
                else None
            ),
            "apps": sorted(
                {
                    str(a).strip().lower()
                    for a in (b.get("apps") or ())
                    if str(a).strip()
                }
            ),
        }
        for b in raw_budgets
        if isinstance(b, Mapping)
    ]
    if canon_budgets:
        payload["app_group_budgets"] = canon_budgets
    raw_url_rules = policy.get("url_filter_rules") or []
    canon_url_rules = [
        {
            "host": str(u.get("host") or "").strip().lower().rstrip("."),
            "path_prefix": str(u.get("path_prefix") or "/").strip(),
        }
        for u in raw_url_rules
        if isinstance(u, Mapping)
    ]
    if canon_url_rules:
        payload["url_filter_rules"] = canon_url_rules
    return payload


def compute_policy_hmac_sha256(
    policy: Mapping[str, Any],
    secret_key: str,
) -> str:
    """Tính chữ ký HMAC-SHA256 (64 hex thường) của bản ghi chính sách."""
    if not secret_key:
        raise ValueError("HMAC secret key must not be empty.")
    canonical = json.dumps(
        build_policy_signing_payload(policy),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(
        secret_key.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()


def is_valid_hmac_hex(signature: Any) -> bool:
    """Kiểm tra định dạng chuỗi HMAC-SHA256 gồm đúng 64 ký tự hex."""
    if not isinstance(signature, str):
        return False
    cleaned = signature.strip().lower()
    return len(cleaned) == 64 and all(ch in _HEX_CHARS for ch in cleaned)


def verify_policy_hmac_sha256(
    policy: Mapping[str, Any],
    secret_key: str,
) -> bool:
    """Xác minh toàn vẹn HMAC-SHA256 theo thời gian hằng (constant-time)."""
    signature = policy.get("hmac_signature")
    if not is_valid_hmac_hex(signature) or not secret_key:
        return False
    try:
        expected = compute_policy_hmac_sha256(policy, secret_key)
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, str(signature).strip().lower())


class HeartbeatClient:
    """Quản lý nhịp tim 60s, đồng bộ UTC/Policy ký HMAC & đẩy Event Batch."""

    def __init__(
        self,
        config_manager: AgentConfigManager,
        cache: LocalCache,
        clock_guard: ClockGuard | None = None,
        *,
        interval_sec: float = DEFAULT_HEARTBEAT_INTERVAL_SEC,
        timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC,
        verify_tls: bool = True,
        tls_config: TlsPinningConfig | None = None,
        require_hmac: bool = True,
        drop_invalid_batches: bool = True,
        device_fingerprint: str | None = None,
        http_get: Callable[..., Any] | None = None,
        http_post: Callable[..., Any] | None = None,
        refresh_token_fn: Callable[[], AgentConfig] | None = None,
        on_policy_updated: Callable[[dict[str, Any]], None] | None = None,
        on_clock_tamper: Callable[[ClockCheckResult], None] | None = None,
        on_batch_rejected: (
            Callable[[str, list[dict[str, Any]], str], None] | None
        ) = None,
    ) -> None:
        """Khởi tạo HeartbeatClient hỗ trợ Cloud HTTPS và Local HTTP."""
        if interval_sec <= 0:
            raise ValueError("interval_sec must be positive.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")

        self._config_manager = config_manager
        self._cache = cache
        self._clock_guard = (
            ClockGuard(cache=cache) if clock_guard is None else clock_guard
        )
        self._interval_sec = float(interval_sec)
        self._timeout_sec = float(timeout_sec)
        resolved_tls = resolve_default_tls_config(
            tls_config, verify_tls=bool(verify_tls)
        )
        self._tls_config = resolved_tls
        self._verify_tls = resolved_tls.verify_tls
        self._require_hmac = bool(require_hmac)
        self._drop_invalid_batches = bool(drop_invalid_batches)
        self._device_fingerprint = (
            device_fingerprint.strip().lower()
            if device_fingerprint
            else None
        )
        self._custom_http_get = http_get is not None
        self._custom_http_post = http_post is not None
        self._http_get = requests.get if http_get is None else http_get
        self._http_post = requests.post if http_post is None else http_post
        self._refresh_token_fn = refresh_token_fn
        self._on_policy_updated = on_policy_updated
        self._on_clock_tamper = on_clock_tamper
        self._on_batch_rejected = on_batch_rejected

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def interval_sec(self) -> float:
        """Trả về chu kỳ nhịp tim (giây, mặc định 60s)."""
        return self._interval_sec

    @property
    def is_running(self) -> bool:
        """Trả về True khi luồng nhịp tim nền đang hoạt động."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _auth_headers(self, cfg: AgentConfig) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {cfg.access_token}"}
        if self._device_fingerprint:
            headers["X-Device-Fingerprint"] = self._device_fingerprint
        return headers

    def _do_http(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Mapping[str, Any] | None = None,
    ) -> Any:
        """Thực thi GET/POST hỗ trợ TLS pinning khi không inject mock."""
        use_custom = (
            self._custom_http_get
            if method == "GET"
            else self._custom_http_post
        )
        if (
            not use_custom
            and self._tls_config is not None
            and self._tls_config.has_custom_tls
        ):
            with build_pinned_requests_session(self._tls_config) as sess:
                if method == "GET":
                    return sess.get(
                        url, headers=headers, timeout=self._timeout_sec
                    )
                return sess.post(
                    url,
                    headers=headers,
                    json=dict(json_body or {}),
                    timeout=self._timeout_sec,
                )
        if method == "GET":
            kwargs: dict[str, Any] = {
                "timeout": self._timeout_sec,
                "verify": self._verify_tls,
            }
            if headers is not None:
                kwargs["headers"] = headers
            return self._http_get(url, **kwargs)
        return self._http_post(
            url,
            headers=headers,
            json=dict(json_body or {}),
            timeout=self._timeout_sec,
            verify=self._verify_tls,
        )

    def _request_with_refresh(
        self,
        method: str,
        url: str,
        cfg: AgentConfig,
        *,
        json_body: Mapping[str, Any] | None = None,
    ) -> tuple[Any, AgentConfig]:
        """Gửi HTTP kèm JWT Bearer; tự refresh token 1 lần nếu bị 401."""
        active_cfg = cfg
        for attempt in range(2):
            headers = self._auth_headers(active_cfg)
            resp = self._do_http(
                method, url, headers=headers, json_body=json_body
            )
            if (
                int(resp.status_code) == 401
                and attempt == 0
                and self._refresh_token_fn is not None
            ):
                active_cfg = self._refresh_token_fn()
                if not cfg.same_binding(active_cfg):
                    raise PolicyIntegrityError("Device changed during retry")
                continue
            return resp, active_cfg
        return resp, active_cfg  # pragma: no cover

    def check_health_and_sync_clock(
        self,
        config: AgentConfig | None = None,
    ) -> tuple[bool, ClockCheckResult | None, str]:
        """Gọi GET /health, kiểm tra trạng thái DB & đồng bộ UTC Cloud."""
        cfg = self._config_manager.load() if config is None else config
        url = f"{cfg.server_url}/health"
        try:
            resp = self._do_http("GET", url)
            if int(resp.status_code) != 200:
                return False, None, f"Health HTTP {resp.status_code}"
            payload = resp.json()
        except (requests.RequestException, OSError, ValueError) as exc:
            return False, None, str(exc)

        if not isinstance(payload, Mapping):
            return False, None, "Invalid /health JSON payload."
        if str(payload.get("status", "")).lower() == "unhealthy":
            return False, None, "Server reported unhealthy status."

        clock_res: ClockCheckResult | None = None
        server_ts = payload.get("timestamp")
        if server_ts:
            try:
                clock_res = self._clock_guard.sync_server_time(str(server_ts))
            except ValueError as exc:
                logger.warning(
                    "Invalid /health timestamp %r: %s", server_ts, exc
                )
            else:
                if clock_res.tampered and self._on_clock_tamper is not None:
                    self._on_clock_tamper(clock_res)
        return True, clock_res, ""

    def _validate_policy_signature(
        self,
        policy: Mapping[str, Any],
        cfg: AgentConfig,
    ) -> None:
        """Kiểm định chữ ký HMAC-SHA256 trước khi ghi chính sách xuống DB."""
        if cfg.hmac_secret:
            if not verify_policy_hmac_sha256(policy, cfg.hmac_secret):
                raise PolicyIntegrityError(
                    "Policy HMAC-SHA256 signature verification failed."
                )
            return
        if self._require_hmac:
            raise PolicyIntegrityError(
                "Missing hmac_secret to verify policy HMAC-SHA256 signature."
            )
        if not is_valid_hmac_hex(policy.get("hmac_signature")):
            raise PolicyIntegrityError(
                "Policy hmac_signature has invalid SHA-256 hex format."
            )
        logger.warning(
            "Saving policy v%s without cryptographic HMAC key "
            "(require_hmac=False).",
            policy.get("policy_version"),
        )

    def exchange(
        self, cfg: AgentConfig, used: int, status: str,
        acknowledged: list[str],
    ) -> tuple[AgentConfig, dict[str, Any]]:
        resp, cfg = self._request_with_refresh(
            "POST", f"{cfg.api_base_url}/heartbeat", cfg,
            json_body={
                "status": status, "quota_used_sec": used,
                "policy_version": self._cache.get_policy_version(),
                "acknowledged": acknowledged,
            },
        )
        if resp.status_code != 200:
            raise OSError(f"Heartbeat failed: HTTP {resp.status_code}")
        data = resp.json()
        if not cfg.same_binding(self._config_manager.load()):
            raise PolicyIntegrityError("Device changed during heartbeat")
        if cfg.child_id and data["child_id"] != cfg.child_id:
            raise PolicyIntegrityError("Heartbeat owner mismatch")
        return cfg, data

    def sync_policy(
        self,
        config: AgentConfig | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any] | None:
        """Tải GET /policy/current, đối chiếu version, verify HMAC & lưu."""
        cfg = self._config_manager.load() if config is None else config
        if not cfg.is_enrolled:
            return None

        url = f"{cfg.api_base_url}/policy/current"
        resp, active_cfg = self._request_with_refresh("GET", url, cfg)
        if int(resp.status_code) != 200:
            raise OSError(f"Policy sync failed with HTTP {resp.status_code}")

        policy = _policy_object(resp.json())

        remote_ver = int(
            policy.get("policy_version", policy.get("version", 0))
        )
        local_ver = self._cache.get_policy_version()
        local = self._cache.load_policy()
        remote_child = int(policy.get("child_id", 0))
        if cfg.child_id and remote_child != cfg.child_id:
            raise PolicyIntegrityError("Policy owner mismatch")
        changed = bool(local and local["child_id"] != remote_child)
        if not force and not changed and remote_ver <= local_ver:
            return None

        if not cfg.same_binding(self._config_manager.load()):
            raise PolicyIntegrityError("Device changed during policy sync")
        self._validate_policy_signature(policy, active_cfg)
        if changed:
            self._cache.purge_all_data()
            self._cache.bind_device(cfg.device_id or "", remote_child)
        saved = self._cache.save_policy(policy)
        if self._on_policy_updated is not None:
            self._on_policy_updated(saved)
        return saved

    def _salvage_422_batch(
        self,
        url: str,
        active_cfg: AgentConfig,
        batch_key: str,
        events: list[dict[str, Any]],
    ) -> tuple[AgentConfig, int, int, int, str]:
        """Tách lô bị HTTP 422: cứu bản ghi hợp lệ, bỏ bản ghi lỗi đỡ kẹt."""
        salvaged = 0
        dedup = 0
        dropped: list[dict[str, Any]] = []
        if len(events) == 1:
            dropped.append(events[0])
        else:
            key_prefix = batch_key[:100]
            for idx, ev in enumerate(events):
                single_body = {
                    "idempotency_key": f"{key_prefix}#i{idx}",
                    "device_id": active_cfg.device_id,
                    "events": [ev],
                }
                try:
                    resp, active_cfg = self._request_with_refresh(
                        "POST", url, active_cfg, json_body=single_body
                    )
                except Exception as exc:
                    logger.debug("Event retry failed", exc_info=True)
                    return active_cfg, salvaged, dedup, 0, str(exc)
                code = int(resp.status_code)
                if code == 200:
                    salvaged += 1
                    try:
                        rdata = resp.json()
                    except ValueError:
                        rdata = {}
                    if isinstance(rdata, Mapping) and bool(
                        rdata.get("deduplicated")
                    ):
                        dedup += 1
                elif code == 422:
                    dropped.append(ev)
                else:
                    return (
                        active_cfg,
                        salvaged,
                        dedup,
                        0,
                        f"Event salvage rejected with HTTP {code}",
                    )
        if dropped:
            msg = f"Dropped {len(dropped)} invalid event(s) (HTTP 422)"
            logger.error("%s (key=%s)", msg, batch_key)
            if self._on_batch_rejected is not None:
                self._on_batch_rejected(batch_key, dropped, msg)
        self._cache.ack_batch(batch_key)
        return active_cfg, salvaged, dedup, len(dropped), ""

    def flush_events(
        self,
        config: AgentConfig | None = None,
        *,
        batch_limit: int = DEFAULT_BATCH_LIMIT,
        max_batches: int = DEFAULT_MAX_BATCHES_PER_TICK,
    ) -> EventFlushResult:
        """Đẩy hàng đợi sự kiện theo lô kèm idempotency_key bền vững."""
        cfg = self._config_manager.load() if config is None else config
        if not cfg.is_enrolled:
            return EventFlushResult(0, 0, 0, False)

        url = f"{cfg.api_base_url}/events/batch"
        active_cfg = cfg
        batches_sent = 0
        events_acked = 0
        dedup_count = 0
        events_dropped = 0
        last_error = ""

        for _ in range(max_batches):
            pending = self._cache.peek_pending_batch(limit=batch_limit)
            if pending is None:
                break
            batch_key, events = pending
            if not self._cache.belongs_to(cfg.device_id, cfg.child_id):
                return EventFlushResult(
                    batches_sent, events_acked, dedup_count, True,
                    "Device changed during upload", events_dropped,
                )
            body = {
                "idempotency_key": batch_key,
                "device_id": active_cfg.device_id,
                "events": events,
            }
            try:
                resp, active_cfg = self._request_with_refresh(
                    "POST", url, active_cfg, json_body=body
                )
            except Exception as exc:
                logger.warning("Event batch flush error: %s", exc)
                logger.debug("Event batch failure", exc_info=True)
                return EventFlushResult(
                    batches_sent,
                    events_acked,
                    dedup_count,
                    True,
                    str(exc),
                    events_dropped,
                )

            code = int(resp.status_code)
            if code == 422 and self._drop_invalid_batches:
                (
                    active_cfg,
                    salvaged,
                    sub_dedup,
                    dropped_cnt,
                    salvage_err,
                ) = self._salvage_422_batch(url, active_cfg, batch_key, events)
                events_acked += salvaged
                dedup_count += sub_dedup
                events_dropped += dropped_cnt
                if salvage_err:
                    return EventFlushResult(
                        batches_sent,
                        events_acked,
                        dedup_count,
                        True,
                        salvage_err,
                        events_dropped,
                    )
                if salvaged > 0:
                    batches_sent += 1
                last_error = (
                    f"Event batch rejected with HTTP 422 (key={batch_key})"
                )
                continue

            if code != 200:
                msg = f"Event batch rejected with HTTP {code}"
                logger.warning("%s (key=%s)", msg, batch_key)
                return EventFlushResult(
                    batches_sent,
                    events_acked,
                    dedup_count,
                    True,
                    msg,
                    events_dropped,
                )

            try:
                resp_data = resp.json()
            except ValueError:
                resp_data = {}
            if isinstance(resp_data, Mapping) and bool(
                resp_data.get("deduplicated")
            ):
                dedup_count += 1
            acked = self._cache.ack_batch(batch_key)
            batches_sent += 1
            events_acked += acked

        return EventFlushResult(
            batches_sent,
            events_acked,
            dedup_count,
            False,
            last_error,
            events_dropped,
        )

    def run_once(self, *, force_policy: bool = False) -> HeartbeatResult:
        """Chạy trọn 1 nhịp tim: /health (UTC) -> /policy -> /events/batch."""
        cfg = self._config_manager.load()
        online, clock_res, health_err = self.check_health_and_sync_clock(cfg)
        if not online:
            return HeartbeatResult(
                server_online=False,
                clock_result=clock_res,
                policy_updated=False,
                policy_version=self._cache.get_policy_version(),
                policy_rejected=False,
                flush_result=EventFlushResult(0, 0, 0, False),
                error=health_err,
            )

        policy_updated = False
        policy_rejected = False
        error_msg = ""
        try:
            updated = self.sync_policy(cfg, force=force_policy)
            policy_updated = updated is not None
        except PolicyIntegrityError as exc:
            policy_rejected = True
            error_msg = str(exc)
            logger.error("Rejected tampered/unverified policy: %s", exc)
        except (
            requests.RequestException,
            OSError,
            ValueError,
            RuntimeError,
        ) as exc:
            error_msg = str(exc)
            logger.warning("Policy sync error: %s", exc)

        latest_cfg = self._config_manager.load()
        flush_res = self.flush_events(latest_cfg)
        if not error_msg and flush_res.error:
            error_msg = flush_res.error

        return HeartbeatResult(
            server_online=True,
            clock_result=clock_res,
            policy_updated=policy_updated,
            policy_version=self._cache.get_policy_version(),
            policy_rejected=policy_rejected,
            flush_result=flush_res,
            error=error_msg,
        )

    def as_comm_sync_callback(
        self,
    ) -> Callable[[AgentConfig], Mapping[str, Any] | None]:
        """Xuất callback tương thích comm_sync_fn của Service Coordinator."""

        def _callback(cfg: AgentConfig) -> Mapping[str, Any] | None:
            updated: dict[str, Any] | None = None
            try:
                updated = self.sync_policy(cfg)
            except (
                PolicyIntegrityError,
                requests.RequestException,
                OSError,
                ValueError,
                RuntimeError,
            ) as exc:
                logger.warning("comm_sync policy error: %s", exc)
            self.flush_events(self._config_manager.load())
            return updated

        return _callback

    def run_loop(
        self,
        *,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
    ) -> int:
        """Vòng lặp gửi nhịp tim định kỳ mỗi 60 giây."""
        evt = self._stop_event if stop_event is None else stop_event
        cycles = 0
        while not evt.is_set():
            self.run_once()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            evt.wait(self._interval_sec)
        return cycles

    def start(self) -> None:
        """Khởi chạy luồng nền gửi nhịp tim 60s."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self.run_loop,
                kwargs={"stop_event": self._stop_event},
                name="OGK-Heartbeat",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_sec: float = 3.0) -> None:
        """Dừng an toàn luồng nền nhịp tim."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
