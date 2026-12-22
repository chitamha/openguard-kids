"""
OpenGuard Kids - Bộ nhớ đệm SQLite cục bộ & hàng đợi sự kiện (F4, NT2, M5).

Tuân thủ:
- F4: Lưu trữ chính sách offline (C:\\ProgramData\\OpenGuardKids\\agent.db) và
  hàng đợi sự kiện kèm idempotency_key nhất quán khi retry qua mạng chập chờn.
- NT2: Kiểm định tối thiểu hóa dữ liệu - từ chối mọi URL đầy đủ, query,
  tiêu đề cửa sổ, nội dung gõ phím hoặc ảnh chụp màn hình trước khi lưu.
- NT3: Hàng đợi yêu cầu của trẻ ("Xin thêm giờ", "Báo chặn nhầm").
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import sqlite3
import threading
import urllib.parse
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any

DEFAULT_SCHEDULE_MATRIX: str = "1" * 336
MAX_SUBJECT_LENGTH: int = 255
_FORBIDDEN_SUBJECT_CHARS: frozenset[str] = frozenset(
    ("/", "\\", "?", "&", "=", "#", "@", ":")
)
_FQDN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63})+$"
)
_BINARY_NAME_PATTERN = re.compile(
    r"^[\w(\[][\w.+()\[\]~!$',%-]{0,254}$",
    re.UNICODE,
)

FORBIDDEN_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "url",
        "full_url",
        "url_path",
        "path",
        "query",
        "query_string",
        "params",
        "window_title",
        "title",
        "page_title",
        "tab_title",
        "keystrokes",
        "keylog",
        "screenshot",
        "screenshots",
        "screen_capture",
        "clipboard",
    }
)


def _scan_forbidden_nt2_fields(value: Any) -> None:
    """Quét đệ quy các trường lồng nhau vi phạm nguyên tắc NT2."""
    if isinstance(value, Mapping):
        for raw_key, nested in value.items():
            if str(raw_key).strip().lower() in FORBIDDEN_EVENT_FIELDS:
                raise ValueError(
                    f"NT2 violation: forbidden field {raw_key!r}."
                )
            _scan_forbidden_nt2_fields(nested)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_forbidden_nt2_fields(item)


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC hiện tại theo chuẩn ISO 8601 đuôi 'Z'."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def default_data_dir() -> Path:
    """Trả về thư mục dữ liệu chuẩn của Agent dưới ProgramData."""
    base = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    return Path(base) / "OpenGuardKids"


_MULTIPART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "info.vn",
        "ac.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "edu.au",
        "co.jp",
        "ne.jp",
    }
)
_WEB_EVENT_TYPES: frozenset[str] = frozenset(
    {"domain_query", "web_blocked", "blocked_domain", "web_usage"}
)


def to_second_level_domain(raw_domain: str) -> str:
    """Rút gọn FQDN về tên miền cấp hai chuẩn F3 & NT2."""
    host = raw_domain.strip().lower()
    host = host.removeprefix("*.")
    host = host.rstrip(".")
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _MULTIPART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return tail2


def default_db_path() -> Path:
    """Trả về đường dẫn CSDL SQLite mặc định agent.db của Agent."""
    return default_data_dir() / "agent.db"


def validate_nt2_subject(
    subject: str,
    *,
    allow_app_name: bool = True,
) -> str:
    """Kiểm tra subject tuân thủ NT2 (khớp quy tắc FQDN/binary Server)."""
    cleaned = subject.strip()
    if not cleaned:
        raise ValueError("NT2 violation: subject must not be empty.")

    forbidden_tokens = ("://", "/", "\\", "?", "#", "&", "=")
    if any(tok in cleaned for tok in forbidden_tokens):
        raise ValueError(
            "NT2 violation: subject must not contain URL paths or queries."
        )

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(
            "NT2 violation: subject must not contain whitespace or "
            "control characters."
        )

    if len(cleaned) > MAX_SUBJECT_LENGTH:
        raise ValueError(
            f"NT2 violation: subject exceeds {MAX_SUBJECT_LENGTH} characters."
        )
    if ".." in cleaned or any(
        ch in _FORBIDDEN_SUBJECT_CHARS for ch in cleaned
    ):
        raise ValueError(
            "NT2 violation: subject contains forbidden characters."
        )

    candidate = cleaned.removeprefix("*.")
    if not allow_app_name:
        if "." not in candidate or _FQDN_PATTERN.match(candidate) is None:
            raise ValueError(
                "NT2 violation: domain subject must be a valid FQDN."
            )
        return cleaned

    if (
        _FQDN_PATTERN.match(candidate) is None
        and _BINARY_NAME_PATTERN.match(cleaned) is None
    ):
        raise ValueError(
            "NT2 violation: subject must be a valid FQDN or executable name."
        )
    return cleaned


def normalize_app_subject(subject: str) -> str:
    """Chuẩn hóa tên tệp .exe (đổi khoảng trắng -> '_') tuân thủ NT2."""
    cleaned = subject.strip()
    if not cleaned:
        raise ValueError("NT2 violation: subject must not be empty.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError(
            "NT2 violation: subject must not contain control characters."
        )
    normalized = "_".join(cleaned.split())
    return validate_nt2_subject(normalized, allow_app_name=True)


def sanitize_subject_for_request(raw_subject: str) -> str:
    """Rút gọn URL hoặc đường dẫn về FQDN/tên app thuần cho yêu cầu NT3."""
    cleaned = raw_subject.strip()
    if not cleaned:
        raise ValueError("Target subject must not be empty.")

    if "://" in cleaned or "/" in cleaned or "?" in cleaned:
        candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
        parsed = urllib.parse.urlsplit(candidate)
        if not parsed.hostname:
            raise ValueError("Cannot extract domain from target_subject.")
        return validate_nt2_subject(
            parsed.hostname.lower(), allow_app_name=False
        )

    if "\\" in cleaned:
        basename = PureWindowsPath(cleaned).name
        return normalize_app_subject(basename)

    if ":" in cleaned and "@" not in cleaned:
        parsed_hp = urllib.parse.urlsplit(f"http://{cleaned}")
        try:
            port = parsed_hp.port
        except ValueError:
            port = None
        if parsed_hp.hostname and port is not None:
            return validate_nt2_subject(
                parsed_hp.hostname.lower(), allow_app_name=False
            )

    if cleaned.lower().endswith(".exe"):
        return normalize_app_subject(cleaned)

    return validate_nt2_subject(cleaned, allow_app_name=True)


class LocalCache:
    """Quản lý CSDL SQLite cục bộ tại agent.db an toàn đa luồng (WAL)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        """Khởi tạo kết nối SQLite WAL và dựng lược đồ bảng nếu chưa có."""
        self._db_path: Path = (
            default_db_path() if db_path is None else Path(db_path)
        )
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    @property
    def db_path(self) -> Path:
        """Trả về đường dẫn tệp SQLite đang quản lý."""
        return self._db_path

    def _init_db(self) -> None:
        """Thiết lập chế độ WAL và khởi tạo các bảng lưu trữ cục bộ."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cached_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_id INTEGER,
                    child_id INTEGER NOT NULL DEFAULT 0,
                    policy_version INTEGER NOT NULL,
                    daily_limit_minutes INTEGER NOT NULL,
                    weekend_limit_minutes INTEGER NOT NULL,
                    schedule_matrix TEXT NOT NULL,
                    blocked_app_hashes TEXT NOT NULL,
                    app_control_mode TEXT NOT NULL DEFAULT 'blocklist',
                    app_rules TEXT NOT NULL DEFAULT '[]',
                    app_group_budgets TEXT NOT NULL DEFAULT '[]',
                    url_filter_rules TEXT NOT NULL DEFAULT '[]',
                    blocked_domains TEXT NOT NULL,
                    whitelist_domains TEXT NOT NULL,
                    quota_limited_domains TEXT NOT NULL DEFAULT '[]',
                    schedule_limited_domains TEXT NOT NULL DEFAULT '[]',
                    safesearch_enforced INTEGER NOT NULL,
                    hmac_signature TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            policy_cols = {
                str(col_row[1])
                for col_row in conn.execute(
                    "PRAGMA table_info(cached_policy);"
                ).fetchall()
            }
            if "policy_id" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy ADD COLUMN policy_id INTEGER;"
                )
            if "child_id" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN child_id INTEGER NOT NULL DEFAULT 0;"
                )
            if "app_control_mode" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy ADD COLUMN app_control_mode "
                    "TEXT NOT NULL DEFAULT 'blocklist';"
                )
            if "app_rules" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN app_rules TEXT NOT NULL DEFAULT '[]';"
                )
            if "app_group_budgets" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN app_group_budgets TEXT NOT NULL DEFAULT '[]';"
                )
            if "url_filter_rules" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN url_filter_rules TEXT NOT NULL DEFAULT '[]';"
                )
            if "quota_limited_domains" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN quota_limited_domains TEXT NOT NULL "
                    "DEFAULT '[]';"
                )
            if "schedule_limited_domains" not in policy_cols:
                conn.execute(
                    "ALTER TABLE cached_policy "
                    "ADD COLUMN schedule_limited_domains TEXT NOT NULL "
                    "DEFAULT '[]';"
                )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL,
                    sha256 TEXT,
                    policy_id INTEGER,
                    batch_key TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            eq_cols = {
                str(col_row[1])
                for col_row in conn.execute(
                    "PRAGMA table_info(event_queue);"
                ).fetchall()
            }
            if "policy_id" not in eq_cols:
                conn.execute(
                    "ALTER TABLE event_queue ADD COLUMN policy_id INTEGER;"
                )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS child_request_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    requested_minutes INTEGER NOT NULL DEFAULT 15,
                    target_subject TEXT NOT NULL DEFAULT '',
                    synced INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def save_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        """Lưu bản ghi chính sách đã xác thực xuống cache offline."""
        from agent.core.schedule_matrix import decode_schedule_bits

        raw_pid = policy.get("id", policy.get("policy_id"))
        policy_id = int(raw_pid) if raw_pid is not None else None
        child_id = int(policy.get("child_id", 0))
        version_raw = policy.get("policy_version", policy.get("version", 1))
        policy_version = int(version_raw)
        daily_limit = int(policy.get("daily_limit_minutes", 120))
        weekend_limit = int(policy.get("weekend_limit_minutes", 180))
        if (
            (policy_id is not None and policy_id < 0)
            or child_id < 0
            or policy_version < 0
            or daily_limit < 0
            or weekend_limit < 0
        ):
            raise ValueError("Policy numeric fields must be non-negative.")

        schedule_matrix = str(
            policy.get("schedule_matrix", DEFAULT_SCHEDULE_MATRIX)
        )
        decode_schedule_bits(schedule_matrix)
        blocked_hashes = [
            str(item).strip().lower()
            for item in policy.get("blocked_app_hashes", [])
        ]
        app_mode = (
            str(policy.get("app_control_mode", "blocklist")).strip().lower()
            or "blocklist"
        )
        if app_mode not in ("blocklist", "allowlist"):
            raise ValueError(f"Invalid app_control_mode: {app_mode!r}")
        raw_rules = policy.get("app_rules", [])
        app_rules = [
            dict(r) for r in raw_rules if isinstance(r, Mapping)
        ]
        raw_budgets = policy.get("app_group_budgets", [])
        app_group_budgets = [
            dict(b) for b in raw_budgets if isinstance(b, Mapping)
        ]
        raw_url_rules = policy.get("url_filter_rules", [])
        url_filter_rules = [
            dict(u) for u in raw_url_rules if isinstance(u, Mapping)
        ]
        has_blocked = (
            "blocked_domains" in policy
            and policy["blocked_domains"] is not None
        )
        blocked_domains: list[str] | None = (
            [
                str(item).strip().lower()
                for item in policy["blocked_domains"]
            ]
            if has_blocked
            else None
        )
        whitelist_domains = [
            str(item).strip().lower()
            for item in policy.get("whitelist_domains", [])
        ]
        quota_limited_domains = [
            str(item).strip().lower()
            for item in policy.get("quota_limited_domains", [])
        ]
        schedule_limited_domains = [
            str(item).strip().lower()
            for item in policy.get("schedule_limited_domains", [])
        ]
        safesearch = bool(policy.get("safesearch_enforced", True))
        hmac_sig = str(policy.get("hmac_signature", ""))
        updated_at = str(policy.get("updated_at") or _utc_now_iso())

        normalized: dict[str, Any] = {
            "id": policy_id,
            "policy_id": policy_id,
            "child_id": child_id,
            "policy_version": policy_version,
            "daily_limit_minutes": daily_limit,
            "weekend_limit_minutes": weekend_limit,
            "schedule_matrix": schedule_matrix,
            "blocked_app_hashes": blocked_hashes,
            "app_control_mode": app_mode,
            "app_rules": app_rules,
            "app_group_budgets": app_group_budgets,
            "url_filter_rules": url_filter_rules,
            "blocked_domains": blocked_domains,
            "whitelist_domains": whitelist_domains,
            "quota_limited_domains": quota_limited_domains,
            "schedule_limited_domains": schedule_limited_domains,
            "safesearch_enforced": safesearch,
            "hmac_signature": hmac_sig,
            "updated_at": updated_at,
        }

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute(
                """
                INSERT INTO cached_policy (
                    id, policy_id, child_id, policy_version,
                    daily_limit_minutes, weekend_limit_minutes,
                    schedule_matrix, blocked_app_hashes, app_control_mode,
                    app_rules, app_group_budgets, url_filter_rules,
                    blocked_domains, whitelist_domains,
                    quota_limited_domains, schedule_limited_domains,
                    safesearch_enforced, hmac_signature, updated_at
                )
                VALUES (
                    1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                ON CONFLICT(id) DO UPDATE SET
                    policy_id = excluded.policy_id,
                    child_id = excluded.child_id,
                    policy_version = excluded.policy_version,
                    daily_limit_minutes = excluded.daily_limit_minutes,
                    weekend_limit_minutes = excluded.weekend_limit_minutes,
                    schedule_matrix = excluded.schedule_matrix,
                    blocked_app_hashes = excluded.blocked_app_hashes,
                    app_control_mode = excluded.app_control_mode,
                    app_rules = excluded.app_rules,
                    app_group_budgets = excluded.app_group_budgets,
                    url_filter_rules = excluded.url_filter_rules,
                    blocked_domains = excluded.blocked_domains,
                    whitelist_domains = excluded.whitelist_domains,
                    quota_limited_domains = excluded.quota_limited_domains,
                    schedule_limited_domains =
                        excluded.schedule_limited_domains,
                    safesearch_enforced = excluded.safesearch_enforced,
                    hmac_signature = excluded.hmac_signature,
                    updated_at = excluded.updated_at;
                """,
                (
                    policy_id,
                    child_id,
                    policy_version,
                    daily_limit,
                    weekend_limit,
                    schedule_matrix,
                    json.dumps(blocked_hashes),
                    app_mode,
                    json.dumps(app_rules, ensure_ascii=False),
                    json.dumps(app_group_budgets, ensure_ascii=False),
                    json.dumps(url_filter_rules, ensure_ascii=False),
                    json.dumps(blocked_domains),
                    json.dumps(whitelist_domains),
                    json.dumps(quota_limited_domains),
                    json.dumps(schedule_limited_domains),
                    1 if safesearch else 0,
                    hmac_sig,
                    updated_at,
                ),
            )
        return normalized

    def load_policy(self) -> dict[str, Any] | None:
        """Đọc chính sách offline đang lưu trong SQLite (hoặc None)."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM cached_policy WHERE id = 1;"
            ).fetchone()
            if row is None:
                return None
            raw_pid = row["policy_id"]
            pid_val = int(raw_pid) if raw_pid is not None else None
            return {
                "id": pid_val,
                "policy_id": pid_val,
                "child_id": int(row["child_id"]),
                "policy_version": int(row["policy_version"]),
                "daily_limit_minutes": int(row["daily_limit_minutes"]),
                "weekend_limit_minutes": int(row["weekend_limit_minutes"]),
                "schedule_matrix": str(row["schedule_matrix"]),
                "blocked_app_hashes": json.loads(row["blocked_app_hashes"]),
                "app_control_mode": str(
                    row["app_control_mode"] or "blocklist"
                ),
                "app_rules": json.loads(row["app_rules"] or "[]"),
                "app_group_budgets": json.loads(
                    row["app_group_budgets"] or "[]"
                ),
                "url_filter_rules": json.loads(
                    row["url_filter_rules"] or "[]"
                ),
                "blocked_domains": json.loads(row["blocked_domains"]),
                "whitelist_domains": json.loads(row["whitelist_domains"]),
                "quota_limited_domains": json.loads(
                    row["quota_limited_domains"]
                ),
                "schedule_limited_domains": json.loads(
                    row["schedule_limited_domains"]
                ),
                "safesearch_enforced": bool(row["safesearch_enforced"]),
                "hmac_signature": str(row["hmac_signature"]),
                "updated_at": str(row["updated_at"]),
            }

    def get_policy_version(self) -> int:
        """Trả về policy_version hiện có trong cache hoặc 0 nếu trống."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            row = conn.execute(
                "SELECT policy_version FROM cached_policy WHERE id = 1;"
            ).fetchone()
            if row is None:
                return 0
            return int(row[0])

    def get_policy_id(self) -> int | None:
        """Trả về policy_id hiện có trong cache hoặc None nếu chưa có."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            row = conn.execute(
                "SELECT policy_id FROM cached_policy WHERE id = 1;"
            ).fetchone()
            if row is None or row[0] is None:
                return None
            return int(row[0])

    @staticmethod
    def _resolve_active_policy_id(
        conn: sqlite3.Connection,
        explicit_pid: int | None,
    ) -> int | None:
        if explicit_pid is not None:
            return int(explicit_pid)
        row = conn.execute(
            "SELECT policy_id FROM cached_policy WHERE id = 1;"
        ).fetchone()
        if row is None or row[0] is None:
            return None
        return int(row[0])

    def enqueue_domain_queries(
        self,
        domains: list[str],
        timestamp: str,
        *,
        policy_id: int | None = None,
    ) -> None:
        """Ghi truy vấn miền cấp hai của chu kỳ vào cùng giao dịch SQLite."""
        cleaned_domains = [
            to_second_level_domain(domain)
            for domain in domains
            if _FQDN_PATTERN.fullmatch(domain.strip().lower())
        ]
        if not cleaned_domains:
            return
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            pid = self._resolve_active_policy_id(conn, policy_id)
            rows = [
                (dom, timestamp, pid, timestamp) for dom in cleaned_domains
            ]
            conn.executemany(
                """
                INSERT INTO event_queue
                    (event_type, subject, timestamp, policy_id, created_at)
                VALUES ('domain_query', ?, ?, ?, ?)
                """,
                rows,
            )

    def enqueue_event(
        self,
        event_type: str,
        subject: str,
        *,
        duration_sec: int = 0,
        timestamp: str | None = None,
        sha256: str | None = None,
        policy_id: int | None = None,
        extra_fields: Mapping[str, Any] | None = None,
        merge_usage: bool = False,
    ) -> int:
        """Kiểm định chuẩn NT2/F3 và đẩy sự kiện vào hàng đợi gửi theo lô."""
        clean_type = event_type.strip()
        if not clean_type:
            raise ValueError("event_type must not be empty.")
        if duration_sec < 0:
            raise ValueError("duration_sec must be non-negative.")

        if extra_fields:
            _scan_forbidden_nt2_fields(extra_fields)

        is_web = clean_type.lower() in _WEB_EVENT_TYPES
        clean_subject = validate_nt2_subject(
            subject, allow_app_name=not is_web
        )
        if is_web:
            clean_subject = to_second_level_domain(clean_subject)
        event_ts = timestamp if timestamp else _utc_now_iso()
        clean_sha = sha256.strip().lower() if sha256 else None
        created_at = _utc_now_iso()

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            pid = self._resolve_active_policy_id(conn, policy_id)
            # Never modify a batch already reserved for upload or retry.
            if merge_usage and clean_type in ("app_usage", "device_usage"):
                updated = conn.execute(
                    """
                    UPDATE event_queue SET duration_sec = duration_sec + ?
                    WHERE id = (
                        SELECT MAX(id) FROM event_queue
                        WHERE batch_key IS NULL
                          AND event_type = ?
                          AND subject = ?
                          AND policy_id IS ? AND sha256 IS ?
                          AND substr(timestamp, 1, 16) = ?
                          AND duration_sec + ? <= 86400
                    )
                    RETURNING id
                    """,
                    (
                        duration_sec,
                        clean_type,
                        clean_subject,
                        pid,
                        clean_sha,
                        event_ts[:16],
                        duration_sec,
                    ),
                ).fetchone()
                if updated:
                    return int(updated[0])
            cursor = conn.execute(
                """
                INSERT INTO event_queue (
                    event_type, subject, duration_sec,
                    timestamp, sha256, policy_id, batch_key, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?);
                """,
                (
                    clean_type,
                    clean_subject,
                    int(duration_sec),
                    event_ts,
                    clean_sha,
                    pid,
                    created_at,
                ),
            )
            return int(cursor.lastrowid or 0)

    def peek_pending_batch(
        self,
        limit: int = 100,
    ) -> tuple[str, list[dict[str, Any]]] | None:
        """Lấy lô sự kiện kèm idempotency_key bền vững cho phép retry."""
        if limit <= 0:
            raise ValueError("limit must be positive.")

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.row_factory = sqlite3.Row
            existing = conn.execute(
                """
                SELECT batch_key FROM event_queue
                WHERE batch_key IS NOT NULL
                ORDER BY id ASC LIMIT 1;
                """
            ).fetchone()

            if existing is not None:
                batch_key = str(existing["batch_key"])
                rows = conn.execute(
                    """
                    SELECT event_type, subject, duration_sec, timestamp,
                           sha256, policy_id
                    FROM event_queue
                    WHERE batch_key = ?
                    ORDER BY id ASC;
                    """,
                    (batch_key,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, event_type, subject, duration_sec,
                           timestamp, sha256, policy_id
                    FROM event_queue
                    WHERE batch_key IS NULL
                    ORDER BY id ASC LIMIT ?;
                    """,
                    (limit,),
                ).fetchall()
                if not rows:
                    return None
                batch_key = str(uuid.uuid4())
                row_ids = [int(row["id"]) for row in rows]
                placeholders = ",".join("?" for _ in row_ids)
                conn.execute(
                    f"UPDATE event_queue SET batch_key = ? "
                    f"WHERE id IN ({placeholders});",
                    [batch_key, *row_ids],
                )

            events: list[dict[str, Any]] = []
            for row in rows:
                item: dict[str, Any] = {
                    "event_type": str(row["event_type"]),
                    "subject": str(row["subject"]),
                    "duration_sec": int(row["duration_sec"]),
                    "timestamp": str(row["timestamp"]),
                }
                if row["sha256"]:
                    item["sha256"] = str(row["sha256"])
                if row["policy_id"] is not None:
                    item["policy_id"] = int(row["policy_id"])
                events.append(item)
            return batch_key, events

    def ack_batch(self, idempotency_key: str) -> int:
        """Xác nhận đã gửi thành công và xóa lô sự kiện theo batch_key."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            cursor = conn.execute(
                "DELETE FROM event_queue WHERE batch_key = ?;",
                (idempotency_key,),
            )
            return int(cursor.rowcount)

    def count_pending_events(self) -> int:
        """Đếm số sự kiện đang chờ đồng bộ trong hàng đợi cục bộ."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM event_queue;"
            ).fetchone()
            return int(row[0]) if row is not None else 0

    def enqueue_child_request(
        self,
        request_type: str,
        reason: str,
        *,
        requested_minutes: int | None = None,
        target_subject: str = "",
    ) -> int:
        """Lưu yêu cầu xin thêm giờ hoặc báo chặn nhầm từ trẻ (NT3)."""
        req_type = request_type.strip().lower()
        if req_type not in {"more_time", "unblock"}:
            raise ValueError("request_type must be 'more_time' or 'unblock'.")

        clean_reason = reason.strip()
        if not clean_reason:
            raise ValueError("reason must not be empty.")
        if requested_minutes is True or requested_minutes is False:
            raise ValueError("requested_minutes must not be a boolean.")
        if req_type == "unblock":
            minutes = 0 if requested_minutes is None else int(
                requested_minutes
            )
            if minutes != 0:
                raise ValueError(
                    "requested_minutes must be 0 for unblock requests."
                )
        else:
            minutes = 15 if requested_minutes is None else int(
                requested_minutes
            )
            if minutes <= 0:
                raise ValueError("requested_minutes must be positive.")

        clean_subject = (
            sanitize_subject_for_request(target_subject)
            if target_subject.strip()
            else ""
        )
        created_at = _utc_now_iso()

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            cursor = conn.execute(
                """
                INSERT INTO child_request_queue (
                    request_type, reason, requested_minutes,
                    target_subject, synced, created_at
                )
                VALUES (?, ?, ?, ?, 0, ?);
                """,
                (
                    req_type,
                    clean_reason,
                    minutes,
                    clean_subject,
                    created_at,
                ),
            )
            return int(cursor.lastrowid or 0)

    def list_pending_requests(
        self,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Liệt kê các yêu cầu NT3 chưa đồng bộ lên máy chủ."""
        if limit <= 0:
            raise ValueError("limit must be positive.")

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, request_type, reason, requested_minutes,
                       target_subject, created_at
                FROM child_request_queue
                WHERE synced = 0
                ORDER BY id ASC LIMIT ?;
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "request_type": str(row["request_type"]),
                    "reason": str(row["reason"]),
                    "requested_minutes": int(row["requested_minutes"]),
                    "target_subject": str(row["target_subject"]),
                    "created_at": str(row["created_at"]),
                }
                for row in rows
            ]

    def list_recent_requests(
        self,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Liệt kê yêu cầu NT3 gần nhất cục bộ (gồm cả chờ gửi & đã gửi)."""
        if limit <= 0:
            raise ValueError("limit must be positive.")

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, request_type, reason, requested_minutes,
                       target_subject, synced, created_at
                FROM child_request_queue
                ORDER BY id DESC LIMIT ?;
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "request_type": str(row["request_type"]),
                    "reason": str(row["reason"]),
                    "requested_minutes": int(row["requested_minutes"]),
                    "target_subject": str(row["target_subject"]),
                    "synced": bool(row["synced"]),
                    "status": "pending",
                    "parent_response": "",
                    "granted_minutes": None,
                    "created_at": str(row["created_at"]),
                    "resolved_at": None,
                }
                for row in rows
            ]

    def mark_request_synced(self, request_id: int) -> bool:
        """Đánh dấu một yêu cầu của trẻ đã đồng bộ xong lên Server."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            cursor = conn.execute(
                """
                UPDATE child_request_queue SET synced = 1
                WHERE id = ? AND synced = 0;
                """,
                (request_id,),
            )
            return cursor.rowcount > 0

    def expire_activity(self, now: datetime) -> None:
        """Expire activity even while offline, keeping policy and counters."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute(
                "DELETE FROM event_queue WHERE "
                "julianday(timestamp) < julianday(?, '-90 days')",
                (now.isoformat(),),
            )
            conn.execute(
                "DELETE FROM child_request_queue WHERE "
                "julianday(created_at) < julianday(?, '-90 days')",
                (now.isoformat(),),
            )

    def count_pending_requests(self) -> int:
        """Đếm chính xác toàn bộ yêu cầu NT3 chưa đồng bộ lên Server."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM child_request_queue WHERE synced = 0;"
            ).fetchone()
            return int(row[0]) if row is not None else 0

    def set_state(self, key: str, value: str) -> None:
        """Lưu cặp khóa/giá trị trạng thái bền vững xuống SQLite."""
        clean_key = key.strip()
        if not clean_key:
            raise ValueError("State key must not be empty.")
        updated_at = _utc_now_iso()

        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute(
                """
                INSERT INTO agent_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at;
                """,
                (clean_key, value, updated_at),
            )

    def get_state(self, key: str) -> str | None:
        """Đọc giá trị trạng thái từ SQLite (hoặc None nếu chưa tồn tại)."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn:
            row = conn.execute(
                "SELECT value FROM agent_state WHERE key = ?;",
                (key.strip(),),
            ).fetchone()
            return str(row[0]) if row is not None else None

    def set_float_state(self, key: str, value: float) -> None:
        """Lưu giá trị số thực hữu hạn xuống bảng agent_state."""
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("State float value must be finite.")
        self.set_state(key, repr(numeric))

    def get_float_state(self, key: str) -> float | None:
        """Đọc giá trị số thực từ agent_state hoặc trả về None."""
        raw = self.get_state(key)
        if raw is None:
            return None
        try:
            parsed = float(raw)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None

    def belongs_to(self, device_id: str | None, child_id: int | None) -> bool:
        owner = self.get_state("device_owner")
        return owner is None or owner == f"{device_id}:{child_id or 0}"

    def bind_device(self, device_id: str, child_id: int | None) -> bool:
        """Switch owners transactionally, before reading any local state."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            old = conn.execute(
                "SELECT value FROM agent_state WHERE key='device_owner'"
            ).fetchone()
            cached = conn.execute(
                "SELECT child_id FROM cached_policy WHERE id=1"
            ).fetchone()
            owner = f"{device_id}:{child_id or 0}"
            changed = bool(
                (old and old[0] != owner)
                or (child_id and cached and cached[0] != child_id)
                or (not old and child_id and not cached)
            )
            if changed:
                conn.execute("DELETE FROM event_queue")
                conn.execute("DELETE FROM child_request_queue")
                conn.execute("DELETE FROM cached_policy")
                conn.execute("DELETE FROM agent_state")
            conn.execute(
                "INSERT OR REPLACE INTO agent_state "
                "VALUES ('device_owner', ?, ?)",
                (owner, _utc_now_iso()),
            )
            return changed

    def save_runtime(self, values: dict[str, str]) -> None:
        """Commit quota and any command receipt in a single transaction."""
        stamp = _utc_now_iso()
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.executemany(
                "INSERT OR REPLACE INTO agent_state VALUES (?,?,?)",
                [(key, value, stamp) for key, value in values.items()],
            )

    def purge_queues(self, receipt: str = "") -> None:
        """Xóa sạch hàng đợi sự kiện & yêu cầu chờ đồng bộ trên máy trạm."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute("DELETE FROM event_queue;")
            conn.execute("DELETE FROM child_request_queue;")
            if receipt:
                conn.execute(
                    "INSERT OR REPLACE INTO agent_state VALUES (?, '1', ?)",
                    (receipt, _utc_now_iso()),
                )

    def purge_all_data(self, receipt: str = "") -> None:
        """Xóa toàn bộ dữ liệu cục bộ của trẻ theo yêu cầu F3."""
        with self._lock, contextlib.closing(
            sqlite3.connect(self._db_path, timeout=5.0)
        ) as conn, conn:
            conn.execute("DELETE FROM cached_policy;")
            conn.execute("DELETE FROM event_queue;")
            conn.execute("DELETE FROM child_request_queue;")
            if receipt:
                # Keep the binding and deduplication keys across ACK loss.
                conn.execute(
                    "DELETE FROM agent_state WHERE key != 'device_owner' "
                    "AND key NOT LIKE 'executed:%'"
                )
                conn.execute(
                    "INSERT OR REPLACE INTO agent_state VALUES (?, '1', ?)",
                    (receipt, _utc_now_iso()),
                )
            else:
                conn.execute("DELETE FROM agent_state;")
