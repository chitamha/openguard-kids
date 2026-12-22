"""
Database engine and session management with SQLite WAL
(Write-Ahead Logging) mode.
"""

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from server.app.core.config import settings

engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Hàm set_sqlite_pragma chạy tự động mỗi khi mở kết nối DB."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")  # Bật chế độ WAL
    cursor.execute(
        "PRAGMA synchronous=NORMAL;"
    )  # Tối ưu tốc độ ghi an toàn trong WAL
    cursor.execute(
        "PRAGMA foreign_keys=ON;"
    )  # Bắt buộc SQLite kiểm tra khóa ngoại và ON DELETE CASCADE
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def ensure_domain_rules_migration(db_engine: Engine) -> None:
    """Nâng cấp bảng domain_rules cũ sang phạm vi theo từng child_id."""
    inspector = inspect(db_engine)
    if "domain_rules" not in inspector.get_table_names():
        return

    existing_cols = {
        col["name"] for col in inspector.get_columns("domain_rules")
    }
    if {"parent_id", "child_id", "access_mode"} <= existing_cols:
        uniques = inspector.get_unique_constraints("domain_rules")
        single_domain_unique = any(
            u.get("column_names") == ["domain"] for u in uniques
        )
        if not single_domain_unique:
            with db_engine.connect() as conn:
                idx_rows = conn.execute(
                    text("PRAGMA index_list('domain_rules')")
                ).fetchall()
                has_auto_domain_idx = False
                for idx_row in idx_rows:
                    if int(idx_row[2]) != 1:
                        continue
                    idx_name = str(idx_row[1]).replace("'", "''")
                    cols_info = conn.execute(
                        text(f"PRAGMA index_info('{idx_name}')")
                    ).fetchall()
                    if [str(c[2]) for c in cols_info] == ["domain"]:
                        has_auto_domain_idx = True
                        break
            if not has_auto_domain_idx:
                return

    with db_engine.begin() as conn:
        has_parent = "parent_id" in existing_cols
        has_child = "child_id" in existing_cols
        has_mode = "access_mode" in existing_cols
        select_parent = "parent_id" if has_parent else "NULL"
        select_child = "child_id" if has_child else "NULL"
        select_mode = "access_mode" if has_mode else "NULL"
        rows = conn.execute(
            text(
                f"SELECT id, {select_parent}, {select_child}, domain, "
                f"category, {select_mode}, is_blocked, is_whitelist, notes, "
                "created_at FROM domain_rules ORDER BY id ASC"
            )
        ).fetchall()

        conn.execute(text("DROP TABLE IF EXISTS domain_rules_migrated"))
        conn.execute(
            text(
                "CREATE TABLE domain_rules_migrated ("
                "id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, "
                "parent_id INTEGER REFERENCES users(id) ON DELETE CASCADE, "
                "child_id INTEGER REFERENCES children(id) "
                "ON DELETE CASCADE, "
                "domain VARCHAR(255) NOT NULL, "
                "category VARCHAR(50) NOT NULL, "
                "access_mode VARCHAR(24) NOT NULL DEFAULT 'block', "
                "is_blocked BOOLEAN NOT NULL DEFAULT 1, "
                "is_whitelist BOOLEAN NOT NULL DEFAULT 0, "
                "notes VARCHAR(255) NOT NULL DEFAULT '', "
                "created_at DATETIME NOT NULL, "
                "CONSTRAINT uq_domain_rules_child_domain "
                "UNIQUE (child_id, domain)"
                ")"
            )
        )
        for row in rows:
            raw_cat = str(row[4]).strip().lower()
            category = (
                "harmful_content" if raw_cat == "doh_bypass" else raw_cat
            )
            is_blk = bool(row[6])
            is_wl = bool(row[7])
            raw_mode = str(row[5]).strip().lower() if row[5] else ""
            if not raw_mode:
                if is_wl:
                    raw_mode = "whitelist"
                elif is_blk:
                    raw_mode = "block"
                else:
                    raw_mode = "allow"
            conn.execute(
                text(
                    "INSERT INTO domain_rules_migrated "
                    "(id, parent_id, child_id, domain, category, access_mode, "
                    "is_blocked, is_whitelist, notes, created_at) "
                    "VALUES (:id, :pid, :cid, :dom, :cat, :mode, "
                    ":blk, :wl, :notes, :ts)"
                ),
                {
                    "id": row[0],
                    "pid": row[1],
                    "cid": row[2],
                    "dom": row[3],
                    "cat": category,
                    "mode": raw_mode,
                    "blk": is_blk,
                    "wl": is_wl,
                    "notes": row[8] or "",
                    "ts": row[9],
                },
            )
        conn.execute(text("DROP TABLE domain_rules"))
        conn.execute(
            text("ALTER TABLE domain_rules_migrated RENAME TO domain_rules")
        )
        for idx_sql in (
            (
                "CREATE INDEX IF NOT EXISTS ix_domain_rules_id "
                "ON domain_rules (id)"
            ),
            (
                "CREATE INDEX IF NOT EXISTS ix_domain_rules_parent_id "
                "ON domain_rules (parent_id)"
            ),
            (
                "CREATE INDEX IF NOT EXISTS ix_domain_rules_child_id "
                "ON domain_rules (child_id)"
            ),
            (
                "CREATE INDEX IF NOT EXISTS ix_domain_rules_domain "
                "ON domain_rules (domain)"
            ),
        ):
            conn.execute(text(idx_sql))


def ensure_users_schema_migration(db_engine: Engine) -> None:
    """Bổ sung cột linked_child_id và TOTP cho bảng users cũ."""
    inspector = inspect(db_engine)
    if "users" not in inspector.get_table_names():
        return
    existing_cols = {col["name"] for col in inspector.get_columns("users")}
    stmts: list[str] = []
    if "linked_child_id" not in existing_cols:
        stmts.append("ALTER TABLE users ADD COLUMN linked_child_id INTEGER")
        stmts.append(
            "CREATE INDEX IF NOT EXISTS ix_users_linked_child_id "
            "ON users (linked_child_id)"
        )
    if "totp_enabled" not in existing_cols:
        stmts.append(
            "ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN "
            "NOT NULL DEFAULT 0"
        )
    if "totp_secret_encrypted" not in existing_cols:
        stmts.append(
            "ALTER TABLE users ADD COLUMN totp_secret_encrypted VARCHAR(255)"
        )
    if "totp_pending_secret_encrypted" not in existing_cols:
        stmts.append(
            "ALTER TABLE users ADD COLUMN "
            "totp_pending_secret_encrypted VARCHAR(255)"
        )
    if stmts:
        with db_engine.begin() as conn:
            for sql in stmts:
                conn.execute(text(sql))


def ensure_child_requests_schema_migration(db_engine: Engine) -> None:
    """Bổ sung cột granted_minutes cho bảng child_requests cũ."""
    inspector = inspect(db_engine)
    if "child_requests" not in inspector.get_table_names():
        return
    existing_cols = {
        col["name"] for col in inspector.get_columns("child_requests")
    }
    if "granted_minutes" in existing_cols:
        return
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE child_requests "
                "ADD COLUMN granted_minutes INTEGER"
            )
        )


def ensure_events_and_policies_migration(db_engine: Engine) -> None:
    """Bổ sung cột policy_id, app_rules và last_purged_at cho CSDL cũ."""
    inspector = inspect(db_engine)
    tables = set(inspector.get_table_names())
    stmts: list[str] = []
    if "events" in tables:
        ev_cols = {col["name"] for col in inspector.get_columns("events")}
        if "policy_id" not in ev_cols:
            stmts.append("ALTER TABLE events ADD COLUMN policy_id INTEGER")
            stmts.append(
                "CREATE INDEX IF NOT EXISTS ix_events_policy_id "
                "ON events (policy_id)"
            )
    if "policies" in tables:
        pol_cols = {col["name"] for col in inspector.get_columns("policies")}
        if "app_control_mode" not in pol_cols:
            stmts.append(
                "ALTER TABLE policies ADD COLUMN app_control_mode "
                "VARCHAR(24) NOT NULL DEFAULT 'blocklist'"
            )
        if "app_rules" not in pol_cols:
            stmts.append(
                "ALTER TABLE policies ADD COLUMN app_rules "
                "TEXT NOT NULL DEFAULT '[]'"
            )
        if "app_group_budgets" not in pol_cols:
            stmts.append(
                "ALTER TABLE policies ADD COLUMN app_group_budgets "
                "TEXT NOT NULL DEFAULT '[]'"
            )
        if "url_filter_rules" not in pol_cols:
            stmts.append(
                "ALTER TABLE policies ADD COLUMN url_filter_rules "
                "TEXT NOT NULL DEFAULT '[]'"
            )
    if "children" in tables:
        ch_cols = {col["name"] for col in inspector.get_columns("children")}
        if "last_purged_at" not in ch_cols:
            stmts.append(
                "ALTER TABLE children ADD COLUMN last_purged_at DATETIME"
            )
        if "parent_break_until" not in ch_cols:
            stmts.append(
                "ALTER TABLE children ADD COLUMN parent_break_until DATETIME"
            )
    if stmts:
        with db_engine.begin() as conn:
            for sql in stmts:
                conn.execute(text(sql))


def initialize_database() -> None:
    """Create tables and upgrade existing installations for API and CLI."""
    from server.app.models import Base

    Base.metadata.create_all(bind=engine)
    ensure_domain_rules_migration(engine)
    ensure_users_schema_migration(engine)
    ensure_child_requests_schema_migration(engine)
    ensure_events_and_policies_migration(engine)


def get_db():
    """Dùng để cấp và đóng session DB cho từng API request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
