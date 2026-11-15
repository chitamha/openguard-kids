"""
Unit Tests for Server Initialization & SQLite WAL Mode (PoC 3).
Responsible: TV3 - Tâm
"""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from server.app.main import app
from server.app.db.session import engine, SessionLocal
from server.app.models.user import User

client = TestClient(app)


def test_health_check_wal_active():
    """Verifies that the /health endpoint returns 200 OK and confirms SQLite is in WAL mode."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"]["is_wal_active"] is True
    assert data["database"]["journal_mode"] == "wal"


def test_sqlite_wal_pragma_directly():
    """Directly verifies database session executes in WAL mode."""
    with SessionLocal() as session:
        mode = session.execute(text("PRAGMA journal_mode;")).scalar()
        assert str(mode).lower() == "wal"


def test_database_tables_created():
    """Verifies that all tables are created successfully in the SQLite WAL database."""
    with SessionLocal() as session:
        result = session.execute(text("SELECT name FROM sqlite_master WHERE type='table';")).fetchall()
        tables = [row[0] for row in result]
        for tbl in ('users', 'children', 'devices', 'policies', 'domain_rules', 'events', 'child_requests', 'audit_logs'):
            assert tbl in tables, f"Expected table '{tbl}' not found in database."
