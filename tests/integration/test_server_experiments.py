"""M3 loopback controls and M5 server WAL crash recovery."""

import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests
from dnslib import A, RR, DNSRecord

from agent.network.dns_proxy import LocalDNSProxy
from server.app.db.session import set_sqlite_pragma


def test_ip_and_fixed_web_proxy() -> None:
    """The relay can only fetch the test origin on this loopback socket."""

    class LabDNS(LocalDNSProxy):
        def forward_upstream(self, raw_query: bytes, req: DNSRecord) -> bytes:
            reply = req.reply()
            reply.add_answer(RR(req.q.qname, rdata=A("127.0.0.1")))
            return bytes(reply.pack())

    dns = LabDNS(
        port=0, resolve_safesearch_target=False, auto_whitelist_server=False
    )
    dns.add_blocked_domain("origin.example.com")

    def resolve(name: str) -> str:
        packet = DNSRecord.question(name).pack()
        reply = DNSRecord.parse(dns.handle_packet(bytes(packet)))
        return str(reply.rr[0].rdata)

    assert resolve("origin.example.com") == "0.0.0.0"
    relay_ip = resolve("relay.example.com")
    assert relay_ip == "127.0.0.1"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"test origin"
            if self.path == "/relay":
                with requests.Session() as session:
                    session.trust_env = False
                    body = session.get(base, timeout=3).content
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        base = f"http://127.0.0.1:{server.server_port}/"
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with requests.Session() as client:
                client.trust_env = False
                relay = f"http://{relay_ip}:{server.server_port}/relay"
                for url, host in (
                    (base, "127.0.0.1"),
                    (relay, "relay.example.com"),
                ):
                    response = client.get(
                        url, headers={"Host": host}, timeout=5
                    )
                    assert response.status_code == 200
                    assert response.content == b"test origin"
        finally:
            server.shutdown()
            worker.join(timeout=2)

    dns.add_blocked_domain("relay.example.com")
    assert resolve("relay.example.com") == "0.0.0.0"


def test_server_wal_after_process_exit(tmp_path: Path) -> None:
    db = tmp_path / "server.db"
    writer = """
import os, sqlite3, sys
from server.app.db.session import set_sqlite_pragma
conn = sqlite3.connect(sys.argv[1])
set_sqlite_pragma(conn, None)
conn.execute("PRAGMA wal_autocheckpoint=0")
conn.execute("CREATE TABLE probe (id INTEGER PRIMARY KEY)")
conn.executemany("INSERT INTO probe VALUES (?)", [(i,) for i in range(30)])
conn.commit()
conn.execute("INSERT INTO probe VALUES (30)")
os._exit(17)
"""
    process = subprocess.run(
        [sys.executable, "-c", writer, str(db)], timeout=30, check=False
    )
    assert process.returncode == 17
    assert Path(f"{db}-wal").stat().st_size > 0
    with closing(sqlite3.connect(db)) as conn:
        set_sqlite_pragma(conn, None)
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        rows = conn.execute("SELECT id FROM probe ORDER BY id").fetchall()
        assert rows == [(i,) for i in range(30)]
        conn.execute("INSERT INTO probe VALUES (31)")
        conn.commit()
        assert conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (
            0,
            0,
            0,
        )
