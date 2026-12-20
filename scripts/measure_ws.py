"""Measure delivery and ACK on an isolated, paired test device."""

import json
import math
import os
import statistics
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from websockets.sync.client import connect

from agent.service import AgentServiceCoordinator


def measure(
    dashboard: Any, agent: Any, coord: AgentServiceCoordinator, device: str
) -> dict[str, Any]:
    """Use one monotonic clock for both clients, excluding handshakes."""
    delivery = []
    round_trip = []
    for _ in range(30):
        key = uuid.uuid4().hex
        command = json.dumps(
            {
                "device_id": device,
                "action": "UNLOCK",
                "params": {"command_id": key},
            }
        )
        start = time.perf_counter_ns()
        dashboard.send(command)
        raw = agent.recv(timeout=10)
        delivery.append((time.perf_counter_ns() - start) / 1e6)
        frame = json.loads(raw)
        if frame.get("command_id") != key or frame.get("action") != "UNLOCK":
            raise ValueError("Unexpected device command")
        agent.send(json.dumps(coord.handle_remote_command(frame)))
        replies = {}
        for _ in range(2):
            reply = json.loads(dashboard.recv(timeout=10))
            replies[reply["type"]] = reply
            if reply["type"] == "AGENT_ACK":
                round_trip.append((time.perf_counter_ns() - start) / 1e6)
        ack = replies["AGENT_ACK"]
        dispatch = replies["DISPATCH_RESULT"]["data"]
        if (
            dispatch["status"] != "SENT"
            or dispatch["delivered_count"] != 1
            or ack["device_id"] != device
            or ack["command_id"] != key
            or ack["status"] != "EXECUTED"
        ):
            raise ValueError("Invalid dispatch or ACK")

    def summary(values: list[float]) -> dict[str, Any]:
        return {
            "p50": statistics.median(values),
            "p95": sorted(values)[math.ceil(len(values) * 0.95) - 1],
            "max": max(values),
            "samples": values,
        }

    return {
        "measured_at_utc": datetime.now(UTC).isoformat(),
        "action": "UNLOCK",
        "sample_count": len(delivery),
        "delivery_ms": summary(delivery),
        "ack_ms": summary(round_trip),
    }


if __name__ == "__main__":
    env = os.environ
    base = env["OGK_SERVER_URL"].rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("Expected HTTPS origin")
    device_id = env["M4_DEVICE_ID"]
    url = f"wss://{base[8:]}/ws/commands?device_id={device_id}&client_type="
    with (
        TemporaryDirectory() as folder,
        connect(
            url + "agent",
            additional_headers={
                "Authorization": "Bearer " + env["M4_DEVICE_TOKEN"],
                "X-Device-Fingerprint": env["M4_FINGERPRINT"],
            },
        ) as agent_ws,
        connect(
            url + "dashboard",
            additional_headers={
                "Authorization": "Bearer " + env["M4_PARENT_TOKEN"],
            },
        ) as dashboard_ws,
    ):
        coordinator = AgentServiceCoordinator(
            data_dir=folder, manage_dns_proxy=False, manage_comm=False
        )
        result = measure(dashboard_ws, agent_ws, coordinator, device_id)
        result["server"] = base
        Path("demo/m4_ws_latency.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
