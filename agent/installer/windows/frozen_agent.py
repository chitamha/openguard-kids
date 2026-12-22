"""Entry point for the installed Windows service, tray and setup helpers."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

LOCAL_HTTPS_URL = "https://127.0.0.1:8443"


def read_input() -> list[str]:
    """Read a small UTF-8 JSON array from the installer's anonymous pipe."""
    import win32api
    import win32con
    import win32file

    handle = win32api.GetStdHandle(-10)  # STD_INPUT_HANDLE
    if win32file.GetFileType(handle) != win32con.FILE_TYPE_PIPE:
        raise ValueError("Expected a pipe")
    data = bytearray()
    while len(data) < 16384:
        _, chunk = win32file.ReadFile(handle, 4096)
        data.extend(chunk)
        if data.endswith(b"\n"):
            return json.loads(data.decode("utf-8-sig"))
    raise ValueError("Input too long")


def pair(url: str, pin: str) -> int:
    from agent.comm.enroll_client import EnrollClient, EnrollmentError
    from agent.core.config import AgentConfigManager, normalize_server_url
    from agent.service import resolve_tls_config_for_agent
    from agent.storage.acl_manager import apply_directory_acl
    from agent.storage.local_cache import default_data_dir

    url = normalize_server_url(url)
    if not url.startswith("https://") or not (
        len(pin) == 8 and pin.isascii() and pin.isdigit()
    ):
        return 10
    folder = default_data_dir()
    if (
        folder.is_symlink()
        or folder.is_junction()
        or not apply_directory_acl(folder).applied
    ):
        return 11

    class SetupConfigManager(AgentConfigManager):
        def load(self, *, apply_env: bool = True):
            config = super().load(apply_env=apply_env)
            if url == LOCAL_HTTPS_URL and not config.is_enrolled:
                # In a local test build only, PyInstaller ships this public CA
                # under the same protected install directory as the Agent.
                ca = Path(__file__).with_name("openguard-local-ca.pem")
                if ca.is_file():
                    return replace(
                        config, ca_bundle_path=str(ca), verify_tls=True
                    )
            return config

    manager = SetupConfigManager(env={})
    config = manager.load(apply_env=False)
    if config.is_enrolled:
        return 12
    tls = resolve_tls_config_for_agent(config, env={})
    try:
        EnrollClient(manager, tls_config=tls).pair(pin, server_url=url)
    except EnrollmentError as exc:
        if exc.error_code == "SERVER_UNREACHABLE":
            return 13
        if exc.status_code == 429:
            return 14
        if exc.error_code == "DEVICE_ALREADY_PAIRED" or exc.status_code == 409:
            return 17
        if exc.error_code == "PIN_EXPIRED_OR_INVALID":
            return 18
        if exc.error_code == "INVALID_DEVICE_FINGERPRINT":
            return 19
        if exc.status_code == 200:
            return 22
        if exc.status_code and 300 <= exc.status_code <= 599:
            return exc.status_code
        return 15
    return 0


def main(args: list[str]) -> int:
    if args == ["--scm"]:
        from agent.service import main as service_main

        return service_main(args)
    if args == ["--tray"]:
        import win32api
        import win32event
        import winerror

        from agent.tray_app import main as tray_main

        mutex = win32event.CreateMutex(
            None, False, r"Local\OpenGuardKids.Tray"
        )
        if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
            return 0
        try:
            return tray_main([])
        finally:
            mutex.Close()
    if args == ["--self-test"]:
        import certifi
        import pystray
        import tkinter
        import websockets.sync.client
        from agent.service import create_win32_service_class
        from agent.tray_app import TrayAppController
        from agent.ui.tray import create_tray_icon_image
        from agent.installer.uninstall_auth import (
            verify_parent_and_record_uninstall,
        )

        return (
            0
            if all(
                (
                    pystray.Icon,
                    TrayAppController,
                    websockets.connect,
                    Path(certifi.where()).is_file(),
                    create_tray_icon_image().size == (64, 64),
                    tkinter.Tcl().eval("expr 1+1") == "2",
                    verify_parent_and_record_uninstall,
                    create_win32_service_class()._svc_name_
                    == "OpenGuardKidsAgent",
                )
            )
            else 20
        )
    if args == ["--pair-stdin"]:
        return pair(*read_input())
    if args == ["--authorize-removal"]:
        from agent.installer.uninstall_auth import (
            verify_parent_and_record_uninstall,
        )

        email, password, recovery = read_input()
        result = verify_parent_and_record_uninstall(
            email, password, recovery_code=recovery or None
        )
        return 0 if result.authorized else 16
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        sys.exit(21)
