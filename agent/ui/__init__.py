"""Gói giao diện minh bạch User Session cho trẻ em (TV1 - Thức)."""

from agent.ui.dialogs import (
    DialogContent,
    DialogPresenter,
    format_notification_dialog,
    format_remaining_text,
    validate_false_block_input,
    validate_more_time_input,
)
from agent.ui.transparency import (
    CHILD_RIGHTS,
    EMERGENCY_SAFE_SITES,
    TRANSPARENCY_TITLE,
    WHAT_WE_NEVER_RECORD,
    WHAT_WE_RECORD,
    TransparencyContent,
    TransparencyWindow,
    build_transparency_content,
)
from agent.ui.tray import (
    COLOR_LOCKED,
    COLOR_OK,
    COLOR_WARN,
    STARTUP_NOTICE_MESSAGE,
    STARTUP_NOTICE_TITLE,
    SystemTrayIcon,
    TrayVisibilityError,
    create_tray_icon_image,
    format_remaining_tooltip,
    select_tray_status_color,
)

__all__ = [
    "CHILD_RIGHTS",
    "COLOR_LOCKED",
    "COLOR_OK",
    "COLOR_WARN",
    "DialogContent",
    "DialogPresenter",
    "EMERGENCY_SAFE_SITES",
    "STARTUP_NOTICE_MESSAGE",
    "STARTUP_NOTICE_TITLE",
    "SystemTrayIcon",
    "TRANSPARENCY_TITLE",
    "TransparencyContent",
    "TransparencyWindow",
    "TrayVisibilityError",
    "WHAT_WE_NEVER_RECORD",
    "WHAT_WE_RECORD",
    "build_transparency_content",
    "create_tray_icon_image",
    "format_notification_dialog",
    "format_remaining_text",
    "format_remaining_tooltip",
    "select_tray_status_color",
    "validate_false_block_input",
    "validate_more_time_input",
]
