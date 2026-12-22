"""OpenGuard Kids - Design tokens, vector icons, Bạn Mây mascot & formatters.

Đồng bộ trực quan với Web Dashboard dành cho trẻ em:
- dashboard/static/css/style.css, family.css, family_nav.css
- dashboard/templates/partials/may.html
- dashboard/templates/child_view.html, requests.html, audit.html
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

from PIL import Image, ImageDraw

# Design tokens khớp Web Dashboard
PAGE: str = "#F8F9FD"
SURFACE: str = "#FFFFFF"
SOFT: str = "#F8FAFC"
MUTED_BG: str = "#F1F5F9"
BORDER: str = "#E2E8F0"
BORDER_STRONG: str = "#CBD5E1"
BORDER_LAVENDER: str = "#DDD6FE"

INK: str = "#202942"
SUBTLE: str = "#485471"
MUTED: str = "#58657A"

PRIMARY: str = "#6146CE"
PRIMARY_HOVER: str = "#4C33A9"
PRIMARY_INK: str = "#49349E"
LAVENDER: str = "#EEEAFF"
LAVENDER_SOFT: str = "#F5F3FF"
LAVENDER_HOVER: str = "#E2DAFF"
TIMELINE_LINE: str = "#DED9FB"
TIMELINE_DOT: str = "#7057E8"

TEAL: str = "#14B8A6"
MINT: str = "#DDF7EC"
MINT_SOFT: str = "#F0FDFA"
MINT_BORDER: str = "#99F6E4"
SAFE_INK: str = "#0F766E"
SAFE_DARK: str = "#17664E"

WARN: str = "#F59E0B"
WARN_SOFT: str = "#FEF3C7"
WARN_BORDER: str = "#FCD34D"
WARN_INK: str = "#92400E"

DANGER: str = "#EF4444"
DANGER_SOFT: str = "#FEE2E2"
DANGER_BORDER: str = "#FECACA"
DANGER_INK: str = "#991B1B"

INFO_SOFT: str = "#DBEAFE"
INFO_INK: str = "#1E40AF"

NEUTRAL_SOFT: str = "#F1F5F9"
NEUTRAL_INK: str = "#334155"

AUDIT_META: dict[str, tuple[str, str]] = {
    "REGISTER_PARENT": ("Đăng ký tài khoản", "info"),
    "LOGIN_SUCCESS": ("Đăng nhập", "neutral"),
    "LOGOUT_PARENT": ("Đăng xuất", "neutral"),
    "CREATE_CHILD_PROFILE": ("Tạo hồ sơ", "safe"),
    "UPDATE_CHILD_PROFILE": ("Sửa hồ sơ", "info"),
    "DELETE_CHILD_PROFILE": ("Xóa hồ sơ", "danger"),
    "GENERATE_ENROLL_PIN": ("Tạo mã PIN", "info"),
    "PAIR_DEVICE": ("Ghép thiết bị", "safe"),
    "UNPAIR_DEVICE": ("Hủy ghép đôi", "warn"),
    "UPDATE_POLICY": ("Đổi quy tắc", "primary"),
    "LOCK_NOW": ("Khóa máy", "danger"),
    "UNLOCK": ("Mở khóa", "safe"),
    "GRANT_TIME": ("Thưởng thêm giờ", "safe"),
    "EXTEND_TIME": ("Gia hạn giờ", "safe"),
    "PARENT_BREAK_START": ("Tạm nghỉ", "warn"),
    "PARENT_BREAK_END": ("Hết tạm nghỉ", "safe"),
    "ASSIGN_TASK": ("Giao nhiệm vụ", "info"),
    "COMPLETE_TASK": ("Báo xong nhiệm vụ", "warn"),
    "RESOLVE_TASK_APPROVED": ("Duyệt nhiệm vụ", "safe"),
    "RESOLVE_TASK_REJECTED": ("Chưa duyệt NV", "danger"),
    "DELETE_TASK": ("Xóa nhiệm vụ", "neutral"),
    "CREATE_DOMAIN_RULE": ("Thêm luật web", "info"),
    "UPDATE_DOMAIN_RULE": ("Sửa luật web", "info"),
    "DELETE_DOMAIN_RULE": ("Xóa luật web", "warn"),
    "SEED_DOMAIN_RULES": ("Nạp luật mẫu", "info"),
    "CREATE_CHILD_REQUEST": ("Em gửi yêu cầu", "warn"),
    "RESOLVE_CHILD_REQUEST_APPROVED": ("Duyệt yêu cầu", "safe"),
    "RESOLVE_CHILD_REQUEST_REJECTED": ("Chưa đồng ý", "danger"),
    "TOTP_SETUP_INITIATED": ("Cài 2FA", "info"),
    "TOTP_ENABLED": ("Bật 2FA", "safe"),
    "TOTP_DISABLED": ("Tắt 2FA", "warn"),
    "ERASE_CHILD_DATA": ("Xóa dữ liệu cũ", "danger"),
    "EXPORT_REPORT_CSV": ("Xuất CSV", "neutral"),
    "EXPORT_REPORT_PDF": ("Xuất PDF", "neutral"),
}

AUDIT_GROUPS: dict[str, frozenset[str]] = {
    "policy": frozenset(
        {
            "UPDATE_POLICY",
            "LOCK_NOW",
            "UNLOCK",
            "GRANT_TIME",
            "EXTEND_TIME",
            "PARENT_BREAK_START",
            "PARENT_BREAK_END",
            "CREATE_DOMAIN_RULE",
            "UPDATE_DOMAIN_RULE",
            "DELETE_DOMAIN_RULE",
            "SEED_DOMAIN_RULES",
        }
    ),
    "request": frozenset(
        {
            "CREATE_CHILD_REQUEST",
            "RESOLVE_CHILD_REQUEST_APPROVED",
            "RESOLVE_CHILD_REQUEST_REJECTED",
        }
    ),
    "task": frozenset(
        {
            "ASSIGN_TASK",
            "COMPLETE_TASK",
            "RESOLVE_TASK_APPROVED",
            "RESOLVE_TASK_REJECTED",
            "DELETE_TASK",
        }
    ),
    "security": frozenset(
        {
            "PAIR_DEVICE",
            "UNPAIR_DEVICE",
            "GENERATE_ENROLL_PIN",
            "TOTP_SETUP_INITIATED",
            "TOTP_ENABLED",
            "TOTP_DISABLED",
            "ERASE_CHILD_DATA",
        }
    ),
}

TONE_COLORS: dict[str, tuple[str, str]] = {
    "primary": (LAVENDER, PRIMARY_INK),
    "safe": (MINT, SAFE_DARK),
    "warn": (WARN_SOFT, WARN_INK),
    "danger": (DANGER_SOFT, DANGER_INK),
    "info": (INFO_SOFT, INFO_INK),
    "neutral": (NEUTRAL_SOFT, NEUTRAL_INK),
}


def hex_to_rgb(color: str) -> tuple[int, int, int]:
    """Chuyển mã màu #RRGGBB sang tuple RGB."""
    raw = color.lstrip("#")
    if len(raw) == 3:
        raw = "".join(ch * 2 for ch in raw)
    return (int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16))


def lerp_rgb(
    c1: tuple[int, int, int],
    c2: tuple[int, int, int],
    t: float,
) -> tuple[int, int, int]:
    """Nội suy tuyến tính giữa hai màu RGB."""
    clamped = max(0.0, min(1.0, t))
    return (
        int(c1[0] + (c2[0] - c1[0]) * clamped),
        int(c1[1] + (c2[1] - c1[1]) * clamped),
        int(c1[2] + (c2[2] - c1[2]) * clamped),
    )


@lru_cache(maxsize=256)
def _cached_rounded_rect(
    w: int,
    h: int,
    radius: int,
    fill: str,
    border: str | None,
    border_width: int,
    left_accent: str | None,
    accent_width: int,
    bg: str | None,
    scale: int,
) -> Image.Image:
    sw, sh = w * scale, h * scale
    sr = min(int(radius) * scale, sw // 2, sh // 2)
    base_fill = (*hex_to_rgb(bg), 255) if bg else (0, 0, 0, 0)
    img = Image.new("RGBA", (sw, sh), base_fill)
    draw = ImageDraw.Draw(img)
    inset = max(0, (border_width * scale) // 2) if border else 0
    box = (inset, inset, sw - 1 - inset, sh - 1 - inset)
    draw.rounded_rectangle(
        box,
        radius=sr,
        fill=(*hex_to_rgb(fill), 255),
        outline=(*hex_to_rgb(border), 255) if border else None,
        width=border_width * scale if border else 0,
    )
    if left_accent:
        accent_img = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        adraw = ImageDraw.Draw(accent_img)
        adraw.rectangle(
            (0, 0, accent_width * scale, sh),
            fill=(*hex_to_rgb(left_accent), 255),
        )
        mask = Image.new("L", (sw, sh), 0)
        ImageDraw.Draw(mask).rounded_rectangle(box, radius=sr, fill=255)
        img.paste(accent_img, (0, 0), mask)
        if border:
            draw.rounded_rectangle(
                box,
                radius=sr,
                outline=(*hex_to_rgb(border), 255),
                width=border_width * scale,
            )
    return img.resize((w, h), Image.Resampling.LANCZOS)


def make_rounded_rect(
    width: int,
    height: int,
    radius: int,
    fill: str,
    *,
    border: str | None = None,
    border_width: int = 1,
    left_accent: str | None = None,
    accent_width: int = 4,
    bg: str | None = None,
    scale: int = 2,
) -> Image.Image:
    """Vẽ hình chữ nhật bo góc khử răng cưa bằng Pillow (có cache)."""
    w = max(8, int(width))
    h = max(8, int(height))
    return _cached_rounded_rect(
        w,
        h,
        int(radius),
        fill,
        border,
        int(border_width),
        left_accent,
        int(accent_width),
        bg,
        max(1, int(scale)),
    )


@lru_cache(maxsize=128)
def _cached_gradient_rect(
    w: int,
    h: int,
    radius: int,
    start_color: str,
    end_color: str,
    mid_color: str | None,
    border: str | None,
    border_width: int,
    bg: str | None,
    scale: int,
) -> Image.Image:
    sw, sh = w * scale, h * scale
    sr = min(int(radius) * scale, sw // 2, sh // 2)
    c1 = hex_to_rgb(start_color)
    c3 = hex_to_rgb(end_color)
    c2 = hex_to_rgb(mid_color) if mid_color else lerp_rgb(c1, c3, 0.5)
    denom = max(1, sw - 1)
    row_colors = [
        lerp_rgb(c1, c2, (x / denom) * 2.0)
        if (x / denom) < 0.5
        else lerp_rgb(c2, c3, ((x / denom) - 0.5) * 2.0)
        for x in range(sw)
    ]
    strip = Image.new("RGB", (sw, 1))
    strip.putdata(row_colors)
    grad = strip.resize((sw, sh), Image.Resampling.NEAREST).convert("RGBA")
    mask = Image.new("L", (sw, sh), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, sw - 1, sh - 1), radius=sr, fill=255
    )
    base_fill = (*hex_to_rgb(bg), 255) if bg else (0, 0, 0, 0)
    out = Image.new("RGBA", (sw, sh), base_fill)
    out.paste(grad, (0, 0), mask)
    if border:
        inset = max(0, (border_width * scale) // 2)
        ImageDraw.Draw(out).rounded_rectangle(
            (inset, inset, sw - 1 - inset, sh - 1 - inset),
            radius=sr,
            outline=(*hex_to_rgb(border), 255),
            width=border_width * scale,
        )
    return out.resize((w, h), Image.Resampling.LANCZOS)


def make_gradient_rect(
    width: int,
    height: int,
    radius: int,
    start_color: str,
    end_color: str,
    *,
    mid_color: str | None = None,
    border: str | None = None,
    border_width: int = 1,
    bg: str | None = None,
    scale: int = 2,
) -> Image.Image:
    """Vẽ thẻ/thanh tiến độ bo góc chuyển sắc ngang mềm mượt (có cache)."""
    w = max(8, int(width))
    h = max(8, int(height))
    return _cached_gradient_rect(
        w,
        h,
        int(radius),
        start_color,
        end_color,
        mid_color,
        border,
        int(border_width),
        bg,
        max(1, int(scale)),
    )


@lru_cache(maxsize=16)
def make_shield_badge(size: int = 36, scale: int = 2) -> Image.Image:
    """Vẽ biểu tượng khiên OpenGuard Kids trên nền tím bo góc."""
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(
        (0, 0, s - 1, s - 1),
        radius=int(s * 0.28),
        fill=(*hex_to_rgb(PRIMARY), 255),
    )
    cx = s / 2
    shield = [
        (cx, s * 0.19),
        (s * 0.24, s * 0.30),
        (s * 0.24, s * 0.50),
        (s * 0.31, s * 0.68),
        (cx, s * 0.81),
        (s * 0.69, s * 0.68),
        (s * 0.76, s * 0.50),
        (s * 0.76, s * 0.30),
    ]
    draw.polygon(
        shield,
        fill=(255, 255, 255, 64),
        outline=(255, 255, 255, 255),
    )
    draw.line(
        [*shield, shield[0]],
        fill=(255, 255, 255, 255),
        width=max(2, int(s * 0.065)),
        joint="curve",
    )
    check = [
        (s * 0.39, s * 0.50),
        (s * 0.47, s * 0.59),
        (s * 0.63, s * 0.41),
    ]
    draw.line(
        check,
        fill=(255, 255, 255, 255),
        width=max(2, int(s * 0.075)),
        joint="curve",
    )
    return img.resize((size, size), Image.Resampling.LANCZOS)


@lru_cache(maxsize=64)
def make_nav_icon(
    kind: str,
    color: str,
    size: int = 20,
    scale: int = 2,
) -> Image.Image:
    """Vẽ icon nét mảnh đồng nhất (nav, KPI, banner)."""
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    col = (*hex_to_rgb(color), 255)
    w = max(2, int(s * 0.085))
    pad = int(s * 0.14)
    if kind == "child_view":
        d.ellipse((pad, pad, s - pad, s - pad), outline=col, width=w)
        ey = int(s * 0.39)
        er = max(2, int(s * 0.05))
        for ex in (int(s * 0.36), int(s * 0.64)):
            d.ellipse((ex - er, ey - er, ex + er, ey + er), fill=col)
        d.arc(
            (int(s * 0.31), int(s * 0.40), int(s * 0.69), int(s * 0.72)),
            start=18,
            end=162,
            fill=col,
            width=w,
        )
    elif kind == "requests":
        top, bot = int(s * 0.24), int(s * 0.76)
        d.rounded_rectangle(
            (pad, top, s - pad, bot),
            radius=int(s * 0.10),
            outline=col,
            width=w,
        )
        d.line(
            [
                (pad + 2, top + 3),
                (s // 2, int(s * 0.56)),
                (s - pad - 2, top + 3),
            ],
            fill=col,
            width=w,
            joint="curve",
        )
    elif kind == "audit":
        left, right = int(s * 0.20), int(s * 0.80)
        d.rounded_rectangle(
            (left, pad, right, s - pad),
            radius=int(s * 0.09),
            outline=col,
            width=w,
        )
        for frac, end_f in ((0.36, 0.68), (0.52, 0.68), (0.68, 0.54)):
            yy = int(s * frac)
            d.line(
                [(int(s * 0.32), yy), (int(s * end_f), yy)],
                fill=col,
                width=w,
            )
    elif kind == "clock":
        d.ellipse((pad, pad, s - pad, s - pad), outline=col, width=w)
        d.line(
            [
                (s // 2, int(s * 0.29)),
                (s // 2, s // 2),
                (int(s * 0.67), int(s * 0.61)),
            ],
            fill=col,
            width=w,
            joint="curve",
        )
    elif kind == "shield":
        cx = s / 2
        pts = [
            (cx, s * 0.14),
            (s * 0.20, s * 0.26),
            (s * 0.20, s * 0.50),
            (s * 0.29, s * 0.71),
            (cx, s * 0.86),
            (s * 0.71, s * 0.71),
            (s * 0.80, s * 0.50),
            (s * 0.80, s * 0.26),
        ]
        d.line([*pts, pts[0]], fill=col, width=w, joint="curve")
        d.line(
            [(s * 0.37, s * 0.50), (s * 0.46, s * 0.60), (s * 0.65, s * 0.39)],
            fill=col,
            width=w,
            joint="curve",
        )
    elif kind == "task":
        d.rounded_rectangle(
            (pad, pad, s - pad, s - pad),
            radius=int(s * 0.16),
            outline=col,
            width=w,
        )
        d.line(
            [(s * 0.32, s * 0.52), (s * 0.45, s * 0.65), (s * 0.69, s * 0.36)],
            fill=col,
            width=w,
            joint="curve",
        )
    elif kind == "check":
        d.ellipse((pad, pad, s - pad, s - pad), outline=col, width=w)
        d.line(
            [(s * 0.32, s * 0.52), (s * 0.45, s * 0.65), (s * 0.69, s * 0.37)],
            fill=col,
            width=w,
            joint="curve",
        )
    elif kind == "ban":
        d.ellipse((pad, pad, s - pad, s - pad), outline=col, width=w)
        d.line(
            [(int(s * 0.29), int(s * 0.29)), (int(s * 0.71), int(s * 0.71))],
            fill=col,
            width=w,
        )
    elif kind == "eye":
        d.arc(
            (int(s * 0.12), int(s * 0.22), int(s * 0.88), int(s * 0.88)),
            start=200,
            end=340,
            fill=col,
            width=w,
        )
        d.arc(
            (int(s * 0.12), int(s * 0.12), int(s * 0.88), int(s * 0.78)),
            start=20,
            end=160,
            fill=col,
            width=w,
        )
        pr = int(s * 0.12)
        d.ellipse(
            (s // 2 - pr, s // 2 - pr, s // 2 + pr, s // 2 + pr),
            fill=col,
        )
    else:
        d.arc(
            (pad, pad, s - pad, s - pad),
            start=35,
            end=315,
            fill=col,
            width=w,
        )
        d.line(
            [
                (int(s * 0.66), int(s * 0.16)),
                (int(s * 0.81), int(s * 0.26)),
                (int(s * 0.69), int(s * 0.36)),
            ],
            fill=col,
            width=w,
            joint="curve",
        )
    return img.resize((size, size), Image.Resampling.LANCZOS)


@lru_cache(maxsize=16)
def make_may_mascot(
    mood: str = "hello",
    width: int = 92,
    height: int = 76,
    scale: int = 2,
) -> Image.Image:
    """Vẽ linh vật Bạn Mây đồng bộ với partials/may.html."""
    w, h = width * scale, height * scale
    sx, sy = w / 120.0, h / 100.0
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def p(x: float, y: float) -> tuple[float, float]:
        return (x * sx, y * sy)

    def box(
        x1: float, y1: float, x2: float, y2: float
    ) -> tuple[float, float, float, float]:
        return (x1 * sx, y1 * sy, x2 * sx, y2 * sy)

    outline = (*hex_to_rgb("#9580E8"), 255)
    dark = (*hex_to_rgb("#433469"), 255)
    sw = max(2, int(3.0 * scale * (width / 92.0)))

    # Bóng mây dưới đất
    d.ellipse(box(20, 84, 96, 94), fill=(*hex_to_rgb("#DCD8FA"), 255))
    # Thân mây trắng ghép từ các hình tròn mềm mại
    white = (255, 255, 255, 255)
    d.ellipse(box(12, 42, 54, 83), fill=white, outline=outline, width=sw)
    d.ellipse(box(30, 21, 88, 79), fill=white, outline=outline, width=sw)
    d.ellipse(box(64, 41, 108, 83), fill=white, outline=outline, width=sw)
    # Làm liền bên trong thân mây trắng
    d.ellipse(box(16, 46, 54, 80), fill=white)
    d.ellipse(box(34, 25, 84, 76), fill=white)
    d.ellipse(box(64, 45, 104, 80), fill=white)
    d.rounded_rectangle(box(30, 56, 88, 83), radius=int(8 * sx), fill=white)
    d.line([p(29, 82), p(89, 82)], fill=outline, width=sw)

    # Má hồng
    cheek = (*hex_to_rgb("#FFC8CA"), 255)
    d.ellipse(box(24, 57, 40, 65), fill=cheek)
    d.ellipse(box(74, 57, 90, 65), fill=cheek)

    eye_w = max(2, int(3.4 * scale * (width / 92.0)))
    if mood in ("happy", "sent", "rest"):
        d.arc(box(34, 46, 46, 58), start=195, end=345, fill=dark, width=eye_w)
        d.arc(box(68, 46, 80, 58), start=195, end=345, fill=dark, width=eye_w)
    else:
        d.line([p(40, 48), p(40, 54)], fill=dark, width=eye_w)
        d.line([p(74, 48), p(74, 54)], fill=dark, width=eye_w)

    if mood == "soon":
        r = 3.2 * sx
        cx_dot, cy_dot = 57 * sx, 62 * sy
        d.ellipse(
            (cx_dot - r, cy_dot - r, cx_dot + r, cy_dot + r), fill=dark
        )
        clk_outline = (*hex_to_rgb("#AA6923"), 255)
        d.ellipse(
            box(81, 56, 113, 88),
            fill=(*hex_to_rgb("#FFDF8C"), 255),
            outline=clk_outline,
            width=sw,
        )
        d.line(
            [p(97, 63), p(97, 73), p(104, 76)],
            fill=clk_outline,
            width=eye_w,
            joint="curve",
        )
    elif mood == "rest":
        d.line([p(53, 62), p(61, 62)], fill=dark, width=eye_w)
        zp = (*hex_to_rgb("#7252CF"), 255)
        zw = max(2, int(2.6 * scale))
        d.line(
            [p(89, 25), p(99, 25), p(89, 36), p(99, 36)],
            fill=zp,
            width=zw,
            joint="curve",
        )
        d.line(
            [p(103, 9), p(114, 9), p(103, 21), p(114, 21)],
            fill=zp,
            width=zw,
            joint="curve",
        )
    else:
        d.arc(box(49, 54, 65, 66), start=15, end=165, fill=dark, width=eye_w)
        if mood == "hello":
            wave_col = (*hex_to_rgb("#8066D5"), 255)
            wave_w = max(2, int(2.5 * scale))
            d.ellipse(
                box(2, 47, 19, 71), fill=white, outline=outline, width=sw
            )
            d.line([p(6, 39), p(4, 32)], fill=wave_col, width=wave_w)
            d.line([p(14, 40), p(17, 33)], fill=wave_col, width=wave_w)
        elif mood == "sent":
            env_ol = (*hex_to_rgb("#6544C8"), 255)
            d.rounded_rectangle(
                box(78, 62, 114, 87),
                radius=int(4 * sx),
                fill=(*hex_to_rgb(LAVENDER), 255),
                outline=env_ol,
                width=sw,
            )
            d.line(
                [p(80, 64), p(96, 76), p(112, 64)],
                fill=env_ol,
                width=sw,
                joint="curve",
            )

    return img.resize((width, height), Image.Resampling.LANCZOS)


def safe_parse_json(raw: Any) -> dict[str, Any] | None:
    """Giải mã JSON an toàn cho old_value/new_value của AuditLog."""
    if isinstance(raw, Mapping):
        return dict(raw)
    if not raw or not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return dict(parsed) if isinstance(parsed, Mapping) else None


DEFAULT_POLICY_TZ_OFFSET_MINUTES: int = 420


def format_iso_policy_time(
    raw: Any,
    offset_minutes: int = DEFAULT_POLICY_TZ_OFFSET_MINUTES,
) -> tuple[str, str, str]:
    """Chuyển ISO UTC (cả naive UTC) sang giờ CS (ngày, HH:MM, đủ)."""
    text = str(raw or "").strip()
    if not text:
        return ("Khác", "", "Vừa xong")
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        tz = timezone(timedelta(minutes=int(offset_minutes)))
        local_dt = dt.astimezone(tz)
        return (
            local_dt.strftime("%d/%m/%Y"),
            local_dt.strftime("%H:%M"),
            local_dt.strftime("%H:%M %d/%m/%Y"),
        )
    except ValueError:
        return ("Gần đây", text[11:16] if len(text) >= 16 else "", text[:16])


def format_iso_display(
    raw: Any,
    offset_minutes: int = DEFAULT_POLICY_TZ_OFFSET_MINUTES,
) -> tuple[str, str]:
    """Chuyển chuỗi ISO UTC sang (dd/mm/yyyy, HH:MM dd/mm/yyyy) giờ CS."""
    day, _hhmm, full = format_iso_policy_time(
        raw, offset_minutes=offset_minutes
    )
    return (day, full)


def format_audit_entry(
    entry: Mapping[str, Any],
    offset_minutes: int = DEFAULT_POLICY_TZ_OFFSET_MINUTES,
) -> dict[str, str]:
    """Chuyển AuditLog thành câu tiếng Việt dễ hiểu cho trẻ em (NT5)."""
    action = str(entry.get("action") or "").strip().upper()
    label, tone = AUDIT_META.get(action, (action or "Thay đổi", "neutral"))
    old_obj = safe_parse_json(entry.get("old_value"))
    new_obj = safe_parse_json(entry.get("new_value"))
    who = (
        "Em"
        if action in ("CREATE_CHILD_REQUEST", "COMPLETE_TASK")
        else "Ba/mẹ"
    )
    if action == "UPDATE_POLICY" and old_obj and new_obj:
        diffs: list[str] = []
        if old_obj.get("daily_limit_minutes") != new_obj.get(
            "daily_limit_minutes"
        ):
            diffs.append(
                f"đổi hạn mức {old_obj.get('daily_limit_minutes')}p "
                f"→ {new_obj.get('daily_limit_minutes')}p"
            )
        if old_obj.get("weekend_limit_minutes") != new_obj.get(
            "weekend_limit_minutes"
        ):
            diffs.append(
                f"cuối tuần {old_obj.get('weekend_limit_minutes')}p "
                f"→ {new_obj.get('weekend_limit_minutes')}p"
            )
        if old_obj.get("safesearch_enforced") != new_obj.get(
            "safesearch_enforced"
        ):
            state = "BẬT" if new_obj.get("safesearch_enforced") else "TẮT"
            diffs.append(f"Tìm kiếm an toàn {state}")
        if old_obj.get("schedule_matrix") != new_obj.get("schedule_matrix"):
            diffs.append("cập nhật lịch tuần")
        sentence = f"{who} " + (", ".join(diffs) or "cập nhật quy tắc")
    elif action in ("GRANT_TIME", "EXTEND_TIME") and new_obj:
        mins = new_obj.get("minutes") or new_obj.get("extra_minutes") or 15
        sentence = f"{who} thưởng thêm {mins} phút sử dụng máy"
    elif action == "LOCK_NOW":
        sentence = f"{who} đã tạm khóa màn hình thiết bị"
    elif action == "UNLOCK":
        sentence = f"{who} đã mở khóa màn hình cho em"
    elif action in ("CREATE_DOMAIN_RULE", "UPDATE_DOMAIN_RULE") and new_obj:
        dom = str(new_obj.get("domain") or "")
        mode = str(new_obj.get("access_mode") or "")
        sentence = f"{who} đặt quy tắc {mode} cho {dom}".strip()
    elif action == "CREATE_CHILD_REQUEST":
        mins = int((new_obj or {}).get("requested_minutes") or 0)
        subj = str((new_obj or {}).get("target_subject") or "").strip()
        if mins > 0:
            sentence = f"Em đã gửi yêu cầu xin thêm {mins} phút"
        elif subj:
            sentence = f"Em đã gửi báo chặn nhầm: {subj}"
        else:
            sentence = "Em đã gửi một yêu cầu tới ba/mẹ"
    elif action == "RESOLVE_CHILD_REQUEST_APPROVED" and new_obj:
        granted = int(new_obj.get("granted_minutes") or 0)
        sentence = (
            f"{who} đồng ý xin thêm +{granted} phút"
            if granted > 0
            else f"{who} đồng ý mở chặn {new_obj.get('target_subject') or ''}"
        )
    elif action == "RESOLVE_CHILD_REQUEST_REJECTED":
        sentence = f"{who} chưa đồng ý yêu cầu lần này"
    elif action == "PARENT_BREAK_START" and new_obj:
        dur = new_obj.get("duration_minutes") or 120
        sentence = f"{who} bật chế độ tạm nghỉ {dur} phút"
    elif action == "PARENT_BREAK_END":
        sentence = f"{who} kết thúc tạm nghỉ và bật lại bảo vệ"
    elif action == "ASSIGN_TASK" and new_obj:
        sentence = (
            f"{who} giao nhiệm vụ \"{new_obj.get('title') or ''}\" "
            f"(+{new_obj.get('reward_minutes') or 15}p)"
        )
    elif action == "COMPLETE_TASK" and new_obj:
        sentence = f"{who} báo hoàn thành \"{new_obj.get('title') or ''}\""
    elif action == "RESOLVE_TASK_APPROVED" and new_obj:
        sentence = (
            f"{who} duyệt \"{new_obj.get('title') or ''}\" "
            f"(+{new_obj.get('granted_minutes') or 15}p)"
        )
    elif action == "RESOLVE_TASK_REJECTED" and new_obj:
        sentence = f"{who} nhờ em làm kỹ hơn \"{new_obj.get('title') or ''}\""
    else:
        sentence = f"{who} thực hiện: {label}"
    day_key, time_str = format_iso_display(
        entry.get("timestamp"), offset_minutes=offset_minutes
    )
    actor = str(entry.get("actor_email") or who).strip() or who
    return {
        "action": action,
        "label": label,
        "tone": tone,
        "sentence": sentence,
        "day": day_key,
        "meta": f"{actor}  ·  {time_str}",
    }


def filter_audit_entries(
    entries: Sequence[Mapping[str, Any]],
    group: str = "all",
) -> list[dict[str, Any]]:
    """Lọc danh sách nhật ký theo nhóm tab cho trẻ em."""
    if group == "all" or group not in AUDIT_GROUPS:
        return [dict(item) for item in entries]
    allowed = AUDIT_GROUPS[group]
    return [
        dict(item)
        for item in entries
        if str(item.get("action") or "").strip().upper() in allowed
    ]


def filter_child_requests(
    items: Sequence[Mapping[str, Any]],
    status_filter: str = "all",
) -> list[dict[str, Any]]:
    """Lọc danh sách yêu cầu theo trạng thái (all/pending/approved/...)."""
    cleaned = status_filter.strip().lower()
    if cleaned in ("", "all"):
        return [dict(item) for item in items]
    return [
        dict(item)
        for item in items
        if str(item.get("status") or "pending").strip().lower() == cleaned
    ]
