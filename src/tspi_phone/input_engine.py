"""Touch, gesture, key injection, and zero-APK Chinese/Unicode text input engine."""

from __future__ import annotations

import base64
import math
import re
import shlex
import struct
import time
from dataclasses import dataclass
from typing import Any

from .discovery import PhoneCapabilities
from .exceptions import AdbTransportError, DeviceLockedError, PermissionMonitorError, TaskCancelledError
from .state import ScreenState
from .tasks import cancellable_sleep
from .transport import AdbTransport, CancelLike, ShellResult

# Safe single-token ASCII characters accepted directly by Android `input text` without IME/quoting hazards
_SAFE_ASCII_RE = re.compile(r"^[A-Za-z0-9._:@/+-]+$")

KEY_ALIASES: dict[str, str] = {
    "home": "KEYCODE_HOME",
    "back": "KEYCODE_BACK",
    "recents": "KEYCODE_APP_SWITCH",
    "overview": "KEYCODE_APP_SWITCH",
    "app_switch": "KEYCODE_APP_SWITCH",
    "enter": "KEYCODE_ENTER",
    "return": "KEYCODE_ENTER",
    "del": "KEYCODE_DEL",
    "delete": "KEYCODE_DEL",
    "backspace": "KEYCODE_DEL",
    "tab": "KEYCODE_TAB",
    "space": "KEYCODE_SPACE",
    "esc": "KEYCODE_ESCAPE",
    "escape": "KEYCODE_ESCAPE",
    "power": "KEYCODE_POWER",
    "wake": "KEYCODE_WAKEUP",
    "wakeup": "KEYCODE_WAKEUP",
    "sleep": "KEYCODE_SLEEP",
    "volume_up": "KEYCODE_VOLUME_UP",
    "vol_up": "KEYCODE_VOLUME_UP",
    "volume_down": "KEYCODE_VOLUME_DOWN",
    "vol_down": "KEYCODE_VOLUME_DOWN",
    "mute": "KEYCODE_VOLUME_MUTE",
    "volume_mute": "KEYCODE_VOLUME_MUTE",
    "paste": "KEYCODE_PASTE",
    "copy": "KEYCODE_COPY",
    "cut": "KEYCODE_CUT",
    "menu": "KEYCODE_MENU",
    "search": "KEYCODE_SEARCH",
    "camera": "KEYCODE_CAMERA",
    "media_play_pause": "KEYCODE_MEDIA_PLAY_PAUSE",
    "play_pause": "KEYCODE_MEDIA_PLAY_PAUSE",
    "media_next": "KEYCODE_MEDIA_NEXT",
    "next": "KEYCODE_MEDIA_NEXT",
    "media_prev": "KEYCODE_MEDIA_PREVIOUS",
    "prev": "KEYCODE_MEDIA_PREVIOUS",
    "move_end": "KEYCODE_MOVE_END",
    "move_home": "KEYCODE_MOVE_HOME",
    "up": "KEYCODE_DPAD_UP",
    "down": "KEYCODE_DPAD_DOWN",
    "left": "KEYCODE_DPAD_LEFT",
    "right": "KEYCODE_DPAD_RIGHT",
    "center": "KEYCODE_DPAD_CENTER",
    "page_up": "KEYCODE_PAGE_UP",
    "page_down": "KEYCODE_PAGE_DOWN",
    "ctrl": "KEYCODE_CTRL_LEFT",
    "ctrl_left": "KEYCODE_CTRL_LEFT",
    "ctrl_right": "KEYCODE_CTRL_RIGHT",
    "shift": "KEYCODE_SHIFT_LEFT",
    "shift_left": "KEYCODE_SHIFT_LEFT",
    "alt": "KEYCODE_ALT_LEFT",
    "a": "KEYCODE_A",
    "c": "KEYCODE_C",
    "v": "KEYCODE_V",
    "x": "KEYCODE_X",
    "z": "KEYCODE_Z",
}

# Android IClipboard Binder transaction codes (verified on Android 14–16 / SDK 34–36)
_ICLIPBOARD_SET_PRIMARY_CLIP = 1
_ICLIPBOARD_CLEAR_PRIMARY_CLIP = 3
_ICLIPBOARD_GET_PRIMARY_CLIP = 4


@dataclass(frozen=True)
class InputResult:
    """Result of a text input operation."""

    strategy: str
    char_count: int
    submitted: bool
    cleared_first: bool
    elapsed_ms: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "char_count": self.char_count,
            "submitted": self.submitted,
            "cleared_first": self.cleared_first,
            "elapsed_ms": self.elapsed_ms,
        }


def _require_int(val: Any, name: str, *, min_val: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an integer, got {val!r}")
    if val < min_val:
        raise ValueError(f"{name} must be >= {min_val}, got {val}")
    return val


def resolve_keycode(key: str | int) -> str:
    """Normalize a friendly key alias, integer keycode, or KEYCODE_* constant."""
    if isinstance(key, bool):
        raise ValueError(f"Key must be a string or integer, not bool ({key!r})")
    if isinstance(key, int):
        if not (0 <= key <= 1024):
            raise ValueError(f"Numeric keycode out of range: {key}")
        return str(key)
    if not isinstance(key, str):
        raise ValueError(f"Key must be a string or integer, got {type(key).__name__}")
    raw = key.strip()
    if not raw:
        raise ValueError("Key must not be empty")
    if raw.isascii() and raw.isdigit():
        val = int(raw)
        if not (0 <= val <= 1024):
            raise ValueError(f"Numeric keycode out of range: {val}")
        return str(val)
    low = raw.lower()
    if low in KEY_ALIASES:
        return KEY_ALIASES[low]
    up = raw.upper()
    if re.match(r"^KEYCODE_[A-Z0-9_]+$", up):
        return up
    raise ValueError(f"Unknown Android key name: {key!r}")


# Android KeyEvent integer keycodes for fast in-process `TspiCtrl.inject_key`
KEYCODE_TO_INT: dict[str, int] = {
    "KEYCODE_HOME": 3,
    "KEYCODE_BACK": 4,
    "KEYCODE_DPAD_UP": 19,
    "KEYCODE_DPAD_DOWN": 20,
    "KEYCODE_DPAD_LEFT": 21,
    "KEYCODE_DPAD_RIGHT": 22,
    "KEYCODE_DPAD_CENTER": 23,
    "KEYCODE_VOLUME_UP": 24,
    "KEYCODE_VOLUME_DOWN": 25,
    "KEYCODE_POWER": 26,
    "KEYCODE_CAMERA": 27,
    "KEYCODE_A": 29,
    "KEYCODE_C": 31,
    "KEYCODE_V": 50,
    "KEYCODE_X": 52,
    "KEYCODE_Z": 54,
    "KEYCODE_ALT_LEFT": 57,
    "KEYCODE_SHIFT_LEFT": 59,
    "KEYCODE_TAB": 61,
    "KEYCODE_SPACE": 62,
    "KEYCODE_ENTER": 66,
    "KEYCODE_DEL": 67,
    "KEYCODE_MENU": 82,
    "KEYCODE_SEARCH": 84,
    "KEYCODE_MEDIA_PLAY_PAUSE": 85,
    "KEYCODE_MEDIA_NEXT": 87,
    "KEYCODE_MEDIA_PREVIOUS": 88,
    "KEYCODE_PAGE_UP": 92,
    "KEYCODE_PAGE_DOWN": 93,
    "KEYCODE_ESCAPE": 111,
    "KEYCODE_CTRL_LEFT": 113,
    "KEYCODE_CTRL_RIGHT": 114,
    "KEYCODE_MOVE_HOME": 122,
    "KEYCODE_MOVE_END": 123,
    "KEYCODE_VOLUME_MUTE": 164,
    "KEYCODE_APP_SWITCH": 187,
    "KEYCODE_SLEEP": 223,
    "KEYCODE_WAKEUP": 224,
    "KEYCODE_CUT": 277,
    "KEYCODE_COPY": 278,
    "KEYCODE_PASTE": 279,
}


def keycode_to_int(keycode: str) -> int | None:
    """Resolve a normalized `KEYCODE_*` or numeric string to its integer Android KeyEvent code."""
    s = keycode.strip().upper()
    if s.isascii() and s.isdigit():
        val = int(s)
        return val if 0 <= val <= 1024 else None
    return KEYCODE_TO_INT.get(s)


def _raise_if_injection_blocked(res: ShellResult, action: str) -> None:
    combined = res.combined
    if "SecurityException" in combined or "INJECT_EVENTS" in combined:
        raise PermissionMonitorError(
            f"Android blocked `{action}` due to missing INJECT_EVENTS permission. "
            "On ColorOS/realme UI/OPPO enable '禁止权限监控' (Disable permission monitoring) "
            "in Developer Options; on MIUI/HyperOS enable 'USB调试(安全设置)'.",
            details={"action": action, "output": combined[:400]},
        )
    if not res.ok:
        raise AdbTransportError(
            f"Input action `{action}` failed (rc={res.exit_code}): {combined[:300]}",
            details={"action": action, "exit_code": res.exit_code},
        )


def check_touch_injection(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Non-destructive check verifying `INJECT_EVENTS` is accepted by InputManager."""
    res = transport.shell(serial, "input motionevent CANCEL 0 0", timeout_sec=6.0, cancel_token=cancel_token)
    combined = res.combined
    blocked = ("SecurityException" in combined) or ("INJECT_EVENTS" in combined)
    return {
        "ok": res.ok and not blocked,
        "permission_monitor_blocked": blocked,
        "exit_code": res.exit_code,
        "elapsed_ms": res.elapsed_ms,
        "detail": combined[:240] if combined else "INJECT_EVENTS accepted",
    }


def tap(
    transport: AdbTransport,
    serial: str,
    x: int,
    y: int,
    *,
    long_press_ms: int = 0,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject a single touchscreen tap or long-press at pixel coordinates (x, y)."""
    xi = _require_int(x, "x", min_val=0)
    yi = _require_int(y, "y", min_val=0)
    lp = _require_int(long_press_ms, "long_press_ms", min_val=0)
    if lp > 0:
        dur = max(100, min(10000, lp))
        cmd = f"input swipe {xi} {yi} {xi} {yi} {dur}"
        action = f"long_press({xi},{yi},{dur}ms)"
    else:
        cmd = f"input tap {xi} {yi}"
        action = f"tap({xi},{yi})"
    res = transport.shell(serial, cmd, timeout_sec=10.0, cancel_token=cancel_token)
    _raise_if_injection_blocked(res, action)
    return res


def double_tap(
    transport: AdbTransport,
    serial: str,
    x: int,
    y: int,
    *,
    interval_ms: int = 80,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject a double-tap in a single shell invocation to stay within Android DoubleTapTimeout."""
    xi = _require_int(x, "x", min_val=0)
    yi = _require_int(y, "y", min_val=0)
    raw_gap = _require_int(interval_ms, "interval_ms", min_val=0)
    gap_ms = max(20, min(400, raw_gap))
    gap_sec = gap_ms / 1000.0
    cmd = f"input tap {xi} {yi} && sleep {gap_sec:.3f} && input tap {xi} {yi}"
    res = transport.shell(serial, cmd, timeout_sec=10.0, cancel_token=cancel_token)
    _raise_if_injection_blocked(res, f"double_tap({xi},{yi})")
    return res


def drag_and_drop(
    transport: AdbTransport,
    serial: str,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    *,
    duration_ms: int = 600,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject a native Android drag-and-drop gesture (long-press lift + drag) via `input draganddrop`."""
    ix1 = _require_int(x1, "x1", min_val=0)
    iy1 = _require_int(y1, "y1", min_val=0)
    ix2 = _require_int(x2, "x2", min_val=0)
    iy2 = _require_int(y2, "y2", min_val=0)
    raw_dur = _require_int(duration_ms, "duration_ms", min_val=0)
    dur = max(100, min(15000, raw_dur))
    cmd = f"input draganddrop {ix1} {iy1} {ix2} {iy2} {dur}"
    res = transport.shell(serial, cmd, timeout_sec=max(12.0, dur / 1000.0 + 5.0), cancel_token=cancel_token)
    _raise_if_injection_blocked(res, f"drag_and_drop({ix1},{iy1}->{ix2},{iy2})")
    return res


def swipe(
    transport: AdbTransport,
    serial: str,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    *,
    duration_ms: int = 280,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject a touchscreen swipe gesture from (x1, y1) to (x2, y2)."""
    ix1 = _require_int(x1, "x1", min_val=0)
    iy1 = _require_int(y1, "y1", min_val=0)
    ix2 = _require_int(x2, "x2", min_val=0)
    iy2 = _require_int(y2, "y2", min_val=0)
    raw_dur = _require_int(duration_ms, "duration_ms", min_val=0)
    dur = max(30, min(10000, raw_dur))
    cmd = f"input swipe {ix1} {iy1} {ix2} {iy2} {dur}"
    res = transport.shell(serial, cmd, timeout_sec=max(10.0, dur / 1000.0 + 5.0), cancel_token=cancel_token)
    _raise_if_injection_blocked(res, f"swipe({ix1},{iy1}->{ix2},{iy2})")
    return res


def compute_direction_swipe(
    direction: str,
    width: int,
    height: int,
    *,
    distance_ratio: float = 0.55,
) -> tuple[int, int, int, int]:
    """Compute pixel swipe endpoints for natural content scrolling (`up`/`down`/`left`/`right`).

    - `down`: scroll content down (finger swipes upward from lower screen to upper screen)
    - `up`: scroll content up (finger swipes downward from upper screen to lower screen)
    - `right`: move to next page on right (finger swipes right-to-left)
    - `left`: move to previous page on left (finger swipes left-to-right)
    """
    if isinstance(distance_ratio, bool) or not isinstance(distance_ratio, (int, float)):
        raise ValueError(f"distance_ratio must be a finite number, got {distance_ratio!r}")
    rf = float(distance_ratio)
    if not math.isfinite(rf):
        raise ValueError(f"distance_ratio must be finite, got {distance_ratio!r}")
    w = width if width > 0 else 1080
    h = height if height > 0 else 2400
    ratio = max(0.15, min(0.85, rf))
    cx, cy = w // 2, h // 2
    dy = int(h * ratio / 2.0)
    dx = int(w * ratio / 2.0)
    d = direction.strip().lower()
    if d == "down":
        return (cx, min(h - 40, cy + dy), cx, max(40, cy - dy))
    if d == "up":
        return (cx, max(40, cy - dy), cx, min(h - 40, cy + dy))
    if d == "right":
        return (min(w - 40, cx + dx), cy, max(40, cx - dx), cy)
    if d == "left":
        return (max(40, cx - dx), cy, min(w - 40, cx + dx), cy)
    raise ValueError(f"direction must be one of up|down|left|right, got {direction!r}")


def keyevent(
    transport: AdbTransport,
    serial: str,
    key: str | int,
    *,
    long_press: bool = False,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject an Android KeyEvent."""
    kc = resolve_keycode(key)
    lp = "--longpress " if long_press else ""
    cmd = f"input keyevent {lp}{kc}"
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    _raise_if_injection_blocked(res, f"keyevent({kc})")
    return res


def key_combo(
    transport: AdbTransport,
    serial: str,
    keys: list[str | int] | tuple[str | int, ...],
    *,
    hold_ms: int = 0,
    cancel_token: CancelLike | None = None,
) -> ShellResult:
    """Inject a simultaneous multi-key chord via `input keycombination [-t hold_ms] k1 k2 ...`."""
    if isinstance(keys, (str, bytes)) or not keys or len(keys) < 2:
        raise ValueError("key_combo requires a list/tuple of at least 2 keys (e.g. ['ctrl', 'a'])")
    raw_hold = _require_int(hold_ms, "hold_ms", min_val=0)
    resolved = [resolve_keycode(k) for k in keys]
    if any(k in ("0", "KEYCODE_UNKNOWN") for k in resolved):
        raise ValueError("key_combo cannot include KEYCODE_UNKNOWN (0)")
    t_opt = f"-t {max(10, min(5000, raw_hold))} " if raw_hold > 0 else ""
    cmd = f"input keycombination {t_opt}{' '.join(resolved)}"
    res = transport.shell(serial, cmd, timeout_sec=10.0, cancel_token=cancel_token)
    _raise_if_injection_blocked(res, f"key_combo({'+'.join(resolved)})")
    return res


def pack_parcel_string8_i32_args(text: str) -> list[str]:
    """Encode a UTF-8 string in Android Parcel `writeString8` wire format as `service call` `i32` args."""
    raw = text.encode("utf-8")
    args = ["i32", str(len(raw))]
    padded = raw + b"\x00"
    while len(padded) % 4 != 0:
        padded += b"\x00"
    for offset in range(0, len(padded), 4):
        word = struct.unpack("<i", padded[offset : offset + 4])[0]
        args += ["i32", str(word)]
    return args


def build_android16_set_primary_clip_args(
    text: str,
    *,
    label: str = "tspi",
    calling_package: str = "com.android.shell",
    user_id: int = 0,
    device_id: int = 0,
) -> list[str]:
    """Build canonical Android 14–16 `IClipboard.setPrimaryClip` Parcel args for UTF-8 text.

    Verified against real realme RMX5090 (Android 16 / SDK 36, ColorOS V16.1.0):
    - `ClipData` non-null (`i32 1`)
    - `ClipDescription`:
        - `mLabel`: `TextUtils` plain string (`i32 1` + `string8`)
        - `mMimeTypes`: `["text/plain"]` (`i32 1`, `s16 "text/plain"`)
        - `mExtras`: null PersistableBundle (`i32 -1`)
        - `mTimeStamp`: `i64 0`
        - `mIsStyledText`: `i32 0`
        - `mClassificationStatus`: `i32 1`
        - `mEntityConfidence`: empty non-null Bundle (`i32 0`)
    - `mIcon`: null Bitmap (`i32 0`)
    - `mItems`: size 1 (`i32 1`), single Item:
        - `mText`: `TextUtils` plain string (`i32 1` + `string8` UTF-8)
        - `mHtmlText`: null `string8` (`i32 -1`)
        - trailing null Item parcel fields (`8 * i32 0`)
    - `callingPackage` (`s16`), `attributionTag` (`i32 -1`), `userId`, `deviceId`
    """
    return (
        [str(_ICLIPBOARD_SET_PRIMARY_CLIP), "i32", "1"]
        + ["i32", "1"]
        + pack_parcel_string8_i32_args(label)
        + ["i32", "1", "s16", "text/plain"]
        + ["i32", "-1"]
        + ["i64", "0"]
        + ["i32", "0"]
        + ["i32", "1"]
        + ["i32", "0"]
        + ["i32", "0"]
        + ["i32", "1"]
        + ["i32", "1"]
        + pack_parcel_string8_i32_args(text)
        + ["i32", "-1"]
        + ["i32", "0"] * 8
        + ["s16", calling_package, "i32", "-1", "i32", str(user_id), "i32", str(device_id)]
    )


def _parcel_succeeded(output: str) -> bool:
    if "Error:" in output or "Exception" in output:
        return False
    # Successful void Binder transaction returns `Result: Parcel(\t00000000    '....')`
    return bool(re.search(r"Parcel\(\s*00000000\s+'", output))


def set_clipboard_text(
    transport: AdbTransport,
    serial: str,
    text: str,
    *,
    cancel_token: CancelLike | None = None,
) -> bool:
    """Write arbitrary UTF-8/Chinese text to the Android clipboard via `IClipboard`."""
    args = build_android16_set_primary_clip_args(text)
    cmd = "service call clipboard " + " ".join(shlex.quote(a) for a in args)
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    if _parcel_succeeded(res.stdout):
        return True
    raise AdbTransportError(
        "Failed to write text to Android clipboard via IClipboard service call",
        details={"output": res.combined[:300]},
    )


def clear_clipboard(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> bool:
    """Clear Android primary clipboard via `IClipboard.clearPrimaryClip`."""
    cmd = f"service call clipboard {_ICLIPBOARD_CLEAR_PRIMARY_CLIP} s16 com.android.shell i32 -1 i32 0 i32 0"
    res = transport.shell(serial, cmd, timeout_sec=6.0, cancel_token=cancel_token)
    return _parcel_succeeded(res.stdout)


def parse_service_call_parcel_bytes(output: str) -> bytes:
    """Reconstruct raw little-endian Parcel bytes from `service call` hex dump output.

    Strictly anchors hex extraction to start-of-line columns before the `'...'` ASCII preview
    and only treats explicit Binder `Parcel(Error:` lines as transport errors so arbitrary
    clipboard strings containing `'Error:'`, `'Exception'`, or `'0x0: deadbeef'` never corrupt parsing.
    """
    if re.search(r"Result:\s*Parcel\(\s*Error:", output) or re.search(r"(?m)^Exception occurred while executing", output):
        raise AdbTransportError(f"Binder service call returned error: {output[:240]}")

    words: list[int] = []
    # Multi-line hex dump format: `0x00000000: 00000000 00000001 ... '...'`
    multiline = re.findall(r"(?m)^\s*0x[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{8}\s+){1,4})'", output)
    if multiline:
        for group in multiline:
            for tok in group.split():
                words.append(int(tok, 16))
    else:
        # Single-line compact format: `Result: Parcel(\t00000000 00000000   '........')`
        m = re.search(r"Result:\s*Parcel\(\s*((?:[0-9a-fA-F]{8}\s+)+)'", output)
        if m:
            for tok in m.group(1).split():
                words.append(int(tok, 16))

    return b"".join(struct.pack("<I", w) for w in words)


def _read_i32(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(buf):
        raise ValueError("Truncated Parcel int32")
    return struct.unpack_from("<i", buf, pos)[0], pos + 4


def _read_string8(buf: bytes, pos: int) -> tuple[str | None, int]:
    ln, pos = _read_i32(buf, pos)
    if ln < 0:
        return None, pos
    padded = ((ln + 1 + 3) // 4) * 4
    if pos + padded > len(buf):
        raise ValueError("Truncated Parcel string8")
    text = buf[pos : pos + ln].decode("utf-8", errors="replace")
    return text, pos + padded


def _read_string16(buf: bytes, pos: int) -> tuple[str | None, int]:
    ln, pos = _read_i32(buf, pos)
    if ln < 0:
        return None, pos
    byte_len = ln * 2
    padded = ((byte_len + 2 + 3) // 4) * 4
    if pos + padded > len(buf):
        raise ValueError("Truncated Parcel string16")
    text = buf[pos : pos + byte_len].decode("utf-16-le", errors="replace")
    return text, pos + padded


def _skip_bundle(buf: bytes, pos: int) -> int:
    ln, pos = _read_i32(buf, pos)
    if ln <= 0:
        return pos
    # Non-empty Parcel Bundle has 4-byte magic (`BUNDLE_MAGIC`) followed by `ln` payload bytes
    skip = 4 + ((ln + 3) // 4) * 4
    if pos + skip > len(buf):
        raise ValueError("Truncated Parcel bundle")
    return pos + skip


def _read_textutils_charsequence(
    buf: bytes,
    pos: int,
    *,
    consume_spans: bool = True,
) -> tuple[str | None, int]:
    kind, pos = _read_i32(buf, pos)
    text, pos = _read_string8(buf, pos)
    if text is None or kind == 1 or not consume_spans:
        return text, pos
    # For Spannable (kind == 0) in ClipDescription.mLabel, drain trailing 0 terminator if present
    while pos + 4 <= len(buf):
        span_kind, pos = _read_i32(buf, pos)
        if span_kind == 0:
            break
        raise ValueError(f"Unsupported Spannable span_kind={span_kind} in clipboard Parcel")
    return text, pos


def parse_get_primary_clip_text(output: str) -> str | None:
    """Decode plain text from Android 14–16 `IClipboard.getPrimaryClip` (`service call clipboard 4`).

    Returns `None` when the clipboard is empty or hidden by lockscreen. Preserves plain text
    even when `Item[0].mText` is a styled `Spannable` (`kind == 0`) copied from browsers/chat apps.
    """
    raw = parse_service_call_parcel_bytes(output)
    if len(raw) < 8:
        return None
    exc_code, pos = _read_i32(raw, 0)
    if exc_code != 0:
        raise AdbTransportError(f"IClipboard.getPrimaryClip raised Binder exception code {exc_code}")
    present, pos = _read_i32(raw, pos)
    if present == 0:
        return None

    try:
        # ClipDescription: mLabel, mMimeTypes, mExtras, mTimeStamp, mIsStyledText, mClassificationStatus, mEntityConfidence
        _, pos = _read_textutils_charsequence(raw, pos, consume_spans=True)
        mime_count, pos = _read_i32(raw, pos)
        if mime_count > 0:
            for _ in range(mime_count):
                _, pos = _read_string16(raw, pos)
        pos = _skip_bundle(raw, pos)
        pos += 8  # mTimeStamp (i64)
        _, pos = _read_i32(raw, pos)  # mIsStyledText
        _, pos = _read_i32(raw, pos)  # mClassificationStatus
        pos = _skip_bundle(raw, pos)  # mEntityConfidence

        # ClipData: mIcon, mItems count, Item[0].mText
        has_icon, pos = _read_i32(raw, pos)
        if has_icon != 0:
            return None
        item_count, pos = _read_i32(raw, pos)
        if item_count <= 0:
            return None
        # Do not fail on trailing Spannable spans for Item[0].mText; we already have the exact UTF-8 text.
        text, _ = _read_textutils_charsequence(raw, pos, consume_spans=False)
        return text
    except ValueError:
        return None


def get_clipboard_text(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> str | None:
    """Read current primary clipboard text via `IClipboard.getPrimaryClip` (None if empty/locked)."""
    cmd = f"service call clipboard {_ICLIPBOARD_GET_PRIMARY_CLIP} s16 com.android.shell i32 -1 i32 0 i32 0"
    res = transport.shell(serial, cmd, timeout_sec=6.0, cancel_token=cancel_token)
    return parse_get_primary_clip_text(res.stdout)


def probe_clipboard_write(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Non-destructive diagnostic verifying UTF-8 Chinese clipboard write + clear works."""
    t0 = time.perf_counter()
    try:
        set_clipboard_text(transport, serial, "你好RK3576", cancel_token=cancel_token)
        clear_clipboard(transport, serial, cancel_token=cancel_token)
        return {
            "ok": True,
            "method": "android16_iclipboard_parcel",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        return {
            "ok": False,
            "method": "android16_iclipboard_parcel",
            "error": str(exc),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }


def clear_focused_field(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> None:
    """Select all and delete in the currently focused Android text input field."""
    cmd = "input keycombination KEYCODE_CTRL_LEFT KEYCODE_A && input keyevent KEYCODE_DEL"
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    _raise_if_injection_blocked(res, "clear_focused_field")


def input_text(
    transport: AdbTransport,
    serial: str,
    text: str,
    *,
    strategy: str = "auto",
    capabilities: PhoneCapabilities | None = None,
    state: ScreenState | None = None,
    clear_first: bool = False,
    submit: bool = False,
    clear_clipboard_after: bool = False,
    restore_clipboard: bool = False,
    cancel_token: CancelLike | None = None,
) -> InputResult:
    """Input ASCII, Chinese, or Emoji text using a zero-APK multi-strategy cascade.

    Cascade order when `strategy="auto"`:
    1. `adb_keyboard` — if ADBKeyboard IME is installed & enabled (`ADB_INPUT_B64`).
    2. `ascii_input` — if text is simple safe ASCII (`[A-Za-z0-9._:@/+-]+`), avoiding clipboard touch.
    3. `clipboard_paste` — canonical Android 14–16 UTF-8 `IClipboard` write + `KEYCODE_PASTE (279)`.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if strategy not in ("auto", "adb_keyboard", "clipboard", "ascii"):
        raise ValueError(f"Unsupported input strategy: {strategy!r}")

    if state is not None and state.locked:
        raise DeviceLockedError(
            "Phone is currently locked (keyguard showing); unlock the device before text input.",
            details={"focused_window": state.focused_window},
        )

    t0 = time.perf_counter()
    if clear_first:
        clear_focused_field(transport, serial, cancel_token=cancel_token)

    has_adb_kb = bool(capabilities and capabilities.has_adb_keyboard)
    is_safe_ascii = bool(text) and bool(_SAFE_ASCII_RE.match(text))

    chosen = strategy
    if chosen == "auto":
        if has_adb_kb:
            chosen = "adb_keyboard"
        elif is_safe_ascii:
            chosen = "ascii"
        else:
            chosen = "clipboard"

    if not text:
        if submit:
            keyevent(transport, serial, "enter", cancel_token=cancel_token)
        return InputResult(
            strategy="noop",
            char_count=0,
            submitted=submit,
            cleared_first=clear_first,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    if chosen == "adb_keyboard":
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        res = transport.shell(
            serial,
            f"am broadcast -a ADB_INPUT_B64 --es msg {shlex.quote(b64)}",
            timeout_sec=8.0,
            cancel_token=cancel_token,
        )
        if not res.ok:
            raise AdbTransportError(f"ADBKeyboard broadcast failed: {res.combined[:200]}")
        used = "adb_keyboard"
    elif chosen == "ascii":
        if not text.isascii():
            raise ValueError(
                "strategy='ascii' cannot send non-ASCII/Chinese text (Android `input text` crashes with NPE). "
                "Use strategy='auto' or strategy='clipboard'."
            )
        encoded = text.replace(" ", "%s")
        res = transport.shell(
            serial,
            f"input text {shlex.quote(encoded)}",
            timeout_sec=10.0,
            cancel_token=cancel_token,
        )
        _raise_if_injection_blocked(res, "input_text")
        used = "ascii_input"
    else:
        # Native zero-APK UTF-8/Chinese clipboard write + KEYCODE_PASTE (279)
        prev_clip: str | None = None
        if restore_clipboard and not clear_clipboard_after:
            try:
                prev_clip = get_clipboard_text(transport, serial, cancel_token=cancel_token)
            except TaskCancelledError:
                raise
            except Exception:
                prev_clip = None
        set_clipboard_text(transport, serial, text, cancel_token=cancel_token)
        try:
            keyevent(transport, serial, "paste", cancel_token=cancel_token)
            # Allow target app's async ClipboardManager.getPrimaryClip() to complete before modifying clipboard
            if clear_clipboard_after or restore_clipboard:
                cancellable_sleep(cancel_token, 0.12)
        finally:
            # Always perform cleanup best-effort without cancel_token so cancellation never aborts cleanup or masks errors
            if clear_clipboard_after:
                try:
                    clear_clipboard(transport, serial, cancel_token=None)
                except Exception:
                    pass
            elif restore_clipboard:
                try:
                    if prev_clip is not None:
                        set_clipboard_text(transport, serial, prev_clip, cancel_token=None)
                    else:
                        clear_clipboard(transport, serial, cancel_token=None)
                except Exception:
                    pass
        used = "clipboard_paste"

    if submit:
        keyevent(transport, serial, "enter", cancel_token=cancel_token)

    return InputResult(
        strategy=used,
        char_count=len(text),
        submitted=submit,
        cleared_first=clear_first,
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )
