"""Fast single-round-trip screen, window, lock, rotation, and FLAG_SECURE state parser."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .exceptions import AdbTransportError
from .transport import AdbTransport, CancelLike

_REQUIRED_STATE_SECTIONS: tuple[str, ...] = ("WM", "POWER", "POLICY", "DISPLAY", "ACT", "WIN")

_WM_SIZE_RE = re.compile(r"(?:Override|Physical) size:\s*(\d+)x(\d+)")
_WAKE_RE = re.compile(r"mWakefulness=(\w+)")
_ORIENT_RE = re.compile(r"mCurrentOrientation=(\d+)")
_ROTATION_RE = re.compile(r"\brotation=(\d+)")
_FOCUS_WINDOW_RE = re.compile(r"mCurrentFocus=Window\{[0-9a-fA-F]+\s+u\d+\s+([^}\r\n]+)\}")
_FOCUSED_APP_RE = re.compile(r"(?:mFocusedApp|ResumedActivity|topResumedActivity).*?\su\d+\s+([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)")
_WINDOW_HDR_RE = re.compile(r"Window #\d+\s+Window\{[0-9a-fA-F]+\s+u\d+\s+([^}\r\n]+)\}")
_SECURE_FLAG_RE = re.compile(r"\b(?:FLAG_)?SECURE\b")

# Decor/system overlay window names that should not be confused with user app windows
_OVERLAY_WINDOW_PREFIXES = (
    "ScreenDecorOverlay",
    "NavigationBar",
    "StatusBar",
    "ColorSideGesture",
    "OnScreenFingerprint",
    "EdgePanel",
)


@dataclass(frozen=True)
class ScreenState:
    """Compact snapshot of current phone display, lockscreen, foreground app, and security flags."""

    wakefulness: str = "unknown"
    screen_on: bool = False
    locked: bool = False
    package: str = ""
    activity: str = ""
    focused_window: str = ""
    flag_secure: bool = False
    secure_windows: tuple[str, ...] = field(default_factory=tuple)
    width: int = 0
    height: int = 0
    rotation: int = 0
    ime_visible: bool = False
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "wakefulness": self.wakefulness,
            "screen_on": self.screen_on,
            "locked": self.locked,
            "package": self.package,
            "activity": self.activity,
            "focused_window": self.focused_window,
            "flag_secure": self.flag_secure,
            "secure_windows": list(self.secure_windows),
            "width": self.width,
            "height": self.height,
            "rotation": self.rotation,
            "ime_visible": self.ime_visible,
            "elapsed_ms": self.elapsed_ms,
        }


def _extract_package_from_component(component: str) -> str:
    if "/" in component:
        return component.split("/", 1)[0].strip()
    return component.strip()


def _is_overlay_window(name: str) -> bool:
    return any(name.startswith(p) for p in _OVERLAY_WINDOW_PREFIXES)


def parse_screen_state_output(raw_output: str, *, elapsed_ms: float = 0.0) -> ScreenState:
    """Parse batched `wm` + `dumpsys` output into a structured `ScreenState`."""
    sections: dict[str, list[str]] = {
        "WM": [],
        "POWER": [],
        "POLICY": [],
        "DISPLAY": [],
        "ACT": [],
        "WIN": [],
    }
    cur = "WM"
    for line in raw_output.splitlines():
        s = line.strip()
        if s.startswith("===") and s.endswith("==="):
            tag = s.strip("=").strip()
            if tag in sections:
                cur = tag
                continue
        sections[cur].append(line)

    # 1. Screen dimensions (prefer Override size over Physical size)
    width, height = 0, 0
    for line in sections["WM"]:
        m = _WM_SIZE_RE.search(line)
        if m:
            width, height = int(m.group(1)), int(m.group(2))
            if "Override" in line:
                break

    # 2. Wakefulness
    wakefulness = "unknown"
    for line in sections["POWER"]:
        m = _WAKE_RE.search(line)
        if m:
            wakefulness = m.group(1).lower()
            break
    screen_on = wakefulness == "awake"

    # 3. Rotation (0..3 -> 0, 90, 180, 270 degrees)
    rotation = 0
    for line in sections["DISPLAY"]:
        m = _ORIENT_RE.search(line) or _ROTATION_RE.search(line)
        if m:
            val = int(m.group(1))
            rotation = (val * 90) % 360 if val in (0, 1, 2, 3) else val % 360
            break

    # 4. Keyguard / lock state
    locked = False
    for line in sections["POLICY"]:
        s = line.strip()
        if s in ("showing=true", "mIsShowing=true", "isStatusBarKeyguard=true", "mDreamingLockscreen=true"):
            locked = True
        elif "mDreamingLockscreen=true" in s or "mShowingLockscreen=true" in s:
            locked = True

    # 5. Foreground activity & focused window
    focused_window = ""
    activity = ""
    for line in sections["ACT"]:
        m = _FOCUSED_APP_RE.search(line)
        if m:
            activity = m.group(1)
            break

    # Parse window blocks for mCurrentFocus, mFocusedApp, FLAG_SECURE on visible windows, and IME
    cur_win: str | None = None
    cur_flags_secure = False
    cur_has_vis = False
    cur_visible = True
    cur_on_screen = False
    secure_windows: list[str] = []
    ime_visible = False

    def _flush_window() -> None:
        nonlocal ime_visible
        if not cur_win:
            return
        # Window MUST be on-screen AND (if mViewVisibility is reported) VISIBLE (0x0).
        # Prevents off-screen background secure windows (`isOnScreen=false, mViewVisibility=0x0`)
        # from falsely poisoning global FLAG_SECURE.
        active = cur_on_screen and (cur_visible if cur_has_vis else True)
        if active and cur_win == "InputMethod":
            ime_visible = True
        if active and cur_flags_secure and not _is_overlay_window(cur_win):
            secure_windows.append(cur_win)

    for line in sections["WIN"]:
        fm = _FOCUS_WINDOW_RE.search(line)
        if fm:
            focused_window = fm.group(1).strip()
        if not activity:
            am = _FOCUSED_APP_RE.search(line)
            if am:
                activity = am.group(1)
        if "mDreamingLockscreen=true" in line or "mShowingLockscreen=true" in line:
            locked = True

        wm = _WINDOW_HDR_RE.search(line)
        if wm:
            _flush_window()
            cur_win = wm.group(1).strip()
            cur_flags_secure = False
            cur_has_vis = False
            cur_visible = True
            cur_on_screen = False
            continue

        if cur_win is not None:
            s = line.strip()
            if s.startswith("fl=") and _SECURE_FLAG_RE.search(s):
                cur_flags_secure = True
            if "isOnScreen=true" in s:
                cur_on_screen = True
            elif "isOnScreen=false" in s:
                cur_on_screen = False
            if "mViewVisibility=" in s:
                cur_has_vis = True
                cur_visible = "mViewVisibility=0x0" in s
    _flush_window()

    package = _extract_package_from_component(activity)
    if not package and "/" in focused_window:
        package = _extract_package_from_component(focused_window)
        if not activity:
            activity = focused_window

    # Swap dimensions if device is rotated 90/270 and wm size reported portrait physical dims
    eff_w, eff_h = width, height
    if rotation in (90, 270) and width > 0 and height > 0 and width < height:
        eff_w, eff_h = height, width

    # Determine if the currently focused or active app window carries FLAG_SECURE
    flag_secure = False
    if secure_windows:
        if focused_window in secure_windows:
            flag_secure = True
        elif package and any(w.startswith(package + "/") or w == package for w in secure_windows):
            flag_secure = True
        elif not locked:
            flag_secure = True

    return ScreenState(
        wakefulness=wakefulness,
        screen_on=screen_on,
        locked=locked,
        package=package,
        activity=activity,
        focused_window=focused_window,
        flag_secure=flag_secure,
        secure_windows=tuple(secure_windows),
        width=eff_w,
        height=eff_h,
        rotation=rotation,
        ime_visible=ime_visible,
        elapsed_ms=round(elapsed_ms, 2),
    )


def query_screen_state(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> ScreenState:
    """Query display, wakefulness, lockscreen, foreground app, and FLAG_SECURE in ONE round-trip."""
    t0 = time.perf_counter()
    cmd = (
        "echo ===WM===;"
        "wm size 2>/dev/null;"
        "echo ===POWER===;"
        "dumpsys power 2>/dev/null | grep -E 'mWakefulness=' | head -n 2;"
        "echo ===POLICY===;"
        "dumpsys window policy 2>/dev/null | grep -E 'showing=|mIsShowing=|mDreamingLockscreen|mShowingLockscreen' | head -n 8;"
        "echo ===DISPLAY===;"
        "dumpsys display 2>/dev/null | grep -E 'mCurrentOrientation=' | head -n 2;"
        "echo ===ACT===;"
        "dumpsys activity activities 2>/dev/null | grep -E 'topResumedActivity=|mResumedActivity:|ResumedActivity:' | head -n 4;"
        "echo ===WIN===;"
        "dumpsys window displays 2>/dev/null | grep -E 'mCurrentFocus=|mFocusedApp=' | head -n 4;"
        "dumpsys window windows 2>/dev/null | grep -E 'Window #[0-9]+ Window\\{|mCurrentFocus=|mFocusedApp=|^[[:space:]]*fl=|isOnScreen=|mViewVisibility=|mDreamingLockscreen|mShowingLockscreen';"
        "rc=$?; [ $rc -le 1 ] && echo ===END==="
    )
    res = transport.shell(serial, cmd, timeout_sec=10.0, cancel_token=cancel_token)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if not res.ok:
        raise AdbTransportError(
            f"ScreenState query failed (rc={res.exit_code}): {res.combined[:200]}",
            details={"stage": "screen_state", "exit_code": res.exit_code},
        )
    required = _REQUIRED_STATE_SECTIONS + ("END",)
    missing = [tag for tag in required if f"==={tag}===" not in res.stdout]
    if missing:
        raise AdbTransportError(
            f"Incomplete ScreenState output (missing sections: {', '.join(missing)})",
            details={"stage": "screen_state_incomplete", "missing_sections": missing},
        )
    return parse_screen_state_output(res.stdout, elapsed_ms=dt_ms)
