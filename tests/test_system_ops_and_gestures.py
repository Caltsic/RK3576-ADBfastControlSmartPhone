"""Unit tests for gestures, key combos, Android 16 clipboard Parcel decoding, system_ops, and wait_for."""

from __future__ import annotations

import struct

import pytest

from tspi_phone.config import PhoneConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import AdbTransportError, GuardBlockedError, PermissionMonitorError
from tspi_phone.fastpath import FastPathRouter
from tspi_phone.input_engine import (
    double_tap,
    drag_and_drop,
    input_text,
    key_combo,
    parse_get_primary_clip_text,
    parse_service_call_parcel_bytes,
)
from tspi_phone.state import ScreenState
from tspi_phone.system_ops import (
    parse_system_info_output,
    resolve_setting_action,
    validate_url_uri,
)
from tspi_phone.transport import AdbTransport, ShellResult


def _build_parcel_hex_dump(raw: bytes) -> str:
    """Render raw little-endian bytes into realistic Android `service call` hex+ASCII dump format."""
    while len(raw) % 4 != 0:
        raw += b"\x00"
    words = [struct.unpack_from("<I", raw, i)[0] for i in range(0, len(raw), 4)]
    lines = ["Result: Parcel(\t"]
    for off in range(0, len(words), 4):
        chunk = words[off : off + 4]
        hex_part = " ".join(f"{w:08x}" for w in chunk)
        raw_chunk = raw[off * 4 : (off + len(chunk)) * 4]
        ascii_part = "".join(chr(b) if 32 <= b < 127 and chr(b) != "'" else "." for b in raw_chunk)
        lines.append(f"0x{off * 4:08x}: {hex_part:<35s} '{ascii_part}'")
    lines[-1] += ")"
    return "\n".join(lines)


def _pack_s8_bytes(s: str) -> bytes:
    raw = s.encode("utf-8")
    pad = raw + b"\x00"
    while len(pad) % 4 != 0:
        pad += b"\x00"
    return struct.pack("<i", len(raw)) + pad


def _pack_s16_bytes(s: str) -> bytes:
    raw = s.encode("utf-16-le")
    pad = raw + b"\x00\x00"
    while len(pad) % 4 != 0:
        pad += b"\x00"
    return struct.pack("<i", len(s)) + pad


def _build_clip_reply(text: str, label: str = "tspi", *, spannable: bool = False) -> str:
    buf = bytearray()
    buf += struct.pack("<ii", 0, 1)  # exc_code=0, ClipData present=1
    # ClipDescription
    buf += struct.pack("<i", 1) + _pack_s8_bytes(label)  # mLabel
    buf += struct.pack("<i", 1) + _pack_s16_bytes("text/plain")  # mMimeTypes
    buf += struct.pack("<i", -1)  # mExtras = null
    buf += struct.pack("<q", 0)  # mTimeStamp
    buf += struct.pack("<ii", 0, 1)  # mIsStyledText, mClassificationStatus
    buf += struct.pack("<i", 0)  # mEntityConfidence = empty bundle
    # ClipData
    buf += struct.pack("<ii", 0, 1)  # mIcon=0, N=1 item
    if spannable:
        # kind=0 (Spannable) + UTF-8 text + trailing style span (span_kind=2, start=0, end=4, flags=0, end_marker=0)
        buf += struct.pack("<i", 0) + _pack_s8_bytes(text) + struct.pack("<iiiii", 2, 0, 4, 0, 0)
    else:
        buf += struct.pack("<i", 1) + _pack_s8_bytes(text)  # Item[0].mText
    buf += struct.pack("<i", -1)  # mHtmlText = null
    return _build_parcel_hex_dump(bytes(buf))


def test_parse_android16_get_primary_clip_utf8_and_empty() -> None:
    text = "你好，剪贴板测试 RK3576 🚀"
    dump = _build_clip_reply(text)
    assert parse_get_primary_clip_text(dump) == text

    # Regression: realistic ASCII preview containing Error:/Exception or fake hex `0x0: deadbeef` must NOT break parser
    for tricky in (
        "ValueError: invalid NullPointerException",
        "0x0: deadbeef   0x10: cafebabe   ",
    ):
        tricky_dump = _build_clip_reply(tricky)
        assert parse_get_primary_clip_text(tricky_dump) == tricky

    # Regression: Spannable styled text (kind=0 with trailing spans from Chrome/WeChat) preserves text
    styled = "https://example.com 微信复制链接"
    assert parse_get_primary_clip_text(_build_clip_reply(styled, spannable=True)) == styled

    # Locked / empty clipboard reply
    empty = "Result: Parcel(\t00000000 00000000   '........')"
    assert len(parse_service_call_parcel_bytes(empty)) == 8
    assert parse_get_primary_clip_text(empty) is None

    with pytest.raises(AdbTransportError):
        parse_get_primary_clip_text("Result: Parcel(Error: 0xffffffffffffffb6 \"Not a data message\")")


def test_double_tap_drag_and_key_combo_commands_and_validation() -> None:
    cmds: list[str] = []

    class FakeTr(AdbTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            cmds.append(shell_cmd)
            return ShellResult("", "", 0, 8.0)

    tr = FakeTr(auto_start_server=False)
    double_tap(tr, "3B157Q00CAX00000", 100, 200, interval_ms=90)
    assert cmds[-1] == "input tap 100 200 && sleep 0.090 && input tap 100 200"

    drag_and_drop(tr, "3B157Q00CAX00000", 100, 200, 500, 800, duration_ms=700)
    assert cmds[-1] == "input draganddrop 100 200 500 800 700"

    key_combo(tr, "3B157Q00CAX00000", ["ctrl", "a"], hold_ms=120)
    assert cmds[-1] == "input keycombination -t 120 KEYCODE_CTRL_LEFT KEYCODE_A"

    with pytest.raises(ValueError):
        key_combo(tr, "3B157Q00CAX00000", ["home"])
    with pytest.raises(ValueError):
        key_combo(tr, "3B157Q00CAX00000", ["ctrl", 0])
    with pytest.raises(ValueError):
        key_combo(tr, "3B157Q00CAX00000", "ca")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        key_combo(tr, "3B157Q00CAX00000", ["ctrl", True])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        drag_and_drop(tr, "3B157Q00CAX00000", -1, 0, 10, 10)
    with pytest.raises(ValueError):
        double_tap(tr, "3B157Q00CAX00000", 10, 10, interval_ms=-5)
    with pytest.raises(ValueError):
        drag_and_drop(tr, "3B157Q00CAX00000", 10, 10, 20, 20, duration_ms=-10)

    class BlockedTr(AdbTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            return ShellResult("", "SecurityException: INJECT_EVENTS", 255, 5.0)

    with pytest.raises(PermissionMonitorError):
        drag_and_drop(BlockedTr(auto_start_server=False), "3B157Q00CAX00000", 10, 10, 50, 50)


def test_input_text_restore_clipboard_and_cancellation() -> None:
    from tspi_phone.exceptions import TaskCancelledError
    from tspi_phone.tasks import CancellationToken

    cmds: list[str] = []
    prev_reply = _build_clip_reply("原始剪贴板内容")

    class ClipTr(AdbTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            cancel_tok = kwargs.get("cancel_token")
            if cancel_tok is not None:
                cancel_tok.check()
            cmds.append(shell_cmd)
            if "service call clipboard 4 " in shell_cmd:
                return ShellResult(prev_reply, "", 0, 10.0)
            if "service call clipboard" in shell_cmd:
                return ShellResult("Result: Parcel(\t00000000    '....')", "", 0, 10.0)
            return ShellResult("", "", 0, 5.0)

    tr = ClipTr(auto_start_server=False)
    unlocked = ScreenState(wakefulness="awake", screen_on=True, locked=False)
    res = input_text(tr, "3B157Q00CAX00000", "新输入中文", state=unlocked, restore_clipboard=True)
    assert res.strategy == "clipboard_paste"
    # Order: read prev (code 4) -> set new (code 1) -> KEYCODE_PASTE -> restore prev (code 1)
    set_calls = [i for i, c in enumerate(cmds) if "service call clipboard 1 " in c]
    get_idx = next(i for i, c in enumerate(cmds) if "service call clipboard 4 " in c)
    paste_idx = next(i for i, c in enumerate(cmds) if "KEYCODE_PASTE" in c)
    assert len(set_calls) == 2
    assert get_idx < set_calls[0] < paste_idx < set_calls[1]

    # Regression: cancelled token before get_clipboard_text MUST propagate TaskCancelledError (never swallowed)
    tok_pre = CancellationToken()
    tok_pre.cancel("barge_in")
    with pytest.raises(TaskCancelledError):
        input_text(tr, "3B157Q00CAX00000", "新输入中文", state=unlocked, restore_clipboard=True, cancel_token=tok_pre)

    # Regression: cancellation during paste still runs best-effort clipboard restore with cancel_token=None
    cmds.clear()
    tok_mid = CancellationToken()

    class MidCancelTr(ClipTr):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            if "KEYCODE_PASTE" in shell_cmd:
                tok_mid.cancel("mid_paste_cancel")
                tok_mid.check()
            return super().shell(serial, shell_cmd, **kwargs)

    with pytest.raises(TaskCancelledError):
        input_text(MidCancelTr(auto_start_server=False), "3B157Q00CAX00000", "新输入中文", state=unlocked, restore_clipboard=True, cancel_token=tok_mid)
    # Two clipboard set calls: set new + finally best-effort restore even after cancellation!
    assert sum(1 for c in cmds if "service call clipboard 1 " in c) == 2


def test_system_ops_parsers_and_validators() -> None:
    assert resolve_setting_action("bluetooth") == "android.settings.BLUETOOTH_SETTINGS"
    assert resolve_setting_action("蓝牙") == "android.settings.BLUETOOTH_SETTINGS"
    assert resolve_setting_action("android.settings.WIFI_SETTINGS") == "android.settings.WIFI_SETTINGS"
    with pytest.raises(ValueError):
        resolve_setting_action("unknown_setting_xyz")
    # Regression: arbitrary android.intent.action.* (like FACTORY_RESET / CALL / UNINSTALL) rejected
    for dangerous_intent in (
        "android.intent.action.FACTORY_RESET",
        "android.intent.action.UNINSTALL_PACKAGE",
        "android.intent.action.CALL",
    ):
        with pytest.raises(ValueError):
            resolve_setting_action(dangerous_intent)

    assert validate_url_uri("https://example.com/a?b=1") == "https://example.com/a?b=1"
    with pytest.raises(ValueError):
        validate_url_uri("example.com")
    with pytest.raises(ValueError):
        validate_url_uri("https://example.com/\nmalicious")

    sample = """===BAT===
  AC powered: false
  USB powered: true
  Wireless powered: false
  status: 4
  level: 95
  scale: 100
  temperature: 213
===WIFI===
Wi-Fi is disabled
===BT===
  enabled: true
  state: ON
===VOL===
[V] volume is 0 in range [0..160]
"""
    info = parse_system_info_output(sample, elapsed_ms=42.5)
    assert info.battery_level == 95
    assert info.power_source == "usb"
    assert info.battery_status == "not_charging"
    assert info.temperature_c == 21.3
    assert info.wifi_enabled is False
    assert info.bluetooth_enabled is True
    assert info.media_volume == 0 and info.media_volume_max == 160


def test_controller_normalized_gestures_system_ops_and_fast_package_wait() -> None:
    class MockTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)
            self.cmds: list[str] = []
            self.flag_secure = False
            self.pkg = "com.android.launcher"
            self.uiauto_calls = 0

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1 model:RMX5090\n"

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            self.uiauto_calls += 1
            return b"<hierarchy></hierarchy>"

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            self.cmds.append(shell_cmd)
            if "===WM===" in shell_cmd:
                fl = "fl=SECURE" if self.flag_secure else "fl=HARDWARE_ACCELERATED"
                return ShellResult(
                    f"===WM===\nPhysical size: 1000x2000\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    f"===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{{1 u0 {self.pkg}/.Main}}\n"
                    f"===WIN===\n  Window #1 Window{{1 u0 {self.pkg}/{self.pkg}.Main}}:\n    {fl}\n    isOnScreen=true\n"
                    f"  mCurrentFocus=Window{{1 u0 {self.pkg}/{self.pkg}.Main}}\n===END===\n",
                    "",
                    0,
                    5.0,
                )
            if "===BAT===" in shell_cmd:
                return ShellResult("===BAT===\nlevel: 88\n===WIFI===\nWi-Fi is enabled\n===BT===\nenabled: true\n===VOL===\nvolume is 50 in range [0..160]\n", "", 0, 5.0)
            return ShellResult("Status: ok\n", "", 0, 5.0)

    tr = MockTr()
    with PhoneController(PhoneConfig(serial="3B157Q00CAX00000"), transport=tr) as phone:
        # Normalized coords clamp safely to [0, w-1] x [0, h-1]
        r_dt = phone.double_tap(x=1.0, y=0.5, normalized=True)
        assert r_dt["x"] == 999 and r_dt["y"] == 1000
        assert any("input tap 999 1000 && sleep 0.080 && input tap 999 1000" == c for c in tr.cmds)

        r_drag = phone.drag_and_drop(0.1, 0.2, 0.9, 0.8, normalized=True, duration_ms=500)
        assert r_drag["from"] == [100, 400] and r_drag["to"] == [899, 1599]
        assert any("input draganddrop 100 400 899 1599 500" == c for c in tr.cmds)

        with pytest.raises(ValueError):
            phone.tap(x=float("nan"), y=0.5, normalized=True)
        with pytest.raises(ValueError):
            phone.tap(x=True, y=False, normalized=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            phone.swipe(x1=1.2, y1=0.5, x2=0.5, y2=0.5, normalized=True)
        with pytest.raises(ValueError):
            phone.key_combo("ca")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            phone.clipboard_set(None)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            phone.statusbar("invalid_panel")

        # Regression: clamped interval_ms / duration_ms returned accurately; negative rejected
        assert phone.double_tap(x=10, y=10, interval_ms=5)["interval_ms"] == 20
        assert phone.drag_and_drop(10, 10, 20, 20, duration_ms=10)["duration_ms"] == 100
        with pytest.raises(ValueError):
            phone.tap(x=10, y=10, long_press_ms=-1)

        # Regression: app_details validates package BEFORE guard and binds confirm_token to exact package
        with pytest.raises(ValueError):
            phone.open_setting("app_details", package=None)
        with pytest.raises(GuardBlockedError) as g_app:
            phone.open_setting("app_details", package="com.example.benign")
        tok_benign = g_app.value.confirmation["confirm_token"]
        # Token for benign package MUST NOT replay for Alipay!
        with pytest.raises(GuardBlockedError):
            phone.open_setting("app_details", package="com.eg.android.AlipayGphone", confirm_token=tok_benign)
        assert phone.open_setting("app_details", package="com.example.benign", confirm_token=tok_benign)["ok"] is True

        # Regression: wait_for rejects empty/whitespace strings, bool/inf/out-of-range timeouts
        for bad_kwargs in (
            {"package": ""},
            {"package": "   "},
            {"text": ""},
            {"desc": "   "},
            {"res_id": ""},
            {"package": "com.android.settings", "timeout_sec": float("inf")},
            {"package": "com.android.settings", "timeout_sec": 9999},
            {"package": "com.android.settings", "timeout_sec": True},
            {"package": "com.android.settings", "poll_interval_sec": 0},
        ):
            with pytest.raises(ValueError):
                phone.wait_for(**bad_kwargs)  # type: ignore[arg-type]

        # wait_for(package=...) uses fast state polling and NEVER invokes uiautomator
        before_wait = tr.uiauto_calls
        tr.pkg = "com.android.settings"
        w = phone.wait_for(package="com.android.settings", timeout_sec=1.0)
        assert w["found"] is True
        assert tr.uiauto_calls == before_wait

        # New L0 fastpath routes: setting:bluetooth, 全局搜索, 收起通知栏
        router = FastPathRouter(phone)
        assert router.execute("setting:bluetooth").executed is True
        assert router.execute("全局搜索").executed is True
        assert router.execute("收起通知栏").executed is True

        # On FLAG_SECURE, statusbar collapse stays unblocked while clipboard_get & open_search block
        tr.flag_secure = True
        assert phone.statusbar("collapse")["ok"] is True
        with pytest.raises(GuardBlockedError):
            phone.clipboard_get()
        with pytest.raises(GuardBlockedError):
            phone.open_global_search()
