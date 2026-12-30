"""Unit tests for Android 16 Chinese clipboard Parcel encoding and multi-strategy text input."""

from __future__ import annotations

import struct

import pytest

from tspi_phone.discovery import PhoneCapabilities
from tspi_phone.exceptions import DeviceLockedError, PermissionMonitorError
from tspi_phone.input_engine import (
    build_android16_set_primary_clip_args,
    input_text,
    pack_parcel_string8_i32_args,
    resolve_keycode,
    tap,
)
from tspi_phone.state import ScreenState
from tspi_phone.transport import AdbTransport, ShellResult


def test_pack_parcel_string8_utf8_chinese_and_emoji() -> None:
    text = "你好RK3576🚀"
    raw = text.encode("utf-8")
    args = pack_parcel_string8_i32_args(text)
    assert args[0:2] == ["i32", str(len(raw))]
    words = [int(args[i + 1]) for i in range(2, len(args), 2)]
    reconstructed = b"".join(struct.pack("<i", w) for w in words)
    assert reconstructed[: len(raw)] == raw
    assert reconstructed[len(raw)] == 0  # NUL terminator


def test_canonical_android16_clipboard_parcel_structure() -> None:
    args = build_android16_set_primary_clip_args("测试中文")
    assert args[0] == "1"  # TRANSACTION_setPrimaryClip
    assert "text/plain" in args
    assert "com.android.shell" in args
    assert args[-6:] == ["i32", "-1", "i32", "0", "i32", "0"]


def test_input_text_multi_strategy_cascade_and_lock_guard() -> None:
    commands: list[str] = []

    class FakeTransport(AdbTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            commands.append(shell_cmd)
            if "service call clipboard" in shell_cmd:
                return ShellResult("Result: Parcel(\t00000000    '....')", "", 0, 12.0)
            return ShellResult("", "", 0, 10.0)

    tr = FakeTransport(auto_start_server=False)
    unlocked = ScreenState(wakefulness="awake", screen_on=True, locked=False)
    locked = ScreenState(wakefulness="awake", screen_on=True, locked=True)

    # 1) Locked screen refused cleanly
    with pytest.raises(DeviceLockedError):
        input_text(tr, "3B157Q00CAX00000", "你好", state=locked)

    # 2) Safe ASCII uses direct `input text` (no clipboard side effect)
    r_ascii = input_text(tr, "3B157Q00CAX00000", "hello_123", state=unlocked)
    assert r_ascii.strategy == "ascii_input"
    assert any(c.startswith("input text ") for c in commands)

    # 3) Chinese uses zero-APK Android 16 IClipboard + KEYCODE_PASTE
    commands.clear()
    r_cn = input_text(tr, "3B157Q00CAX00000", "你好，泰山派！", state=unlocked, clear_clipboard_after=True, submit=True)
    assert r_cn.strategy == "clipboard_paste"
    assert any("service call clipboard 1 " in c for c in commands)
    assert any("KEYCODE_PASTE" in c for c in commands)
    assert any("service call clipboard 3 " in c for c in commands)
    assert any("KEYCODE_ENTER" in c for c in commands)

    # 4) When ADBKeyboard is enabled, auto selects adb_keyboard broadcast
    commands.clear()
    caps_kb = PhoneCapabilities(serial="3B157Q00CAX00000", enabled_imes=("com.android.adbkeyboard/.AdbIME",))
    r_kb = input_text(tr, "3B157Q00CAX00000", "你好世界", capabilities=caps_kb, state=unlocked)
    assert r_kb.strategy == "adb_keyboard"
    assert any("ADB_INPUT_B64" in c for c in commands)


def test_permission_monitor_error_detection_and_keycodes() -> None:
    assert resolve_keycode("home") == "KEYCODE_HOME"
    assert resolve_keycode("paste") == "KEYCODE_PASTE"
    assert resolve_keycode(279) == "279"

    class BlockedTransport(AdbTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            return ShellResult(
                "",
                "java.lang.SecurityException: Injecting to another application requires INJECT_EVENTS permission",
                255,
                15.0,
            )

    with pytest.raises(PermissionMonitorError, match="禁止权限监控"):
        tap(BlockedTransport(auto_start_server=False), "3B157Q00CAX00000", 100, 200)
