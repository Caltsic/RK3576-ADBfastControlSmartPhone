"""Unit tests for low-context MCP server protocol, inline byte cap, guard tokens, and CLI."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path

from PIL import Image

from tspi_phone.cli import main as cli_main
from tspi_phone.config import PhoneConfig, ScreenshotConfig
from tspi_phone.controller import PhoneController
from tspi_phone.mcp_server import MCPPhoneSession, TOOL_DEFINITIONS, handle_jsonrpc_message
from tspi_phone.transport import AdbTransport, ShellResult


def _make_fake_png(w: int = 360, h: int = 780) -> bytes:
    im = Image.new("RGB", (w, h), color=(40, 120, 210))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


class _FakeMcpTransport(AdbTransport):
    def __init__(self, *, flag_secure: bool = False) -> None:
        super().__init__(auto_start_server=False)
        self.flag_secure = flag_secure
        self._png = _make_fake_png()

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        return "3B157Q00CAX00000 device usb:1-1.1 model:RMX5090\n"

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
        if "uiautomator" in shell_cmd:
            return (
                "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
                "<hierarchy rotation='0'>"
                "<node text='设置' resource-id='app:id/btn_set' class='android.widget.Button' "
                "bounds='[100,200][400,300]' clickable='true' />"
                "</hierarchy>UI hierchary dumped to: /dev/tty"
            ).encode("utf-8")
        if "screencap -p" in shell_cmd:
            return self._png
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")

    def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
        if "===WM===" in shell_cmd:
            fl = "fl=SECURE HARDWARE_ACCELERATED" if self.flag_secure else "fl=HARDWARE_ACCELERATED"
            return ShellResult(
                f"===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                f"===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{{1 u0 com.android.settings/.Settings}}\n"
                f"===WIN===\n  Window #1 Window{{1 u0 com.android.settings/com.android.settings.Settings}}:\n    {fl}\n    isOnScreen=true\n"
                f"  mCurrentFocus=Window{{1 u0 com.android.settings/com.android.settings.Settings}}\n",
                "",
                0,
                5.0,
            )
        if "ro.product.model" in shell_cmd:
            return ShellResult("model=RMX5090\nsdk=36\nabi=arm64-v8a\n===WM===\nPhysical size: 1264x2780\n===IMES===\n", "", 0, 5.0)
        if "===BAT===" in shell_cmd:
            return ShellResult("===BAT===\nlevel: 95\nUSB powered: true\n===WIFI===\nWi-Fi is enabled\n===BT===\nenabled: true\n===VOL===\nvolume is 40 in range [0..160]\n", "", 0, 5.0)
        if "service call clipboard 4 " in shell_cmd:
            return ShellResult("Result: Parcel(\t00000000 00000000   '........')", "", 0, 5.0)
        if "service call clipboard" in shell_cmd:
            return ShellResult("Result: Parcel(\t00000000    '....')", "", 0, 5.0)
        return ShellResult("Status: ok\n", "", 0, 5.0)


def test_mcp_initialize_observe_and_guard_confirm_roundtrip(tmp_path: Path) -> None:
    tr = _FakeMcpTransport(flag_secure=False)
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=32_768),
    )
    session = MCPPhoneSession(
        cfg,
        idle_timeout_sec=30.0,
        controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g),
    )
    try:
        init = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, session)
        assert init is not None
        assert "instructions" in init["result"]

        tools = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, session)
        assert tools is not None
        assert len(tools["result"]["tools"]) == len(TOOL_DEFINITIONS) == 11

        # Status with include_sysinfo=true returns battery/wifi/bt/volume
        st_sys = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "phone_status", "arguments": {"include_sysinfo": True}},
            },
            session,
        )
        assert st_sys is not None
        st_data = json.loads(st_sys["result"]["content"][0]["text"])
        assert st_data["sysinfo"]["battery"]["level"] == 95
        assert st_data["sysinfo"]["wifi_enabled"] is True

        # New primitives via MCP: double_tap, drag, key_combo, clipboard, open_setting, open_search, wait
        r_dt = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "phone_tap", "arguments": {"x": 0.5, "y": 0.5, "normalized": True, "double_tap": True}},
            },
            session,
        )
        assert json.loads(r_dt["result"]["content"][0]["text"])["action"] == "double_tap"

        # Mutually exclusive double_tap + long_press_ms rejected cleanly
        r_bad_tap = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 23,
                "method": "tools/call",
                "params": {"name": "phone_tap", "arguments": {"x": 10, "y": 10, "double_tap": True, "long_press_ms": 500}},
            },
            session,
        )
        assert r_bad_tap["result"]["isError"] is True

        r_drag = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/call",
                "params": {"name": "phone_swipe", "arguments": {"x1": 0.2, "y1": 0.5, "x2": 0.8, "y2": 0.5, "normalized": True, "drag": True}},
            },
            session,
        )
        assert json.loads(r_drag["result"]["content"][0]["text"])["action"] == "drag_and_drop"

        r_kc = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 25,
                "method": "tools/call",
                "params": {"name": "phone_key", "arguments": {"keys": ["ctrl", "a"]}},
            },
            session,
        )
        assert json.loads(r_kc["result"]["content"][0]["text"])["action"] == "key_combo"

        r_cb = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 26,
                "method": "tools/call",
                "params": {"name": "phone_clipboard", "arguments": {"action": "set", "text": "中文剪贴板"}},
            },
            session,
        )
        assert json.loads(r_cb["result"]["content"][0]["text"])["ok"] is True

        r_set = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 27,
                "method": "tools/call",
                "params": {"name": "phone_app", "arguments": {"action": "open_setting", "setting": "bluetooth"}},
            },
            session,
        )
        assert json.loads(r_set["result"]["content"][0]["text"])["intent_action"] == "android.settings.BLUETOOTH_SETTINGS"

        r_wait = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 28,
                "method": "tools/call",
                "params": {"name": "phone_wait", "arguments": {"package": "com.android.settings", "timeout_sec": 1.0}},
            },
            session,
        )
        assert json.loads(r_wait["result"]["content"][0]["text"])["found"] is True

        # Observe with inline image -> respects max_inline_bytes cap
        obs = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "phone_observe", "arguments": {"return_image": True, "max_inline_bytes": 32_768}},
            },
            session,
        )
        assert obs is not None
        content = obs["result"]["content"]
        assert len(content) == 2
        assert content[1]["type"] == "image"
        raw_img = base64.b64decode(content[1]["data"])
        assert len(raw_img) <= 32_768
        meta = json.loads(content[0]["text"])
        assert meta["ui"]["elements"][0]["ref"] == 1

        # Observe with return_image=false omits image block cleanly
        obs_no_img = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "phone_observe", "arguments": {"return_image": False}},
            },
            session,
        )
        assert obs_no_img is not None
        assert len(obs_no_img["result"]["content"]) == 1

        # Turn on FLAG_SECURE -> phone_tap blocks and returns single-use confirm_token
        tr.flag_secure = True
        blocked = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "phone_tap", "arguments": {"ref": 1}},
            },
            session,
        )
        assert blocked is not None
        assert blocked["result"]["isError"] is True
        bdata = json.loads(blocked["result"]["content"][0]["text"])
        assert bdata["blocked"] is True
        token = bdata["confirm_token"]

        # Retry with confirm_token succeeds
        ok_reply = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "phone_tap", "arguments": {"ref": 1, "confirm_token": token}},
            },
            session,
        )
        assert ok_reply is not None
        assert ok_reply["result"].get("isError") is not True
        assert json.loads(ok_reply["result"]["content"][0]["text"])["ok"] is True

        # Lock-free L0 fastpath stop works cleanly
        stop_reply = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "phone_fastpath", "arguments": {"command": "stop"}},
            },
            session,
        )
        assert stop_reply is not None
        assert json.loads(stop_reply["result"]["content"][0]["text"])["executed"] is True
    finally:
        session.close()


def test_cli_blocks_emulator_serial_with_exit_code_4(capsys) -> None:
    rc = cli_main(["--serial", "emulator-5554", "--json", "state"])
    assert rc == 4
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "emulator_blocked"
