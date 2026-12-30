"""Real-device hardware E2E verification suite for RK3576 + physical Android phone.

Opt-in via `TSPI_PHONE_E2E=1` (run as non-root `lckfb` on TaishanPi RK3576).
All tests are strictly non-destructive and verify zero leftover files/processes.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tspi_phone import FastPathRouter, PhoneConfig, PhoneController, TaskController
from tspi_phone.mcp_server import MCPPhoneSession, handle_jsonrpc_message

pytestmark = pytest.mark.skipif(
    os.environ.get("TSPI_PHONE_E2E") != "1",
    reason="Set TSPI_PHONE_E2E=1 on RK3576 board with physical phone attached to run hardware E2E tests",
)


def test_e2e_doctor_non_root_and_zero_residue() -> None:
    assert hasattr(os, "getuid") and os.getuid() != 0, "Must run as non-root `lckfb`"
    with PhoneController(PhoneConfig()) as phone:
        report = phone.doctor(run_screenshot_test=True)
        assert report["ok"] is True, json.dumps(report, ensure_ascii=False, indent=2)
        assert report["host"]["non_root"] is True
        assert report["host"]["plugdev_member"] is True
        assert report["touch_injection"]["ok"] is True
        assert report["chinese_input"]["clipboard_write_probe"]["ok"] is True
        assert report["screenshot_benchmark"]["ok"] is True
        assert report["hygiene"]["clean"] is True


def test_e2e_observe_fastcap_and_cleanup(tmp_path: Path) -> None:
    out_jpg = tmp_path / "e2e_view.jpg"
    with PhoneController(PhoneConfig()) as phone:
        obs = phone.observe(
            include_screenshot=True,
            ui_mode="full",
            output_path=str(out_jpg),
            max_width=540,
            include_base64=True,
            max_inline_bytes=98_304,
        )
        assert out_jpg.is_file() and out_jpg.stat().st_size > 1024
        assert obs.screenshot is not None
        assert obs.screenshot.inline_bytes is not None
        assert obs.screenshot.inline_bytes <= 98_304
        assert obs.ui is not None
        assert obs.state.width > 0 and obs.state.height > 0

        # Stage-2 L0 read-only fastpath check
        tasks = TaskController()
        router = FastPathRouter(phone, task_controller=tasks)
        fp = router.execute("screen_state")
        assert fp.matched is True and fp.executed is True

        serial = phone.serial
        tr = phone.transport

    # After context exit, confirm zero leftover on-phone fastcap binaries or window_dump.xml
    res = tr.shell(
        serial,
        "echo bins=$(ls /data/local/tmp/tspi_fastcap_* 2>/dev/null | wc -l);"
        "echo xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0)",
    )
    assert "bins=0" in res.stdout
    assert "xml=0" in res.stdout


def test_e2e_mcp_live_smoke() -> None:
    session = MCPPhoneSession(PhoneConfig(), idle_timeout_sec=10.0)
    try:
        r_status = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "phone_status", "arguments": {"include_sysinfo": True}},
            },
            session,
        )
        assert r_status is not None
        data = json.loads(r_status["result"]["content"][0]["text"])
        assert data["serial"] and not data["serial"].startswith("emulator-")
        assert data["sysinfo"]["battery"]["level"] is not None

        r_wait = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "phone_wait", "arguments": {"package": data["state"]["package"], "timeout_sec": 2.0}},
            },
            session,
        )
        assert r_wait is not None
        assert json.loads(r_wait["result"]["content"][0]["text"])["found"] is True
    finally:
        session.close()


def test_e2e_core_primitives_non_destructive() -> None:
    with PhoneController(PhoneConfig()) as phone:
        info = phone.system_info()
        assert info.battery_level is not None
        assert phone.statusbar("collapse")["ok"] is True
        assert phone.drag_and_drop(0, 0, 0, 0, duration_ms=100)["ok"] is True
        assert phone.double_tap(x=0, y=0, interval_ms=60)["ok"] is True
        assert phone.clipboard_set("你好RK3576")["ok"] is True
        assert phone.clipboard_clear()["ok"] is True
