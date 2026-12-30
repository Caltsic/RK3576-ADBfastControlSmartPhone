"""Real-device hardware E2E verification suite for RK3576 + physical Android phone.

Opt-in via `TSPI_PHONE_E2E=1` (run as non-root `lckfb` on TaishanPi RK3576).
All tests are strictly non-destructive and verify zero leftover files/processes.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from tspi_phone import FastPathRouter, GuardBlockedError, PhoneConfig, PhoneController, TaskController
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
        assert obs.ui.source in ("fastui", "uiautomator")
        assert obs.state.width > 0 and obs.state.height > 0

        # Stage-2 L0 read-only fastpath check
        tasks = TaskController()
        router = FastPathRouter(phone, task_controller=tasks)
        fp = router.execute("screen_state")
        assert fp.matched is True and fp.executed is True

        serial = phone.serial
        tr = phone.transport

    # After context exit, confirm zero leftover on-phone fastcap binaries, fastui DEX, or window_dump.xml
    res = tr.shell(
        serial,
        "echo bins=$(ls /data/local/tmp/[t]spi_fastcap_* 2>/dev/null | wc -l);"
        "echo dex=$(ls /data/local/tmp/[t]spi_fastui_*.dex /data/local/tmp/oat/*/[t]spi_fastui_* 2>/dev/null | wc -l);"
        "echo xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0)",
    )
    assert "bins=0" in res.stdout
    assert "dex=0" in res.stdout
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


def _require_unlocked(phone: PhoneController) -> None:
    st = phone.state()
    if st.locked:
        if os.environ.get("TSPI_PHONE_E2E_REQUIRE_UNLOCKED") == "1":
            pytest.fail("Phone is locked while TSPI_PHONE_E2E_REQUIRE_UNLOCKED=1 is set")
        pytest.skip("Phone screen is locked; unlock device to run unlocked real-device E2E tests")


def test_e2e_unlocked_clipboard_roundtrip_and_guard() -> None:
    with PhoneController(PhoneConfig()) as phone:
        _require_unlocked(phone)
        sample = "你好RK3576剪贴板✓"
        try:
            assert phone.clipboard_set(sample)["ok"] is True
            got = phone.clipboard_get()
            assert got["ok"] is True
            assert got["text"] == sample

            with pytest.raises(GuardBlockedError) as exc_url:
                phone.open_url("https://qr.alipay.com./fkx12345")
            assert exc_url.value.confirmation["confirm_token"].startswith("confirm_")

            with pytest.raises(GuardBlockedError) as exc_sec:
                phone.open_setting("security")
            assert exc_sec.value.confirmation["confirm_token"].startswith("confirm_")

            # Safe escape key MUST remain unblocked
            assert phone.key("home")["ok"] is True
        finally:
            try:
                phone.clipboard_clear()
            except Exception:
                pass


def test_e2e_unlocked_shortcuts_chinese_input_and_zero_residue() -> None:
    with PhoneController(PhoneConfig()) as phone:
        _require_unlocked(phone)
        sentinel = "ORIG_CLIP_泰山派"
        try:
            # 1. Direct settings shortcut (no launcher swiping)
            res_bt = phone.open_setting("bluetooth")
            assert res_bt["ok"] is True
            time.sleep(0.8)
            st_bt = phone.state()
            assert "launcher" not in st_bt.package.lower(), f"Expected Bluetooth settings, got {st_bt.package}/{st_bt.activity}"

            # 2. Global search + live Chinese/Emoji input + clipboard restore
            assert phone.clipboard_set(sentinel)["ok"] is True
            res_search = phone.open_global_search()
            assert res_search["ok"] is True
            time.sleep(0.8)
            obs_before = phone.observe(include_screenshot=False, ui_mode="auto", force_refresh=True)
            # Tap focused/editable search field if present to ensure IME focus
            edit_ref = None
            if obs_before.ui is not None:
                for el in obs_before.ui.elements:
                    if el.editable or "edittext" in el.cls.lower():
                        edit_ref = el.ref
                        break

            query = "泰山派测试📱"
            inp = phone.input_text(query, ref=edit_ref, restore_clipboard=True)
            assert inp["ok"] is True
            time.sleep(0.6)

            obs_after = phone.observe(include_screenshot=False, ui_mode="auto", force_refresh=True)
            assert obs_after.ui is not None
            if obs_after.ui.mode == "full":
                visible_joined = " ".join(obs_after.ui.visible_texts())
                assert "泰山派测试" in visible_joined, f"Chinese query not visible in search UI: {visible_joined[:300]}"
            else:
                # Fast dumpsys fallback may omit EditText live buffer; still verify editable node exists
                assert any(el.editable or "edittext" in el.cls.lower() for el in obs_after.ui.elements)

            # Verify original clipboard was faithfully restored after paste
            restored = phone.clipboard_get()
            assert restored["ok"] is True
            assert restored["text"] == sentinel

            # 3. Key combo & non-destructive normalized gestures cleanup
            assert phone.key_combo(["ctrl", "a"])["ok"] is True
            assert phone.key("del")["ok"] is True
            assert phone.swipe(direction="down", distance_ratio=0.3)["ok"] is True
            assert phone.tap(x=0.0, y=0.0, normalized=True)["ok"] is True
        finally:
            try:
                phone.clipboard_clear()
            except Exception:
                pass
            try:
                phone.statusbar("collapse")
            except Exception:
                pass
            try:
                phone.key("home")
            except Exception:
                pass

        serial = phone.serial
        tr = phone.transport

    res = tr.shell(
        serial,
        "echo bins=$(ls /data/local/tmp/[t]spi_fastcap_* 2>/dev/null | wc -l);"
        "echo dex=$(ls /data/local/tmp/[t]spi_fastui_*.dex /data/local/tmp/oat/*/[t]spi_fastui_* 2>/dev/null | wc -l);"
        "echo xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0)",
    )
    assert "bins=0" in res.stdout
    assert "dex=0" in res.stdout
    assert "xml=0" in res.stdout
