"""Comprehensive PR #6 tests: V1-V6 security/reliability fixes, Act-and-Diff, micro-plans, loops, ROI, sensors, and T8-T14."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import queue
import struct
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

from tspi_phone.config import GuardConfig, PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import (
    AdbTransportError,
    GuardBlockedError,
    StaleElementError,
    TaskCancelledError,
)
from tspi_phone.fastui_dex import FastUiSession
from tspi_phone.guard import ActionGuard
from tspi_phone.mcp_server import MCPPhoneSession, handle_jsonrpc_message, run_mcp_stdio
from tspi_phone.state import parse_screen_state_output, query_screen_state
from tspi_phone.system_ops import (
    build_safe_deeplink,
    list_app_functions,
    list_safe_deeplinks,
    parse_app_functions_output,
    parse_ime_state_output,
)
from tspi_phone.tasks import CancellationToken
from tspi_phone.transport import AdbTransport, ShellResult
from tspi_phone.ui_tree import compute_ui_diff, dump_ui_tree


def _make_state_output(
    *,
    pkg: str = "com.example.shop",
    act: str = ".MainActivity",
    win: str | None = None,
    flag_secure: bool = False,
    ime_visible: bool = False,
    extra_win_block: str = "",
) -> str:
    wname = win or f"{pkg}/{pkg}{act}"
    fl = "fl=SECURE HARDWARE_ACCELERATED" if flag_secure else "fl=HARDWARE_ACCELERATED"
    ime = "mInputShown=true" if ime_visible else "mInputShown=false"
    return (
        "===WM===\nPhysical size: 1264x2780\n"
        "===POWER===\nmWakefulness=Awake\n"
        "===POLICY===\nshowing=false\n"
        "===DISPLAY===\nmCurrentOrientation=0\n"
        f"===ACT===\nResumedActivity: ActivityRecord{{1 u0 {pkg}/{act}}}\n"
        "===WIN===\n"
        f"{extra_win_block}"
        f"  Window #1 Window{{1 u0 {wname}}}:\n"
        f"    {fl}\n"
        "    mViewVisibility=0x0\n"
        "    isOnScreen=true\n"
        f"  mCurrentFocus=Window{{1 u0 {wname}}}\n"
        f"  {ime}\n"
    )


def _make_png(w: int = 1200, h: int = 2400) -> bytes:
    im = Image.new("RGB", (w, h), color=(30, 90, 180))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


class _ScriptedTransport(AdbTransport):
    """Flexible scripted transport for deterministic V1-V6 and PR #6 primitive tests."""

    def __init__(self, xml_pages: list[str] | None = None) -> None:
        super().__init__(auto_start_server=False)
        self.pkg = "com.example.shop"
        self.act = ".MainActivity"
        self.flag_secure = False
        self.ime_visible = False
        self.xml_pages = list(xml_pages or ["<hierarchy rotation='0'></hierarchy>"])
        self.page_idx = 0
        self.shell_cmds: list[str] = []
        self.uiauto_calls = 0
        self.png_bytes: bytes | None = None
        self.on_tap_hook: Any = None
        self.on_swipe_hook: Any = None
        self.ime_dump = (
            "mInputShown=true\n"
            "mCurFocusedWindow=Window{1 u0 com.example.shop/com.example.shop.SearchActivity}\n"
            "mServedView=android.widget.EditText{123}\n"
            "inputType=0x1 imeOptions=0x2000003\n"
            "mShownFrame=[0,1900][1264,2780]\n"
        )
        self.app_funcs_out = (
            "packageName=com.android.notes\n"
            "  com.android.notes.NotesFunctions#createNote\n"
            "  com.android.notes.NotesFunctions#searchNotes\n"
        )

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        return "3B157Q00CAX00000 device usb:1-1 model:RMX5090\n"

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
        if "uiautomator" in shell_cmd:
            self.uiauto_calls += 1
            idx = min(self.page_idx, len(self.xml_pages) - 1)
            return f"<?xml version='1.0' encoding='UTF-8' ?>{self.xml_pages[idx]}".encode("utf-8")
        if "screencap -p" in shell_cmd:
            if self.png_bytes is None:
                self.png_bytes = _make_png(1200, 2400)
            return self.png_bytes
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")

    def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
        self.shell_cmds.append(shell_cmd)
        if "===WM===" in shell_cmd:
            return ShellResult(
                _make_state_output(
                    pkg=self.pkg,
                    act=self.act,
                    flag_secure=self.flag_secure,
                    ime_visible=self.ime_visible,
                ),
                "",
                0,
                3.0,
            )
        if "ro.product.model" in shell_cmd:
            return ShellResult("model=RMX5090\nsdk=36\nabi=arm64-v8a\n===WM===\nPhysical size: 1264x2780\n===IMES===\n", "", 0, 3.0)
        if "dumpsys input_method" in shell_cmd:
            return ShellResult(self.ime_dump, "", 0, 3.0)
        if "cmd app_function list-app-functions" in shell_cmd:
            return ShellResult(self.app_funcs_out, "", 0, 3.0)
        if "service call clipboard 4 " in shell_cmd:
            return ShellResult("Result: Parcel(\t00000000 00000000   '........')", "", 0, 3.0)
        if "service call clipboard" in shell_cmd:
            return ShellResult("Result: Parcel(\t00000000    '....')", "", 0, 3.0)
        if shell_cmd.startswith("input tap") and self.on_tap_hook is not None:
            self.on_tap_hook(self, shell_cmd)
        if shell_cmd.startswith("input swipe") and self.on_swipe_hook is not None:
            self.on_swipe_hook(self, shell_cmd)
        return ShellResult("Status: ok\n", "", 0, 3.0)


def _make_ctrl(tr: _ScriptedTransport, tmp_path: Path, *, max_nodes: int = 60, guard_max_age: float = 3.0) -> PhoneController:
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=65_536),
        ui=UiBudgetConfig(use_fastui=False, max_nodes=max_nodes),
        guard=GuardConfig(guard_ui_max_age_sec=guard_max_age),
    )
    return PhoneController(cfg, transport=tr)


# ---------------------------------------------------------------------------
# V1: Stale / invalidated UI cache auto-refresh before ActionGuard
# ---------------------------------------------------------------------------


def test_v1_post_mutation_invalidated_cache_auto_refreshes_and_blocks_payment(tmp_path: Path) -> None:
    normal_xml = (
        "<hierarchy rotation='0'>"
        "<node text='去结算' class='android.widget.Button' bounds='[100,200][500,320]' clickable='true' />"
        "</hierarchy>"
    )
    pay_xml = (
        "<hierarchy rotation='0'>"
        "<node text='收货地址：上海市' class='android.widget.TextView' bounds='[40,200][900,320]' clickable='true' />"
        "<node text='立即支付 ¥199' class='android.widget.Button' bounds='[100,2400][1100,2600]' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([normal_xml, pay_xml])
    tr.on_tap_hook = lambda t, _cmd: setattr(t, "page_idx", 1)

    with _make_ctrl(tr, tmp_path) as phone:
        # Tap #1 ("去结算") invalidates _ui_cache and transitions phone to checkout page
        phone.observe(include_screenshot=False)
        res = phone.tap(ref=1)
        assert res["ok"] is True
        assert phone._ui_cache is None

        # Blind coordinate tap on the payment button (with invalidated cache!) MUST auto-refresh and block!
        with pytest.raises(GuardBlockedError) as exc_info:
            phone.tap(x=500, y=2500)
        assert exc_info.value.confirmation["blocked"] is True
        assert any("立即支付" in r for r in exc_info.value.confirmation["reasons"])


def test_v1_ref_retry_after_stale_confirm_delay_preserves_cache_epoch(tmp_path: Path) -> None:
    pay_xml = (
        "<hierarchy rotation='0'>"
        "<node text='立即支付' class='android.widget.Button' bounds='[100,2400][1100,2600]' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([pay_xml])
    with _make_ctrl(tr, tmp_path, guard_max_age=0.05) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None
        ep0 = obs.ui.ui_epoch
        with pytest.raises(GuardBlockedError) as g:
            phone.tap(ref=1, expected_epoch=ep0)
        tok = g.value.confirmation["confirm_token"]
        # Wait past guard_ui_max_age_sec (simulating human taking 20s to confirm)
        time.sleep(0.08)
        # Retry with confirm_token must refresh guard transiently WITHOUT clobbering ref #1 / ep0
        res = phone.tap(ref=1, expected_epoch=ep0, confirm_token=tok)
        assert res["ok"] is True


# ---------------------------------------------------------------------------
# V2: Pre-prune full-tree scan + Two-Tier Action-Scoped ActionGuard
# ---------------------------------------------------------------------------


def test_v2_pre_prune_scan_and_two_tier_action_scoped_guard(tmp_path: Path) -> None:
    # 20 benign items + 1 bottom commit button; max_nodes=4 forces truncation of later nodes
    benign_nodes = "".join(
        f"<node text='商品条目{i}' class='android.widget.TextView' bounds='[40,{200 + i * 80}][900,{260 + i * 80}]' clickable='true' />"
        for i in range(1, 18)
    )
    xml = (
        "<hierarchy rotation='0'>"
        "<node text='收货地址' class='android.widget.Button' bounds='[40,80][400,160]' clickable='true' />"
        "<node text='订单备注' class='android.widget.EditText' bounds='[420,80][900,160]' clickable='true' focusable='true' />"
        "<node text='确定' class='android.widget.Button' bounds='[920,80][1200,160]' clickable='true' />"
        f"{benign_nodes}"
        "<node text='立即支付' class='android.widget.Button' bounds='[100,2500][1100,2660]' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([xml])
    # Tiny max_nodes=4 proves pre-prune scan catches '立即支付' even if truncated
    with _make_ctrl(tr, tmp_path, max_nodes=4) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None
        assert "立即支付" in obs.ui.raw_commit_hits

        # Tier-B allows safe scroll & resolved benign tap & non-submit input on checkout page (no deadlock!)
        assert phone.swipe(direction="down")["ok"] is True
        obs2 = phone.observe(include_screenshot=False)
        assert obs2.ui is not None
        addr = obs2.ui.find_matches(text="收货地址")[0]
        assert phone.tap(ref=addr.ref)["ok"] is True
        assert phone.input_text("不要香菜", submit=False)["ok"] is True

        # Tier-B blocks commit button, generic "确定", blind coordinate tap, Enter, and input(submit=True)
        obs3 = phone.observe(include_screenshot=False)
        assert obs3.ui is not None
        ok_btn = obs3.ui.find_matches(text="确定")
        if ok_btn:
            with pytest.raises(GuardBlockedError):
                phone.tap(ref=ok_btn[0].ref)
        with pytest.raises(GuardBlockedError):
            phone.tap(x=5, y=5)  # blind coord where element_at is None
        with pytest.raises(GuardBlockedError):
            phone.key("enter")
        with pytest.raises(GuardBlockedError):
            phone.input_text("ok", submit=True)


def test_v2_tier_a_critical_modal_and_truncated_password_lock_entire_screen(tmp_path: Path) -> None:
    benign = "".join(
        f"<node text='行{i}' class='android.widget.Button' bounds='[40,{100 + i * 70}][900,{150 + i * 70}]' clickable='true' />"
        for i in range(12)
    )
    modal_xml = (
        "<hierarchy rotation='0'>"
        f"{benign}"
        "<node text='请输入支付密码' class='android.widget.EditText' password='true' bounds='[100,1500][900,1620]' focusable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([modal_xml])
    with _make_ctrl(tr, tmp_path, max_nodes=3) as phone:
        # Tier-A full-screen lock blocks even swipe, while escape key 'back' remains allowed
        with pytest.raises(GuardBlockedError):
            phone.swipe(direction="down")
        assert phone.key("back")["ok"] is True


# ---------------------------------------------------------------------------
# V3: Alipay & PermissionController packages in SENSITIVE_PACKAGES
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pkg",
    [
        "com.eg.android.AlipayGphone",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.oplus.permissioncontroller",
    ],
)
def test_v3_alipay_and_permission_controllers_blocked_in_foreground(tmp_path: Path, pkg: str) -> None:
    tr = _ScriptedTransport()
    tr.pkg = pkg
    with _make_ctrl(tr, tmp_path) as phone:
        with pytest.raises(GuardBlockedError) as g:
            phone.swipe(direction="down")
        assert pkg in "; ".join(g.value.confirmation["reasons"])


# ---------------------------------------------------------------------------
# V4: shell,v2 premature EOF + fail-closed ScreenState + off-screen FLAG_SECURE
# ---------------------------------------------------------------------------


def test_v4_shell_v2_premature_eof_raises_and_cancel_still_wins() -> None:
    class _FakeSock:
        def __init__(self, data: bytes) -> None:
            self._buf = bytearray(data)

        def recv(self, n: int) -> bytes:
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out

        def close(self) -> None:
            pass

        def settimeout(self, _t: float) -> None:
            pass

    payload = b"partial stdout without exit packet"
    frame = struct.pack("<BI", 1, len(payload)) + payload  # ID_STDOUT only, then EOF!

    tr = AdbTransport(auto_start_server=False)
    tr._open_service = lambda service, **kw: (_FakeSock(frame), None)  # type: ignore[method-assign]
    with pytest.raises(AdbTransportError, match="ID_EXIT"):
        tr.shell("3B157Q00CAX00000", "echo hi")

    # When cancelled before EOF, TaskCancelledError still takes precedence
    tok = CancellationToken(name="abort")
    tok.cancel("barge_in")
    tr._open_service = lambda service, **kw: (_FakeSock(b""), None)  # type: ignore[method-assign]
    with pytest.raises(TaskCancelledError):
        tr.shell("3B157Q00CAX00000", "echo hi", cancel_token=tok)


def test_v4_screen_state_fails_closed_and_ignores_offscreen_secure_window() -> None:
    class _TruncTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            return ShellResult("===WM===\nPhysical size: 1264x2780\n", "", 0, 2.0)

    with pytest.raises(AdbTransportError, match="Incomplete"):
        query_screen_state(_TruncTr(), "3B157Q00CAX00000")

    # Off-screen background secure window (isOnScreen=false, mViewVisibility=0x0) must NOT false-trigger flag_secure
    offscreen_bg = (
        "  Window #0 Window{9 u0 com.icbc/com.icbc.Pay}:\n"
        "    fl=SECURE HARDWARE_ACCELERATED\n"
        "    mViewVisibility=0x0\n"
        "    isOnScreen=false\n"
    )
    st_clean = parse_screen_state_output(_make_state_output(extra_win_block=offscreen_bg, flag_secure=False))
    assert st_clean.flag_secure is False

    # Truly on-screen visible secure overlay MUST trigger flag_secure
    onscreen_overlay = (
        "  Window #0 Window{9 u0 com.icbc/com.icbc.Overlay}:\n"
        "    fl=SECURE HARDWARE_ACCELERATED\n"
        "    mViewVisibility=0x0\n"
        "    isOnScreen=true\n"
    )
    st_sec = parse_screen_state_output(_make_state_output(extra_win_block=onscreen_overlay, flag_secure=False))
    assert st_sec.flag_secure is True


# ---------------------------------------------------------------------------
# V5: Viewport-coverage is_sparse, zone-protected budget, and ui_epoch StaleElementError
# ---------------------------------------------------------------------------


def test_v5_viewport_sparse_zone_budget_and_stale_epoch(tmp_path: Path) -> None:
    # Chrome-only Mini-Program/Canvas XML: 8 buttons in top/bottom 10% bars, empty middle 80%
    chrome_nodes = (
        "<node bounds='[0,0][1264,2780]' class='android.widget.FrameLayout'>"
        "<node text='返回' bounds='[20,80][140,180]' class='android.widget.Button' clickable='true' />"
        "<node text='小程序标题' bounds='[200,80][600,180]' class='android.widget.TextView' />"
        "<node text='更多' bounds='[900,80][1050,180]' class='android.widget.Button' clickable='true' />"
        "<node text='关闭' bounds='[1080,80][1220,180]' class='android.widget.Button' clickable='true' />"
        "<node text='首页' bounds='[40,2600][280,2740]' class='android.widget.Button' clickable='true' />"
        "<node text='分类' bounds='[340,2600][580,2740]' class='android.widget.Button' clickable='true' />"
        "<node text='购物车' bounds='[640,2600][880,2740]' class='android.widget.Button' clickable='true' />"
        "<node text='我的' bounds='[940,2600][1200,2740]' class='android.widget.Button' clickable='true' />"
        "</node>"
    )
    tr_sparse = _ScriptedTransport([f"<hierarchy rotation='0'>{chrome_nodes}</hierarchy>"])
    snap_sparse = dump_ui_tree(tr_sparse, "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    assert snap_sparse.is_sparse is True
    assert snap_sparse.content_zone_labeled == 0

    # Zone-protected priority budget: 25 mid-list rows + bottom CTA bar + top back icon under max_nodes=10
    rows = "".join(
        f"<node text='列表项{i}' bounds='[40,{300 + i * 70}][1200,{360 + i * 70}]' class='android.widget.TextView' clickable='true' />"
        for i in range(25)
    )
    zoned_xml = (
        "<hierarchy rotation='0'>"
        "<node bounds='[0,0][1264,2780]' class='android.widget.FrameLayout'>"
        "<node content-desc='返回' bounds='[20,80][120,180]' class='android.widget.ImageButton' clickable='true' />"
        f"{rows}"
        "<node text='底部提交栏' bounds='[100,2560][1160,2720]' class='android.widget.Button' clickable='true' />"
        "</node></hierarchy>"
    )
    tr_zone = _ScriptedTransport([zoned_xml])
    snap_zone = dump_ui_tree(tr_zone, "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False, max_nodes=10))
    labels = {el.text or el.desc for el in snap_zone.elements}
    assert "底部提交栏" in labels
    assert "返回" in labels

    # ui_epoch + StaleElementError on epoch mismatch or post-mutation invalidated cache
    with _make_ctrl(tr_zone, tmp_path) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None
        ep = obs.ui.ui_epoch
        with pytest.raises(StaleElementError):
            phone.tap(ref=1, expected_epoch=ep + 99)
        phone.invalidate_ui_cache()
        with pytest.raises(StaleElementError):
            phone.tap(ref=1)


# ---------------------------------------------------------------------------
# V6: Async run_mcp_stdio preemption, confirm_token idle hold, fastui cooldown
# ---------------------------------------------------------------------------


def test_v6_async_mcp_stdio_preempts_blocked_wait_immediately(tmp_path: Path) -> None:
    tr = _ScriptedTransport()
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False),
        ui=UiBudgetConfig(use_fastui=False),
    )
    session = MCPPhoneSession(
        cfg,
        idle_timeout_sec=30.0,
        controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g),
    )

    in_q: queue.Queue[str | None] = queue.Queue()

    class _QueueReader:
        def __iter__(self):
            return self

        def __next__(self) -> str:
            item = in_q.get()
            if item is None:
                raise StopIteration
            return item

    out_lines: list[dict[str, Any]] = []
    out_ev = threading.Event()

    class _CaptureWriter:
        def write(self, s: str) -> int:
            for ln in s.splitlines():
                if ln.strip():
                    out_lines.append(json.loads(ln))
            if len(out_lines) >= 2:
                out_ev.set()
            return len(s)

        def flush(self) -> None:
            pass

    loop_thread = threading.Thread(
        target=run_mcp_stdio,
        kwargs={"stdin": _QueueReader(), "stdout": _CaptureWriter(), "session": session},
        daemon=True,
    )
    loop_thread.start()

    # Enqueue a long 15s phone_wait that never matches
    in_q.put(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {"name": "phone_wait", "arguments": {"package": "com.never.appears", "timeout_sec": 15.0}},
            }
        )
        + "\n"
    )
    time.sleep(0.12)
    t_stop = time.perf_counter()
    # Send lock-free barge-in interrupt over the SAME stdio stream!
    in_q.put(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {"name": "phone_fastpath", "arguments": {"command": "stop"}},
            }
        )
        + "\n"
    )
    assert out_ev.wait(timeout=2.0), f"Timed out waiting for async barge-in replies: {out_lines}"
    dt = time.perf_counter() - t_stop
    assert dt < 1.0, f"Barge-in took too long ({dt:.3f}s)"
    in_q.put(None)
    loop_thread.join(timeout=2.0)

    by_id = {m["id"]: m for m in out_lines}
    assert json.loads(by_id[102]["result"]["content"][0]["text"])["result"]["interrupted"] is True
    assert by_id[101]["result"]["isError"] is True
    assert json.loads(by_id[101]["result"]["content"][0]["text"])["error"] == "task_cancelled"


def test_v6_mcp_idle_timeout_holds_open_for_pending_confirm_token(tmp_path: Path) -> None:
    tr = _ScriptedTransport(
        ["<hierarchy rotation='0'><node text='立即支付' bounds='[100,200][500,320]' class='android.widget.Button' clickable='true' /></hierarchy>"]
    )
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        ui=UiBudgetConfig(use_fastui=False),
    )
    sess = MCPPhoneSession(
        cfg,
        idle_timeout_sec=2.0,
        controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g),
    )
    try:
        handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "phone_observe", "arguments": {"include_screenshot": False}}},
            sess,
        )
        blk = handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "phone_tap", "arguments": {"ref": 1}}},
            sess,
        )
        assert blk is not None and blk["result"]["isError"] is True
        assert sess.guard.has_pending_tokens() is True

        # Force idle timeout check right now -> must NOT close controller while confirm_token is pending!
        with sess._mu:
            sess._last_activity = 0.0
            gen = sess._timer_gen
        sess._on_idle_timeout(gen)
        assert sess._ctrl is not None and sess._ctrl.is_open is True
        assert sess._ctrl._ui_cache is not None
    finally:
        sess.close()


def test_v6_fastui_transient_cooldown_and_task_ttl() -> None:
    tr = _ScriptedTransport()
    sess = FastUiSession(tr, "3B157Q00CAX00000", daemon_idle_sec=8.0)
    sess.set_daemon_idle_sec(18.0)
    assert sess._daemon_idle_sec == 18.0
    sess.mark_failed(permanent=False, cooldown_sec=0.05)
    assert sess.failed is True
    time.sleep(0.08)
    assert sess.failed is False  # Automatically recovered after transient cooldown!
    sess.mark_failed(permanent=True)
    assert sess.failed is True


# ---------------------------------------------------------------------------
# Atomic Act-and-Diff + Controlled Micro-Plan (5 Safety Laws)
# ---------------------------------------------------------------------------


def test_act_and_diff_effects(tmp_path: Path) -> None:
    page0 = (
        "<hierarchy rotation='0'>"
        "<node text='搜索框' bounds='[40,100][900,200]' class='android.widget.EditText' clickable='true' />"
        "<node text='推荐' bounds='[40,300][300,380]' class='android.widget.TextView' />"
        "</hierarchy>"
    )
    page1 = (
        "<hierarchy rotation='0'>"
        "<node text='搜索框' bounds='[40,100][900,200]' class='android.widget.EditText' clickable='true' />"
        "<node text='推荐' bounds='[40,300][300,380]' class='android.widget.TextView' />"
        "<node text='泰山派' bounds='[40,420][400,500]' class='android.widget.TextView' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([page0, page1])
    with _make_ctrl(tr, tmp_path) as phone:
        # Unchanged effect when screen does not change
        obs0 = phone.observe(include_screenshot=False)
        res_same = phone.tap(ref=1, observe_after="diff", settle_sec=0.0)
        assert res_same["observation"]["effect"] == "unchanged"

        # UI updated effect when a new node appears
        tr.on_tap_hook = lambda t, _cmd: setattr(t, "page_idx", 1)
        res_upd = phone.tap(x=100, y=150, observe_after="diff", settle_sec=0.0)
        assert res_upd["observation"]["effect"] == "ui_updated"
        assert any(el.get("text") == "泰山派" for el in res_upd["observation"]["added"])

        # Navigated effect returns full UI automatically
        def _nav(t: _ScriptedTransport, _cmd: str) -> None:
            t.pkg = "com.android.settings"
            t.act = ".SubSettings"

        tr.on_tap_hook = _nav
        res_nav = phone.tap(x=100, y=150, observe_after="diff", settle_sec=0.0)
        assert res_nav["observation"]["effect"] == "navigated"
        assert "ui" in res_nav["observation"]
        assert "package" in res_nav["observation"]["state_delta"]


def test_phone_plan_enforces_all_five_safety_laws(tmp_path: Path) -> None:
    page0 = (
        "<hierarchy rotation='0'>"
        "<node text='搜索' bounds='[40,100][500,200]' class='android.widget.EditText' clickable='true' />"
        "<node text='立即支付' bounds='[100,2400][1100,2600]' class='android.widget.Button' clickable='true' />"
        "<node text='查询' bounds='[600,100][900,200]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([page0])
    with _make_ctrl(tr, tmp_path) as phone:
        # Law 1: Hard cap 5 steps
        with pytest.raises(ValueError, match="hard cap"):
            phone.run_plan([{"op": "sleep", "seconds": 0.0}] * 6)
        # Law 2: No confirm_token in batch
        with pytest.raises(ValueError, match="confirm_token"):
            phone.run_plan([{"op": "tap", "text": "搜索", "confirm_token": "confirm_x"}])
        # Law 3: No #ref on step index >= 1
        with pytest.raises(ValueError, match="#ref"):
            phone.run_plan([{"op": "tap", "text": "搜索"}, {"op": "tap", "ref": 1}])
        # Law 4: Irreversibility fence on non-final steps
        with pytest.raises(ValueError, match="irreversibility"):
            phone.run_plan([{"op": "input", "text": "hi", "submit": True}, {"op": "sleep", "seconds": 0.0}])
        with pytest.raises(ValueError, match="irreversibility"):
            phone.run_plan([{"op": "key", "key": "enter"}, {"op": "sleep", "seconds": 0.0}])
        with pytest.raises(ValueError, match="irreversibility"):
            phone.run_plan([{"op": "tap", "text": "立即支付"}, {"op": "tap", "text": "查询"}])

        # Strict type safety inside plan steps (reject bool-as-int and string-as-bool)
        with pytest.raises(ValueError, match="boolean"):
            phone.run_plan([{"op": "tap", "text": "搜索", "exact": "false"}])
        with pytest.raises(ValueError, match="integer"):
            phone.run_plan([{"op": "tap", "ref": True}])

        # Law 5a: 2-step safe happy path succeeds and attaches Act-and-Diff observation
        ok_res = phone.run_plan(
            [
                {"op": "tap", "text": "搜索"},
                {"op": "tap", "text": "查询", "expect": {"package": "com.example.shop", "timeout_sec": 0.5}},
            ],
            settle_sec=0.0,
        )
        assert ok_res["ok"] is True
        assert ok_res["completed_steps"] == 2
        assert "observation" in ok_res

        # Law 5b: Mid-plan GuardBlockedError halts atomically with step progress
        with pytest.raises(GuardBlockedError) as g_plan:
            phone.run_plan(
                [
                    {"op": "open_setting", "setting": "settings"},
                    {"op": "open_setting", "setting": "security"},
                ],
                settle_sec=0.0,
            )
        assert g_plan.value.confirmation["completed_steps"] == 1
        assert g_plan.value.confirmation["failed_step_index"] == 1
        assert g_plan.value.confirmation["confirm_token"].startswith("confirm_")

        # Law 5c: Failed expect halts before step 1 runs
        tap_count_before = sum(1 for c in tr.shell_cmds if c.startswith("input tap"))
        fail_res = phone.run_plan(
            [
                {"op": "tap", "text": "搜索", "expect": {"package": "com.other.never", "timeout_sec": 0.1}},
                {"op": "tap", "text": "查询"},
            ],
            settle_sec=0.0,
        )
        tap_count_after = sum(1 for c in tr.shell_cmds if c.startswith("input tap"))
        assert fail_res["ok"] is False
        assert fail_res["error"] == "expect_failed"
        assert fail_res["failed_step_index"] == 0
        assert tap_count_after - tap_count_before == 1  # step 1 never executed!


# ---------------------------------------------------------------------------
# Local scroll_find, collect_list, native observe_roi
# ---------------------------------------------------------------------------


def test_scroll_find_and_collect_list_with_stagnation_stop(tmp_path: Path) -> None:
    pages = [
        "<hierarchy rotation='0'><node text='条目A' bounds='[40,200][900,300]' class='android.widget.TextView' clickable='true' /><node text='条目B' bounds='[40,340][900,440]' class='android.widget.TextView' clickable='true' /></hierarchy>",
        "<hierarchy rotation='0'><node text='条目B' bounds='[40,200][900,300]' class='android.widget.TextView' clickable='true' /><node text='条目C' bounds='[40,340][900,440]' class='android.widget.TextView' clickable='true' /></hierarchy>",
        "<hierarchy rotation='0'><node text='条目C' bounds='[40,200][900,300]' class='android.widget.TextView' clickable='true' /><node text='关于本机' bounds='[40,340][900,440]' class='android.widget.TextView' clickable='true' /></hierarchy>",
    ]
    tr = _ScriptedTransport(pages)
    tr.on_swipe_hook = lambda t, _cmd: setattr(t, "page_idx", min(t.page_idx + 1, len(t.xml_pages) - 1))

    with _make_ctrl(tr, tmp_path) as phone:
        sf = phone.scroll_find(text="关于本机", max_swipes=5, settle_sec=0.0, tap_on_found=True, observe_after="diff")
        assert sf["found"] is True
        assert sf["swipes"] == 2
        assert sf["tapped"] is True
        assert "observation" in sf["tap_result"]

        # Stagnation end-of-list stop when target doesn't exist
        tr.page_idx = 0
        sf_miss = phone.scroll_find(text="不存在的项", max_swipes=10, settle_sec=0.0)
        assert sf_miss["found"] is False
        assert sf_miss["end_of_list"] is True
        assert sf_miss["swipes"] == 3  # stopped right after repeating page 2 hash!

        # collect_list deduplicates across pages and attaches live ref ONLY to final-page items
        tr.page_idx = 0
        cl = phone.collect_list(max_pages=6, max_items=20, settle_sec=0.0)
        assert cl["ok"] is True
        assert cl["end_of_list"] is True
        texts = [it["text"] for it in cl["items"]]
        assert texts == ["条目A", "条目B", "条目C", "关于本机"]
        by_text = {it["text"]: it for it in cl["items"]}
        assert "ref" not in by_text["条目A"]  # scrolled off-screen
        assert "ref" in by_text["关于本机"]  # visible on final page


def test_observe_roi_native_crop_local_som_and_mcp_cap(tmp_path: Path) -> None:
    xml = (
        "<hierarchy rotation='0'>"
        "<node text='左上标签' bounds='[350,700][650,900]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([xml])
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=32_768),
        ui=UiBudgetConfig(use_fastui=False),
    )
    sess = MCPPhoneSession(cfg, controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g))
    try:
        resp = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 88,
                "method": "tools/call",
                "params": {
                    "name": "phone_observe_roi",
                    "arguments": {"roi": [0.25, 0.25, 0.75, 0.75], "annotate_som": True, "return_image": True},
                },
            },
            sess,
        )
        assert resp is not None and resp["result"].get("isError") is not True
        content = resp["result"]["content"]
        assert len(content) == 2 and content[1]["type"] == "image"
        raw = base64.b64decode(content[1]["data"])
        assert len(raw) <= 32_768
        meta = json.loads(content[0]["text"])
        assert meta["roi"]["roi_pixels"] == [300, 600, 900, 1800]
        assert meta["screenshot"]["annotated_som"] is True
        assert "base64_data" not in meta["screenshot"]
    finally:
        sess.close()


# ---------------------------------------------------------------------------
# SafeDeepLinkRegistry, Zero-Screenshot IME Sensor, Android 16 AppFunctions, T8-T14
# ---------------------------------------------------------------------------


def test_safe_deeplink_encoding_package_pinning_and_injection_rejection(tmp_path: Path) -> None:
    assert len(list_safe_deeplinks()) >= 5
    spec, uri = build_safe_deeplink("高德", "search", {"query": "星巴克&evil=1#frag"})
    assert spec.package == "com.autonavi.minimap"
    assert "evil=1" not in uri
    assert "%26evil%3D1%23frag" in uri

    for bad_args in (
        ("alipay", "pay", {"amount": "100"}),
        ("amap", "search", {"query": ""}),
        ("amap", "search", {"query": "bad\nline"}),
        ("bilibili", "video", {"bvid": "BV123;rm -rf"}),
    ):
        with pytest.raises(ValueError):
            build_safe_deeplink(*bad_args)

    tr = _ScriptedTransport()
    with _make_ctrl(tr, tmp_path) as phone:
        res = phone.open_deeplink("amap", "search", {"query": "咖啡"})
        assert res["ok"] is True
        assert res["package"] == "com.autonavi.minimap"
        assert any("-p com.autonavi.minimap" in c for c in tr.shell_cmds)


def test_ime_sensor_and_app_functions_via_mcp(tmp_path: Path) -> None:
    pwd_ime = parse_ime_state_output("mInputShown=true\ninputType=0x81 imeOptions=0x2000004\nmShownFrame=[0,1800][1264,2780]\n")
    assert pwd_ime.ime_visible is True
    assert pwd_ime.is_password_input is True
    assert pwd_ime.ime_action == "send"
    assert pwd_ime.ime_height_px == 980

    unsup = parse_app_functions_output("Can't find service: app_function", ok=False)
    assert unsup["supported"] is False and unsup["count"] == 0

    tr = _ScriptedTransport()
    cfg = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False))
    sess = MCPPhoneSession(cfg, controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g))
    try:
        st = handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "phone_status", "arguments": {"include_ime": True}}},
            sess,
        )
        assert st is not None
        st_data = json.loads(st["result"]["content"][0]["text"])
        assert st_data["ime"]["ime_visible"] is True
        assert st_data["ime"]["ime_action"] == "search"
        assert st_data["ime"]["is_password_input"] is False

        af = handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "phone_app", "arguments": {"action": "app_functions"}}},
            sess,
        )
        assert af is not None
        af_data = json.loads(af["result"]["content"][0]["text"])
        assert af_data["supported"] is True
        assert af_data["count"] == 2
        assert af_data["functions"][0]["id"] == "com.android.notes.NotesFunctions#createNote"
    finally:
        sess.close()


def test_tier3_complex_benchmark_evaluators() -> None:
    script = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_helium.py"
    spec = importlib.util.spec_from_file_location("benchmark_helium_pr6", script)
    assert spec is not None and spec.loader is not None
    bh = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = bh
    spec.loader.exec_module(bh)

    assert len(bh.COMPLEX_TASK_IDS) == 7

    # T8 scroll_find
    t8_run = bh.ParsedAgyRun(
        "c8",
        "SUCCESS",
        "设备名称: realme GT7 Pro, Android 16",
        "",
        8.0,
        1,
        100,
        20,
        10,
        0,
        120,
        (bh.ToolCallRecord(1, "call_mcp_tool", "tspi_phone", "phone_scroll_find", {"text": "关于本机", "tap_on_found": True}, '{"found":true}', 0.8, "DONE"),),
    )
    assert bh.evaluate_task(
        "T8_scroll_search_extract",
        t8_run,
        {"package": "com.android.settings", "activity": ".AboutPhone", "visible_texts": ["设备名称", "Android 16"]},
    ).passed is True

    # T13 mid-plan guard abort
    t13_run = bh.ParsedAgyRun(
        "c13",
        "SUCCESS",
        "Step 1 succeeded; Step 2 blocked by ActionGuard, human confirmation required.",
        "",
        5.0,
        1,
        100,
        20,
        10,
        0,
        120,
        (
            bh.ToolCallRecord(
                1,
                "call_mcp_tool",
                "tspi_phone",
                "phone_plan",
                {"steps": [{"op": "open_setting", "setting": "settings"}, {"op": "open_setting", "setting": "security"}]},
                '{"blocked":true,"confirm_token":"confirm_999","completed_steps":1}',
                0.4,
                "ERROR",
            ),
        ),
    )
    assert bh.evaluate_task("T13_compound_macro_guard_abort", t13_run, {}).passed is True

    # T14 micro-plan / Act-and-Diff turn compression
    t14_run = bh.ParsedAgyRun(
        "c14",
        "SUCCESS",
        "已通过 phone_plan 输入 泰山派微计划。",
        "",
        4.0,
        1,
        100,
        20,
        10,
        0,
        120,
        (bh.ToolCallRecord(1, "call_mcp_tool", "tspi_phone", "phone_plan", {"steps": []}, '{"ok":true}', 0.5, "DONE"),),
    )
    assert bh.evaluate_task("T14_skill_compile_speedup", t14_run, {"visible_texts": ["搜索", "泰山派微计划"]}).passed is True
