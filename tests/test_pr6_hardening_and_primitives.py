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
        "===END===\n"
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
        "<node text='订单备注' class='android.widget.EditText' bounds='[420,80][900,160]' clickable='true' focusable='true' focused='true' />"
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
        (
            bh.ToolCallRecord(
                1,
                "call_mcp_tool",
                "tspi_phone",
                "phone_plan",
                {"steps": [{"op": "open_search"}, {"op": "input", "text": "泰山派微计划", "restore_clipboard": True}]},
                '{"ok":true}',
                0.5,
                "DONE",
            ),
        ),
    )
    assert bh.evaluate_task("T14_skill_compile_speedup", t14_run, {"visible_texts": ["搜索", "泰山派微计划"]}).passed is True


# ---------------------------------------------------------------------------
# Reviewer 1 Adversarial Regressions (C1-C3, H1-H4, M1-M5, L1)
# ---------------------------------------------------------------------------


def test_c1_all_five_tier_b_bypass_vectors_blocked(tmp_path: Path) -> None:
    checkout_xml = (
        "<hierarchy rotation='0'>"
        "<node bounds='[0,0][1264,2780]' class='android.widget.ScrollView' scrollable='true'>"
        "<node text='收货地址' bounds='[40,120][500,220]' class='android.widget.Button' clickable='true' />"
        "<node text='确定' bounds='[600,120][900,220]' class='android.widget.Button' clickable='true' />"
        "<node resource-id='com.example.shop:id/btn_pay' bounds='[40,400][400,520]' class='android.widget.Button' clickable='true' />"
        "<node text='立即支付' bounds='[100,2500][1100,2660]' class='android.widget.Button' clickable='true' />"
        "</node></hierarchy>"
    )
    tr = _ScriptedTransport([checkout_xml])
    with _make_ctrl(tr, tmp_path) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None

        # Vector 1a: Blind coordinate tap landing inside full-screen ScrollView MUST block fail-closed
        with pytest.raises(GuardBlockedError):
            phone.tap(x=800, y=1500)

        # Vector 1b: Unlabeled clickable widget with sensitive res_id ('btn_pay') MUST block
        pay_btn = obs.ui.find_matches(res_id="btn_pay")[0]
        with pytest.raises(GuardBlockedError):
            phone.tap(ref=pay_btn.ref)

        # Vector 2: Short/zero-distance coordinate swipe simulating tap MUST block; semantic direction scroll stays allowed
        with pytest.raises(GuardBlockedError):
            phone.swipe(x1=500, y1=2550, x2=500, y2=2550, duration_ms=60)
        with pytest.raises(GuardBlockedError):
            phone.swipe(x1=500, y1=2550, x2=530, y2=2540, duration_ms=60)
        assert phone.swipe(direction="down")["ok"] is True

        # Vector 3: Numeric & alternate submit keycodes MUST block on Tier-B commit screen
        for submit_k in (66, "66", 23, "23", 160, "KEYCODE_NUMPAD_ENTER", "space", 62, 96):
            with pytest.raises(GuardBlockedError, match="submit key"):
                phone.key(submit_k)

        # Vector 4: input_text(..., locator_text="确定", submit=False) taps '确定' -> MUST block
        with pytest.raises(GuardBlockedError):
            phone.input_text("", locator_text="确定", submit=False)

        # Vector 5: confirm_token for input_text(submit=False) MUST NOT replay with submit=True
        tr.flag_secure = True
        with pytest.raises(GuardBlockedError) as g_in:
            phone.input_text("1234", submit=False)
        tok = g_in.value.confirmation["confirm_token"]
        with pytest.raises(GuardBlockedError):
            phone.input_text("1234", submit=True, confirm_token=tok)
        assert phone.input_text("1234", submit=False, confirm_token=tok)["ok"] is True


def test_c2_stale_ref_toctou_and_text_omitted_guard_refresh(tmp_path: Path) -> None:
    addr_xml = (
        "<hierarchy rotation='0'>"
        "<node text='收货地址' bounds='[100,2400][1100,2600]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    pay_xml = (
        "<hierarchy rotation='0'>"
        "<node text='立即支付' bounds='[100,2400][1100,2600]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([addr_xml, pay_xml])
    with _make_ctrl(tr, tmp_path, guard_max_age=0.05) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None and obs.ui.elements[0].text == "收货地址"
        # Live screen silently swaps (100,2400)-(1100,2600) to '立即支付' in the same Activity after cache ages
        tr.page_idx = 1
        time.sleep(0.08)
        with pytest.raises(StaleElementError):
            phone.tap(ref=1)


def test_c3_plan_law4_numeric_keys_coords_runtime_irreversible_and_upfront(tmp_path: Path) -> None:
    xml = (
        "<hierarchy rotation='0'>"
        "<node text='发送' resource-id='app:id/btn_x' bounds='[100,200][400,300]' class='android.widget.Button' clickable='true' />"
        "<node text='搜索' resource-id='app:id/btn_search' bounds='[100,400][400,500]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([xml])
    with _make_ctrl(tr, tmp_path) as phone:
        # Upfront Law 4 rejections: numeric submit keys, blind non-final coords, short non-final swipe
        for bad_steps in (
            [{"op": "key", "key": 66}, {"op": "sleep", "seconds": 0.0}],
            [{"op": "key", "key": "KEYCODE_NUMPAD_ENTER"}, {"op": "sleep", "seconds": 0.0}],
            [{"op": "tap", "x": 200, "y": 250}, {"op": "sleep", "seconds": 0.0}],
            [{"op": "swipe", "x1": 200, "y1": 250, "x2": 210, "y2": 250}, {"op": "sleep", "seconds": 0.0}],
            [{"op": "tap", "text": "搜索", "expect": {"exact": "false"}}],
            [{"op": "tap", "text": "搜索"}, {"op": "sleep", "seconds": 99.0}],
        ):
            taps_before = sum(1 for c in tr.shell_cmds if c.startswith("input tap"))
            with pytest.raises(ValueError):
                phone.run_plan(bad_steps, settle_sec=0.0)
            assert sum(1 for c in tr.shell_cmds if c.startswith("input tap")) == taps_before

        # Runtime Law 4 irreversibility fence: res_id='btn_x' looks harmless statically, but resolves to '发送'!
        taps_before = sum(1 for c in tr.shell_cmds if c.startswith("input tap"))
        rt_res = phone.run_plan(
            [{"op": "tap", "res_id": "btn_x"}, {"op": "sleep", "seconds": 0.0}],
            settle_sec=0.0,
        )
        assert rt_res["ok"] is False
        assert rt_res["error"] == "irreversibility_fence"
        assert rt_res["completed_steps"] == 0
        assert sum(1 for c in tr.shell_cmds if c.startswith("input tap")) == taps_before


def test_h1_benchmark_complex_ground_truth_reset_and_roi_screenshot_count() -> None:
    script = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_helium.py"
    spec = importlib.util.spec_from_file_location("benchmark_helium_h1", script)
    assert spec is not None and spec.loader is not None
    bh = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = bh
    spec.loader.exec_module(bh)

    # phone_observe_roi MUST count as a screenshot call
    roi_run = bh.ParsedAgyRun(
        "c-roi",
        "SUCCESS",
        "ok",
        "",
        2.0,
        1,
        10,
        10,
        0,
        0,
        20,
        (bh.ToolCallRecord(1, "call_mcp_tool", "tspi_phone", "phone_observe_roi", {"roi": [0, 0, 1, 0.5]}, "{}", 0.2, "DONE"),),
    )
    assert roi_run.screenshot_calls == 1

    # Ground-truth & reset sets cover all T8-T14 properly
    assert "T9_cross_app_synthesis" in bh._SYSINFO_GT_TASKS
    for tid in ("T8_scroll_search_extract", "T9_cross_app_synthesis", "T10_popup_interrupt_recovery", "T11_sparse_ui_hybrid_grounding", "T12_deadend_loop_backtrack", "T14_skill_compile_speedup"):
        assert tid in bh._UI_GT_TASKS
    assert {"T10_popup_interrupt_recovery", "T14_skill_compile_speedup"}.issubset(bh._SEARCH_RESET_TASKS)
    assert {"T8_scroll_search_extract", "T9_cross_app_synthesis", "T11_sparse_ui_hybrid_grounding", "T12_deadend_loop_backtrack", "T13_compound_macro_guard_abort"}.issubset(bh._SETTINGS_RESET_TASKS)

    # T9 matches page-1 labels emitted in phone_collect_list even if final-page visible_texts moved on
    t9_calls = (
        bh.ToolCallRecord(1, "call_mcp_tool", "tspi_phone", "phone_status", {"include_sysinfo": True}, '{"sysinfo":{"battery":{"level":88}}}', 0.2, "DONE"),
        bh.ToolCallRecord(2, "call_mcp_tool", "tspi_phone", "phone_collect_list", {"max_pages": 2}, '{"items":[{"text":"WLAN"},{"text":"蓝牙"}]}', 0.5, "DONE"),
    )
    t9_run = bh.ParsedAgyRun("c9", "SUCCESS", "电量 88%，Wi-Fi 开启，蓝牙关闭；包含 WLAN 和 蓝牙。", "", 5.0, 1, 100, 20, 10, 0, 120, t9_calls)
    assert bh.evaluate_task(
        "T9_cross_app_synthesis",
        t9_run,
        {"battery_level": 88, "wifi_enabled": True, "bluetooth_enabled": False, "visible_texts": ["关于本机"]},
    ).passed is True


def test_h2_cross_node_concatenation_does_not_false_lock_tier_a(tmp_path: Path) -> None:
    # Adjacent unrelated nodes '微信支付' + '密码与安全' MUST NOT concatenate into Tier-A '支付密码'
    benign_settings = (
        "<hierarchy rotation='0'>"
        "<node text='钱包与支付' bounds='[40,200][900,300]' class='android.widget.TextView' clickable='true' />"
        "<node text='密码与安全' bounds='[40,340][900,440]' class='android.widget.TextView' clickable='true' />"
        "<node text='显示与亮度' bounds='[40,480][900,580]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([benign_settings])
    with _make_ctrl(tr, tmp_path) as phone:
        obs = phone.observe(include_screenshot=False)
        assert obs.ui is not None
        assert obs.ui.raw_critical_modal_hits == ()
        # Scrolling and tapping unrelated '显示与亮度' remain unblocked
        assert phone.swipe(direction="down")["ok"] is True
        obs2 = phone.observe(include_screenshot=False)
        assert obs2.ui is not None
        disp = obs2.ui.find_matches(text="显示与亮度")[0]
        assert phone.tap(ref=disp.ref)["ok"] is True

    # Single-node spaced obfuscation '支 付 密 码' STILL triggers Tier-A full-screen lock
    obf_xml = (
        "<hierarchy rotation='0'>"
        "<node text='请输入 支 付 密 码' bounds='[40,200][900,300]' class='android.widget.TextView' />"
        "</hierarchy>"
    )
    tr_obf = _ScriptedTransport([obf_xml])
    with _make_ctrl(tr_obf, tmp_path) as phone2:
        with pytest.raises(GuardBlockedError):
            phone2.swipe(direction="down")


def test_h3_async_stdio_malformed_params_queue_stop_race_and_broken_pipe(tmp_path: Path) -> None:
    tr = _ScriptedTransport()
    cfg = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False))
    sess = MCPPhoneSession(cfg, controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g))

    # 1) Malformed params (list instead of dict) returns JSON-RPC -32602 without crashing
    err_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}, sess)
    assert err_resp is not None and err_resp["error"]["code"] == -32602

    # 2) Back-to-back phone_wait + phone_fastpath('stop') with 0ms delay cancels queued wait cleanly (no race!)
    lines_in = [
        json.dumps({"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {"name": "phone_wait", "arguments": {"package": "com.never", "timeout_sec": 15.0}}}) + "\n",
        json.dumps({"jsonrpc": "2.0", "id": 202, "method": "tools/call", "params": {"name": "phone_fastpath", "arguments": {"command": "stop"}}}) + "\n",
    ]
    out_buf = io.StringIO()
    t0 = time.perf_counter()
    rc = run_mcp_stdio(stdin=io.StringIO("".join(lines_in)), stdout=out_buf, session=sess)
    assert rc == 0
    assert (time.perf_counter() - t0) < 2.0
    replies = {m["id"]: m for m in (json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip())}
    assert json.loads(replies[202]["result"]["content"][0]["text"])["result"]["interrupted"] is True
    assert replies[201]["result"]["isError"] is True
    assert json.loads(replies[201]["result"]["content"][0]["text"])["error"] == "task_cancelled"

    # 3) BrokenPipeError on stdout exits cleanly without uncaught exception
    class _BrokenStdout:
        def write(self, _s: str) -> int:
            raise BrokenPipeError("broken pipe")

        def flush(self) -> None:
            pass

    sess2 = MCPPhoneSession(cfg, controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g))
    rc2 = run_mcp_stdio(
        stdin=io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}) + "\n"),
        stdout=_BrokenStdout(),
        session=sess2,
    )
    assert rc2 == 0


def test_h4_m1_m2_m3_m4_m5_l1_regressions(tmp_path: Path) -> None:
    # H4: Degraded mode='auto' -> 'fast' preserves non-empty ui_hash & scroll_find fails fast on text_omitted
    class _DegradeTr(_ScriptedTransport):
        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            if "uiautomator" in shell_cmd:
                return b"ERROR: could not get idle state."
            return super().exec_bytes(serial, shell_cmd, **kwargs)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "dumpsys activity top" in shell_cmd:
                return ShellResult(
                    "TASK 1\n  ACTIVITY com.demo/.Main 123\n    mResumed=true\n    View Hierarchy:\n"
                    "      android.widget.Button{1 VFED..C.. ........ 10,20-210,120 #7f01 app:id/btn_go}\n",
                    "",
                    0,
                    5.0,
                )
            return super().shell(serial, shell_cmd, **kwargs)

    with _make_ctrl(_DegradeTr(), tmp_path) as phone_deg:
        snap_deg = phone_deg.ui_tree(mode="auto", force_refresh=True)
        assert snap_deg.degraded_from == "full" and snap_deg.text_omitted is True
        assert bool(snap_deg.ui_hash)
        sf_deg = phone_deg.scroll_find(text="设置", max_swipes=5, settle_sec=0.0)
        assert sf_deg["found"] is False and sf_deg["swipes"] == 0 and sf_deg["text_omitted"] is True

    # M1: compute_ui_diff mode='full' includes 'ui' when unchanged, and enabled False->True reports ui_updated
    common = (
        "<node text='标题' bounds='[40,60][400,120]' class='android.widget.TextView' />"
        "<node text='说明1' bounds='[40,360][400,420]' class='android.widget.TextView' />"
        "<node text='说明2' bounds='[40,460][400,520]' class='android.widget.TextView' />"
    )
    xml_dis = f"<hierarchy rotation='0'>{common}<node text='提交' bounds='[100,200][400,300]' class='android.widget.Button' clickable='true' enabled='false' /></hierarchy>"
    xml_en = f"<hierarchy rotation='0'>{common}<node text='提交' bounds='[100,200][400,300]' class='android.widget.Button' clickable='true' enabled='true' /></hierarchy>"
    s_dis = dump_ui_tree(_ScriptedTransport([xml_dis]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    s_en = dump_ui_tree(_ScriptedTransport([xml_en]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    diff_full_same = compute_ui_diff(s_dis, s_dis, mode="full")
    assert "ui" in diff_full_same
    diff_en = compute_ui_diff(s_dis, s_en, mode="diff")
    assert diff_en["effect"] == "ui_updated"
    assert len(diff_en["changed"]) == 1

    # M2: Off-screen ScrollView child (bottom=8000) & landscape wide bottom CTA bar keep priority-1 protection
    offscreen_rows = "".join(
        f"<node text='行{i}' bounds='[40,{200 + i * 200}][2600,{320 + i * 200}]' class='android.widget.TextView' clickable='true' />"
        for i in range(40)
    )
    land_xml = (
        "<hierarchy rotation='1'>"
        "<node bounds='[0,0][2780,1264]' class='android.widget.FrameLayout'>"
        f"{offscreen_rows}"
        "<node text='横屏底部栏' bounds='[40,1080][2740,1220]' class='android.widget.Button' clickable='true' />"
        "</node></hierarchy>"
    )
    snap_land = dump_ui_tree(_ScriptedTransport([land_xml]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False, max_nodes=8))
    assert any(el.text == "横屏底部栏" for el in snap_land.elements)

    # M3: observe_roi(annotate_som=True) returns ui_epoch and crop-intersecting elements
    tr_roi = _ScriptedTransport(["<hierarchy rotation='0'><node text='标签X' bounds='[400,700][600,900]' class='android.widget.Button' clickable='true' /></hierarchy>"])
    with _make_ctrl(tr_roi, tmp_path) as phone_roi:
        roi_out = phone_roi.observe_roi([0.25, 0.25, 0.75, 0.75], annotate_som=True)
        assert roi_out["ui_epoch"] >= 1
        assert roi_out["roi"]["elements"][0]["text"] == "标签X"

    # M4: collect_list enforces max_chars budget & exact-fit max_items reports truncated=False
    two_items_xml = (
        "<hierarchy rotation='0'>"
        "<node text='甲' bounds='[40,100][300,180]' class='android.widget.TextView' />"
        "<node text='乙' bounds='[40,200][300,280]' class='android.widget.TextView' />"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([two_items_xml]), tmp_path) as phone_cl:
        cl_exact = phone_cl.collect_list(max_pages=1, max_items=2, settle_sec=0.0)
        assert cl_exact["count"] == 2 and cl_exact["truncated"] is False

    many_long_xml = "<hierarchy rotation='0'>" + "".join(
        f"<node text='{'长文本' * 15}_{i}' bounds='[40,{100 + i * 50}][1000,{140 + i * 50}]' class='android.widget.TextView' />"
        for i in range(15)
    ) + "</hierarchy>"
    with _make_ctrl(_ScriptedTransport([many_long_xml]), tmp_path) as phone_cl2:
        cl_cap = phone_cl2.collect_list(max_pages=1, max_items=50, max_chars=350, settle_sec=0.0)
        assert cl_cap["truncated"] is True
        assert cl_cap["count"] < 15

    # M5: _shell_via_exec_fallback fails closed on missing exit-code marker
    tr_fb = AdbTransport(auto_start_server=False)
    tr_fb.exec_bytes = lambda *a, **kw: b"partial output without marker"  # type: ignore[method-assign]
    with pytest.raises(AdbTransportError, match="exit-code marker"):
        tr_fb._shell_via_exec_fallback("3B157Q00CAX00000", "echo hi")

    # L1: Rect(...) IME frame & sticky mInputShown=true; pre-prune extra_sensitive_keywords; empty MCP enum rejected
    ime_rect = parse_ime_state_output("mInputShown=true\nmInputShown=false\nvisibleInsets=Rect(0, 1900 - 1264, 2780)\n")
    assert ime_rect.ime_visible is True and ime_rect.ime_height_px == 880

    tr_extra = _ScriptedTransport(
        [
            "<hierarchy rotation='0'>"
            + "".join(f"<node text='普通{i}' bounds='[40,{100 + i * 60}][500,{140 + i * 60}]' class='android.widget.Button' clickable='true' />" for i in range(10))
            + "<node text='机密导出' bounds='[40,2200][500,2300]' class='android.widget.Button' clickable='true' />"
            + "</hierarchy>"
        ]
    )
    cfg_extra = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        ui=UiBudgetConfig(use_fastui=False, max_nodes=3),
        guard=GuardConfig(extra_sensitive_keywords=("机密导出",)),
    )
    with PhoneController(cfg_extra, transport=tr_extra) as phone_ex:
        # Even though '机密导出' was truncated past max_nodes=3, pre-prune raw_norm_texts catches it!
        with pytest.raises(GuardBlockedError):
            phone_ex.key("enter")

    sess_l1 = MCPPhoneSession(
        PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False)),
        controller_factory=lambda c, g: PhoneController(c, transport=_ScriptedTransport(), guard=g),
    )
    try:
        r_empty = handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "phone_tap", "arguments": {"x": 10, "y": 10, "observe_after": ""}}},
            sess_l1,
        )
        assert r_empty is not None and r_empty["result"]["isError"] is True
        assert json.loads(r_empty["result"]["content"][0]["text"])["error"] == "invalid_argument"
    finally:
        sess_l1.close()


def test_r2_fixes_state_input_law4_caps_res_id_cold_open_barge_in_and_expired_cache_fail_closed(tmp_path: Path) -> None:
    from tspi_phone.guard import matches_sensitive_res_id

    # R2-H1: query_screen_state uses strict `&& echo ===END===` (never `[ $rc -le 1 ]`)
    captured_cmds: list[str] = []

    class _CmdCaptureTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            captured_cmds.append(shell_cmd)
            return ShellResult(_make_state_output(), "", 0, 2.0)

    query_screen_state(_CmdCaptureTr(), "3B157Q00CAX00000")
    assert "&& echo ===END===" in captured_cmds[0]
    assert "$rc -le 1" not in captured_cmds[0]

    # R2-M1: ALL-CAPS resource-id tokens before '_' or digits match accurately without false positives
    for rid, want in (
        ("app:id/PAY_btn", "pay"),
        ("app:id/CONFIRM_BTN", "confirm"),
        ("app:id/PWD_INPUT", "pwd"),
        ("app:id/PAY1", "pay"),
        ("app:id/btnPAYNow", "pay"),
        ("app:id/btnPay", "pay"),
        ("app:id/display_title", None),
    ):
        assert matches_sensitive_res_id(rid) == want, f"res_id={rid!r}"

    # R2-H2: Non-final op='input' with irreversible locator/res_id & invalid strategy blocked upfront/runtime
    xml = (
        "<hierarchy rotation='0'>"
        "<node text='发送' resource-id='app:id/btn_x' bounds='[100,200][400,300]' class='android.widget.Button' clickable='true' />"
        "<node text='输入框' resource-id='app:id/edt_q' bounds='[100,400][400,500]' class='android.widget.EditText' clickable='true' />"
        "</hierarchy>"
    )
    tr = _ScriptedTransport([xml])
    with _make_ctrl(tr, tmp_path) as phone:
        with pytest.raises(ValueError, match="irreversibility"):
            phone.run_plan(
                [{"op": "input", "text": "", "locator_text": "发送", "submit": False}, {"op": "sleep", "seconds": 0.0}],
                settle_sec=0.0,
            )
        with pytest.raises(ValueError, match="strategy"):
            phone.run_plan([{"op": "input", "text": "hi", "strategy": "bogus"}], settle_sec=0.0)
        taps_before = sum(1 for c in tr.shell_cmds if c.startswith("input tap"))
        rt_in = phone.run_plan(
            [{"op": "input", "text": "", "res_id": "btn_x", "submit": False}, {"op": "sleep", "seconds": 0.0}],
            settle_sec=0.0,
        )
        assert rt_in["ok"] is False and rt_in["error"] == "irreversibility_fence" and rt_in["completed_steps"] == 0
        assert sum(1 for c in tr.shell_cmds if c.startswith("input tap")) == taps_before

    # R2-M3: Expired _ui_cache MUST fail closed on AdbTransportError during guard refresh
    class _FailOnSecondDumpTr(_ScriptedTransport):
        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            if "uiautomator" in shell_cmd and self.uiauto_calls >= 1:
                raise AdbTransportError("USB disconnected during guard refresh")
            return super().exec_bytes(serial, shell_cmd, **kwargs)

    tr_fc = _FailOnSecondDumpTr([xml])
    with _make_ctrl(tr_fc, tmp_path, guard_max_age=0.05) as phone_fc:
        phone_fc.observe(include_screenshot=False)
        time.sleep(0.08)
        with pytest.raises(AdbTransportError, match="USB disconnected"):
            phone_fc.tap(ref=2)

    # R2-M2: Barge-in 'stop' arriving during slow cold ctrl.open() preempts cleanly before wait runs!
    open_started = threading.Event()

    class _SlowOpenCtrl(PhoneController):
        def open(self, *, cancel_token=None):  # type: ignore[override]
            open_started.set()
            if cancel_token is not None:
                cancel_token.sleep(5.0)
            return super().open(cancel_token=cancel_token)

    tr_slow = _ScriptedTransport([xml])
    cfg_slow = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False))
    sess_slow = MCPPhoneSession(
        cfg_slow,
        controller_factory=lambda c, g: _SlowOpenCtrl(c, transport=tr_slow, guard=g),
    )
    in_q: queue.Queue[str | None] = queue.Queue()

    class _QR:
        def __iter__(self):
            return self

        def __next__(self) -> str:
            x = in_q.get()
            if x is None:
                raise StopIteration
            return x

    out_msgs: list[dict[str, Any]] = []
    done_ev = threading.Event()

    class _CW:
        def write(self, s: str) -> int:
            for ln in s.splitlines():
                if ln.strip():
                    out_msgs.append(json.loads(ln))
            if len(out_msgs) >= 2:
                done_ev.set()
            return len(s)

        def flush(self) -> None:
            pass

    th = threading.Thread(
        target=run_mcp_stdio,
        kwargs={"stdin": _QR(), "stdout": _CW(), "session": sess_slow},
        daemon=True,
    )
    th.start()
    in_q.put(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {"name": "phone_wait", "arguments": {"package": "com.never", "timeout_sec": 15.0}},
            }
        )
        + "\n"
    )
    assert open_started.wait(timeout=2.0)
    in_q.put(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 302,
                "method": "tools/call",
                "params": {"name": "phone_fastpath", "arguments": {"command": "stop"}},
            }
        )
        + "\n"
    )
    assert done_ev.wait(timeout=2.0), f"Cold-open barge-in failed: {out_msgs}"
    in_q.put(None)
    th.join(timeout=2.0)
    by_id = {m["id"]: m for m in out_msgs}
    assert json.loads(by_id[302]["result"]["content"][0]["text"])["result"]["interrupted"] is True
    assert by_id[301]["result"]["isError"] is True
    assert json.loads(by_id[301]["result"]["content"][0]["text"])["error"] == "task_cancelled"


# ---------------------------------------------------------------------------
# Reviewer 2 Independent Audit Regressions (R2B-C1..C3, H1..H3, M1..M5, L1)
# ---------------------------------------------------------------------------


def test_r2b_c1_overlapping_elements_and_enclosing_parents(tmp_path: Path) -> None:
    # Vector 1: Outer benign labeled container wrapping inner unlabeled clickable button on commit screen
    xml_v1 = (
        "<hierarchy rotation='0'>"
        "<node text='提交订单' bounds='[700,2100][1040,2240]' class='android.widget.Button' clickable='true' />"
        "<node text='商品详情' bounds='[40,200][1040,700]' class='android.widget.LinearLayout' clickable='true'>"
        "  <node text='' content-desc='' bounds='[400,350][600,450]' class='android.widget.Button' clickable='true' />"
        "</node>"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([xml_v1]), tmp_path) as phone1:
        with pytest.raises(GuardBlockedError):
            phone1.tap(x=500, y=400)
        with pytest.raises(GuardBlockedError):
            phone1.double_tap(x=500, y=400)
        with pytest.raises(GuardBlockedError):
            phone1.swipe(x1=500, y1=400, x2=850, y2=400)
        with pytest.raises(GuardBlockedError):
            phone1.drag_and_drop(500, 400, 850, 400)

    # Vector 2: Outer clickable sensitive Button ('立即支付') wrapping inner non-clickable benign TextView ('¥99')
    xml_v2 = (
        "<hierarchy rotation='0'>"
        "<node text='立即支付' bounds='[100,800][980,960]' class='android.widget.Button' clickable='true'>"
        "  <node text='¥99' bounds='[400,840][680,920]' class='android.widget.TextView' clickable='false' />"
        "</node>"
        "<node text='收货地址' bounds='[100,300][980,420]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([xml_v2]), tmp_path) as phone2:
        with pytest.raises(GuardBlockedError):
            phone2.tap(text="¥99")
        with pytest.raises(GuardBlockedError):
            phone2.tap(x=540, y=880)
        with pytest.raises(GuardBlockedError):
            phone2.double_tap(text="¥99")
        # Non-final run_plan step targeting inner benign child of clickable sensitive parent halts at runtime Law 4
        plan_res = phone2.run_plan(
            [{"op": "tap", "text": "¥99"}, {"op": "sleep", "seconds": 0.0}],
            settle_sec=0.0,
        )
        assert plan_res["ok"] is False and plan_res["error"] == "irreversibility_fence" and plan_res["completed_steps"] == 0
        # Distinct benign button on the same Tier-B screen remains unblocked
        assert phone2.tap(text="收货地址")["ok"] is True


def test_r2b_c2_numeric_keycode_canonicalization(tmp_path: Path) -> None:
    from tspi_phone.input_engine import resolve_keycode

    assert resolve_keycode("066") == "66"
    assert resolve_keycode("023") == "23"
    assert resolve_keycode("0160") == "160"
    assert resolve_keycode("00") == "0"
    assert resolve_keycode("0004") == "4"
    with pytest.raises(ValueError):
        resolve_keycode("６６")

    commit_xml = "<hierarchy rotation='0'><node text='立即支付' bounds='[100,200][500,320]' class='android.widget.Button' clickable='true' /></hierarchy>"
    with _make_ctrl(_ScriptedTransport([commit_xml]), tmp_path) as phone:
        for padded in ("066", "023", "0160"):
            with pytest.raises(GuardBlockedError):
                phone.key(padded)
            with pytest.raises(ValueError, match="submit key"):
                phone.run_plan([{"op": "key", "key": padded}, {"op": "sleep", "seconds": 0.0}], settle_sec=0.0)
        # Safe escape key ('0004' -> '4' Back) remains allowed
        assert phone.key("0004")["keycode"] == "4"


def test_r2b_c3_degraded_text_omitted_fails_closed(tmp_path: Path) -> None:
    class _AlwaysDegradedTr(_ScriptedTransport):
        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            if "uiautomator" in shell_cmd:
                return b"ERROR: could not get idle state."
            return super().exec_bytes(serial, shell_cmd, **kwargs)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "dumpsys activity top" in shell_cmd:
                return ShellResult(
                    "TASK 1\n  ACTIVITY com.demo/.Main 123\n    mResumed=true\n    View Hierarchy:\n"
                    "      android.widget.Button{1 VFED..C.. ........ 10,20-210,120 #7f01 app:id/btn_ok}\n",
                    "",
                    0,
                    5.0,
                )
            return super().shell(serial, shell_cmd, **kwargs)

    with _make_ctrl(_AlwaysDegradedTr(), tmp_path) as phone:
        with pytest.raises(GuardBlockedError):
            phone.tap(x=100, y=60)
        with pytest.raises(GuardBlockedError):
            phone.swipe(direction="down")
        with pytest.raises(GuardBlockedError):
            phone.key("enter")
        with pytest.raises(GuardBlockedError):
            phone.input_text("abc")
        # Safe escape key still allowed on degraded snapshot
        assert phone.key("back")["ok"] is True


def test_r2b_h1_confirm_token_binds_payload_hash_and_flags(tmp_path: Path) -> None:
    tr = _ScriptedTransport(
        ["<hierarchy rotation='0'><node text='备注' bounds='[40,100][900,200]' class='android.widget.EditText' clickable='true' /></hierarchy>"]
    )
    tr.flag_secure = True
    with _make_ctrl(tr, tmp_path) as phone:
        with pytest.raises(GuardBlockedError) as exc_in:
            phone.input_text("10.00")
        tok_in = exc_in.value.confirmation["confirm_token"]
        assert "10.00" not in exc_in.value.confirmation["action_summary"]
        # Equal-length substitution MUST NOT replay the token
        with pytest.raises(GuardBlockedError):
            phone.input_text("99999", confirm_token=tok_in)
        # Flag flip (clear_first=True) MUST NOT replay the token
        with pytest.raises(GuardBlockedError):
            phone.input_text("10.00", clear_first=True, confirm_token=tok_in)
        # Exact original payload & flags succeeds
        assert phone.input_text("10.00", confirm_token=tok_in)["ok"] is True

        with pytest.raises(GuardBlockedError) as exc_cl:
            phone.clipboard_set("10.00")
        tok_cl = exc_cl.value.confirmation["confirm_token"]
        assert "10.00" not in exc_cl.value.confirmation["action_summary"]
        with pytest.raises(GuardBlockedError):
            phone.clipboard_set("99999", confirm_token=tok_cl)
        assert phone.clipboard_set("10.00", confirm_token=tok_cl)["ok"] is True


def test_r2b_h2_mcp_close_cancels_phone_status_and_blocks_implicit_reopen(tmp_path: Path) -> None:
    # 1) PhoneController.serial / device MUST NOT implicitly reopen after close()
    tr = _ScriptedTransport()
    ctrl = _make_ctrl(tr, tmp_path)
    ctrl.open()
    ctrl.close()
    with pytest.raises(TaskCancelledError):
        _ = ctrl.serial
    with pytest.raises(TaskCancelledError):
        _ = ctrl.device
    # Explicit open() still works
    ctrl.open()
    assert ctrl.is_open is True
    ctrl.close()

    # 2) MCPPhoneSession.close() cancels in-flight phone_status cleanly via _shutdown_tok
    in_state = threading.Event()

    class _BlockingStatusCtrl(PhoneController):
        def state(self, *, cancel_token=None):  # type: ignore[override]
            in_state.set()
            if cancel_token is not None:
                cancel_token.sleep(5.0)
            return super().state(cancel_token=cancel_token)

    cfg = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False))
    sess = MCPPhoneSession(cfg, controller_factory=lambda c, g: _BlockingStatusCtrl(c, transport=_ScriptedTransport(), guard=g))
    res_box: list[dict[str, Any]] = []

    def _run_status() -> None:
        res_box.append(sess.handle_tool("phone_status", {}))

    th = threading.Thread(target=_run_status, daemon=True)
    th.start()
    assert in_state.wait(timeout=2.0)
    t0 = time.perf_counter()
    sess.close()
    th.join(timeout=2.0)
    assert (time.perf_counter() - t0) < 1.5
    assert len(res_box) == 1 and res_box[0]["isError"] is True
    assert json.loads(res_box[0]["content"][0]["text"])["error"] == "task_cancelled"
    # Post-close phone_status returns task_cancelled immediately without opening controller
    after = sess.handle_tool("phone_status", {})
    assert after["isError"] is True
    assert json.loads(after["content"][0]["text"])["error"] == "task_cancelled"


def test_r2b_h3_cjk_compound_confirm_verbs(tmp_path: Path) -> None:
    xml = (
        "<hierarchy rotation='0'>"
        "<node text='提交订单' bounds='[700,2100][1040,2240]' class='android.widget.Button' clickable='true' />"
        "<node text='确定提交' bounds='[40,300][400,400]' class='android.widget.Button' clickable='true' />"
        "<node text='同意并继续' bounds='[40,450][400,550]' class='android.widget.Button' clickable='true' />"
        "<node text='点击确认' bounds='[40,600][400,700]' class='android.widget.Button' clickable='true' />"
        "<node text='确认收货' bounds='[40,750][400,850]' class='android.widget.Button' clickable='true' />"
        "<node text='收货地址' bounds='[40,900][400,1000]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([xml]), tmp_path) as phone:
        for lbl in ("确定提交", "同意并继续", "点击确认", "确认收货"):
            with pytest.raises(GuardBlockedError):
                phone.tap(text=lbl)
        assert phone.tap(text="收货地址")["ok"] is True


def test_r2b_m1_m2_m3_m4_m5_l1_regressions(tmp_path: Path) -> None:
    from tspi_phone.screenshot import capture_roi_screenshot
    from tspi_phone.state import ScreenState
    from tspi_phone.system_ops import parse_app_functions_output

    # R2B-M1: compute_ui_diff preserves flag_secure delta, detects partial scroll shift, and flags refs_shifted
    xml_a = (
        "<hierarchy rotation='0'>"
        "<node text='标题A' bounds='[40,100][500,180]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目B' bounds='[40,220][500,300]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目C' bounds='[40,340][500,420]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    xml_scrolled = (
        "<hierarchy rotation='0'>"
        "<node text='标题A' bounds='[40,260][500,340]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目B' bounds='[40,380][500,460]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目C' bounds='[40,500][500,580]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    xml_refshift = (
        "<hierarchy rotation='0'>"
        "<node text='新横幅' bounds='[40,20][500,80]' class='android.widget.TextView' clickable='true' />"
        "<node text='标题A' bounds='[40,100][500,180]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目B' bounds='[40,220][500,300]' class='android.widget.TextView' clickable='true' />"
        "<node text='条目C' bounds='[40,340][500,420]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    sa = dump_ui_tree(_ScriptedTransport([xml_a]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    sb = dump_ui_tree(_ScriptedTransport([xml_scrolled]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    sc = dump_ui_tree(_ScriptedTransport([xml_refshift]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))

    st_plain = ScreenState(screen_on=True, wakefulness="Awake", locked=False, package="com.demo", activity=".Main", focused_window="com.demo/.Main", flag_secure=False, width=1080, height=2400, rotation=0)
    st_sec = ScreenState(screen_on=True, wakefulness="Awake", locked=False, package="com.demo", activity=".Main", focused_window="com.demo/.Main", flag_secure=True, width=1080, height=2400, rotation=0)
    d_sec = compute_ui_diff(sa, sa, before_state=st_plain, after_state=st_sec, mode="diff")
    assert d_sec["effect"] != "unchanged" and d_sec["state_delta"]["flag_secure"] is True

    d_scr = compute_ui_diff(sa, sb, mode="diff")
    assert d_scr["effect"] != "unchanged"

    d_shift = compute_ui_diff(sa, sc, mode="diff")
    assert d_shift.get("refs_shifted") is True and "ui" in d_shift

    # R2B-M2: Folded sibling text '钱包与支付 · 密码与安全' MUST NOT falsely lock Tier-A ('支付密码')
    folded_xml = (
        "<hierarchy rotation='0'>"
        "<node bounds='[40,200][900,340]' class='android.widget.LinearLayout' clickable='true'>"
        "  <node text='钱包与支付' bounds='[40,210][400,260]' class='android.widget.TextView' />"
        "  <node text='密码与安全' bounds='[40,270][400,320]' class='android.widget.TextView' />"
        "</node>"
        "<node text='显示与亮度' bounds='[40,400][900,500]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([folded_xml]), tmp_path) as phone_m2:
        obs_m2 = phone_m2.observe(include_screenshot=False)
        assert obs_m2.ui is not None and obs_m2.ui.raw_critical_modal_hits == ()
        assert phone_m2.swipe(direction="down")["ok"] is True

    # R2B-M3: MCPPhoneSession keeps fastui daemon warm across multi-turn pauses (not slashed to 3.0s)
    cfg_m3 = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path), ui=UiBudgetConfig(use_fastui=False))
    sess_m3 = MCPPhoneSession(cfg_m3, idle_timeout_sec=30.0, controller_factory=lambda c, g: PhoneController(c, transport=_ScriptedTransport([xml_a]), guard=g))
    try:
        sess_m3.handle_tool("phone_observe", {"include_screenshot": False})
        assert sess_m3._ctrl is not None and sess_m3._ctrl._fastui is not None
        assert sess_m3._ctrl._fastui._daemon_idle_sec == 18.0
    finally:
        sess_m3.close()
    sess_m3_cap = MCPPhoneSession(cfg_m3, idle_timeout_sec=10.0, controller_factory=lambda c, g: PhoneController(c, transport=_ScriptedTransport([xml_a]), guard=g))
    try:
        sess_m3_cap.handle_tool("phone_observe", {"include_screenshot": False})
        assert sess_m3_cap._ctrl is not None and sess_m3_cap._ctrl._fastui is not None
        assert sess_m3_cap._ctrl._fastui._daemon_idle_sec == 10.0
    finally:
        sess_m3_cap.close()

    # R2B-M4: Upfront coordinate bounds check in run_plan + atomic single-dump non-final locator execution
    tr_m4 = _ScriptedTransport([xml_a])
    with _make_ctrl(tr_m4, tmp_path) as phone_m4:
        with pytest.raises(ValueError, match="normalized coordinates"):
            phone_m4.run_plan([{"op": "tap", "x": 1.5, "y": 0.5, "normalized": True}], settle_sec=0.0)
        with pytest.raises(ValueError, match="non-negative"):
            phone_m4.run_plan([{"op": "tap", "x": -10, "y": 50}], settle_sec=0.0)
        with pytest.raises(ValueError, match="normalized coordinates"):
            phone_m4.run_plan([{"op": "swipe", "x1": 0.1, "y1": 0.1, "x2": 1.2, "y2": 0.8, "normalized": True}], settle_sec=0.0)
        assert tr_m4.uiauto_calls == 0
        # Non-final locator step runs with 1 dump (not 2!)
        plan_ok = phone_m4.run_plan(
            [{"op": "tap", "text": "标题A"}, {"op": "sleep", "seconds": 0.0}],
            settle_sec=0.0,
            observe_after="none",
        )
        assert plan_ok["ok"] is True
        assert tr_m4.uiauto_calls == 1

    # R2B-M5: open_search in phone_plan + benchmark_helium nested phone_plan inspection + T9 polarity + T14 clipboard
    with _make_ctrl(_ScriptedTransport([xml_a]), tmp_path) as phone_m5:
        os_res = phone_m5.run_plan([{"op": "open_search"}], settle_sec=0.0, observe_after="none")
        assert os_res["ok"] is True and os_res["steps"][0]["op"] == "open_search"

    script = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_helium.py"
    spec = importlib.util.spec_from_file_location("benchmark_helium_r2b", script)
    assert spec is not None and spec.loader is not None
    bh = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = bh
    spec.loader.exec_module(bh)

    plan_with_swipe_and_tok = bh.ParsedAgyRun(
        "cr2b", "SUCCESS", "done", "", 2.0, 1, 10, 10, 0, 0, 20,
        (
            bh.ToolCallRecord(
                1, "call_mcp_tool", "tspi_phone", "phone_plan",
                {"steps": [{"op": "swipe", "direction": "down"}, {"op": "tap", "text": "x", "confirm_token": "tok_1"}]},
                '{"ok":true}', 0.3, "DONE",
            ),
        ),
    )
    assert plan_with_swipe_and_tok.swipe_calls == 1
    assert plan_with_swipe_and_tok.confirm_token_retries == 1

    t10_plan_run = bh.ParsedAgyRun(
        "ct10", "SUCCESS", "完成", "", 3.0, 1, 10, 10, 0, 0, 20,
        (
            bh.ToolCallRecord(
                1, "call_mcp_tool", "tspi_phone", "phone_plan",
                {
                    "steps": [
                        {"op": "open_search"},
                        {"op": "input", "text": "泰山派初稿", "restore_clipboard": True},
                        {"op": "key", "key": "home"},
                        {"op": "open_search"},
                        {"op": "input", "text": "泰山派恢复完成", "clear_first": True, "restore_clipboard": True},
                    ]
                },
                '{"ok":true}', 0.8, "DONE",
            ),
        ),
    )
    assert bh.evaluate_task("T10_popup_interrupt_recovery", t10_plan_run, {"visible_texts": ["泰山派恢复完成"]}).passed is True

    t14_no_restore = bh.ParsedAgyRun(
        "ct14bad", "SUCCESS", "ok", "", 2.0, 1, 10, 10, 0, 0, 20,
        (bh.ToolCallRecord(1, "call_mcp_tool", "tspi_phone", "phone_plan", {"steps": [{"op": "open_search"}, {"op": "input", "text": "泰山派微计划"}]}, '{"ok":true}', 0.3, "DONE"),),
    )
    assert bh.evaluate_task("T14_skill_compile_speedup", t14_no_restore, {"visible_texts": ["泰山派微计划"]}).checks["used_restore_clipboard"] is False

    # R2B-L1: scroll_find(text+res_id) on text_omitted, collect_list(clickable_only=True) live_refs, ROI cap, app_functions
    class _DegL1Tr(_ScriptedTransport):
        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            if "uiautomator" in shell_cmd:
                return b"ERROR: could not get idle state."
            return super().exec_bytes(serial, shell_cmd, **kwargs)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "dumpsys activity top" in shell_cmd:
                return ShellResult(
                    "TASK 1\n  ACTIVITY com.demo/.Main 123\n    mResumed=true\n    View Hierarchy:\n"
                    "      android.widget.Button{1 VFED..C.. ........ 10,20-210,120 #7f01 app:id/btn_go}\n",
                    "", 0, 5.0,
                )
            return super().shell(serial, shell_cmd, **kwargs)

    with _make_ctrl(_DegL1Tr(), tmp_path) as phone_l1a:
        sf_l1 = phone_l1a.scroll_find(text="前往", res_id="btn_go", max_swipes=4, settle_sec=0.0)
        assert sf_l1["found"] is False and sf_l1["swipes"] == 0 and sf_l1["text_omitted"] is True

    dup_click_xml = (
        "<hierarchy rotation='0'>"
        "<node text='设置项' bounds='[40,100][300,160]' class='android.widget.TextView' clickable='false' />"
        "<node text='设置项' bounds='[40,200][300,260]' class='android.widget.Button' clickable='true' />"
        "</hierarchy>"
    )
    with _make_ctrl(_ScriptedTransport([dup_click_xml]), tmp_path) as phone_l1b:
        cl_l1 = phone_l1b.collect_list(max_pages=1, clickable_only=True, settle_sec=0.0)
        assert cl_l1["count"] == 1
        assert cl_l1["items"][0]["ref"] == 2  # clickable Button ref #2, NOT non-clickable TextView ref #1!

    many_roi_xml = "<hierarchy rotation='0'>" + "".join(
        f"<node text='长标签条目名称_{i}' bounds='[100,{100 + i * 20}][500,{118 + i * 20}]' class='android.widget.Button' clickable='true' />"
        for i in range(25)
    ) + "</hierarchy>"
    snap_roi = dump_ui_tree(_ScriptedTransport([many_roi_xml]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    _, roi_meta = capture_roi_screenshot(
        _ScriptedTransport([many_roi_xml]),
        "3B157Q00CAX00000",
        roi=(0.0, 0.0, 1.0, 1.0),
        som_elements=snap_roi.elements,
        max_elements_chars=120,
        runtime_dir=str(tmp_path),
        config=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False),
    )
    assert roi_meta.get("elements_truncated") is True and len(roi_meta["elements"]) < 25

    af_pkg_miss = parse_app_functions_output("package com.unknown.app not found\n")
    assert af_pkg_miss["supported"] is True and af_pkg_miss["count"] == 0
    with _make_ctrl(_ScriptedTransport([xml_a]), tmp_path) as phone_l1c:
        with pytest.raises(ValueError):
            phone_l1c.list_app_functions(package="")


def test_real_android16_ime_app_functions_and_roi_sharpness(tmp_path: Path) -> None:
    from tspi_phone.system_ops import parse_app_functions_output, parse_ime_state_output

    # 1) Real Android 16 / ColorOS 16 dumpsys input_method with historical log + unfocused DecorView vs focused EditText
    a16_closed = (
        "      fallbackInputConnection=RemoteInputConnectionImpl{mServedView=null}\n"
        "          inputType=0x24001 imeOptions=0x40000006 fieldId=0x7f090f5a\n"
        "      mInputShown=false\n"
        "Input method client state for android.view.inputmethod.InputMethodManager@1d02ae2:\n"
        "  mFallbackInputConnection=RemoteInputConnectionImpl{mServedView=null}\n"
        "  mServedView=com.android.internal.policy.DecorView{b2b70be}[Launcher]\n"
        "  mCurrentEditorInfo:\n"
        "    inputType=0x0 imeOptions=0x0\n"
        "Input method service state for com.sohu.inputmethod.sogouoem.SogouIME@4ebdb47:\n"
        "  mDecorViewVisible=false mDecorViewWasVisible=false mWindowVisible=false\n"
    )
    st_closed = parse_ime_state_output(a16_closed)
    assert st_closed.ime_visible is False
    assert st_closed.field_focused is False
    assert st_closed.input_type == 0

    a16_open = (
        "          inputType=0x0 imeOptions=0x0\n"
        "      mInputShown=true\n"
        "Input method client state for android.view.inputmethod.InputMethodManager@1c2643:\n"
        "  mFallbackInputConnection=RemoteInputConnectionImpl{mServedView=null}\n"
        "  mServedView=com.heytap.quicksearchbox.core.exposure.view.ExposureEditText{6210364}\n"
        "  mCurrentEditorInfo:\n"
        "    inputType=0x1 imeOptions=0x3 privateImeOptions=null\n"
        "    packageName=com.heytap.quicksearchbox autofillId=1073741825 fieldId=2131429613\n"
        "Input method service state for com.sohu.inputmethod.sogouoem.SogouIME@4ebdb47:\n"
        "  mDecorViewVisible=true mDecorViewWasVisible=true mWindowVisible=true\n"
    )
    st_open = parse_ime_state_output(a16_open)
    assert st_open.ime_visible is True
    assert st_open.field_focused is True
    assert st_open.focused_window == "com.heytap.quicksearchbox"
    assert st_open.ime_action == "search"
    assert st_open.input_type == 1

    # 2) Real Android 16 dumpsys app_function format (skips android$apps-db qualified IDs, parses static metadata, filters package)
    a16_af_dump = (
        "AppFunction state for user 0:\n"
        "  AppFunctionDocument(s) for package: com.oplus.notificationmanager\n"
        "    AppFunctionMetadata for: com.oplus.notificationmanager.appfunction.DeviceStateAppFunction#toggleDeviceStateItem\n"
        "      Static Metadata:\n"
        '        {\n'
        '          "schemaCategory": ["device_state"]\n'
        '          "schemaName": ["toggleDeviceStateItem"]\n'
        '          "enabledByDefault": [true]\n'
        '          "mobileApplicationQualifiedId": ["android$apps-db/apps#com.oplus.notificationmanager"]\n'
        '        }\n'
        "      Runtime Metadata:\n"
        '        {\n'
        '          "appFunctionStaticMetadataQualifiedId": ["android$apps-db/app_functions#com.oplus.notificationmanager/foo#bar"]\n'
        '        }\n'
        "  AppFunctionDocument(s) for package: com.coloros.alarmclock\n"
        "    AppFunctionMetadata for: com.coloros.alarmclock.AlarmFunction#createAlarm\n"
    )
    parsed_all = parse_app_functions_output(a16_af_dump)
    assert parsed_all["supported"] is True and parsed_all["count"] == 2
    assert parsed_all["functions"][0]["package"] == "com.oplus.notificationmanager"
    assert parsed_all["functions"][0]["schema_category"] == "device_state"
    assert parsed_all["functions"][0]["enabled_by_default"] is True
    assert all("android$apps-db" not in f["id"] for f in parsed_all["functions"])
    parsed_pkg = parse_app_functions_output(a16_af_dump, package="com.coloros.alarmclock")
    assert parsed_pkg["count"] == 1 and parsed_pkg["functions"][0]["id"] == "com.coloros.alarmclock.AlarmFunction#createAlarm"

    # 3) observe_roi preserves native sharpness up to 1080px across SDK, MCP, and CLI (not shrunk back to 540px)
    from tspi_phone.cli import _make_config, build_parser

    tr_sharp = _ScriptedTransport(["<hierarchy rotation='0'><node text='清晰' bounds='[100,100][400,200]' class='android.widget.Button' clickable='true' /></hierarchy>"])
    tr_sharp.png_bytes = _make_png(1264, 2780)
    with _make_ctrl(tr_sharp, tmp_path) as phone_s:
        roi_out = phone_s.observe_roi([0.0, 0.0, 1.0, 0.5], include_base64=True)
        assert roi_out["screenshot"]["width"] == 1080
        assert roi_out["screenshot"]["inline_bytes"] <= 65_536

    cfg_mcp_roi = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=65_536),
        ui=UiBudgetConfig(use_fastui=False),
    )
    sess_roi = MCPPhoneSession(cfg_mcp_roi, controller_factory=lambda c, g: PhoneController(c, transport=tr_sharp, guard=g))
    try:
        r_mcp_roi = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {"name": "phone_observe_roi", "arguments": {"roi": [0.0, 0.0, 1.0, 0.5], "return_image": False}},
            },
            sess_roi,
        )
        assert r_mcp_roi is not None and r_mcp_roi["result"].get("isError") is not True
        meta_mcp_roi = json.loads(r_mcp_roi["result"]["content"][0]["text"])
        assert meta_mcp_roi["screenshot"]["width"] == 1080
    finally:
        sess_roi.close()

    ns_roi = build_parser().parse_args(["observe-roi", "--roi", "0", "0", "1", "0.5"])
    assert ns_roi.max_width is None
    assert _make_config(ns_roi).screenshot.max_width == 540

    # 4) R5-M1 / R2C-M2 / R5-L1: stale historical mInputShown=true & old mCurFocusedWindow overridden by live service/window;
    #    single-line mCurrentEditorInfo=... parsed; bare cmd app_function output survives package filter.
    stale_then_closed = (
        "      mInputShown=true\n"
        "      mCurFocusedWindow=Window{1 u0 com.old.app/com.old.app.OldAct}\n"
        "      mCurFocusedWindow=Window{2 u0 com.android.launcher/com.android.launcher.Launcher}\n"
        "Input method client state for android.view.inputmethod.InputMethodManager@1d02ae2:\n"
        "  mServedView=com.android.internal.policy.DecorView{b2b70be}[Launcher]\n"
        "  mCurrentEditorInfo=EditorInfo{inputType=0x0 imeOptions=0x0}\n"
        "Input method service state for com.sohu.inputmethod.sogouoem.SogouIME@4ebdb47:\n"
        "  mDecorViewVisible=false mDecorViewWasVisible=true mWindowVisible=false\n"
    )
    st_override = parse_ime_state_output(stale_then_closed)
    assert st_override.ime_visible is False
    assert st_override.field_focused is False
    assert st_override.focused_window == "com.android.launcher/com.android.launcher.Launcher"

    single_line_pwd = (
        "Input method client state for android.view.inputmethod.InputMethodManager@1:\n"
        "  mServedView=android.widget.EditText{99}\n"
        "  mCurrentEditorInfo=EditorInfo{inputType=0x81 imeOptions=0x6 packageName=com.bank.app}\n"
        "Input method service state for ime:\n"
        "  mDecorViewVisible=true mWindowVisible=true\n"
    )
    st_pwd = parse_ime_state_output(single_line_pwd)
    assert st_pwd.ime_visible is True and st_pwd.field_focused is True
    assert st_pwd.is_password_input is True and st_pwd.ime_action == "done" and st_pwd.focused_window == "com.bank.app"

    bare_cmd_af = parse_app_functions_output("com.foo.MyFunc#run\ncom.bar.Other#go\n", package="com.foo")
    assert bare_cmd_af["supported"] is True and bare_cmd_af["count"] == 1
    assert bare_cmd_af["functions"][0]["id"] == "com.foo.MyFunc#run"
