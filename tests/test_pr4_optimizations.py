"""Unit tests for PR #4 optimizations: parallel observe, UI folding, spoken FastPath, SoM, and bug fixes."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

from tspi_phone.cli import build_parser, main as cli_main
from tspi_phone.config import PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import AdbTransportError, GuardBlockedError, TaskCancelledError
from tspi_phone.fastpath import FastPathRouter, is_interrupt_command, normalize_spoken_command
from tspi_phone.mcp_server import MCPPhoneSession
from tspi_phone.screenshot import Image, capture_pil_image, render_som_overlay
from tspi_phone.tasks import CancellationToken, TaskController
from tspi_phone.transport import AdbTransport, ShellResult
from tspi_phone.ui_tree import UiElement, parse_uiautomator_xml


# ---------------------------------------------------------------------------
# 1. UI Tree semantic folding & center omission
# ---------------------------------------------------------------------------


def test_ui_tree_semantic_folding_and_center_omission() -> None:
    xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
        "<hierarchy rotation='0'>"
        "  <node text='' content-desc='' class='android.widget.FrameLayout' bounds='[0,0][1264,2780]' clickable='true'>"
        "    <node text='' content-desc='' resource-id='app:id/todo_card' class='android.widget.RelativeLayout' "
        "          bounds='[40,200][1220,380]' clickable='true'>"
        "      <node text='实习报告' content-desc='' class='android.widget.TextView' bounds='[80,230][500,300]' clickable='false' />"
        "      <node text='今天截止' content-desc='' class='android.widget.TextView' bounds='[80,310][400,360]' clickable='false' />"
        "      <node text='删除' content-desc='' class='android.widget.Button' bounds='[1020,240][1180,340]' clickable='true' />"
        "    </node>"
        "    <node text='' content-desc='' resource-id='app:id/pay_card' class='android.widget.LinearLayout' "
        "          bounds='[40,420][1220,620]' clickable='true'>"
        f"      <node text='{'超长商品标题' * 16}' content-desc='' class='android.widget.TextView' bounds='[60,440][1180,520]' clickable='false' />"
        "      <node text='立即支付' content-desc='' class='android.widget.TextView' bounds='[60,540][300,600]' clickable='false' />"
        "    </node>"
        "    <node text='' content-desc='' resource-id='app:id/pw_row' class='android.widget.LinearLayout' "
        "          bounds='[40,660][1220,800]' clickable='true'>"
        "      <node text='支付密码' content-desc='' class='android.widget.TextView' bounds='[60,680][300,740]' clickable='false' />"
        "      <node text='' content-desc='' class='android.widget.EditText' bounds='[320,680][1180,780]' clickable='true' password='true' />"
        "    </node>"
        "  </node>"
        "</hierarchy>"
    )
    elements, raw_nodes, truncated = parse_uiautomator_xml(xml)
    assert raw_nodes == 11
    assert truncated is False

    # Guardrail #1: full-screen clickable backdrop [0,0][1264,2780] did NOT absorb screen content
    assert all(el.bounds != (0, 0, 1264, 2780) or el.text == "" for el in elements)

    # Todo card folded its two non-interactive labels into one clickable parent and kept inline "删除" button separate
    todo_cards = [el for el in elements if el.res_id == "todo_card"]
    assert len(todo_cards) == 1
    assert todo_cards[0].text == "实习报告 · 今天截止"
    assert todo_cards[0].clickable is True
    assert todo_cards[0].center == (630, 290)  # Python property intact
    compact_card = todo_cards[0].compact_dict()
    assert "center" not in compact_card  # Redundant center omitted from JSON
    assert "bounds" in compact_card
    # Suppressed child TextViews must not appear separately
    assert not any(el.text == "实习报告" and not el.clickable for el in elements)
    assert not any(el.text == "今天截止" and not el.clickable for el in elements)
    # Guardrail #2: inline clickable Button stays its own independent #ref
    assert any(el.text == "删除" and el.clickable for el in elements)

    # Guardrail #3: pay_card exceeded 96-char lossless cap -> unfolded so "立即支付" is NEVER lost for ActionGuard
    assert any(el.text == "立即支付" for el in elements)

    # Guardrail #2 (password): password EditText inside clickable row stays independent
    assert any(el.password and el.editable for el in elements)


# ---------------------------------------------------------------------------
# 2. Spoken Chinese & Short-Video FastPathRouter + Greedy Trap + Lock-Free MCP
# ---------------------------------------------------------------------------


def test_fastpath_spoken_normalization_short_video_and_anti_greedy(tmp_path: Path) -> None:
    class _FpTransport(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)
            self.secure = False
            self.cmds: list[str] = []

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            return b"<hierarchy rotation='0'></hierarchy>"

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            self.cmds.append(shell_cmd)
            if "===WM===" in shell_cmd:
                fl = "fl=SECURE" if self.secure else "fl=HARDWARE_ACCELERATED"
                return ShellResult(
                    f"===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    f"===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{{1 u0 com.ss.android.ugc.aweme/.Main}}\n"
                    f"===WIN===\n  Window #1 Window{{1 u0 com.ss.android.ugc.aweme/Main}}:\n    {fl}\n    isOnScreen=true\n"
                    f"  mCurrentFocus=Window{{1 u0 com.ss.android.ugc.aweme/Main}}\n===END===\n",
                    "",
                    0,
                    2.0,
                )
            return ShellResult("Status: ok\n", "", 0, 2.0)

    tr = _FpTransport()
    cfg = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path / "run"), cache_dir=str(tmp_path / "cache"))
    tc = TaskController()
    with PhoneController(cfg, transport=tr) as ctrl:
        router = FastPathRouter(ctrl, task_controller=tc)

        # Normalization helper
        assert normalize_spoken_command("请帮我停一下吧！") == "停"
        assert is_interrupt_command("停一下") is True
        assert is_interrupt_command("帮我停一下") is True

        # User-reported spoken hits
        for cmd, exp_action in [
            ("下一个视频", "swipe"),
            ("刷下一个", "swipe"),
            ("下一个", "swipe"),
            ("双击点赞", "double_tap"),
            ("音量调大一点", "key"),
            ("声音大点", "key"),
            ("帮我打开微信", "launch_app"),
            ("返回桌面", "key"),
            ("停一下", "interrupt"),
            ("请帮我返回一下", "key"),
        ]:
            hit = router.match(cmd)
            assert hit is not None, f"Expected L0 hit for {cmd!r}"
            assert hit.action == exp_action, f"{cmd!r} matched {hit.action}, expected {exp_action}"

        # Short-video direction check: next video -> swipe(direction="down") -> finger swipes upward (y1 > y2)
        res_next = router.execute("下一个视频")
        assert res_next.executed is True
        assert res_next.result["from"][1] > res_next.result["to"][1]

        # Double-tap like executes double_tap(0.5, 0.5, normalized=True) and respects ActionGuard
        res_dt = router.execute("双击点赞")
        assert res_dt.executed is True
        assert res_dt.result["action"] == "double_tap"

        tr.secure = True
        with pytest.raises(GuardBlockedError):
            router.execute("双击点赞")
        tr.secure = False

        # Anti-greedy & safety misses (MUST return None to slow brain)
        for non_l0 in (
            "点个赞",
            "点赞",
            "帮我打开微信给张三发消息",
            "打开微信发消息",
            "把蓝牙关掉",
            "帮我给张三发微信",
            "打开不存在的随便什么东西",
        ):
            assert router.match(non_l0) is None, f"Expected None (slow brain) for {non_l0!r}"

    # MCP lock-free interrupt recognizes spoken "停一下" without touching controller
    sess = MCPPhoneSession(cfg)
    try:
        tok = sess.tasks.begin_task("active_voice_task")
        resp = sess.handle_tool("phone_fastpath", {"command": "帮我停一下！"})
        body = json.loads(resp["content"][0]["text"])
        assert body["result"]["interrupted"] is True
        assert tok.is_cancelled is True
    finally:
        sess.close()


# ---------------------------------------------------------------------------
# 3. Parallel observe(), sibling cancellation, and Set-of-Mark (SoM) overlay
# ---------------------------------------------------------------------------


def test_parallel_observe_concurrency_sibling_cancel_and_som_overlay(tmp_path: Path) -> None:
    class _ParallelTransport(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)
            self.delay_state = 0.12
            self.delay_ui = 0.14
            self.delay_shot = 0.12
            self.fail_shot_fast = False
            self.ui_cancelled = threading.Event()

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

        def push(self, serial: str, local_path: str, remote_path: str, **kwargs) -> None:  # type: ignore[override]
            return

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            tok = kwargs.get("cancel_token")
            if "===WM===" in shell_cmd:
                if tok is not None:
                    tok.sleep(self.delay_state)
                else:
                    time.sleep(self.delay_state)
                return ShellResult(
                    "===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    "===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{1 u0 com.demo/.Main}\n"
                    "===WIN===\n  mCurrentFocus=Window{1 u0 com.demo/Main}\n===END===\n",
                    "",
                    0,
                    10.0,
                )
            if "TspiFastUi" in shell_cmd:
                try:
                    if tok is not None:
                        tok.sleep(self.delay_ui)
                    else:
                        time.sleep(self.delay_ui)
                except TaskCancelledError:
                    self.ui_cancelled.set()
                    raise
                return ShellResult(
                    "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
                    "<hierarchy rotation='0'>"
                    "<node text='搜索' resource-id='app:id/s' class='android.widget.Button' bounds='[100,200][600,360]' clickable='true' />"
                    "<node text='设置' resource-id='app:id/g' class='android.widget.Button' bounds='[640,200][1160,360]' clickable='true' />"
                    "</hierarchy>",
                    "",
                    0,
                    10.0,
                )
            return ShellResult("ro.product.model=RMX5090\nro.build.version.sdk=36\nro.product.cpu.abi=arm64-v8a\nPhysical size: 1264x2780\n", "", 0, 2.0)

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            tok = kwargs.get("cancel_token")
            if self.fail_shot_fast:
                time.sleep(0.02)
                raise AdbTransportError("FLAG_SECURE empty screen", details={"flag_secure_suspected": True})
            if tok is not None:
                tok.sleep(self.delay_shot)
            else:
                time.sleep(self.delay_shot)
            # Valid 120x260 RGBA raw screencap so scaled SoM boxes have positive height
            return struct.pack("<IIII", 120, 260, 1, 0) + (b"\x30\x50\x70\xff" * (120 * 260))

    tr = _ParallelTransport()
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "run"),
        cache_dir=str(tmp_path / "cache"),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=True, max_width=540),
    )
    with PhoneController(cfg, transport=tr) as ctrl:
        # Warm capabilities first so observe measures pure concurrent state + ui + screenshot
        ctrl.capabilities()
        t0 = time.perf_counter()
        obs = ctrl.observe(include_screenshot=True, include_base64=True, annotate_som=True, force_refresh=True)
        elapsed = time.perf_counter() - t0
        # Sequential would take >= 0.38s (0.12 + 0.14 + 0.12); concurrent finishes near max (~0.14s)
        assert elapsed < 0.32, f"Expected parallel observe < 0.32s, took {elapsed:.3f}s"
        assert obs.ui is not None and len(obs.ui.elements) == 2
        assert obs.screenshot is not None
        assert obs.screenshot.inline_bytes is not None and obs.screenshot.inline_bytes <= 98_304
        if Image is not None:
            assert obs.screenshot.annotated_som is True
            assert obs.screenshot.as_dict()["annotated_som"] is True

        # Sibling failure aborts slow UI worker immediately and writes ZERO auto-temp files
        tr.fail_shot_fast = True
        tr.delay_ui = 2.0
        tr.ui_cancelled.clear()
        t_fail = time.perf_counter()
        with pytest.raises(AdbTransportError, match="FLAG_SECURE"):
            ctrl.observe(include_screenshot=True, force_refresh=True)
        assert (time.perf_counter() - t_fail) < 0.5
        assert tr.ui_cancelled.is_set()

    # Landscape orientation parity + standalone render_som_overlay check
    if Image is not None:
        base_img = Image.new("RGB", (540, 240), color=(240, 240, 240))
        el = UiElement(ref=1, text="Play", desc="", res_id="", cls="Button", bounds=(100, 100, 500, 300), clickable=True)
        out_img, drew = render_som_overlay(base_img, [el], 2780, 1264)
        assert drew is True
        assert out_img.tobytes() != base_img.tobytes()

        # fastcap landscape swap check: portrait capabilities (1264x2780) vs landscape frame (540x245)
        class _LandFastcapTr(AdbTransport):
            def __init__(self) -> None:
                super().__init__(auto_start_server=False)

            def push(self, serial: str, local_path: str, remote_path: str, **kwargs) -> None:  # type: ignore[override]
                return

            def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
                return ShellResult("", "", 0, 1.0)

            def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
                return b"FCAP" + struct.pack("<III", 10, 4, 3) + (b"\x11\x22\x33" * 40)

        from tspi_phone.discovery import PhoneCapabilities
        from tspi_phone.screenshot import FastcapSession

        fake_bin = tmp_path / "fastcap-land"
        fake_bin.write_bytes(b"ELF")
        ltr = _LandFastcapTr()
        lsess = FastcapSession(ltr, "3B157Q00CAX00000", cache_dir=str(tmp_path))
        lsess._remote_path = "/data/local/tmp/tspi_fastcap_test"
        caps = PhoneCapabilities(serial="3B157Q00CAX00000", abi="arm64-v8a", width=1264, height=2780)
        im, _, ow, oh, method = capture_pil_image(
            ltr,
            "3B157Q00CAX00000",
            config=ScreenshotConfig(use_fastcap=True),
            capabilities=caps,
            fastcap_session=lsess,
        )
        assert method == "fastcap" and im is not None
        assert (ow, oh) == (2780, 1264)


# ---------------------------------------------------------------------------
# 4. Bug fixes: transport clean-EOF cancel, CLI --json & devices error, launch_app SecurityException
# ---------------------------------------------------------------------------


def test_transport_clean_eof_cancellation_cli_flags_and_launch_security_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1) Transport clean-EOF cancellation: server closes socket cleanly right after cancel
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _serve() -> None:
        for _ in range(2):
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                n1 = int(conn.recv(4).decode("ascii"), 16)
                _ = conn.recv(n1)
                conn.sendall(b"OKAY")
                n2 = int(conn.recv(4).decode("ascii"), 16)
                _ = conn.recv(n2)
                conn.sendall(b"OKAY")
                time.sleep(0.08)
                conn.close()  # Clean EOF (no error!)
            except OSError:
                pass

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    try:
        tr = AdbTransport(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=3.0)
        tok1 = CancellationToken()
        threading.Timer(0.02, lambda: tok1.cancel("barge_in")).start()
        with pytest.raises(TaskCancelledError):
            tr.exec_bytes("3B157Q00CAX00000", "slow", timeout_sec=3.0, cancel_token=tok1)

        tok2 = CancellationToken()
        threading.Timer(0.02, lambda: tok2.cancel("barge_in")).start()
        with pytest.raises(TaskCancelledError):
            tr.shell("3B157Q00CAX00000", "slow", timeout_sec=3.0, cancel_token=tok2)
    finally:
        srv.close()
        th.join(timeout=1.0)

    # 2) CLI root --json is NOT clobbered by subparser and `ui --mode auto` + `observe --som` parse cleanly
    parser = build_parser()
    ns1 = parser.parse_args(["--json", "devices"])
    assert ns1.as_json is True
    ns2 = parser.parse_args(["observe", "--som", "--json"])
    assert ns2.annotate_som is True and ns2.as_json is True
    ns3 = parser.parse_args(["ui", "--mode", "auto"])
    assert ns3.mode == "auto"

    # CLI `devices` handles PhoneError gracefully (JSON + exit code 1, no traceback)
    monkeypatch.setattr("tspi_phone.cli.list_devices", lambda *a, **kw: (_ for _ in ()).throw(AdbTransportError("adb down")))
    rc = cli_main(["--json", "devices"])
    assert rc == 1
    err_json = json.loads(capsys.readouterr().out)
    assert err_json["ok"] is False and err_json["error"] == "adb_transport_error"

    # 3) launch_app detects SecurityException even when exit_code == 0
    class _SecLaunchTransport(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            return b"<hierarchy rotation='0'></hierarchy>"

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "===WM===" in shell_cmd:
                return ShellResult(
                    "===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    "===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{1 u0 com.android.launcher/.Launcher}\n"
                    "===WIN===\n  mCurrentFocus=Window{1 u0 com.android.launcher/Launcher}\n===END===\n",
                    "",
                    0,
                    1.0,
                )
            return ShellResult("java.lang.SecurityException: Permission Denial: starting Intent\n", "", 0, 2.0)

    cfg = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path / "r_sec"), cache_dir=str(tmp_path / "c_sec"))
    with PhoneController(cfg, transport=_SecLaunchTransport()) as ctrl:
        with pytest.raises(AdbTransportError, match="Failed to launch app"):
            ctrl.launch_app("com.example.private/.HiddenActivity")

    # 4) GuardBlockedError.to_response_dict() consistent flat payload
    gerr = GuardBlockedError("blocked", confirmation={"confirm_token": "tok123", "reasons": ["payment"]})
    resp = gerr.to_response_dict()
    assert resp["ok"] is False
    assert resp["error"] == "confirmation_required"
    assert resp["confirm_token"] == "tok123"


def test_r1_fixes_interrupt_parity_midframe_eof_desc_folding_guard_and_thread_start_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tspi_phone.fastpath import _EXACT_COMMAND_MAP
    from tspi_phone.guard import ActionGuard
    from tspi_phone.state import ScreenState
    from tspi_phone.ui_tree import UiSnapshot

    # B1: Every interrupt command in _EXACT_COMMAND_MAP (including "等一下") works in bare & polite-wrapped forms
    for key, (act, _) in _EXACT_COMMAND_MAP.items():
        if act != "interrupt":
            continue
        for variant in (key, f"请{key}", f"帮我{key}", f"{key}吧", f"请帮我{key}吧！"):
            assert is_interrupt_command(variant) is True, f"is_interrupt_command failed for {variant!r}"

    # M2: _SETTING_CMD_RE validates target so trailing polite fillers fall through to normalized form and unknown fails cleanly
    class _DummyTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

    cfg_d = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path / "rd"), cache_dir=str(tmp_path / "cd"))
    with PhoneController(cfg_d, transport=_DummyTr()) as ctrl_d:
        router = FastPathRouter(ctrl_d)
        hit_bt = router.match("setting:bluetooth please")
        assert hit_bt is not None and hit_bt.action == "open_setting" and hit_bt.args["setting"] == "bluetooth"
        hit_zh = router.match("setting:蓝牙一下")
        assert hit_zh is not None and hit_zh.action == "open_setting" and hit_zh.args["setting"] == "蓝牙"
        assert router.match("setting:unknown stuff") is None

    # B3 + M1 + M3: Preserve child content-desc & unique resource-id, compute root_area across whole tree,
    # and match folded "Confirm · Payment" in ActionGuard.
    xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
        "<hierarchy rotation='0'>"
        "  <node text='' content-desc='' class='android.widget.FrameLayout' bounds=''>"
        "    <node text='' content-desc='' class='android.widget.FrameLayout' bounds='[0,0][1264,2780]' clickable='true'>"
        "      <node text='' content-desc='' class='android.widget.FrameLayout' bounds='[20,80][160,200]' clickable='true'>"
        "        <node text='' content-desc='搜索' resource-id='com.app:id/icon_search' class='android.widget.ImageView' bounds='[40,100][140,180]' clickable='false' />"
        "      </node>"
        "      <node text='' content-desc='' class='android.widget.LinearLayout' bounds='[100,400][800,520]' clickable='true'>"
        "        <node text='Confirm' content-desc='' class='android.widget.TextView' bounds='[120,420][400,500]' clickable='false' />"
        "        <node text='Payment' content-desc='' class='android.widget.TextView' bounds='[410,420][760,500]' clickable='false' />"
        "      </node>"
        "    </node>"
        "  </node>"
        "</hierarchy>"
    )
    els, _, _ = parse_uiautomator_xml(xml)
    snap = UiSnapshot(
        mode="full", elements=tuple(els), total_raw_nodes=6, pruned_nodes=0, truncated=False, elapsed_ms=1.0, timestamp=1.0
    )
    # M1: full-screen backdrop under empty-bounds wrapper did NOT absorb child buttons
    assert all(el.bounds != (0, 0, 1264, 2780) or not el.text for el in els)
    # B3: desc= and res_id= locators both work on folded ImageView icon
    by_desc = snap.find_matches(desc="搜索")
    by_rid = snap.find_matches(res_id="icon_search")
    assert len(by_desc) == 1 and by_desc[0].clickable is True and by_desc[0].text == ""
    assert len(by_rid) == 1 and by_rid[0].desc == "搜索"
    # M3: split "Confirm" + "Payment" -> "Confirm · Payment" STILL blocks in ActionGuard
    guard = ActionGuard()
    st = ScreenState(package="com.shop.app", activity="com.shop.app/.Checkout", screen_on=True, locked=False)
    pay_btn = snap.find_matches(text="Confirm")[0]
    risk, _ = guard.assess_risk(action_kind="tap", action_target="ref", state=st, target_element=pay_btn, ui_snapshot=snap)
    assert risk == "critical"

    # B2: Mid-frame shell,v2 clean EOF after cancellation raises TaskCancelledError (not AdbTransportError)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def _serve_midframe() -> None:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        try:
            n1 = int(conn.recv(4).decode("ascii"), 16)
            _ = conn.recv(n1)
            conn.sendall(b"OKAY")
            n2 = int(conn.recv(4).decode("ascii"), 16)
            _ = conn.recv(n2)
            conn.sendall(b"OKAY")
            # Send stdout header claiming 4096 bytes, then only 10 bytes, then clean EOF after cancel
            conn.sendall(bytes([1]) + struct.pack("<I", 4096) + b"0123456789")
            time.sleep(0.08)
            conn.close()
        except OSError:
            pass

    th_s = threading.Thread(target=_serve_midframe, daemon=True)
    th_s.start()
    try:
        tr_mf = AdbTransport(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=3.0)
        tok_mf = CancellationToken()
        threading.Timer(0.02, lambda: tok_mf.cancel("barge_in")).start()
        with pytest.raises(TaskCancelledError):
            tr_mf.shell("3B157Q00CAX00000", "big_xml", timeout_sec=3.0, cancel_token=tok_mf)
    finally:
        srv.close()
        th_s.join(timeout=1.0)

    # B4: Partial thread-startup failure in observe() propagates original error and unregisters parent_hook
    class _ObsTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            tok = kwargs.get("cancel_token")
            if "===WM===" in shell_cmd:
                if tok is not None:
                    tok.sleep(0.2)
                return ShellResult("===WM===\nPhysical size: 1264x2780\n", "", 0, 1.0)
            return ShellResult("ro.product.model=RMX5090\nro.build.version.sdk=36\nro.product.cpu.abi=arm64-v8a\n", "", 0, 1.0)

    orig_start = threading.Thread.start
    start_count = 0

    def _fail_second_start(self_th: threading.Thread) -> None:
        nonlocal start_count
        if self_th.name.startswith("tspi-observe-"):
            start_count += 1
            if start_count == 2:
                raise RuntimeError("simulated_thread_limit")
        orig_start(self_th)

    cfg_b4 = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "rb4"),
        cache_dir=str(tmp_path / "cb4"),
        screenshot=ScreenshotConfig(use_fastcap=False),
    )
    parent_tok = CancellationToken(name="parent")
    with PhoneController(cfg_b4, transport=_ObsTr()) as ctrl_b4:
        ctrl_b4.capabilities()
        monkeypatch.setattr(threading.Thread, "start", _fail_second_start)
        with pytest.raises(RuntimeError, match="simulated_thread_limit"):
            ctrl_b4.observe(include_screenshot=True, force_refresh=True, cancel_token=parent_tok)
    assert len(parent_tok._hooks) == 0


def test_r2_fixes_exact_folded_match_interrupt_join_ascii_qmark_and_desc_rid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tspi_phone.ui_tree import UiSnapshot

    # R2-B1 + R2-M4: Exact segment matching on folded multi-label rows, order-independent desc preservation,
    # and decorative unlabeled ImageView resource-id not blocking labeled child resource-id inheritance.
    xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
        "<hierarchy rotation='0'>"
        "  <node text='' content-desc='' class='android.widget.FrameLayout' bounds='[0,0][1264,2780]' clickable='false'>"
        "    <node text='' content-desc='' class='android.widget.LinearLayout' bounds='[40,200][1220,340]' clickable='true'>"
        "      <node text='蓝牙' content-desc='蓝牙开关' class='android.widget.TextView' bounds='[80,220][400,280]' clickable='false' />"
        "      <node text='已开启' content-desc='当前开启' class='android.widget.TextView' bounds='[80,285][400,330]' clickable='false' />"
        "    </node>"
        "    <node text='' content-desc='' class='android.widget.LinearLayout' bounds='[40,360][1220,500]' clickable='true'>"
        "      <node text='设置' content-desc='设置' class='android.widget.TextView' bounds='[80,380][400,480]' clickable='false' />"
        "    </node>"
        "    <node text='' content-desc='' class='android.widget.LinearLayout' bounds='[40,520][1220,660]' clickable='true'>"
        "      <node text='' content-desc='' resource-id='com.app:id/icon' class='android.widget.ImageView' bounds='[60,540][140,620]' clickable='false' />"
        "      <node text='微信' content-desc='' resource-id='com.app:id/title' class='android.widget.TextView' bounds='[160,540][500,620]' clickable='false' />"
        "      <node text='' content-desc='微信' class='android.widget.ImageView' bounds='[520,540][600,620]' clickable='false' />"
        "    </node>"
        "  </node>"
        "</hierarchy>"
    )
    els, _, _ = parse_uiautomator_xml(xml)
    snap = UiSnapshot(
        mode="full", elements=tuple(els), total_raw_nodes=9, pruned_nodes=0, truncated=False, elapsed_ms=1.0, timestamp=1.0
    )

    # R2-B1: exact=True matches individual folded segments (both text and desc) and full string, rejects partial substring
    assert len(snap.find_matches(text="蓝牙", exact=True)) == 1
    assert len(snap.find_matches(text="已开启", exact=True)) == 1
    assert len(snap.find_matches(text="蓝牙 · 已开启", exact=True)) == 1
    assert len(snap.find_matches(text="蓝", exact=True)) == 0
    assert len(snap.find_matches(desc="蓝牙开关", exact=True)) == 1
    assert len(snap.find_matches(desc="当前开启", exact=True)) == 1
    assert len(snap.find_matches(desc="开关", exact=True)) == 0

    # R2-M4(1): identical text & content-desc on same or later child preserves desc= lookup without bloating JSON
    settings_hits = snap.find_matches(desc="设置", exact=True)
    assert len(settings_hits) == 1
    assert settings_hits[0].text == "设置" and settings_hits[0].desc == "设置"
    assert "desc" not in settings_hits[0].compact_dict()

    # R2-M4(2): decorative unlabeled ImageView res_id does not block labeled child res_id inheritance,
    # and later child content-desc matching earlier child text is preserved order-independently
    wx_hits = snap.find_matches(res_id="title", exact=True)
    assert len(wx_hits) == 1 and wx_hits[0].text == "微信" and wx_hits[0].desc == "微信"
    assert len(snap.find_matches(desc="微信", exact=True)) == 1
    assert "desc" not in wx_hits[0].compact_dict()

    # R2-M3: ASCII '?' stripped in both normalize_spoken_command / is_interrupt_command and FastPathRouter.match
    assert is_interrupt_command("can you stop?") is True
    assert is_interrupt_command("停一下好吗?") is True
    assert normalize_spoken_command("can you open settings?") == "open settings"

    class _SimpleTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

    cfg_s = PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path / "rs"), cache_dir=str(tmp_path / "cs"))
    with PhoneController(cfg_s, transport=_SimpleTr()) as ctrl_s:
        router = FastPathRouter(ctrl_s)
        hit_q = router.match("can you open settings?")
        assert hit_q is not None and hit_q.action == "launch_app" and hit_q.args["app"] == "com.android.settings"

    # R2-B2: KeyboardInterrupt during worker th.join() cancels workers, drains them before observe() exits,
    # unregisters parent_hook, and propagates KeyboardInterrupt cleanly.
    shot_cancelled = threading.Event()
    shot_exited = threading.Event()

    class _InterruptJoinTr(AdbTransport):
        def __init__(self) -> None:
            super().__init__(auto_start_server=False)

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1\n"

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "===WM===" in shell_cmd:
                return ShellResult(
                    "===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    "===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{1 u0 com.demo/.Main}\n"
                    "===WIN===\n  mCurrentFocus=Window{1 u0 com.demo/Main}\n===END===\n",
                    "",
                    0,
                    1.0,
                )
            if "dumpsys activity top" in shell_cmd:
                return ShellResult(
                    "  ACTIVITY com.demo/.Main 123 pid=1\n"
                    "    mResumed=true\n"
                    "    View Hierarchy:\n"
                    "      android.widget.Button{1 VFED..C.. ........ 10,10-200,100 #1 app:id/ok}\n",
                    "",
                    0,
                    1.0,
                )
            return ShellResult("ro.product.model=RMX5090\nro.build.version.sdk=36\nro.product.cpu.abi=arm64-v8a\n", "", 0, 1.0)

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            tok = kwargs.get("cancel_token")
            try:
                if tok is not None:
                    tok.sleep(1.5)
                else:
                    time.sleep(1.5)
            except TaskCancelledError:
                shot_cancelled.set()
                raise
            finally:
                shot_exited.set()
            return b""

    orig_join = threading.Thread.join
    injected_ki = False

    def _interrupt_shot_join(self_th: threading.Thread, timeout: float | None = None) -> None:
        nonlocal injected_ki
        if self_th.name == "tspi-observe-shot" and not injected_ki:
            injected_ki = True
            raise KeyboardInterrupt("simulated_sigint_during_join")
        orig_join(self_th, timeout=timeout)

    cfg_ki = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "rki"),
        cache_dir=str(tmp_path / "cki"),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=True),
    )
    parent_tok_ki = CancellationToken(name="parent-ki")
    with PhoneController(cfg_ki, transport=_InterruptJoinTr()) as ctrl_ki:
        ctrl_ki.capabilities()
        monkeypatch.setattr(threading.Thread, "join", _interrupt_shot_join)
        with pytest.raises(KeyboardInterrupt, match="simulated_sigint_during_join"):
            ctrl_ki.observe(ui_mode="fast", include_screenshot=True, force_refresh=True, cancel_token=parent_tok_ki)
        # Worker MUST have been cancelled and fully exited BEFORE observe() returned / released self._mu
        assert shot_cancelled.is_set()
        assert shot_exited.is_set()
    assert len(parent_tok_ki._hooks) == 0

    # R2-B2 (race check): Custom CancelLike flipping is_cancelled=True right inside register_cancel_hook
    class _RacyCancel:
        def __init__(self) -> None:
            self.cancelled = False
            self.hooks: dict[int, object] = {}

        @property
        def is_cancelled(self) -> bool:
            return self.cancelled

        def check(self) -> None:
            if self.cancelled:
                raise TaskCancelledError("racy_cancelled")

        def register_cancel_hook(self, cb: object) -> int:
            self.hooks[1] = cb
            self.cancelled = True  # Race: flipped right after initial check()
            return 1

        def unregister_cancel_hook(self, hook_id: int) -> None:
            self.hooks.pop(hook_id, None)

    monkeypatch.setattr(threading.Thread, "join", orig_join)
    racy_tok = _RacyCancel()
    with PhoneController(cfg_ki, transport=_InterruptJoinTr()) as ctrl_rc:
        ctrl_rc.capabilities()
        with pytest.raises(TaskCancelledError, match="racy_cancelled"):
            ctrl_rc.observe(ui_mode="fast", include_screenshot=True, force_refresh=True, cancel_token=racy_tok)
    assert len(racy_tok.hooks) == 0


