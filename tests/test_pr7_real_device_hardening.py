"""Regression tests for PR #7 real-device adversarial audit fixes (H1-H3, M1-M6, L1-L3)."""

from __future__ import annotations

import io
import json
import os
import random
import time
from pathlib import Path
from typing import Any

import pytest

from tspi_phone.cli import build_parser, main as cli_main
from tspi_phone.config import GuardConfig, PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController, _prune_runtime_auto_temps
from tspi_phone.exceptions import GuardBlockedError
from tspi_phone.guard import ActionGuard
from tspi_phone.mcp_server import MCPPhoneSession, handle_jsonrpc_message
from tspi_phone.screenshot import _validate_roi_box, encode_inline_jpeg, finalize_screenshot
from tspi_phone.state import ScreenState
from tspi_phone.system_ops import open_setting, parse_ime_state_output
from tspi_phone.transport import AdbTransport, ShellResult
from tspi_phone.ui_tree import CRITICAL_MODAL_KEYWORDS, compute_ui_diff, dump_ui_tree


def _state_out(pkg: str = "com.example.shop", act: str = ".Main", *, flag_secure: bool = False) -> str:
    sec = "Window #2 Window{2 u0 " + pkg + "/" + act + "}\n  ty=BASE_APPLICATION fl=SECURE\n" if flag_secure else ""
    return (
        "===WM===\nPhysical size: 1264x2780\n"
        "===POWER===\nmWakefulness=Awake\n"
        "===POLICY===\nshowing=false\n"
        "===DISPLAY===\nmCurrentOrientation=0\n"
        f"===ACT===\nmCurrentFocus=Window{{1 u0 {pkg}/{act}}}\n"
        f"ResumedActivity: ActivityRecord{{1 u0 {pkg}/{act} t1}}\n"
        f"===WIN===\n{sec}"
        "===END===\n"
    )


def _noisy_png(width: int, height: int, *, seed: int = 7) -> bytes:
    from PIL import Image

    rng = random.Random(seed)
    data = bytes(rng.getrandbits(8) for _ in range(width * height * 3))
    im = Image.frombytes("RGB", (width, height), data)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


class _MockTr(AdbTransport):
    def __init__(self, xml_pages: list[str] | None = None, *, pkg: str = "com.example.shop", act: str = ".Main", flag_secure: bool = False) -> None:
        super().__init__(auto_start_server=False)
        self.xml_pages = list(xml_pages or ["<hierarchy rotation='0'></hierarchy>"])
        self.page_idx = 0
        self.pkg = pkg
        self.act = act
        self.flag_secure = flag_secure
        self.shell_cmds: list[str] = []
        self.png_bytes: bytes | None = None
        self.on_dump_hook: Any = None

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        return "3B157Q00CAX00000 device usb:1-1 model:RMX5090\n"

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
        if "uiautomator" in shell_cmd:
            idx = min(self.page_idx, len(self.xml_pages) - 1)
            out = self.xml_pages[idx].encode("utf-8")
            if self.on_dump_hook is not None:
                self.on_dump_hook(self)
            return out
        if "screencap" in shell_cmd:
            if self.png_bytes is None:
                from PIL import Image

                im = Image.new("RGB", (1264, 2780), (40, 80, 120))
                buf = io.BytesIO()
                im.save(buf, format="PNG")
                self.png_bytes = buf.getvalue()
            return self.png_bytes
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")

    def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
        self.shell_cmds.append(shell_cmd)
        if "===WM===" in shell_cmd:
            return ShellResult(_state_out(self.pkg, self.act, flag_secure=self.flag_secure), "", 0, 2.0)
        if "ro.product.model" in shell_cmd:
            return ShellResult("model=RMX5090\nsdk=36\nabi=arm64-v8a\n===WM===\nPhysical size: 1264x2780\n===IMES===\n", "", 0, 2.0)
        return ShellResult("Status: ok\n", "", 0, 2.0)


def _ctrl(tr: _MockTr, tmp_path: Path) -> PhoneController:
    return PhoneController(
        PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path),
            screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=65_536),
            ui=UiBudgetConfig(use_fastui=False),
            guard=GuardConfig(),
        ),
        transport=tr,
    )


def test_h1_foreground_sensitive_banking_and_coloros_packages_blocked() -> None:
    guard = ActionGuard()
    real_sensitive_pkgs = (
        "com.android.bankabc",
        "com.bankcomm.Bankcomm",
        "com.yitong.mbank.psbc",
        "com.oplus.pay",
        "com.coloros.securepay",
        "com.coloros.codebook",
        "com.oplus.safecenter",
        "com.oplus.encryption",
        "com.coloros.securityguard",
        "com.coloros.findmyphone",
        "com.oplus.account",
        "com.example.mybank",
    )
    for pkg in real_sensitive_pkgs:
        st = ScreenState(screen_on=True, wakefulness="Awake", locked=False, package=pkg, activity=".Main", focused_window=f"{pkg}/.Main")
        risk, _ = guard.assess_risk(action_kind="tap", action_target="500,500", state=st)
        assert risk == "critical", f"Foreground tap should be blocked in {pkg}, got {risk}"
        risk_launch, _ = guard.assess_risk(
            action_kind="launch_app",
            action_target=pkg,
            state=ScreenState(screen_on=True, wakefulness="Awake", package="com.android.launcher", activity=".Launcher", focused_window="com.android.launcher/.Launcher"),
        )
        assert risk_launch in ("high", "critical"), f"Launch should be blocked for {pkg}"
    assert "锁屏密码" in CRITICAL_MODAL_KEYWORDS and "隐私密码" in CRITICAL_MODAL_KEYWORDS


def test_h2_scroll_find_and_collect_list_wait_until_fling_settles(tmp_path: Path) -> None:
    # Page 0: initial screen (target not visible)
    # After swipe: frame 1 is mid-fling ('密码与安全' at y=324..507); frame 2 & frame 3 are settled ('密码与安全' at y=100..260)
    p0 = "<hierarchy rotation='0'><node text='WLAN' bounds='[0,200][1264,380]' class='android.widget.TextView' clickable='true' /></hierarchy>"
    p1_drifting = (
        "<hierarchy rotation='0'>"
        "<node text='密码与安全' bounds='[0,324][1264,507]' class='android.widget.TextView' clickable='true' />"
        "<node text='SOS 紧急联络' bounds='[0,717][1264,900]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    p2_settled = (
        "<hierarchy rotation='0'>"
        "<node text='密码与安全' bounds='[0,100][1264,260]' class='android.widget.TextView' clickable='true' />"
        "<node text='SOS 紧急联络' bounds='[0,324][1264,507]' class='android.widget.TextView' clickable='true' />"
        "</hierarchy>"
    )
    tr = _MockTr([p0, p1_drifting, p2_settled, p2_settled])
    # Advance scripted dump index on each dump after first swipe to simulate coasting -> settled
    swiped = {"flag": False}
    orig_shell = tr.shell

    def _shell(serial: str, cmd: str, **kw):
        if cmd.startswith("input swipe"):
            swiped["flag"] = True
            tr.page_idx = 1
        return orig_shell(serial, cmd, **kw)

    tr.shell = _shell  # type: ignore[method-assign]
    tr.on_dump_hook = lambda t: setattr(t, "page_idx", min(t.page_idx + 1, len(t.xml_pages) - 1)) if swiped["flag"] else None

    with _ctrl(tr, tmp_path) as phone:
        sf = phone.scroll_find(text="密码与安全", max_swipes=3, settle_sec=0.01, tap_on_found=True)
        assert sf["found"] is True and sf["tapped"] is True
        # Must tap SETTLED bounds center (632, 180), NOT mid-fling bounds (632, 415) which became SOS!
        assert sf["tap_result"]["y"] == 180


def test_h3_encode_inline_jpeg_strict_cap_exact_dims_and_max_width_zero(tmp_path: Path) -> None:
    from PIL import Image

    # 1) High-entropy noisy full-screen image with tight caps (16 KiB & 8 KiB)
    noisy_bytes = _noisy_png(632, 1390, seed=42)
    im_noisy = Image.open(io.BytesIO(noisy_bytes))
    for cap in (16_384, 8_192):
        raw, w, h = encode_inline_jpeg(im_noisy, max_inline_bytes=cap, initial_quality=75, max_width=1080)
        assert len(raw) <= cap, f"Inline JPEG breached {cap}: got {len(raw)}"
        dec = Image.open(io.BytesIO(raw))
        assert (dec.width, dec.height) == (w, h)

    # 2) Narrow-tall strip (101x2780) with 4 KiB minimum cap
    strip_bytes = _noisy_png(101, 2780, seed=99)
    im_strip = Image.open(io.BytesIO(strip_bytes))
    raw_s, ws, hs = encode_inline_jpeg(im_strip, max_inline_bytes=4096, initial_quality=75, max_width=1080)
    assert len(raw_s) <= 4096, f"Narrow-tall strip breached 4096: got {len(raw_s)}"
    dec_s = Image.open(io.BytesIO(raw_s))
    assert (dec_s.width, dec_s.height) == (ws, hs)

    # 3) max_width=0 ("unscaled") MUST NOT shrink inline preview to 540px when image fits budget
    smooth = Image.new("RGB", (1138, 1112), (30, 60, 90))
    cfg_unscaled = ScreenshotConfig(max_width=0, jpeg_quality=75, max_inline_bytes=98_304, use_fastcap=False)
    ss = finalize_screenshot(
        smooth,
        None,
        1138,
        1112,
        "roi_screencap",
        time.perf_counter(),
        config=cfg_unscaled,
        include_base64=True,
        runtime_dir=str(tmp_path),
    )
    assert ss.inline_width == 1138 and ss.inline_height == 1112
    assert ss.inline_bytes is not None and ss.inline_bytes <= 98_304


def test_m1_numeric_escape_keycodes_allowed_on_flag_secure(tmp_path: Path) -> None:
    tr = _MockTr(
        ["<hierarchy rotation='0'><node text='输入锁屏密码' bounds='[0,200][1000,300]' class='android.widget.TextView' /></hierarchy>"],
        pkg="com.android.settings",
        act=".password.ConfirmLockPassword$InternalActivity",
        flag_secure=True,
    )
    with _ctrl(tr, tmp_path) as phone:
        for esc in ("4", 4, "0004", "3", "24", "25", "164", "187", "223"):
            assert phone.key(esc)["ok"] is True
        with pytest.raises(GuardBlockedError):
            phone.key("66")
        with pytest.raises(GuardBlockedError):
            phone.tap(x=100, y=100)


def test_m2_roi_exact_005_span_ieee754_allowed() -> None:
    assert _validate_roi_box((0.45, 0.45, 0.50, 0.50)) == (0.45, 0.45, 0.5, 0.5)
    with pytest.raises(ValueError, match=">= 0.05"):
        _validate_roi_box((0.45, 0.45, 0.49, 0.50))


def test_m3_android16_ime_skregion_height_parsed_and_cleared_when_closed() -> None:
    open_dump = (
        "Input method client state for android.view.inputmethod.InputMethodManager@1:\n"
        "  mServedView=com.heytap.quicksearchbox.ExposureEditText{1}\n"
        "  mCurrentEditorInfo:\n"
        "    inputType=0x1 imeOptions=0x3\n"
        "    packageName=com.heytap.quicksearchbox autofillId=1\n"
        "Input method service state for com.sohu.inputmethod.sogouoem.SogouIME@2:\n"
        "  mDecorViewVisible=true mDecorViewWasVisible=true mWindowVisible=true mInShowWindow=false\n"
        "    contentTopInsets=1580 visibleTopInsets=1580 touchableInsets=3 touchableRegion=SkRegion((0,1580,1264,2486))\n"
    )
    st_open = parse_ime_state_output(open_dump)
    assert st_open.ime_visible is True
    assert st_open.ime_height_px == 906

    closed_dump = open_dump.replace("mDecorViewVisible=true", "mDecorViewVisible=false").replace("mWindowVisible=true", "mWindowVisible=false").replace("inputType=0x1", "inputType=0x0")
    st_closed = parse_ime_state_output(closed_dump)
    assert st_closed.ime_visible is False
    assert st_closed.field_focused is False
    assert st_closed.ime_height_px is None


def test_m4_cli_invalid_config_emits_json_no_traceback(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (
        ["screenshot", "--quality", "999", "--json"],
        ["--timeout", "-1", "state", "--json"],
        ["ui", "--max-nodes", "0", "--json"],
        ["--timeout", "-1", "devices", "--json"],
    ):
        rc = cli_main(argv)
        out = capsys.readouterr().out.strip()
        assert rc == 1
        data = json.loads(out)
        assert data["ok"] is False and data["error"] == "invalid_argument"


def test_m5_auto_temp_pruning_across_mcp_idle_timeout_and_runtime_dir(tmp_path: Path) -> None:
    # 1) Cross-process runtime_dir pruning keeps newest max_keep and never touches user files
    user_file = tmp_path / "custom.jpg"
    user_file.write_bytes(b"user")
    for i in range(20):
        f = tmp_path / f"screen_{1000 + i}_abc.jpg"
        f.write_bytes(b"jpg")
        os.utime(f, (1700000000 + i, 1700000000 + i))
    _prune_runtime_auto_temps(str(tmp_path), max_keep=12, max_age_sec=1e12)
    remaining = sorted(p.name for p in tmp_path.glob("screen_*.jpg"))
    assert len(remaining) == 12 and user_file.is_file()

    # 2) MCPPhoneSession cleans auto-temp files created BEFORE an idle timeout when session closes
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "mcp_rt"),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=65_536),
        ui=UiBudgetConfig(use_fastui=False),
    )
    sess = MCPPhoneSession(cfg, idle_timeout_sec=2.0, controller_factory=lambda c, g: PhoneController(c, transport=_MockTr(), guard=g))
    try:
        r = handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "phone_observe", "arguments": {"return_image": False}}},
            sess,
        )
        assert r is not None
        meta = json.loads(r["result"]["content"][0]["text"])
        shot_path = Path(meta["screenshot"]["path"])
        assert shot_path.is_file()
        # Simulate idle timeout closing ctrl while session stays alive
        with sess._mu:
            sess._last_activity = 0.0
            gen = sess._timer_gen
        sess._on_idle_timeout(gen)
        assert sess._ctrl is None
    finally:
        sess.close()
    assert not shot_path.exists(), "Pre-idle MCP auto-temp screenshot leaked after sess.close()"


def test_m6_open_setting_root_uses_clear_top_flags() -> None:
    tr = _MockTr()
    open_setting(tr, "3B157Q00CAX00000", "settings")
    assert "-f 0x10008000" in tr.shell_cmds[-1]
    open_setting(tr, "3B157Q00CAX00000", "bluetooth")
    assert "0x10008000" not in tr.shell_cmds[-1]


def test_l1_l2_l3_diff_modal_dismissed_envelope_cap_and_cli_flags(tmp_path: Path) -> None:
    # L1: NotificationShade -> Settings reports modal_dismissed & strict max_chars envelope cap
    xml_big = "<hierarchy rotation='0'>" + "".join(
        f"<node text='长设置条目_{i}_说明信息内容文本' bounds='[40,{100 + i * 60}][1000,{150 + i * 60}]' class='android.widget.TextView' clickable='true' />"
        for i in range(40)
    ) + "</hierarchy>"
    snap_a = dump_ui_tree(_MockTr(["<hierarchy rotation='0'><node text='通知' bounds='[0,0][500,100]' class='android.widget.TextView' /></hierarchy>"]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    snap_b = dump_ui_tree(_MockTr([xml_big]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    st_shade = ScreenState(screen_on=True, wakefulness="Awake", package="com.android.settings", activity=".Settings", focused_window="NotificationShade")
    st_main = ScreenState(screen_on=True, wakefulness="Awake", package="com.android.settings", activity=".Settings", focused_window="com.android.settings/.Settings")
    diff = compute_ui_diff(snap_a, snap_b, before_state=st_shade, after_state=st_main, mode="diff", max_chars=900)
    assert diff["effect"] == "modal_dismissed"
    assert len(json.dumps(diff, ensure_ascii=False, separators=(",", ":"))) <= 900

    # L3: CLI nested --json & --observe-after flags + observe_roi ui_epoch=0 after invalidate & max_elements_chars
    p = build_parser()
    assert p.parse_args(["clipboard", "--json", "get"]).cb_cmd == "get"
    assert p.parse_args(["open", "--json", "setting", "settings", "--observe-after", "diff"]).observe_after == "diff"
    assert p.parse_args(["app", "--json", "launch", "settings", "--observe-after", "diff"]).observe_after == "diff"
    assert p.parse_args(["key", "back", "--observe-after", "diff", "--settle-sec", "0.2"]).observe_after == "diff"
    assert p.parse_args(["scroll-find", "--text", "关于", "--duration-ms", "500", "--settle-sec", "0.3"]).duration_ms == 500
    assert p.parse_args(["collect-list", "--distance-ratio", "0.45", "--duration-ms", "500"]).distance_ratio == 0.45

    with _ctrl(_MockTr([xml_big]), tmp_path) as phone:
        phone.observe(include_screenshot=False)
        phone.invalidate_ui_cache()
        roi_no_som = phone.observe_roi([0.0, 0.0, 1.0, 0.5], annotate_som=False)
        assert roi_no_som["ui_epoch"] == 0
        roi_capped = phone.observe_roi([0.0, 0.0, 1.0, 1.0], annotate_som=True, max_elements_chars=160)
        assert roi_capped["roi"].get("elements_truncated") is True


def test_pr7_r1_fixes_sigterm_nondeadlock_overlays_nan_inf_horiz_fling_budget_and_multirect(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from tspi_phone.controller import _on_default_sigterm
    from tspi_phone.fastui_dex import FastUiSession

    # 1) R1-HIGH#1: Lock-free _on_default_sigterm unwinds without deadlocking even while FastUiSession._op_lock is held
    tr_sig = _MockTr()
    removed: list[str] = []
    orig_shell = tr_sig.shell

    def _track_rm(serial: str, cmd: str, **kw):
        if cmd.startswith("rm -f "):
            removed.append(cmd)
        return orig_shell(serial, cmd, **kw)

    tr_sig.shell = _track_rm  # type: ignore[method-assign]
    with pytest.raises(SystemExit) as se:
        with _ctrl(tr_sig, tmp_path) as phone_sig:
            fu = FastUiSession(tr_sig, "3B157Q00CAX00000")
            fu._remote_path = "/data/local/tmp/tspi_fastui_fake.dex"
            phone_sig._fastui = fu
            with fu._op_lock:
                _on_default_sigterm(15, None)
    assert se.value.code == 143
    assert any("tspi_fastui_fake.dex" in c for c in removed)

    # 2) R1-HIGH#2: Real RMX5090 financial/2FA/security packages + focused overlay window blocked
    guard = ActionGuard()
    for pkg in (
        "cmb.pb",
        "cn.gov.pbc.dcep",
        "com.binance.dev",
        "com.bybit.app",
        "com.lphtsccft",
        "com.gf.client",
        "com.ccb.fintech.app.productions.xianga",
        "com.google.android.apps.authenticator2",
        "com.azure.authenticator",
        "cn.cyberIdentity.certification",
        "com.heytap.usercenter",
        "com.coloros.phonemanager",
        "com.coloros.systemclone",
        "com.android.certinstaller",
    ):
        st = ScreenState(screen_on=True, wakefulness="Awake", package=pkg, activity=".Main", focused_window=f"{pkg}/.Main")
        assert guard.assess_risk(action_kind="tap", action_target="10,10", state=st)[0] == "critical", pkg
    # Focused overlay window from sensitive package over benign foreground package MUST block
    st_overlay = ScreenState(
        screen_on=True,
        wakefulness="Awake",
        package="com.example.shop",
        activity=".Main",
        focused_window="com.coloros.codebook/com.coloros.codebook.FillDialog",
    )
    assert guard.assess_risk(action_kind="tap", action_target="500,500", state=st_overlay)[0] == "critical"

    # 3) R1-MEDIUM#3: Non-finite float configs (inf/nan) rejected cleanly in config + CLI JSON
    for bad in (float("inf"), float("nan")):
        with pytest.raises(ValueError):
            PhoneConfig(command_timeout_sec=bad).validated()
        with pytest.raises(ValueError):
            PhoneConfig(lock_timeout_sec=bad).validated()
        with pytest.raises(ValueError):
            GuardConfig(confirm_ttl_sec=bad).validated()
        with pytest.raises(ValueError):
            UiBudgetConfig(cache_ttl_sec=bad).validated()
    for bad_arg in ("inf", "nan"):
        rc = cli_main(["--timeout", bad_arg, "state", "--json"])
        out = json.loads(capsys.readouterr().out)
        assert rc == 1 and out["ok"] is False and out["error"] == "invalid_argument"

    # 4) R1-MEDIUM#4: Horizontal X fling settlement in _ui_layout_signature
    px0 = "<hierarchy rotation='0'><node text='卡片1' bounds='[100,400][500,800]' class='android.widget.TextView' clickable='true' /></hierarchy>"
    px1_drift = "<hierarchy rotation='0'><node text='目标卡' bounds='[600,400][1000,800]' class='android.widget.TextView' clickable='true' /></hierarchy>"
    px2_settled = "<hierarchy rotation='0'><node text='目标卡' bounds='[200,400][600,800]' class='android.widget.TextView' clickable='true' /></hierarchy>"
    tr_hx = _MockTr([px0, px1_drift, px2_settled, px2_settled])
    sw_h = {"done": False}
    orig_sh = tr_hx.shell

    def _sh_h(serial: str, cmd: str, **kw):
        if cmd.startswith("input swipe"):
            sw_h["done"] = True
            tr_hx.page_idx = 1
        return orig_sh(serial, cmd, **kw)

    tr_hx.shell = _sh_h  # type: ignore[method-assign]
    tr_hx.on_dump_hook = lambda t: setattr(t, "page_idx", min(t.page_idx + 1, len(t.xml_pages) - 1)) if sw_h["done"] else None
    with _ctrl(tr_hx, tmp_path) as phone_hx:
        sf_h = phone_hx.scroll_find(text="目标卡", direction="right", max_swipes=2, settle_sec=0.01, tap_on_found=True)
        assert sf_h["found"] is True and sf_h["tap_result"]["x"] == 400  # settled X center (200+600)//2, NOT drifting 800!

    # 5) R1-LOW#5: Tight max_chars=500 full-UI envelope never forces 256-char floor overflow
    xml_many = "<hierarchy rotation='0'>" + "".join(
        f"<node text='长设置条目_{i}_说明信息内容文本' bounds='[40,{100 + i * 60}][1000,{150 + i * 60}]' class='android.widget.TextView' clickable='true' />"
        for i in range(25)
    ) + "</hierarchy>"
    s1 = dump_ui_tree(_MockTr(["<hierarchy rotation='0'><node text='A' bounds='[0,0][100,100]' class='android.widget.TextView' /></hierarchy>"]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    s2 = dump_ui_tree(_MockTr([xml_many]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    d_tight = compute_ui_diff(
        s1,
        s2,
        before_state=ScreenState(screen_on=True, wakefulness="Awake", package="com.a", activity=".A", focused_window="com.a/.A"),
        after_state=ScreenState(screen_on=True, wakefulness="Awake", package="com.b", activity=".B", focused_window="com.b/.B"),
        mode="diff",
        max_chars=500,
    )
    assert len(json.dumps(d_tight, ensure_ascii=False, separators=(",", ":"))) <= 500

    # 6) R1-LOW#6: Multi-rect SkRegion((l1,t1,r1,b1)(l2,t2,r2,b2)) & has_service_section ordering
    multi_rect = (
        "Input method service state for ime:\n"
        "  mDecorViewVisible=true mWindowVisible=true\n"
        "  touchableRegion=SkRegion((0,1400,1264,1580)(0,1580,1264,2486))\n"
    )
    st_mr = parse_ime_state_output(multi_rect)
    assert st_mr.ime_visible is True and st_mr.ime_height_px == 1086

    svc_then_client_closed = (
        "Input method service state for ime:\n"
        "  mDecorViewVisible=false mWindowVisible=false\n"
        "  touchableRegion=SkRegion((0,1580,1264,2486))\n"
        "Input method client state for mgr:\n"
        "  mServedView=com.android.internal.policy.DecorView{1}\n"
        "  mCurrentEditorInfo:\n"
        "    inputType=0x0\n"
    )
    st_sc = parse_ime_state_output(svc_then_client_closed)
    assert st_sc.ime_visible is False and st_sc.ime_height_px is None


def test_pr7_r2_fixes_wrapper_kill_aosp16_security_pkgs_layout_sig_config_and_signed_skregion(
    tmp_path: Path,
) -> None:
    from tspi_phone.fastui_dex import FastUiSession

    # 1) R2-MEDIUM#1: Nonce-scoped kill cleans BOTH app_process AND adbd `sh -c ... | exec cat` wrapper PGID safely
    tr_k = _MockTr()
    fu = FastUiSession(tr_k, "3B157Q00CAX00000")
    fu._kill_daemon_best_effort(pid=9883, nonce="7cbb80b725993758")
    assert tr_k.shell_cmds
    kcmd = tr_k.shell_cmds[-1]
    assert "kill -TERM 9883" in kcmd
    assert "ps -A -o PID,PGID,ARGS" in kcmd
    assert "exec ''app_process" in kcmd
    assert "TspiFastUi --daemon 7cbb80b725993758" in kcmd
    assert 'kill -TERM -- "-$pg"' in kcmd
    assert 'kill -KILL -- "-$pg"' in kcmd
    assert '[ "$pg" = "$mypg" ] && continue' in kcmd
    # Ensure split-quoting prevents literal `exec app_process` in kill shell's own cmdline
    assert "exec app_process" not in kcmd

    # 2) R2-MEDIUM#2: Core Android 14-16 & ColorOS 16 security/credential/FIDO/medical-pay packages blocked
    guard = ActionGuard()
    r2_pkgs = (
        "com.android.credentialmanager",
        "com.android.keychain",
        "com.android.managedprovisioning",
        "com.android.devicelockcontroller",
        "com.oplus.securitykeyboard",
        "com.fido.fido2client",
        "com.fido.uafclient",
        "com.coloros.lockassistant",
        "com.coloros.remoteguardservice",
        "com.coloros.smartlock",
        "cn.hsa.app",
    )
    for pkg in r2_pkgs:
        st_fg = ScreenState(screen_on=True, wakefulness="Awake", package=pkg, activity=".Main", focused_window=f"{pkg}/.Main")
        assert guard.assess_risk(action_kind="tap", action_target="10,10", state=st_fg)[0] == "critical", pkg
        st_ov = ScreenState(
            screen_on=True,
            wakefulness="Awake",
            package="com.example.app",
            activity=".Main",
            focused_window=f"{pkg}/{pkg}.SheetActivity",
        )
        assert guard.assess_risk(action_kind="tap", action_target="10,10", state=st_ov)[0] == "critical", pkg

    # 3) R2-LOW#1: _ui_layout_signature hashes ALL bounded elements beyond index 32
    nodes_a = "".join(
        f"<node text='item_{i}' bounds='[0,{i * 40}][500,{i * 40 + 36}]' class='android.widget.TextView' clickable='true' />"
        for i in range(40)
    )
    nodes_b = "".join(
        f"<node text='item_{i}' bounds='[0,{i * 40 + (80 if i >= 35 else 0)}][500,{i * 40 + 36 + (80 if i >= 35 else 0)}]' class='android.widget.TextView' clickable='true' />"
        for i in range(40)
    )
    snap_a = dump_ui_tree(_MockTr([f"<hierarchy rotation='0'>{nodes_a}</hierarchy>"]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    snap_b = dump_ui_tree(_MockTr([f"<hierarchy rotation='0'>{nodes_b}</hierarchy>"]), "3B157Q00CAX00000", mode="full", budget=UiBudgetConfig(use_fastui=False))
    assert len(snap_a.elements) == 40
    assert PhoneController._ui_layout_signature(snap_a) != PhoneController._ui_layout_signature(snap_b)

    # 4) R2-LOW#2: ScreenshotConfig / UiBudgetConfig / PhoneConfig reject bool and nan/inf int fields
    for bad_val in (True, False, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            ScreenshotConfig(max_width=bad_val).validated()  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ScreenshotConfig(max_inline_bytes=bad_val).validated()  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ScreenshotConfig(jpeg_quality=bad_val).validated()  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            UiBudgetConfig(max_nodes=bad_val).validated()  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            PhoneConfig(adb_port=bad_val).validated()  # type: ignore[arg-type]

    # 5) R2-LOW#3: Negative floating keyboard coordinates in SkRegion handled cleanly
    float_kbd = (
        "Input method service state for ime:\n"
        "  mDecorViewVisible=true mWindowVisible=true\n"
        "  touchableRegion=SkRegion((-12,1600,900,2320))\n"
    )
    st_fk = parse_ime_state_output(float_kbd)
    assert st_fk.ime_visible is True and st_fk.ime_height_px == 720


