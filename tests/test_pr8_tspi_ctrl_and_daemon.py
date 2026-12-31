"""Unit tests for PR #8 TspiCtrl v2 DEX 035, multi-window Z-order occlusion, Toasts, TOCTOU (PhoneDaemon removed in PR #10)."""

from __future__ import annotations

import base64
import importlib
import io
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import tspi_phone
from tspi_phone.cli import build_parser
from tspi_phone.config import PACKAGE_VERSION, PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import (
    AdbTransportError,
    ElementNotFoundError,
    GuardBlockedError,
    StaleElementError,
)
from tspi_phone.fastui_dex import DEX_MAGIC_035, ENDIAN_CONSTANT, FastUiSession, build_fastui_dex
from tspi_phone.guard import ActionGuard
from tspi_phone.input_engine import keycode_to_int
from tspi_phone.mcp_server import SERVER_INFO
from tspi_phone.transport import AdbTransport, ShellResult
from tspi_phone.ui_tree import _parse_uiautomator_xml_full

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]


def _v2_pkt(pkt_id: int, payload: bytes) -> bytes:
    return struct.pack("<BI", pkt_id, len(payload)) + payload


def _make_jpeg_bytes(w: int = 120, h: int = 240) -> bytes:
    assert Image is not None
    im = Image.new("RGB", (w, h), color=(40, 120, 200))
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=75)
    return buf.getvalue()


class _FakeTspiCtrlV2Server:
    """In-process loopback fake ADB server emulating `TspiFastUi v2 / TspiCtrl` over `shell,v2`."""

    def __init__(self) -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()
        self.commands: list[str] = []
        self.toasts: list[tuple[int, str, str]] = [(120, "com.example.shop", "已加入购物车")]
        self.set_text_readback_override: str | None = None
        self.set_text_null: bool = False
        self.set_text_reject: bool = False
        self.dump_delay_sec: float = 0.0
        self.wait_quiet_delay_sec: float = 0.0
        self.shot_null: bool = False
        self.drop_after_cmd: str | None = None
        self.err_after_cmd: str | None = None
        self.reject_cmd: str | None = None
        self.mw_xml: str = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='' bounds='[0,0][1080,100]' active='false' focused='false' id='1' layer='3' type='TYPE_SYSTEM'>"
            "<hierarchy rotation='0'><node text='12:00' bounds='[20,10][120,80]' class='android.widget.TextView' /></hierarchy>"
            "</window>"
            "<window index='1' title='弹窗' bounds='[100,800][980,1400]' active='true' focused='true' id='2' layer='2' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='确认弹窗' bounds='[150,860][900,960]' class='android.widget.TextView' />"
            "<node text='知道了' bounds='[300,1200][780,1320]' class='android.widget.Button' clickable='true' />"
            "</hierarchy></window>"
            "<window index='2' title='主页面' bounds='[0,0][1080,2400]' active='false' focused='false' id='3' layer='0' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='被遮挡按钮' bounds='[300,1000][780,1120]' class='android.widget.Button' clickable='true' />"
            "<node text='可见底部按钮' bounds='[200,2000][880,2140]' class='android.widget.Button' clickable='true' />"
            "</hierarchy></window>"
            "</display></displays>"
        )
        self._th = threading.Thread(target=self._serve, daemon=True)
        self._th.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)

            def _read_msg() -> str:
                hdr = b""
                while len(hdr) < 4:
                    c = conn.recv(4 - len(hdr))
                    if not c:
                        return ""
                    hdr += c
                ln = int(hdr.decode("ascii"), 16)
                body = b""
                while len(body) < ln:
                    c = conn.recv(ln - len(body))
                    if not c:
                        return ""
                    body += c
                return body.decode("utf-8", errors="replace")

            _read_msg()  # host:transport:<serial>
            conn.sendall(b"OKAY")
            svc = _read_msg()
            conn.sendall(b"OKAY")
            toks = svc.split()
            nonce = b"deadbeef00112233"
            for i, tk in enumerate(toks):
                if tk == "--daemon" and i + 1 < len(toks):
                    nonce = toks[i + 1].encode("ascii")
                    break
            conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 44556 v2\n"))

            buf = bytearray()
            while not self._stop.is_set():
                hdr = b""
                while len(hdr) < 5:
                    c = conn.recv(5 - len(hdr))
                    if not c:
                        return
                    hdr += c
                pid, plen = struct.unpack("<BI", hdr)
                payload = b""
                while len(payload) < plen:
                    c = conn.recv(plen - len(payload))
                    if not c:
                        return
                    payload += c
                if pid == 4:
                    conn.sendall(_v2_pkt(3, b"\x00"))
                    return
                if pid != 0:
                    continue
                buf.extend(payload)
                while b"\n" in buf:
                    nl = buf.index(b"\n")
                    line = bytes(buf[:nl]).decode("utf-8").strip()
                    del buf[: nl + 1]
                    self.commands.append(line)
                    parts = line.split()
                    cmd = parts[0] if parts else ""
                    if cmd == "QUIT":
                        conn.sendall(_v2_pkt(3, b"\x00"))
                        return
                    if self.drop_after_cmd == cmd:
                        self.drop_after_cmd = None
                        return
                    if self.err_after_cmd == cmd:
                        self.err_after_cmd = None
                        conn.sendall(_v2_pkt(1, b"TSPI_ERR_" + nonce + b"\n"))
                        continue
                    if self.reject_cmd == cmd and cmd in ("TAP", "SWIPE", "KEY"):
                        self.reject_cmd = None
                        conn.sendall(_v2_pkt(1, b"TSPI_OK_" + nonce + b" 0\n"))
                        continue
                    if cmd in ("DUMP_W_C", "DUMP_W_U", "DUMP_C", "DUMP_U"):
                        if self.dump_delay_sec > 0.0:
                            time.sleep(self.dump_delay_sec)
                        conn.sendall(_v2_pkt(1, self.mw_xml.encode("utf-8") + b"\nTSPI_END_" + nonce + b"\n"))
                    elif cmd in ("TAP", "SWIPE", "KEY", "WAIT_QUIET"):
                        if cmd == "WAIT_QUIET" and self.wait_quiet_delay_sec > 0.0:
                            time.sleep(self.wait_quiet_delay_sec)
                        conn.sendall(_v2_pkt(1, b"TSPI_OK_" + nonce + b" 1\n"))
                    elif cmd == "SHOT":
                        if self.shot_null or Image is None:
                            conn.sendall(_v2_pkt(1, b"TSPI_NULL_" + nonce + b"\n"))
                        else:
                            jpg = _make_jpeg_bytes(120, 240)
                            b64 = base64.b64encode(jpg)
                            frame = (
                                b"TSPI_SHOT_" + nonce + f" 1080 2400 120 240 {len(jpg)}\n".encode("ascii")
                                + b64 + b"\nTSPI_END_" + nonce + b"\n"
                            )
                            conn.sendall(_v2_pkt(1, frame))
                    elif cmd == "SET_TEXT":
                        if self.set_text_null:
                            conn.sendall(_v2_pkt(1, b"TSPI_NULL_" + nonce + b"\n"))
                        elif self.set_text_reject:
                            conn.sendall(_v2_pkt(1, b"TSPI_TEXT_" + nonce + b" 0 \n"))
                        else:
                            raw_txt = base64.b64decode(parts[1]).decode("utf-8")
                            rb = raw_txt if self.set_text_readback_override is None else self.set_text_readback_override
                            rb_b64 = base64.b64encode(rb.encode("utf-8"))
                            conn.sendall(_v2_pkt(1, b"TSPI_TEXT_" + nonce + b" 1 " + rb_b64 + b"\n"))
                    elif cmd == "EVENTS":
                        lines = [b"TSPI_EVTS_" + nonce + b" 95 7"]
                        for age, pkg, msg in self.toasts:
                            lines.append(f"{age}\t{pkg}\t{msg}".encode("utf-8"))
                        self.toasts = []
                        lines.append(b"TSPI_END_" + nonce)
                        conn.sendall(_v2_pkt(1, b"\n".join(lines) + b"\n"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class _V2MockTransport(AdbTransport):
    @property
    def supports_shell_v2_stream(self) -> bool:
        return True

    def __init__(self, port: int, *, state_sequence: list[tuple[str, str, bool]] | None = None) -> None:
        super().__init__(host="127.0.0.1", port=port)
        self.shell_cmds: list[str] = []
        self.state_sequence = state_sequence or [("com.example.shop", "com.example.shop/.Main", False)]
        self.state_idx = 0

    def push(self, serial: str, local_path: str, remote_path: str, **kw: Any) -> None:
        return None

    def host_query(self, service: str, **kw: Any) -> str:
        if service == "host:devices-l":
            return "3B157Q00CAX00000 device usb:1-1 product:RMX5090 model:RMX5090 device:RE606AL1 transport_id:1\n"
        return ""

    def shell(self, serial: str, command: str, **kw: Any) -> ShellResult:
        self.shell_cmds.append(command)
        if "===WM===" in command:
            pkg, win, sec = self.state_sequence[min(self.state_idx, len(self.state_sequence) - 1)]
            self.state_idx += 1
            fl = "fl=0x00002000 SECURE" if sec else "fl=0x00000100"
            out = (
                "===WM===\nPhysical size: 1080x2400\n"
                "===POWER===\nmWakefulness=Awake\n"
                "===POLICY===\nisStatusBarKeyguard=false\nmShowingLockscreen=false\n"
                "===DISPLAY===\nmCurrentOrientation=0\n"
                f"===ACT===\nmResumedActivity: ActivityRecord{{1 u0 {pkg}/.Main t1}}\n"
                f"===WIN===\nmCurrentFocus=Window{{1 u0 {win}}}\n"
                f"Window #1 Window{{1 u0 {win}}}:\n  mViewVisibility=0x0 isOnScreen=true\n  mAttrs={{(0,0) {fl}}}\n"
                "===END===\n"
            )
            return ShellResult(out, "", 0, 1.0)
        if "getprop ro.product.cpu.abi" in command:
            return ShellResult("arm64-v8a\n36\n16\nPhysical size: 1080x2400\n", "", 0, 1.0)
        if "service call clipboard" in command:
            return ShellResult("Result: Parcel(00000000    '....')\n", "", 0, 1.0)
        return ShellResult("", "", 0, 1.0)

    def exec_bytes(self, serial: str, command: str, **kw: Any) -> bytes:
        self.shell_cmds.append(f"EXEC:{command}")
        return b""


# ---------------------------------------------------------------------------
# 1. DEX 035 multi-class builder & keycode mapping
# ---------------------------------------------------------------------------


def test_tspi_ctrl_v2_dex_multi_class_structure_and_keycodes() -> None:
    dex = build_fastui_dex()
    assert dex[:8] == DEX_MAGIC_035
    checksum, sha1, file_size, header_size, endian = struct.unpack_from("<I20sIII", dex, 8)
    assert file_size == len(dex) and header_size == 0x70 and endian == ENDIAN_CONSTANT
    class_defs_size = struct.unpack_from("<I", dex, 96)[0]
    assert class_defs_size == 2  # TspiFastUi$EvtListener + TspiFastUi
    assert b" v2" in dex and b"OnAccessibilityEventListener" in dex
    assert keycode_to_int("KEYCODE_HOME") == 3
    assert keycode_to_int("KEYCODE_BACK") == 4
    assert keycode_to_int("66") == 66
    assert keycode_to_int("KEYCODE_NONEXISTENT") is None


# ---------------------------------------------------------------------------
# 2. Multi-window Z-order occlusion + cross-window Pre-Prune Security Scan
# ---------------------------------------------------------------------------


def test_multi_window_z_order_occlusion_and_cross_window_security_scan() -> None:
    mw_xml = (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<displays><display id='0'>"
        # Inactive thin status bar (skipped, does NOT occlude)
        "<window index='0' title='' bounds='[0,0][1264,140]' active='false' focused='false' id='1' layer='4' type='TYPE_SYSTEM'>"
        "<hierarchy rotation='0'><node text='13:45' bounds='[20,20][140,100]' class='android.widget.TextView' /></hierarchy></window>"
        # Inactive OEM edge handle (skipped, does NOT occlude)
        "<window index='1' title='' bounds='[1155,1037][1264,1326]' active='false' focused='false' id='2' layer='3' type='&lt;UNKNOWN:-1&gt;'>"
        "<hierarchy rotation='0'><node text='侧边栏' bounds='[1160,1050][1260,1300]' class='android.view.View' clickable='true' /></hierarchy></window>"
        # Higher-layer modal dialog (layer=2) occluding center [100,800][1164,1600]
        "<window index='2' title='安全提示' bounds='[100,800][1164,1600]' active='true' focused='true' id='3' layer='2' type='TYPE_APPLICATION'>"
        "<hierarchy rotation='0'>"
        "<node text='请输入支付密码' bounds='[200,900][1000,1000]' class='android.widget.TextView' />"
        "<node text='取消' bounds='[200,1400][500,1520]' class='android.widget.Button' clickable='true' />"
        "</hierarchy></window>"
        # Lower-layer app window (layer=0): button inside [100,800][1164,1600] is occluded, button at y=2200 is visible
        "<window index='3' title='商城' bounds='[0,0][1264,2780]' active='false' focused='false' id='4' layer='0' type='TYPE_APPLICATION'>"
        "<hierarchy rotation='0'>"
        "<node text='隐藏下单按钮' bounds='[300,1100][900,1240]' class='android.widget.Button' clickable='true' />"
        "<node text='底部可见按钮' bounds='[200,2200][1000,2340]' class='android.widget.Button' clickable='true' />"
        "</hierarchy></window>"
        "</display></displays>"
    )
    elements, total_raw, _trunc, meta = _parse_uiautomator_xml_full(mw_xml)
    texts = [e.text for e in elements]
    assert "取消" in texts
    assert "底部可见按钮" in texts
    assert "隐藏下单按钮" not in texts  # Occluded by higher-layer modal dialog!
    assert "13:45" not in texts  # Inactive thin status bar skipped!
    assert "侧边栏" not in texts  # Inactive OEM <UNKNOWN:-1> handle skipped!
    assert "支付密码" in meta["raw_critical_modal_hits"]
    assert len(meta["windows"]) == 2


# ---------------------------------------------------------------------------
# 3. Unified TspiCtrl v2 session: DUMP_W_C, TAP, SWIPE, KEY, SHOT, SET_TEXT, EVENTS, WAIT_QUIET
# ---------------------------------------------------------------------------


def test_tspi_ctrl_v2_end_to_end_unified_primitives_and_fallbacks(tmp_path: Path) -> None:
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True, multi_window=True),
            screenshot=ScreenshotConfig(use_tspi_ctrl_shot=True, use_fastcap=False),
        )
        with PhoneController(cfg, transport=tr) as phone:
            # 1) observe() uses DUMP_W_C, SHOT (tspi_ctrl), and drains live Toasts!
            obs = phone.observe(include_screenshot=(Image is not None), include_base64=(Image is not None))
            assert obs.ui is not None and obs.ui.source == "fastui"
            assert any(e.text == "知道了" for e in obs.ui.elements)
            assert not any(e.text == "被遮挡按钮" for e in obs.ui.elements)
            assert any(e.text == "可见底部按钮" for e in obs.ui.elements)
            assert obs.toasts and obs.toasts[0]["text"] == "已加入购物车"
            assert "toasts" in obs.to_compact_dict()
            if Image is not None:
                assert obs.screenshot is not None and obs.screenshot.method == "tspi_ctrl"
                assert obs.screenshot.inline_bytes is not None and obs.screenshot.inline_bytes <= cfg.screenshot.max_inline_bytes

            # 2) Fast in-process tap, swipe, drag_and_drop, key bypass `adb shell input`!
            pre_shell_inputs = [c for c in tr.shell_cmds if c.startswith("input ")]
            phone.tap(text="知道了", observe_after="diff", settle_sec=0.1)
            phone.swipe(direction="down", duration_ms=200)
            phone.drag_and_drop(100, 200, 400, 600, duration_ms=300)
            phone.key("back")
            post_shell_inputs = [c for c in tr.shell_cmds if c.startswith("input ")]
            assert post_shell_inputs == pre_shell_inputs  # Zero `adb shell input` spawns!
            assert any(c.startswith("TAP ") for c in fake.commands)
            assert any(c.startswith("SWIPE ") for c in fake.commands)
            assert any(c.startswith("KEY 4 0 0") for c in fake.commands)
            assert any(c.startswith("WAIT_QUIET ") for c in fake.commands)

            # 3) Hybrid SET_TEXT: succeeds with self-verified readback (zero clipboard!)
            res_ok = phone.input_text("中文测试123", clear_first=True)
            assert res_ok["strategy"] == "tspi_ctrl_set_text"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # 4) Hybrid SET_TEXT readback mismatch transparently falls back to clipboard paste!
            fake.set_text_readback_override = "wrong_stale_text"
            res_fb = phone.input_text("回退文本", clear_first=True)
            assert res_fb["strategy"] == "clipboard_paste"
    finally:
        fake.close()


# ---------------------------------------------------------------------------
# 4. TOCTOU Pre-Click Window-Fingerprint Lock
# ---------------------------------------------------------------------------


def test_toctou_window_jump_blocks_confirm_token_replay(tmp_path: Path) -> None:
    fake = _FakeTspiCtrlV2Server()
    try:
        # 1st state(): benign shop checkout; 2nd state(): user retries with confirm_token; 3rd state() [TOCTOU]: Alipay jumped in!
        tr = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Checkout", False),
                ("com.example.shop", "com.example.shop/.Checkout", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=False),
        )
        # Put sensitive button on Checkout so 1st tap requires confirm_token
        with PhoneController(cfg, transport=tr) as phone:
            tr.shell = lambda serial, cmd, **kw: (  # type: ignore[method-assign]
                ShellResult(
                    "<hierarchy rotation='0'><node text='立即支付' bounds='[200,1800][800,1960]' class='android.widget.Button' clickable='true' /></hierarchy>",
                    "",
                    0,
                    1.0,
                )
                if "uiautomator" in cmd
                else _V2MockTransport.shell(tr, serial, cmd, **kw)
            )
            tr.exec_bytes = lambda serial, cmd, **kw: (  # type: ignore[method-assign]
                b"<hierarchy rotation='0'><node text='\xe7\xab\x8b\xe5\x8d\xb3\xe6\x94\xaf\xe4\xbb\x98' bounds='[200,1800][800,1960]' class='android.widget.Button' clickable='true' /></hierarchy>"
            )
            with pytest.raises(GuardBlockedError) as exc_info:
                phone.tap(text="立即支付")
            tok = exc_info.value.confirmation["confirm_token"]
            # Replaying confirm_token when Alipay jumped in mid-flight MUST be blocked (NOT executed)!
            with pytest.raises(GuardBlockedError):
                phone.tap(text="立即支付", confirm_token=tok)
            assert not any(c.startswith("input tap") for c in tr.shell_cmds)
    finally:
        fake.close()


def test_toctou_benign_window_jump_raises_stale_element(tmp_path: Path) -> None:
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Checkout", False),
                ("com.example.shop", "com.example.shop/.Checkout", False),
                ("com.example.other", "com.example.other/.AdPopup", False),
            ],
        )
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=False),
        )
        with PhoneController(cfg, transport=tr) as phone:
            tr.exec_bytes = lambda serial, cmd, **kw: (  # type: ignore[method-assign]
                b"<hierarchy rotation='0'><node text='\xe7\xab\x8b\xe5\x8d\xb3\xe6\x94\xaf\xe4\xbb\x98' bounds='[200,1800][800,1960]' class='android.widget.Button' clickable='true' /></hierarchy>"
            )
            with pytest.raises(GuardBlockedError) as exc_info:
                phone.tap(text="立即支付")
            tok = exc_info.value.confirmation["confirm_token"]
            with pytest.raises(StaleElementError, match="Active window changed"):
                phone.tap(text="立即支付", confirm_token=tok)
    finally:
        fake.close()


# ---------------------------------------------------------------------------
# 5. PR #10 Convergence: PhoneDaemon Removal & v0.2.0 Version Sync
# ---------------------------------------------------------------------------


def test_phone_daemon_removed_and_version_bumped() -> None:
    """PR #10 removed half-wired PhoneDaemon / CLI daemon subcommand and bumped version to 0.2.0."""
    assert PACKAGE_VERSION == "0.2.0"
    assert tspi_phone.__version__ == PACKAGE_VERSION
    assert SERVER_INFO["version"] == PACKAGE_VERSION

    pyproject_text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib  # Python 3.11+

        pyproject_version = tomllib.loads(pyproject_text)["project"]["version"]
    except ModuleNotFoundError:  # Python 3.10 fallback
        import re

        m_sec = re.search(r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", pyproject_text)
        assert m_sec is not None
        m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', m_sec.group(1))
        assert m_ver is not None
        pyproject_version = m_ver.group(1)
    assert pyproject_version == PACKAGE_VERSION

    for sym in ("PhoneDaemon", "PhoneDaemonClient", "resolve_socket_path"):
        assert not hasattr(tspi_phone, sym)
        assert sym not in tspi_phone.__all__
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("tspi_phone.daemon")
    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args(["daemon", "status"])
    assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# 6. Stage-1 Adversarial Audit Regressions (H1-H5, M1-M2, M5, L1-L4)
# ---------------------------------------------------------------------------


def test_h1_h2_m1_l4_dex_real_monitors_record_action_and_empty_display0_guard() -> None:
    """[H1][H2][M1][L4] Verify real monitor-enter/exit lock, recordAction, and SparseArray.get in DEX."""
    dex = build_fastui_dex()
    # [H1] Dedicated sLock field present; real monitor-enter (0x1D) and monitor-exit (0x1E) opcodes emitted
    assert b"sLock\x00" in dex
    # [M1] recordAction helper stamps sLastStructMs after injected tap/swipe/key/set_text
    assert b"recordAction\x00" in dex
    # [L4] SparseArray.get(0) check guards empty display-0 window lists
    assert b"get\x00" in dex and b"size\x00" in dex
    # Verify actual bytecode contains monitor-enter/exit code units (0x061D / 0x061E for v6 in recordStruct)
    assert struct.pack("<H", 0x061D) in dex
    assert struct.pack("<H", 0x061E) in dex


def test_h3_observe_respects_use_tspi_ctrl_shot_false(tmp_path: Path) -> None:
    """[H3] observe() MUST forward ScreenshotConfig.use_tspi_ctrl_shot=False and never invoke TspiCtrl SHOT."""
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        # Provide a minimal valid PNG for screencap -p fallback
        png_buf = io.BytesIO()
        if Image is not None:
            Image.new("RGB", (60, 120), color=(10, 20, 30)).save(png_buf, format="PNG")
        png_bytes = png_buf.getvalue() or b"\x89PNG\r\n\x1a\n"
        tr.exec_bytes = lambda serial, cmd, **kw: png_bytes if "screencap -p" in cmd else b""  # type: ignore[method-assign]
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
            screenshot=ScreenshotConfig(use_tspi_ctrl_shot=False, use_fastcap=False, prefer_raw_fallback=False),
        )
        with PhoneController(cfg, transport=tr) as phone:
            obs = phone.observe(include_screenshot=(Image is not None))
            assert obs.ui is not None and obs.ui.source == "fastui"
            assert not any(c.startswith("SHOT ") for c in fake.commands)
            if Image is not None:
                assert obs.screenshot is not None and obs.screenshot.method != "tspi_ctrl"
    finally:
        fake.close()


def test_h4_toctou_suppresses_confirm_callback_and_covers_swipe_key_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[H4] TOCTOU window shift never triggers confirm_callback and covers swipe/key/input_text (>80ms), not escape keys."""
    fake = _FakeTspiCtrlV2Server()
    try:
        cb_calls: list[str] = []
        guard = ActionGuard(confirm_callback=lambda d: (cb_calls.append(d.action_summary), True)[1])

        # 1) Swipe slow-path (>80ms elapsed AFTER state() during UI refresh) with sudden Alipay jump MUST raise GuardBlockedError
        fake.dump_delay_sec = 0.095
        tr = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Home", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt1"),
            cache_dir=str(tmp_path / "cache1"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg, transport=tr, guard=guard) as phone:
            with pytest.raises(GuardBlockedError):
                phone.swipe(direction="up", duration_ms=150)
            assert cb_calls == []
            assert not any(c.startswith("SWIPE ") for c in fake.commands)

        # 2) Non-escape key("enter") triggers TOCTOU on >80ms post-state gap, whereas escape key("back") is never blocked by TOCTOU
        tr2 = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Home", False),
                ("com.example.other", "com.example.other/.Popup", False),
                ("com.example.other", "com.example.other/.Popup", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        cfg2 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt2"),
            cache_dir=str(tmp_path / "cache2"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg2, transport=tr2, guard=guard) as phone2:
            with pytest.raises(StaleElementError, match="Active window changed"):
                phone2.key("enter")
            # Safe escape key("back") MUST succeed without TOCTOU block
            res_back = phone2.key("back")
            assert res_back["ok"] is True

        # 3) Regression (PR #11): slow state() itself (>80ms) with warm UI cache MUST NOT trigger redundant 2nd state()
        fake.dump_delay_sec = 0.0
        tr3 = _V2MockTransport(fake.port)
        orig_shell3 = tr3.shell

        def _slow_state_only(serial: str, cmd: str, **kw: Any) -> ShellResult:
            if "===WM===" in cmd:
                time.sleep(0.095)
            return orig_shell3(serial, cmd, **kw)

        tr3.shell = _slow_state_only  # type: ignore[method-assign]
        cfg3 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt3"),
            cache_dir=str(tmp_path / "cache3"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg3, transport=tr3, guard=guard) as phone3:
            phone3.observe(include_screenshot=False)
            pre_wm = sum(1 for c in tr3.shell_cmds if "===WM===" in c)
            phone3.swipe(direction="down", duration_ms=150)
            post_wm = sum(1 for c in tr3.shell_cmds if "===WM===" in c)
            assert post_wm - pre_wm == 1
    finally:
        fake.close()


def test_h5_set_text_excludes_password_and_clears_on_partial_readback_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[H5] ACTION_SET_TEXT skips password/FLAG_SECURE fields and forces clear_first=True on partial readback mismatch."""
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        fake.mw_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Login' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='搜索框' bounds='[100,200][900,320]' class='android.widget.EditText' clickable='true' />"
            "<node text='' content-desc='密码框' bounds='[100,400][900,520]' class='android.widget.EditText' clickable='true' password='true' />"
            "</hierarchy></window></display></displays>"
        )
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        captured_clear_flags: list[bool] = []
        import tspi_phone.controller as ctrl_mod

        orig_input_text = ctrl_mod._input_text

        def _spy_input_text(*args: Any, **kwargs: Any) -> Any:
            captured_clear_flags.append(bool(kwargs.get("clear_first", False)))
            return orig_input_text(*args, **kwargs)

        monkeypatch.setattr(ctrl_mod, "_input_text", _spy_input_text)

        # 1) When screen has a password field, SET_TEXT MUST be skipped entirely
        guard_allow = ActionGuard(confirm_callback=lambda _d: True)
        with PhoneController(cfg, transport=tr, guard=guard_allow) as phone:
            phone.input_text("s3cr3t", desc="密码框", clear_first=True)
            assert not any(c.startswith("SET_TEXT ") for c in fake.commands)

        # 2) On non-password empty field with clear_first=False, partial readback mismatch MUST force clear_first=True
        fake.mw_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Search' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='搜索框' bounds='[100,200][900,320]' class='android.widget.EditText' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        fake.set_text_readback_override = "partial_mutated"
        captured_clear_flags.clear()
        with PhoneController(cfg, transport=tr) as phone2:
            res = phone2.input_text("完整文本", desc="搜索框", clear_first=False)
            assert res["strategy"] == "clipboard_paste"
            assert captured_clear_flags == [True]
    finally:
        fake.close()


def test_m2_l1_l2_l3_m5_remaining_stage1_regressions(tmp_path: Path) -> None:
    """[M2][M5][L1][L2][L3] double_tap no triple-tap, _v2 cooldown, run_plan list toasts, long_press key, empty TYPE_SYSTEM."""
    # [L3] Empty TYPE_SYSTEM overlay window (no emitted nodes) MUST NOT occlude underlying app controls
    mw_xml = (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<displays><display id='0'>"
        "<window index='0' title='EmptySys' bounds='[0,0][1080,2400]' active='true' focused='false' id='1' layer='5' type='TYPE_SYSTEM'>"
        "<hierarchy rotation='0'><node text='' bounds='[0,0][1080,2400]' class='android.widget.FrameLayout' /></hierarchy></window>"
        "<window index='1' title='App' bounds='[0,0][1080,2400]' active='false' focused='true' id='2' layer='1' type='TYPE_APPLICATION'>"
        "<hierarchy rotation='0'><node text='主按钮' bounds='[300,1000][780,1150]' class='android.widget.Button' clickable='true' /></hierarchy></window>"
        "</display></displays>"
    )
    els, _, _, _ = _parse_uiautomator_xml_full(mw_xml)
    assert any(e.text == "主按钮" for e in els)

    # [M5] _v2_request_locked records cooldown/permanent disable on startup failure
    tr_bad = _V2MockTransport(1)
    fu = FastUiSession(tr_bad, "3B157Q00CAX00000", use_daemon=True)
    fu._ensure_daemon_running_locked = lambda **kw: (  # type: ignore[method-assign]
        False,
        False,
        "java.lang.NoSuchMethodError: takeScreenshot",
    )
    assert fu.inject_tap(100, 100) is False
    assert fu._failed is True and fu.failed is True

    fu_trans = FastUiSession(tr_bad, "3B157Q00CAX00000", use_daemon=True)
    fu_trans._ensure_daemon_running_locked = lambda **kw: (  # type: ignore[method-assign]
        False,
        False,
        "transient startup timeout",
    )
    assert fu_trans.inject_tap(100, 100) is False
    assert fu_trans._failed is False and fu_trans.failed is True

    # [M2] double_tap partial failure on tap2 falls back to single tap (2 taps total, never 3)
    # [L2] key(long_press=True) skips TspiCtrl KEY and runs `input keyevent --longpress`
    # [L1] run_plan returns JSON-serializable `list` for toasts
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt_m2"),
            cache_dir=str(tmp_path / "cache_m2"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
            screenshot=ScreenshotConfig(use_tspi_ctrl_shot=False, use_fastcap=False),
        )
        with PhoneController(cfg, transport=tr) as phone:
            # Warm up v2 session & verify [L1] run_plan emits JSON-serializable list for toasts
            plan_res = phone.run_plan([{"op": "key", "key": "back"}], observe_after="diff", settle_sec=0.05)
            assert isinstance(plan_res.get("toasts"), list)
            assert plan_res["toasts"][0]["text"] == "已加入购物车"

            # [L2] long_press=True bypasses TspiCtrl KEY and uses input keyevent --longpress
            pre_keys = [c for c in fake.commands if c.startswith("KEY ")]
            phone.key("power", long_press=True)
            post_keys = [c for c in fake.commands if c.startswith("KEY ")]
            assert post_keys == pre_keys
            assert any("input keyevent --longpress" in c for c in tr.shell_cmds)

            # [M2] tap1 succeeds, tap2 fails -> fallback executes single `input tap`, NOT double tap
            tap_calls = {"n": 0}
            assert phone._fastui is not None
            orig_inject = phone._fastui.inject_tap

            def _flaky_inject(x: int, y: int, **kw: Any) -> bool:
                tap_calls["n"] += 1
                if tap_calls["n"] == 1:
                    return orig_inject(x, y, **kw)
                return False

            phone._fastui.inject_tap = _flaky_inject  # type: ignore[method-assign]
            pre_shell_taps = [c for c in tr.shell_cmds if c.startswith("input tap")]
            phone.double_tap(x=500, y=500, interval_ms=30)
            post_shell_taps = [c for c in tr.shell_cmds if c.startswith("input tap")]
            # Exactly ONE fallback shell tap (tap1 via TspiCtrl + tap2 via single shell tap = 2 taps, never 3)
            assert len(post_shell_taps) - len(pre_shell_taps) == 1
            assert "sleep" not in post_shell_taps[-1]
    finally:
        fake.close()


# ---------------------------------------------------------------------------
# 7. Stage-2 Adversarial Audit Regressions (H2, M1, M2, L1-L3)
# ---------------------------------------------------------------------------


def test_stage2_h2_m1_l2_l3_non_idempotent_mutation_cold_escape_and_toast_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Stage-2 H2][M1][L2][L3] No replay/fallback on post-write EOF/ERR, cold key avoids ART boot, async SET_TEXT clears, chronological toasts."""
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "s2_rt"),
            cache_dir=str(tmp_path / "s2_cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
            screenshot=ScreenshotConfig(use_tspi_ctrl_shot=False, use_fastcap=False),
        )
        with PhoneController(cfg, transport=tr) as phone:
            # [M1] Cold escape key("home") MUST NOT cold-boot TspiCtrl JVM; uses fast `input keyevent` directly
            phone.key("home")
            assert phone._fastui is not None and not phone._fastui.daemon_active
            assert fake.commands == []
            assert any("input keyevent KEYCODE_HOME" in c for c in tr.shell_cmds)

            # [L3] Wrapped ring-buffer toasts (out-of-order raw slots) MUST be returned oldest->newest chronologically
            fake.toasts = [
                (50, "com.app", "newest"),
                (900, "com.app", "oldest"),
                (300, "com.app", "middle"),
            ]
            obs = phone.observe(include_screenshot=False)
            assert [t["text"] for t in obs.toasts] == ["oldest", "middle", "newest"]
            assert phone._fastui.daemon_active and phone._fastui.supports_v2

            # [M1] When warm, key("home") uses <25ms TspiCtrl KEY
            pre_shell_keys = [c for c in tr.shell_cmds if c.startswith("input keyevent")]
            phone.key("home")
            assert [c for c in tr.shell_cmds if c.startswith("input keyevent")] == pre_shell_keys
            assert "KEY 3 0 0" in fake.commands

            # [H2] Explicit Android rejection (TSPI_OK 0) safely falls back to `input tap`
            fake.reject_cmd = "TAP"
            pre_taps = [c for c in tr.shell_cmds if c.startswith("input tap")]
            phone.tap(x=200, y=300)
            assert len([c for c in tr.shell_cmds if c.startswith("input tap")]) == len(pre_taps) + 1

            # [H2] Post-write EOF on mutating TAP MUST NOT retry and MUST NOT fall back to `input tap`!
            fake.commands.clear()
            pre_taps2 = [c for c in tr.shell_cmds if c.startswith("input tap")]
            fake.drop_after_cmd = "TAP"
            with pytest.raises(AdbTransportError) as exc_eof:
                phone.tap(x=400, y=500)
            assert exc_eof.value.details.get("stage") == "tspi_ctrl_ambiguous_mutation"
            assert [c for c in fake.commands if c.startswith("TAP ")] == ["TAP 400 500 0"]
            assert [c for c in tr.shell_cmds if c.startswith("input tap")] == pre_taps2

            # Re-warm daemon via observe, then test post-write TSPI_ERR_ on SET_TEXT
            phone.observe(include_screenshot=False)
            fake.err_after_cmd = "SET_TEXT"
            with pytest.raises(AdbTransportError) as exc_err:
                phone.input_text("不能重复", clear_first=True)
            assert exc_err.value.details.get("stage") == "tspi_ctrl_ambiguous_mutation"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # [L2] Async widget returning st_ok=True with empty readback "" MUST force clear_first=True on fallback
            fake.mw_xml = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<displays><display id='0'>"
                "<window index='0' title='S' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
                "<hierarchy rotation='0'>"
                "<node text='' content-desc='输入框' bounds='[100,200][900,320]' class='android.widget.EditText' clickable='true' />"
                "</hierarchy></window></display></displays>"
            )
            fake.set_text_readback_override = ""
            seen_clear: list[bool] = []
            import tspi_phone.controller as ctrl_mod

            orig_it = ctrl_mod._input_text

            def _spy_it(*args: Any, **kwargs: Any) -> Any:
                seen_clear.append(bool(kwargs.get("clear_first", False)))
                return orig_it(*args, **kwargs)

            monkeypatch.setattr(ctrl_mod, "_input_text", _spy_it)
            phone.observe(include_screenshot=False, force_refresh=True)
            res_l2 = phone.input_text("异步回退", desc="输入框", clear_first=False)
            assert res_l2["strategy"] == "clipboard_paste"
            assert seen_clear == [True]
    finally:
        fake.close()


def test_pr11_unfocused_input_fail_closed_global_search_flags_and_scroll_quiet_dedup(tmp_path: Path) -> None:
    """[PR #11] Unfocused input_text fails closed, open_global_search resets task, scroll_find skips redundant double-dump."""
    fake = _FakeTspiCtrlV2Server()
    try:
        unfocused_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Search' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='搜索框' bounds='[100,150][900,260]' class='android.widget.EditText' clickable='true' focused='false' />"
            "<node text='关于本机' bounds='[100,400][900,520]' class='android.widget.TextView' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        fake.mw_xml = unfocused_xml
        fake.set_text_null = True
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg, transport=tr) as phone:
            phone.observe(include_screenshot=False)

            # 1a) TspiCtrl TSPI_NULL_ + ime_visible=False MUST raise ElementNotFoundError (zero clipboard paste!)
            with pytest.raises(ElementNotFoundError) as exc_null:
                phone.input_text("泰山派", clear_first=True)
            assert exc_null.value.details.get("stage") == "no_focused_input"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # 1b) Unfocused clear_first=False and strategy='clipboard' MUST also fail closed
            with pytest.raises(ElementNotFoundError) as exc_append:
                phone.input_text("泰山派", clear_first=False)
            assert exc_append.value.details.get("stage") == "no_focused_input"
            with pytest.raises(ElementNotFoundError):
                phone.input_text("泰山派", strategy="clipboard")
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # 1c) Passing explicit desc/ref taps target first and succeeds cleanly via fallback
            res_targeted = phone.input_text("泰山派", desc="搜索框", clear_first=True)
            assert res_targeted["ok"] is True and res_targeted["strategy"] == "clipboard_paste"

            # 2) open_global_search passes -f 0x10008000 by default and honors clear_task=False
            phone.open_global_search()
            assert any("am start -W -f 0x10008000 -a android.search.action.GLOBAL_SEARCH" in c for c in tr.shell_cmds)
            tr.shell_cmds.clear()
            phone.open_global_search(clear_task=False)
            assert any(c == "am start -W -a android.search.action.GLOBAL_SEARCH" for c in tr.shell_cmds)

            # 3a) PhoneController._wait_ui_settled default poll_sec is aligned to 0.12 (not stale 0.18)
            import inspect

            assert inspect.signature(PhoneController._wait_ui_settled).parameters["poll_sec"].default == 0.12

            # 3b) scroll_find with genuine WAIT_QUIET (>=60% quiet_ms) performs only 1 post-swipe UI dump
            fake.commands.clear()
            fake.wait_quiet_delay_sec = 0.10
            orig_serve_xml = fake.mw_xml
            p0_xml = (
                "<?xml version='1.0' encoding='UTF-8'?>"
                "<displays><display id='0'>"
                "<window index='0' title='Settings' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
                "<hierarchy rotation='0'>"
                "<node text='WLAN' bounds='[100,200][900,320]' class='android.widget.TextView' clickable='true' />"
                "</hierarchy></window></display></displays>"
            )
            fake.mw_xml = p0_xml
            orig_swipe = phone.swipe

            def _swipe_flip(*args: Any, **kwargs: Any) -> dict[str, Any]:
                fake.mw_xml = orig_serve_xml
                return orig_swipe(*args, **kwargs)

            phone.swipe = _swipe_flip  # type: ignore[method-assign]
            sf = phone.scroll_find(text="关于本机", max_swipes=3, settle_sec=0.3, tap_on_found=False)
            assert sf["found"] is True and sf["swipes"] == 1
            dump_cmds = [c for c in fake.commands if c.startswith("DUMP_")]
            quiet_cmds = [c for c in fake.commands if c.startswith("WAIT_QUIET ")]
            assert len(quiet_cmds) == 1
            # 1 initial dump + 1 post-swipe dump (NOT 1 initial + 2 post-swipe!)
            assert len(dump_cmds) == 2

            # 3c) Instant WAIT_QUIET (<min_quiet_sec, e.g. stale stamp) MUST NOT skip 8px layout-match verification
            fake.commands.clear()
            fake.wait_quiet_delay_sec = 0.0
            fake.mw_xml = p0_xml
            sf_inst = phone.scroll_find(text="关于本机", max_swipes=3, settle_sec=0.3, tap_on_found=False)
            assert sf_inst["found"] is True and sf_inst["swipes"] == 1
            assert len([c for c in fake.commands if c.startswith("DUMP_")]) >= 3

            # 4) doctor() ext_sr uses word/path boundary so com.oplus.screenrecorder is excluded
            phone.doctor()
            assert any("(^|/|[[:space:]])[s]creenrecord($|[[:space:]])" in c for c in tr.shell_cmds)
    finally:
        fake.close()


def test_pr11_r1_stale_guard_ordering_cached_focus_bypass_and_custom_focused_view(tmp_path: Path) -> None:
    """[PR #11 R1] Pre-guard refresh blocks late password modal, prevents stale-focus bypass, and preserves custom focused Views."""
    fake = _FakeTspiCtrlV2Server()
    try:
        benign_unfocused_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Home' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='设置' bounds='[80,400][520,620]' class='android.widget.TextView' clickable='true' />"
            "<node text='相机' bounds='[560,400][1000,620]' class='android.widget.TextView' clickable='true' />"
            "<node text='相册' bounds='[80,700][520,920]' class='android.widget.TextView' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        sparse_canvas_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='MiniApp' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='返回' bounds='[40,80][180,150]' class='android.widget.TextView' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        pwd_modal_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Pay' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='支付密码' bounds='[100,400][900,520]' class='android.widget.EditText' clickable='true' focused='true' password='true' />"
            "</hierarchy></window></display></displays>"
        )
        focused_edit_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Search' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='搜索框' bounds='[100,150][900,260]' class='android.widget.EditText' clickable='true' focused='true' />"
            "</hierarchy></window></display></displays>"
        )
        custom_focused_view_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Web' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' bounds='[100,200][900,320]' class='android.view.View' clickable='false' focused='true' />"
            "<node text='网页标题' bounds='[100,80][600,140]' class='android.widget.TextView' />"
            "</hierarchy></window></display></displays>"
        )
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg, transport=tr) as phone:
            # R1-1: Cached benign unfocused UI (>50ms old), then password modal pops -> MUST refresh BEFORE ActionGuard & block!
            fake.mw_xml = benign_unfocused_xml
            phone.observe(include_screenshot=False)
            time.sleep(0.06)
            fake.mw_xml = pwd_modal_xml
            with pytest.raises(GuardBlockedError):
                phone.input_text("123456", clear_first=False)
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # R1-2a: Cached focused EditText (both >50ms AND <50ms), then live foreground loses focus + TSPI_NULL_ -> MUST fail closed!
            fake.mw_xml = focused_edit_xml
            fake.set_text_null = True
            phone.observe(include_screenshot=False, force_refresh=True)
            fake.mw_xml = benign_unfocused_xml  # immediately lost focus (<50ms cache age!)
            with pytest.raises(ElementNotFoundError) as exc_stale:
                phone.input_text("漏网之鱼", clear_first=True)
            assert exc_stale.value.details.get("stage") == "no_focused_input"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # R1-2b: Unlabeled custom android.view.View with focused='true' MUST survive ui_tree pruning AND not be falsely rejected!
            fake.mw_xml = custom_focused_view_xml
            fake.set_text_null = True
            obs_custom = phone.observe(include_screenshot=False, force_refresh=True)
            assert obs_custom.ui is not None and any(el.focused and not el.editable for el in obs_custom.ui.elements)
            res_custom = phone.input_text("自定义输入", clear_first=True)
            assert res_custom["ok"] is True and res_custom["strategy"] == "clipboard_paste"

            # R1-2b (sparse): Canvas/MiniApp sparse tree MUST NOT be falsely rejected on TSPI_NULL_
            fake.mw_xml = sparse_canvas_xml
            obs_sparse = phone.observe(include_screenshot=False, force_refresh=True)
            assert obs_sparse.ui is not None and obs_sparse.ui.is_sparse is True
            res_sparse = phone.input_text("小程序输入", clear_first=True)
            assert res_sparse["ok"] is True and res_sparse["strategy"] == "clipboard_paste"

            # R1-1 (post-guard refresh): <50ms cached focus + TSPI_NULL_ refreshes into pwd_modal -> MUST re-run Guard & block!
            fake.mw_xml = focused_edit_xml
            phone.observe(include_screenshot=False, force_refresh=True)
            fake.mw_xml = pwd_modal_xml
            tr.shell_cmds.clear()
            with pytest.raises(GuardBlockedError):
                phone.input_text("654321", clear_first=True)
            assert not any("service call clipboard" in c for c in tr.shell_cmds)
    finally:
        fake.close()


def test_pr11_r2_focused_containers_pruned_and_rejected_h4_callback_and_folding(tmp_path: Path) -> None:
    """[PR #11 R2] Focused FrameLayout/WebView containers cannot bypass no_focused_input; H4 callback suppressed; folding preserves focused Views."""
    fake = _FakeTspiCtrlV2Server()
    try:
        # 1) ColorOS Settings FrameLayout(list_container, focused=True) + SET_TEXT returning (False, '') MUST fail closed
        settings_container_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Settings' bounds='[0,0][1264,2780]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' resource-id='android:id/list_container' bounds='[0,695][1264,2780]' class='android.widget.FrameLayout' clickable='false' focused='true'>"
            "<node text='WLAN' bounds='[80,750][1180,920]' class='android.widget.TextView' clickable='true' />"
            "<node text='蓝牙' bounds='[80,950][1180,1120]' class='android.widget.TextView' clickable='true' />"
            "<node text='移动网络' bounds='[80,1150][1180,1320]' class='android.widget.TextView' clickable='true' />"
            "</node></hierarchy></window></display></displays>"
        )
        webview_container_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Search' bounds='[0,0][1264,2780]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='搜索' bounds='[80,160][1180,280]' class='android.widget.EditText' clickable='true' focused='false' />"
            "<node text='重开测试 - 百度' bounds='[35,1897][1235,2780]' class='android.webkit.WebView' clickable='false' focused='true' />"
            "<node text='热搜推荐' bounds='[80,400][1180,540]' class='android.widget.TextView' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        nested_focused_view_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='SearchBar' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' bounds='[60,120][1020,260]' class='android.widget.LinearLayout' clickable='true' focused='false'>"
            "<node text='搜索商品' bounds='[80,140][400,240]' class='android.widget.TextView' clickable='false' />"
            "<node text='' bounds='[420,140][980,240]' class='android.view.View' clickable='false' focused='true' />"
            "</node>"
            "<node text='首页推荐' bounds='[80,400][980,620]' class='android.widget.TextView' clickable='true' />"
            "<node text='猜你喜欢' bounds='[80,700][980,920]' class='android.widget.TextView' clickable='true' />"
            "</hierarchy></window></display></displays>"
        )
        focused_edit_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Search' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='搜索框' bounds='[100,150][900,260]' class='android.widget.EditText' clickable='true' focused='true' />"
            "</hierarchy></window></display></displays>"
        )
        pwd_modal_xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<displays><display id='0'>"
            "<window index='0' title='Pay' bounds='[0,0][1080,2400]' active='true' focused='true' id='1' layer='1' type='TYPE_APPLICATION'>"
            "<hierarchy rotation='0'>"
            "<node text='' content-desc='支付密码' bounds='[100,400][900,520]' class='android.widget.EditText' clickable='true' focused='true' password='true' />"
            "</hierarchy></window></display></displays>"
        )

        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt1"),
            cache_dir=str(tmp_path / "cache1"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg, transport=tr) as phone:
            fake.mw_xml = settings_container_xml
            fake.set_text_reject = True
            obs = phone.observe(include_screenshot=False)
            assert obs.ui is not None
            # FrameLayout(list_container) MUST be pruned (not leaked into UiSnapshot with prio=0)
            assert not any(el.cls == "FrameLayout" and el.res_id == "list_container" for el in obs.ui.elements)
            assert obs.ui.has_focused_input(screen_width=1264, screen_height=2780) is False
            with pytest.raises(ElementNotFoundError) as exc1:
                phone.input_text("不应写入1", clear_first=True)
            assert exc1.value.details.get("stage") == "no_focused_input"
            with pytest.raises(ElementNotFoundError) as exc2:
                phone.input_text("不应写入2", clear_first=False)
            assert exc2.value.details.get("stage") == "no_focused_input"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # WebView focused container on unfocused global search MUST also fail closed
            fake.mw_xml = webview_container_xml
            phone.observe(include_screenshot=False, force_refresh=True)
            with pytest.raises(ElementNotFoundError) as exc_wv:
                phone.input_text("暖重开测试", clear_first=True)
            assert exc_wv.value.details.get("stage") == "no_focused_input"
            assert not any("service call clipboard" in c for c in tr.shell_cmds)

            # R2-3: Nested custom focused <View> inside foldable clickable LinearLayout MUST NOT be swallowed!
            fake.mw_xml = nested_focused_view_xml
            obs_fold = phone.observe(include_screenshot=False, force_refresh=True)
            assert obs_fold.ui is not None
            assert any(el.cls == "View" and el.focused for el in obs_fold.ui.elements)
            assert obs_fold.ui.has_focused_input(screen_width=1080, screen_height=2400) is True
            res_nested = phone.input_text("嵌套自定义输入", clear_first=True)
            assert res_nested["ok"] is True and res_nested["strategy"] == "clipboard_paste"

        # R2-2: refreshed_after_guard runs TOCTOU FIRST and suppresses confirm_callback (H4) on both window jump and same-window modal
        cb_calls: list[str] = []
        guard_cb = ActionGuard(confirm_callback=lambda d: (cb_calls.append(d.action_summary), True)[1])
        # Case A: mid-flight jump to Alipay Cashier after <50ms cached focused EditText + TSPI_NULL_
        tr_jump = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Search", False),
                ("com.example.shop", "com.example.shop/.Search", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        cfg2 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt2"),
            cache_dir=str(tmp_path / "cache2"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg2, transport=tr_jump, guard=guard_cb) as phone_j:
            fake.set_text_reject = False
            fake.set_text_null = True
            fake.mw_xml = focused_edit_xml
            phone_j.observe(include_screenshot=False)
            fake.mw_xml = pwd_modal_xml
            with pytest.raises(GuardBlockedError) as exc_jump:
                phone_j.input_text("123456", clear_first=True)
            assert cb_calls == []
            assert exc_jump.value.confirmation["screen_context"]["package"] == "com.eg.android.AlipayGphone"
            assert not any("service call clipboard" in c for c in tr_jump.shell_cmds)

        # Case B: same window but password modal popped mid-flight -> Guard MUST block with allow_callback=False!
        tr_same = _V2MockTransport(
            fake.port,
            state_sequence=[("com.example.shop", "com.example.shop/.Search", False)],
        )
        cfg3 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt3"),
            cache_dir=str(tmp_path / "cache3"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg3, transport=tr_same, guard=guard_cb) as phone_s:
            fake.set_text_null = True
            fake.mw_xml = focused_edit_xml
            phone_s.observe(include_screenshot=False)
            fake.mw_xml = pwd_modal_xml
            with pytest.raises(GuardBlockedError):
                phone_s.input_text("123456", clear_first=True)
            assert cb_calls == []
            assert not any("service call clipboard" in c for c in tr_same.shell_cmds)
    finally:
        fake.close()
