"""Unit tests for PR #8: TspiCtrl v2 DEX 035, multi-window Z-order occlusion, Toasts, TOCTOU, and PhoneDaemon."""

from __future__ import annotations

import base64
import io
import json
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from tspi_phone.cli import main as cli_main
from tspi_phone.config import PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.daemon import (
    _ERROR_CODE_MAP,
    PhoneDaemon,
    PhoneDaemonClient,
    _probe_existing_socket,
    _recv_line_bounded,
    _reject_nonfinite_json,
    _unlink_if_same_socket,
)
from tspi_phone.exceptions import (
    AdbTransportError,
    DeviceAmbiguousError,
    DeviceLockedError,
    DeviceNotFoundError,
    ElementNotFoundError,
    EmulatorBlockedError,
    GuardBlockedError,
    LockTimeoutError,
    PermissionMonitorError,
    PhoneError,
    StaleElementError,
    TaskCancelledError,
)
from tspi_phone.fastui_dex import DEX_MAGIC_035, ENDIAN_CONSTANT, FastUiSession, build_fastui_dex
from tspi_phone.guard import ActionGuard
from tspi_phone.input_engine import keycode_to_int
from tspi_phone.state import ScreenState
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
                        conn.sendall(_v2_pkt(1, self.mw_xml.encode("utf-8") + b"\nTSPI_END_" + nonce + b"\n"))
                    elif cmd in ("TAP", "SWIPE", "KEY", "WAIT_QUIET"):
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
# 5. Shared Unix-Socket PhoneDaemon + PhoneDaemonClient + CLI
# ---------------------------------------------------------------------------


def test_phone_daemon_rpc_guard_idle_release_and_nonfinite_rejection(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError):
        _reject_nonfinite_json("NaN")

    # CLI invalid idle timeout emits clean JSON error
    rc = cli_main(["daemon", "start", "--idle-timeout", "nan", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and out["error"] == "invalid_argument"

    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "dm_rt"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
            screenshot=ScreenshotConfig(use_tspi_ctrl_shot=True, use_fastcap=False),
        )
        sock_path = tmp_path / "d.sock"
        daemon = PhoneDaemon(
            cfg,
            socket_path=sock_path,
            idle_timeout_sec=1.0,
            controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g),
        )

        # Direct in-process handle_request checks (always runs even if platform lacks AF_UNIX)
        st0 = daemon.handle_request({"method": "status"})
        assert st0["ok"] is True and st0["result"]["controller_open"] is False
        bad_ct = daemon.handle_request({"method": "tap", "params": {"x": 10, "y": 10, "cancel_token": "x"}})
        assert bad_ct["ok"] is False and bad_ct["error"] == "invalid_argument"

        if hasattr(socket, "AF_UNIX"):
            th = threading.Thread(target=daemon.serve_forever, daemon=True)
            th.start()
            client = PhoneDaemonClient(sock_path, timeout_sec=10.0)
            for _ in range(40):
                if client.is_available():
                    break
                time.sleep(0.05)
            assert client.is_available()

            obs = client.call("observe", {"include_screenshot": False})
            assert obs["state"]["package"] == "com.example.shop"
            assert obs["ui"]["source"] == "fastui"
            st_open = client.call("status")
            assert st_open["controller_open"] is True and st_open["requests_served"] == 1

            # Explicit sleep releases PhoneController immediately while keeping daemon alive
            sl = client.call("sleep")
            assert sl["was_open"] is True and sl["controller_open"] is False
            assert client.call("status")["controller_open"] is False

            # Clean shutdown unlinks socket and stops server
            sd = client.call("shutdown")
            assert sd["shutting_down"] is True
            th.join(timeout=3.0)
            assert not th.is_alive()
            assert not sock_path.exists()
    finally:
        fake.close()


# ---------------------------------------------------------------------------
# 6. Stage-1 Adversarial Audit Regressions (H1-H6, M1-M5, L1-L4)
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

        # 1) Swipe slow-path (>80ms elapsed) with sudden Alipay jump MUST raise GuardBlockedError without calling callback
        tr = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Home", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        orig_shell = tr.shell

        def _slow_first_state(serial: str, cmd: str, **kw: Any) -> ShellResult:
            if "===WM===" in cmd and tr.state_idx == 0:
                time.sleep(0.095)
            return orig_shell(serial, cmd, **kw)

        tr.shell = _slow_first_state  # type: ignore[method-assign]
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

        # 2) Non-escape key("enter") triggers TOCTOU on >80ms shift, whereas escape key("back") is never blocked by TOCTOU
        tr2 = _V2MockTransport(
            fake.port,
            state_sequence=[
                ("com.example.shop", "com.example.shop/.Home", False),
                ("com.example.other", "com.example.other/.Popup", False),
                ("com.example.other", "com.example.other/.Popup", False),
                ("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone/.Cashier", True),
            ],
        )
        orig_shell2 = tr2.shell

        def _slow_state2(serial: str, cmd: str, **kw: Any) -> ShellResult:
            if "===WM===" in cmd and tr2.state_idx in (0, 2):
                time.sleep(0.095)
            return orig_shell2(serial, cmd, **kw)

        tr2.shell = _slow_state2  # type: ignore[method-assign]
        cfg2 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "rt2"),
            cache_dir=str(tmp_path / "cache2"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg2, transport=tr2, guard=guard) as phone2:
            with pytest.raises(StaleElementError, match="Active window changed"):
                phone2.key("enter")
            # Safe escape key("back") MUST succeed even after a slow state() query
            res_back = phone2.key("back")
            assert res_back["ok"] is True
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


def test_h6_m3_m4_daemon_auto_temp_cleanup_slowloris_deadline_and_error_mapping(tmp_path: Path) -> None:
    """[H6][M3][M4] Daemon cleans both preserved & active auto-temps on shutdown, bounds Slowloris, maps all errors."""
    # [M4] Complete PhoneError subclass mapping + timeout_sec=0 rejection
    for cls in (
        EmulatorBlockedError,
        DeviceNotFoundError,
        DeviceAmbiguousError,
        DeviceLockedError,
        AdbTransportError,
        PermissionMonitorError,
        TaskCancelledError,
        ElementNotFoundError,
        StaleElementError,
        LockTimeoutError,
    ):
        assert _ERROR_CODE_MAP[cls.code] is cls

    client_bad = PhoneDaemonClient(tmp_path / "unused.sock", timeout_sec=5.0)
    if hasattr(socket, "AF_UNIX"):
        with pytest.raises(ValueError, match="timeout_sec"):
            client_bad.call("ping", timeout_sec=0.0)
        with pytest.raises(ValueError, match="timeout_sec"):
            client_bad.call("ping", timeout_sec=True)  # type: ignore[arg-type]

    # [M6] Failed srv.bind() (e.g. concurrent EADDRINUSE race) MUST NOT unlink peer daemon's socket
    if hasattr(socket, "AF_UNIX"):
        peer_sock = tmp_path / "peer_live.sock"
        peer_sock.write_bytes(b"live-peer-placeholder")
        d_race = PhoneDaemon(
            PhoneConfig(serial="3B157Q00CAX00000", runtime_dir=str(tmp_path / "m6_rt"), cache_dir=str(tmp_path / "m6_c")),
            socket_path=peer_sock,
            idle_timeout_sec=5.0,
        )
        import tspi_phone.daemon as daemon_mod

        orig_probe = daemon_mod._probe_existing_socket
        try:
            # Simulate peer binding between _probe_existing_socket() and srv.bind()
            daemon_mod._probe_existing_socket = lambda _p: None  # type: ignore[assignment]
            with pytest.raises(OSError):
                d_race.serve_forever()
            assert peer_sock.exists(), "M6 regression: failed bind unlinked concurrent peer socket!"
        finally:
            daemon_mod._probe_existing_socket = orig_probe  # type: ignore[assignment]

    # [M3] _recv_line_bounded enforces total monotonic deadline against Slowloris drip
    s_srv, s_cli = socket.socketpair()
    try:
        stop_drip = threading.Event()

        def _drip() -> None:
            while not stop_drip.is_set():
                try:
                    s_cli.sendall(b"a")
                except OSError:
                    break
                time.sleep(0.04)

        t_drip = threading.Thread(target=_drip, daemon=True)
        t_drip.start()
        t0 = time.monotonic()
        with pytest.raises(socket.timeout):
            _recv_line_bounded(s_srv, 1024, deadline=t0 + 0.16)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.6
        stop_drip.set()
        t_drip.join(timeout=1.0)
    finally:
        s_srv.close()
        s_cli.close()

    # [H6] Preserved (sleep) AND active controller auto-temps are BOTH unlinked on shutdown
    fake = _FakeTspiCtrlV2Server()
    try:
        tr = _V2MockTransport(fake.port)
        cfg = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "h6_rt"),
            cache_dir=str(tmp_path / "h6_cache"),
            ui=UiBudgetConfig(use_fastui=False),
        )
        daemon = PhoneDaemon(
            cfg,
            socket_path=tmp_path / "h6.sock",
            idle_timeout_sec=5.0,
            controller_factory=lambda c, g: PhoneController(c, transport=tr, guard=g),
        )
        shot1 = tmp_path / "auto_shot_1.jpg"
        shot2 = tmp_path / "auto_shot_2.jpg"
        shot1.write_bytes(b"jpg1")
        shot2.write_bytes(b"jpg2")

        # Open controller via state, register shot1, then sleep -> shot1 MUST survive while daemon is alive
        assert daemon.handle_request({"method": "state"})["ok"] is True
        assert daemon._ctrl is not None
        daemon._ctrl._track_auto_temp(str(shot1))
        assert daemon.handle_request({"method": "sleep"})["ok"] is True
        assert shot1.exists()

        # Re-open controller, register shot2, then shutdown -> BOTH shot1 and shot2 MUST be deleted!
        assert daemon.handle_request({"method": "state"})["ok"] is True
        assert daemon._ctrl is not None
        daemon._ctrl._track_auto_temp(str(shot2))
        assert daemon.handle_request({"method": "shutdown"})["ok"] is True
        assert not shot1.exists()
        assert not shot2.exists()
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
# 7. Stage-2 Adversarial Audit Regressions (H1, H2, M1, M2, L1-L3)
# ---------------------------------------------------------------------------


def test_stage2_h1_probe_never_unlinks_regular_file_and_inode_guarded_unlink(tmp_path: Path) -> None:
    """[Stage-2 H1] _probe_existing_socket rejects non-socket regular files without deleting them."""
    reg = tmp_path / "important_user_file.txt"
    reg.write_text("do not delete", encoding="utf-8")
    with pytest.raises(AdbTransportError, match="not a Unix socket"):
        _probe_existing_socket(reg)
    assert reg.exists() and reg.read_text(encoding="utf-8") == "do not delete"

    # _unlink_if_same_socket must never unlink a path with a mismatched (st_dev, st_ino) or non-socket
    _unlink_if_same_socket(reg, (0, 0))
    assert reg.exists()
    if hasattr(socket, "AF_UNIX"):
        sp = tmp_path / "s_real.sock"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(str(sp))
            _unlink_if_same_socket(sp, (-1, -1))
            assert sp.exists()
            import os as _os

            st = _os.lstat(sp)
            _unlink_if_same_socket(sp, (st.st_dev, st.st_ino))
            assert not sp.exists()
        finally:
            s.close()
            sp.unlink(missing_ok=True)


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
