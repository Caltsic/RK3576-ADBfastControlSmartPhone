"""Shared mock transports, fake `TspiCtrl v2` loopback server, and factories for `tspi_phone` unit tests."""

from __future__ import annotations

import base64
import io
import random
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

from tspi_phone.config import GuardConfig, PhoneConfig, ScreenshotConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.transport import AdbTransport, ShellResult

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]


def make_state_output(
    *,
    pkg: str = "com.example.shop",
    act: str = ".MainActivity",
    win: str | None = None,
    flag_secure: bool = False,
    ime_visible: bool = False,
    extra_win_block: str = "",
) -> str:
    """Build deterministic combined `dumpsys` state probe output (`===WM===` ... `===END===`)."""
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


def make_solid_png(w: int = 1200, h: int = 2400, *, color: tuple[int, int, int] = (30, 90, 180)) -> bytes:
    assert Image is not None
    im = Image.new("RGB", (w, h), color=color)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def make_noisy_png(width: int, height: int, *, seed: int = 7) -> bytes:
    assert Image is not None
    rng = random.Random(seed)
    data = bytes(rng.getrandbits(8) for _ in range(width * height * 3))
    im = Image.frombytes("RGB", (width, height), data)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def make_jpeg_bytes(w: int = 120, h: int = 240, *, color: tuple[int, int, int] = (40, 120, 200)) -> bytes:
    assert Image is not None
    im = Image.new("RGB", (w, h), color=color)
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=75)
    return buf.getvalue()


class ScriptedPhoneTransport(AdbTransport):
    """Unified scripted ADB transport fake shared across PR #6/#7/#8 unit tests."""

    def __init__(
        self,
        xml_pages: list[str] | None = None,
        *,
        pkg: str = "com.example.shop",
        act: str = ".MainActivity",
        flag_secure: bool = False,
        ime_visible: bool = False,
        png_size: tuple[int, int] = (1200, 2400),
    ) -> None:
        super().__init__(auto_start_server=False)
        self.pkg = pkg
        self.act = act
        self.flag_secure = flag_secure
        self.ime_visible = ime_visible
        self.xml_pages = list(xml_pages or ["<hierarchy rotation='0'></hierarchy>"])
        self.page_idx = 0
        self.shell_cmds: list[str] = []
        self.uiauto_calls = 0
        self.png_size = png_size
        self.png_bytes: bytes | None = None
        self.on_dump_hook: Any = None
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

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs: Any) -> bytes:  # type: ignore[override]
        if "uiautomator" in shell_cmd:
            self.uiauto_calls += 1
            idx = min(self.page_idx, len(self.xml_pages) - 1)
            raw = self.xml_pages[idx]
            if not raw.lstrip().startswith("<?xml"):
                raw = f"<?xml version='1.0' encoding='UTF-8' ?>{raw}"
            out = raw.encode("utf-8")
            if self.on_dump_hook is not None:
                self.on_dump_hook(self)
            return out
        if "screencap" in shell_cmd:
            if self.png_bytes is None:
                self.png_bytes = make_solid_png(*self.png_size)
            return self.png_bytes
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")

    def shell(self, serial: str, shell_cmd: str, **kwargs: Any) -> ShellResult:  # type: ignore[override]
        self.shell_cmds.append(shell_cmd)
        if "===WM===" in shell_cmd:
            return ShellResult(
                make_state_output(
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
            return ShellResult(
                "model=RMX5090\nsdk=36\nabi=arm64-v8a\n===WM===\nPhysical size: 1264x2780\n===IMES===\n",
                "",
                0,
                3.0,
            )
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


def make_scripted_controller(
    tr: ScriptedPhoneTransport,
    tmp_path: Path,
    *,
    max_nodes: int = 60,
    guard_max_age: float = 3.0,
) -> PhoneController:
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path),
        screenshot=ScreenshotConfig(use_fastcap=False, prefer_raw_fallback=False, max_inline_bytes=65_536),
        ui=UiBudgetConfig(use_fastui=False, max_nodes=max_nodes),
        guard=GuardConfig(guard_ui_max_age_sec=guard_max_age),
    )
    return PhoneController(cfg, transport=tr)


def v2_pkt(pkt_id: int, payload: bytes) -> bytes:
    return struct.pack("<BI", pkt_id, len(payload)) + payload


class FakeTspiCtrlV2Server:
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
            conn.sendall(v2_pkt(1, b"TSPI_READY_" + nonce + b" 44556 v2\n"))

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
                    conn.sendall(v2_pkt(3, b"\x00"))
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
                        conn.sendall(v2_pkt(3, b"\x00"))
                        return
                    if self.drop_after_cmd == cmd:
                        self.drop_after_cmd = None
                        return
                    if self.err_after_cmd == cmd:
                        self.err_after_cmd = None
                        conn.sendall(v2_pkt(1, b"TSPI_ERR_" + nonce + b"\n"))
                        continue
                    if self.reject_cmd == cmd and cmd in ("TAP", "SWIPE", "KEY"):
                        self.reject_cmd = None
                        conn.sendall(v2_pkt(1, b"TSPI_OK_" + nonce + b" 0\n"))
                        continue
                    if cmd in ("DUMP_W_C", "DUMP_W_U", "DUMP_C", "DUMP_U"):
                        if self.dump_delay_sec > 0.0:
                            time.sleep(self.dump_delay_sec)
                        conn.sendall(v2_pkt(1, self.mw_xml.encode("utf-8") + b"\nTSPI_END_" + nonce + b"\n"))
                    elif cmd in ("TAP", "SWIPE", "KEY", "WAIT_QUIET"):
                        if cmd == "WAIT_QUIET" and self.wait_quiet_delay_sec > 0.0:
                            time.sleep(self.wait_quiet_delay_sec)
                        conn.sendall(v2_pkt(1, b"TSPI_OK_" + nonce + b" 1\n"))
                    elif cmd == "SHOT":
                        if self.shot_null or Image is None:
                            conn.sendall(v2_pkt(1, b"TSPI_NULL_" + nonce + b"\n"))
                        else:
                            jpg = make_jpeg_bytes(120, 240)
                            b64 = base64.b64encode(jpg)
                            frame = (
                                b"TSPI_SHOT_" + nonce + f" 1080 2400 120 240 {len(jpg)}\n".encode("ascii")
                                + b64 + b"\nTSPI_END_" + nonce + b"\n"
                            )
                            conn.sendall(v2_pkt(1, frame))
                    elif cmd == "SET_TEXT":
                        if self.set_text_null:
                            conn.sendall(v2_pkt(1, b"TSPI_NULL_" + nonce + b"\n"))
                        elif self.set_text_reject:
                            conn.sendall(v2_pkt(1, b"TSPI_TEXT_" + nonce + b" 0 \n"))
                        else:
                            raw_txt = base64.b64decode(parts[1]).decode("utf-8")
                            rb = raw_txt if self.set_text_readback_override is None else self.set_text_readback_override
                            rb_b64 = base64.b64encode(rb.encode("utf-8"))
                            conn.sendall(v2_pkt(1, b"TSPI_TEXT_" + nonce + b" 1 " + rb_b64 + b"\n"))
                    elif cmd == "EVENTS":
                        lines = [b"TSPI_EVTS_" + nonce + b" 95 7"]
                        for age, pkg, msg in self.toasts:
                            lines.append(f"{age}\t{pkg}\t{msg}".encode("utf-8"))
                        self.toasts = []
                        lines.append(b"TSPI_END_" + nonce)
                        conn.sendall(v2_pkt(1, b"\n".join(lines) + b"\n"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class V2MockTransport(AdbTransport):
    """Loopback `shell,v2` transport backed by `FakeTspiCtrlV2Server`."""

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
