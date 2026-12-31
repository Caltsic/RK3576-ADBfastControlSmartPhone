"""Unit tests for PR #5: bidirectional `ShellV2Stream`, `TspiFastUi --daemon` DEX 035, and burst `FastUiSession`."""

from __future__ import annotations

import hashlib
import re
import socket
import struct
import threading
import time
import zlib
from pathlib import Path

import pytest

from tspi_phone.config import PhoneConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import AdbTransportError, TaskCancelledError
from tspi_phone.fastui_dex import DEX_MAGIC_035, ENDIAN_CONSTANT, FastUiSession, build_fastui_dex
from tspi_phone.tasks import CancellationToken
from tspi_phone.transport import AdbTransport, ShellResult, ShellV2Stream


def _v2_pkt(pkt_id: int, payload: bytes) -> bytes:
    return struct.pack("<BI", pkt_id, len(payload)) + payload


def _read_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf.extend(chunk)
    return bytes(buf)


def _read_adb_cmd(conn: socket.socket) -> str:
    ln = int(_read_exact(conn, 4).decode("ascii"), 16)
    return _read_exact(conn, ln).decode("utf-8")


# ---------------------------------------------------------------------------
# 1. DEX 035 structural verification (2 direct methods + daemon markers)
# ---------------------------------------------------------------------------


def test_build_fastui_dex_v2_two_methods_valid_dex035() -> None:
    dex = build_fastui_dex()
    assert dex[:8] == DEX_MAGIC_035
    checksum, sha1, file_size, header_size, endian = struct.unpack_from("<I20sIII", dex, 8)
    assert file_size == len(dex)
    assert header_size == 0x70
    assert endian == ENDIAN_CONSTANT
    assert sha1 == hashlib.sha1(dex[32:]).digest()
    assert checksum == (zlib.adler32(dex[12:]) & 0xFFFFFFFF)

    # Verify map_list reports >= 18 code_items (TspiFastUi + EvtListener) and v2 unified protocol strings exist
    map_off = struct.unpack_from("<I", dex, 52)[0]
    map_size = struct.unpack_from("<I", dex, map_off)[0]
    code_count = 0
    for i in range(map_size):
        item_type, _, count, _ = struct.unpack_from("<HHII", dex, map_off + 4 + i * 12)
        if item_type == 0x2001:  # TYPE_CODE_ITEM
            code_count = count
    assert code_count >= 18

    for tok in (
        b"--daemon",
        b"DUMP_C",
        b"DUMP_U",
        b"DUMP_W_C",
        b"DUMP_W_U",
        b"TAP",
        b"SWIPE",
        b"KEY",
        b"SHOT",
        b"SET_TEXT",
        b"EVENTS",
        b"WAIT_QUIET",
        b"QUIT",
        b"TSPI_READY_",
        b"TSPI_END_",
        b"TSPI_NULL_",
        b"TSPI_ERR_",
        b"TSPI_OK_",
        b"TSPI_SHOT_",
        b"TSPI_TEXT_",
        b"TSPI_EVTS_",
        b"dumpOnce",
        b"EvtListener",
    ):
        assert tok in dex, f"Expected token {tok!r} in generated DEX"


# ---------------------------------------------------------------------------
# 2. Bidirectional ShellV2Stream framing, chunking, anti-spoof, limits, cancel
# ---------------------------------------------------------------------------


def test_shell_v2_stream_bidirectional_framing_limits_and_raw_fallback() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    received_services: list[str] = []
    received_stdin: list[bytes] = []
    saw_close_stdin = threading.Event()
    mode_box = {"mode": "normal"}

    def _serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                _ = _read_adb_cmd(conn)  # host:transport:<serial>
                conn.sendall(b"OKAY")
                svc = _read_adb_cmd(conn)
                received_services.append(svc)
                mode = mode_box["mode"]

                if mode == "reject_raw_once" and svc.startswith("shell,v2,raw:"):
                    msg = b"unknown shell arg raw"
                    conn.sendall(b"FAIL" + f"{len(msg):04x}".encode("ascii") + msg)
                    conn.close()
                    continue
                if mode == "device_offline":
                    msg = b"device offline"
                    conn.sendall(b"FAIL" + f"{len(msg):04x}".encode("ascii") + msg)
                    conn.close()
                    continue

                conn.sendall(b"OKAY")

                if mode == "normal" or mode == "reject_raw_once":
                    # Split READY line across 3 tiny packets + stderr noise
                    conn.sendall(_v2_pkt(2, b"WARNING: art notice\n"))
                    conn.sendall(_v2_pkt(1, b"noise line\nTSPI_REA"))
                    conn.sendall(_v2_pkt(1, b"DY_abc123 "))
                    conn.sendall(_v2_pkt(1, b"4321\r\n"))

                    # Read stdin frame
                    hdr = _read_exact(conn, 5)
                    assert hdr[0] == 0
                    ln = struct.unpack("<I", hdr[1:5])[0]
                    received_stdin.append(_read_exact(conn, ln))

                    # Send XML containing a spoofed mid-line marker AND wrong-nonce marker
                    xml = (
                        b"<hierarchy><node text='fake TSPI_END_abc123 mid-line' />\n"
                        b"TSPI_END_wrong\n"
                        b"<node text='real' /></hierarchy>\n"
                        b"TSPI_END_abc123\n"
                    )
                    conn.sendall(_v2_pkt(1, xml))

                    # Read QUIT + CLOSE_STDIN
                    for _ in range(2):
                        h2 = _read_exact(conn, 5)
                        l2 = struct.unpack("<I", h2[1:5])[0]
                        p2 = _read_exact(conn, l2) if l2 else b""
                        if h2[0] == 0:
                            received_stdin.append(p2)
                        elif h2[0] == 4:
                            saw_close_stdin.set()
                            break
                    conn.sendall(_v2_pkt(3, b"\x00"))
                    conn.close()
                elif mode == "overflow":
                    conn.sendall(_v2_pkt(1, b"A" * 2048))
                    conn.close()
                elif mode == "cancel_midframe":
                    # Send header claiming 4096 bytes, send 8 bytes, then clean EOF after cancel
                    conn.sendall(bytes([1]) + struct.pack("<I", 4096) + b"12345678")
                    time.sleep(0.1)
                    conn.close()
            except Exception:
                try:
                    conn.close()
                except OSError:
                    pass

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    try:
        tr = AdbTransport(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=3.0)
        assert tr.supports_shell_v2_stream is True

        # 1) Normal bidirectional framing + split READY + anti-spoof marker + graceful QUIT/CLOSE_STDIN
        st = tr.open_shell_v2_stream("3B157Q00CAX00000", "demo", timeout_sec=3.0)
        try:
            mk, _, mk_line, err = st.read_until_any_marker((b"TSPI_READY_abc123",), timeout_sec=3.0)
            assert mk == b"TSPI_READY_abc123"
            assert mk_line == b"TSPI_READY_abc123 4321"
            assert "art notice" in err

            st.write_stdin(b"DUMP_C\n", timeout_sec=3.0)
            mk2, body2, _, err2 = st.read_until_any_marker((b"TSPI_END_abc123",), timeout_sec=3.0)
            assert mk2 == b"TSPI_END_abc123"
            assert b"fake TSPI_END_abc123 mid-line" in body2
            assert b"<node text='real' />" in body2
            assert err2 == ""

            st.write_stdin(b"QUIT\n", timeout_sec=3.0, close_stdin=True)
            rc = st.wait_exit(timeout_sec=2.0)
            assert rc == 0 and st.eof is True
            assert saw_close_stdin.wait(timeout=1.0)
        finally:
            st.close()
        assert received_stdin == [b"DUMP_C\n", b"QUIT\n"]

        # 2) `,raw` fallback to `shell,v2:` when adb_error mentions raw/unknown
        mode_box["mode"] = "reject_raw_once"
        received_services.clear()
        st2 = tr.open_shell_v2_stream("3B157Q00CAX00000", "demo_fb", timeout_sec=3.0)
        st2.close()
        assert received_services == ["shell,v2,raw:demo_fb", "shell,v2:demo_fb"]

        # 3) `device offline` must NOT trigger pointless `,raw` fallback retry
        mode_box["mode"] = "device_offline"
        received_services.clear()
        with pytest.raises(AdbTransportError, match="device offline"):
            tr.open_shell_v2_stream("3B157Q00CAX00000", "demo_off", timeout_sec=3.0)
        assert received_services == ["shell,v2,raw:demo_off"]

        # 4) max_bytes OOM cap
        mode_box["mode"] = "overflow"
        st3 = tr.open_shell_v2_stream("3B157Q00CAX00000", "demo_oom", timeout_sec=3.0)
        try:
            with pytest.raises(AdbTransportError, match="max_bytes"):
                st3.read_until_any_marker((b"TSPI_END_x",), timeout_sec=3.0, max_bytes=512)
        finally:
            st3.close()

        # 5) Mid-frame clean EOF after cancel raises TaskCancelledError
        mode_box["mode"] = "cancel_midframe"
        st4 = tr.open_shell_v2_stream("3B157Q00CAX00000", "demo_cancel", timeout_sec=3.0)
        tok = CancellationToken()
        threading.Timer(0.02, lambda: tok.cancel("barge_in")).start()
        try:
            with pytest.raises(TaskCancelledError):
                st4.read_until_any_marker((b"TSPI_END_x",), timeout_sec=3.0, cancel_token=tok)
            assert len(tok._hooks) == 0
        finally:
            st4.close()
    finally:
        srv.close()
        th.join(timeout=1.0)


# ---------------------------------------------------------------------------
# 3. FastUiSession burst daemon lifecycle: reuse, null, idle TTL, recovery,
#    missing DEX, fatal err fallback, unsupported shell,v2, cancel & timeout
# ---------------------------------------------------------------------------


class _FakeDaemonServer:
    """In-process TCP fake ADB server emulating `TspiFastUi --daemon <nonce>` scenarios."""

    def __init__(self) -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.starts = 0
        self.dumps = 0
        self.quits = 0
        self.close_stdins = 0
        self.commands_seen: list[str] = []
        self.scenario: str = "normal"
        self.missing_left: int = 0
        self.null_once: bool = False
        self.drop_after_first_dump: bool = False
        self.hang_on_dump: bool = False
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass
        self._thread.join(timeout=1.5)

    def _run(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            _ = _read_adb_cmd(conn)  # host:transport
            conn.sendall(b"OKAY")
            svc = _read_adb_cmd(conn)

            if self.scenario == "unsupported_v2":
                msg = b"unknown service shell,v2"
                conn.sendall(b"FAIL" + f"{len(msg):04x}".encode("ascii") + msg)
                return
            if self.scenario == "offline":
                msg = b"device offline"
                conn.sendall(b"FAIL" + f"{len(msg):04x}".encode("ascii") + msg)
                return

            conn.sendall(b"OKAY")
            self.starts += 1
            pid = 20000 + self.starts

            if self.missing_left > 0:
                self.missing_left -= 1
                conn.sendall(_v2_pkt(2, b"TSPI_FASTUI_MISSING\n"))
                conn.sendall(_v2_pkt(3, bytes([42])))
                return

            m = re.search(r"--daemon\s+([0-9a-fA-F]+)", svc)
            assert m is not None, f"Missing --daemon nonce in {svc!r}"
            nonce = m.group(1).encode("ascii")
            conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + f" {pid}\n".encode("ascii")))

            stdin_buf = bytearray()
            local_dumps = 0
            while True:
                hdr = _read_exact(conn, 5)
                pkt_id = hdr[0]
                pkt_len = struct.unpack("<I", hdr[1:5])[0]
                payload = _read_exact(conn, pkt_len) if pkt_len else b""
                if pkt_id == 4:  # ID_CLOSE_STDIN
                    self.close_stdins += 1
                    conn.sendall(_v2_pkt(3, b"\x00"))
                    return
                if pkt_id != 0:
                    continue
                stdin_buf.extend(payload)
                while b"\n" in stdin_buf:
                    nl = stdin_buf.index(b"\n")
                    line = bytes(stdin_buf[:nl]).decode("ascii", errors="ignore").strip()
                    del stdin_buf[: nl + 1]
                    self.commands_seen.append(line)
                    if line == "QUIT":
                        self.quits += 1
                        conn.sendall(_v2_pkt(3, b"\x00"))
                        return
                    if line in ("DUMP_C", "DUMP_U"):
                        if self.hang_on_dump:
                            time.sleep(2.0)
                            return
                        if self.scenario == "fatal_err":
                            conn.sendall(_v2_pkt(2, b"java.lang.NoSuchMethodError: dumpWindowToFile\n"))
                            conn.sendall(_v2_pkt(1, b"\nTSPI_ERR_" + nonce + b"\n"))
                            conn.sendall(_v2_pkt(3, b"\x00"))
                            return
                        if self.null_once:
                            self.null_once = False
                            conn.sendall(_v2_pkt(1, b"TSPI_NULL_" + nonce + b"\n"))
                            continue
                        self.dumps += 1
                        local_dumps += 1
                        tag = "comp" if line == "DUMP_C" else "uncomp"
                        xml = (
                            f"<?xml version='1.0' encoding='UTF-8'?>"
                            f"<hierarchy rotation='0'>"
                            f"<node text='Daemon_{tag}_{self.dumps}' resource-id='app:id/btn' "
                            f"class='android.widget.Button' bounds='[10,20][300,120]' clickable='true' />"
                            f"</hierarchy>\n"
                        ).encode("utf-8")
                        conn.sendall(_v2_pkt(1, xml + b"TSPI_END_" + nonce + b"\n"))
                        if self.drop_after_first_dump and local_dumps == 1:
                            # Abruptly drop TCP socket right after serving first dump
                            self.drop_after_first_dump = False
                            return
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class _LoopbackDaemonTransport(AdbTransport):
    """Uses real TCP `open_shell_v2_stream` against `_FakeDaemonServer` while mocking push/shell/exec."""

    def __init__(self, port: int) -> None:
        super().__init__(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=3.0)
        self.pushed: list[tuple[str, str]] = []
        self.shell_cmds: list[str] = []
        self.oneshot_calls: int = 0
        self.stock_calls: int = 0

    @property
    def supports_shell_v2_stream(self) -> bool:
        return True

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        return "3B157Q00CAX00000 device usb:1-1\n"

    def push(self, serial: str, local_path: str, remote_path: str, **kwargs) -> ShellResult:  # type: ignore[override]
        self.pushed.append((local_path, remote_path))
        return ShellResult("", "", 0, 1.0)

    def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
        self.shell_cmds.append(shell_cmd)
        if "TspiFastUi" in shell_cmd and "--daemon" not in shell_cmd and "kill" not in shell_cmd:
            self.oneshot_calls += 1
            return ShellResult(
                "<?xml version='1.0'?><hierarchy rotation='0'>"
                "<node text='OneShotFallback' class='android.widget.Button' bounds='[10,10][200,80]' clickable='true' />"
                "</hierarchy>",
                "",
                0,
                5.0,
            )
        if "dumpsys activity top" in shell_cmd:
            return ShellResult(
                "View Hierarchy:\n"
                "  android.widget.Button{1 VFED..C.. ........ 10,10-200,80 #1 app:id/ok}\n",
                "",
                0,
                2.0,
            )
        return ShellResult("", "", 0, 1.0)

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
        if "uiautomator dump" in shell_cmd:
            self.stock_calls += 1
            return (
                b"<?xml version='1.0'?><hierarchy rotation='0'>"
                b"<node text='StockUiautomator' class='android.widget.Button' bounds='[10,10][200,80]' clickable='true' />"
                b"</hierarchy>"
            )
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")


def test_fastui_session_daemon_burst_reuse_null_idle_ttl_recovery_and_fallback(tmp_path: Path) -> None:
    fake = _FakeDaemonServer()
    try:
        tr = _LoopbackDaemonTransport(fake.port)
        sess = FastUiSession(
            tr,
            "3B157Q00CAX00000",
            cache_dir=str(tmp_path / "cache"),
            use_daemon=True,
            daemon_idle_sec=0.22,
        )
        try:
            # 1) Burst reuse across compressed & uncompressed requests on a single daemon PID
            xml1 = sess.dump_xml(compressed=True)
            pid1 = sess.daemon_pid
            xml2 = sess.dump_xml(compressed=False)
            xml3 = sess.dump_xml(compressed=True)
            assert "Daemon_comp_1" in xml1
            assert "Daemon_uncomp_2" in xml2
            assert "Daemon_comp_3" in xml3
            assert sess.last_dump_mode == "daemon"
            assert sess.daemon_active is True
            assert sess.daemon_pid == pid1 == 20001
            assert fake.starts == 1
            assert fake.commands_seen == ["DUMP_C", "DUMP_U", "DUMP_C"]

            # 2) TSPI_NULL keeps daemon warm without restarting
            fake.null_once = True
            null_res = sess.dump_xml(compressed=True)
            assert "null root node" in null_res.lower()
            assert sess.daemon_active is True
            assert sess.daemon_pid == pid1
            xml4 = sess.dump_xml(compressed=True)
            assert "Daemon_comp_4" in xml4
            assert fake.starts == 1

            # 3) Idle TTL auto-disconnect sends QUIT cleanly with ZERO kill -TERM fallback AND deletes remote DEX
            time.sleep(0.38)
            assert sess.daemon_active is False
            assert sess.remote_path is None
            assert fake.quits == 1
            assert not any("kill -TERM" in c for c in tr.shell_cmds)
            assert any(c.startswith("rm -f /data/local/tmp/tspi_fastui_") for c in tr.shell_cmds)

            # 4) Seamless re-wake + transparent recovery when daemon drops connection mid-idle
            fake.drop_after_first_dump = True
            xml5 = sess.dump_xml(compressed=True)
            assert "Daemon_comp_5" in xml5
            assert fake.starts == 2
            time.sleep(0.05)  # Let server finish closing socket after dump 5
            xml6 = sess.dump_xml(compressed=True)
            assert "Daemon_comp_6" in xml6
            assert fake.starts == 3  # Automatically restarted once!
            assert sess.daemon_pid == 20003
        finally:
            sess.cleanup()
        assert any(c.startswith("rm -f /data/local/tmp/tspi_fastui_") for c in tr.shell_cmds)

        # 5) TSPI_FASTUI_MISSING once -> re-push DEX and succeed; twice -> mark failed & raise
        tr_miss = _LoopbackDaemonTransport(fake.port)
        fake.missing_left = 1
        sess_miss = FastUiSession(tr_miss, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        try:
            xml_m = sess_miss.dump_xml(compressed=True)
            assert "<hierarchy" in xml_m
            assert len(tr_miss.pushed) == 2
        finally:
            sess_miss.cleanup()

        tr_miss2 = _LoopbackDaemonTransport(fake.port)
        fake.missing_left = 3
        sess_miss2 = FastUiSession(tr_miss2, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        with pytest.raises(AdbTransportError, match="unavailable"):
            sess_miss2.dump_xml(compressed=True)
        assert sess_miss2.failed is True
        assert len(tr_miss2.pushed) == 2
        fake.missing_left = 0

        # 6) TSPI_ERR with fatal linkage error degrades cleanly to stock uiautomator via PhoneController
        tr_err = _LoopbackDaemonTransport(fake.port)
        fake.scenario = "fatal_err"
        cfg_err = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "r_err"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg_err, transport=tr_err) as ctrl_err:
            snap = ctrl_err.ui_tree(mode="auto", force_refresh=True)
            assert snap.source == "uiautomator"
            assert snap.elements[0].text == "StockUiautomator"
            assert tr_err.stock_calls == 1
        fake.scenario = "normal"

        # 7) Unsupported shell,v2 falls back seamlessly to one-shot TspiFastUi
        tr_unsup = _LoopbackDaemonTransport(fake.port)
        fake.scenario = "unsupported_v2"
        sess_unsup = FastUiSession(tr_unsup, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        try:
            xml_u = sess_unsup.dump_xml(compressed=True)
            assert "OneShotFallback" in xml_u
            assert sess_unsup.last_dump_mode == "oneshot"
            assert tr_unsup.oneshot_calls == 1
        finally:
            sess_unsup.cleanup()

        # 8) Transient device offline does NOT permanently disable daemon mode
        tr_off = _LoopbackDaemonTransport(fake.port)
        fake.scenario = "offline"
        sess_off = FastUiSession(tr_off, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        with pytest.raises(AdbTransportError, match="device offline"):
            sess_off.dump_xml(compressed=True)
        assert sess_off._daemon_unsupported is False
        assert sess_off.failed is False
        sess_off.cleanup()
        fake.scenario = "normal"
    finally:
        fake.close()


def test_fastui_session_daemon_cancel_timeout_keyboard_interrupt_pid_kill_and_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Config bounds validation
    UiBudgetConfig(fastui_daemon=True, fastui_daemon_idle_sec=0.5).validated()
    UiBudgetConfig(fastui_daemon=False, fastui_daemon_idle_sec=60.0).validated()
    for bad_idle in (0.1, 0.0, -1.0, 61.0, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="fastui_daemon_idle_sec"):
            UiBudgetConfig(fastui_daemon_idle_sec=bad_idle).validated()
    with pytest.raises(ValueError, match="fastui_daemon"):
        UiBudgetConfig(fastui_daemon="yes").validated()  # type: ignore[arg-type]

    fake = _FakeDaemonServer()
    try:
        # 1) Barge-in cancel mid-dump aborts stream, triggers PID-safe kill -TERM, keeps fastui enabled
        tr = _LoopbackDaemonTransport(fake.port)
        sess = FastUiSession(tr, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        try:
            assert "<hierarchy" in sess.dump_xml(compressed=True)
            pid = sess.daemon_pid
            assert pid is not None
            fake.hang_on_dump = True
            tok = CancellationToken()
            threading.Timer(0.05, lambda: tok.cancel("voice_barge_in")).start()
            with pytest.raises(TaskCancelledError):
                sess.dump_xml(compressed=True, timeout_sec=3.0, cancel_token=tok)
            assert sess.daemon_active is False
            assert sess.failed is False
            assert any(
                f"tr '\\0' ' ' < /proc/{pid}/cmdline" in c
                and "grep -Fq 'TspiFastUi --daemon " in c
                and f"kill -TERM {pid}" in c
                for c in tr.shell_cmds
            )
        finally:
            fake.hang_on_dump = False
            sess.cleanup()

        # 2) Timeout mid-dump cleans up with PID-safe kill and degrades `auto` to dumpsys (`fastui_timeout`)
        tr_to = _LoopbackDaemonTransport(fake.port)
        cfg_to = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "r_to"),
            cache_dir=str(tmp_path / "cache"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg_to, transport=tr_to) as ctrl_to:
            assert ctrl_to.ui_tree(mode="auto", force_refresh=True).source == "fastui"
            pid_to = ctrl_to._fastui.daemon_pid
            fake.hang_on_dump = True
            # Shrink dump_xml timeout via monkeypatch to keep unit test fast
            orig_dump = ctrl_to._fastui.dump_xml
            monkeypatch.setattr(
                ctrl_to._fastui,
                "dump_xml",
                lambda *, compressed=True, timeout_sec=10.0, cancel_token=None: orig_dump(
                    compressed=compressed, timeout_sec=0.15, cancel_token=cancel_token
                ),
            )
            snap_deg = ctrl_to.ui_tree(mode="auto", force_refresh=True)
            assert snap_deg.mode == "fast" and snap_deg.source == "dumpsys"
            assert snap_deg.degraded_from == "full" and snap_deg.degraded_reason == "fastui_timeout"
            assert ctrl_to._fastui.daemon_active is False
            assert any(f"kill -TERM {pid_to}" in c for c in tr_to.shell_cmds)
        fake.hang_on_dump = False

        # 3) KeyboardInterrupt mid-dump tears down daemon so stream cannot stay desynced
        tr_ki = _LoopbackDaemonTransport(fake.port)
        sess_ki = FastUiSession(tr_ki, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"), use_daemon=True)
        try:
            assert "<hierarchy" in sess_ki.dump_xml(compressed=True)
            pid_ki = sess_ki.daemon_pid
            assert sess_ki._daemon is not None
            monkeypatch.setattr(
                sess_ki._daemon,
                "read_until_any_marker",
                lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt("ctrl_c")),
            )
            with pytest.raises(KeyboardInterrupt, match="ctrl_c"):
                sess_ki.dump_xml(compressed=True)
            assert sess_ki.daemon_active is False
            assert any(f"kill -TERM {pid_ki}" in c for c in tr_ki.shell_cmds)
        finally:
            sess_ki.cleanup()
    finally:
        fake.close()


def test_r1_fixes_late_stderr_teardown_ki_raw_eof_kill_idle_lock_stream_fail_closed_and_duck_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # M5: bool and non-numeric fastui_daemon_idle_sec rejected cleanly with ValueError
    for bad in (True, False, "5.0", None):
        with pytest.raises(ValueError, match="fastui_daemon_idle_sec"):
            UiBudgetConfig(fastui_daemon_idle_sec=bad).validated()  # type: ignore[arg-type]

    # M4: Duck-typed transport without `supports_shell_v2_stream` falls back cleanly to one-shot
    class _DuckTransport:
        def __init__(self) -> None:
            self.pushed: list[str] = []
            self.cmds: list[str] = []

        def push(self, serial: str, local_path: str, remote_path: str, **kwargs) -> ShellResult:
            self.pushed.append(remote_path)
            return ShellResult("", "", 0, 1.0)

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:
            self.cmds.append(shell_cmd)
            if "TspiFastUi" in shell_cmd:
                return ShellResult(
                    "<?xml version='1.0'?><hierarchy rotation='0'>"
                    "<node text='DuckOk' class='android.widget.Button' bounds='[0,0][100,100]' clickable='true' />"
                    "</hierarchy>",
                    "",
                    0,
                    2.0,
                )
            return ShellResult("", "", 0, 1.0)

    duck = _DuckTransport()
    sess_duck = FastUiSession(duck, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c_duck"), use_daemon=True)  # type: ignore[arg-type]
    try:
        assert "DuckOk" in sess_duck.dump_xml(compressed=True)
        assert sess_duck.last_dump_mode == "oneshot"
    finally:
        sess_duck.cleanup()

    # B1 + B2 + B3 + M1 + M2 + M3 + M5(timeout floor): loopback TCP server for exact edge scenarios
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    scenario_box = {"mode": "late_stderr"}

    def _handle_edge(conn: socket.socket) -> None:
        try:
            _ = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            svc = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            mode = scenario_box["mode"]
            m = re.search(r"--daemon\s+([0-9a-fA-F]+)", svc)
            nonce = m.group(1).encode("ascii") if m else b"abc"

            if mode == "late_stderr":
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 30001\n"))
                hdr = _read_exact(conn, 5)
                ln = struct.unpack("<I", hdr[1:5])[0]
                _ = _read_exact(conn, ln)
                # Send TSPI_ERR_ on stdout FIRST, then 25ms later fatal stack trace on stderr + ID_EXIT
                conn.sendall(_v2_pkt(1, b"\nTSPI_ERR_" + nonce + b"\n"))
                time.sleep(0.025)
                conn.sendall(_v2_pkt(2, b"java.lang.NoSuchMethodError: dumpWindowToFile\n"))
                conn.sendall(_v2_pkt(3, b"\x00"))
            elif mode == "raw_eof_no_exit":
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 30002\n"))
                hdr = _read_exact(conn, 5)
                ln = struct.unpack("<I", hdr[1:5])[0]
                _ = _read_exact(conn, ln)
                # Close raw TCP without sending ID_EXIT
            elif mode == "partial_timeout":
                # Send 2 bytes of a 5-byte header and stall so client times out mid-packet
                conn.sendall(b"\x01\x10")
                time.sleep(0.6)
            elif mode == "oversize_stdout_hdr":
                # Advertise 2 MiB stdout packet against 512-byte cap; stream must abort BEFORE reading payload
                conn.sendall(bytes([1]) + struct.pack("<I", 2 * 1024 * 1024))
                time.sleep(0.2)
            elif mode == "slow_ready":
                time.sleep(0.8)
            elif mode == "hold_open":
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 30003\n"))
                while True:
                    hdr = _read_exact(conn, 5)
                    pid_t = hdr[0]
                    ln = struct.unpack("<I", hdr[1:5])[0]
                    pl = _read_exact(conn, ln) if ln else b""
                    if pid_t == 4 or (pid_t == 0 and b"QUIT" in pl):
                        conn.sendall(_v2_pkt(3, b"\x00"))
                        break
                    if pid_t == 0 and b"DUMP_" in pl:
                        conn.sendall(_v2_pkt(1, b"<hierarchy><node text='OK' bounds='[0,0][10,10]' clickable='true'/></hierarchy>\nTSPI_END_" + nonce + b"\n"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_edge() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=_handle_edge, args=(conn,), daemon=True).start()

    th = threading.Thread(target=_serve_edge, daemon=True)
    th.start()
    try:
        # B1: Late ID_STDERR arriving after TSPI_ERR_ is captured and triggers immediate Tier-2 fallback
        tr_b1 = _LoopbackDaemonTransport(port)
        cfg_b1 = PhoneConfig(
            serial="3B157Q00CAX00000",
            runtime_dir=str(tmp_path / "r_b1"),
            cache_dir=str(tmp_path / "c_b1"),
            ui=UiBudgetConfig(use_fastui=True, fastui_daemon=True),
        )
        with PhoneController(cfg_b1, transport=tr_b1) as ctrl_b1:
            snap_b1 = ctrl_b1.ui_tree(mode="auto", force_refresh=True)
            assert snap_b1.source == "uiautomator"
            assert ctrl_b1._fastui.failed is True
            assert tr_b1.stock_calls == 1

        # B3: Raw TCP EOF without ID_EXIT does NOT set clean_exited; invokes nonce-scoped PID-safe kill -TERM
        scenario_box["mode"] = "raw_eof_no_exit"
        tr_b3 = _LoopbackDaemonTransport(port)
        sess_b3 = FastUiSession(tr_b3, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c_b3"), use_daemon=True)
        try:
            _ = sess_b3.dump_xml(compressed=True)
            assert any("tr '\\0' ' ' < /proc/30002/cmdline" in c and "kill -TERM 30002" in c for c in tr_b3.shell_cmds)
        finally:
            sess_b3.cleanup()

        # M2: Mid-packet timeout closes ShellV2Stream fail-closed
        scenario_box["mode"] = "partial_timeout"
        tr_m2 = AdbTransport(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=2.0)
        st_m2 = tr_m2.open_shell_v2_stream("3B157Q00CAX00000", "partial", timeout_sec=2.0)
        with pytest.raises(AdbTransportError, match="timed out"):
            st_m2.read_until_any_marker((b"TSPI_END_x",), timeout_sec=0.12)
        assert st_m2.closed is True

        # M3: Oversize stdout packet header rejected BEFORE payload allocation & closes stream fail-closed
        scenario_box["mode"] = "oversize_stdout_hdr"
        st_m3 = tr_m2.open_shell_v2_stream("3B157Q00CAX00000", "oversize", timeout_sec=2.0)
        with pytest.raises(AdbTransportError, match="max_bytes"):
            st_m3.read_until_any_marker((b"TSPI_END_x",), timeout_sec=1.0, max_bytes=512)
        assert st_m3.closed is True

        # M5: Small caller timeout_sec=0.15 respected on cold daemon startup (not floored to 1.0s)
        scenario_box["mode"] = "slow_ready"
        tr_m5 = _LoopbackDaemonTransport(port)
        sess_m5 = FastUiSession(tr_m5, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c_m5"), use_daemon=True)
        t_start = time.perf_counter()
        with pytest.raises(AdbTransportError, match="timed out"):
            sess_m5.dump_xml(compressed=True, timeout_sec=0.15)
        assert (time.perf_counter() - t_start) < 0.55
        sess_m5.cleanup()

        # B2 + M1: KeyboardInterrupt during stop_daemon/cleanup still closes socket & deletes remote DEX;
        # and brief _op_lock contention during idle timeout still stops daemon instead of dropping timer.
        scenario_box["mode"] = "hold_open"
        tr_b2 = _LoopbackDaemonTransport(port)
        sess_b2 = FastUiSession(tr_b2, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c_b2"), use_daemon=True, daemon_idle_sec=0.12)
        assert "<hierarchy" in sess_b2.dump_xml(compressed=True)
        # Hold _op_lock briefly past the 0.12s idle timer firing (M1): timer must block and then stop daemon
        with sess_b2._op_lock:
            time.sleep(0.18)
        time.sleep(0.12)
        assert sess_b2.daemon_active is False

        # Re-start daemon, then inject KeyboardInterrupt inside wait_exit during cleanup() (B2)
        assert "<hierarchy" in sess_b2.dump_xml(compressed=True)
        live_st = sess_b2._daemon
        assert live_st is not None
        monkeypatch.setattr(live_st, "wait_exit", lambda **kw: (_ for _ in ()).throw(KeyboardInterrupt("teardown_ki")))
        with pytest.raises(KeyboardInterrupt, match="teardown_ki"):
            sess_b2.cleanup()
        assert live_st.closed is True
        assert sess_b2.remote_path is None
        assert any(c.startswith("rm -f /data/local/tmp/tspi_fastui_") for c in tr_b2.shell_cmds)
    finally:
        srv.close()
        th.join(timeout=1.5)


def test_r2_fixes_shell_no_double_exec_cold_start_kill_tspi_err_ki_write_fail_closed_and_signal_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # B1: AdbTransport.shell() must NEVER fall back to exec: on handshake timeout or TCP RST,
    # and MUST still fall back on explicit ADB FAIL rejecting shell,v2.
    srv_sh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sh.bind(("127.0.0.1", 0))
    srv_sh.listen(8)
    port_sh = srv_sh.getsockname()[1]
    seen_svcs: list[str] = []
    sh_mode = {"mode": "rst"}

    def _handle_sh(conn: socket.socket) -> None:
        try:
            _ = _read_adb_cmd(conn)  # host:transport
            conn.sendall(b"OKAY")
            svc = _read_adb_cmd(conn)
            seen_svcs.append(svc)
            m = sh_mode["mode"]
            if m == "rst":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return
            if m == "timeout":
                time.sleep(0.5)
                conn.close()
                return
            if m == "unsupported" and svc.startswith("shell,v2:"):
                msg = b"unknown service shell,v2"
                conn.sendall(b"FAIL" + f"{len(msg):04x}".encode("ascii") + msg)
                conn.close()
                return
            conn.sendall(b"OKAY")
            if svc.startswith("exec:"):
                conn.sendall(b"EXEC_FALLBACK_OK\n__TSPI_PHONE_RC__=0\n")
            conn.close()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_sh() -> None:
        while True:
            try:
                c, _ = srv_sh.accept()
            except OSError:
                break
            threading.Thread(target=_handle_sh, args=(c,), daemon=True).start()

    th_sh = threading.Thread(target=_serve_sh, daemon=True)
    th_sh.start()
    try:
        tr_sh = AdbTransport(host="127.0.0.1", port=port_sh, auto_start_server=False, default_timeout_sec=1.0)
        # TCP RST during shell,v2 handshake -> raises AdbTransportError without exec: retry
        sh_mode["mode"] = "rst"
        seen_svcs.clear()
        with pytest.raises(AdbTransportError):
            tr_sh.shell("3B157Q00CAX00000", "input tap 100 200", timeout_sec=0.3)
        assert seen_svcs == ["shell,v2:input tap 100 200"]

        # Handshake timeout during shell,v2 -> raises AdbTransportError without exec: retry
        sh_mode["mode"] = "timeout"
        seen_svcs.clear()
        with pytest.raises(AdbTransportError, match="timed out"):
            tr_sh.shell("3B157Q00CAX00000", "input tap 100 200", timeout_sec=0.12)
        assert seen_svcs == ["shell,v2:input tap 100 200"]

        # Explicit ADB FAIL rejecting shell,v2 -> falls back to exec: cleanly
        sh_mode["mode"] = "unsupported"
        seen_svcs.clear()
        res_fb = tr_sh.shell("3B157Q00CAX00000", "echo ok", timeout_sec=1.0)
        assert res_fb.ok and res_fb.stdout == "EXEC_FALLBACK_OK"
        assert len(seen_svcs) == 2 and seen_svcs[1].startswith("exec:")
    finally:
        srv_sh.close()
        th_sh.join(timeout=1.5)

    # B4: ShellV2Stream.write_stdin() and close_stdin() fail closed on timeout/OSError
    class _FailingSock:
        def __init__(self, exc: BaseException) -> None:
            self.exc = exc
            self.closed = False

        def settimeout(self, t: float) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            raise self.exc

        def shutdown(self, how: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    fs1 = _FailingSock(socket.timeout("write stalled"))
    st_w1 = ShellV2Stream(fs1)  # type: ignore[arg-type]
    with pytest.raises(AdbTransportError, match="timed out"):
        st_w1.write_stdin(b"DUMP_C\n", timeout_sec=0.1)
    assert st_w1.closed is True and fs1.closed is True

    fs2 = _FailingSock(OSError("broken pipe"))
    st_w2 = ShellV2Stream(fs2)  # type: ignore[arg-type]
    st_w2.close_stdin(timeout_sec=0.1)
    assert st_w2.closed is True and fs2.closed is True

    # B2 + B3 + M2(shared deadline) + M3(signal-death transparent restart)
    srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv2.bind(("127.0.0.1", 0))
    srv2.listen(8)
    port2 = srv2.getsockname()[1]
    state2 = {"mode": "cold_stall", "starts": 0, "close_stdins": 0}

    def _handle2(conn: socket.socket) -> None:
        try:
            _ = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            svc = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            state2["starts"] += 1
            m = re.search(r"--daemon\s+([0-9a-fA-F]+)", svc)
            nonce = m.group(1).encode("ascii") if m else b"abc"
            mode = state2["mode"]

            if mode == "cold_stall":
                # Wait briefly to receive ID_CLOSE_STDIN sent on client startup timeout
                conn.settimeout(0.6)
                try:
                    h = _read_exact(conn, 5)
                    if h[0] == 4:
                        state2["close_stdins"] += 1
                except Exception:
                    pass
                return

            if mode == "cold_raw_eof":
                return

            if mode == "slow_ready_then_slow_dump":
                time.sleep(0.12)
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 40001\n"))
                hdr = _read_exact(conn, 5)
                ln = struct.unpack("<I", hdr[1:5])[0]
                _ = _read_exact(conn, ln)
                time.sleep(0.4)
                return

            if mode == "tspi_err_ki":
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + b" 40002\n"))
                hdr = _read_exact(conn, 5)
                ln = struct.unpack("<I", hdr[1:5])[0]
                _ = _read_exact(conn, ln)
                conn.sendall(_v2_pkt(1, b"\nTSPI_ERR_" + nonce + b"\n"))
                time.sleep(0.3)
                return

            if mode == "signal_killed":
                conn.sendall(_v2_pkt(1, b"TSPI_READY_" + nonce + f" {40010 + state2['starts']}\n".encode("ascii")))
                local = 0
                while True:
                    hdr = _read_exact(conn, 5)
                    pid_t = hdr[0]
                    ln = struct.unpack("<I", hdr[1:5])[0]
                    pl = _read_exact(conn, ln) if ln else b""
                    if pid_t == 4 or (pid_t == 0 and b"QUIT" in pl):
                        conn.sendall(_v2_pkt(3, b"\x00"))
                        return
                    if pid_t == 0 and b"DUMP_" in pl:
                        local += 1
                        if state2["starts"] == 1 and local == 2:
                            # Simulate external LMKD/SIGKILL while idle -> mksh prints "Killed\n" on stderr + ID_EXIT(137)
                            conn.sendall(_v2_pkt(2, b"Killed\n"))
                            conn.sendall(_v2_pkt(3, bytes([137])))
                            return
                        conn.sendall(
                            _v2_pkt(
                                1,
                                f"<hierarchy><node text='SigRun_{state2['starts']}_{local}' bounds='[0,0][10,10]' clickable='true'/></hierarchy>\n".encode("utf-8")
                                + b"TSPI_END_"
                                + nonce
                                + b"\n",
                            )
                        )
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve2() -> None:
        while True:
            try:
                c, _ = srv2.accept()
            except OSError:
                break
            threading.Thread(target=_handle2, args=(c,), daemon=True).start()

    th2 = threading.Thread(target=_serve2, daemon=True)
    th2.start()
    try:
        # B2a: Cold-startup timeout sends close_stdin AND nonce-scoped /proc scan kill
        state2["mode"] = "cold_stall"
        tr_c1 = _LoopbackDaemonTransport(port2)
        sess_c1 = FastUiSession(tr_c1, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c2_1"), use_daemon=True)
        with pytest.raises(AdbTransportError, match="timed out"):
            sess_c1.dump_xml(compressed=True, timeout_sec=0.12)
        time.sleep(0.05)
        assert state2["close_stdins"] >= 1
        assert any("app_process*" in c and "TspiFastUi --daemon " in c and "kill -TERM" in c for c in tr_c1.shell_cmds)
        sess_c1.cleanup()

        # B2b: Cold-startup raw TCP EOF without ID_EXIT also triggers nonce-scoped /proc scan kill
        state2["mode"] = "cold_raw_eof"
        tr_c2 = _LoopbackDaemonTransport(port2)
        sess_c2 = FastUiSession(tr_c2, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c2_2"), use_daemon=True)
        _ = sess_c2.dump_xml(compressed=True, timeout_sec=1.0)
        assert any("app_process*" in c and "TspiFastUi --daemon " in c and "kill -TERM" in c for c in tr_c2.shell_cmds)
        sess_c2.cleanup()

        # M2: Shared monotonic deadline across cold start + dump (0.12s ready + 0.4s dump fails within ~0.22s budget)
        state2["mode"] = "slow_ready_then_slow_dump"
        tr_dl = _LoopbackDaemonTransport(port2)
        sess_dl = FastUiSession(tr_dl, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c2_dl"), use_daemon=True)
        t_dl = time.perf_counter()
        with pytest.raises(AdbTransportError, match="timed out"):
            sess_dl.dump_xml(compressed=True, timeout_sec=0.22)
        assert (time.perf_counter() - t_dl) < 0.50
        sess_dl.cleanup()

        # B3: KeyboardInterrupt inside TSPI_ERR_ wait_exit STILL tears down self._daemon cleanly
        state2["mode"] = "tspi_err_ki"
        tr_ek = _LoopbackDaemonTransport(port2)
        sess_ek = FastUiSession(tr_ek, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c2_ek"), use_daemon=True)
        monkeypatch.setattr(ShellV2Stream, "wait_exit", lambda self, **kw: (_ for _ in ()).throw(KeyboardInterrupt("err_ki")))
        with pytest.raises(KeyboardInterrupt, match="err_ki"):
            sess_ek.dump_xml(compressed=True, timeout_sec=2.0)
        assert sess_ek.daemon_active is False
        assert sess_ek._daemon is None
        sess_ek.cleanup()

        # M3: Warm daemon killed externally with mksh "Killed\n" stderr transparently restarts once
        monkeypatch.undo()
        state2["mode"] = "signal_killed"
        state2["starts"] = 0
        tr_sig = _LoopbackDaemonTransport(port2)
        sess_sig = FastUiSession(tr_sig, "3B157Q00CAX00000", cache_dir=str(tmp_path / "c2_sig"), use_daemon=True)
        try:
            x1 = sess_sig.dump_xml(compressed=True, timeout_sec=2.0)
            assert "SigRun_1_1" in x1
            x2 = sess_sig.dump_xml(compressed=True, timeout_sec=2.0)
            assert "SigRun_2_1" in x2
            assert state2["starts"] == 2
        finally:
            sess_sig.cleanup()
    finally:
        srv2.close()
        th2.join(timeout=1.5)


