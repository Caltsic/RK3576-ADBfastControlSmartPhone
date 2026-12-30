"""Unit tests for ADB transport, anti-emulator isolation, discovery, and cancellation."""

from __future__ import annotations

import socket
import struct
import threading
import time
from typing import Any

import pytest

from tspi_phone.discovery import (
    list_devices,
    parse_capabilities_output,
    parse_devices_l,
    select_device,
)
from tspi_phone.exceptions import (
    AdbTransportError,
    DeviceAmbiguousError,
    DeviceNotFoundError,
    EmulatorBlockedError,
    TaskCancelledError,
)
from tspi_phone.tasks import CancellationToken
from tspi_phone.transport import (
    AdbTransport,
    build_safe_adb_env,
    ensure_allowed_serial,
    is_blocked_serial,
)


def test_emulator_serials_are_unconditionally_blocked() -> None:
    for bad in ("emulator-5554", "EMULATOR-5556", "127.0.0.1:5555", "localhost:5555", "[::1]:5555", "0.0.0.0:5555"):
        assert is_blocked_serial(bad) is True
        with pytest.raises(EmulatorBlockedError):
            ensure_allowed_serial(bad)

    assert is_blocked_serial("3B157Q00CAX00000") is False
    assert ensure_allowed_serial("3B157Q00CAX00000") == "3B157Q00CAX00000"

    with pytest.raises(AdbTransportError):
        ensure_allowed_serial("bad;serial")


def test_safe_adb_env_enforces_max_port_zero() -> None:
    env = build_safe_adb_env({"PATH": "/usr/bin", "ADB_LOCAL_TRANSPORT_MAX_PORT": "5585"})
    assert env["ADB_LOCAL_TRANSPORT_MAX_PORT"] == "0"


def test_parse_devices_and_auto_select_filters_emulator() -> None:
    raw = (
        "emulator-5554          device product:sdk model:Linux device:rk3576 transport_id:9\n"
        "3B157Q00CAX00000       device usb:1-1.1 product:RMX5090 model:RMX5090 device:RE602CL1 transport_id:1\n"
    )
    devs = parse_devices_l(raw)
    assert len(devs) == 2
    assert devs[0].is_blocked is True
    assert devs[1].is_blocked is False
    assert devs[1].is_usb is True

    class FakeTransport(AdbTransport):
        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            assert service == "host:devices-l"
            return raw

    tr = FakeTransport(auto_start_server=False)
    filtered = list_devices(tr, include_blocked=False)
    assert [d.serial for d in filtered] == ["3B157Q00CAX00000"]

    chosen = select_device(tr)
    assert chosen.serial == "3B157Q00CAX00000"

    with pytest.raises(EmulatorBlockedError):
        select_device(tr, preferred_serial="emulator-5554")


def test_select_device_ambiguity_and_unauthorized() -> None:
    class MultiTransport(AdbTransport):
        def __init__(self, payload: str) -> None:
            super().__init__(auto_start_server=False)
            self._payload = payload

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return self._payload

    two_usb = (
        "SERIAL_A device usb:1-1 model:A\n"
        "SERIAL_B device usb:1-2 model:B\n"
    )
    with pytest.raises(DeviceAmbiguousError):
        select_device(MultiTransport(two_usb))

    unauth = "3B157Q00CAX00000 unauthorized usb:1-1.1\n"
    with pytest.raises(DeviceNotFoundError, match="unauthorized"):
        select_device(MultiTransport(unauth))


def test_parse_capabilities_output_rmx5090() -> None:
    sample = """
model=RMX5090
market=真我GT7 Pro竞速版
sdk=36
rel=16
abi=arm64-v8a
rom=V16.1.0
perm_mon=true
default_ime=com.sohu.inputmethod.sogouoem/.SogouIME
===WM===
Physical size: 1264x2780
Physical density: 560
===IMES===
com.sohu.inputmethod.sogouoem/.SogouIME
com.iflytek.inputmethod/.FlyIME
"""
    caps = parse_capabilities_output("3B157Q00CAX00000", sample)
    assert caps.model == "RMX5090"
    assert caps.sdk == 36
    assert caps.is_arm64 is True
    assert caps.width == 1264 and caps.height == 2780 and caps.density == 560
    assert caps.has_adb_keyboard is False
    assert caps.screencap_header_bytes == 16


def _start_mock_adb_server(handler: Any) -> tuple[socket.socket, int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=_loop, daemon=True).start()
    return srv, port


def _read_adb_cmd(conn: socket.socket) -> str:
    hdr = conn.recv(4)
    if not hdr:
        return ""
    ln = int(hdr.decode("ascii"), 16)
    return conn.recv(ln).decode("utf-8")


def test_direct_tcp_shell_v2_and_cancellation() -> None:
    def handle(conn: socket.socket) -> None:
        try:
            cmd1 = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            if cmd1 == "host:devices-l":
                body = b"3B157Q00CAX00000 device usb:1-1 model:RMX5090\n"
                conn.sendall(f"{len(body):04x}".encode("ascii") + body)
                return
            cmd2 = _read_adb_cmd(conn)
            conn.sendall(b"OKAY")
            if cmd2 == "shell,v2:echo hi":
                out = b"hi\n"
                err = b"warn\n"
                conn.sendall(bytes([1]) + struct.pack("<I", len(out)) + out)
                conn.sendall(bytes([2]) + struct.pack("<I", len(err)) + err)
                conn.sendall(bytes([3]) + struct.pack("<I", 1) + bytes([0]))
            elif cmd2 == "exec:slow_stream":
                # Keep socket open until client cancels
                time.sleep(2.0)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    srv, port = _start_mock_adb_server(handle)
    try:
        tr = AdbTransport(host="127.0.0.1", port=port, auto_start_server=False, default_timeout_sec=5.0)
        res = tr.shell("3B157Q00CAX00000", "echo hi")
        assert res.ok is True
        assert res.stdout == "hi\n"
        assert res.stderr == "warn\n"
        assert res.exit_code == 0

        # Test reactive socket cancellation
        tok = CancellationToken()
        threading.Timer(0.12, lambda: tok.cancel("barge_in")).start()
        t0 = time.perf_counter()
        with pytest.raises(TaskCancelledError):
            tr.exec_bytes("3B157Q00CAX00000", "slow_stream", timeout_sec=5.0, cancel_token=tok)
        assert (time.perf_counter() - t0) < 1.0
    finally:
        srv.close()
