"""Direct ADB server TCP transport with strict anti-emulator isolation and cancellation."""

from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .config import DEFAULT_ADB_HOST, DEFAULT_ADB_PORT, DEFAULT_COMMAND_TIMEOUT_SEC
from .exceptions import AdbTransportError, EmulatorBlockedError, TaskCancelledError

# ADB shell,v2 packet IDs
_SHELL_V2_STDOUT = 1
_SHELL_V2_STDERR = 2
_SHELL_V2_EXIT = 3

_BLOCKED_SERIAL_RE = re.compile(
    r"^(?:emulator-\d+|(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]):5555)$",
    re.IGNORECASE,
)
_SAFE_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]+$")


class CancelLike(Protocol):
    """Minimal cancellation token protocol accepted by transport calls."""

    @property
    def is_cancelled(self) -> bool: ...

    def check(self) -> None: ...

    def register_cancel_hook(self, callback: Any) -> Any: ...

    def unregister_cancel_hook(self, handle: Any) -> None: ...


@dataclass(frozen=True)
class ShellResult:
    """Result of an Android device shell invocation."""

    stdout: str
    stderr: str
    exit_code: int
    elapsed_ms: float

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def combined(self) -> str:
        if self.stderr:
            return f"{self.stdout}\n{self.stderr}".strip() if self.stdout else self.stderr.strip()
        return self.stdout.strip()


def is_blocked_serial(serial: str) -> bool:
    """Return True if the serial refers to a blocked local emulator or board-local adbd (:5555)."""
    s = serial.strip()
    if not s:
        return True
    return bool(_BLOCKED_SERIAL_RE.match(s))


def ensure_allowed_serial(serial: str) -> str:
    """Validate serial syntax and unconditionally reject emulator-* / localhost:5555."""
    s = (serial or "").strip()
    if not s:
        raise AdbTransportError("Device serial must be a non-empty string")
    if is_blocked_serial(s):
        raise EmulatorBlockedError(
            f"Refusing to connect to blocked local emulator/adbd target {s!r}. "
            "TaishanPi's local Linux adbd (:5555 / emulator-5554) is strictly off-limits; "
            "target an authorized physical USB phone serial instead.",
            details={"serial": s},
        )
    if not _SAFE_SERIAL_RE.match(s):
        raise AdbTransportError(f"Invalid ADB serial format: {s!r}", details={"serial": s})
    return s


def resolve_adb_binary(adb_path: str | None = None) -> str:
    """Prefer explicit path, then `/usr/local/bin/adb` (anti-emulator wrapper), then PATH."""
    if adb_path:
        return adb_path
    env_adb = os.environ.get("TSPI_PHONE_ADB_PATH", "").strip()
    if env_adb:
        return env_adb
    local_wrapper = "/usr/local/bin/adb"
    if os.path.isfile(local_wrapper) and os.access(local_wrapper, os.X_OK):
        return local_wrapper
    found = shutil.which("adb")
    if found:
        return found
    raise AdbTransportError("Could not locate `adb` binary in /usr/local/bin/adb or PATH")


def build_safe_adb_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return subprocess env with `ADB_LOCAL_TRANSPORT_MAX_PORT=0` unconditionally enforced."""
    env = dict(os.environ if base_env is None else base_env)
    env["ADB_LOCAL_TRANSPORT_MAX_PORT"] = "0"
    return env


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AdbTransportError(f"Unexpected EOF from ADB server (expected {n} bytes, got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _send_adb_msg(sock: socket.socket, service: str) -> None:
    payload = service.encode("utf-8")
    header = f"{len(payload):04x}".encode("ascii")
    sock.sendall(header + payload)
    status = _recv_exact(sock, 4)
    if status == b"OKAY":
        return
    if status == b"FAIL":
        ln = int(_recv_exact(sock, 4).decode("ascii"), 16)
        msg = _recv_exact(sock, ln).decode("utf-8", errors="replace") if ln > 0 else "unknown error"
        raise AdbTransportError(f"ADB server rejected {service!r}: {msg}", details={"service": service, "adb_error": msg})
    raise AdbTransportError(f"Malformed ADB status {status!r} for {service!r}")


def _read_adb_len_payload(sock: socket.socket) -> bytes:
    ln = int(_recv_exact(sock, 4).decode("ascii"), 16)
    return _recv_exact(sock, ln) if ln > 0 else b""


class AdbTransport:
    """Fast direct-TCP ADB server client (`127.0.0.1:5037`) with safe subprocess fallback."""

    def __init__(
        self,
        *,
        host: str = DEFAULT_ADB_HOST,
        port: int = DEFAULT_ADB_PORT,
        adb_path: str | None = None,
        default_timeout_sec: float = DEFAULT_COMMAND_TIMEOUT_SEC,
        auto_start_server: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self._adb_path = adb_path
        self.default_timeout_sec = default_timeout_sec
        self.auto_start_server = auto_start_server

    @property
    def adb_binary(self) -> str:
        return resolve_adb_binary(self._adb_path)

    def ensure_server_running(self, timeout_sec: float = 8.0) -> None:
        """Start the local ADB daemon safely with `ADB_LOCAL_TRANSPORT_MAX_PORT=0`."""
        adb = self.adb_binary
        env = build_safe_adb_env()
        try:
            proc = subprocess.run(
                [adb, "start-server"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=timeout_sec,
            )
        except subprocess.TimeoutExpired as exc:
            raise AdbTransportError("Timed out starting local adb server") from exc
        except OSError as exc:
            raise AdbTransportError(f"Failed executing {adb!r}: {exc}") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise AdbTransportError(f"adb start-server failed (rc={proc.returncode}): {err}")

    def _connect(self, timeout_sec: float) -> socket.socket:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout_sec)
            sock.settimeout(timeout_sec)
            return sock
        except OSError as first_err:
            if not self.auto_start_server or self.host not in ("127.0.0.1", "localhost"):
                raise AdbTransportError(
                    f"Cannot connect to ADB server at {self.host}:{self.port}: {first_err}"
                ) from first_err
            self.ensure_server_running()
            try:
                sock = socket.create_connection((self.host, self.port), timeout=timeout_sec)
                sock.settimeout(timeout_sec)
                return sock
            except OSError as second_err:
                raise AdbTransportError(
                    f"ADB server still unreachable at {self.host}:{self.port} after start-server: {second_err}"
                ) from second_err

    def _open_service(
        self,
        service: str,
        *,
        serial: str | None = None,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
    ) -> tuple[socket.socket, Any]:
        if cancel_token is not None:
            cancel_token.check()
        eff_timeout = self.default_timeout_sec if timeout_sec is None else timeout_sec
        sock = self._connect(eff_timeout)
        hook_handle = None

        def _abort_socket() -> None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        if cancel_token is not None:
            hook_handle = cancel_token.register_cancel_hook(_abort_socket)
            if cancel_token.is_cancelled:
                cancel_token.unregister_cancel_hook(hook_handle)
                _abort_socket()
                cancel_token.check()

        try:
            if serial is not None:
                clean_serial = ensure_allowed_serial(serial)
                _send_adb_msg(sock, f"host:transport:{clean_serial}")
            _send_adb_msg(sock, service)
            return sock, hook_handle
        except BaseException:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)
            _abort_socket()
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            raise

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        """Execute a host:* query that returns a 4-hex-length-prefixed UTF-8 payload."""
        sock, _ = self._open_service(service, serial=None, timeout_sec=timeout_sec)
        try:
            return _read_adb_len_payload(sock).decode("utf-8", errors="replace")
        except socket.timeout as exc:
            raise AdbTransportError(f"ADB host query {service!r} timed out") from exc
        except OSError as exc:
            raise AdbTransportError(f"ADB host query {service!r} failed: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def exec_bytes(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
        max_bytes: int | None = None,
    ) -> bytes:
        """Stream raw stdout bytes via `exec:<shell_cmd>` (binary-safe, no PTY mangling)."""
        clean_serial = ensure_allowed_serial(serial)
        sock, hook_handle = self._open_service(
            f"exec:{shell_cmd}",
            serial=clean_serial,
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if max_bytes is not None and total > max_bytes:
                    raise AdbTransportError(
                        f"exec stream exceeded max_bytes={max_bytes}",
                        details={"serial": clean_serial, "bytes": total},
                    )
            if cancel_token is not None:
                cancel_token.check()
            return b"".join(chunks)
        except AdbTransportError:
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            raise
        except socket.timeout as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB exec cancelled") from exc
            raise AdbTransportError(f"ADB exec timed out after {timeout_sec or self.default_timeout_sec}s") from exc
        except OSError as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB exec cancelled") from exc
            raise AdbTransportError(f"ADB exec failed: {exc}") from exc
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)
            try:
                sock.close()
            except OSError:
                pass

    def shell(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
    ) -> ShellResult:
        """Execute a device shell command with exact stdout, stderr, and exit_code via `shell,v2`."""
        clean_serial = ensure_allowed_serial(serial)
        t0 = time.perf_counter()
        try:
            sock, hook_handle = self._open_service(
                f"shell,v2:{shell_cmd}",
                serial=clean_serial,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
        except AdbTransportError as exc:
            # Fallback to exec:<cmd> with sentinel exit code on legacy adbd without shell,v2
            if "shell,v2" in str(exc) or "unknown" in str(exc).lower():
                return self._shell_via_exec_fallback(
                    clean_serial,
                    shell_cmd,
                    timeout_sec=timeout_sec,
                    cancel_token=cancel_token,
                )
            raise

        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        exit_code = 0
        try:
            while True:
                try:
                    hdr = _recv_exact(sock, 5)
                except AdbTransportError:
                    # Clean EOF between frames
                    break
                pkt_id = hdr[0]
                pkt_len = struct.unpack("<I", hdr[1:5])[0]
                payload = _recv_exact(sock, pkt_len) if pkt_len > 0 else b""
                if pkt_id == _SHELL_V2_STDOUT:
                    out_chunks.append(payload)
                elif pkt_id == _SHELL_V2_STDERR:
                    err_chunks.append(payload)
                elif pkt_id == _SHELL_V2_EXIT:
                    if payload:
                        exit_code = payload[0]
                    break
        except AdbTransportError:
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            raise
        except socket.timeout as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell cancelled") from exc
            raise AdbTransportError(
                f"ADB shell timed out after {timeout_sec or self.default_timeout_sec}s: {shell_cmd[:80]}"
            ) from exc
        except OSError as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell cancelled") from exc
            raise AdbTransportError(f"ADB shell failed: {exc}") from exc
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)
            try:
                sock.close()
            except OSError:
                pass

        if cancel_token is not None:
            cancel_token.check()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return ShellResult(
            stdout=b"".join(out_chunks).decode("utf-8", errors="replace"),
            stderr=b"".join(err_chunks).decode("utf-8", errors="replace"),
            exit_code=exit_code,
            elapsed_ms=round(dt_ms, 2),
        )

    def _shell_via_exec_fallback(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
    ) -> ShellResult:
        t0 = time.perf_counter()
        marker = "__TSPI_PHONE_RC__="
        wrapped = f"({shell_cmd}); printf '\\n{marker}%d\\n' $?"
        raw = self.exec_bytes(serial, wrapped, timeout_sec=timeout_sec, cancel_token=cancel_token)
        text = raw.decode("utf-8", errors="replace")
        exit_code = 0
        idx = text.rfind(marker)
        if idx != -1:
            tail = text[idx + len(marker):].strip().splitlines()
            if tail and tail[0].isdigit():
                exit_code = int(tail[0])
            text = text[:idx]
            if text.endswith("\n"):
                text = text[:-1]
        return ShellResult(
            stdout=text,
            stderr="",
            exit_code=exit_code,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def run_cli(
        self,
        serial: str | None,
        args: list[str],
        *,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
    ) -> ShellResult:
        """Run an `adb` CLI subcommand (e.g. push/pull) safely with DEVNULL stdin & cancel cleanup."""
        if cancel_token is not None:
            cancel_token.check()
        cmd = [self.adb_binary]
        if serial is not None:
            cmd += ["-s", ensure_allowed_serial(serial)]
        cmd += args
        eff_timeout = self.default_timeout_sec if timeout_sec is None else timeout_sec
        env = build_safe_adb_env()
        t0 = time.perf_counter()

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        hook_handle = None

        def _kill_proc() -> None:
            try:
                proc.kill()
            except OSError:
                pass

        if cancel_token is not None:
            hook_handle = cancel_token.register_cancel_hook(_kill_proc)
            if cancel_token.is_cancelled:
                cancel_token.unregister_cancel_hook(hook_handle)
                _kill_proc()
                try:
                    proc.wait(timeout=1.0)
                except OSError:
                    pass
                cancel_token.check()

        try:
            out_b, err_b = proc.communicate(timeout=eff_timeout)
        except subprocess.TimeoutExpired as exc:
            _kill_proc()
            try:
                proc.communicate(timeout=2.0)
            except Exception:
                pass
            raise AdbTransportError(f"adb CLI command timed out: {' '.join(args[:4])}") from exc
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)

        if cancel_token is not None and cancel_token.is_cancelled:
            raise TaskCancelledError("ADB CLI command cancelled")

        dt_ms = (time.perf_counter() - t0) * 1000.0
        return ShellResult(
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
            exit_code=int(proc.returncode or 0),
            elapsed_ms=round(dt_ms, 2),
        )

    def push(
        self,
        serial: str,
        local_path: str,
        remote_path: str,
        *,
        timeout_sec: float = 15.0,
        cancel_token: CancelLike | None = None,
    ) -> ShellResult:
        """Push a file to the device via `adb -s <serial> push`."""
        res = self.run_cli(
            serial,
            ["push", local_path, remote_path],
            timeout_sec=timeout_sec,
            cancel_token=cancel_token,
        )
        if not res.ok:
            raise AdbTransportError(
                f"adb push failed (rc={res.exit_code}): {res.combined}",
                details={"local_path": local_path, "remote_path": remote_path},
            )
        return res
