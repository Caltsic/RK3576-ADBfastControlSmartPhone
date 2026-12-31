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

# ADB shell,v2 packet IDs (AOSP shell_protocol.h)
_SHELL_V2_STDIN = 0
_SHELL_V2_STDOUT = 1
_SHELL_V2_STDERR = 2
_SHELL_V2_EXIT = 3
_SHELL_V2_CLOSE_STDIN = 4
_SHELL_V2_MAX_STDIN_CHUNK = 32_768
_SHELL_V2_MAX_PACKET_BYTES = 16 * 1024 * 1024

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


class ShellV2Stream:
    """Persistent bidirectional ADB `shell,v2` stream with cancellation, framing, and memory caps."""

    def __init__(self, sock: socket.socket, *, max_stderr_bytes: int = 32_768) -> None:
        self._sock = sock
        self._closed = False
        self._eof = False
        self._exit_code: int | None = None
        self._stdout_buf = bytearray()
        self._stderr_buf = bytearray()
        self._max_stderr_bytes = max(1024, int(max_stderr_bytes))

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def eof(self) -> bool:
        return self._eof

    @property
    def exit_code(self) -> int | None:
        return self._exit_code

    def abort(self) -> None:
        """Unconditionally shut down and close the underlying TCP socket (thread-safe/idempotent)."""
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self) -> None:
        self.abort()

    def _append_stderr(self, payload: bytes) -> None:
        if not payload:
            return
        self._stderr_buf.extend(payload)
        overflow = len(self._stderr_buf) - self._max_stderr_bytes
        if overflow > 0:
            del self._stderr_buf[:overflow]

    def take_stderr(self) -> str:
        """Return accumulated stderr text since last drain and clear the internal buffer."""
        if not self._stderr_buf:
            return ""
        text = self._stderr_buf.decode("utf-8", errors="replace")
        self._stderr_buf.clear()
        return text

    def write_stdin(
        self,
        data: bytes,
        *,
        timeout_sec: float = 5.0,
        cancel_token: CancelLike | None = None,
        close_stdin: bool = False,
    ) -> None:
        """Send raw bytes to the remote process stdin via `shell,v2` `ID_STDIN` packets."""
        if cancel_token is not None:
            cancel_token.check()
        if self._closed or self._eof:
            raise AdbTransportError("Cannot write stdin to closed shell,v2 stream")
        if not data and not close_stdin:
            return
        hook_handle = None
        try:
            if cancel_token is not None:
                hook_handle = cancel_token.register_cancel_hook(self.abort)
                if cancel_token.is_cancelled:
                    self.abort()
                    cancel_token.check()
            deadline = time.monotonic() + max(0.05, float(timeout_sec))
            if not data and close_stdin:
                self._sock.settimeout(max(0.05, float(timeout_sec)))
                self._sock.sendall(struct.pack("<BI", _SHELL_V2_CLOSE_STDIN, 0))
            else:
                for off in range(0, len(data), _SHELL_V2_MAX_STDIN_CHUNK):
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        raise socket.timeout("deadline expired")
                    self._sock.settimeout(rem)
                    chunk = data[off : off + _SHELL_V2_MAX_STDIN_CHUNK]
                    frame = struct.pack("<BI", _SHELL_V2_STDIN, len(chunk)) + chunk
                    if close_stdin and off + _SHELL_V2_MAX_STDIN_CHUNK >= len(data):
                        frame += struct.pack("<BI", _SHELL_V2_CLOSE_STDIN, 0)
                    self._sock.sendall(frame)
            if cancel_token is not None:
                cancel_token.check()
        except TaskCancelledError:
            self.abort()
            raise
        except socket.timeout as exc:
            self.abort()
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell,v2 stdin write cancelled") from exc
            raise AdbTransportError(f"ADB shell,v2 stdin write timed out after {timeout_sec}s") from exc
        except OSError as exc:
            self.abort()
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell,v2 stdin write cancelled") from exc
            raise AdbTransportError(f"ADB shell,v2 stdin write failed: {exc}") from exc
        except BaseException:
            self.abort()
            raise
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)

    def close_stdin(self, *, timeout_sec: float = 1.0) -> None:
        """Best-effort send `ID_CLOSE_STDIN` to deliver immediate EOF to the remote process."""
        if self._closed or self._eof:
            return
        try:
            self._sock.settimeout(max(0.05, float(timeout_sec)))
            self._sock.sendall(struct.pack("<BI", _SHELL_V2_CLOSE_STDIN, 0))
        except OSError:
            self.abort()
        except BaseException:
            self.abort()
            raise

    def _read_one_packet(
        self,
        *,
        deadline: float,
        max_stdout_bytes: int | None = None,
    ) -> tuple[int, bytes] | None:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise socket.timeout("deadline expired")
        self._sock.settimeout(rem)
        hdr = bytearray()
        try:
            while len(hdr) < 5:
                chunk = self._sock.recv(5 - len(hdr))
                if not chunk:
                    if not hdr:
                        self._eof = True
                        return None
                    self.abort()
                    raise AdbTransportError(
                        f"Unexpected EOF from ADB shell,v2 stream (expected 5 header bytes, got {len(hdr)})"
                    )
                hdr.extend(chunk)
                if len(hdr) < 5:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        raise socket.timeout("deadline expired")
                    self._sock.settimeout(rem)

            pkt_id = hdr[0]
            pkt_len = struct.unpack("<I", hdr[1:5])[0]
            if pkt_len > _SHELL_V2_MAX_PACKET_BYTES:
                self.abort()
                raise AdbTransportError(f"Malformed ADB shell,v2 packet length: {pkt_len}")
            if (
                pkt_id == _SHELL_V2_STDOUT
                and max_stdout_bytes is not None
                and (len(self._stdout_buf) + pkt_len) > max_stdout_bytes
            ):
                total_len = len(self._stdout_buf) + pkt_len
                self.abort()
                raise AdbTransportError(
                    f"ADB shell,v2 frame exceeded max_bytes={max_stdout_bytes}",
                    details={"bytes": total_len},
                )

            if pkt_id == _SHELL_V2_STDERR:
                # Stream stderr directly into the bounded rolling buffer so huge stderr frames cannot spike RAM
                remaining_bytes = pkt_len
                while remaining_bytes > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        raise socket.timeout("deadline expired")
                    self._sock.settimeout(rem)
                    chunk = self._sock.recv(min(65536, remaining_bytes))
                    if not chunk:
                        self.abort()
                        raise AdbTransportError(
                            f"Unexpected EOF from ADB shell,v2 stderr payload (expected {pkt_len} bytes, got {pkt_len - remaining_bytes})"
                        )
                    self._append_stderr(chunk)
                    remaining_bytes -= len(chunk)
                return pkt_id, b""

            payload = bytearray()
            while len(payload) < pkt_len:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    raise socket.timeout("deadline expired")
                self._sock.settimeout(rem)
                chunk = self._sock.recv(min(65536, pkt_len - len(payload)))
                if not chunk:
                    self.abort()
                    raise AdbTransportError(
                        f"Unexpected EOF from ADB shell,v2 payload (expected {pkt_len} bytes, got {len(payload)})"
                    )
                payload.extend(chunk)

            if pkt_id == _SHELL_V2_EXIT:
                self._exit_code = payload[0] if payload else 0
                self._eof = True
            return pkt_id, bytes(payload)
        except BaseException:
            # Fail closed whenever a partial header or payload was already consumed so framing can never desync
            if hdr:
                self.abort()
            raise

    @staticmethod
    def _scan_marker_line(
        buf: bytearray,
        markers: tuple[bytes, ...],
        start_pos: int,
    ) -> tuple[tuple[bytes, int, int, int] | None, int]:
        pos = start_pos
        while True:
            nl = buf.find(b"\n", pos)
            if nl == -1:
                return None, pos
            line_end = nl - 1 if (nl > pos and buf[nl - 1] == 0x0D) else nl
            for mk in markers:
                mk_len = len(mk)
                if line_end - pos >= mk_len and buf[pos : pos + mk_len] == mk:
                    rest = pos + mk_len
                    if rest == line_end or buf[rest] == 0x20:
                        return (mk, pos, line_end, nl + 1), nl + 1
            pos = nl + 1

    def read_until_any_marker(
        self,
        markers: tuple[bytes, ...],
        *,
        timeout_sec: float = 10.0,
        max_bytes: int = 4 * 1024 * 1024,
        cancel_token: CancelLike | None = None,
    ) -> tuple[bytes | None, bytes, bytes, str]:
        """Read stdout/stderr packets until a line starts with any marker in `markers` or EOF.

        Returns `(matched_marker, body_before_marker, marker_line_bytes, stderr_text)`.
        When EOF / `ID_EXIT` arrives before any marker, `matched_marker` is `None`.
        """
        if cancel_token is not None:
            cancel_token.check()
        deadline = time.monotonic() + max(0.05, float(timeout_sec))
        scan_pos = 0

        # Check already-buffered stdout before hitting the socket
        hit, scan_pos = self._scan_marker_line(self._stdout_buf, markers, scan_pos)
        if hit is not None:
            mk, line_start, line_end, next_pos = hit
            body = bytes(self._stdout_buf[:line_start])
            mk_line = bytes(self._stdout_buf[line_start:line_end])
            del self._stdout_buf[:next_pos]
            return mk, body, mk_line, self.take_stderr()

        if self._closed or self._eof:
            body = bytes(self._stdout_buf)
            self._stdout_buf.clear()
            return None, body, b"", self.take_stderr()

        hook_handle = None
        try:
            if cancel_token is not None:
                hook_handle = cancel_token.register_cancel_hook(self.abort)
                if cancel_token.is_cancelled:
                    self.abort()
                    cancel_token.check()

            while True:
                pkt = self._read_one_packet(deadline=deadline, max_stdout_bytes=max_bytes)
                if pkt is None:
                    break
                pkt_id, payload = pkt
                if pkt_id == _SHELL_V2_STDOUT:
                    if payload:
                        self._stdout_buf.extend(payload)
                        if len(self._stdout_buf) > max_bytes:
                            self.abort()
                            raise AdbTransportError(
                                f"ADB shell,v2 frame exceeded max_bytes={max_bytes}",
                                details={"bytes": len(self._stdout_buf)},
                            )
                        hit, scan_pos = self._scan_marker_line(self._stdout_buf, markers, scan_pos)
                        if hit is not None:
                            mk, line_start, line_end, next_pos = hit
                            body = bytes(self._stdout_buf[:line_start])
                            mk_line = bytes(self._stdout_buf[line_start:line_end])
                            del self._stdout_buf[:next_pos]
                            return mk, body, mk_line, self.take_stderr()
                elif pkt_id == _SHELL_V2_EXIT:
                    break

            if cancel_token is not None:
                cancel_token.check()
            body = bytes(self._stdout_buf)
            self._stdout_buf.clear()
            return None, body, b"", self.take_stderr()
        except TaskCancelledError:
            raise
        except AdbTransportError:
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            raise
        except socket.timeout as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell,v2 read cancelled") from exc
            raise AdbTransportError(f"ADB shell,v2 stream timed out after {timeout_sec}s") from exc
        except OSError as exc:
            if cancel_token is not None and cancel_token.is_cancelled:
                raise TaskCancelledError("ADB shell,v2 read cancelled") from exc
            raise AdbTransportError(f"ADB shell,v2 stream failed: {exc}") from exc
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)

    def wait_exit(self, *, timeout_sec: float = 0.6) -> int | None:
        """Best-effort drain until `ID_EXIT` or EOF within `timeout_sec` (used on graceful shutdown)."""
        if self._closed or self._eof:
            return self._exit_code
        deadline = time.monotonic() + max(0.05, float(timeout_sec))
        try:
            while not self._eof:
                pkt = self._read_one_packet(deadline=deadline)
                if pkt is None:
                    break
                pkt_id, _ = pkt
                if pkt_id == _SHELL_V2_EXIT:
                    break
        except (socket.timeout, OSError, AdbTransportError):
            pass
        return self._exit_code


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

    @property
    def supports_shell_v2_stream(self) -> bool:
        """True when `open_shell_v2_stream()` is backed by a real or overridden stream transport."""
        cls = type(self)
        if cls.open_shell_v2_stream is not AdbTransport.open_shell_v2_stream:
            return True
        return cls.shell is AdbTransport.shell

    def open_shell_v2_stream(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout_sec: float | None = None,
        cancel_token: CancelLike | None = None,
    ) -> ShellV2Stream:
        """Open a persistent bidirectional `shell,v2,raw:<shell_cmd>` stream."""
        clean_serial = ensure_allowed_serial(serial)
        eff_timeout = self.default_timeout_sec if timeout_sec is None else timeout_sec
        try:
            sock, hook_handle = self._open_service(
                f"shell,v2,raw:{shell_cmd}",
                serial=clean_serial,
                timeout_sec=eff_timeout,
                cancel_token=cancel_token,
            )
        except AdbTransportError as exc:
            adb_err = str(exc.details.get("adb_error") or "").lower()
            if any(tok in adb_err for tok in ("raw", "unknown", "invalid", "unsupported")):
                sock, hook_handle = self._open_service(
                    f"shell,v2:{shell_cmd}",
                    serial=clean_serial,
                    timeout_sec=eff_timeout,
                    cancel_token=cancel_token,
                )
            else:
                raise
        try:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)
                hook_handle = None
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            return ShellV2Stream(sock)
        except BaseException:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            raise
        finally:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)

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
        except BaseException as exc:
            if cancel_token is not None and hook_handle is not None:
                cancel_token.unregister_cancel_hook(hook_handle)
            _abort_socket()
            if cancel_token is not None and cancel_token.is_cancelled:
                cancel_token.check()
            if isinstance(exc, socket.timeout):
                raise AdbTransportError(
                    f"ADB service handshake timed out after {eff_timeout}s: {service[:80]}"
                ) from exc
            if isinstance(exc, OSError):
                raise AdbTransportError(f"ADB service handshake failed for {service[:80]}: {exc}") from exc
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
            # Fallback to exec:<cmd> ONLY when ADB explicitly rejected `shell,v2` as unsupported/unknown
            # (never on handshake timeout, OSError/TCP RST, or device offline, which would double-execute commands).
            adb_err = str(exc.details.get("adb_error") or "").lower()
            if adb_err and any(tok in adb_err for tok in ("shell,v2", "unknown", "unsupported", "invalid")):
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
        got_exit = False
        try:
            while True:
                try:
                    hdr = _recv_exact(sock, 5)
                except AdbTransportError:
                    # Premature EOF between frames (validated below after cancel check)
                    break
                pkt_id = hdr[0]
                pkt_len = struct.unpack("<I", hdr[1:5])[0]
                payload = _recv_exact(sock, pkt_len) if pkt_len > 0 else b""
                if pkt_id == _SHELL_V2_STDOUT:
                    out_chunks.append(payload)
                elif pkt_id == _SHELL_V2_STDERR:
                    err_chunks.append(payload)
                elif pkt_id == _SHELL_V2_EXIT:
                    got_exit = True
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
        if not got_exit:
            raise AdbTransportError(
                f"Unexpected EOF from ADB shell,v2 stream before ID_EXIT: {shell_cmd[:80]}",
                details={
                    "stage": "shell_v2_premature_eof",
                    "stdout_bytes": sum(len(c) for c in out_chunks),
                },
            )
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
        if cancel_token is not None:
            cancel_token.check()
        text = raw.decode("utf-8", errors="replace")
        idx = text.rfind(marker)
        if idx == -1:
            raise AdbTransportError(
                f"Premature EOF in ADB exec fallback before exit-code marker: {shell_cmd[:80]}",
                details={"stage": "exec_fallback_premature_eof", "stdout_bytes": len(raw)},
            )
        tail = text[idx + len(marker):].strip().splitlines()
        if not tail or not tail[0].isdigit():
            raise AdbTransportError(
                f"Malformed exit-code marker in ADB exec fallback: {shell_cmd[:80]}",
                details={"stage": "exec_fallback_bad_rc"},
            )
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
