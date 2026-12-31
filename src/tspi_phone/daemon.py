"""Shared non-root Unix-socket board daemon (`tspi-phone-daemon`) with automatic idle release.

Reuses the proven `imx415-cam` Unix-socket daemon pattern so CLI commands, Python scripts, and
future Stage-2 persistent voice workers can share a warm `PhoneController` + `TspiCtrl` burst
session without cold-starting ART per call, while still auto-releasing `UiAutomation` and all
transient phone artifacts on idle (`idle_timeout_sec`) or `SIGINT`/`SIGTERM`.
"""

from __future__ import annotations

import errno
import json
import math
import os
import signal
import socket
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .config import (
    DEFAULT_MCP_IDLE_TIMEOUT_SEC,
    PACKAGE_VERSION,
    PhoneConfig,
    get_runtime_dir,
)
from .controller import PhoneController
from .exceptions import (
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
from .fastpath import FastPathRouter
from .guard import ActionGuard

MAX_REQUEST_BYTES = 1 * 1024 * 1024      # 1 MiB cap against unbounded request memory
MAX_RESPONSE_BYTES = 16 * 1024 * 1024    # 16 MiB cap for base64/UI payloads
REQUEST_RECV_TIMEOUT_SEC = 2.0
MAX_SESSION_AUTO_TEMPS = 64
DEFAULT_DAEMON_IDLE_TIMEOUT_SEC = DEFAULT_MCP_IDLE_TIMEOUT_SEC

_ERROR_CODE_MAP: dict[str, type[PhoneError]] = {
    EmulatorBlockedError.code: EmulatorBlockedError,
    DeviceNotFoundError.code: DeviceNotFoundError,
    DeviceAmbiguousError.code: DeviceAmbiguousError,
    DeviceLockedError.code: DeviceLockedError,
    AdbTransportError.code: AdbTransportError,
    "adb_error": AdbTransportError,
    PermissionMonitorError.code: PermissionMonitorError,
    TaskCancelledError.code: TaskCancelledError,
    ElementNotFoundError.code: ElementNotFoundError,
    StaleElementError.code: StaleElementError,
    LockTimeoutError.code: LockTimeoutError,
}


def resolve_socket_path(custom_path: str | Path | None = None, *, runtime_dir: str | None = None) -> str:
    """Resolve private per-user Unix socket path (`$XDG_RUNTIME_DIR/tspi-phone/daemon.sock`)."""
    if custom_path is not None:
        return str(custom_path)
    return str(get_runtime_dir(runtime_dir) / "daemon.sock")


def _recv_line_bounded(
    sock: socket.socket,
    max_bytes: int,
    *,
    deadline: float | None = None,
) -> bytes:
    """Receive one newline-terminated UTF-8 frame with strict upper byte bound and total deadline."""
    buf = bytearray()
    while True:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise socket.timeout("Timed out waiting for complete daemon frame")
            sock.settimeout(rem)
        chunk = sock.recv(min(65536, max_bytes - len(buf) + 1))
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl != -1:
            buf.extend(chunk[:nl])
            if len(buf) > max_bytes:
                raise AdbTransportError(f"Daemon message exceeds {max_bytes} byte limit")
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise AdbTransportError(f"Daemon message exceeds {max_bytes} byte limit")
    return bytes(buf)


def _is_unix_socket_stat(st: os.stat_result) -> bool:
    """Return True only if `lstat` result refers to a Unix domain socket (never a regular file or symlink)."""
    if stat.S_ISSOCK(st.st_mode):
        return True
    if os.name == "nt":
        return getattr(st, "st_reparse_tag", 0) == 0x80000023  # IO_REPARSE_TAG_AF_UNIX
    return False


def _unlink_if_same_socket(sock_path: Path, bound_id: tuple[int, int] | None) -> None:
    """Unlink `sock_path` only if it still refers to the exact socket `(st_dev, st_ino)` bound by this process."""
    if bound_id is None:
        return
    try:
        st = os.lstat(sock_path)
    except OSError:
        return
    if not _is_unix_socket_stat(st):
        return
    if (st.st_dev, st.st_ino) != bound_id:
        return
    try:
        sock_path.unlink()
    except OSError:
        pass


def _probe_existing_socket(sock_path: Path) -> None:
    """Refuse to clobber non-sockets or a live daemon socket; remove stale sockets only on ECONNREFUSED/ENOENT."""
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return
    if not _is_unix_socket_stat(st):
        raise AdbTransportError(f"Socket path {sock_path} exists and is not a Unix socket")
    if not hasattr(socket, "AF_UNIX"):
        raise AdbTransportError("Unix domain sockets are not supported on this platform")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    try:
        probe.connect(str(sock_path))
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT, 10061):
            _unlink_if_same_socket(sock_path, (st.st_dev, st.st_ino))
            return
        raise AdbTransportError(f"Socket path {sock_path} exists and is unusable: {exc}") from exc
    else:
        raise AdbTransportError(f"Another tspi-phone daemon is already listening on {sock_path}")
    finally:
        probe.close()


def _reject_nonfinite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _validate_idle_timeout(val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"idle_timeout_sec must be a finite number >= 1.0, got {val!r}")
    f = float(val)
    if f < 1.0 or f > 3600.0:
        raise ValueError(f"idle_timeout_sec must be in [1.0, 3600.0], got {f}")
    return f


class PhoneDaemon:
    """Shared non-root Unix-socket daemon holding a warm `PhoneController` + `TspiCtrl` session."""

    def __init__(
        self,
        config: PhoneConfig | None = None,
        *,
        socket_path: str | Path | None = None,
        idle_timeout_sec: float = DEFAULT_DAEMON_IDLE_TIMEOUT_SEC,
        controller_factory: Callable[[PhoneConfig, ActionGuard], PhoneController] | None = None,
    ) -> None:
        self.config = (config or PhoneConfig()).validated()
        self.socket_path = resolve_socket_path(socket_path, runtime_dir=self.config.runtime_dir)
        self.idle_timeout_sec = _validate_idle_timeout(idle_timeout_sec)
        self._guard = ActionGuard(self.config.guard)
        self._factory = controller_factory or (lambda cfg, guard: PhoneController(cfg, guard=guard))
        self._ctrl: PhoneController | None = None
        self._mu = threading.Lock()
        self._last_activity: float = 0.0
        self._stop_evt = threading.Event()
        self._sock: socket.socket | None = None
        self._session_auto_temps: list[str] = []
        self._requests_served: int = 0

    def _ensure_ctrl_locked(self) -> PhoneController:
        if self._ctrl is None:
            ctrl = self._factory(self.config, self._guard)
            ctrl.open()
            self._ctrl = ctrl
        self._last_activity = time.monotonic()
        return self._ctrl

    def _prune_session_temps_locked(self) -> None:
        kept: list[str] = []
        for path_str in self._session_auto_temps:
            if Path(path_str).exists():
                kept.append(path_str)
        while len(kept) > MAX_SESSION_AUTO_TEMPS:
            old = kept.pop(0)
            try:
                Path(old).unlink(missing_ok=True)
            except OSError:
                pass
        self._session_auto_temps = kept

    def _close_ctrl_locked(self, *, preserve_auto_temps: bool) -> bool:
        ctrl = self._ctrl
        self._ctrl = None
        self._last_activity = 0.0
        if ctrl is None:
            return False
        if preserve_auto_temps:
            # Keep auto-temp paths readable by clients until daemon exits (normalized str paths, bounded)
            tracked = getattr(ctrl, "_auto_temp_files", None)
            if isinstance(tracked, list) and tracked:
                for item in tracked:
                    p_str = str(item)
                    if p_str not in self._session_auto_temps:
                        self._session_auto_temps.append(p_str)
                tracked.clear()
            self._prune_session_temps_locked()
        try:
            ctrl.close(remove_auto_temps=not preserve_auto_temps)
        except TypeError:
            try:
                ctrl.close()
            except Exception:
                pass
        except Exception:
            pass
        return True

    def _cleanup_session_temps_locked(self) -> None:
        for path_str in list(self._session_auto_temps):
            try:
                Path(path_str).unlink(missing_ok=True)
            except OSError:
                pass
        self._session_auto_temps.clear()

    def _watchdog_loop(self) -> None:
        while not self._stop_evt.wait(0.5):
            with self._mu:
                if (
                    self._ctrl is not None
                    and self._last_activity > 0.0
                    and (time.monotonic() - self._last_activity) >= self.idle_timeout_sec
                ):
                    if self._guard.has_pending_tokens():
                        continue
                    self._close_ctrl_locked(preserve_auto_temps=True)

    def _status_dict_locked(self) -> dict[str, Any]:
        ctrl = self._ctrl
        fu = getattr(ctrl, "_fastui", None) if ctrl is not None else None
        idle_for = round(time.monotonic() - self._last_activity, 2) if (ctrl is not None and self._last_activity > 0.0) else 0.0
        return {
            "daemon_pid": os.getpid(),
            "version": PACKAGE_VERSION,
            "socket_path": self.socket_path,
            "controller_open": ctrl is not None,
            "tspi_ctrl_active": bool(fu is not None and getattr(fu, "daemon_active", False)),
            "tspi_ctrl_v2": bool(fu is not None and getattr(fu, "supports_v2", False)),
            "pending_confirm_tokens": self._guard.has_pending_tokens(),
            "idle_timeout_sec": self.idle_timeout_sec,
            "idle_sec": idle_for,
            "requests_served": self._requests_served,
        }

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        """Dispatch one validated JSON request dictionary and return a structured JSON response."""
        if not isinstance(req, dict):
            return {"ok": False, "error": "invalid_request", "message": "Request must be a JSON object"}
        method = req.get("method")
        if not isinstance(method, str) or not method.strip():
            return {"ok": False, "error": "invalid_request", "message": "Request requires non-empty string 'method'"}
        method = method.strip()
        params = req.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return {"ok": False, "error": "invalid_request", "message": "Request 'params' must be a JSON object"}
        if "cancel_token" in params:
            return {"ok": False, "error": "invalid_argument", "message": "'cancel_token' is not allowed over daemon RPC"}

        with self._mu:
            # Read-only and lifecycle management methods MUST NOT reset `_last_activity`
            if method in ("ping", "status"):
                return {"ok": True, "result": self._status_dict_locked()}
            if method == "sleep":
                was_open = self._close_ctrl_locked(preserve_auto_temps=True)
                return {"ok": True, "result": {"was_open": was_open, "controller_open": False}}
            if method == "shutdown":
                was_open = self._close_ctrl_locked(preserve_auto_temps=False)
                self._cleanup_session_temps_locked()
                self._stop_evt.set()
                return {"ok": True, "result": {"shutting_down": True, "was_open": was_open}}

            try:
                ctrl = self._ensure_ctrl_locked()
                result = self._dispatch_controller_locked(ctrl, method, params)
                self._requests_served += 1
                self._last_activity = time.monotonic()
                return {"ok": True, "result": result}
            except GuardBlockedError as exc:
                self._last_activity = time.monotonic()
                return exc.to_response_dict()
            except PhoneError as exc:
                self._last_activity = time.monotonic()
                return {"ok": False, **exc.to_dict()}
            except (ValueError, TypeError) as exc:
                self._last_activity = time.monotonic()
                return {"ok": False, "error": "invalid_argument", "message": str(exc)}
            except Exception as exc:
                self._last_activity = time.monotonic()
                return {"ok": False, "error": type(exc).__name__, "message": str(exc)}

    def _dispatch_controller_locked(
        self,
        ctrl: PhoneController,
        method: str,
        params: dict[str, Any],
    ) -> Any:
        if method == "state":
            return ctrl.state().as_dict()
        if method == "sysinfo":
            return ctrl.system_info().as_dict()
        if method == "ime_state":
            return ctrl.ime_state().as_dict()
        if method == "doctor":
            return ctrl.doctor(run_screenshot_test=bool(params.get("run_screenshot_test", True)))
        if method == "observe":
            obs = ctrl.observe(
                include_screenshot=bool(params.get("include_screenshot", True)),
                ui_mode=str(params.get("ui_mode", "auto")),
                output_path=params.get("output_path"),
                max_width=params.get("max_width"),
                include_base64=bool(params.get("include_base64", False)),
                max_inline_bytes=params.get("max_inline_bytes"),
                max_nodes=params.get("max_nodes"),
                max_chars=params.get("max_chars"),
                force_refresh=bool(params.get("force_refresh", False)),
                annotate_som=bool(params.get("annotate_som", False)),
            )
            max_ui = int(params.get("max_chars") or self.config.ui.max_chars)
            return obs.to_compact_dict(max_ui_chars=max_ui, include_base64=bool(params.get("include_base64", False)))
        if method == "observe_roi":
            return ctrl.observe_roi(**params)
        if method == "ui_tree":
            snap = ctrl.ui_tree(**params)
            return snap.to_compact_dict(max_chars=int(params.get("max_chars") or self.config.ui.max_chars))
        if method == "screenshot":
            inc_b64 = bool(params.get("include_base64", False))
            return ctrl.screenshot(**params).as_dict(include_base64=inc_b64)
        if method == "tap":
            return ctrl.tap(**params)
        if method == "double_tap":
            return ctrl.double_tap(**params)
        if method == "swipe":
            return ctrl.swipe(**params)
        if method == "drag_and_drop":
            return ctrl.drag_and_drop(**params)
        if method == "key":
            return ctrl.key(**params)
        if method == "key_combo":
            return ctrl.key_combo(**params)
        if method == "input_text":
            return ctrl.input_text(**params)
        if method == "launch_app":
            return ctrl.launch_app(**params)
        if method == "stop_app":
            return ctrl.stop_app(**params)
        if method == "list_apps":
            return ctrl.list_apps(**params)
        if method == "list_safe_deeplinks":
            return {"routes": ctrl.list_safe_deeplinks()}
        if method == "open_deeplink":
            return ctrl.open_deeplink(**params)
        if method == "open_url":
            return ctrl.open_url(**params)
        if method == "open_setting":
            return ctrl.open_setting(**params)
        if method == "open_global_search":
            return ctrl.open_global_search(**params)
        if method == "statusbar":
            return ctrl.statusbar(**params)
        if method == "list_app_functions":
            return ctrl.list_app_functions(**params)
        if method == "clipboard_get":
            return ctrl.clipboard_get(**params)
        if method == "clipboard_set":
            return ctrl.clipboard_set(**params)
        if method == "clipboard_clear":
            return ctrl.clipboard_clear(**params)
        if method == "wait_for":
            return ctrl.wait_for(**params)
        if method == "scroll_find":
            return ctrl.scroll_find(**params)
        if method == "collect_list":
            return ctrl.collect_list(**params)
        if method == "run_plan":
            return ctrl.run_plan(**params)
        if method == "fastpath":
            cmd = params.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                raise ValueError("fastpath requires non-empty string 'command'")
            router = FastPathRouter(ctrl)
            return router.execute(
                cmd,
                confirm_token=params.get("confirm_token"),
            ).as_dict()
        raise ValueError(f"Unknown daemon method: {method!r}")

    def stop(self) -> None:
        self._stop_evt.set()

    def serve_forever(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise AdbTransportError("Unix domain sockets are not supported on this platform")
        sock_path = Path(self.socket_path)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        _probe_existing_socket(sock_path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask: int | None = None
        bound_id: tuple[int, int] | None = None
        try:
            if os.name == "posix":
                old_umask = os.umask(0o177)
            try:
                srv.bind(self.socket_path)
                st_bound = os.lstat(sock_path)
                bound_id = (st_bound.st_dev, st_bound.st_ino)
            finally:
                if old_umask is not None:
                    os.umask(old_umask)
            if os.name == "posix":
                os.chmod(self.socket_path, 0o600)
            else:
                try:
                    os.chmod(self.socket_path, 0o600)
                except OSError:
                    pass
            srv.listen(8)
            srv.settimeout(0.5)
            self._sock = srv
        except BaseException:
            srv.close()
            _unlink_if_same_socket(sock_path, bound_id)
            raise

        def _on_signal(_signum: int, _frame: Any) -> None:
            self._stop_evt.set()

        try:
            if threading.current_thread() is threading.main_thread():
                for sig_name in ("SIGINT", "SIGTERM"):
                    sig = getattr(signal, sig_name, None)
                    if sig is not None:
                        try:
                            signal.signal(sig, _on_signal)
                        except (OSError, ValueError):
                            pass

            watchdog = threading.Thread(target=self._watchdog_loop, name="tspi-phone-daemon-watchdog", daemon=True)
            watchdog.start()

            while not self._stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                with conn:
                    try:
                        req_deadline = time.monotonic() + REQUEST_RECV_TIMEOUT_SEC
                        raw_bytes = _recv_line_bounded(conn, MAX_REQUEST_BYTES, deadline=req_deadline)
                        raw = raw_bytes.decode("utf-8").strip()
                        if not raw:
                            continue
                        req = json.loads(raw, parse_constant=_reject_nonfinite_json)
                        conn.settimeout(60.0)
                        resp = self.handle_request(req)
                    except Exception as exc:
                        resp = {"ok": False, "error": type(exc).__name__, "message": str(exc)}

                    try:
                        conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
        finally:
            with self._mu:
                self._close_ctrl_locked(preserve_auto_temps=False)
                self._cleanup_session_temps_locked()
            if self._sock is not None:
                self._sock.close()
                self._sock = None
            _unlink_if_same_socket(sock_path, bound_id)


class PhoneDaemonClient:
    """Thin Unix-socket client for calling a warm `PhoneDaemon` instance."""

    def __init__(
        self,
        socket_path: str | Path | None = None,
        *,
        runtime_dir: str | None = None,
        timeout_sec: float = 60.0,
    ) -> None:
        self.socket_path = resolve_socket_path(socket_path, runtime_dir=runtime_dir)
        self.timeout_sec = float(timeout_sec)

    def is_available(self) -> bool:
        if not hasattr(socket, "AF_UNIX") or not Path(self.socket_path).exists():
            return False
        try:
            res = self.call("ping", timeout_sec=1.5)
            return bool(res.get("daemon_pid"))
        except Exception:
            return False

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_sec: float | None = None,
    ) -> Any:
        if not hasattr(socket, "AF_UNIX"):
            raise AdbTransportError("Unix domain sockets are not supported on this platform")
        if isinstance(timeout_sec, bool):
            raise ValueError(f"timeout_sec must be a finite positive number, got {timeout_sec!r}")
        eff_timeout = self.timeout_sec if timeout_sec is None else float(timeout_sec)
        if not math.isfinite(eff_timeout) or eff_timeout <= 0.0:
            raise ValueError(f"timeout_sec must be a finite positive number, got {timeout_sec!r}")
        deadline = time.monotonic() + eff_timeout
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(eff_timeout)
        try:
            sock.connect(self.socket_path)
            payload = json.dumps({"method": method, "params": params or {}}, ensure_ascii=False) + "\n"
            sock.sendall(payload.encode("utf-8"))
            raw_bytes = _recv_line_bounded(sock, MAX_RESPONSE_BYTES, deadline=deadline)
            if not raw_bytes:
                raise AdbTransportError("tspi-phone daemon closed connection without a response")
            data = json.loads(raw_bytes.decode("utf-8"))
        except OSError as exc:
            raise AdbTransportError(f"Cannot reach tspi-phone daemon at {self.socket_path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise AdbTransportError(f"Invalid JSON response from tspi-phone daemon: {exc}") from exc
        finally:
            sock.close()

        if not isinstance(data, dict):
            raise AdbTransportError("Malformed daemon response envelope")
        if not data.get("ok"):
            err = str(data.get("error") or "daemon_error")
            msg = str(data.get("message") or err)
            if err == "confirmation_required":
                conf = {k: v for k, v in data.items() if k not in ("ok", "error", "message")}
                raise GuardBlockedError(msg, confirmation=conf)
            det = data.get("details") if isinstance(data.get("details"), dict) else None
            exc_cls = _ERROR_CODE_MAP.get(err)
            if exc_cls is not None:
                raise exc_cls(msg, details=det)
            raise PhoneError(msg, code=err, details=det)
        return data.get("result")
