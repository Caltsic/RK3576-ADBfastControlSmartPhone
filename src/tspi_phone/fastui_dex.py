"""Zero-dependency `TspiFastUi v2 / TspiCtrl` DEX 035 cache and unified burst-daemon session.

Wraps the pure-Python DEX 035 builder (`_tspi_ctrl_builder.py`) and manages a short-lived
burst `app_process` daemon over bidirectional ADB `shell,v2` streams providing:
  - Zero-`waitForIdle` UI dumps (active-window `DUMP_C`/`DUMP_U` and multi-window `DUMP_W_C`/`DUMP_W_U`)
  - `<25 ms` in-process input injection (`TAP`, `SWIPE`, `KEY`) via `UiAutomation.injectInputEvent`
  - `~75 ms` on-phone Skia JPEG screenshots (`SHOT`) via `UiAutomation.takeScreenshot()`
  - Zero-clipboard self-verified Chinese/Unicode input (`SET_TEXT`) via `ACTION_SET_TEXT`
  - Live Toast/Snackbar ring buffer (`EVENTS`) and event-driven quiescence (`WAIT_QUIET`)
  - `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES` connection + guaranteed zero-residue cleanup
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from ._dex_asm import (
    DEX_MAGIC_035,
    ENDIAN_CONSTANT,
    NO_INDEX,
    DexMethodAssembler as _DexMethodAssembler,
    FieldKey as _FieldKey,
    MethodKey as _MethodKey,
    ProtoKey as _ProtoKey,
    align4 as _align4,
    sleb128 as _sleb128,
    uleb128 as _uleb128,
)
from ._tspi_ctrl_builder import build_tspi_ctrl_dex
from .config import DEFAULT_FASTUI_DAEMON_IDLE_SEC, get_cache_dir
from .exceptions import AdbTransportError, TaskCancelledError
from .transport import AdbTransport, CancelLike, ShellV2Stream

__all__ = [
    "DEX_MAGIC_035",
    "ENDIAN_CONSTANT",
    "NO_INDEX",
    "FastUiSession",
    "build_fastui_dex",
    "fastui_dex_sha256_prefix",
    "ensure_local_fastui_dex",
]


_V2_FATAL_LINKAGE_TOKENS: tuple[str, ...] = (
    "NoSuchMethodError",
    "NoSuchFieldError",
    "ClassNotFoundException",
    "NoClassDefFoundError",
    "VerifyError",
    "LinkageError",
    "UnsatisfiedLinkError",
)


def build_fastui_dex() -> bytes:
    """Assemble the standalone `TspiFastUi` v2 / `TspiCtrl` DEX 035 binary purely in Python stdlib."""
    return build_tspi_ctrl_dex()


def fastui_dex_sha256_prefix() -> str:
    """Short deterministic content digest for caching the generated `TspiFastUi` DEX."""
    return hashlib.sha256(build_fastui_dex()).hexdigest()[:12]


def ensure_local_fastui_dex(cache_dir: str | None = None) -> Path:
    """Write `TspiFastUi` DEX 035 atomically to the user cache directory and return its path."""
    dex_bytes = build_fastui_dex()
    digest = hashlib.sha256(dex_bytes).hexdigest()[:12]
    target = get_cache_dir(cache_dir) / f"fastui-{digest}.dex"
    if target.is_file() and target.stat().st_size == len(dex_bytes):
        return target

    tmp_out = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        tmp_out.write_bytes(dex_bytes)
        try:
            os.chmod(tmp_out, 0o644)
        except OSError:
            pass
        os.replace(tmp_out, target)
        return target
    finally:
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass


class FastUiSession:
    """Manages a transient read-only (`chmod 444`) on-phone `TspiFastUi v2 / TspiCtrl` burst daemon.

    When `use_daemon=True` and the transport supports bidirectional `shell,v2` streams, keeps a
    single `TspiFastUi --daemon` `app_process` warm across back-to-back UI dumps, touch/key
    injections, screenshots, `ACTION_SET_TEXT` inputs, and accessibility event queries, and
    automatically disconnects `UiAutomation` + exits after `daemon_idle_sec` of inactivity (or
    immediately on `stop_daemon()` / `cleanup()` / stdin EOF).
    """

    def __init__(
        self,
        transport: AdbTransport,
        serial: str,
        *,
        cache_dir: str | None = None,
        use_daemon: bool = True,
        daemon_idle_sec: float = DEFAULT_FASTUI_DAEMON_IDLE_SEC,
    ) -> None:
        self._transport = transport
        self._serial = serial
        self._cache_dir = cache_dir
        self._use_daemon = bool(use_daemon)
        self._daemon_idle_sec = max(0.05, float(daemon_idle_sec))
        self._remote_path: str | None = None
        self._failed: bool = False
        self._failed_until: float = 0.0
        self._transient_cooldown_sec: float = 20.0
        self._daemon_unsupported: bool = False
        self._op_lock = threading.Lock()
        self._daemon: ShellV2Stream | None = None
        self._daemon_nonce: str = ""
        self._daemon_pid: int | None = None
        self._daemon_v2: bool = False
        self._idle_timer: threading.Timer | None = None
        self._idle_gen: int = 0
        self._last_dump_mode: str = ""
        self._last_set_text_no_focus: bool = False

    @property
    def remote_path(self) -> str | None:
        return self._remote_path

    @property
    def last_set_text_no_focus(self) -> bool:
        return self._last_set_text_no_focus

    @property
    def failed(self) -> bool:
        return self._failed or (self._failed_until > time.monotonic())

    @property
    def supports_v2(self) -> bool:
        return self.daemon_active and self._daemon_v2

    def set_daemon_idle_sec(self, idle_sec: float) -> None:
        """Dynamically adjust burst-daemon idle TTL (e.g. longer during active tasks, shorter after)."""
        val = max(0.05, min(60.0, float(idle_sec)))
        with self._op_lock:
            self._daemon_idle_sec = val
            if self._daemon is not None and not self._daemon.closed and not self._daemon.eof and self._idle_timer is not None:
                self._schedule_idle_timer_locked()

    def reset_failure(self) -> None:
        """Clear transient cooldown so fastui can be retried cleanly."""
        with self._op_lock:
            self._failed_until = 0.0

    @property
    def daemon_active(self) -> bool:
        d = self._daemon
        return d is not None and not d.closed and not d.eof

    @property
    def daemon_pid(self) -> int | None:
        return self._daemon_pid

    @property
    def last_dump_mode(self) -> str:
        return self._last_dump_mode

    def _want_daemon(self) -> bool:
        return (
            self._use_daemon
            and not self._daemon_unsupported
            and not self.failed
            and bool(getattr(self._transport, "supports_shell_v2_stream", False))
        )

    def _cancel_idle_timer_locked(self) -> None:
        t = self._idle_timer
        self._idle_timer = None
        self._idle_gen += 1
        if t is not None:
            t.cancel()

    def _schedule_idle_timer_locked(self) -> None:
        self._cancel_idle_timer_locked()
        if self._daemon is None or self._daemon.closed or self._daemon.eof:
            return
        gen = self._idle_gen
        t = threading.Timer(self._daemon_idle_sec, self._on_idle_timeout, args=(gen,))
        t.daemon = True
        self._idle_timer = t
        t.start()

    def _on_idle_timeout(self, expected_gen: int) -> None:
        with self._op_lock:
            if expected_gen != self._idle_gen or self._daemon is None:
                return
            self._cleanup_locked()

    def _stop_daemon_locked(self, *, graceful: bool) -> None:
        self._cancel_idle_timer_locked()
        stream = self._daemon
        pid = self._daemon_pid
        nonce = self._daemon_nonce
        self._daemon = None
        self._daemon_nonce = ""
        self._daemon_pid = None
        self._daemon_v2 = False
        if stream is None:
            return

        # Require confirmed ID_EXIT (exit_code is not None), not raw TCP EOF, before skipping kill -TERM
        clean_exited = stream.exit_code is not None
        try:
            if graceful and not stream.closed and not stream.eof:
                try:
                    stream.write_stdin(b"QUIT\n", timeout_sec=1.0)
                    rc = stream.wait_exit(timeout_sec=1.5)
                    if rc is not None:
                        clean_exited = True
                except Exception:
                    pass
            elif not stream.closed:
                try:
                    stream.close_stdin(timeout_sec=0.2)
                except Exception:
                    pass
        finally:
            stream.close()

        if not clean_exited:
            self._kill_daemon_best_effort(pid=pid, nonce=nonce)

    def _kill_daemon_best_effort(self, *, pid: int | None, nonce: str) -> None:
        """Best-effort nonce-scoped, self-match-safe terminate for daemon `app_process` + `sh -c` wrapper."""
        if nonce:
            pid_part = ""
            if pid is not None and pid > 1:
                pid_part = (
                    f"(tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null | grep -Fq 'TspiFastUi --daemon {nonce}' "
                    f"&& kill -TERM {pid} 2>/dev/null || true); "
                )
            cmd = (
                pid_part
                + "mypg=$$; "
                + "if read -r _s < /proc/$$/stat 2>/dev/null; then "
                + "_s=${_s##*) }; set -- $_s; [ -n \"${3:-}\" ] && mypg=$3; fi; "
                + "(ps -A -o PID,PGID,ARGS 2>/dev/null) | while read -r p pg args; do "
                + "case \"$p\" in ''|*[!0-9]*) continue ;; esac; "
                + "[ \"$p\" -le 1 ] && continue; "
                + "[ \"$p\" = \"$$\" ] && continue; "
                + "[ -n \"$pg\" ] && [ \"$pg\" = \"$mypg\" ] && continue; "
                + "case \"$args\" in "
                + "app_process*\\ *|*/app_process*\\ *|*'exec ''app_process'*) "
                + f"case \"$args\" in *'TspiFastUi --daemon {nonce}'*) "
                + "kill -TERM \"$p\" 2>/dev/null || true; "
                + "if [ \"$p\" = \"$pg\" ]; then kill -TERM -- \"-$pg\" 2>/dev/null || true; fi; "
                + "i=0; while [ \"$i\" -lt 8 ] && kill -0 \"$p\" 2>/dev/null; do sleep 0.02 2>/dev/null || break; i=$((i+1)); done; "
                + "if kill -0 \"$p\" 2>/dev/null; then "
                + "kill -KILL \"$p\" 2>/dev/null || true; "
                + "if [ \"$p\" = \"$pg\" ]; then kill -KILL -- \"-$pg\" 2>/dev/null || true; fi; "
                + "fi ;; esac ;; esac; "
                + "done"
            )
        elif pid is not None and pid > 1:
            cmd = (
                f"tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null | grep -Fq 'TspiFastUi' "
                f"&& kill -TERM {pid} 2>/dev/null || true"
            )
        else:
            return
        try:
            self._transport.shell(self._serial, cmd, timeout_sec=2.0)
        except Exception:
            pass

    def stop_daemon(self, *, graceful: bool = True) -> None:
        """Explicitly disconnect `UiAutomation` and stop any active burst daemon (keeps DEX)."""
        with self._op_lock:
            self._stop_daemon_locked(graceful=graceful)

    def _mark_failed_locked(self, *, permanent: bool = True, cooldown_sec: float | None = None) -> None:
        if permanent:
            self._failed = True
        else:
            cd = self._transient_cooldown_sec if cooldown_sec is None else max(0.01, float(cooldown_sec))
            self._failed_until = time.monotonic() + cd
        self._cleanup_locked()

    def mark_failed(self, *, permanent: bool = True, cooldown_sec: float | None = None) -> None:
        """Disable `fastui` permanently (linkage/API incompatibility) or for a transient cooldown."""
        with self._op_lock:
            self._mark_failed_locked(permanent=permanent, cooldown_sec=cooldown_sec)

    def _ensure_ready_locked(self, *, cancel_token: CancelLike | None = None) -> str | None:
        if self._remote_path is not None:
            return self._remote_path
        if self._failed or (self._failed_until > time.monotonic()):
            return None
        if cancel_token is not None:
            cancel_token.check()
        try:
            local_dex = ensure_local_fastui_dex(self._cache_dir)
        except OSError:
            self._failed_until = time.monotonic() + self._transient_cooldown_sec
            return None

        remote = f"/data/local/tmp/tspi_fastui_{os.getpid()}_{secrets.token_hex(4)}.dex"
        try:
            self._transport.push(self._serial, str(local_dex), remote, timeout_sec=10.0, cancel_token=cancel_token)
            # Android 14-16 Safer Dynamic Code Loading requires DEX files loaded by app_process to be read-only
            res = self._transport.shell(self._serial, f"chmod 444 {remote}", timeout_sec=5.0, cancel_token=cancel_token)
            if not res.ok:
                self._remove_remote_best_effort(remote)
                self._failed_until = time.monotonic() + self._transient_cooldown_sec
                return None
            self._remote_path = remote
            return remote
        except BaseException as exc:
            self._remove_remote_best_effort(remote)
            if isinstance(exc, (TaskCancelledError, SystemExit, KeyboardInterrupt)):
                raise
            self._failed_until = time.monotonic() + self._transient_cooldown_sec
            return None

    def ensure_ready(self, *, cancel_token: CancelLike | None = None) -> str | None:
        with self._op_lock:
            return self._ensure_ready_locked(cancel_token=cancel_token)

    def _start_daemon_locked(
        self,
        remote: str,
        *,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> tuple[bool, str]:
        nonce = secrets.token_hex(8)
        ready_mk = f"TSPI_READY_{nonce}".encode("ascii")
        cmd = (
            f"[ -r {remote} ] || {{ echo TSPI_FASTUI_MISSING >&2; exit 42; }}; "
            f"(CLASSPATH=/system/framework/uiautomator.jar:{remote} "
            f"exec app_process /system/bin TspiFastUi --daemon {nonce} /proc/self/fd/1) | exec cat"
        )
        try:
            stream = self._transport.open_shell_v2_stream(
                self._serial,
                cmd,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
        except AdbTransportError as exc:
            adb_err = str(exc.details.get("adb_error") or "").lower()
            if any(tok in adb_err for tok in ("unknown", "unsupported", "invalid", "shell,v2")):
                self._daemon_unsupported = True
                return False, "__UNSUPPORTED__"
            raise

        try:
            mk, body, mk_line, stderr = stream.read_until_any_marker(
                (ready_mk,),
                timeout_sec=min(max(0.05, float(timeout_sec)), 10.0),
                cancel_token=cancel_token,
            )
        except BaseException:
            try:
                stream.close_stdin(timeout_sec=0.2)
            finally:
                stream.close()
            self._kill_daemon_best_effort(pid=None, nonce=nonce)
            raise

        if mk is None:
            exit_code = stream.exit_code
            try:
                if exit_code is None:
                    stream.close_stdin(timeout_sec=0.2)
            finally:
                stream.close()
            if exit_code is None:
                self._kill_daemon_best_effort(pid=None, nonce=nonce)
            if exit_code == 42 or "TSPI_FASTUI_MISSING" in stderr:
                return False, "TSPI_FASTUI_MISSING"
            body_txt = body.decode("utf-8", errors="replace").strip()
            combined = f"{body_txt}\n{stderr.strip()}".strip() if body_txt and stderr.strip() else (body_txt or stderr.strip())
            return False, combined

        parts = mk_line.decode("ascii", errors="ignore").split()
        pid = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        is_v2 = len(parts) >= 3 and parts[2] == "v2"
        self._daemon = stream
        self._daemon_nonce = nonce
        self._daemon_pid = pid
        self._daemon_v2 = is_v2
        return True, ""

    def _ensure_daemon_running_locked(
        self,
        *,
        deadline: float,
        cancel_token: CancelLike | None,
    ) -> tuple[bool, bool, str]:
        """Ensure burst daemon is running. Returns `(ok, fresh_start, err_or_tag)`."""
        if self._daemon is not None and not self._daemon.closed and not self._daemon.eof:
            return True, False, ""
        self._stop_daemon_locked(graceful=False)
        for repush_idx in range(2):
            remote = self._ensure_ready_locked(cancel_token=cancel_token)
            if remote is None:
                raise AdbTransportError(
                    "fastui DEX is unavailable for this session",
                    details={"stage": "fastui_unavailable"},
                )
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise AdbTransportError("TspiFastUi daemon start timed out")
            ok, err_txt = self._start_daemon_locked(remote, timeout_sec=rem, cancel_token=cancel_token)
            if ok:
                return True, True, ""
            if err_txt == "__UNSUPPORTED__":
                return False, False, "__UNSUPPORTED__"
            if err_txt == "TSPI_FASTUI_MISSING":
                self._remote_path = None
                self._remove_remote_best_effort(remote)
                if repush_idx == 0:
                    continue
                self._mark_failed_locked()
                raise AdbTransportError(
                    "fastui DEX is unavailable after re-push",
                    details={"stage": "fastui_unavailable"},
                )
            return False, True, err_txt
        return False, True, "fastui_unavailable"

    def _v2_request_locked(
        self,
        req_line: bytes,
        marker_prefixes: tuple[str, ...],
        *,
        timeout_sec: float,
        cancel_token: CancelLike | None,
        auto_start: bool = True,
        idempotent: bool = True,
    ) -> tuple[str | None, bytes, str, str] | None:
        """Send one v2 command to the burst daemon. Returns `(matched_prefix, body, mk_line, stderr)` or `None` if v2 unavailable."""
        if not self._want_daemon():
            return None
        deadline = time.monotonic() + max(0.05, float(timeout_sec))
        restarted = False

        for _ in range(2):
            if not self.daemon_active:
                if not auto_start:
                    return None
                ok, fresh_start, err_txt = self._ensure_daemon_running_locked(deadline=deadline, cancel_token=cancel_token)
                if not ok:
                    if err_txt != "__UNSUPPORTED__":
                        is_fatal = any(tok in err_txt for tok in _V2_FATAL_LINKAGE_TOKENS)
                        self._mark_failed_locked(permanent=is_fatal)
                    return None
            else:
                fresh_start = False

            if not self._daemon_v2:
                self._schedule_idle_timer_locked()
                return None

            stream = self._daemon
            assert stream is not None
            nonce = self._daemon_nonce
            markers = tuple(f"{p}{nonce}".encode("ascii") for p in marker_prefixes)
            err_mk = f"TSPI_ERR_{nonce}".encode("ascii")
            all_markers = markers + (err_mk,)
            stream.take_stderr()

            written = False
            try:
                rem_w = deadline - time.monotonic()
                if rem_w <= 0.0:
                    raise AdbTransportError(f"TspiCtrl request timed out after {timeout_sec}s")
                stream.write_stdin(req_line, timeout_sec=min(rem_w, 5.0), cancel_token=cancel_token)
                written = True
                rem_r = deadline - time.monotonic()
                if rem_r <= 0.0:
                    raise AdbTransportError(f"TspiCtrl request timed out after {timeout_sec}s")
                mk, body, mk_line, stderr = stream.read_until_any_marker(
                    all_markers,
                    timeout_sec=rem_r,
                    cancel_token=cancel_token,
                )
            except TaskCancelledError:
                self._stop_daemon_locked(graceful=False)
                raise
            except AdbTransportError as exc:
                self._stop_daemon_locked(graceful=False)
                if written and not idempotent:
                    raise AdbTransportError(
                        f"Ambiguous TspiCtrl mutation outcome after command dispatch: {exc}",
                        details={"stage": "tspi_ctrl_ambiguous_mutation"},
                    ) from exc
                low_err = str(exc).lower()
                if (
                    idempotent
                    and not fresh_start
                    and not restarted
                    and "timed out" not in low_err
                    and "max_bytes" not in low_err
                ):
                    restarted = True
                    continue
                raise
            except BaseException:
                self._stop_daemon_locked(graceful=False)
                raise

            if mk is None:
                self._stop_daemon_locked(graceful=False)
                if not idempotent:
                    raise AdbTransportError(
                        "TspiCtrl stream reached EOF after mutating command was sent; outcome is ambiguous",
                        details={"stage": "tspi_ctrl_ambiguous_mutation"},
                    )
                if not fresh_start and not restarted:
                    restarted = True
                    continue
                return None

            if mk == err_mk:
                try:
                    stream.wait_exit(timeout_sec=0.3)
                finally:
                    self._stop_daemon_locked(graceful=False)
                if not idempotent:
                    raise AdbTransportError(
                        "TspiCtrl reported an internal error after mutating command was sent; outcome is ambiguous",
                        details={"stage": "tspi_ctrl_ambiguous_mutation"},
                    )
                return None

            self._schedule_idle_timer_locked()
            matched_prefix = next((p for p, m in zip(marker_prefixes, markers) if m == mk), None)
            return matched_prefix, body, mk_line.decode("utf-8", errors="replace").strip(), stderr

        return None

    # ------------------------------------------------------------------
    # Unified TspiCtrl v2 high-speed primitives (all fail-safe to None/False)
    # ------------------------------------------------------------------

    def inject_tap(
        self,
        x: int,
        y: int,
        *,
        duration_ms: int = 0,
        timeout_sec: float = 5.0,
        auto_start: bool = True,
        cancel_token: CancelLike | None = None,
    ) -> bool:
        """Inject touch tap or long-press via in-process `UiAutomation.injectInputEvent` (<25 ms)."""
        if cancel_token is not None:
            cancel_token.check()
        dur = max(0, int(duration_ms))
        req = f"TAP {int(x)} {int(y)} {dur}\n".encode("ascii")
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_OK_",),
                timeout_sec=max(timeout_sec, dur / 1000.0 + 3.0),
                cancel_token=cancel_token,
                auto_start=auto_start,
                idempotent=False,
            )
            if res is None:
                return False
            prefix, _body, mk_line, _stderr = res
            if prefix != "TSPI_OK_":
                return False
            parts = mk_line.split()
            return len(parts) >= 2 and parts[1] == "1"

    def inject_swipe(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        duration_ms: int = 280,
        steps: int | None = None,
        hold_ms: int = 0,
        timeout_sec: float = 8.0,
        auto_start: bool = True,
        cancel_token: CancelLike | None = None,
    ) -> bool:
        """Inject smooth interpolated swipe or drag-and-drop via `UiAutomation.injectInputEvent`."""
        if cancel_token is not None:
            cancel_token.check()
        dur = max(1, int(duration_ms))
        hold = max(0, int(hold_ms))
        eff_steps = max(4, min(40, dur // 14)) if steps is None else max(1, min(60, int(steps)))
        req = f"SWIPE {int(x1)} {int(y1)} {int(x2)} {int(y2)} {dur} {eff_steps} {hold}\n".encode("ascii")
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_OK_",),
                timeout_sec=max(timeout_sec, (dur + hold) / 1000.0 + 3.0),
                cancel_token=cancel_token,
                auto_start=auto_start,
                idempotent=False,
            )
            if res is None:
                return False
            prefix, _body, mk_line, _stderr = res
            if prefix != "TSPI_OK_":
                return False
            parts = mk_line.split()
            return len(parts) >= 2 and parts[1] == "1"

    def inject_key(
        self,
        keycode: int,
        *,
        meta_state: int = 0,
        long_press_ms: int = 0,
        timeout_sec: float = 5.0,
        auto_start: bool = True,
        cancel_token: CancelLike | None = None,
    ) -> bool:
        """Inject KeyEvent via in-process `UiAutomation.injectInputEvent` (<25 ms)."""
        if cancel_token is not None:
            cancel_token.check()
        lp = max(0, int(long_press_ms))
        req = f"KEY {int(keycode)} {int(meta_state)} {lp}\n".encode("ascii")
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_OK_",),
                timeout_sec=max(timeout_sec, lp / 1000.0 + 3.0),
                cancel_token=cancel_token,
                auto_start=auto_start,
                idempotent=False,
            )
            if res is None:
                return False
            prefix, _body, mk_line, _stderr = res
            if prefix != "TSPI_OK_":
                return False
            parts = mk_line.split()
            return len(parts) >= 2 and parts[1] == "1"

    def take_screenshot(
        self,
        *,
        max_width: int = 540,
        jpeg_quality: int = 75,
        timeout_sec: float = 6.0,
        cancel_token: CancelLike | None = None,
    ) -> tuple[bytes, int, int, int, int] | None:
        """Capture JPEG via in-process `UiAutomation.takeScreenshot()` + Skia scale (~75 ms warm).

        Returns `(jpeg_bytes, orig_w, orig_h, out_w, out_h)`, or `None` on `FLAG_SECURE`/unavailable.
        """
        if cancel_token is not None:
            cancel_token.check()
        mw = max(0, int(max_width))
        q = max(10, min(95, int(jpeg_quality)))
        req = f"SHOT {mw} {q}\n".encode("ascii")
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_END_", "TSPI_NULL_"),
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
            if res is None:
                return None
            prefix, body, _mk_line, _stderr = res
            if prefix != "TSPI_END_":
                return None
            lines = [ln.strip() for ln in body.decode("ascii", errors="ignore").splitlines() if ln.strip()]
            if len(lines) < 2 or not lines[0].startswith("TSPI_SHOT_"):
                return None
            hdr = lines[0].split()
            if len(hdr) < 6:
                return None
            try:
                orig_w, orig_h, out_w, out_h, expected_len = (
                    int(hdr[1]),
                    int(hdr[2]),
                    int(hdr[3]),
                    int(hdr[4]),
                    int(hdr[5]),
                )
                raw = base64.b64decode("".join(lines[1:]))
            except Exception:
                return None
            if len(raw) != expected_len or not raw.startswith(b"\xff\xd8"):
                return None
            return raw, orig_w, orig_h, out_w, out_h

    def set_text(
        self,
        text: str,
        *,
        timeout_sec: float = 4.0,
        auto_start: bool = True,
        cancel_token: CancelLike | None = None,
    ) -> tuple[bool, str] | None:
        """Set focused EditText directly via `ACTION_SET_TEXT` + live readback (~25 ms, zero clipboard)."""
        if cancel_token is not None:
            cancel_token.check()
        if not text:
            return None
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        req = f"SET_TEXT {b64}\n".encode("ascii")
        with self._op_lock:
            self._last_set_text_no_focus = False
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_TEXT_", "TSPI_NULL_"),
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
                auto_start=auto_start,
                idempotent=False,
            )
            if res is None:
                return None
            prefix, _body, mk_line, _stderr = res
            if prefix != "TSPI_TEXT_":
                self._last_set_text_no_focus = prefix == "TSPI_NULL_"
                return None
            parts = mk_line.split(" ", 2)
            ok = len(parts) >= 2 and parts[1] == "1"
            readback = ""
            if len(parts) >= 3 and parts[2]:
                try:
                    readback = base64.b64decode(parts[2]).decode("utf-8", errors="replace")
                except Exception:
                    readback = ""
            return ok, readback

    def drain_events(
        self,
        *,
        timeout_sec: float = 2.0,
        cancel_token: CancelLike | None = None,
    ) -> tuple[int, int, list[dict[str, Any]]] | None:
        """Drain recent Toast/Snackbar notifications (<=5 s) and structural quiet age (~3 ms)."""
        if cancel_token is not None:
            cancel_token.check()
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                b"EVENTS\n",
                ("TSPI_END_",),
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
                auto_start=False,
            )
            if res is None:
                return None
            prefix, body, _mk_line, _stderr = res
            if prefix != "TSPI_END_":
                return None
            lines = [ln for ln in body.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            if not lines or not lines[0].startswith("TSPI_EVTS_"):
                return None
            hdr = lines[0].split()
            quiet_ms = int(hdr[1]) if len(hdr) >= 2 and hdr[1].lstrip("-").isdigit() else 0
            seq = int(hdr[2]) if len(hdr) >= 3 and hdr[2].lstrip("-").isdigit() else 0
            toasts: list[dict[str, Any]] = []
            for ln in lines[1:]:
                parts = ln.split("\t", 2)
                if len(parts) == 3 and parts[2].strip():
                    age = int(parts[0]) if parts[0].lstrip("-").isdigit() else 0
                    toasts.append({"age_ms": age, "package": parts[1].strip(), "text": parts[2].strip()[:180]})
            toasts.sort(key=lambda t: t["age_ms"], reverse=True)
            return quiet_ms, seq, toasts

    def wait_quiet(
        self,
        *,
        quiet_ms: int = 120,
        timeout_ms: int = 500,
        cancel_token: CancelLike | None = None,
    ) -> bool:
        """Wait in-JVM until UI stops emitting structural events for `quiet_ms` (zero ADB polling)."""
        if cancel_token is not None:
            cancel_token.check()
        qm = max(20, min(2000, int(quiet_ms)))
        tm = max(qm, min(5000, int(timeout_ms)))
        req = f"WAIT_QUIET {qm} {tm}\n".encode("ascii")
        with self._op_lock:
            self._cancel_idle_timer_locked()
            res = self._v2_request_locked(
                req,
                ("TSPI_OK_",),
                timeout_sec=tm / 1000.0 + 2.0,
                cancel_token=cancel_token,
                auto_start=False,
            )
            if res is None:
                return False
            prefix, _body, mk_line, _stderr = res
            if prefix != "TSPI_OK_":
                return False
            parts = mk_line.split()
            return len(parts) >= 2 and parts[1] == "1"

    # ------------------------------------------------------------------
    # UI XML dump (active-window + multi-window Z-order)
    # ------------------------------------------------------------------

    def _dump_xml_daemon_locked(
        self,
        *,
        compressed: bool,
        all_windows: bool,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> str | None:
        """Execute a dump over the burst daemon. Returns `None` only when falling back to one-shot."""
        restarted = False
        deadline = time.monotonic() + max(0.05, float(timeout_sec))

        for _ in range(3):
            ok, fresh_start, err_txt = self._ensure_daemon_running_locked(deadline=deadline, cancel_token=cancel_token)
            if not ok:
                if err_txt == "__UNSUPPORTED__":
                    return None
                return err_txt

            stream = self._daemon
            assert stream is not None
            nonce = self._daemon_nonce
            use_mw = bool(all_windows and self._daemon_v2)
            if use_mw:
                req_cmd = b"DUMP_W_C\n" if compressed else b"DUMP_W_U\n"
            else:
                req_cmd = b"DUMP_C\n" if compressed else b"DUMP_U\n"

            end_mk = f"TSPI_END_{nonce}".encode("ascii")
            null_mk = f"TSPI_NULL_{nonce}".encode("ascii")
            err_mk = f"TSPI_ERR_{nonce}".encode("ascii")
            stream.take_stderr()

            try:
                rem_write = deadline - time.monotonic()
                if rem_write <= 0.0:
                    raise AdbTransportError(f"TspiFastUi daemon timed out after {timeout_sec}s")
                stream.write_stdin(req_cmd, timeout_sec=min(rem_write, 5.0), cancel_token=cancel_token)
                rem_read = deadline - time.monotonic()
                if rem_read <= 0.0:
                    raise AdbTransportError(f"TspiFastUi daemon timed out after {timeout_sec}s")
                mk, body, _, stderr = stream.read_until_any_marker(
                    (end_mk, null_mk, err_mk),
                    timeout_sec=rem_read,
                    cancel_token=cancel_token,
                )
            except TaskCancelledError:
                self._stop_daemon_locked(graceful=False)
                raise
            except AdbTransportError as exc:
                self._stop_daemon_locked(graceful=False)
                low_err = str(exc).lower()
                if not fresh_start and not restarted and "timed out" not in low_err and "max_bytes" not in low_err:
                    restarted = True
                    continue
                raise
            except BaseException:
                self._stop_daemon_locked(graceful=False)
                raise

            if mk is None:
                body_txt = body.decode("utf-8", errors="replace").strip()
                err_out = f"{body_txt}\n{stderr.strip()}".strip() if body_txt and stderr.strip() else (body_txt or stderr.strip())
                self._stop_daemon_locked(graceful=False)
                low_out = err_out.lower()
                is_signal_death = not body_txt and (
                    not err_out
                    or (
                        ("killed" in low_out or "terminated" in low_out)
                        and "exception" not in low_out
                        and "error" not in low_out
                    )
                )
                if not fresh_start and not restarted and is_signal_death:
                    restarted = True
                    continue
                return err_out

            if mk == null_mk:
                self._last_dump_mode = "daemon"
                self._schedule_idle_timer_locked()
                return "ERROR: null root node returned by TspiFastUi."

            if mk == err_mk:
                late_stderr = ""
                try:
                    stream.wait_exit(timeout_sec=0.4)
                    late_stderr = stream.take_stderr()
                finally:
                    self._stop_daemon_locked(graceful=False)
                full_stderr = f"{stderr}{late_stderr}".strip()
                body_txt = body.decode("utf-8", errors="replace").strip()
                return full_stderr or body_txt or "ERROR: TspiFastUi daemon request failed."

            self._last_dump_mode = "daemon"
            self._schedule_idle_timer_locked()
            xml_text = body.decode("utf-8", errors="replace")
            if ("<hierarchy" in xml_text and "</hierarchy>" in xml_text) or (
                "<displays" in xml_text and "</displays>" in xml_text
            ):
                return xml_text
            return f"{xml_text}\n{stderr}".strip() if stderr else xml_text.strip()

        raise AdbTransportError(
            "fastui daemon failed after restart attempts",
            details={"stage": "fastui_unavailable"},
        )

    def _dump_xml_oneshot_locked(
        self,
        *,
        compressed: bool,
        all_windows: bool,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> str:
        flag = "--compressed" if compressed else "--uncompressed"
        win_flag = " --windows" if all_windows else ""
        for attempt in range(2):
            remote = self._ensure_ready_locked(cancel_token=cancel_token)
            if remote is None:
                raise AdbTransportError(
                    "fastui DEX is unavailable for this session",
                    details={"stage": "fastui_unavailable"},
                )
            cmd = (
                f"[ -r {remote} ] || {{ echo TSPI_FASTUI_MISSING >&2; exit 42; }}; "
                f"(CLASSPATH=/system/framework/uiautomator.jar:{remote} "
                f"app_process /system/bin TspiFastUi {flag}{win_flag} /proc/self/fd/1) | cat"
            )
            res = self._transport.shell(
                self._serial,
                cmd,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
            if res.exit_code == 42 or "TSPI_FASTUI_MISSING" in res.stderr:
                self._remote_path = None
                self._remove_remote_best_effort(remote)
                if attempt == 0:
                    continue
                self._mark_failed_locked()
                raise AdbTransportError(
                    "fastui DEX is unavailable after re-push",
                    details={"stage": "fastui_unavailable"},
                )
            self._last_dump_mode = "oneshot"
            if ("<hierarchy" in res.stdout and "</hierarchy>" in res.stdout) or (
                "<displays" in res.stdout and "</displays>" in res.stdout
            ):
                return res.stdout
            return res.combined
        raise AdbTransportError(
            "fastui DEX is unavailable after re-push",
            details={"stage": "fastui_unavailable"},
        )

    def dump_xml(
        self,
        *,
        compressed: bool = True,
        all_windows: bool = False,
        timeout_sec: float = 10.0,
        cancel_token: CancelLike | None = None,
    ) -> str:
        """Capture UI hierarchy XML via burst-daemon `TspiFastUi` (falling back to one-shot)."""
        if cancel_token is not None:
            cancel_token.check()
        with self._op_lock:
            self._cancel_idle_timer_locked()
            want_daemon = (
                self._use_daemon
                and not self._daemon_unsupported
                and bool(getattr(self._transport, "supports_shell_v2_stream", False))
            )
            if want_daemon:
                res = self._dump_xml_daemon_locked(
                    compressed=compressed,
                    all_windows=all_windows,
                    timeout_sec=timeout_sec,
                    cancel_token=cancel_token,
                )
                if res is not None:
                    return res
            return self._dump_xml_oneshot_locked(
                compressed=compressed,
                all_windows=all_windows,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )

    def _remove_remote_best_effort(self, path: str) -> None:
        stem = Path(path).stem
        try:
            self._transport.shell(
                self._serial,
                f"rm -f {path} /data/local/tmp/oat/*/{stem}.* 2>/dev/null || true",
                timeout_sec=4.0,
            )
        except Exception:
            pass

    def _cleanup_locked(self) -> bool:
        path = self._remote_path
        self._remote_path = None
        try:
            self._stop_daemon_locked(graceful=True)
        finally:
            if path:
                self._remove_remote_best_effort(path)
        return bool(path)

    def cleanup(self) -> bool:
        """Stop any burst daemon and delete transient on-phone `TspiFastUi` DEX unconditionally."""
        with self._op_lock:
            return self._cleanup_locked()
