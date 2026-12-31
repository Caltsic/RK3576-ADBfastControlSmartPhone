"""High-level `PhoneController` facade tying transport, perception, input, guardrails, and lifecycle."""

from __future__ import annotations

import atexit
import hashlib
import json
import math
import os
import shlex
import signal
import threading
import time
import weakref
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Sequence

try:
    import grp
except ImportError:  # Windows local test environment
    grp = None  # type: ignore[assignment]

from .config import (
    DEFAULT_FASTUI_DAEMON_ACTIVE_IDLE_SEC,
    DEFAULT_FASTUI_DAEMON_POST_TASK_IDLE_SEC,
    PhoneConfig,
    ScreenshotConfig,
    UiBudgetConfig,
    get_runtime_dir,
)
from .discovery import (
    DeviceInfo,
    DeviceLock,
    PhoneCapabilities,
    list_devices,
    probe_capabilities,
    select_device,
)
from .exceptions import (
    AdbTransportError,
    ElementNotFoundError,
    GuardBlockedError,
    StaleElementError,
    TaskCancelledError,
)
from .fastpath import DEFAULT_APP_ALIASES
from .fastui_dex import FastUiSession, ensure_local_fastui_dex
from .guard import (
    SAFE_ESCAPE_KEYS,
    SUBMIT_KEYS,
    ActionGuard,
    HumanConfirmCallback,
    matches_sensitive_res_id,
)
from .input_engine import (
    _require_int,
    check_touch_injection,
    clear_clipboard as _clear_clipboard,
    compute_direction_swipe,
    double_tap as _double_tap,
    drag_and_drop as _drag_and_drop,
    get_clipboard_text as _get_clipboard_text,
    input_text as _input_text,
    key_combo as _key_combo,
    keyevent as _keyevent,
    probe_clipboard_write,
    resolve_keycode,
    set_clipboard_text as _set_clipboard_text,
    swipe as _swipe,
    tap as _tap,
)
from .screenshot import (
    FastcapSession,
    ScreenshotResult,
    capture_pil_image,
    capture_roi_screenshot,
    capture_screenshot,
    ensure_local_fastcap_binary,
    finalize_screenshot,
)
from .state import ScreenState, query_screen_state
from .system_ops import (
    ImeState,
    SystemInfo,
    build_safe_deeplink,
    control_statusbar as _control_statusbar,
    is_am_start_failed,
    list_app_functions as _list_app_functions,
    list_safe_deeplinks,
    normalize_statusbar_panel,
    open_deeplink as _open_deeplink,
    open_global_search as _open_global_search,
    open_setting as _open_setting,
    open_url as _open_url,
    query_ime_state,
    query_system_info,
    resolve_setting_action,
    validate_package_name,
    validate_url_uri,
)
from .tasks import CancellationToken, cancellable_sleep
from .transport import AdbTransport, CancelLike
from .ui_tree import (
    COMMIT_UI_KEYWORDS,
    CRITICAL_MODAL_KEYWORDS,
    GENERIC_CONFIRM_KEYWORDS,
    UiElement,
    UiSnapshot,
    compute_ui_diff,
    dump_ui_tree,
)

_PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS: tuple[str, ...] = (
    CRITICAL_MODAL_KEYWORDS
    + COMMIT_UI_KEYWORDS
    + ("发送", "提交", "删除", "send", "submit", "delete")
)
_VALID_OBSERVE_AFTER: frozenset[str] = frozenset({"none", "diff", "full"})
_LIVE_CONTROLLERS: weakref.WeakSet["PhoneController"] = weakref.WeakSet()
_SIGTERM_HOOK_LOCK = threading.Lock()
_SIGTERM_HOOK_INSTALLED = False


def _on_default_sigterm(signum: int, _frame: Any) -> None:
    """Clean up on-phone transient binaries/DEX on bare SDK SIGTERM when caller has no custom handler (L2)."""
    for ctrl in list(_LIVE_CONTROLLERS):
        try:
            ctrl.close()
        except Exception:
            pass
    try:
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
    except Exception:
        raise SystemExit(128 + signum)


def _install_default_sigterm_hook() -> None:
    global _SIGTERM_HOOK_INSTALLED
    if _SIGTERM_HOOK_INSTALLED:
        return
    sigterm = getattr(signal, "SIGTERM", None)
    if sigterm is None or threading.current_thread() is not threading.main_thread():
        return
    with _SIGTERM_HOOK_LOCK:
        if _SIGTERM_HOOK_INSTALLED:
            return
        try:
            if signal.getsignal(sigterm) == signal.SIG_DFL:
                signal.signal(sigterm, _on_default_sigterm)
                _SIGTERM_HOOK_INSTALLED = True
        except (OSError, ValueError):
            pass


def _prune_runtime_auto_temps(
    runtime_dir: str | None,
    *,
    max_keep: int = 12,
    max_age_sec: float = 3600.0,
) -> None:
    """Bound auto-generated `screen_*.jpg|png` files in RAM-backed runtime_dir across runs (M5)."""
    try:
        rdir = get_runtime_dir(runtime_dir)
        entries: list[tuple[float, Path]] = []
        now = time.time()
        for pat in ("screen_*.jpg", "screen_*.png"):
            for p in rdir.glob(pat):
                try:
                    st = p.stat()
                    entries.append((st.st_mtime, p))
                except OSError:
                    pass
        if not entries:
            return
        entries.sort(key=lambda pair: pair[0], reverse=True)
        for idx, (mtime, p) in enumerate(entries):
            if idx >= max_keep or (now - mtime) > max_age_sec:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
    except Exception:
        pass


@dataclass(frozen=True)
class ObservationResult:
    """Combined low-context perception snapshot returned by `PhoneController.observe()`."""

    state: ScreenState
    ui: UiSnapshot | None
    screenshot: ScreenshotResult | None
    elapsed_ms: float

    def to_compact_dict(
        self,
        *,
        max_ui_chars: int = 4500,
        include_base64: bool = False,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "state": self.state.as_dict(),
            "elapsed_ms": self.elapsed_ms,
        }
        if self.ui is not None:
            out["ui"] = self.ui.to_compact_dict(max_chars=max_ui_chars)
        if self.screenshot is not None:
            out["screenshot"] = self.screenshot.as_dict(include_base64=include_base64)
        return out


class PhoneController:
    """High-speed, zero-residue, guardrailed ADB controller for a physical Android phone.

    Use as a context manager (`with PhoneController() as phone:`) or call `open()` / `close()`.
    Closing unconditionally removes any transient `/data/local/tmp/tspi_fastcap_*` binary on the
    phone and releases the cross-process per-device `flock`.
    """

    def __init__(
        self,
        config: PhoneConfig | None = None,
        *,
        transport: AdbTransport | None = None,
        guard: ActionGuard | None = None,
        confirm_callback: HumanConfirmCallback | None = None,
    ) -> None:
        self.config = (config or PhoneConfig()).validated()
        self.transport = transport or AdbTransport(
            host=self.config.adb_host,
            port=self.config.adb_port,
            adb_path=self.config.adb_path,
            default_timeout_sec=self.config.command_timeout_sec,
        )
        self.guard = guard or ActionGuard(self.config.guard, confirm_callback=confirm_callback)
        if confirm_callback is not None and guard is not None:
            self.guard.set_confirm_callback(confirm_callback)

        self._mu = threading.RLock()
        self._device: DeviceInfo | None = None
        self._caps: PhoneCapabilities | None = None
        self._lock: DeviceLock | None = None
        self._fastcap: FastcapSession | None = None
        self._fastui: FastUiSession | None = None
        self._ui_cache: UiSnapshot | None = None
        self._ui_cache_request_mode: str | None = None
        self._ui_epoch: int = 0
        self._auto_temp_files: list[Path] = []
        self._is_open = False
        self._closed_by_close = False
        self._atexit_registered = False

    @property
    def ui_epoch(self) -> int:
        with self._mu:
            return self._ui_epoch

    def set_active_task_ttl(self, active: bool, *, max_idle_sec: float | None = None) -> None:
        """Adjust `fastui` burst-daemon TTL for active multi-step tasks vs quick post-task release (V6/R2B-M3)."""
        with self._mu:
            if self._fastui is not None:
                if active:
                    ttl = max(float(self.config.ui.fastui_daemon_idle_sec), DEFAULT_FASTUI_DAEMON_ACTIVE_IDLE_SEC)
                    if max_idle_sec is not None:
                        ttl = min(ttl, max(1.0, float(max_idle_sec)))
                else:
                    ttl = DEFAULT_FASTUI_DAEMON_POST_TASK_IDLE_SEC
                self._fastui.set_daemon_idle_sec(ttl)

    @property
    def is_open(self) -> bool:
        with self._mu:
            return self._is_open

    @property
    def serial(self) -> str:
        with self._mu:
            if self._device is None:
                if self._closed_by_close:
                    raise TaskCancelledError(
                        "PhoneController session has been closed",
                        details={"reason": "controller_closed"},
                    )
                self.open()
            assert self._device is not None
            return self._device.serial

    @property
    def device(self) -> DeviceInfo:
        with self._mu:
            if self._device is None:
                if self._closed_by_close:
                    raise TaskCancelledError(
                        "PhoneController session has been closed",
                        details={"reason": "controller_closed"},
                    )
                self.open()
            assert self._device is not None
            return self._device

    def open(self, *, cancel_token: CancelLike | None = None) -> "PhoneController":
        """Discover/validate the physical phone, acquire per-device lock, and open session."""
        with self._mu:
            if self._is_open:
                return self
            dev = select_device(self.transport, preferred_serial=self.config.resolved_serial())
            lock = DeviceLock(
                dev.serial,
                runtime_dir=self.config.runtime_dir,
                timeout_sec=self.config.lock_timeout_sec,
            )
            lock.acquire(cancel_token=cancel_token)
            self._device = dev
            self._lock = lock
            self._fastcap = FastcapSession(
                self.transport,
                dev.serial,
                cache_dir=self.config.cache_dir,
            )
            self._fastui = FastUiSession(
                self.transport,
                dev.serial,
                cache_dir=self.config.cache_dir,
                use_daemon=self.config.ui.fastui_daemon,
                daemon_idle_sec=self.config.ui.fastui_daemon_idle_sec,
            )
            self._caps = None
            self._ui_cache = None
            self._ui_cache_request_mode = None
            self._is_open = True
            self._closed_by_close = False
            _LIVE_CONTROLLERS.add(self)
            _install_default_sigterm_hook()
            if not self._atexit_registered:
                atexit.register(self._atexit_cleanup)
                self._atexit_registered = True
            return self

    def _atexit_cleanup(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def close(self, *, remove_auto_temps: bool = False) -> None:
        """Clean up on-phone transient binaries, release device lock, and reset caches."""
        with self._mu:
            fastcap = self._fastcap
            fastui = self._fastui
            lock = self._lock
            self._fastcap = None
            self._fastui = None
            self._lock = None
            self._device = None
            self._caps = None
            self._is_open = False
            self._closed_by_close = True
            self._ui_cache = None
            self._ui_cache_request_mode = None
            temps = list(self._auto_temp_files) if remove_auto_temps else []
            if remove_auto_temps:
                self._auto_temp_files.clear()

        if fastcap is not None:
            fastcap.cleanup()
        if fastui is not None:
            fastui.cleanup()
        if lock is not None:
            lock.release()
        _LIVE_CONTROLLERS.discard(self)
        for p in temps:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        _prune_runtime_auto_temps(self.config.runtime_dir)

    def __enter__(self) -> "PhoneController":
        return self.open()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def invalidate_ui_cache(self) -> None:
        with self._mu:
            self._ui_epoch += 1
            self._ui_cache = None
            self._ui_cache_request_mode = None

    def _store_ui_cache_locked(self, snap: UiSnapshot, request_mode: str) -> UiSnapshot:
        self._ui_epoch += 1
        stamped = replace(snap, ui_epoch=self._ui_epoch)
        self._ui_cache = stamped
        self._ui_cache_request_mode = request_mode
        return stamped

    def _track_auto_temp(self, path: str, *, max_keep: int = 8) -> None:
        p = Path(path)
        self._auto_temp_files.append(p)
        while len(self._auto_temp_files) > max_keep:
            old = self._auto_temp_files.pop(0)
            try:
                old.unlink(missing_ok=True)
            except OSError:
                pass
        _prune_runtime_auto_temps(self.config.runtime_dir, max_keep=max(max_keep, 12))

    def capabilities(self, *, force_refresh: bool = False, cancel_token: CancelLike | None = None) -> PhoneCapabilities:
        if cancel_token is not None:
            cancel_token.check()
        with self._mu:
            serial = self.serial
            if self._caps is None or force_refresh:
                self._caps = probe_capabilities(self.transport, serial, cancel_token=cancel_token)
            return self._caps

    def state(self, *, cancel_token: CancelLike | None = None) -> ScreenState:
        if cancel_token is not None:
            cancel_token.check()
        with self._mu:
            return query_screen_state(self.transport, self.serial, cancel_token=cancel_token)

    def screenshot(
        self,
        output_path: str | None = None,
        *,
        max_width: int | None = None,
        image_format: str | None = None,
        jpeg_quality: int | None = None,
        include_base64: bool = False,
        max_inline_bytes: int | None = None,
        use_fastcap: bool | None = None,
        cancel_token: CancelLike | None = None,
    ) -> ScreenshotResult:
        with self._mu:
            serial = self.serial
            caps = self.capabilities(cancel_token=cancel_token)
            base = self.config.screenshot
            cfg = ScreenshotConfig(
                max_width=base.max_width if max_width is None else int(max_width),
                image_format=(base.image_format if image_format is None else image_format),  # type: ignore[arg-type]
                jpeg_quality=base.jpeg_quality if jpeg_quality is None else int(jpeg_quality),
                max_inline_bytes=base.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
                use_fastcap=base.use_fastcap if use_fastcap is None else bool(use_fastcap),
                prefer_raw_fallback=base.prefer_raw_fallback,
            ).validated()
            res = capture_screenshot(
                self.transport,
                serial,
                output_path=output_path,
                config=cfg,
                capabilities=caps,
                fastcap_session=self._fastcap,
                include_base64=include_base64,
                runtime_dir=self.config.runtime_dir,
                cancel_token=cancel_token,
            )
            if not output_path:
                self._track_auto_temp(res.path)
            return res

    def _cached_ui_if_valid(self, mode: str, *, force_refresh: bool) -> UiSnapshot | None:
        if force_refresh or self._ui_cache is None:
            return None
        base = self.config.ui
        c = self._ui_cache
        cache_mode_ok = (
            (mode == "auto" and (c.mode == "full" or self._ui_cache_request_mode == "auto"))
            or (mode != "auto" and c.mode == mode)
        )
        if not cache_mode_ok or (time.monotonic() - c.timestamp) > base.cache_ttl_sec:
            return None
        degraded_from = None if mode == "fast" else c.degraded_from
        degraded_reason = None if mode == "fast" else c.degraded_reason
        return replace(
            c,
            elapsed_ms=0.0,
            cached=True,
            degraded_from=degraded_from,
            degraded_reason=degraded_reason,
        )

    def _dump_ui_unlocked(
        self,
        serial: str,
        *,
        mode: str,
        budget: UiBudgetConfig,
        fastui: FastUiSession | None,
        cancel_token: CancelLike | None,
    ) -> UiSnapshot:
        """Execute UI tree capture without holding `self._mu` (safe for parallel `observe()` workers)."""
        eff_mode = "full" if mode == "auto" else mode
        try:
            return dump_ui_tree(
                self.transport,
                serial,
                mode=eff_mode,
                budget=budget,
                fastui=(fastui if budget.use_fastui else None),
                cancel_token=cancel_token,
            )
        except AdbTransportError as exc:
            if cancel_token is not None:
                cancel_token.check()
            if mode != "auto" or exc.details.get("stage") != "uiautomator_dump":
                raise
            reason = str(exc.details.get("reason") or "uiautomator_dump_failed")
            fast_snap = dump_ui_tree(self.transport, serial, mode="fast", budget=budget, cancel_token=cancel_token)
            return replace(
                fast_snap,
                cached=False,
                degraded_from="full",
                degraded_reason=reason,
                text_omitted=True,
            )

    def ui_tree(
        self,
        *,
        mode: str = "auto",
        max_nodes: int | None = None,
        max_chars: int | None = None,
        force_refresh: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> UiSnapshot:
        with self._mu:
            serial = self.serial
            base = self.config.ui
            if mode not in ("auto", "full", "fast"):
                raise ValueError(f"ui_tree mode must be 'auto', 'full', or 'fast', got {mode!r}")

            cached = self._cached_ui_if_valid(mode, force_refresh=force_refresh)
            if cached is not None:
                return cached

            budget = replace(
                base,
                max_nodes=base.max_nodes if max_nodes is None else int(max_nodes),
                max_chars=base.max_chars if max_chars is None else int(max_chars),
            ).validated()
            snap = self._dump_ui_unlocked(
                serial,
                mode=mode,
                budget=budget,
                fastui=self._fastui,
                cancel_token=cancel_token,
            )
            return self._store_ui_cache_locked(snap, mode)

    def observe(
        self,
        *,
        include_screenshot: bool = True,
        ui_mode: str = "auto",
        output_path: str | None = None,
        max_width: int | None = None,
        include_base64: bool = False,
        max_inline_bytes: int | None = None,
        max_nodes: int | None = None,
        max_chars: int | None = None,
        force_refresh: bool = False,
        annotate_som: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> ObservationResult:
        """Unified low-context perception running `state`, `ui_tree`, and `screenshot` concurrently."""
        if ui_mode not in ("auto", "full", "fast", "none"):
            raise ValueError(f"ui_mode must be 'auto', 'full', 'fast', or 'none', got {ui_mode!r}")
        t0 = time.perf_counter()
        with self._mu:
            serial = self.serial
            caps = self.capabilities(cancel_token=cancel_token) if include_screenshot else None

            ui_budget: UiBudgetConfig | None = None
            cached_ui: UiSnapshot | None = None
            if ui_mode != "none":
                base_ui = self.config.ui
                ui_budget = replace(
                    base_ui,
                    max_nodes=base_ui.max_nodes if max_nodes is None else int(max_nodes),
                    max_chars=base_ui.max_chars if max_chars is None else int(max_chars),
                ).validated()
                cached_ui = self._cached_ui_if_valid(ui_mode, force_refresh=force_refresh)

            ss_cfg: ScreenshotConfig | None = None
            if include_screenshot:
                base_ss = self.config.screenshot
                ss_cfg = ScreenshotConfig(
                    max_width=base_ss.max_width if max_width is None else int(max_width),
                    image_format=base_ss.image_format,
                    jpeg_quality=base_ss.jpeg_quality,
                    max_inline_bytes=base_ss.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
                    use_fastcap=base_ss.use_fastcap,
                    prefer_raw_fallback=base_ss.prefer_raw_fallback,
                ).validated()

            need_ui = ui_mode != "none" and cached_ui is None
            need_shot = bool(include_screenshot)
            fastui_sess = self._fastui
            fastcap_sess = self._fastcap

            st_res: ScreenState | None = None
            ui_snap: UiSnapshot | None = cached_ui
            raw_shot: tuple[Any, bytes | None, int, int, str] | None = None
            shot_capture_sec: float = 0.0
            shot_t0 = time.perf_counter()

            if not need_ui and not need_shot:
                st_res = query_screen_state(self.transport, serial, cancel_token=cancel_token)
            else:
                # Run independent ADB socket operations concurrently while keeping workers unlocked
                # (no re-entry into `self._mu`) and aborting siblings immediately on barge-in or error.
                local_tok = CancellationToken(name="observe")
                parent_hook: int | None = None
                started: list[threading.Thread] = []
                caller_abort = False
                errors: list[BaseException] = []
                err_lock = threading.Lock()

                def _record_err(exc: BaseException) -> None:
                    with err_lock:
                        errors.append(exc)
                    local_tok.cancel("sibling_failed")

                def _state_worker() -> None:
                    nonlocal st_res
                    try:
                        st_res = query_screen_state(self.transport, serial, cancel_token=local_tok)
                    except BaseException as exc:
                        _record_err(exc)

                def _shot_worker() -> None:
                    nonlocal raw_shot, shot_capture_sec
                    assert ss_cfg is not None
                    t_cap = time.perf_counter()
                    try:
                        raw_shot = capture_pil_image(
                            self.transport,
                            serial,
                            config=ss_cfg,
                            capabilities=caps,
                            fastcap_session=fastcap_sess,
                            cancel_token=local_tok,
                        )
                    except BaseException as exc:
                        _record_err(exc)
                    finally:
                        shot_capture_sec = time.perf_counter() - t_cap

                try:
                    if cancel_token is not None:
                        cancel_token.check()
                        parent_hook = cancel_token.register_cancel_hook(
                            lambda: local_tok.cancel("parent_cancelled")
                        )
                        if cancel_token.is_cancelled:
                            local_tok.cancel("parent_cancelled")
                            cancel_token.check()

                    threads: list[threading.Thread] = [
                        threading.Thread(target=_state_worker, name="tspi-observe-state", daemon=True)
                    ]
                    if need_ui and need_shot:
                        threads.append(
                            threading.Thread(target=_shot_worker, name="tspi-observe-shot", daemon=True)
                        )

                    try:
                        for th in threads:
                            th.start()
                            started.append(th)
                    except BaseException:
                        for th in threads:
                            if th not in started and th.ident is not None:
                                started.append(th)
                        caller_abort = True
                        local_tok.cancel("observe_abort")
                        raise

                    # Run primary branch on the caller thread to avoid redundant pool overhead
                    try:
                        if need_ui:
                            assert ui_budget is not None
                            ui_snap = self._dump_ui_unlocked(
                                serial,
                                mode=ui_mode,
                                budget=ui_budget,
                                fastui=fastui_sess,
                                cancel_token=local_tok,
                            )
                        elif need_shot:
                            assert ss_cfg is not None
                            t_cap = time.perf_counter()
                            try:
                                raw_shot = capture_pil_image(
                                    self.transport,
                                    serial,
                                    config=ss_cfg,
                                    capabilities=caps,
                                    fastcap_session=fastcap_sess,
                                    cancel_token=local_tok,
                                )
                            finally:
                                shot_capture_sec = time.perf_counter() - t_cap
                    except BaseException as exc:
                        _record_err(exc)
                        if not isinstance(exc, Exception):
                            caller_abort = True
                            raise
                finally:
                    join_abort: BaseException | None = None
                    try:
                        if not caller_abort:
                            for th in started:
                                try:
                                    th.join()
                                except BaseException as exc:
                                    join_abort = exc
                                    local_tok.cancel("observe_abort")
                                    break
                        if caller_abort or join_abort is not None:
                            # Cancel and bounded-drain all workers before releasing `self._mu`
                            # so `PhoneController.close()` / `fastcap.cleanup()` can never race a live worker.
                            local_tok.cancel("observe_abort")
                            deadline = time.monotonic() + 3.0
                            for th in started:
                                while th.is_alive():
                                    rem = deadline - time.monotonic()
                                    if rem <= 0:
                                        break
                                    try:
                                        th.join(timeout=rem)
                                    except BaseException as exc:
                                        if join_abort is None and not caller_abort:
                                            join_abort = exc
                                        local_tok.cancel("observe_abort")
                    finally:
                        if cancel_token is not None and parent_hook is not None:
                            cancel_token.unregister_cancel_hook(parent_hook)
                    if join_abort is not None:
                        raise join_abort

                if cancel_token is not None:
                    cancel_token.check()
                if errors:
                    raise errors[0]

                if need_ui and ui_snap is not None:
                    ui_snap = self._store_ui_cache_locked(ui_snap, ui_mode)

            assert st_res is not None
            shot: ScreenshotResult | None = None
            if need_shot and raw_shot is not None:
                assert ss_cfg is not None
                im, raw_png_bytes, orig_w, orig_h, method = raw_shot
                if st_res.width > 0 and st_res.height > 0:
                    orig_w, orig_h = st_res.width, st_res.height
                    if im is not None and im.width != im.height and orig_w != orig_h and (im.width > im.height) != (orig_w > orig_h):
                        orig_w, orig_h = orig_h, orig_w
                som_els = ui_snap.elements if (annotate_som and ui_snap is not None) else None
                shot = finalize_screenshot(
                    im,
                    raw_png_bytes,
                    orig_w,
                    orig_h,
                    method,
                    shot_t0,
                    output_path=output_path,
                    config=ss_cfg,
                    include_base64=include_base64,
                    runtime_dir=self.config.runtime_dir,
                    som_elements=som_els,
                    capture_elapsed_sec=shot_capture_sec,
                )
                if not output_path:
                    self._track_auto_temp(shot.path)

            return ObservationResult(
                state=st_res,
                ui=ui_snap,
                screenshot=shot,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    def _resolve_target_element(
        self,
        *,
        ref: int | None = None,
        expected_epoch: int | None = None,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> UiElement:
        if ref is not None:
            snap = self._ui_cache
            if snap is None:
                raise StaleElementError(
                    f"UI element ref #{ref} is stale or has no active snapshot (call observe first).",
                    details={"ref": ref, "expected_epoch": expected_epoch, "current_epoch": self._ui_epoch},
                )
            if expected_epoch is not None and snap.ui_epoch != expected_epoch:
                raise StaleElementError(
                    f"UI snapshot epoch mismatch for ref #{ref}: expected {expected_epoch}, current {snap.ui_epoch}.",
                    details={"ref": ref, "expected_epoch": expected_epoch, "current_epoch": snap.ui_epoch},
                )
            el = snap.find_by_ref(int(ref))
            if el is None:
                raise ElementNotFoundError(
                    f"UI element ref #{ref} not found in current UI snapshot (call observe first).",
                    details={"ref": ref, "available_refs": len(snap.elements), "ui_epoch": snap.ui_epoch},
                )
            return el

        snap = self.ui_tree(mode="full", cancel_token=cancel_token)
        matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
        if not matches:
            # Force fresh dump once in case cache was stale
            snap = self.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
            matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
        if not matches:
            raise ElementNotFoundError(
                f"No UI element matched locator (text={text!r}, desc={desc!r}, res_id={res_id!r}).",
                details={"text": text, "desc": desc, "res_id": res_id},
            )
        # Prefer clickable/editable match first
        matches.sort(key=lambda e: (0 if (e.clickable or e.editable) else 1, e.area))
        return matches[0]

    def _fresh_cached_ui_for_guard(self) -> UiSnapshot | None:
        if self._ui_cache is None or self._ui_cache.text_omitted:
            return None
        max_age = float(self.guard.config.guard_ui_max_age_sec)
        if (time.monotonic() - self._ui_cache.timestamp) <= max_age:
            return self._ui_cache
        return None

    def _ensure_ui_for_guard(
        self,
        *,
        cancel_token: CancelLike | None = None,
        preserve_cache: bool = False,
    ) -> UiSnapshot | None:
        """Return a fresh `UiSnapshot` for ActionGuard, auto-refreshing on stale/missing/text-omitted cache (V1/C2).

        When `preserve_cache=True` (used for `#ref` retries waiting on human confirmation), refreshes
        a transient snapshot for guard scanning without clobbering `self._ui_cache` / `ui_epoch`.
        """
        fresh = self._fresh_cached_ui_for_guard()
        if fresh is not None:
            return fresh
        if not (self.guard.config.enabled and self.guard.config.block_sensitive_keywords and self.guard.config.refresh_ui_for_guard):
            return self._ui_cache
        if preserve_cache:
            return self._dump_ui_unlocked(
                self.serial,
                mode="auto",
                budget=self.config.ui,
                fastui=self._fastui,
                cancel_token=cancel_token,
            )
        return self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)

    def _verify_live_ref_target(
        self,
        ref: int,
        target_el: UiElement,
        guard_ui: UiSnapshot | None,
    ) -> None:
        """Prevent TOCTOU on stale `#ref` targets when a fresh live `guard_ui` was captured (C2)."""
        if guard_ui is None or guard_ui is self._ui_cache:
            return
        if guard_ui.text_omitted:
            raise StaleElementError(
                f"Cannot verify stale ref #{ref} ({target_el.label}) against text-omitted live UI; call observe again.",
                details={"ref": ref, "expected": target_el.label, "text_omitted": True},
            )
        px, py = target_el.center
        live_el = guard_ui.element_at(px, py)
        if live_el is None or (live_el.text, live_el.desc, live_el.res_id) != (
            target_el.text,
            target_el.desc,
            target_el.res_id,
        ):
            raise StaleElementError(
                f"Element at ref #{ref} ({target_el.label}) changed on live screen before action; call observe again.",
                details={
                    "ref": ref,
                    "expected": target_el.label,
                    "live": live_el.label if live_el is not None else None,
                },
            )

    @staticmethod
    def _validate_observe_after(observe_after: str, settle_sec: float) -> tuple[str, float]:
        if not isinstance(observe_after, str) or observe_after not in _VALID_OBSERVE_AFTER:
            raise ValueError(f"observe_after must be one of none|diff|full, got {observe_after!r}")
        if isinstance(settle_sec, bool) or not isinstance(settle_sec, (int, float)) or not math.isfinite(settle_sec):
            raise ValueError(f"settle_sec must be a finite number, got {settle_sec!r}")
        s = float(settle_sec)
        if not (0.0 <= s <= 5.0):
            raise ValueError(f"settle_sec must be in [0.0, 5.0], got {s}")
        return observe_after, s

    def _attach_post_observe_locked(
        self,
        out: dict[str, Any],
        *,
        observe_after: str,
        settle_sec: float,
        before_state: ScreenState,
        before_ui: UiSnapshot | None,
        cancel_token: CancelLike | None,
    ) -> dict[str, Any]:
        if observe_after == "none":
            return out
        if settle_sec > 0.0:
            cancellable_sleep(cancel_token, settle_sec)
        obs = self.observe(
            include_screenshot=False,
            ui_mode="auto",
            force_refresh=True,
            cancel_token=cancel_token,
        )
        out["state"] = obs.state.as_dict()
        if obs.ui is not None:
            out["observation"] = compute_ui_diff(
                before_ui,
                obs.ui,
                before_state=before_state,
                after_state=obs.state,
                mode=observe_after,
                max_chars=self.config.ui.max_chars,
            )
            out["ui_epoch"] = obs.ui.ui_epoch
        return out

    @staticmethod
    def _require_non_neg_int(val: Any, name: str) -> int:
        return _require_int(val, name, min_val=0)

    def _resolve_tap_target(
        self,
        *,
        action_name: str,
        x: float | None,
        y: float | None,
        ref: int | None,
        expected_epoch: int | None,
        text: str | None,
        desc: str | None,
        res_id: str | None,
        exact: bool,
        normalized: bool,
        state: ScreenState,
        cancel_token: CancelLike | None,
    ) -> tuple[int, int, str, UiElement | None, UiSnapshot | None, list[UiElement]]:
        """Resolve tap/double_tap target coordinates, guard label, matched element, snapshot, and covering stack."""
        if ref is not None or text is not None or desc is not None or res_id is not None:
            target_el = self._resolve_target_element(
                ref=ref,
                expected_epoch=expected_epoch,
                text=text,
                desc=desc,
                res_id=res_id,
                exact=exact,
                cancel_token=cancel_token,
            )
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token, preserve_cache=(ref is not None))
            if ref is not None:
                self._verify_live_ref_target(ref, target_el, guard_ui)
            px, py = target_el.center
            covering_els = guard_ui.elements_at(px, py) if guard_ui is not None else []
            return px, py, f"ref:{target_el.ref}:{target_el.label}", target_el, guard_ui, covering_els
        if x is not None and y is not None:
            px, py = self._resolve_pixel_point(x, y, normalized=normalized, state=state, cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            covering_els = guard_ui.elements_at(px, py) if guard_ui is not None else []
            target_el = covering_els[0] if covering_els else None
            return px, py, f"{px},{py}", target_el, guard_ui, covering_els
        raise ValueError(f"{action_name} requires either (x, y), ref, or text/desc/res_id locator")

    def _resolve_pixel_point(
        self,
        x: float,
        y: float,
        *,
        normalized: bool,
        state: ScreenState,
        cancel_token: CancelLike | None = None,
    ) -> tuple[int, int]:
        if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
            raise ValueError(f"Coordinates must be finite numbers (not bool), got ({x!r}, {y!r})")
        xf, yf = float(x), float(y)
        if not (math.isfinite(xf) and math.isfinite(yf)):
            raise ValueError(f"Coordinates must be finite numbers, got ({x!r}, {y!r})")
        if normalized:
            if not (0.0 <= xf <= 1.0 and 0.0 <= yf <= 1.0):
                raise ValueError(f"Normalized coordinates must be in [0, 1], got ({xf}, {yf})")
            w = state.width or self.capabilities(cancel_token=cancel_token).width or 1080
            h = state.height or self.capabilities(cancel_token=cancel_token).height or 2400
            px = min(max(0, w - 1), int(round(xf * (w - 1))))
            py = min(max(0, h - 1), int(round(yf * (h - 1))))
            return px, py
        px, py = int(round(xf)), int(round(yf))
        if px < 0 or py < 0:
            raise ValueError(f"Pixel coordinates must be non-negative, got ({px}, {py})")
        return px, py

    def tap(
        self,
        *,
        x: float | None = None,
        y: float | None = None,
        ref: int | None = None,
        expected_epoch: int | None = None,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        normalized: bool = False,
        long_press_ms: int = 0,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Tap or long-press by `#ref`, locator (`text`/`desc`/`res_id`), or `(x, y)` coordinates."""
        raw_lp = self._require_non_neg_int(long_press_ms, "long_press_ms")
        eff_lp = max(100, min(10000, raw_lp)) if raw_lp > 0 else 0
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            px, py, target_str, target_el, guard_ui, covering_els = self._resolve_tap_target(
                action_name="tap",
                x=x,
                y=y,
                ref=ref,
                expected_epoch=expected_epoch,
                text=text,
                desc=desc,
                res_id=res_id,
                exact=exact,
                normalized=normalized,
                state=st,
                cancel_token=cancel_token,
            )

            self.guard.check_or_raise(
                action_kind="long_press" if eff_lp > 0 else "tap",
                action_target=target_str,
                state=st,
                target_element=target_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            res = _tap(self.transport, serial, px, py, long_press_ms=eff_lp, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "long_press" if eff_lp > 0 else "tap",
                "x": px,
                "y": py,
                "elapsed_ms": res.elapsed_ms,
            }
            if eff_lp > 0:
                out["long_press_ms"] = eff_lp
            if target_el is not None:
                out["element"] = target_el.compact_dict()
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def double_tap(
        self,
        *,
        x: float | None = None,
        y: float | None = None,
        ref: int | None = None,
        expected_epoch: int | None = None,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        normalized: bool = False,
        interval_ms: int = 80,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Double-tap by `#ref`, UI locator, or `(x, y)` coordinates within Android DoubleTapTimeout."""
        raw_gap = self._require_non_neg_int(interval_ms, "interval_ms")
        eff_gap = max(20, min(400, raw_gap))
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            px, py, target_str, target_el, guard_ui, covering_els = self._resolve_tap_target(
                action_name="double_tap",
                x=x,
                y=y,
                ref=ref,
                expected_epoch=expected_epoch,
                text=text,
                desc=desc,
                res_id=res_id,
                exact=exact,
                normalized=normalized,
                state=st,
                cancel_token=cancel_token,
            )

            self.guard.check_or_raise(
                action_kind="double_tap",
                action_target=target_str,
                state=st,
                target_element=target_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            res = _double_tap(self.transport, serial, px, py, interval_ms=eff_gap, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "double_tap",
                "x": px,
                "y": py,
                "interval_ms": eff_gap,
                "elapsed_ms": res.elapsed_ms,
            }
            if target_el is not None:
                out["element"] = target_el.compact_dict()
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def tap_ref(
        self,
        ref: int,
        *,
        expected_epoch: int | None = None,
        long_press_ms: int = 0,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        return self.tap(
            ref=ref,
            expected_epoch=expected_epoch,
            long_press_ms=long_press_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
        )

    def swipe(
        self,
        *,
        x1: float | None = None,
        y1: float | None = None,
        x2: float | None = None,
        y2: float | None = None,
        normalized: bool = False,
        direction: str | None = None,
        distance_ratio: float = 0.55,
        duration_ms: int = 280,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Swipe by explicit endpoints (pixel or normalized 0..1) or semantic direction."""
        raw_dur = self._require_non_neg_int(duration_ms, "duration_ms")
        eff_dur = max(30, min(10000, raw_dur))
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            if direction is not None:
                w = st.width or self.capabilities(cancel_token=cancel_token).width or 1080
                h = st.height or self.capabilities(cancel_token=cancel_token).height or 2400
                sx1, sy1, sx2, sy2 = compute_direction_swipe(direction, w, h, distance_ratio=distance_ratio)
                target_str = f"dir:{direction}"
                swipe_span_px: float | None = None
            elif None not in (x1, y1, x2, y2):
                sx1, sy1 = self._resolve_pixel_point(x1, y1, normalized=normalized, state=st, cancel_token=cancel_token)  # type: ignore[arg-type]
                sx2, sy2 = self._resolve_pixel_point(x2, y2, normalized=normalized, state=st, cancel_token=cancel_token)  # type: ignore[arg-type]
                target_str = f"{sx1},{sy1}->{sx2},{sy2}"
                swipe_span_px = math.hypot(sx2 - sx1, sy2 - sy1)
            else:
                raise ValueError("swipe requires either direction or (x1, y1, x2, y2)")

            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            covering_els = guard_ui.elements_at(sx1, sy1) if (direction is None and guard_ui is not None) else []
            start_el = covering_els[0] if covering_els else None
            self.guard.check_or_raise(
                action_kind="swipe",
                action_target=target_str,
                state=st,
                target_element=start_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                swipe_span_px=swipe_span_px,
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            res = _swipe(
                self.transport,
                serial,
                sx1,
                sy1,
                sx2,
                sy2,
                duration_ms=eff_dur,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "swipe",
                "from": [sx1, sy1],
                "to": [sx2, sy2],
                "duration_ms": eff_dur,
                "elapsed_ms": res.elapsed_ms,
            }
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def drag_and_drop(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        normalized: bool = False,
        duration_ms: int = 600,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Drag and drop from (x1, y1) to (x2, y2) via native Android `input draganddrop`."""
        raw_dur = self._require_non_neg_int(duration_ms, "duration_ms")
        eff_dur = max(100, min(15000, raw_dur))
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            sx1, sy1 = self._resolve_pixel_point(x1, y1, normalized=normalized, state=st, cancel_token=cancel_token)
            sx2, sy2 = self._resolve_pixel_point(x2, y2, normalized=normalized, state=st, cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            covering_els = guard_ui.elements_at(sx1, sy1) if guard_ui is not None else []
            start_el = covering_els[0] if covering_els else None

            self.guard.check_or_raise(
                action_kind="drag_and_drop",
                action_target=f"{sx1},{sy1}->{sx2},{sy2}",
                state=st,
                target_element=start_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            res = _drag_and_drop(
                self.transport,
                serial,
                sx1,
                sy1,
                sx2,
                sy2,
                duration_ms=eff_dur,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "drag_and_drop",
                "from": [sx1, sy1],
                "to": [sx2, sy2],
                "duration_ms": eff_dur,
                "elapsed_ms": res.elapsed_ms,
            }
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def key(
        self,
        key: str | int,
        *,
        long_press: bool = False,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Inject an Android key event (safe escape keys bypass guard automatically)."""
        kc = resolve_keycode(key)
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        is_escape = kc.strip().lower() in SAFE_ESCAPE_KEYS
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ui_cache if is_escape else self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="key",
                action_target=kc,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _keyevent(self.transport, serial, kc, long_press=long_press, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "key",
                "keycode": kc,
                "elapsed_ms": res.elapsed_ms,
            }
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def key_combo(
        self,
        keys: Sequence[str | int],
        *,
        hold_ms: int = 0,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Inject a simultaneous multi-key chord via `input keycombination` (guard-checked)."""
        if isinstance(keys, (str, bytes)) or not keys or len(keys) < 2:
            raise ValueError("key_combo requires a list/tuple of at least 2 keys (e.g. ['ctrl', 'a'])")
        raw_hold = self._require_non_neg_int(hold_ms, "hold_ms")
        eff_hold = max(10, min(5000, raw_hold)) if raw_hold > 0 else 0
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        resolved = [resolve_keycode(k) for k in keys]
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="key_combo",
                action_target="+".join(resolved),
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _key_combo(self.transport, serial, resolved, hold_ms=eff_hold, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "key_combo",
                "keycodes": resolved,
                "elapsed_ms": res.elapsed_ms,
            }
            if eff_hold > 0:
                out["hold_ms"] = eff_hold
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def clipboard_get(
        self,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Read current Android clipboard text (guard-checked on secure/payment screens)."""
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="clipboard_get",
                action_target="primary_clip",
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            if st.locked:
                return {"ok": True, "action": "clipboard_get", "text": None, "locked": True}
            text = _get_clipboard_text(self.transport, serial, cancel_token=cancel_token)
            return {"ok": True, "action": "clipboard_get", "text": text, "locked": False}

    def clipboard_set(
        self,
        text: str,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Write UTF-8/Chinese text to Android primary clipboard (guard-checked)."""
        if not isinstance(text, str):
            raise ValueError(f"clipboard_set text must be a string, got {type(text).__name__}")
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            clip_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            self.guard.check_or_raise(
                action_kind="clipboard_set",
                action_target=f"len={len(text)}",
                state=st,
                ui_snapshot=guard_ui,
                binding_extra=f"sha256={clip_hash}",
                confirm_token=confirm_token,
            )
            _set_clipboard_text(self.transport, serial, text, cancel_token=cancel_token)
            return {"ok": True, "action": "clipboard_set", "char_count": len(text)}

    def clipboard_clear(
        self,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Clear Android primary clipboard (guard-checked)."""
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="clipboard_clear",
                action_target="primary_clip",
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            cleared = _clear_clipboard(self.transport, serial, cancel_token=cancel_token)
            return {"ok": cleared, "action": "clipboard_clear"}

    def input_text(
        self,
        text: str,
        *,
        ref: int | None = None,
        expected_epoch: int | None = None,
        locator_text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        strategy: str = "auto",
        clear_first: bool = False,
        submit: bool = False,
        clear_clipboard_after: bool = False,
        restore_clipboard: bool = False,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Input Chinese/Unicode/ASCII text, optionally focusing a target element first."""
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            caps = self.capabilities(cancel_token=cancel_token)

            target_el: UiElement | None = None
            if ref is not None or locator_text is not None or desc is not None or res_id is not None:
                target_el = self._resolve_target_element(
                    ref=ref,
                    expected_epoch=expected_epoch,
                    text=locator_text,
                    desc=desc,
                    res_id=res_id,
                    cancel_token=cancel_token,
                )

            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token, preserve_cache=(ref is not None))
            if ref is not None and target_el is not None:
                self._verify_live_ref_target(ref, target_el, guard_ui)
            covering_els = (
                guard_ui.elements_at(*target_el.center)
                if (target_el is not None and guard_ui is not None)
                else []
            )
            target_summary = f"ref:{target_el.ref}" if target_el is not None else "focused_field"
            submit_tag = ":submit" if submit else ""
            text_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            self.guard.check_or_raise(
                action_kind="input_text",
                action_target=f"{target_summary}:len={len(text)}{submit_tag}",
                state=st,
                target_element=target_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                submit=submit,
                binding_extra=f"sha256={text_hash}|clear={int(clear_first)}|submit={int(submit)}",
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            if target_el is not None:
                px, py = target_el.center
                _tap(self.transport, serial, px, py, cancel_token=cancel_token)
                cancellable_sleep(cancel_token, 0.15)

            res = _input_text(
                self.transport,
                serial,
                text,
                strategy=strategy,
                capabilities=caps,
                state=st,
                clear_first=clear_first,
                submit=submit,
                clear_clipboard_after=clear_clipboard_after,
                restore_clipboard=restore_clipboard,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            out = res.as_dict()
            out["ok"] = True
            if target_el is not None:
                out["element"] = target_el.compact_dict()
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def launch_app(
        self,
        app_or_package: str,
        *,
        observe_after: str = "none",
        settle_sec: float = 0.35,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Launch an Android app by friendly alias, package name, or `pkg/.Activity` component."""
        raw = app_or_package.strip()
        if not raw:
            raise ValueError("app_or_package must not be empty")
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        resolved = DEFAULT_APP_ALIASES.get(raw.lower(), raw)

        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="launch_app",
                action_target=resolved,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )

            before_ui = guard_ui or self._ui_cache
            t0 = time.perf_counter()
            if "/" in resolved:
                cmd = f"am start -W -n {shlex.quote(resolved)}"
                res = self.transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
            else:
                # Resolve canonical launcher component first (avoids noisy `monkey` injection)
                r_comp = self.transport.shell(
                    serial,
                    f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {shlex.quote(resolved)}",
                    timeout_sec=8.0,
                    cancel_token=cancel_token,
                )
                lines = [ln.strip() for ln in r_comp.stdout.splitlines() if "/" in ln]
                if lines:
                    comp = lines[-1]
                    res = self.transport.shell(
                        serial,
                        f"am start -W -n {shlex.quote(comp)}",
                        timeout_sec=12.0,
                        cancel_token=cancel_token,
                    )
                    resolved = comp
                else:
                    res = self.transport.shell(
                        serial,
                        f"monkey -p {shlex.quote(resolved)} -c android.intent.category.LAUNCHER 1",
                        timeout_sec=12.0,
                        cancel_token=cancel_token,
                    )

            if is_am_start_failed(res.ok, res.combined):
                raise AdbTransportError(
                    f"Failed to launch app {resolved!r}: {res.combined[:260]}",
                    details={"target": resolved},
                )
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "launch_app",
                "target": resolved,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def stop_app(
        self,
        app_or_package: str,
        *,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Force-stop an app package (guard-checked)."""
        raw = app_or_package.strip()
        if not raw:
            raise ValueError("app_or_package must not be empty")
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        pkg = DEFAULT_APP_ALIASES.get(raw.lower(), raw).split("/", 1)[0]

        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="stop_app",
                action_target=pkg,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = self.transport.shell(serial, f"am force-stop {shlex.quote(pkg)}", timeout_sec=8.0, cancel_token=cancel_token)
            if not res.ok:
                raise AdbTransportError(f"am force-stop {pkg!r} failed: {res.combined[:200]}")
            self.invalidate_ui_cache()
            out: dict[str, Any] = {"ok": True, "action": "stop_app", "package": pkg, "elapsed_ms": res.elapsed_ms}
            return self._attach_post_observe_locked(
                out,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def list_apps(
        self,
        *,
        query: str | None = None,
        third_party_only: bool = True,
        limit: int = 60,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """List installed Android packages with optional substring filter."""
        with self._mu:
            flag = "-3" if third_party_only else ""
            res = self.transport.shell(self.serial, f"pm list packages {flag}".strip(), timeout_sec=10.0, cancel_token=cancel_token)
            pkgs = [
                ln.split("package:", 1)[1].strip()
                for ln in res.stdout.splitlines()
                if ln.startswith("package:")
            ]
            if query:
                q = query.strip().lower()
                pkgs = [p for p in pkgs if q in p.lower()]
            pkgs.sort()
            cap = max(1, min(300, int(limit)))
            return {
                "count": len(pkgs[:cap]),
                "total_matched": len(pkgs),
                "truncated": len(pkgs) > cap,
                "packages": pkgs[:cap],
            }

    def list_safe_deeplinks(self) -> list[dict[str, Any]]:
        """Return metadata for allowlisted read-only/search deep-link templates."""
        return list_safe_deeplinks()

    def open_deeplink(
        self,
        app: str,
        route: str,
        params: dict[str, Any] | None = None,
        *,
        observe_after: str = "none",
        settle_sec: float = 0.35,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Open an allowlisted read-only/search deep-link pinned to `-p <exact_package>` (guard-checked)."""
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        spec, uri = build_safe_deeplink(app, route, params)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="open_deeplink",
                action_target=f"{spec.package}|{uri}",
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _open_deeplink(self.transport, serial, app, route, params, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            return self._attach_post_observe_locked(
                res,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def open_url(
        self,
        url: str,
        *,
        observe_after: str = "none",
        settle_sec: float = 0.35,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Open an HTTP(S) URL or Android deep-link URI (guard-checked for sensitive schemes)."""
        clean = validate_url_uri(url)
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="open_url",
                action_target=clean,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _open_url(self.transport, serial, clean, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            return self._attach_post_observe_locked(
                res,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def open_setting(
        self,
        setting: str,
        *,
        package: str | None = None,
        clear_top: bool | None = None,
        observe_after: str = "none",
        settle_sec: float = 0.35,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Open an Android Settings screen directly via standard Intent action (guard-checked)."""
        intent_action = resolve_setting_action(setting)
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        validated_pkg: str | None = None
        guard_target = intent_action
        if intent_action == "android.settings.APPLICATION_DETAILS_SETTINGS":
            validated_pkg = validate_package_name(package)
            guard_target = f"{intent_action}:{validated_pkg}"

        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="open_setting",
                action_target=guard_target,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _open_setting(
                self.transport,
                serial,
                setting,
                package=validated_pkg,
                clear_top=clear_top,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            return self._attach_post_observe_locked(
                res,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def open_global_search(
        self,
        *,
        observe_after: str = "none",
        settle_sec: float = 0.35,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Launch system global search (`android.search.action.GLOBAL_SEARCH`, guard-checked)."""
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="open_search",
                action_target="GLOBAL_SEARCH",
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or self._ui_cache
            res = _open_global_search(self.transport, serial, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            return self._attach_post_observe_locked(
                res,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )

    def statusbar(
        self,
        panel: str = "notifications",
        *,
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Control notification shade (`notifications` | `settings` | `collapse`)."""
        canonical, _ = normalize_statusbar_panel(panel)
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)
        with self._mu:
            serial = self.serial
            st: ScreenState | None = None
            before_ui = self._ui_cache
            if canonical != "collapse":
                st = self.state(cancel_token=cancel_token)
                guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
                self.guard.check_or_raise(
                    action_kind="statusbar",
                    action_target=canonical,
                    state=st,
                    ui_snapshot=guard_ui,
                    confirm_token=confirm_token,
                )
                before_ui = guard_ui or self._ui_cache
            elif obs_mode != "none":
                st = self.state(cancel_token=cancel_token)
            res = _control_statusbar(self.transport, serial, panel=canonical, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            if obs_mode != "none" and st is not None:
                return self._attach_post_observe_locked(
                    res,
                    observe_after=obs_mode,
                    settle_sec=eff_settle,
                    before_state=st,
                    before_ui=before_ui,
                    cancel_token=cancel_token,
                )
            return res

    def expand_statusbar(
        self,
        *,
        panel: str = "notifications",
        observe_after: str = "none",
        settle_sec: float = 0.25,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Backwards-compatible helper delegating to `statusbar()`."""
        return self.statusbar(
            panel=panel,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
        )

    def system_info(self, *, cancel_token: CancelLike | None = None) -> SystemInfo:
        """Query lightweight read-only battery, Wi-Fi, Bluetooth, and media volume telemetry."""
        if cancel_token is not None:
            cancel_token.check()
        with self._mu:
            return query_system_info(self.transport, self.serial, cancel_token=cancel_token)

    def ime_state(self, *, cancel_token: CancelLike | None = None) -> ImeState:
        """Query zero-screenshot IME visibility, focus, password inputType, and Enter action."""
        if cancel_token is not None:
            cancel_token.check()
        with self._mu:
            return query_ime_state(self.transport, self.serial, cancel_token=cancel_token)

    def list_app_functions(
        self,
        *,
        package: str | None = None,
        limit: int = 40,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Discover registered Android 16 `@AppFunction` entries via `cmd app_function`."""
        with self._mu:
            return _list_app_functions(
                self.transport,
                self.serial,
                package=package,
                limit=limit,
                cancel_token=cancel_token,
            )

    def observe_roi(
        self,
        roi: Sequence[float],
        *,
        output_path: str | None = None,
        max_width: int | None = None,
        include_base64: bool = False,
        max_inline_bytes: int | None = None,
        annotate_som: bool = False,
        max_elements_chars: int = 2000,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Capture a native-resolution normalized ROI crop (2-4x sharper than 540px preview) within byte cap."""
        if isinstance(roi, (str, bytes)) or len(roi) != 4:
            raise ValueError("roi must be a 4-element sequence [x1, y1, x2, y2] in [0.0, 1.0]")
        el_cap = _require_int(max_elements_chars, "max_elements_chars", min_val=128)
        roi_tuple = (roi[0], roi[1], roi[2], roi[3])
        with self._mu:
            serial = self.serial
            caps = self.capabilities(cancel_token=cancel_token)
            st = self.state(cancel_token=cancel_token)
            base = self.config.screenshot
            # Preserve native ROI sharpness (up to 1080px by default, 2x sharper than 540px preview; inline JPEG cap still applies)
            default_roi_w = max(base.max_width, 1080) if base.max_width > 0 else 0
            cfg = ScreenshotConfig(
                max_width=default_roi_w if max_width is None else int(max_width),
                image_format=base.image_format,
                jpeg_quality=base.jpeg_quality,
                max_inline_bytes=base.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
                use_fastcap=False,
                prefer_raw_fallback=base.prefer_raw_fallback,
            ).validated()
            som_els: Any = None
            used_epoch = self._ui_cache.ui_epoch if self._ui_cache is not None else 0
            if annotate_som:
                snap = self._cached_ui_if_valid("auto", force_refresh=False)
                if snap is None:
                    snap = self.ui_tree(mode="auto", cancel_token=cancel_token)
                som_els = snap.elements
                used_epoch = snap.ui_epoch
            screen_sz = (st.width, st.height) if (st.width > 0 and st.height > 0) else None
            shot, roi_meta = capture_roi_screenshot(
                self.transport,
                serial,
                roi_tuple,
                output_path=output_path,
                config=cfg,
                capabilities=caps,
                include_base64=include_base64,
                runtime_dir=self.config.runtime_dir,
                screen_size=screen_sz,
                som_elements=som_els,
                max_elements_chars=el_cap,
                cancel_token=cancel_token,
            )
            if not output_path:
                self._track_auto_temp(shot.path)
            out_roi: dict[str, Any] = {
                "ok": True,
                "state": st.as_dict(),
                "ui_epoch": used_epoch,
                "roi": roi_meta,
                "screenshot": shot.as_dict(include_base64=include_base64),
            }
            return out_roi

    @staticmethod
    def _ui_layout_signature(snap: UiSnapshot) -> tuple[tuple[str, str, str, int, int], ...]:
        """Quantized (8px) vertical layout signature for detecting active scroll/fling inertia (H2)."""
        return tuple(
            (el.text, el.desc, el.res_id, el.bounds[1] // 8, el.bounds[3] // 8)
            for el in snap.elements[:32]
        )

    def _wait_ui_settled(
        self,
        *,
        settle_sec: float,
        max_checks: int = 6,
        poll_sec: float = 0.18,
        cancel_token: CancelLike | None = None,
    ) -> UiSnapshot:
        """Wait until consecutive UI dumps have identical 8px-quantized layout (eliminates 120Hz fling drift, H2)."""
        prev = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
        if settle_sec <= 0.0 or prev.text_omitted:
            return prev
        prev_sig = self._ui_layout_signature(prev)
        for _ in range(max_checks):
            cancellable_sleep(cancel_token, poll_sec)
            cur = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
            if cur.text_omitted:
                return cur
            cur_sig = self._ui_layout_signature(cur)
            if cur_sig == prev_sig:
                return cur
            prev = cur
            prev_sig = cur_sig
        return prev

    def scroll_find(
        self,
        *,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        direction: str = "down",
        max_swipes: int = 6,
        distance_ratio: float = 0.48,
        duration_ms: int = 500,
        settle_sec: float = 0.3,
        tap_on_found: bool = False,
        observe_after: str = "none",
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Autonomously scroll and search locally on RK3576 without round-tripping to the LLM per page."""
        def _clean(val: str | None, name: str) -> str | None:
            if val is None:
                return None
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{name} must be a non-empty string")
            return val.strip()

        c_text = _clean(text, "text")
        c_desc = _clean(desc, "desc")
        c_res_id = _clean(res_id, "res_id")
        if c_text is None and c_desc is None and c_res_id is None:
            raise ValueError("scroll_find requires at least one of text, desc, or res_id")
        if direction not in ("up", "down", "left", "right"):
            raise ValueError(f"direction must be up|down|left|right, got {direction!r}")
        m_swipes = self._require_non_neg_int(max_swipes, "max_swipes")
        if m_swipes > 15:
            raise ValueError(f"max_swipes must be in 0..15, got {m_swipes}")
        obs_mode, eff_settle = self._validate_observe_after(observe_after, settle_sec)

        t0 = time.perf_counter()
        swipes_done = 0
        prev_hash = ""
        end_of_list = False
        last_snap: UiSnapshot | None = None

        for attempt in range(m_swipes + 1):
            if cancel_token is not None:
                cancel_token.check()
            if attempt > 0 and eff_settle > 0.0:
                snap = self._wait_ui_settled(settle_sec=eff_settle, cancel_token=cancel_token)
            else:
                snap = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
            last_snap = snap
            if snap.text_omitted and (c_text is not None or c_desc is not None):
                return {
                    "found": False,
                    "swipes": swipes_done,
                    "end_of_list": False,
                    "text_omitted": True,
                    "degraded_from": snap.degraded_from,
                    "degraded_reason": snap.degraded_reason,
                    "ui_epoch": snap.ui_epoch,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            matches = snap.find_matches(text=c_text, desc=c_desc, res_id=c_res_id, exact=exact)
            if matches:
                matches.sort(key=lambda e: (0 if (e.clickable or e.editable) else 1, e.area))
                best = matches[0]
                out: dict[str, Any] = {
                    "found": True,
                    "swipes": swipes_done,
                    "ui_epoch": snap.ui_epoch,
                    "element": best.compact_dict(),
                    "tapped": False,
                }
                if tap_on_found:
                    tap_res = self.tap(
                        ref=best.ref,
                        expected_epoch=snap.ui_epoch,
                        observe_after=obs_mode,
                        settle_sec=eff_settle,
                        cancel_token=cancel_token,
                    )
                    out["tapped"] = True
                    out["tap_result"] = tap_res
                    out["ui_epoch"] = tap_res.get("ui_epoch", self.ui_epoch)
                out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                return out

            if attempt > 0 and snap.ui_hash and snap.ui_hash == prev_hash:
                end_of_list = True
                break
            prev_hash = snap.ui_hash
            if attempt >= m_swipes:
                break

            self.swipe(
                direction=direction,
                distance_ratio=distance_ratio,
                duration_ms=duration_ms,
                cancel_token=cancel_token,
            )
            swipes_done += 1
            if eff_settle > 0.0:
                cancellable_sleep(cancel_token, eff_settle)

        out_miss: dict[str, Any] = {
            "found": False,
            "swipes": swipes_done,
            "end_of_list": end_of_list,
            "ui_epoch": last_snap.ui_epoch if last_snap is not None else self.ui_epoch,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if last_snap is not None and last_snap.text_omitted:
            out_miss["text_omitted"] = True
            out_miss["degraded_from"] = last_snap.degraded_from
            out_miss["degraded_reason"] = last_snap.degraded_reason
        return out_miss

    def collect_list(
        self,
        *,
        direction: str = "down",
        max_pages: int = 4,
        max_items: int = 40,
        max_chars: int | None = None,
        distance_ratio: float = 0.45,
        duration_ms: int = 500,
        settle_sec: float = 0.35,
        clickable_only: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Scroll and aggregate deduplicated list items locally across pages within `max_chars` budget."""
        if direction not in ("up", "down", "left", "right"):
            raise ValueError(f"direction must be up|down|left|right, got {direction!r}")
        m_pages = _require_int(max_pages, "max_pages", min_val=1)
        if m_pages > 10:
            raise ValueError(f"max_pages must be in 1..10, got {m_pages}")
        m_items = _require_int(max_items, "max_items", min_val=1)
        if m_items > 100:
            raise ValueError(f"max_items must be in 1..100, got {m_items}")
        char_cap = self.config.ui.max_chars if max_chars is None else _require_int(max_chars, "max_chars", min_val=256)
        if char_cap > 32768:
            raise ValueError(f"max_chars must be in 256..32768, got {char_cap}")
        _, eff_settle = self._validate_observe_after("none", settle_sec)

        t0 = time.perf_counter()
        items: list[dict[str, Any]] = []
        item_keys: list[tuple[str, str, str]] = []
        seen_keys: set[tuple[str, str, str]] = set()
        pages_scanned = 0
        swipes_done = 0
        end_of_list = False
        did_truncate = False
        prev_hash = ""
        last_snap: UiSnapshot | None = None
        used_chars = 220

        for page in range(m_pages):
            if cancel_token is not None:
                cancel_token.check()
            if page > 0 and eff_settle > 0.0:
                snap = self._wait_ui_settled(settle_sec=eff_settle, cancel_token=cancel_token)
            else:
                snap = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
            last_snap = snap
            pages_scanned += 1

            if snap.text_omitted:
                break
            if page > 0 and snap.ui_hash and snap.ui_hash == prev_hash:
                end_of_list = True
                break
            prev_hash = snap.ui_hash

            new_on_page = 0
            hit_cap = False
            for el in snap.elements:
                if clickable_only and not (el.clickable or el.editable):
                    continue
                if not (el.text or el.desc):
                    continue
                key = (el.text, el.desc, el.res_id)
                if key in seen_keys:
                    continue
                if len(items) >= m_items:
                    did_truncate = True
                    hit_cap = True
                    break
                entry: dict[str, Any] = {"page": page}
                if el.text:
                    entry["text"] = el.text
                if el.desc:
                    entry["desc"] = el.desc
                if el.res_id:
                    entry["id"] = el.res_id
                if el.clickable:
                    entry["clickable"] = True
                entry_len = len(json.dumps(entry, ensure_ascii=False, separators=(",", ":"))) + 16
                if used_chars + entry_len > char_cap and items:
                    did_truncate = True
                    hit_cap = True
                    break
                seen_keys.add(key)
                items.append(entry)
                item_keys.append(key)
                used_chars += entry_len
                new_on_page += 1

            if hit_cap:
                break
            if page > 0 and new_on_page == 0:
                end_of_list = True
                break
            if page + 1 >= m_pages:
                break

            self.swipe(
                direction=direction,
                distance_ratio=distance_ratio,
                duration_ms=duration_ms,
                cancel_token=cancel_token,
            )
            swipes_done += 1
            if eff_settle > 0.0:
                cancellable_sleep(cancel_token, eff_settle)

        # Attach live `#ref` ONLY to items still visible on the final snapshot (prevents stale off-screen taps)
        if last_snap is not None:
            live_refs: dict[tuple[str, str, str], int] = {}
            for el in last_snap.elements:
                if clickable_only and not (el.clickable or el.editable):
                    continue
                live_refs.setdefault((el.text, el.desc, el.res_id), el.ref)
            for key, entry in zip(item_keys, items):
                if key in live_refs:
                    entry["ref"] = live_refs[key]

        out_cl: dict[str, Any] = {
            "ok": True,
            "pages_scanned": pages_scanned,
            "swipes": swipes_done,
            "count": len(items),
            "end_of_list": end_of_list,
            "truncated": did_truncate,
            "ui_epoch": last_snap.ui_epoch if last_snap is not None else self.ui_epoch,
            "items": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if last_snap is not None and last_snap.text_omitted:
            out_cl["text_omitted"] = True
            out_cl["degraded_from"] = last_snap.degraded_from
            out_cl["degraded_reason"] = last_snap.degraded_reason
        return out_cl

    @staticmethod
    def _validate_plan_expect(expect: dict[str, Any], step_i: int) -> dict[str, Any]:
        """Strictly validate a plan step's `expect` object upfront before touching the phone (C3)."""
        allowed_keys = {"package", "text", "desc", "res_id", "ime_visible", "exact", "timeout_sec"}
        unknown = set(expect.keys()) - allowed_keys
        if unknown:
            raise ValueError(f"Plan step #{step_i} expect has unknown keys: {sorted(unknown)}")
        clean: dict[str, Any] = {}
        for k in ("package", "text", "desc", "res_id"):
            v = expect.get(k)
            if v is not None:
                if not isinstance(v, str) or not v.strip():
                    raise ValueError(f"Plan step #{step_i} expect.{k} must be a non-empty string")
                clean[k] = v.strip()
        if "exact" in expect and expect["exact"] is not None:
            if not isinstance(expect["exact"], bool):
                raise ValueError(f"Plan step #{step_i} expect.exact must be a boolean")
            clean["exact"] = expect["exact"]
        else:
            clean["exact"] = False
        if "ime_visible" in expect and expect["ime_visible"] is not None:
            if not isinstance(expect["ime_visible"], bool):
                raise ValueError(f"Plan step #{step_i} expect.ime_visible must be a boolean")
            clean["ime_visible"] = expect["ime_visible"]
        if "timeout_sec" in expect and expect["timeout_sec"] is not None:
            tv = expect["timeout_sec"]
            if isinstance(tv, bool) or not isinstance(tv, (int, float)) or not math.isfinite(float(tv)):
                raise ValueError(f"Plan step #{step_i} expect.timeout_sec must be a finite number")
            tf = float(tv)
            if not (0.0 <= tf <= 10.0):
                raise ValueError(f"Plan step #{step_i} expect.timeout_sec must be in [0.0, 10.0], got {tf}")
            clean["timeout_sec"] = tf
        else:
            clean["timeout_sec"] = 1.5
        if not any(k in clean for k in ("package", "text", "desc", "res_id", "ime_visible")):
            raise ValueError(f"Plan step #{step_i} expect must specify at least one condition")
        return clean

    def _check_plan_expect(
        self,
        expect: dict[str, Any],
        *,
        cancel_token: CancelLike | None,
    ) -> tuple[bool, dict[str, Any]]:
        """Evaluate a pre-validated fail-fast step assertion (`package`, `text`, `desc`, `res_id`, `ime_visible`)."""
        e_pkg = expect.get("package")
        e_text = expect.get("text")
        e_desc = expect.get("desc")
        e_res_id = expect.get("res_id")
        e_ime = expect.get("ime_visible")
        e_exact = bool(expect.get("exact", False))
        e_timeout = float(expect.get("timeout_sec", 1.5))

        if e_pkg is not None or e_text is not None or e_desc is not None or e_res_id is not None:
            wres = self.wait_for(
                text=e_text,
                desc=e_desc,
                res_id=e_res_id,
                package=e_pkg,
                exact=e_exact,
                timeout_sec=max(0.1, e_timeout),
                poll_interval_sec=0.25,
                cancel_token=cancel_token,
            )
            if not wres.get("found"):
                return False, {"reason": "expect_wait_timeout", "expect": expect, "wait": wres}

        if e_ime is not None:
            deadline = time.monotonic() + e_timeout
            while True:
                st = self.state(cancel_token=cancel_token)
                if st.ime_visible == e_ime:
                    break
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    return False, {"reason": "expect_ime_mismatch", "expected": e_ime, "actual": st.ime_visible}
                cancellable_sleep(cancel_token, min(0.2, rem))

        return True, {"ok": True}

    @staticmethod
    def _matches_nonfinal_irreversible_text(text: str, desc: str, res_id: str) -> str | None:
        """Check whether a non-final tap target matches irreversible/commit/confirm keywords or sensitive res_id."""
        probe_text = f"{text} {desc}".replace(" · ", " ").lower()
        probe_compact = probe_text.replace(" ", "")
        for kw in _PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS:
            k = kw.lower()
            if k in probe_text or (not k.isascii() and k in probe_compact):
                return kw
        gen = ActionGuard._matches_generic_confirm(probe_text)
        if gen is not None:
            return gen
        rid_hit = matches_sensitive_res_id(res_id, include_commit_tokens=True)
        if rid_hit is not None:
            return f"res_id:{rid_hit}"
        return None

    def run_plan(
        self,
        steps: Sequence[dict[str, Any]],
        *,
        settle_sec: float = 0.25,
        observe_after: str = "diff",
        max_steps: int = 5,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Execute a controlled speculative micro-plan (2-3 steps typical, hard cap 5) under 5 safety laws.

        Laws enforced:
        1) Hard cap `1 <= len(steps) <= max_steps <= 5`.
        2) NO batch `confirm_token` (sensitive actions must be confirmed individually).
        3) NO stale `#ref` in steps with `idx >= 1` (use text/desc/res_id locators after step 0).
        4) Irreversibility fence: non-final steps cannot submit, press any submit key, use blind coordinate
           taps or short swipes, or tap commit/send/delete/confirm targets (verified both upfront and at runtime).
        5) Per-step fresh `ActionGuard` + atomic halt on `GuardBlockedError` or failed `expect` assertions.
        """
        cap = _require_int(max_steps, "max_steps", min_val=1)
        if cap > 5:
            raise ValueError(f"max_steps must be in 1..5, got {cap}")
        if isinstance(steps, (str, bytes)) or not steps:
            raise ValueError("steps must be a non-empty list of step objects")
        step_list = list(steps)
        if len(step_list) > cap:
            raise ValueError(f"phone_plan hard cap is {cap} steps, got {len(step_list)}")
        obs_mode, base_settle = self._validate_observe_after(observe_after, settle_sec)

        allowed_ops = frozenset(
            {
                "tap",
                "double_tap",
                "swipe",
                "input",
                "key",
                "wait",
                "launch",
                "open_deeplink",
                "open_setting",
                "open_search",
                "sleep",
            }
        )

        def _p_bool(d: dict[str, Any], key: str, default: bool, step_i: int) -> bool:
            v = d.get(key)
            if v is None:
                return default
            if not isinstance(v, bool):
                raise ValueError(f"Plan step #{step_i} {key!r} must be a boolean, got {v!r}")
            return v

        def _p_int(d: dict[str, Any], key: str, default: int | None, step_i: int) -> int | None:
            v = d.get(key)
            if v is None:
                return default
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"Plan step #{step_i} {key!r} must be an integer, got {v!r}")
            return v

        def _p_num(d: dict[str, Any], key: str, default: float | None, step_i: int) -> float | None:
            v = d.get(key)
            if v is None:
                return default
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                raise ValueError(f"Plan step #{step_i} {key!r} must be a finite number, got {v!r}")
            return float(v)

        def _p_opt_str(d: dict[str, Any], key: str, step_i: int) -> str | None:
            v = d.get(key)
            if v is None:
                return None
            if not isinstance(v, str) or not v.strip():
                raise ValueError(f"Plan step #{step_i} {key!r} must be a non-empty string, got {v!r}")
            return v.strip()

        def _p_req_str(d: dict[str, Any], key: str, step_i: int, *, allow_empty: bool = False) -> str:
            if key not in d or not isinstance(d[key], str):
                raise ValueError(f"Plan step #{step_i} requires string {key!r}")
            if not allow_empty and not d[key].strip():
                raise ValueError(f"Plan step #{step_i} {key!r} must not be empty")
            return d[key] if allow_empty else d[key].strip()

        # Upfront strict schema + Laws 1-4 validation BEFORE touching the phone (C3)
        validated_expects: list[dict[str, Any] | None] = []
        validated_settles: list[float] = []
        for idx, step in enumerate(step_list):
            if not isinstance(step, dict):
                raise ValueError(f"Plan step #{idx} must be a dict, got {type(step).__name__}")
            op = step.get("op")
            if not isinstance(op, str) or op not in allowed_ops:
                raise ValueError(f"Plan step #{idx} has unsupported op {op!r}; allowed: {sorted(allowed_ops)}")
            # Law 2: Never allow confirm_token in speculative batches
            if step.get("confirm_token"):
                raise ValueError(
                    f"Plan step #{idx} cannot specify confirm_token; sensitive actions must be confirmed individually"
                )
            st_settle = _p_num(step, "settle_sec", base_settle, idx)
            assert st_settle is not None
            if not (0.0 <= st_settle <= 5.0):
                raise ValueError(f"Plan step #{idx} settle_sec must be in [0.0, 5.0]")
            validated_settles.append(st_settle)

            exp = step.get("expect")
            if exp is not None:
                if not isinstance(exp, dict):
                    raise ValueError(f"Plan step #{idx} 'expect' must be an object")
                validated_expects.append(self._validate_plan_expect(exp, idx))
            else:
                validated_expects.append(None)

            step_ref = _p_int(step, "ref", None, idx)
            _p_int(step, "expected_epoch", None, idx)
            # Law 3: Never allow stale #ref in step index >= 1
            if idx >= 1 and step_ref is not None:
                raise ValueError(
                    f"Plan step #{idx} cannot use #ref because earlier steps mutate the UI tree; use text/desc/res_id locator"
                )

            is_final = idx == len(step_list) - 1
            if op in ("tap", "double_tap"):
                tx = _p_num(step, "x", None, idx)
                ty = _p_num(step, "y", None, idx)
                t_text = _p_opt_str(step, "text", idx)
                t_desc = _p_opt_str(step, "desc", idx)
                t_rid = _p_opt_str(step, "res_id", idx)
                _p_bool(step, "exact", False, idx)
                t_norm = _p_bool(step, "normalized", False, idx)
                if op == "tap":
                    lp = _p_int(step, "long_press_ms", 0, idx)
                    assert lp is not None
                    self._require_non_neg_int(lp, "long_press_ms")
                else:
                    iv = _p_int(step, "interval_ms", 80, idx)
                    assert iv is not None
                    self._require_non_neg_int(iv, "interval_ms")
                has_coords = tx is not None or ty is not None
                has_loc = any(v is not None for v in (step_ref, t_text, t_desc, t_rid))
                if has_coords and (tx is None or ty is None):
                    raise ValueError(f"Plan step #{idx} {op} requires both x and y when specifying coordinates")
                if not has_loc and not (tx is not None and ty is not None):
                    raise ValueError(f"Plan step #{idx} {op} requires (x, y), ref, or text/desc/res_id")
                if tx is not None and ty is not None:
                    if t_norm:
                        if not (0.0 <= tx <= 1.0 and 0.0 <= ty <= 1.0):
                            raise ValueError(
                                f"Plan step #{idx} {op} normalized coordinates must be in [0, 1], got ({tx}, {ty})"
                            )
                    elif tx < 0.0 or ty < 0.0:
                        raise ValueError(
                            f"Plan step #{idx} {op} pixel coordinates must be non-negative, got ({tx}, {ty})"
                        )
                if not is_final:
                    if has_coords and not has_loc:
                        raise ValueError(
                            f"Non-final plan step #{idx} cannot use blind (x, y) coordinates (irreversibility fence)"
                        )
                    probe_t = t_text or ""
                    probe_d = t_desc or ""
                    probe_r = t_rid or ""
                    if idx == 0 and step_ref is not None:
                        with self._mu:
                            el0 = self._ui_cache.find_by_ref(step_ref) if self._ui_cache is not None else None
                        if el0 is not None:
                            probe_t = f"{probe_t} {el0.text}".strip()
                            probe_d = f"{probe_d} {el0.desc}".strip()
                            probe_r = probe_r or el0.res_id
                    hit_kw = self._matches_nonfinal_irreversible_text(probe_t, probe_d, probe_r)
                    if hit_kw is not None:
                        raise ValueError(
                            f"Non-final plan step #{idx} targets irreversible/confirm keyword {hit_kw!r} (irreversibility fence)"
                        )
            elif op == "swipe":
                s_dir = _p_opt_str(step, "direction", idx)
                sx1 = _p_num(step, "x1", None, idx)
                sy1 = _p_num(step, "y1", None, idx)
                sx2 = _p_num(step, "x2", None, idx)
                sy2 = _p_num(step, "y2", None, idx)
                s_norm = _p_bool(step, "normalized", False, idx)
                s_dist = _p_num(step, "distance_ratio", 0.55, idx)
                s_dur = _p_int(step, "duration_ms", 280, idx)
                assert s_dist is not None and s_dur is not None
                self._require_non_neg_int(s_dur, "duration_ms")
                if s_dir is not None:
                    if s_dir not in ("up", "down", "left", "right"):
                        raise ValueError(f"Plan step #{idx} swipe direction invalid: {s_dir!r}")
                elif None not in (sx1, sy1, sx2, sy2):
                    assert sx1 is not None and sy1 is not None and sx2 is not None and sy2 is not None
                    if s_norm:
                        if not all(0.0 <= c <= 1.0 for c in (sx1, sy1, sx2, sy2)):
                            raise ValueError(
                                f"Plan step #{idx} swipe normalized coordinates must be in [0, 1], got ({sx1}, {sy1}, {sx2}, {sy2})"
                            )
                    elif any(c < 0.0 for c in (sx1, sy1, sx2, sy2)):
                        raise ValueError(
                            f"Plan step #{idx} swipe pixel coordinates must be non-negative, got ({sx1}, {sy1}, {sx2}, {sy2})"
                        )
                    span = math.hypot(sx2 - sx1, sy2 - sy1)
                    if not is_final and ((s_norm and span < 0.15) or (not s_norm and span < 80.0)):
                        raise ValueError(
                            f"Non-final plan step #{idx} short coordinate swipe blocked (irreversibility fence)"
                        )
                else:
                    raise ValueError(f"Plan step #{idx} swipe requires direction or (x1, y1, x2, y2)")
            elif op == "input":
                _p_req_str(step, "text", idx, allow_empty=True)
                in_loc_text = _p_opt_str(step, "locator_text", idx)
                in_desc = _p_opt_str(step, "desc", idx)
                in_rid = _p_opt_str(step, "res_id", idx)
                in_strat = _p_opt_str(step, "strategy", idx) or "auto"
                if in_strat not in ("auto", "clipboard", "adb_keyboard", "ascii"):
                    raise ValueError(f"Plan step #{idx} input strategy invalid: {in_strat!r}")
                _p_bool(step, "clear_first", False, idx)
                is_sub = _p_bool(step, "submit", False, idx)
                _p_bool(step, "clear_clipboard_after", False, idx)
                _p_bool(step, "restore_clipboard", False, idx)
                if not is_final:
                    if is_sub:
                        raise ValueError(f"Non-final plan step #{idx} cannot set submit=true (irreversibility fence)")
                    if any(v is not None for v in (step_ref, in_loc_text, in_desc, in_rid)):
                        probe_t = in_loc_text or ""
                        probe_d = in_desc or ""
                        probe_r = in_rid or ""
                        if idx == 0 and step_ref is not None:
                            with self._mu:
                                el0 = self._ui_cache.find_by_ref(step_ref) if self._ui_cache is not None else None
                            if el0 is not None:
                                probe_t = f"{probe_t} {el0.text}".strip()
                                probe_d = f"{probe_d} {el0.desc}".strip()
                                probe_r = probe_r or el0.res_id
                        hit_kw = self._matches_nonfinal_irreversible_text(probe_t, probe_d, probe_r)
                        if hit_kw is not None:
                            raise ValueError(
                                f"Non-final plan step #{idx} input target matches irreversible/confirm keyword {hit_kw!r} (irreversibility fence)"
                            )
            elif op == "key":
                raw_k = step.get("key")
                if raw_k is None or isinstance(raw_k, bool):
                    raise ValueError(f"Plan step #{idx} op='key' requires string/int 'key'")
                kc = resolve_keycode(raw_k).lower()
                _p_bool(step, "long_press", False, idx)
                if not is_final and kc in SUBMIT_KEYS:
                    raise ValueError(f"Non-final plan step #{idx} cannot press submit key {kc!r} (irreversibility fence)")
            elif op == "wait":
                w_t = _p_opt_str(step, "text", idx)
                w_d = _p_opt_str(step, "desc", idx)
                w_r = _p_opt_str(step, "res_id", idx)
                w_p = _p_opt_str(step, "package", idx)
                if not any(v is not None for v in (w_t, w_d, w_r, w_p)):
                    raise ValueError(f"Plan step #{idx} wait requires text, desc, res_id, or package")
                _p_bool(step, "exact", False, idx)
                wt = _p_num(step, "timeout_sec", 5.0, idx)
                wi = _p_num(step, "poll_interval_sec", 0.35, idx)
                assert wt is not None and wi is not None
                if not (0.0 < wt <= 300.0) or not (0.0 < wi <= 30.0):
                    raise ValueError(f"Plan step #{idx} wait timeout_sec/poll_interval_sec out of range")
            elif op == "launch":
                _p_req_str(step, "app", idx)
            elif op == "open_deeplink":
                dl_app = _p_req_str(step, "app", idx)
                dl_route = _p_req_str(step, "route", idx)
                dl_params = step.get("params")
                if dl_params is not None and not isinstance(dl_params, dict):
                    raise ValueError(f"Plan step #{idx} open_deeplink 'params' must be an object")
                build_safe_deeplink(dl_app, dl_route, dl_params)
            elif op == "open_setting":
                st_name = _p_req_str(step, "setting", idx)
                st_pkg = _p_opt_str(step, "package", idx)
                act_name = resolve_setting_action(st_name)
                if act_name == "android.settings.APPLICATION_DETAILS_SETTINGS":
                    validate_package_name(st_pkg)
            elif op == "open_search":
                pass
            else:  # op == "sleep"
                sec = _p_num(step, "seconds", 0.3, idx)
                assert sec is not None
                if not (0.0 <= sec <= 5.0):
                    raise ValueError(f"Plan step #{idx} sleep seconds must be in [0.0, 5.0]")

        t0 = time.perf_counter()
        plan_before_state = self.state(cancel_token=cancel_token)
        with self._mu:
            plan_before_ui = self._ui_cache
        step_results: list[dict[str, Any]] = []

        for idx, step in enumerate(step_list):
            if cancel_token is not None:
                cancel_token.check()
            op = str(step["op"])
            step_settle = validated_settles[idx]
            is_final = idx == len(step_list) - 1

            try:
                # Atomic runtime Law 4 irreversibility fence + ref-bound execution under self._mu (C3/R2-H2/R2B-C1/R2B-M4)
                needs_rt_fence = not is_final and (
                    op in ("tap", "double_tap")
                    or (
                        op == "input"
                        and any(
                            step.get(k) is not None
                            for k in ("ref", "locator_text", "desc", "res_id")
                        )
                    )
                )
                if needs_rt_fence:
                    loc_text = _p_opt_str(step, "locator_text", idx) if op == "input" else _p_opt_str(step, "text", idx)
                    rt_hit: str | None = None
                    with self._mu:
                        s_ref = _p_int(step, "ref", None, idx)
                        s_epoch = _p_int(step, "expected_epoch", None, idx)
                        resolved_el = self._resolve_target_element(
                            ref=s_ref,
                            expected_epoch=s_epoch,
                            text=loc_text,
                            desc=_p_opt_str(step, "desc", idx),
                            res_id=_p_opt_str(step, "res_id", idx),
                            exact=(False if op == "input" else _p_bool(step, "exact", False, idx)),
                            cancel_token=cancel_token,
                        )
                        guard_snap = self._ensure_ui_for_guard(
                            cancel_token=cancel_token,
                            preserve_cache=True,
                        )
                        if s_ref is not None:
                            self._verify_live_ref_target(s_ref, resolved_el, guard_snap)
                        rx, ry = resolved_el.center
                        snap_for_cov = guard_snap or self._ui_cache
                        cov_els = snap_for_cov.elements_at(rx, ry) if snap_for_cov is not None else []
                        rt_candidates: list[UiElement] = [resolved_el]
                        seen_cands: set[int] = {id(resolved_el)}
                        for ce in cov_els:
                            if id(ce) in seen_cands:
                                continue
                            if not ce.scrollable and (
                                ce.clickable or ce.long_clickable or ce.editable or ce.checkable or ce.password
                            ):
                                seen_cands.add(id(ce))
                                rt_candidates.append(ce)
                        for cand in rt_candidates:
                            if cand.password:
                                rt_hit = "password"
                                break
                            rt_hit = self._matches_nonfinal_irreversible_text(cand.text, cand.desc, cand.res_id)
                            if rt_hit is not None:
                                break
                        if rt_hit is None:
                            bound_epoch = (
                                s_epoch
                                if s_epoch is not None
                                else (self._ui_cache.ui_epoch if self._ui_cache is not None else None)
                            )
                            if op == "tap":
                                lp = _p_int(step, "long_press_ms", 0, idx)
                                assert lp is not None
                                res = self.tap(
                                    ref=resolved_el.ref,
                                    expected_epoch=bound_epoch,
                                    long_press_ms=lp,
                                    cancel_token=cancel_token,
                                )
                            elif op == "double_tap":
                                iv = _p_int(step, "interval_ms", 80, idx)
                                assert iv is not None
                                res = self.double_tap(
                                    ref=resolved_el.ref,
                                    expected_epoch=bound_epoch,
                                    interval_ms=iv,
                                    cancel_token=cancel_token,
                                )
                            else:  # op == "input"
                                res = self.input_text(
                                    _p_req_str(step, "text", idx, allow_empty=True),
                                    ref=resolved_el.ref,
                                    expected_epoch=bound_epoch,
                                    strategy=_p_opt_str(step, "strategy", idx) or "auto",
                                    clear_first=_p_bool(step, "clear_first", False, idx),
                                    submit=_p_bool(step, "submit", False, idx),
                                    clear_clipboard_after=_p_bool(step, "clear_clipboard_after", False, idx),
                                    restore_clipboard=_p_bool(step, "restore_clipboard", False, idx),
                                    cancel_token=cancel_token,
                                )
                    if rt_hit is not None:
                        step_results.append(
                            {
                                "index": idx,
                                "op": op,
                                "ok": False,
                                "error": "irreversibility_fence",
                                "message": f"Non-final step #{idx} resolved to irreversible/confirm target ({rt_hit!r})",
                            }
                        )
                        return self._finalize_plan_result(
                            ok=False,
                            total_steps=len(step_list),
                            completed_steps=idx,
                            failed_step_index=idx,
                            error="irreversibility_fence",
                            message=f"Non-final plan step #{idx} resolved to irreversible/confirm target ({rt_hit!r})",
                            step_results=step_results,
                            observe_after=obs_mode,
                            before_state=plan_before_state,
                            before_ui=plan_before_ui,
                            started_at=t0,
                            cancel_token=cancel_token,
                        )
                elif op == "tap":
                    lp = _p_int(step, "long_press_ms", 0, idx)
                    assert lp is not None
                    res = self.tap(
                        x=_p_num(step, "x", None, idx),
                        y=_p_num(step, "y", None, idx),
                        ref=_p_int(step, "ref", None, idx),
                        expected_epoch=_p_int(step, "expected_epoch", None, idx),
                        text=_p_opt_str(step, "text", idx),
                        desc=_p_opt_str(step, "desc", idx),
                        res_id=_p_opt_str(step, "res_id", idx),
                        exact=_p_bool(step, "exact", False, idx),
                        normalized=_p_bool(step, "normalized", False, idx),
                        long_press_ms=lp,
                        cancel_token=cancel_token,
                    )
                elif op == "double_tap":
                    iv = _p_int(step, "interval_ms", 80, idx)
                    assert iv is not None
                    res = self.double_tap(
                        x=_p_num(step, "x", None, idx),
                        y=_p_num(step, "y", None, idx),
                        ref=_p_int(step, "ref", None, idx),
                        expected_epoch=_p_int(step, "expected_epoch", None, idx),
                        text=_p_opt_str(step, "text", idx),
                        desc=_p_opt_str(step, "desc", idx),
                        res_id=_p_opt_str(step, "res_id", idx),
                        exact=_p_bool(step, "exact", False, idx),
                        normalized=_p_bool(step, "normalized", False, idx),
                        interval_ms=iv,
                        cancel_token=cancel_token,
                    )
                elif op == "swipe":
                    dur = _p_int(step, "duration_ms", 280, idx)
                    dist = _p_num(step, "distance_ratio", 0.55, idx)
                    assert dur is not None and dist is not None
                    res = self.swipe(
                        direction=_p_opt_str(step, "direction", idx),
                        x1=_p_num(step, "x1", None, idx),
                        y1=_p_num(step, "y1", None, idx),
                        x2=_p_num(step, "x2", None, idx),
                        y2=_p_num(step, "y2", None, idx),
                        normalized=_p_bool(step, "normalized", False, idx),
                        distance_ratio=dist,
                        duration_ms=dur,
                        cancel_token=cancel_token,
                    )
                elif op == "input":
                    res = self.input_text(
                        _p_req_str(step, "text", idx, allow_empty=True),
                        ref=_p_int(step, "ref", None, idx),
                        expected_epoch=_p_int(step, "expected_epoch", None, idx),
                        locator_text=_p_opt_str(step, "locator_text", idx),
                        desc=_p_opt_str(step, "desc", idx),
                        res_id=_p_opt_str(step, "res_id", idx),
                        strategy=_p_opt_str(step, "strategy", idx) or "auto",
                        clear_first=_p_bool(step, "clear_first", False, idx),
                        submit=_p_bool(step, "submit", False, idx),
                        clear_clipboard_after=_p_bool(step, "clear_clipboard_after", False, idx),
                        restore_clipboard=_p_bool(step, "restore_clipboard", False, idx),
                        cancel_token=cancel_token,
                    )
                elif op == "key":
                    res = self.key(
                        step["key"],
                        long_press=_p_bool(step, "long_press", False, idx),
                        cancel_token=cancel_token,
                    )
                elif op == "wait":
                    wt = _p_num(step, "timeout_sec", 5.0, idx)
                    wi = _p_num(step, "poll_interval_sec", 0.35, idx)
                    assert wt is not None and wi is not None
                    res = self.wait_for(
                        text=_p_opt_str(step, "text", idx),
                        desc=_p_opt_str(step, "desc", idx),
                        res_id=_p_opt_str(step, "res_id", idx),
                        package=_p_opt_str(step, "package", idx),
                        exact=_p_bool(step, "exact", False, idx),
                        timeout_sec=wt,
                        poll_interval_sec=wi,
                        cancel_token=cancel_token,
                    )
                    if not res.get("found"):
                        step_results.append({"index": idx, "op": op, "ok": False, "result": res})
                        return self._finalize_plan_result(
                            ok=False,
                            total_steps=len(step_list),
                            completed_steps=idx,
                            failed_step_index=idx,
                            error="wait_timeout",
                            message=f"Plan step #{idx} wait timed out",
                            step_results=step_results,
                            observe_after=obs_mode,
                            before_state=plan_before_state,
                            before_ui=plan_before_ui,
                            started_at=t0,
                            cancel_token=cancel_token,
                        )
                elif op == "launch":
                    res = self.launch_app(_p_req_str(step, "app", idx), cancel_token=cancel_token)
                elif op == "open_deeplink":
                    res = self.open_deeplink(
                        _p_req_str(step, "app", idx),
                        _p_req_str(step, "route", idx),
                        step.get("params"),
                        cancel_token=cancel_token,
                    )
                elif op == "open_setting":
                    res = self.open_setting(
                        _p_req_str(step, "setting", idx),
                        package=_p_opt_str(step, "package", idx),
                        cancel_token=cancel_token,
                    )
                elif op == "open_search":
                    res = self.open_global_search(cancel_token=cancel_token)
                else:  # op == "sleep"
                    sec = _p_num(step, "seconds", 0.3, idx)
                    assert sec is not None
                    cancellable_sleep(cancel_token, sec)
                    res = {"ok": True, "action": "sleep", "seconds": sec}
            except GuardBlockedError as exc:
                conf = dict(exc.confirmation)
                conf["completed_steps"] = idx
                conf["failed_step_index"] = idx
                conf["total_steps"] = len(step_list)
                raise GuardBlockedError(str(exc), confirmation=conf) from exc
            except TaskCancelledError:
                raise
            except (ElementNotFoundError, StaleElementError, AdbTransportError) as exc:
                step_results.append({"index": idx, "op": op, "ok": False, "error": exc.code, "message": str(exc)})
                return self._finalize_plan_result(
                    ok=False,
                    total_steps=len(step_list),
                    completed_steps=idx,
                    failed_step_index=idx,
                    error=exc.code,
                    message=str(exc),
                    step_results=step_results,
                    observe_after=obs_mode,
                    before_state=plan_before_state,
                    before_ui=plan_before_ui,
                    started_at=t0,
                    cancel_token=cancel_token,
                )

            step_results.append({"index": idx, "op": op, "ok": True, "result": res})

            if not is_final and step_settle > 0.0 and op not in ("wait", "sleep"):
                cancellable_sleep(cancel_token, step_settle)

            exp_clean = validated_expects[idx]
            if exp_clean is not None:
                ok_exp, exp_detail = self._check_plan_expect(exp_clean, cancel_token=cancel_token)
                if not ok_exp:
                    step_results[-1]["expect_failed"] = exp_detail
                    return self._finalize_plan_result(
                        ok=False,
                        total_steps=len(step_list),
                        completed_steps=idx + 1,
                        failed_step_index=idx,
                        error="expect_failed",
                        message=f"Plan step #{idx} post-assertion failed: {exp_detail.get('reason')}",
                        step_results=step_results,
                        observe_after=obs_mode,
                        before_state=plan_before_state,
                        before_ui=plan_before_ui,
                        started_at=t0,
                        cancel_token=cancel_token,
                    )

        if base_settle > 0.0 and obs_mode != "none":
            cancellable_sleep(cancel_token, base_settle)
        return self._finalize_plan_result(
            ok=True,
            total_steps=len(step_list),
            completed_steps=len(step_list),
            failed_step_index=None,
            error=None,
            message=None,
            step_results=step_results,
            observe_after=obs_mode,
            before_state=plan_before_state,
            before_ui=plan_before_ui,
            started_at=t0,
            cancel_token=cancel_token,
        )

    def _finalize_plan_result(
        self,
        *,
        ok: bool,
        total_steps: int,
        completed_steps: int,
        failed_step_index: int | None,
        error: str | None,
        message: str | None,
        step_results: list[dict[str, Any]],
        observe_after: str,
        before_state: ScreenState,
        before_ui: UiSnapshot | None,
        started_at: float,
        cancel_token: CancelLike | None,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": ok,
            "total_steps": total_steps,
            "completed_steps": completed_steps,
            "steps": step_results,
            "elapsed_ms": round((time.perf_counter() - started_at) * 1000.0, 2),
        }
        if failed_step_index is not None:
            out["failed_step_index"] = failed_step_index
        if error is not None:
            out["error"] = error
        if message is not None:
            out["message"] = message
        if observe_after != "none":
            try:
                obs = self.observe(
                    include_screenshot=False,
                    ui_mode="auto",
                    force_refresh=True,
                    cancel_token=cancel_token,
                )
                out["state"] = obs.state.as_dict()
                if obs.ui is not None:
                    out["observation"] = compute_ui_diff(
                        before_ui,
                        obs.ui,
                        before_state=before_state,
                        after_state=obs.state,
                        mode=observe_after,
                        max_chars=self.config.ui.max_chars,
                    )
                    out["ui_epoch"] = obs.ui.ui_epoch
            except TaskCancelledError:
                raise
            except AdbTransportError:
                pass
        return out

    def wait_for(
        self,
        *,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        package: str | None = None,
        exact: bool = False,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.5,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Interruptibly wait for a foreground package change and/or matching UI element."""
        def _clean_opt_query(val: str | None, name: str) -> str | None:
            if val is None:
                return None
            if not isinstance(val, str):
                raise ValueError(f"{name} must be a string, got {type(val).__name__}")
            s = val.strip()
            if not s:
                raise ValueError(f"{name} must not be empty or whitespace-only")
            return s

        c_text = _clean_opt_query(text, "text")
        c_desc = _clean_opt_query(desc, "desc")
        c_res_id = _clean_opt_query(res_id, "res_id")
        c_pkg = _clean_opt_query(package, "package")

        if c_text is None and c_desc is None and c_res_id is None and c_pkg is None:
            raise ValueError("wait_for requires at least one non-empty text, desc, res_id, or package")

        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError(f"timeout_sec must be a finite number, got {timeout_sec!r}")
        t_sec = float(timeout_sec)
        if not math.isfinite(t_sec) or t_sec <= 0.0 or t_sec > 300.0:
            raise ValueError(f"timeout_sec must be in (0, 300], got {timeout_sec!r}")

        if isinstance(poll_interval_sec, bool) or not isinstance(poll_interval_sec, (int, float)):
            raise ValueError(f"poll_interval_sec must be a finite number, got {poll_interval_sec!r}")
        p_sec = float(poll_interval_sec)
        if not math.isfinite(p_sec) or p_sec <= 0.0 or p_sec > 30.0:
            raise ValueError(f"poll_interval_sec must be in (0, 30], got {poll_interval_sec!r}")

        deadline = time.monotonic() + t_sec
        attempts = 0
        pkg_only = c_pkg is not None and c_text is None and c_desc is None and c_res_id is None
        pkg_q = c_pkg.lower() if c_pkg is not None else None

        while True:
            if cancel_token is not None:
                cancel_token.check()
            attempts += 1

            pkg_ok = True
            st: ScreenState | None = None
            if pkg_q is not None:
                st = self.state(cancel_token=cancel_token)
                cur_pkg = st.package.lower()
                pkg_ok = (cur_pkg == pkg_q) if exact else (pkg_q in cur_pkg)

            if pkg_only:
                if pkg_ok and st is not None:
                    return {"found": True, "attempts": attempts, "state": st.as_dict()}
            elif pkg_ok:
                snap = self.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
                matches = snap.find_matches(text=c_text, desc=c_desc, res_id=c_res_id, exact=exact)
                if matches:
                    out: dict[str, Any] = {
                        "found": True,
                        "attempts": attempts,
                        "element": matches[0].compact_dict(),
                    }
                    if st is not None:
                        out["state"] = st.as_dict()
                    return out

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return {"found": False, "attempts": attempts, "timeout_sec": t_sec}
            wait_s = min(max(0.05, p_sec), remaining)
            cancellable_sleep(cancel_token, wait_s)

    def wait_for_ui(
        self,
        *,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.5,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Interruptibly wait until a matching UI element appears or timeout expires."""
        return self.wait_for(
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            timeout_sec=timeout_sec,
            poll_interval_sec=poll_interval_sec,
            cancel_token=cancel_token,
        )

    def doctor(
        self,
        *,
        run_screenshot_test: bool = True,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Run a non-destructive end-to-end health, permission, speed, and hygiene check."""
        t0 = time.perf_counter()
        uid = os.getuid() if hasattr(os, "getuid") else -1
        groups: list[str] = []
        if hasattr(os, "getgroups") and grp is not None:
            for gid in os.getgroups():
                try:
                    groups.append(grp.getgrgid(gid).gr_name)
                except KeyError:
                    groups.append(str(gid))

        all_devices = list_devices(self.transport, include_blocked=True)
        blocked_seen = [d.serial for d in all_devices if d.is_blocked]
        physical_devices = [d.as_dict() for d in all_devices if not d.is_blocked]

        with self._mu:
            serial = self.serial
            caps = self.capabilities(force_refresh=True, cancel_token=cancel_token)
            st = self.state(cancel_token=cancel_token)
            touch_chk = check_touch_injection(self.transport, serial, cancel_token=cancel_token)
            clip_chk = probe_clipboard_write(self.transport, serial, cancel_token=cancel_token)
            fastcap_local = ensure_local_fastcap_binary(self.config.cache_dir)
            try:
                fastui_local: Path | None = ensure_local_fastui_dex(self.config.cache_dir)
            except OSError:
                fastui_local = None

            shot_info: dict[str, Any] | None = None
            if run_screenshot_test:
                tmp_shot = get_runtime_dir(self.config.runtime_dir) / f"doctor_{os.getpid()}.jpg"
                try:
                    sres = self.screenshot(output_path=str(tmp_shot), include_base64=False, cancel_token=cancel_token)
                    shot_info = sres.as_dict()
                    shot_info["ok"] = True
                except Exception as exc:
                    shot_info = {"ok": False, "error": str(exc)}
                finally:
                    tmp_shot.unlink(missing_ok=True)

            # Always clean up any warm session artifacts before hygiene audit (even if run_screenshot_test=False)
            if self._fastcap is not None:
                self._fastcap.cleanup()
            if self._fastui is not None:
                self._fastui.cleanup()

            # Zero-residue audit on device (fail-closed; bracket globs avoid sh -c self-match).
            # `stray_procs` gates `hygiene.clean` on engine-owned processes; external `screenrecord`
            # processes (never spawned by tspi_phone) are surfaced separately for observability.
            hygiene_res = self.transport.shell(
                serial,
                "echo tmp_bins=$(ls /data/local/tmp/[t]spi_fastcap_* 2>/dev/null | wc -l);"
                "echo tmp_dex=$(ls /data/local/tmp/[t]spi_fastui_*.dex /data/local/tmp/oat/*/[t]spi_fastui_* 2>/dev/null | wc -l);"
                "echo win_xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0);"
                "echo stray_procs=$( (ps -A -o ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E '[t]spi_fastcap|[u]iautomator|Tspi[F]astUi' | wc -l );"
                "echo ext_sr=$( (ps -A -o ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E '[s]creenrecord' | wc -l )",
                timeout_sec=6.0,
                cancel_token=cancel_token,
            )

        counts: dict[str, int] = {
            "tmp_bins": -1,
            "tmp_dex": -1,
            "win_xml": -1,
            "stray_procs": -1,
            "ext_sr": -1,
        }
        for line in hygiene_res.stdout.splitlines():
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k in counts:
                try:
                    counts[k] = int(v.strip())
                except ValueError:
                    counts[k] = -1
        leftover_bins = counts["tmp_bins"]
        leftover_dex = counts["tmp_dex"]
        leftover_xml = counts["win_xml"]
        stray_procs = counts["stray_procs"]
        ext_screenrecord = counts["ext_sr"]

        hygiene_clean = (
            hygiene_res.ok
            and leftover_bins == 0
            and leftover_dex == 0
            and leftover_xml == 0
            and stray_procs == 0
        )
        overall_ok = (
            touch_chk["ok"]
            and (clip_chk["ok"] or caps.has_adb_keyboard)
            and (shot_info is None or shot_info.get("ok", False))
            and hygiene_clean
        )

        return {
            "ok": overall_ok,
            "host": {
                "uid": uid,
                "non_root": uid != 0,
                "plugdev_member": "plugdev" in groups,
                "adb_binary": self.transport.adb_binary,
                "fastcap_local_binary": str(fastcap_local) if fastcap_local else None,
                "fastui_local_dex": str(fastui_local) if fastui_local else None,
            },
            "adb": {
                "selected_serial": serial,
                "physical_devices": physical_devices,
                "blocked_emulators_filtered": blocked_seen,
            },
            "capabilities": caps.as_dict(),
            "state": st.as_dict(),
            "touch_injection": touch_chk,
            "chinese_input": {
                "adb_keyboard_installed": caps.has_adb_keyboard,
                "clipboard_write_probe": clip_chk,
            },
            "screenshot_benchmark": shot_info,
            "hygiene": {
                "leftover_fastcap_binaries": leftover_bins,
                "leftover_fastui_dex": leftover_dex,
                "leftover_window_dump_xml": leftover_xml,
                "stray_engine_processes": stray_procs,
                "external_screenrecord_processes": ext_screenrecord,
                "clean": hygiene_clean,
            },
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
