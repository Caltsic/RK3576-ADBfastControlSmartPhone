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
    InputResult,
    _require_int,
    check_touch_injection,
    clear_clipboard as _clear_clipboard,
    compute_direction_swipe,
    double_tap as _double_tap,
    drag_and_drop as _drag_and_drop,
    get_clipboard_text as _get_clipboard_text,
    input_text as _input_text,
    key_combo as _key_combo,
    keycode_to_int,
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
from ._plan_runner import (
    PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS as _PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS,
    check_plan_expect as _check_plan_expect_impl,
    finalize_plan_result as _finalize_plan_result_impl,
    matches_nonfinal_irreversible_text as _matches_nonfinal_irreversible_text_impl,
    run_plan_impl as _run_plan_impl,
    validate_plan_expect as _validate_plan_expect_impl,
)
from ._scroll_ops import (
    collect_list_impl as _collect_list_impl,
    scroll_find_impl as _scroll_find_impl,
    ui_layout_signature as _ui_layout_signature_impl,
    wait_ui_settled as _wait_ui_settled_impl,
)
from .ui_tree import (
    COMMIT_UI_KEYWORDS,
    CRITICAL_MODAL_KEYWORDS,
    GENERIC_CONFIRM_KEYWORDS,
    UiElement,
    UiSnapshot,
    compute_ui_diff,
    dump_ui_tree,
)

_VALID_OBSERVE_AFTER: frozenset[str] = frozenset({"none", "diff", "full"})
_SIGTERM_HOOK_LOCK = threading.Lock()
_SIGTERM_HOOK_INSTALLED = False


def _on_default_sigterm(signum: int, _frame: Any) -> None:
    """Lock-free SIGTERM handler raising SystemExit so context managers & atexit unwind cleanly without deadlocking (L2)."""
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
    toasts: tuple[dict[str, Any], ...] = ()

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
        if self.toasts:
            out["toasts"] = list(self.toasts)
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
                use_tspi_ctrl_shot=base.use_tspi_ctrl_shot,
            ).validated()
            res = capture_screenshot(
                self.transport,
                serial,
                output_path=output_path,
                config=cfg,
                capabilities=caps,
                fastcap_session=self._fastcap,
                fastui_session=(self._fastui if self.config.ui.use_fastui else None),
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
                ss_cfg = replace(
                    base_ss,
                    max_width=base_ss.max_width if max_width is None else int(max_width),
                    max_inline_bytes=base_ss.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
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
                            fastui_session=(fastui_sess if self.config.ui.use_fastui else None),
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
                                    fastui_session=(fastui_sess if self.config.ui.use_fastui else None),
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

            toasts: list[dict[str, Any]] = []
            if self._fastui is not None and self._fastui.supports_v2:
                try:
                    ev = self._fastui.drain_events(cancel_token=cancel_token)
                    if ev is not None and ev[2]:
                        toasts = ev[2]
                except TaskCancelledError:
                    raise
                except Exception:
                    pass

            return ObservationResult(
                state=st_res,
                ui=ui_snap,
                screenshot=shot,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                toasts=tuple(toasts),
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
            if not self._wait_event_quiet_best_effort(
                quiet_ms=max(60, min(160, int(settle_sec * 450))),
                timeout_ms=max(120, int(settle_sec * 1000)),
                cancel_token=cancel_token,
            ):
                cancellable_sleep(cancel_token, settle_sec)
        obs = self.observe(
            include_screenshot=False,
            ui_mode="auto",
            force_refresh=True,
            cancel_token=cancel_token,
        )
        out["state"] = obs.state.as_dict()
        if obs.toasts:
            out["toasts"] = list(obs.toasts)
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

    def _verify_toctou_window_locked(
        self,
        expected_state: ScreenState,
        *,
        action_kind: str,
        action_target: str,
        check_needed: bool,
        cancel_token: CancelLike | None,
    ) -> None:
        """TOCTOU pre-click window-fingerprint lock: abort if active window/package/FLAG_SECURE shifted."""
        if not check_needed:
            return
        live_st = self.state(cancel_token=cancel_token)
        if (
            live_st.package == expected_state.package
            and live_st.focused_window == expected_state.focused_window
            and live_st.flag_secure == expected_state.flag_secure
        ):
            return
        risk, _reasons = self.guard.assess_risk(
            action_kind=action_kind,
            action_target=action_target,
            state=live_st,
        )
        if risk != "none":
            self.guard.check_or_raise(
                action_kind=action_kind,
                action_target=action_target,
                state=live_st,
                confirm_token=None,
                allow_callback=False,
            )
        raise StaleElementError(
            f"Active window changed before {action_kind} dispatch: "
            f"{expected_state.package}/{expected_state.focused_window} -> "
            f"{live_st.package}/{live_st.focused_window}",
            details={
                "stage": "toctou_window_changed",
                "expected_package": expected_state.package,
                "expected_window": expected_state.focused_window,
                "live_package": live_st.package,
                "live_window": live_st.focused_window,
            },
        )

    def _fast_tap_locked(
        self,
        serial: str,
        x: int,
        y: int,
        *,
        long_press_ms: int = 0,
        cancel_token: CancelLike | None = None,
    ) -> float:
        """Dispatch tap via `<25 ms` warm `TspiCtrl` `injectInputEvent`, falling back cleanly to `adb shell input`."""
        t0 = time.perf_counter()
        fu = self._fastui
        if (
            fu is not None
            and fu.daemon_active
            and fu.supports_v2
            and self.config.ui.use_fastui
            and self.config.ui.fastui_daemon
        ):
            try:
                if fu.inject_tap(x, y, duration_ms=long_press_ms, auto_start=False, cancel_token=cancel_token):
                    return round((time.perf_counter() - t0) * 1000.0, 2)
            except TaskCancelledError:
                raise
            except AdbTransportError as exc:
                if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                    self.invalidate_ui_cache()
                    raise
            except Exception:
                pass
        res = _tap(self.transport, serial, x, y, long_press_ms=long_press_ms, cancel_token=cancel_token)
        return res.elapsed_ms

    def _fast_swipe_locked(
        self,
        serial: str,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        duration_ms: int = 280,
        hold_ms: int = 0,
        cancel_token: CancelLike | None = None,
    ) -> float:
        """Dispatch swipe or drag-and-drop via warm `TspiCtrl` `injectInputEvent`, falling back cleanly to `input`."""
        t0 = time.perf_counter()
        fu = self._fastui
        if (
            fu is not None
            and fu.daemon_active
            and fu.supports_v2
            and self.config.ui.use_fastui
            and self.config.ui.fastui_daemon
        ):
            try:
                if fu.inject_swipe(
                    x1, y1, x2, y2, duration_ms=duration_ms, hold_ms=hold_ms, auto_start=False, cancel_token=cancel_token
                ):
                    return round((time.perf_counter() - t0) * 1000.0, 2)
            except TaskCancelledError:
                raise
            except AdbTransportError as exc:
                if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                    self.invalidate_ui_cache()
                    raise
            except Exception:
                pass
        if hold_ms > 0:
            res = _drag_and_drop(
                self.transport, serial, x1, y1, x2, y2, duration_ms=duration_ms, cancel_token=cancel_token
            )
        else:
            res = _swipe(
                self.transport, serial, x1, y1, x2, y2, duration_ms=duration_ms, cancel_token=cancel_token
            )
        return res.elapsed_ms

    def _fast_key_locked(
        self,
        serial: str,
        kc: str,
        *,
        long_press: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> float:
        """Dispatch key event via `<25 ms` warm `TspiCtrl` `injectInputEvent`, falling back cleanly to `input keyevent`."""
        t0 = time.perf_counter()
        fu = self._fastui
        kc_int = keycode_to_int(kc)
        if (
            not long_press
            and fu is not None
            and fu.daemon_active
            and fu.supports_v2
            and kc_int is not None
            and self.config.ui.use_fastui
            and self.config.ui.fastui_daemon
        ):
            try:
                if fu.inject_key(kc_int, long_press_ms=0, auto_start=False, cancel_token=cancel_token):
                    return round((time.perf_counter() - t0) * 1000.0, 2)
            except TaskCancelledError:
                raise
            except AdbTransportError as exc:
                if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                    self.invalidate_ui_cache()
                    raise
            except Exception:
                pass
        res = _keyevent(self.transport, serial, kc, long_press=long_press, cancel_token=cancel_token)
        return res.elapsed_ms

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
            st_ts = time.monotonic()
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

            action_kind = "long_press" if eff_lp > 0 else "tap"
            self.guard.check_or_raise(
                action_kind=action_kind,
                action_target=target_str,
                state=st,
                target_element=target_el,
                covering_elements=covering_els,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            self._verify_toctou_window_locked(
                st,
                action_kind=action_kind,
                action_target=target_str,
                check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
                cancel_token=cancel_token,
            )

            before_ui = guard_ui or self._ui_cache
            elapsed_ms = self._fast_tap_locked(serial, px, py, long_press_ms=eff_lp, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": action_kind,
                "x": px,
                "y": py,
                "elapsed_ms": elapsed_ms,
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
            st_ts = time.monotonic()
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
            self._verify_toctou_window_locked(
                st,
                action_kind="double_tap",
                action_target=target_str,
                check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
                cancel_token=cancel_token,
            )

            before_ui = guard_ui or self._ui_cache
            fu = self._fastui
            if (
                fu is not None
                and fu.daemon_active
                and fu.supports_v2
                and self.config.ui.use_fastui
                and self.config.ui.fastui_daemon
            ):
                t_dt = time.perf_counter()
                ok1 = False
                ok2 = False
                try:
                    ok1 = fu.inject_tap(px, py, auto_start=False, cancel_token=cancel_token)
                    if ok1:
                        cancellable_sleep(cancel_token, eff_gap / 1000.0)
                        ok2 = fu.inject_tap(px, py, auto_start=False, cancel_token=cancel_token)
                except TaskCancelledError:
                    raise
                except AdbTransportError as exc:
                    if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                        self.invalidate_ui_cache()
                        raise
                except Exception:
                    pass
                if ok1 and ok2:
                    dt_elapsed = round((time.perf_counter() - t_dt) * 1000.0, 2)
                elif ok1:
                    _tap(self.transport, serial, px, py, cancel_token=cancel_token)
                    dt_elapsed = round((time.perf_counter() - t_dt) * 1000.0, 2)
                else:
                    dt_elapsed = _double_tap(
                        self.transport, serial, px, py, interval_ms=eff_gap, cancel_token=cancel_token
                    ).elapsed_ms
            else:
                dt_elapsed = _double_tap(
                    self.transport, serial, px, py, interval_ms=eff_gap, cancel_token=cancel_token
                ).elapsed_ms
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "double_tap",
                "x": px,
                "y": py,
                "interval_ms": eff_gap,
                "elapsed_ms": dt_elapsed,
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
            st_ts = time.monotonic()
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
            self._verify_toctou_window_locked(
                st,
                action_kind="swipe",
                action_target=target_str,
                check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
                cancel_token=cancel_token,
            )

            before_ui = guard_ui or self._ui_cache
            elapsed_ms = self._fast_swipe_locked(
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
                "elapsed_ms": elapsed_ms,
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
            st_ts = time.monotonic()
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
            self._verify_toctou_window_locked(
                st,
                action_kind="drag_and_drop",
                action_target=f"{sx1},{sy1}->{sx2},{sy2}",
                check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
                cancel_token=cancel_token,
            )

            before_ui = guard_ui or self._ui_cache
            elapsed_ms = self._fast_swipe_locked(
                serial,
                sx1,
                sy1,
                sx2,
                sy2,
                duration_ms=eff_dur,
                hold_ms=300,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "drag_and_drop",
                "from": [sx1, sy1],
                "to": [sx2, sy2],
                "duration_ms": eff_dur,
                "elapsed_ms": elapsed_ms,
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
            st_ts = time.monotonic()
            guard_ui = self._ui_cache if is_escape else self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="key",
                action_target=kc,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            self._verify_toctou_window_locked(
                st,
                action_kind="key",
                action_target=kc,
                check_needed=(not is_escape and (confirm_token is not None or (time.monotonic() - st_ts) > 0.08)),
                cancel_token=cancel_token,
            )
            before_ui = guard_ui or self._ui_cache
            elapsed_ms = self._fast_key_locked(serial, kc, long_press=long_press, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "key",
                "keycode": kc,
                "elapsed_ms": elapsed_ms,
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
            st_ts = time.monotonic()
            guard_ui = self._ensure_ui_for_guard(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="key_combo",
                action_target="+".join(resolved),
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            self._verify_toctou_window_locked(
                st,
                action_kind="key_combo",
                action_target="+".join(resolved),
                check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
                cancel_token=cancel_token,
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
            st_ts = time.monotonic()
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
            # When typing into the focused field with IME hidden, stale cached UI (>50 ms old) can mask
            # both asynchronous focus loss and newly popped sensitive/password dialogs; refresh BEFORE
            # ActionGuard, password detection, and TOCTOU verification so all three evaluate live UI.
            pre_guard_refreshed = False
            if (
                target_el is None
                and bool(text)
                and confirm_token is None
                and not st.ime_visible
                and guard_ui is not None
                and (time.monotonic() - guard_ui.timestamp) > 0.05
            ):
                guard_ui = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
                pre_guard_refreshed = True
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

            self._verify_toctou_window_locked(
                st,
                action_kind="input_text",
                action_target=f"{target_summary}:len={len(text)}{submit_tag}",
                check_needed=(
                    confirm_token is not None or pre_guard_refreshed or (time.monotonic() - st_ts) > 0.08
                ),
                cancel_token=cancel_token,
            )

            before_ui = guard_ui or self._ui_cache
            if target_el is not None:
                px, py = target_el.center
                self._fast_tap_locked(serial, px, py, cancel_token=cancel_token)
                cancellable_sleep(cancel_token, 0.12)

            # Hybrid zero-clipboard `ACTION_SET_TEXT` fast-path (self-verified via live readback).
            # Exclude password fields and FLAG_SECURE screens where readback is masked/unverifiable.
            is_pwd_or_secure = bool(
                st.flag_secure
                or (target_el is not None and target_el.password)
                or (guard_ui is not None and guard_ui.has_password_field())
            )
            res: InputResult | None = None
            fallback_clear_first = clear_first
            set_text_no_focus = False
            set_text_found_focus = False
            can_try_set_text = (
                strategy == "auto"
                and bool(text)
                and not is_pwd_or_secure
                and (clear_first or (target_el is not None and not target_el.text))
                and self._fastui is not None
                and self._fastui.daemon_active
                and self._fastui.supports_v2
                and self.config.ui.use_fastui
                and self.config.ui.fastui_daemon
            )
            if can_try_set_text:
                assert self._fastui is not None
                t_in = time.perf_counter()
                try:
                    st_out = self._fastui.set_text(text, auto_start=False, cancel_token=cancel_token)
                except TaskCancelledError:
                    raise
                except AdbTransportError as exc:
                    if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                        self.invalidate_ui_cache()
                        raise
                    st_out = None
                except Exception:
                    st_out = None
                if st_out is not None:
                    st_ok, readback = st_out
                    if st_ok:
                        set_text_found_focus = True
                    else:
                        # ACTION_SET_TEXT returned false (e.g. a non-editable FrameLayout/WebView container
                        # holds FOCUS_INPUT while no text box is actually focused).
                        set_text_no_focus = True
                    # Self-verify: require exact unmasked readback match
                    if st_ok and readback == text:
                        if submit:
                            self._fast_key_locked(serial, "KEYCODE_ENTER", cancel_token=cancel_token)
                        res = InputResult(
                            strategy="tspi_ctrl_set_text",
                            char_count=len(text),
                            submitted=submit,
                            cleared_first=clear_first,
                            elapsed_ms=round((time.perf_counter() - t_in) * 1000.0, 2),
                        )
                    elif st_ok:
                        # ACTION_SET_TEXT returned true (possibly mutating synchronously or asynchronously);
                        # force clear before fallback so clipboard/ADB input never duplicates text.
                        fallback_clear_first = True
                elif self._fastui.last_set_text_no_focus:
                    set_text_no_focus = True

            if res is None:
                # Fail closed instead of silently pasting into thin air when no target element was passed
                # and no input field holds focus (e.g. ColorOS warm-reopened global search box or Settings container).
                if (
                    target_el is None
                    and bool(text)
                    and not is_pwd_or_secure
                    and confirm_token is None
                    and not st.ime_visible
                    and not set_text_found_focus
                ):
                    scr_w = st.width or caps.width
                    scr_h = st.height or caps.height
                    check_ui = guard_ui
                    refreshed_after_guard = False
                    # If live TspiCtrl findFocus/SET_TEXT failed contradicting guard_ui, re-dump live UI.
                    if set_text_no_focus and (
                        check_ui is None or check_ui.has_focused_input(screen_width=scr_w, screen_height=scr_h)
                    ):
                        check_ui = self.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
                        refreshed_after_guard = True
                    # Unified focus verification: respect text_omitted, is_sparse, and genuine focused input controls
                    # (excluding layout/scroll/WebView containers while keeping custom non-EditText input Views).
                    if (
                        check_ui is not None
                        and not check_ui.text_omitted
                        and not check_ui.is_sparse
                        and bool(check_ui.elements)
                        and not check_ui.has_focused_input(screen_width=scr_w, screen_height=scr_h)
                    ):
                        reason = (
                            "TspiCtrl findFocus/SET_TEXT found no editable focus, ime_visible=False"
                            if set_text_no_focus
                            else "ime_visible=False and no focused input element"
                        )
                        raise ElementNotFoundError(
                            f"No focused input field detected ({reason}); "
                            "pass ref/locator_text/desc/res_id or tap an input box before calling input_text.",
                            details={"stage": "no_focused_input", "ime_visible": False},
                        )
                    # If live UI was refreshed after ActionGuard and input will proceed, re-verify TOCTOU FIRST
                    # (live state + allow_callback=False per H4), then re-check ActionGuard fail-closed on check_ui.
                    if refreshed_after_guard and check_ui is not None:
                        self._verify_toctou_window_locked(
                            st,
                            action_kind="input_text",
                            action_target=f"{target_summary}:len={len(text)}{submit_tag}",
                            check_needed=True,
                            cancel_token=cancel_token,
                        )
                        self.guard.check_or_raise(
                            action_kind="input_text",
                            action_target=f"{target_summary}:len={len(text)}{submit_tag}",
                            state=st,
                            target_element=target_el,
                            covering_elements=covering_els,
                            ui_snapshot=check_ui,
                            submit=submit,
                            binding_extra=f"sha256={text_hash}|clear={int(clear_first)}|submit={int(submit)}",
                            confirm_token=confirm_token,
                            allow_callback=False,
                        )
                res = _input_text(
                    self.transport,
                    serial,
                    text,
                    strategy=strategy,
                    capabilities=caps,
                    state=st,
                    clear_first=fallback_clear_first,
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
        clear_task: bool = True,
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
            res = _open_global_search(
                self.transport,
                serial,
                clear_task=clear_task,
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
                use_tspi_ctrl_shot=base.use_tspi_ctrl_shot,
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
                fastui_session=(self._fastui if self.config.ui.use_fastui else None),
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
    def _ui_layout_signature(snap: UiSnapshot) -> tuple[tuple[str, str, str, int, int, int, int], ...]:
        """Quantized (8px) 2D layout signature for detecting active vertical or horizontal fling inertia (H2)."""
        return _ui_layout_signature_impl(snap)

    def _wait_event_quiet_best_effort(
        self,
        *,
        quiet_ms: int = 120,
        timeout_ms: int = 500,
        cancel_token: CancelLike | None = None,
    ) -> bool:
        """Best-effort event-driven quiescence gate via warm `TspiCtrl` daemon; returns False if unavailable."""
        with self._mu:
            fu = self._fastui
        if fu is None or not getattr(fu, "daemon_active", False):
            return False
        wait_fn = getattr(fu, "wait_quiet", None)
        if not callable(wait_fn):
            return False
        try:
            return bool(wait_fn(quiet_ms=quiet_ms, timeout_ms=timeout_ms, cancel_token=cancel_token))
        except TaskCancelledError:
            raise
        except Exception:
            return False

    def _wait_ui_settled(
        self,
        *,
        settle_sec: float,
        max_checks: int = 6,
        poll_sec: float = 0.12,
        cancel_token: CancelLike | None = None,
    ) -> UiSnapshot:
        """Wait until consecutive UI dumps have identical 8px-quantized layout (eliminates 120Hz fling drift, H2)."""
        return _wait_ui_settled_impl(
            self,
            settle_sec=settle_sec,
            max_checks=max_checks,
            poll_sec=poll_sec,
            cancel_token=cancel_token,
        )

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
        return _scroll_find_impl(
            self,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            direction=direction,
            max_swipes=max_swipes,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            settle_sec=settle_sec,
            tap_on_found=tap_on_found,
            observe_after=observe_after,
            cancel_token=cancel_token,
        )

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
        return _collect_list_impl(
            self,
            direction=direction,
            max_pages=max_pages,
            max_items=max_items,
            max_chars=max_chars,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            settle_sec=settle_sec,
            clickable_only=clickable_only,
            cancel_token=cancel_token,
        )

    @staticmethod
    def _validate_plan_expect(expect: dict[str, Any], step_i: int) -> dict[str, Any]:
        return _validate_plan_expect_impl(expect, step_i)

    def _check_plan_expect(
        self,
        expect: dict[str, Any],
        *,
        cancel_token: CancelLike | None,
    ) -> tuple[bool, dict[str, Any]]:
        return _check_plan_expect_impl(self, expect, cancel_token=cancel_token)

    @staticmethod
    def _matches_nonfinal_irreversible_text(text: str, desc: str, res_id: str) -> str | None:
        return _matches_nonfinal_irreversible_text_impl(text, desc, res_id)

    def run_plan(
        self,
        steps: Sequence[dict[str, Any]],
        *,
        settle_sec: float = 0.25,
        observe_after: str = "diff",
        max_steps: int = 5,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Execute a controlled speculative micro-plan (2-3 steps typical, hard cap 5) under 5 safety laws."""
        return _run_plan_impl(
            self,
            steps,
            settle_sec=settle_sec,
            observe_after=observe_after,
            max_steps=max_steps,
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
        return _finalize_plan_result_impl(
            self,
            ok=ok,
            total_steps=total_steps,
            completed_steps=completed_steps,
            failed_step_index=failed_step_index,
            error=error,
            message=message,
            step_results=step_results,
            observe_after=observe_after,
            before_state=before_state,
            before_ui=before_ui,
            started_at=started_at,
            cancel_token=cancel_token,
        )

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
                "echo ext_sr=$( (ps -A -o ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E '(^|/|[[:space:]])[s]creenrecord($|[[:space:]])' | wc -l )",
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
