"""High-level `PhoneController` facade tying transport, perception, input, guardrails, and lifecycle."""

from __future__ import annotations

import atexit
import math
import signal
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Sequence

from ._controller_input import (
    clipboard_clear_impl as _clipboard_clear_impl,
    clipboard_get_impl as _clipboard_get_impl,
    clipboard_set_impl as _clipboard_set_impl,
    double_tap_impl as _double_tap_impl,
    drag_and_drop_impl as _drag_and_drop_impl,
    fast_key_locked_impl as _fast_key_locked_impl,
    fast_swipe_locked_impl as _fast_swipe_locked_impl,
    fast_tap_locked_impl as _fast_tap_locked_impl,
    input_text_impl as _input_text_impl,
    key_combo_impl as _key_combo_impl,
    key_impl as _key_impl,
    resolve_pixel_point_impl as _resolve_pixel_point_impl,
    resolve_tap_target_impl as _resolve_tap_target_impl,
    resolve_target_element_impl as _resolve_target_element_impl,
    swipe_impl as _swipe_impl,
    tap_impl as _tap_impl,
    verify_live_ref_target_impl as _verify_live_ref_target_impl,
    verify_toctou_window_locked_impl as _verify_toctou_window_locked_impl,
)
from ._controller_observe import (
    attach_post_observe_locked_impl as _attach_post_observe_locked_impl,
    dump_ui_unlocked_impl as _dump_ui_unlocked_impl,
    observe_impl as _observe_impl,
    observe_roi_impl as _observe_roi_impl,
    screenshot_impl as _screenshot_impl,
    ui_tree_impl as _ui_tree_impl,
)
from ._controller_system import (
    doctor_impl as _doctor_impl,
    launch_app_impl as _launch_app_impl,
    list_apps_impl as _list_apps_impl,
    open_deeplink_impl as _open_deeplink_impl,
    open_global_search_impl as _open_global_search_impl,
    open_setting_impl as _open_setting_impl,
    open_url_impl as _open_url_impl,
    statusbar_impl as _statusbar_impl,
    stop_app_impl as _stop_app_impl,
    wait_for_impl as _wait_for_impl,
)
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
from .config import (
    DEFAULT_FASTUI_DAEMON_ACTIVE_IDLE_SEC,
    DEFAULT_FASTUI_DAEMON_POST_TASK_IDLE_SEC,
    PhoneConfig,
    UiBudgetConfig,
    get_runtime_dir,
)
from .discovery import (
    DeviceInfo,
    DeviceLock,
    PhoneCapabilities,
    probe_capabilities,
    select_device,
)
from .exceptions import TaskCancelledError
from .fastui_dex import FastUiSession
from .guard import ActionGuard, HumanConfirmCallback
from .input_engine import (
    _require_int,
    get_clipboard_text as _get_clipboard_text,
    input_text as _input_text,
)
from .screenshot import FastcapSession, ScreenshotResult
from .state import ScreenState, query_screen_state
from .system_ops import (
    ImeState,
    SystemInfo,
    list_app_functions as _list_app_functions,
    list_safe_deeplinks,
    query_ime_state,
    query_system_info,
)
from .transport import AdbTransport, CancelLike
from .ui_tree import UiElement, UiSnapshot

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

    # ------------------------------------------------------------------
    # Session lifecycle, locking, and cache management
    # ------------------------------------------------------------------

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

    @staticmethod
    def _require_non_neg_int(val: Any, name: str) -> int:
        return _require_int(val, name, min_val=0)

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

    # ------------------------------------------------------------------
    # Perception & telemetry (delegated to `_controller_observe`)
    # ------------------------------------------------------------------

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
        return _screenshot_impl(
            self,
            output_path,
            max_width=max_width,
            image_format=image_format,
            jpeg_quality=jpeg_quality,
            include_base64=include_base64,
            max_inline_bytes=max_inline_bytes,
            use_fastcap=use_fastcap,
            cancel_token=cancel_token,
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
        return _dump_ui_unlocked_impl(
            self,
            serial,
            mode=mode,
            budget=budget,
            fastui=fastui,
            cancel_token=cancel_token,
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
        return _ui_tree_impl(
            self,
            mode=mode,
            max_nodes=max_nodes,
            max_chars=max_chars,
            force_refresh=force_refresh,
            cancel_token=cancel_token,
        )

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
        return _observe_impl(
            self,
            ObservationResult,
            include_screenshot=include_screenshot,
            ui_mode=ui_mode,
            output_path=output_path,
            max_width=max_width,
            include_base64=include_base64,
            max_inline_bytes=max_inline_bytes,
            max_nodes=max_nodes,
            max_chars=max_chars,
            force_refresh=force_refresh,
            annotate_som=annotate_som,
            cancel_token=cancel_token,
        )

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
        return _attach_post_observe_locked_impl(
            self,
            out,
            observe_after=observe_after,
            settle_sec=settle_sec,
            before_state=before_state,
            before_ui=before_ui,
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
        return _observe_roi_impl(
            self,
            roi,
            output_path=output_path,
            max_width=max_width,
            include_base64=include_base64,
            max_inline_bytes=max_inline_bytes,
            annotate_som=annotate_som,
            max_elements_chars=max_elements_chars,
            cancel_token=cancel_token,
        )

    # ------------------------------------------------------------------
    # Touch, gestures, keys, clipboard, and text input (`_controller_input`)
    # ------------------------------------------------------------------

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
        return _resolve_target_element_impl(
            self,
            ref=ref,
            expected_epoch=expected_epoch,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            cancel_token=cancel_token,
        )

    def _verify_live_ref_target(self, ref: int, target_el: UiElement, guard_ui: UiSnapshot | None) -> None:
        _verify_live_ref_target_impl(self, ref, target_el, guard_ui)

    def _verify_toctou_window_locked(
        self,
        expected_state: ScreenState,
        *,
        action_kind: str,
        action_target: str,
        check_needed: bool,
        cancel_token: CancelLike | None,
    ) -> None:
        _verify_toctou_window_locked_impl(
            self,
            expected_state,
            action_kind=action_kind,
            action_target=action_target,
            check_needed=check_needed,
            cancel_token=cancel_token,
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
        return _fast_tap_locked_impl(self, serial, x, y, long_press_ms=long_press_ms, cancel_token=cancel_token)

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
        return _fast_swipe_locked_impl(
            self, serial, x1, y1, x2, y2, duration_ms=duration_ms, hold_ms=hold_ms, cancel_token=cancel_token
        )

    def _fast_key_locked(
        self,
        serial: str,
        kc: str,
        *,
        long_press: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> float:
        return _fast_key_locked_impl(self, serial, kc, long_press=long_press, cancel_token=cancel_token)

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
        return _resolve_tap_target_impl(
            self,
            action_name=action_name,
            x=x,
            y=y,
            ref=ref,
            expected_epoch=expected_epoch,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            normalized=normalized,
            state=state,
            cancel_token=cancel_token,
        )

    def _resolve_pixel_point(
        self,
        x: float,
        y: float,
        *,
        normalized: bool,
        state: ScreenState,
        cancel_token: CancelLike | None = None,
    ) -> tuple[int, int]:
        return _resolve_pixel_point_impl(self, x, y, normalized=normalized, state=state, cancel_token=cancel_token)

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
        return _tap_impl(
            self,
            x=x,
            y=y,
            ref=ref,
            expected_epoch=expected_epoch,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            normalized=normalized,
            long_press_ms=long_press_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _double_tap_impl(
            self,
            x=x,
            y=y,
            ref=ref,
            expected_epoch=expected_epoch,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            normalized=normalized,
            interval_ms=interval_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _swipe_impl(
            self,
            x1=x1,
            y1=y1,
            x2=x2,
            y2=y2,
            normalized=normalized,
            direction=direction,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _drag_and_drop_impl(
            self,
            x1,
            y1,
            x2,
            y2,
            normalized=normalized,
            duration_ms=duration_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _key_impl(
            self,
            key,
            long_press=long_press,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _key_combo_impl(
            self,
            keys,
            hold_ms=hold_ms,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
        )

    def clipboard_get(
        self,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Read current Android clipboard text (guard-checked on secure/payment screens)."""
        return _clipboard_get_impl(
            self,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
            get_clipboard_text_fn=_get_clipboard_text,
        )

    def clipboard_set(
        self,
        text: str,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Write UTF-8/Chinese text to Android primary clipboard (guard-checked)."""
        return _clipboard_set_impl(self, text, confirm_token=confirm_token, cancel_token=cancel_token)

    def clipboard_clear(
        self,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Clear Android primary clipboard (guard-checked)."""
        return _clipboard_clear_impl(self, confirm_token=confirm_token, cancel_token=cancel_token)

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
        return _input_text_impl(
            self,
            text,
            ref=ref,
            expected_epoch=expected_epoch,
            locator_text=locator_text,
            desc=desc,
            res_id=res_id,
            strategy=strategy,
            clear_first=clear_first,
            submit=submit,
            clear_clipboard_after=clear_clipboard_after,
            restore_clipboard=restore_clipboard,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
            input_text_fn=_input_text,
        )

    # ------------------------------------------------------------------
    # Apps, system intents, telemetry, waits, and diagnostics (`_controller_system`)
    # ------------------------------------------------------------------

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
        return _launch_app_impl(
            self,
            app_or_package,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _stop_app_impl(
            self,
            app_or_package,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _list_apps_impl(
            self,
            query=query,
            third_party_only=third_party_only,
            limit=limit,
            cancel_token=cancel_token,
        )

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
        return _open_deeplink_impl(
            self,
            app,
            route,
            params,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _open_url_impl(
            self,
            url,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _open_setting_impl(
            self,
            setting,
            package=package,
            clear_top=clear_top,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _open_global_search_impl(
            self,
            clear_task=clear_task,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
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
        return _statusbar_impl(
            self,
            panel,
            observe_after=observe_after,
            settle_sec=settle_sec,
            confirm_token=confirm_token,
            cancel_token=cancel_token,
        )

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

    # ------------------------------------------------------------------
    # Scroll loops and speculative micro-plans (`_scroll_ops`, `_plan_runner`)
    # ------------------------------------------------------------------

    @staticmethod
    def _ui_layout_signature(snap: UiSnapshot) -> tuple[tuple[str, str, str, int, int, int, int], ...]:
        """Quantized (8px) 2D layout signature for detecting active vertical or horizontal fling inertia (H2)."""
        return _ui_layout_signature_impl(snap)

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
        return _wait_for_impl(
            self,
            text=text,
            desc=desc,
            res_id=res_id,
            package=package,
            exact=exact,
            timeout_sec=timeout_sec,
            poll_interval_sec=poll_interval_sec,
            cancel_token=cancel_token,
        )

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
        return _doctor_impl(
            self,
            run_screenshot_test=run_screenshot_test,
            cancel_token=cancel_token,
        )
