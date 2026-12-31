"""Target resolution, TOCTOU lock, touch/key/swipe gestures, clipboard, and text input for `PhoneController`."""

from __future__ import annotations

import hashlib
import math
import time
from typing import TYPE_CHECKING, Any, Callable, Sequence

from .exceptions import (
    AdbTransportError,
    ElementNotFoundError,
    StaleElementError,
    TaskCancelledError,
)
from .guard import SAFE_ESCAPE_KEYS
from .input_engine import (
    InputResult,
    clear_clipboard as _clear_clipboard,
    compute_direction_swipe,
    double_tap as _double_tap,
    drag_and_drop as _drag_and_drop,
    get_clipboard_text as _default_get_clipboard_text,
    input_text as _default_input_text,
    key_combo as _key_combo,
    keycode_to_int,
    keyevent as _keyevent,
    resolve_keycode,
    set_clipboard_text as _set_clipboard_text,
    swipe as _swipe,
    tap as _tap,
)
from .state import ScreenState
from .tasks import cancellable_sleep
from .transport import CancelLike
from .ui_tree import UiElement, UiSnapshot

if TYPE_CHECKING:
    from .controller import PhoneController


def resolve_target_element_impl(
    ctrl: PhoneController,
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
        snap = ctrl._ui_cache
        if snap is None:
            raise StaleElementError(
                f"UI element ref #{ref} is stale or has no active snapshot (call observe first).",
                details={"ref": ref, "expected_epoch": expected_epoch, "current_epoch": ctrl._ui_epoch},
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

    snap = ctrl.ui_tree(mode="full", cancel_token=cancel_token)
    matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
    if not matches:
        # Force fresh dump once in case cache was stale
        snap = ctrl.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
        matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
    if not matches:
        raise ElementNotFoundError(
            f"No UI element matched locator (text={text!r}, desc={desc!r}, res_id={res_id!r}).",
            details={"text": text, "desc": desc, "res_id": res_id},
        )
    # Prefer clickable/editable match first
    matches.sort(key=lambda e: (0 if (e.clickable or e.editable) else 1, e.area))
    return matches[0]


def verify_live_ref_target_impl(
    ctrl: PhoneController,
    ref: int,
    target_el: UiElement,
    guard_ui: UiSnapshot | None,
) -> None:
    """Prevent TOCTOU on stale `#ref` targets when a fresh live `guard_ui` was captured (C2)."""
    if guard_ui is None or guard_ui is ctrl._ui_cache:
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


def verify_toctou_window_locked_impl(
    ctrl: PhoneController,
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
    live_st = ctrl.state(cancel_token=cancel_token)
    if (
        live_st.package == expected_state.package
        and live_st.focused_window == expected_state.focused_window
        and live_st.flag_secure == expected_state.flag_secure
    ):
        return
    risk, _reasons = ctrl.guard.assess_risk(
        action_kind=action_kind,
        action_target=action_target,
        state=live_st,
    )
    if risk != "none":
        ctrl.guard.check_or_raise(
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


def fast_tap_locked_impl(
    ctrl: PhoneController,
    serial: str,
    x: int,
    y: int,
    *,
    long_press_ms: int = 0,
    cancel_token: CancelLike | None = None,
) -> float:
    """Dispatch tap via `<25 ms` warm `TspiCtrl` `injectInputEvent`, falling back cleanly to `adb shell input`."""
    t0 = time.perf_counter()
    fu = ctrl._fastui
    if (
        fu is not None
        and fu.daemon_active
        and fu.supports_v2
        and ctrl.config.ui.use_fastui
        and ctrl.config.ui.fastui_daemon
    ):
        try:
            if fu.inject_tap(x, y, duration_ms=long_press_ms, auto_start=False, cancel_token=cancel_token):
                return round((time.perf_counter() - t0) * 1000.0, 2)
        except TaskCancelledError:
            raise
        except AdbTransportError as exc:
            if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                ctrl.invalidate_ui_cache()
                raise
        except Exception:
            pass
    res = _tap(ctrl.transport, serial, x, y, long_press_ms=long_press_ms, cancel_token=cancel_token)
    return res.elapsed_ms


def fast_swipe_locked_impl(
    ctrl: PhoneController,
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
    fu = ctrl._fastui
    if (
        fu is not None
        and fu.daemon_active
        and fu.supports_v2
        and ctrl.config.ui.use_fastui
        and ctrl.config.ui.fastui_daemon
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
                ctrl.invalidate_ui_cache()
                raise
        except Exception:
            pass
    if hold_ms > 0:
        res = _drag_and_drop(
            ctrl.transport, serial, x1, y1, x2, y2, duration_ms=duration_ms, cancel_token=cancel_token
        )
    else:
        res = _swipe(
            ctrl.transport, serial, x1, y1, x2, y2, duration_ms=duration_ms, cancel_token=cancel_token
        )
    return res.elapsed_ms


def fast_key_locked_impl(
    ctrl: PhoneController,
    serial: str,
    kc: str,
    *,
    long_press: bool = False,
    cancel_token: CancelLike | None = None,
) -> float:
    """Dispatch key event via `<25 ms` warm `TspiCtrl` `injectInputEvent`, falling back cleanly to `input keyevent`."""
    t0 = time.perf_counter()
    fu = ctrl._fastui
    kc_int = keycode_to_int(kc)
    if (
        not long_press
        and fu is not None
        and fu.daemon_active
        and fu.supports_v2
        and kc_int is not None
        and ctrl.config.ui.use_fastui
        and ctrl.config.ui.fastui_daemon
    ):
        try:
            if fu.inject_key(kc_int, long_press_ms=0, auto_start=False, cancel_token=cancel_token):
                return round((time.perf_counter() - t0) * 1000.0, 2)
        except TaskCancelledError:
            raise
        except AdbTransportError as exc:
            if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                ctrl.invalidate_ui_cache()
                raise
        except Exception:
            pass
    res = _keyevent(ctrl.transport, serial, kc, long_press=long_press, cancel_token=cancel_token)
    return res.elapsed_ms


def resolve_tap_target_impl(
    ctrl: PhoneController,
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
        target_el = ctrl._resolve_target_element(
            ref=ref,
            expected_epoch=expected_epoch,
            text=text,
            desc=desc,
            res_id=res_id,
            exact=exact,
            cancel_token=cancel_token,
        )
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token, preserve_cache=(ref is not None))
        if ref is not None:
            ctrl._verify_live_ref_target(ref, target_el, guard_ui)
        px, py = target_el.center
        covering_els = guard_ui.elements_at(px, py) if guard_ui is not None else []
        return px, py, f"ref:{target_el.ref}:{target_el.label}", target_el, guard_ui, covering_els
    if x is not None and y is not None:
        px, py = ctrl._resolve_pixel_point(x, y, normalized=normalized, state=state, cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        covering_els = guard_ui.elements_at(px, py) if guard_ui is not None else []
        target_el = covering_els[0] if covering_els else None
        return px, py, f"{px},{py}", target_el, guard_ui, covering_els
    raise ValueError(f"{action_name} requires either (x, y), ref, or text/desc/res_id locator")


def resolve_pixel_point_impl(
    ctrl: PhoneController,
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
        w = state.width or ctrl.capabilities(cancel_token=cancel_token).width or 1080
        h = state.height or ctrl.capabilities(cancel_token=cancel_token).height or 2400
        px = min(max(0, w - 1), int(round(xf * (w - 1))))
        py = min(max(0, h - 1), int(round(yf * (h - 1))))
        return px, py
    px, py = int(round(xf)), int(round(yf))
    if px < 0 or py < 0:
        raise ValueError(f"Pixel coordinates must be non-negative, got ({px}, {py})")
    return px, py


def tap_impl(
    ctrl: PhoneController,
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
    raw_lp = ctrl._require_non_neg_int(long_press_ms, "long_press_ms")
    eff_lp = max(100, min(10000, raw_lp)) if raw_lp > 0 else 0
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        px, py, target_str, target_el, guard_ui, covering_els = ctrl._resolve_tap_target(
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
        ctrl.guard.check_or_raise(
            action_kind=action_kind,
            action_target=target_str,
            state=st,
            target_element=target_el,
            covering_elements=covering_els,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind=action_kind,
            action_target=target_str,
            check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
            cancel_token=cancel_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        elapsed_ms = ctrl._fast_tap_locked(serial, px, py, long_press_ms=eff_lp, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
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
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def double_tap_impl(
    ctrl: PhoneController,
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
    raw_gap = ctrl._require_non_neg_int(interval_ms, "interval_ms")
    eff_gap = max(20, min(400, raw_gap))
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        px, py, target_str, target_el, guard_ui, covering_els = ctrl._resolve_tap_target(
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

        ctrl.guard.check_or_raise(
            action_kind="double_tap",
            action_target=target_str,
            state=st,
            target_element=target_el,
            covering_elements=covering_els,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind="double_tap",
            action_target=target_str,
            check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
            cancel_token=cancel_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        fu = ctrl._fastui
        if (
            fu is not None
            and fu.daemon_active
            and fu.supports_v2
            and ctrl.config.ui.use_fastui
            and ctrl.config.ui.fastui_daemon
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
                    ctrl.invalidate_ui_cache()
                    raise
            except Exception:
                pass
            if ok1 and ok2:
                dt_elapsed = round((time.perf_counter() - t_dt) * 1000.0, 2)
            elif ok1:
                _tap(ctrl.transport, serial, px, py, cancel_token=cancel_token)
                dt_elapsed = round((time.perf_counter() - t_dt) * 1000.0, 2)
            else:
                dt_elapsed = _double_tap(
                    ctrl.transport, serial, px, py, interval_ms=eff_gap, cancel_token=cancel_token
                ).elapsed_ms
        else:
            dt_elapsed = _double_tap(
                ctrl.transport, serial, px, py, interval_ms=eff_gap, cancel_token=cancel_token
            ).elapsed_ms
        ctrl.invalidate_ui_cache()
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
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def swipe_impl(
    ctrl: PhoneController,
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
    raw_dur = ctrl._require_non_neg_int(duration_ms, "duration_ms")
    eff_dur = max(30, min(10000, raw_dur))
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        if direction is not None:
            w = st.width or ctrl.capabilities(cancel_token=cancel_token).width or 1080
            h = st.height or ctrl.capabilities(cancel_token=cancel_token).height or 2400
            sx1, sy1, sx2, sy2 = compute_direction_swipe(direction, w, h, distance_ratio=distance_ratio)
            target_str = f"dir:{direction}"
            swipe_span_px: float | None = None
        elif None not in (x1, y1, x2, y2):
            sx1, sy1 = ctrl._resolve_pixel_point(x1, y1, normalized=normalized, state=st, cancel_token=cancel_token)  # type: ignore[arg-type]
            sx2, sy2 = ctrl._resolve_pixel_point(x2, y2, normalized=normalized, state=st, cancel_token=cancel_token)  # type: ignore[arg-type]
            target_str = f"{sx1},{sy1}->{sx2},{sy2}"
            swipe_span_px = math.hypot(sx2 - sx1, sy2 - sy1)
        else:
            raise ValueError("swipe requires either direction or (x1, y1, x2, y2)")

        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        covering_els = guard_ui.elements_at(sx1, sy1) if (direction is None and guard_ui is not None) else []
        start_el = covering_els[0] if covering_els else None
        ctrl.guard.check_or_raise(
            action_kind="swipe",
            action_target=target_str,
            state=st,
            target_element=start_el,
            covering_elements=covering_els,
            ui_snapshot=guard_ui,
            swipe_span_px=swipe_span_px,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind="swipe",
            action_target=target_str,
            check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
            cancel_token=cancel_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        elapsed_ms = ctrl._fast_swipe_locked(
            serial,
            sx1,
            sy1,
            sx2,
            sy2,
            duration_ms=eff_dur,
            cancel_token=cancel_token,
        )
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {
            "ok": True,
            "action": "swipe",
            "from": [sx1, sy1],
            "to": [sx2, sy2],
            "duration_ms": eff_dur,
            "elapsed_ms": elapsed_ms,
        }
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def drag_and_drop_impl(
    ctrl: PhoneController,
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
    raw_dur = ctrl._require_non_neg_int(duration_ms, "duration_ms")
    eff_dur = max(100, min(15000, raw_dur))
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        sx1, sy1 = ctrl._resolve_pixel_point(x1, y1, normalized=normalized, state=st, cancel_token=cancel_token)
        sx2, sy2 = ctrl._resolve_pixel_point(x2, y2, normalized=normalized, state=st, cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        covering_els = guard_ui.elements_at(sx1, sy1) if guard_ui is not None else []
        start_el = covering_els[0] if covering_els else None

        ctrl.guard.check_or_raise(
            action_kind="drag_and_drop",
            action_target=f"{sx1},{sy1}->{sx2},{sy2}",
            state=st,
            target_element=start_el,
            covering_elements=covering_els,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind="drag_and_drop",
            action_target=f"{sx1},{sy1}->{sx2},{sy2}",
            check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
            cancel_token=cancel_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        elapsed_ms = ctrl._fast_swipe_locked(
            serial,
            sx1,
            sy1,
            sx2,
            sy2,
            duration_ms=eff_dur,
            hold_ms=300,
            cancel_token=cancel_token,
        )
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {
            "ok": True,
            "action": "drag_and_drop",
            "from": [sx1, sy1],
            "to": [sx2, sy2],
            "duration_ms": eff_dur,
            "elapsed_ms": elapsed_ms,
        }
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def key_impl(
    ctrl: PhoneController,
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
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    is_escape = kc.strip().lower() in SAFE_ESCAPE_KEYS
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        guard_ui = ctrl._ui_cache if is_escape else ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="key",
            action_target=kc,
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind="key",
            action_target=kc,
            check_needed=(not is_escape and (confirm_token is not None or (time.monotonic() - st_ts) > 0.08)),
            cancel_token=cancel_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        elapsed_ms = ctrl._fast_key_locked(serial, kc, long_press=long_press, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {
            "ok": True,
            "action": "key",
            "keycode": kc,
            "elapsed_ms": elapsed_ms,
        }
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def key_combo_impl(
    ctrl: PhoneController,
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
    raw_hold = ctrl._require_non_neg_int(hold_ms, "hold_ms")
    eff_hold = max(10, min(5000, raw_hold)) if raw_hold > 0 else 0
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    resolved = [resolve_keycode(k) for k in keys]
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="key_combo",
            action_target="+".join(resolved),
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        ctrl._verify_toctou_window_locked(
            st,
            action_kind="key_combo",
            action_target="+".join(resolved),
            check_needed=(confirm_token is not None or (time.monotonic() - st_ts) > 0.08),
            cancel_token=cancel_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = _key_combo(ctrl.transport, serial, resolved, hold_ms=eff_hold, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {
            "ok": True,
            "action": "key_combo",
            "keycodes": resolved,
            "elapsed_ms": res.elapsed_ms,
        }
        if eff_hold > 0:
            out["hold_ms"] = eff_hold
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def clipboard_get_impl(
    ctrl: PhoneController,
    *,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
    get_clipboard_text_fn: Callable[..., str | None] = _default_get_clipboard_text,
) -> dict[str, Any]:
    """Read current Android clipboard text (guard-checked on secure/payment screens)."""
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="clipboard_get",
            action_target="primary_clip",
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        if st.locked:
            return {"ok": True, "action": "clipboard_get", "text": None, "locked": True}
        text = get_clipboard_text_fn(ctrl.transport, serial, cancel_token=cancel_token)
        return {"ok": True, "action": "clipboard_get", "text": text, "locked": False}


def clipboard_set_impl(
    ctrl: PhoneController,
    text: str,
    *,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Write UTF-8/Chinese text to Android primary clipboard (guard-checked)."""
    if not isinstance(text, str):
        raise ValueError(f"clipboard_set text must be a string, got {type(text).__name__}")
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        clip_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        ctrl.guard.check_or_raise(
            action_kind="clipboard_set",
            action_target=f"len={len(text)}",
            state=st,
            ui_snapshot=guard_ui,
            binding_extra=f"sha256={clip_hash}",
            confirm_token=confirm_token,
        )
        _set_clipboard_text(ctrl.transport, serial, text, cancel_token=cancel_token)
        return {"ok": True, "action": "clipboard_set", "char_count": len(text)}


def clipboard_clear_impl(
    ctrl: PhoneController,
    *,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Clear Android primary clipboard (guard-checked)."""
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="clipboard_clear",
            action_target="primary_clip",
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        cleared = _clear_clipboard(ctrl.transport, serial, cancel_token=cancel_token)
        return {"ok": cleared, "action": "clipboard_clear"}


def input_text_impl(
    ctrl: PhoneController,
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
    input_text_fn: Callable[..., InputResult] = _default_input_text,
) -> dict[str, Any]:
    """Input Chinese/Unicode/ASCII text, optionally focusing a target element first."""
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        st_ts = time.monotonic()
        caps = ctrl.capabilities(cancel_token=cancel_token)

        target_el: UiElement | None = None
        if ref is not None or locator_text is not None or desc is not None or res_id is not None:
            target_el = ctrl._resolve_target_element(
                ref=ref,
                expected_epoch=expected_epoch,
                text=locator_text,
                desc=desc,
                res_id=res_id,
                cancel_token=cancel_token,
            )

        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token, preserve_cache=(ref is not None))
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
            guard_ui = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
            pre_guard_refreshed = True
        if ref is not None and target_el is not None:
            ctrl._verify_live_ref_target(ref, target_el, guard_ui)
        covering_els = (
            guard_ui.elements_at(*target_el.center)
            if (target_el is not None and guard_ui is not None)
            else []
        )
        target_summary = f"ref:{target_el.ref}" if target_el is not None else "focused_field"
        submit_tag = ":submit" if submit else ""
        text_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        ctrl.guard.check_or_raise(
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

        ctrl._verify_toctou_window_locked(
            st,
            action_kind="input_text",
            action_target=f"{target_summary}:len={len(text)}{submit_tag}",
            check_needed=(
                confirm_token is not None or pre_guard_refreshed or (time.monotonic() - st_ts) > 0.08
            ),
            cancel_token=cancel_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        if target_el is not None:
            px, py = target_el.center
            ctrl._fast_tap_locked(serial, px, py, cancel_token=cancel_token)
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
            and ctrl._fastui is not None
            and ctrl._fastui.daemon_active
            and ctrl._fastui.supports_v2
            and ctrl.config.ui.use_fastui
            and ctrl.config.ui.fastui_daemon
        )
        if can_try_set_text:
            assert ctrl._fastui is not None
            t_in = time.perf_counter()
            try:
                st_out = ctrl._fastui.set_text(text, auto_start=False, cancel_token=cancel_token)
            except TaskCancelledError:
                raise
            except AdbTransportError as exc:
                if exc.details.get("stage") == "tspi_ctrl_ambiguous_mutation":
                    ctrl.invalidate_ui_cache()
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
                        ctrl._fast_key_locked(serial, "KEYCODE_ENTER", cancel_token=cancel_token)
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
            elif ctrl._fastui.last_set_text_no_focus:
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
                    check_ui = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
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
                    ctrl._verify_toctou_window_locked(
                        st,
                        action_kind="input_text",
                        action_target=f"{target_summary}:len={len(text)}{submit_tag}",
                        check_needed=True,
                        cancel_token=cancel_token,
                    )
                    ctrl.guard.check_or_raise(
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
            res = input_text_fn(
                ctrl.transport,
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
        ctrl.invalidate_ui_cache()
        out = res.as_dict()
        out["ok"] = True
        if target_el is not None:
            out["element"] = target_el.compact_dict()
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )
