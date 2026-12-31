"""Perception, screenshot, parallel observe, and ROI capture helpers for `PhoneController`."""

from __future__ import annotations

import threading
import time
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Sequence

from .config import ScreenshotConfig, UiBudgetConfig
from .exceptions import AdbTransportError, TaskCancelledError
from .fastui_dex import FastUiSession
from .input_engine import _require_int
from .screenshot import (
    ScreenshotResult,
    capture_pil_image,
    capture_roi_screenshot,
    capture_screenshot,
    finalize_screenshot,
)
from .state import ScreenState, query_screen_state
from .tasks import CancellationToken, cancellable_sleep
from .transport import CancelLike
from .ui_tree import UiSnapshot, compute_ui_diff, dump_ui_tree

if TYPE_CHECKING:
    from .controller import ObservationResult, PhoneController


def screenshot_impl(
    ctrl: PhoneController,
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
    with ctrl._mu:
        serial = ctrl.serial
        caps = ctrl.capabilities(cancel_token=cancel_token)
        base = ctrl.config.screenshot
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
            ctrl.transport,
            serial,
            output_path=output_path,
            config=cfg,
            capabilities=caps,
            fastcap_session=ctrl._fastcap,
            fastui_session=(ctrl._fastui if ctrl.config.ui.use_fastui else None),
            include_base64=include_base64,
            runtime_dir=ctrl.config.runtime_dir,
            cancel_token=cancel_token,
        )
        if not output_path:
            ctrl._track_auto_temp(res.path)
        return res


def dump_ui_unlocked_impl(
    ctrl: PhoneController,
    serial: str,
    *,
    mode: str,
    budget: UiBudgetConfig,
    fastui: FastUiSession | None,
    cancel_token: CancelLike | None,
) -> UiSnapshot:
    """Execute UI tree capture without holding `ctrl._mu` (safe for parallel `observe()` workers)."""
    eff_mode = "full" if mode == "auto" else mode
    try:
        return dump_ui_tree(
            ctrl.transport,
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
        fast_snap = dump_ui_tree(ctrl.transport, serial, mode="fast", budget=budget, cancel_token=cancel_token)
        return replace(
            fast_snap,
            cached=False,
            degraded_from="full",
            degraded_reason=reason,
            text_omitted=True,
        )


def ui_tree_impl(
    ctrl: PhoneController,
    *,
    mode: str = "auto",
    max_nodes: int | None = None,
    max_chars: int | None = None,
    force_refresh: bool = False,
    cancel_token: CancelLike | None = None,
) -> UiSnapshot:
    with ctrl._mu:
        serial = ctrl.serial
        base = ctrl.config.ui
        if mode not in ("auto", "full", "fast"):
            raise ValueError(f"ui_tree mode must be 'auto', 'full', or 'fast', got {mode!r}")

        cached = ctrl._cached_ui_if_valid(mode, force_refresh=force_refresh)
        if cached is not None:
            return cached

        budget = replace(
            base,
            max_nodes=base.max_nodes if max_nodes is None else int(max_nodes),
            max_chars=base.max_chars if max_chars is None else int(max_chars),
        ).validated()
        snap = ctrl._dump_ui_unlocked(
            serial,
            mode=mode,
            budget=budget,
            fastui=ctrl._fastui,
            cancel_token=cancel_token,
        )
        return ctrl._store_ui_cache_locked(snap, mode)


def observe_impl(
    ctrl: PhoneController,
    result_cls: type[ObservationResult],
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
    with ctrl._mu:
        serial = ctrl.serial
        caps = ctrl.capabilities(cancel_token=cancel_token) if include_screenshot else None

        ui_budget: UiBudgetConfig | None = None
        cached_ui: UiSnapshot | None = None
        if ui_mode != "none":
            base_ui = ctrl.config.ui
            ui_budget = replace(
                base_ui,
                max_nodes=base_ui.max_nodes if max_nodes is None else int(max_nodes),
                max_chars=base_ui.max_chars if max_chars is None else int(max_chars),
            ).validated()
            cached_ui = ctrl._cached_ui_if_valid(ui_mode, force_refresh=force_refresh)

        ss_cfg: ScreenshotConfig | None = None
        if include_screenshot:
            base_ss = ctrl.config.screenshot
            ss_cfg = replace(
                base_ss,
                max_width=base_ss.max_width if max_width is None else int(max_width),
                max_inline_bytes=base_ss.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
            ).validated()

        need_ui = ui_mode != "none" and cached_ui is None
        need_shot = bool(include_screenshot)
        fastui_sess = ctrl._fastui
        fastcap_sess = ctrl._fastcap

        st_res: ScreenState | None = None
        ui_snap: UiSnapshot | None = cached_ui
        raw_shot: tuple[Any, bytes | None, int, int, str] | None = None
        shot_capture_sec: float = 0.0
        shot_t0 = time.perf_counter()

        if not need_ui and not need_shot:
            st_res = query_screen_state(ctrl.transport, serial, cancel_token=cancel_token)
        else:
            # Run independent ADB socket operations concurrently while keeping workers unlocked
            # (no re-entry into `ctrl._mu`) and aborting siblings immediately on barge-in or error.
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
                    st_res = query_screen_state(ctrl.transport, serial, cancel_token=local_tok)
                except BaseException as exc:
                    _record_err(exc)

            def _shot_worker() -> None:
                nonlocal raw_shot, shot_capture_sec
                assert ss_cfg is not None
                t_cap = time.perf_counter()
                try:
                    raw_shot = capture_pil_image(
                        ctrl.transport,
                        serial,
                        config=ss_cfg,
                        capabilities=caps,
                        fastcap_session=fastcap_sess,
                        fastui_session=(fastui_sess if ctrl.config.ui.use_fastui else None),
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
                        ui_snap = ctrl._dump_ui_unlocked(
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
                                ctrl.transport,
                                serial,
                                config=ss_cfg,
                                capabilities=caps,
                                fastcap_session=fastcap_sess,
                                fastui_session=(fastui_sess if ctrl.config.ui.use_fastui else None),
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
                        # Cancel and bounded-drain all workers before releasing `ctrl._mu`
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
                ui_snap = ctrl._store_ui_cache_locked(ui_snap, ui_mode)

        assert st_res is not None
        shot: ScreenshotResult | None = None
        if need_shot and raw_shot is not None:
            assert ss_cfg is not None
            im, raw_png_bytes, orig_w, orig_h, method = raw_shot
            if st_res.width > 0 and st_res.height > 0:
                orig_w, orig_h = st_res.width, st_res.height
                if (
                    im is not None
                    and im.width != im.height
                    and orig_w != orig_h
                    and (im.width > im.height) != (orig_w > orig_h)
                ):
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
                runtime_dir=ctrl.config.runtime_dir,
                som_elements=som_els,
                capture_elapsed_sec=shot_capture_sec,
            )
            if not output_path:
                ctrl._track_auto_temp(shot.path)

        toasts: list[dict[str, Any]] = []
        if ctrl._fastui is not None and ctrl._fastui.supports_v2:
            try:
                ev = ctrl._fastui.drain_events(cancel_token=cancel_token)
                if ev is not None and ev[2]:
                    toasts = ev[2]
            except TaskCancelledError:
                raise
            except Exception:
                pass

        return result_cls(
            state=st_res,
            ui=ui_snap,
            screenshot=shot,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            toasts=tuple(toasts),
        )


def attach_post_observe_locked_impl(
    ctrl: PhoneController,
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
        if not ctrl._wait_event_quiet_best_effort(
            quiet_ms=max(60, min(160, int(settle_sec * 450))),
            timeout_ms=max(120, int(settle_sec * 1000)),
            cancel_token=cancel_token,
        ):
            cancellable_sleep(cancel_token, settle_sec)
    obs = ctrl.observe(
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
            max_chars=ctrl.config.ui.max_chars,
        )
        out["ui_epoch"] = obs.ui.ui_epoch
    return out


def observe_roi_impl(
    ctrl: PhoneController,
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
    with ctrl._mu:
        serial = ctrl.serial
        caps = ctrl.capabilities(cancel_token=cancel_token)
        st = ctrl.state(cancel_token=cancel_token)
        base = ctrl.config.screenshot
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
        used_epoch = ctrl._ui_cache.ui_epoch if ctrl._ui_cache is not None else 0
        if annotate_som:
            snap = ctrl._cached_ui_if_valid("auto", force_refresh=False)
            if snap is None:
                snap = ctrl.ui_tree(mode="auto", cancel_token=cancel_token)
            som_els = snap.elements
            used_epoch = snap.ui_epoch
        screen_sz = (st.width, st.height) if (st.width > 0 and st.height > 0) else None
        shot, roi_meta = capture_roi_screenshot(
            ctrl.transport,
            serial,
            roi_tuple,
            output_path=output_path,
            config=cfg,
            capabilities=caps,
            fastui_session=(ctrl._fastui if ctrl.config.ui.use_fastui else None),
            include_base64=include_base64,
            runtime_dir=ctrl.config.runtime_dir,
            screen_size=screen_sz,
            som_elements=som_els,
            max_elements_chars=el_cap,
            cancel_token=cancel_token,
        )
        if not output_path:
            ctrl._track_auto_temp(shot.path)
        return {
            "ok": True,
            "state": st.as_dict(),
            "ui_epoch": used_epoch,
            "roi": roi_meta,
            "screenshot": shot.as_dict(include_base64=include_base64),
        }
