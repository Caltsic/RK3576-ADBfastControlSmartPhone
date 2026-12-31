"""Controlled speculative micro-plan executor (`phone_plan`) enforcing 5 safety laws."""

from __future__ import annotations

import math
import time
from typing import TYPE_CHECKING, Any, Sequence

from .exceptions import (
    AdbTransportError,
    ElementNotFoundError,
    GuardBlockedError,
    StaleElementError,
    TaskCancelledError,
)
from .guard import SUBMIT_KEYS, ActionGuard, matches_sensitive_res_id
from .input_engine import _require_int, resolve_keycode
from .state import ScreenState
from .system_ops import build_safe_deeplink, resolve_setting_action, validate_package_name
from .tasks import cancellable_sleep
from .transport import CancelLike
from .ui_tree import (
    COMMIT_UI_KEYWORDS,
    CRITICAL_MODAL_KEYWORDS,
    UiElement,
    UiSnapshot,
    compute_ui_diff,
)

if TYPE_CHECKING:
    from .controller import PhoneController

PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS: tuple[str, ...] = (
    CRITICAL_MODAL_KEYWORDS
    + COMMIT_UI_KEYWORDS
    + ("发送", "提交", "删除", "send", "submit", "delete")
)


def validate_plan_expect(expect: dict[str, Any], step_i: int) -> dict[str, Any]:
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


def check_plan_expect(
    ctrl: PhoneController,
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
        wres = ctrl.wait_for(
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
            st = ctrl.state(cancel_token=cancel_token)
            if st.ime_visible == e_ime:
                break
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return False, {"reason": "expect_ime_mismatch", "expected": e_ime, "actual": st.ime_visible}
            cancellable_sleep(cancel_token, min(0.2, rem))

    return True, {"ok": True}


def matches_nonfinal_irreversible_text(text: str, desc: str, res_id: str) -> str | None:
    """Check whether a non-final tap target matches irreversible/commit/confirm keywords or sensitive res_id."""
    probe_text = f"{text} {desc}".replace(" · ", " ").lower()
    probe_compact = probe_text.replace(" ", "")
    for kw in PLAN_IRREVERSIBLE_NONFINAL_KEYWORDS:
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


def finalize_plan_result(
    ctrl: PhoneController,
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
        except TaskCancelledError:
            raise
        except AdbTransportError:
            pass
    return out


def run_plan_impl(
    ctrl: PhoneController,
    steps: Sequence[dict[str, Any]],
    *,
    settle_sec: float = 0.25,
    observe_after: str = "diff",
    max_steps: int = 5,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Execute a controlled speculative micro-plan (2-3 steps typical, hard cap 5) under 5 safety laws."""
    cap = _require_int(max_steps, "max_steps", min_val=1)
    if cap > 5:
        raise ValueError(f"max_steps must be in 1..5, got {cap}")
    if isinstance(steps, (str, bytes)) or not steps:
        raise ValueError("steps must be a non-empty list of step objects")
    step_list = list(steps)
    if len(step_list) > cap:
        raise ValueError(f"phone_plan hard cap is {cap} steps, got {len(step_list)}")
    obs_mode, base_settle = ctrl._validate_observe_after(observe_after, settle_sec)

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
            validated_expects.append(validate_plan_expect(exp, idx))
        else:
            validated_expects.append(None)

        step_ref = _p_int(step, "ref", None, idx)
        _p_int(step, "expected_epoch", None, idx)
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
                ctrl._require_non_neg_int(lp, "long_press_ms")
            else:
                iv = _p_int(step, "interval_ms", 80, idx)
                assert iv is not None
                ctrl._require_non_neg_int(iv, "interval_ms")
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
                    with ctrl._mu:
                        el0 = ctrl._ui_cache.find_by_ref(step_ref) if ctrl._ui_cache is not None else None
                    if el0 is not None:
                        probe_t = f"{probe_t} {el0.text}".strip()
                        probe_d = f"{probe_d} {el0.desc}".strip()
                        probe_r = probe_r or el0.res_id
                hit_kw = matches_nonfinal_irreversible_text(probe_t, probe_d, probe_r)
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
            ctrl._require_non_neg_int(s_dur, "duration_ms")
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
                        with ctrl._mu:
                            el0 = ctrl._ui_cache.find_by_ref(step_ref) if ctrl._ui_cache is not None else None
                        if el0 is not None:
                            probe_t = f"{probe_t} {el0.text}".strip()
                            probe_d = f"{probe_d} {el0.desc}".strip()
                            probe_r = probe_r or el0.res_id
                    hit_kw = matches_nonfinal_irreversible_text(probe_t, probe_d, probe_r)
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
    plan_before_state = ctrl.state(cancel_token=cancel_token)
    with ctrl._mu:
        plan_before_ui = ctrl._ui_cache
    step_results: list[dict[str, Any]] = []

    for idx, step in enumerate(step_list):
        if cancel_token is not None:
            cancel_token.check()
        op = str(step["op"])
        step_settle = validated_settles[idx]
        is_final = idx == len(step_list) - 1

        try:
            needs_rt_fence = not is_final and (
                op in ("tap", "double_tap")
                or (
                    op == "input"
                    and any(step.get(k) is not None for k in ("ref", "locator_text", "desc", "res_id"))
                )
            )
            if needs_rt_fence:
                loc_text = _p_opt_str(step, "locator_text", idx) if op == "input" else _p_opt_str(step, "text", idx)
                rt_hit: str | None = None
                with ctrl._mu:
                    s_ref = _p_int(step, "ref", None, idx)
                    s_epoch = _p_int(step, "expected_epoch", None, idx)
                    resolved_el = ctrl._resolve_target_element(
                        ref=s_ref,
                        expected_epoch=s_epoch,
                        text=loc_text,
                        desc=_p_opt_str(step, "desc", idx),
                        res_id=_p_opt_str(step, "res_id", idx),
                        exact=(False if op == "input" else _p_bool(step, "exact", False, idx)),
                        cancel_token=cancel_token,
                    )
                    guard_snap = ctrl._ensure_ui_for_guard(cancel_token=cancel_token, preserve_cache=True)
                    if s_ref is not None:
                        ctrl._verify_live_ref_target(s_ref, resolved_el, guard_snap)
                    rx, ry = resolved_el.center
                    snap_for_cov = guard_snap or ctrl._ui_cache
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
                        rt_hit = matches_nonfinal_irreversible_text(cand.text, cand.desc, cand.res_id)
                        if rt_hit is not None:
                            break
                    if rt_hit is None:
                        bound_epoch = (
                            s_epoch
                            if s_epoch is not None
                            else (ctrl._ui_cache.ui_epoch if ctrl._ui_cache is not None else None)
                        )
                        if op == "tap":
                            lp = _p_int(step, "long_press_ms", 0, idx)
                            assert lp is not None
                            res = ctrl.tap(
                                ref=resolved_el.ref,
                                expected_epoch=bound_epoch,
                                long_press_ms=lp,
                                cancel_token=cancel_token,
                            )
                        elif op == "double_tap":
                            iv = _p_int(step, "interval_ms", 80, idx)
                            assert iv is not None
                            res = ctrl.double_tap(
                                ref=resolved_el.ref,
                                expected_epoch=bound_epoch,
                                interval_ms=iv,
                                cancel_token=cancel_token,
                            )
                        else:  # op == "input"
                            res = ctrl.input_text(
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
                    return finalize_plan_result(
                        ctrl,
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
                res = ctrl.tap(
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
                res = ctrl.double_tap(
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
                res = ctrl.swipe(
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
                res = ctrl.input_text(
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
                res = ctrl.key(
                    step["key"],
                    long_press=_p_bool(step, "long_press", False, idx),
                    cancel_token=cancel_token,
                )
            elif op == "wait":
                wt = _p_num(step, "timeout_sec", 5.0, idx)
                wi = _p_num(step, "poll_interval_sec", 0.35, idx)
                assert wt is not None and wi is not None
                res = ctrl.wait_for(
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
                    return finalize_plan_result(
                        ctrl,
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
                res = ctrl.launch_app(_p_req_str(step, "app", idx), cancel_token=cancel_token)
            elif op == "open_deeplink":
                res = ctrl.open_deeplink(
                    _p_req_str(step, "app", idx),
                    _p_req_str(step, "route", idx),
                    step.get("params"),
                    cancel_token=cancel_token,
                )
            elif op == "open_setting":
                res = ctrl.open_setting(
                    _p_req_str(step, "setting", idx),
                    package=_p_opt_str(step, "package", idx),
                    cancel_token=cancel_token,
                )
            elif op == "open_search":
                res = ctrl.open_global_search(cancel_token=cancel_token)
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
            return finalize_plan_result(
                ctrl,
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
            if not ctrl._wait_event_quiet_best_effort(
                quiet_ms=max(60, min(180, int(step_settle * 500))),
                timeout_ms=max(120, int(step_settle * 1000)),
                cancel_token=cancel_token,
            ):
                cancellable_sleep(cancel_token, step_settle)

        exp_clean = validated_expects[idx]
        if exp_clean is not None:
            ok_exp, exp_detail = check_plan_expect(ctrl, exp_clean, cancel_token=cancel_token)
            if not ok_exp:
                step_results[-1]["expect_failed"] = exp_detail
                return finalize_plan_result(
                    ctrl,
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
        if not ctrl._wait_event_quiet_best_effort(
            quiet_ms=max(60, min(180, int(base_settle * 500))),
            timeout_ms=max(120, int(base_settle * 1000)),
            cancel_token=cancel_token,
        ):
            cancellable_sleep(cancel_token, base_settle)
    return finalize_plan_result(
        ctrl,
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
