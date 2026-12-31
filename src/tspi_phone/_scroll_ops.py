"""Local scroll-search and multi-page list-collection loops for `PhoneController`."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from .input_engine import _require_int
from .tasks import cancellable_sleep
from .transport import CancelLike
from .ui_tree import UiSnapshot

if TYPE_CHECKING:
    from .controller import PhoneController


def ui_layout_signature(snap: UiSnapshot) -> tuple[tuple[str, str, str, int, int, int, int], ...]:
    """Quantized (8px) 2D layout signature for detecting active vertical or horizontal fling inertia (H2)."""
    return tuple(
        (el.text, el.desc, el.res_id, el.bounds[0] // 8, el.bounds[1] // 8, el.bounds[2] // 8, el.bounds[3] // 8)
        for el in snap.elements
    )


def wait_ui_settled(
    ctrl: PhoneController,
    *,
    settle_sec: float,
    max_checks: int = 6,
    poll_sec: float = 0.12,
    cancel_token: CancelLike | None = None,
) -> UiSnapshot:
    """Wait until UI stops mutating (event quiescence or 8px-quantized layout match, eliminating 120Hz fling drift)."""
    quiet_verified = False
    if settle_sec > 0.0:
        quiet_ms = max(120, min(220, int(settle_sec * 500)))
        timeout_ms = max(250, min(650, int(settle_sec * 2000)))
        t_q = time.monotonic()
        quiet_ok = ctrl._wait_event_quiet_best_effort(
            quiet_ms=quiet_ms,
            timeout_ms=timeout_ms,
            cancel_token=cancel_token,
        )
        elapsed_q = time.monotonic() - t_q
        # Require a genuine quiet window (>= max(50 ms, 60% of quiet_ms)) before trusting quiet_ok;
        # guards against instant returns when swipe fell back outside TspiCtrl (no recordAction stamp).
        min_quiet_sec = max(0.05, (quiet_ms / 1000.0) * 0.6)
        quiet_verified = quiet_ok and elapsed_q >= min_quiet_sec
        if not quiet_verified and elapsed_q < 0.05:
            cancellable_sleep(cancel_token, min(settle_sec, 0.15))
    prev = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
    if settle_sec <= 0.0 or prev.text_omitted or quiet_verified:
        return prev
    prev_sig = ui_layout_signature(prev)
    for _ in range(max_checks):
        cancellable_sleep(cancel_token, poll_sec)
        cur = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
        if cur.text_omitted:
            return cur
        cur_sig = ui_layout_signature(cur)
        if cur_sig == prev_sig:
            return cur
        prev = cur
        prev_sig = cur_sig
    return prev


def scroll_find_impl(
    ctrl: PhoneController,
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
    m_swipes = ctrl._require_non_neg_int(max_swipes, "max_swipes")
    if m_swipes > 15:
        raise ValueError(f"max_swipes must be in 0..15, got {m_swipes}")
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)

    t0 = time.perf_counter()
    swipes_done = 0
    prev_hash = ""
    end_of_list = False
    last_snap: UiSnapshot | None = None

    for attempt in range(m_swipes + 1):
        if cancel_token is not None:
            cancel_token.check()
        if attempt > 0 and eff_settle > 0.0:
            snap = ctrl._wait_ui_settled(settle_sec=eff_settle, cancel_token=cancel_token)
        else:
            snap = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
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
                tap_res = ctrl.tap(
                    ref=best.ref,
                    expected_epoch=snap.ui_epoch,
                    observe_after=obs_mode,
                    settle_sec=eff_settle,
                    cancel_token=cancel_token,
                )
                out["tapped"] = True
                out["tap_result"] = tap_res
                out["ui_epoch"] = tap_res.get("ui_epoch", ctrl.ui_epoch)
            out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return out

        if attempt > 0 and snap.ui_hash and snap.ui_hash == prev_hash:
            end_of_list = True
            break
        prev_hash = snap.ui_hash
        if attempt >= m_swipes:
            break

        ctrl.swipe(
            direction=direction,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            cancel_token=cancel_token,
        )
        swipes_done += 1

    out_miss: dict[str, Any] = {
        "found": False,
        "swipes": swipes_done,
        "end_of_list": end_of_list,
        "ui_epoch": last_snap.ui_epoch if last_snap is not None else ctrl.ui_epoch,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if last_snap is not None and last_snap.text_omitted:
        out_miss["text_omitted"] = True
        out_miss["degraded_from"] = last_snap.degraded_from
        out_miss["degraded_reason"] = last_snap.degraded_reason
    return out_miss


def collect_list_impl(
    ctrl: PhoneController,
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
    char_cap = ctrl.config.ui.max_chars if max_chars is None else _require_int(max_chars, "max_chars", min_val=256)
    if char_cap > 32768:
        raise ValueError(f"max_chars must be in 256..32768, got {char_cap}")
    _, eff_settle = ctrl._validate_observe_after("none", settle_sec)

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
            snap = ctrl._wait_ui_settled(settle_sec=eff_settle, cancel_token=cancel_token)
        else:
            snap = ctrl.ui_tree(mode="auto", force_refresh=True, cancel_token=cancel_token)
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

        ctrl.swipe(
            direction=direction,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            cancel_token=cancel_token,
        )
        swipes_done += 1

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
        "ui_epoch": last_snap.ui_epoch if last_snap is not None else ctrl.ui_epoch,
        "items": items,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if last_snap is not None and last_snap.text_omitted:
        out_cl["text_omitted"] = True
        out_cl["degraded_from"] = last_snap.degraded_from
        out_cl["degraded_reason"] = last_snap.degraded_reason
    return out_cl
