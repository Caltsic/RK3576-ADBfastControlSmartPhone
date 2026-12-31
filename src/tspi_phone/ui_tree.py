"""Low-context UI hierarchy parser, token-budget pruner, `#ref` cache, and fast dumpsys mode."""

from __future__ import annotations

import hashlib
import json
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from typing import Any, Sequence

from .config import UiBudgetConfig
from .exceptions import AdbTransportError
from .fastui_dex import FastUiSession
from .transport import AdbTransport, CancelLike

# Tier-A full-screen lock keywords: password entry, destructive OS/account dialogs (always lock whole screen)
CRITICAL_MODAL_KEYWORDS: tuple[str, ...] = (
    "输入支付密码",
    "支付密码",
    "验证支付密码",
    "锁屏密码",
    "隐私密码",
    "恢复出厂",
    "清除所有数据",
    "格式化",
    "确认卸载",
    "激活设备管理器",
    "永久删除",
    "注销账号",
    "enter payment password",
    "factory reset",
    "erase all data",
    "delete account",
)

# Tier-B commit/payment action keywords: block target clicks, generic confirm verbs, blind coords, and submit/enter
COMMIT_UI_KEYWORDS: tuple[str, ...] = (
    "确认支付",
    "立即支付",
    "确认付款",
    "立即付款",
    "去支付",
    "确认转账",
    "立即转账",
    "提交订单",
    "立即下单",
    "确认下单",
    "授权登录",
    "confirm payment",
    "pay now",
    "complete purchase",
    "transfer money",
    "place order",
)

# Tier-B passive payment-method labels: block if tapped directly, do NOT deadlock scrolling/editing on checkout pages
PASSIVE_PAYMENT_KEYWORDS: tuple[str, ...] = (
    "免密支付",
    "刷脸支付",
    "指纹支付",
    "微信支付",
    "支付宝支付",
    "云闪付",
)

# Generic confirmation verbs blocked fail-closed whenever a screen carries COMMIT_UI_KEYWORDS
GENERIC_CONFIRM_KEYWORDS: tuple[str, ...] = (
    "确定",
    "确认",
    "下一步",
    "继续",
    "同意",
    "允许",
    "提交",
    "发送",
    "ok",
    "confirm",
    "continue",
    "agree",
    "allow",
    "submit",
    "send",
)

# Combined legacy export preserving backwards compatibility with `guard.SENSITIVE_UI_KEYWORDS`
SENSITIVE_UI_KEYWORDS: tuple[str, ...] = (
    CRITICAL_MODAL_KEYWORDS + COMMIT_UI_KEYWORDS + PASSIVE_PAYMENT_KEYWORDS
)

_FASTUI_FATAL_TOKENS: tuple[str, ...] = (
    "ClassNotFoundException",
    "NoSuchMethodError",
    "NoSuchFieldError",
    "LinkageError",
    "VerifyError",
    "UnsatisfiedLinkError",
    "SecurityException",
    "Permission denied",
    "Unable to open",
    "Could not find class",
    "Writable dex file",
)

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_DUMPSYS_VIEW_RE = re.compile(
    r"^(?P<indent>\s*)(?P<cls>[A-Za-z0-9_.$]+)\{[0-9a-fA-F]+\s+"
    r"(?P<flags>[A-Z.]{9})\s+[A-Z.]{8}\s+"
    r"(?P<l>-?\d+),(?P<t>-?\d+)-(?P<r>-?\d+),(?P<b>-?\d+)"
    r"(?:\s+#[0-9a-fA-F]+(?:\s+(?P<resid>[A-Za-z0-9_.:]+:id/[^\s}]+))?)?"
)
_TEXT_SNIPPET_RE = re.compile(r"title\s*=\s*\{\s*([^,}]+)")
_MRESUMED_RE = re.compile(r"\bmResumed=(true|false)\b")
_FOLD_SEP = " · "


def _exact_label_match(candidate: str, query: str) -> bool:
    """Match either the full label or any `' · '`-folded semantic segment."""
    if not candidate:
        return False
    if candidate == query:
        return True
    if _FOLD_SEP in candidate:
        return query in candidate.split(_FOLD_SEP)
    return False


@dataclass(frozen=True)
class UiElement:
    """Compact interactive or text-bearing Android UI node."""

    ref: int
    text: str
    desc: str
    res_id: str
    cls: str
    bounds: tuple[int, int, int, int]
    clickable: bool = False
    long_clickable: bool = False
    editable: bool = False
    scrollable: bool = False
    checkable: bool = False
    checked: bool = False
    enabled: bool = True
    focused: bool = False
    password: bool = False

    @property
    def center(self) -> tuple[int, int]:
        l, t, r, b = self.bounds
        return ((l + r) // 2, (t + b) // 2)

    @property
    def area(self) -> int:
        l, t, r, b = self.bounds
        return max(0, r - l) * max(0, b - t)

    @property
    def label(self) -> str:
        return self.text or self.desc or self.res_id or self.cls

    def contains(self, x: int, y: int) -> bool:
        l, t, r, b = self.bounds
        return l <= x <= r and t <= y <= b

    def compact_dict(self) -> dict[str, Any]:
        """Minimal JSON dict omitting False/empty attributes and redundant `center` to save tokens."""
        d: dict[str, Any] = {
            "ref": self.ref,
            "bounds": list(self.bounds),
        }
        if self.text:
            d["text"] = self.text
        if self.desc and self.desc != self.text:
            d["desc"] = self.desc
        if self.res_id:
            d["id"] = self.res_id
        if self.cls:
            d["cls"] = self.cls

        flags: list[str] = []
        if self.clickable:
            flags.append("click")
        if self.long_clickable:
            flags.append("long")
        if self.editable:
            flags.append("edit")
        if self.scrollable:
            flags.append("scroll")
        if self.checkable:
            flags.append("checked" if self.checked else "unchecked")
        if self.focused:
            flags.append("focus")
        if self.password:
            flags.append("password")
        if not self.enabled:
            flags.append("disabled")
        if flags:
            d["flags"] = flags
        return d


@dataclass(frozen=True)
class UiSnapshot:
    """Pruned, token-budgeted UI snapshot with `#ref` lookup, `ui_epoch`, and pre-prune security scan."""

    mode: str
    elements: tuple[UiElement, ...]
    total_raw_nodes: int
    pruned_nodes: int
    truncated: bool
    elapsed_ms: float
    timestamp: float
    cached: bool = False
    source: str = ""
    degraded_from: str | None = None
    degraded_reason: str | None = None
    text_omitted: bool = False
    ui_epoch: int = 0
    ui_hash: str = ""
    viewport_coverage: float = 0.0
    content_zone_labeled: int = -1
    raw_has_password: bool = False
    raw_critical_modal_hits: tuple[str, ...] = ()
    raw_commit_hits: tuple[str, ...] = ()
    raw_passive_hits: tuple[str, ...] = ()
    raw_norm_texts: tuple[str, ...] = ()
    windows: tuple[dict[str, Any], ...] = ()

    def find_by_ref(self, ref: int) -> UiElement | None:
        for el in self.elements:
            if el.ref == ref:
                return el
        return None

    def elements_at(self, x: int, y: int) -> list[UiElement]:
        """Return all elements covering `(x, y)` ordered strictly by smallest area first (R2B-C1).

        Never allows a larger labeled container to shadow a smaller unlabeled interactive widget.
        """
        hits = [el for el in self.elements if el.contains(x, y)]
        if not hits:
            return []
        hits.sort(
            key=lambda e: (
                e.area,
                0 if (e.clickable or e.editable or e.long_clickable or e.checkable) else 1,
            )
        )
        return hits

    def element_at(self, x: int, y: int) -> UiElement | None:
        """Return the innermost (smallest-area) element covering `(x, y)`."""
        hits = self.elements_at(x, y)
        return hits[0] if hits else None

    def find_matches(
        self,
        *,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        cls: str | None = None,
        clickable_only: bool = False,
        exact: bool = False,
    ) -> list[UiElement]:
        out: list[UiElement] = []
        t_q = text.lower() if text else None
        d_q = desc.lower() if desc else None
        r_q = res_id.lower() if res_id else None
        c_q = cls.lower() if cls else None

        for el in self.elements:
            if clickable_only and not (el.clickable or el.editable or el.long_clickable):
                continue
            if t_q is not None:
                cand_t = el.text.lower()
                cand_d = el.desc.lower()
                if exact:
                    if not (_exact_label_match(cand_t, t_q) or _exact_label_match(cand_d, t_q)):
                        continue
                elif t_q not in cand_t and t_q not in cand_d:
                    continue
            if d_q is not None:
                cand_d = el.desc.lower()
                if exact:
                    if not _exact_label_match(cand_d, d_q):
                        continue
                elif d_q not in cand_d:
                    continue
            if r_q is not None:
                cand_r = el.res_id.lower()
                if exact and cand_r != r_q:
                    continue
                if not exact and r_q not in cand_r:
                    continue
            if c_q is not None:
                cand_c = el.cls.lower()
                if exact and cand_c != c_q:
                    continue
                if not exact and c_q not in cand_c:
                    continue
            out.append(el)
        return out

    def has_password_field(self) -> bool:
        return self.raw_has_password or any(el.password for el in self.elements)

    def has_focused_input(self, *, screen_width: int = 0, screen_height: int = 0) -> bool:
        """True when the snapshot contains a focused input control (excluding layout/scroll/WebView containers)."""
        root_area = screen_width * screen_height if (screen_width > 0 and screen_height > 0) else 0
        return any(
            is_focused_input_candidate(
                el.cls,
                editable=el.editable,
                focused=el.focused,
                bounds=el.bounds,
                root_area=root_area,
                root_height=screen_height,
            )
            for el in self.elements
        )

    def visible_texts(self) -> list[str]:
        texts: list[str] = []
        for el in self.elements:
            if el.text:
                texts.append(el.text)
            if el.desc and el.desc != el.text:
                texts.append(el.desc)
        return texts

    @property
    def is_sparse(self) -> bool:
        """True when the UI tree lacks actionable content coverage (Canvas, video, Flutter, Mini-Programs)."""
        if not self.elements:
            return True
        if self.text_omitted:
            return False
        labeled_or_editable = sum(1 for el in self.elements if el.text or el.desc or el.editable)
        if labeled_or_editable == 0 and len(self.elements) <= 2:
            return True
        # Viewport-coverage sparsity (V5): detect hybrid/WebView/Mini-Program screens that only
        # expose native top/bottom navigation chrome while the middle 80% viewport is opaque/sparse.
        if self.content_zone_labeled >= 0:
            if self.content_zone_labeled == 0:
                return True
            if self.content_zone_labeled <= 2 and self.viewport_coverage < 0.025:
                return True
        return False

    def _base_meta_dict(self, *, count: int, elements: list[dict[str, Any]]) -> dict[str, Any]:
        reason_str = (
            (self.degraded_reason or "uiautomator_dump_failed")[:48]
            if self.degraded_from is not None
            else None
        )
        out: dict[str, Any] = {
            "mode": self.mode,
            "count": count,
            "raw_nodes": self.total_raw_nodes,
            "elapsed_ms": self.elapsed_ms,
            "elements": elements,
        }
        if self.ui_epoch > 0:
            out["ui_epoch"] = self.ui_epoch
        if self.ui_hash:
            out["ui_hash"] = self.ui_hash
        if self.source:
            out["source"] = self.source
        if self.cached:
            out["cached"] = True
        if self.degraded_from is not None and reason_str is not None:
            out["degraded_from"] = self.degraded_from
            out["degraded_reason"] = reason_str
        if self.text_omitted:
            out["text_omitted"] = True
        if self.is_sparse:
            out["sparse"] = True
        if len(self.windows) > 1:
            out["windows"] = list(self.windows)
        return out

    def to_compact_dict(self, *, max_chars: int = 4500) -> dict[str, Any]:
        """Serialize snapshot within a strict `max_chars` JSON character budget."""
        meta_with_trunc = self._base_meta_dict(count=len(self.elements), elements=[])
        meta_with_trunc["truncated"] = True
        meta_with_trunc["omitted"] = len(self.elements)
        base_overhead = len(json.dumps(meta_with_trunc, ensure_ascii=False, separators=(",", ":")))

        kept: list[dict[str, Any]] = []
        used = base_overhead
        truncated = self.truncated

        for el in self.elements:
            item = el.compact_dict()
            chunk_len = len(json.dumps(item, ensure_ascii=False, separators=(",", ":"))) + (1 if kept else 0)
            if used + chunk_len > max_chars:
                truncated = True
                break
            kept.append(item)
            used += chunk_len

        out = self._base_meta_dict(count=len(kept), elements=kept)
        if truncated:
            out["truncated"] = True
            out["omitted"] = max(0, len(self.elements) - len(kept))
        return out


def _short_class(cls_name: str) -> str:
    if not cls_name:
        return ""
    return cls_name.rsplit(".", 1)[-1]


def _short_res_id(res_id: str) -> str:
    if not res_id:
        return ""
    if ":id/" in res_id:
        return res_id.split(":id/", 1)[1]
    return res_id


def _clean_text(raw: str, max_len: int = 96) -> str:
    s = " ".join(raw.split())
    if len(s) > max_len:
        return s[: max_len - 1] + "…"
    return s


def _extract_xml_payload(raw_output: str) -> str:
    end_disp = raw_output.rfind("</displays>")
    if end_disp != -1:
        start = raw_output.find("<?xml")
        disp_start = raw_output.find("<displays")
        if disp_start != -1 and (start == -1 or start > disp_start):
            start = disp_start
        if start != -1 and start < end_disp:
            return raw_output[start : end_disp + len("</displays>")]

    start = raw_output.find("<?xml")
    if start == -1:
        start = raw_output.find("<hierarchy")
    if start == -1:
        raise AdbTransportError(
            "uiautomator did not produce valid XML hierarchy",
            details={"stage": "uiautomator_dump", "output_head": raw_output[:200]},
        )
    end = raw_output.rfind("</hierarchy>")
    if end == -1:
        raise AdbTransportError(
            "Truncated uiautomator XML output (missing </hierarchy>)",
            details={"stage": "uiautomator_dump", "output_tail": raw_output[-200:]},
        )
    return raw_output[start : end + len("</hierarchy>")]


_LAYOUT_CONTAINERS: frozenset[str] = frozenset(
    ("ViewGroup", "FrameLayout", "LinearLayout", "RelativeLayout", "ConstraintLayout")
)
_NON_INPUT_CONTAINERS: frozenset[str] = _LAYOUT_CONTAINERS | frozenset(
    (
        "RecyclerView",
        "ListView",
        "ScrollView",
        "NestedScrollView",
        "HorizontalScrollView",
        "ViewPager",
        "ViewPager2",
        "WebView",
    )
)
_GENERIC_CONTAINERS: frozenset[str] = _LAYOUT_CONTAINERS | frozenset(("View",))
_MAX_FOLD_LABELS = 4
_MAX_LABEL_LEN = 96


def is_focused_input_candidate(
    cls: str,
    *,
    editable: bool,
    focused: bool,
    bounds: tuple[int, int, int, int] | None = None,
    root_area: int = 0,
    root_height: int = 0,
) -> bool:
    """Return True when a focused node plausibly represents an input control (not a layout/scroll/WebView backdrop)."""
    if not focused:
        return False
    if editable:
        return True
    if cls in _NON_INPUT_CONTAINERS:
        return False
    if bounds is not None:
        el_h = bounds[3] - bounds[1]
        el_area = (bounds[2] - bounds[0]) * el_h
        if root_height > 0 and el_h >= int(root_height * 0.45):
            return False
        if root_area > 0 and el_area >= int(root_area * 0.45):
            return False
    return True


def _finalize_ui_candidates(
    candidates: list[tuple[int, UiElement]],
    total_raw: int,
    cfg: UiBudgetConfig,
) -> tuple[list[UiElement], int, bool]:
    """Enforce `max_nodes` by priority, restore reading order, and assign 1-based `#ref`s."""
    truncated = len(candidates) > cfg.max_nodes
    if truncated:
        candidates.sort(key=lambda pair: (pair[0], pair[1].bounds[1], pair[1].bounds[0]))
        kept_raw = [el for _, el in candidates[: cfg.max_nodes]]
        kept_raw.sort(key=lambda el: (el.bounds[1], el.bounds[0]))
    else:
        kept_raw = [el for _, el in candidates]
    indexed = [replace(el, ref=idx) for idx, el in enumerate(kept_raw, start=1)]
    return indexed, total_raw, truncated


def _node_bounds(node: ET.Element) -> tuple[int, int, int, int] | None:
    m = _BOUNDS_RE.match(node.attrib.get("bounds", ""))
    if not m:
        return None
    l, t, r, b = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
    if r <= l or b <= t:
        return None
    return (l, t, r, b)


def _node_flags(node: ET.Element) -> tuple[bool, bool, bool, bool, bool, bool, bool, bool, bool]:
    cls_full = node.attrib.get("class", "")
    clickable = node.attrib.get("clickable") == "true"
    long_clickable = node.attrib.get("long-clickable") == "true"
    scrollable = node.attrib.get("scrollable") == "true"
    checkable = node.attrib.get("checkable") == "true"
    checked = node.attrib.get("checked") == "true"
    enabled = node.attrib.get("enabled", "true") != "false"
    focused = node.attrib.get("focused") == "true"
    password = node.attrib.get("password") == "true"
    editable = "EditText" in cls_full or "AutoComplete" in cls_full or password
    return clickable, long_clickable, scrollable, checkable, checked, enabled, focused, password, editable


def _collect_foldable_child_labels(
    container: ET.Element,
    *,
    root_area: int = 0,
    root_height: int = 0,
) -> tuple[list[str], list[str], list[str], list[ET.Element], bool]:
    """Collect lossless non-interactive descendant labels, resource IDs, and interactive subtrees.

    Returns `(text_labels, desc_labels, res_ids, interactive_subtrees, lossless_ok)`. Preserves
    `text` vs `content-desc` separately so `find_matches(desc=...)` remains intact, inherits a
    unique child `resource-id` when the container lacks one, and stops at any interactive,
    focused input, or password child so buttons/switches/inputs/passwords stay independent `#ref`s.
    """
    text_labels: list[str] = []
    desc_labels: list[str] = []
    res_ids: list[str] = []
    seen_text: set[str] = set()
    seen_desc: set[str] = set()
    seen_res: set[str] = set()
    interactive_roots: list[ET.Element] = []
    lossless_ok = True

    def _scan(parent: ET.Element) -> None:
        nonlocal lossless_ok
        for child in parent:
            if child.tag != "node":
                continue
            bounds = _node_bounds(child)
            clickable, long_clickable, scrollable, checkable, _, _, focused, password, editable = _node_flags(child)
            child_cls = _short_class(child.attrib.get("class", ""))
            focused_input = is_focused_input_candidate(
                child_cls,
                editable=editable,
                focused=focused,
                bounds=bounds,
                root_area=root_area,
                root_height=root_height,
            )
            is_interactive = clickable or long_clickable or editable or checkable or scrollable or password or focused_input
            if is_interactive:
                interactive_roots.append(child)
                continue
            if bounds is not None:
                raw_t = " ".join(child.attrib.get("text", "").split())
                if raw_t:
                    if len(raw_t) > _MAX_LABEL_LEN:
                        lossless_ok = False
                    if raw_t not in seen_text:
                        seen_text.add(raw_t)
                        text_labels.append(raw_t)
                raw_d = " ".join(child.attrib.get("content-desc", "").split())
                if raw_d:
                    if len(raw_d) > _MAX_LABEL_LEN:
                        lossless_ok = False
                    if raw_d not in seen_desc:
                        seen_desc.add(raw_d)
                        desc_labels.append(raw_d)
                if raw_t or raw_d:
                    rid = _short_res_id(child.attrib.get("resource-id", ""))
                    if rid and rid not in seen_res:
                        seen_res.add(rid)
                        res_ids.append(rid)
            _scan(child)

    _scan(container)
    unique_labels = len(seen_text | seen_desc)
    if (
        unique_labels > _MAX_FOLD_LABELS
        or len(_FOLD_SEP.join(text_labels)) > _MAX_LABEL_LEN
        or len(_FOLD_SEP.join(desc_labels)) > _MAX_LABEL_LEN
    ):
        lossless_ok = False
    return text_labels, desc_labels, res_ids, interactive_roots, lossless_ok


def _normalize_kw_text(raw: str) -> str:
    """Normalize folded labels with newline boundaries so distinct folded siblings never concatenate (R2B-M2)."""
    return raw.replace(_FOLD_SEP, "\n").lower()


def _scan_security_keywords(texts: Sequence[str]) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Scan raw pre-prune texts per-node (newline-delimited) for Tier-A critical, Tier-B commit, and passive hits.

    Joining distinct nodes and folded sibling segments with `\\n` before stripping intra-node spaces
    catches obfuscated labels like `'支 付 密 码'` without falsely concatenating adjacent or folded
    unrelated nodes like `'钱包与支付'` + `'密码与安全'` into `'支付密码'` (H2/R2B-M2).
    """
    norm_items: list[str] = []
    for t in texts:
        if not t:
            continue
        for seg in _normalize_kw_text(t).split("\n"):
            seg = seg.strip()
            if seg:
                norm_items.append(seg)
    joined_space = "\n".join(norm_items)
    joined_compact = "\n".join(t.replace(" ", "") for t in norm_items)
    crit: list[str] = []
    commit: list[str] = []
    passive: list[str] = []
    for kw in CRITICAL_MODAL_KEYWORDS:
        k = kw.lower()
        if k in joined_space or (not k.isascii() and k in joined_compact):
            crit.append(kw)
    for kw in COMMIT_UI_KEYWORDS:
        k = kw.lower()
        if k in joined_space or (not k.isascii() and k in joined_compact):
            commit.append(kw)
    for kw in PASSIVE_PAYMENT_KEYWORDS:
        k = kw.lower()
        if k in joined_space or (not k.isascii() and k in joined_compact):
            passive.append(kw)
    return tuple(crit), tuple(commit), tuple(passive)


def compute_ui_hash(elements: Sequence[UiElement]) -> str:
    """Compute a deterministic short structural hash of pruned UI elements."""
    h = hashlib.sha256()
    for el in elements:
        l, t, r, b = el.bounds
        # Quantize bounds to 16px buckets to absorb tiny scroll/cursor jitter
        rec = f"{el.cls}|{el.res_id}|{el.text}|{el.desc}|{l // 16},{t // 16},{r // 16},{b // 16}|{int(el.clickable)}{int(el.editable)}{int(el.checked)}{int(el.focused)}{int(el.enabled)}\n"
        h.update(rec.encode("utf-8"))
    return h.hexdigest()[:12]


def _compute_viewport_metrics(
    elements: Sequence[UiElement],
    root_area: int,
    root_height: int,
) -> tuple[float, int]:
    """Compute content-zone (middle 80% viewport) coverage ratio and labeled/editable element count.

    Returns `(0.0, -1)` when no full-screen phone root viewport (`root_area < 200_000`) is present.
    """
    if root_area < 200_000 or root_height < 400:
        return 0.0, -1
    top_bar = int(root_height * 0.10)
    bot_bar = int(root_height * 0.90)
    content_area = max(1.0, root_area * 0.80)
    covered = 0
    content_labeled = 0
    for el in elements:
        if not (el.text or el.desc or el.editable):
            continue
        if el.area >= 0.60 * root_area:
            continue
        _, cy = el.center
        if top_bar <= cy <= bot_bar:
            content_labeled += 1
            covered += el.area
    return round(min(1.0, covered / content_area), 4), content_labeled


def compute_ui_diff(
    before: UiSnapshot | None,
    after: UiSnapshot,
    *,
    before_state: Any | None = None,
    after_state: Any | None = None,
    mode: str = "diff",
    max_chars: int = 4500,
) -> dict[str, Any]:
    """Compute compact semantic delta between two UI snapshots for atomic `Act-and-Diff`."""
    state_delta: dict[str, Any] = {}
    navigated = False
    ime_toggled = False
    window_changed = False
    if before_state is not None and after_state is not None:
        if before_state.package != after_state.package:
            state_delta["package"] = f"{before_state.package} -> {after_state.package}"
            navigated = True
        if before_state.activity != after_state.activity:
            state_delta["activity"] = f"{before_state.activity} -> {after_state.activity}"
            navigated = True
        if before_state.focused_window != after_state.focused_window:
            state_delta["focused_window"] = f"{before_state.focused_window} -> {after_state.focused_window}"
            window_changed = True
        if before_state.ime_visible != after_state.ime_visible:
            state_delta["ime_visible"] = after_state.ime_visible
            ime_toggled = True
        if before_state.flag_secure != after_state.flag_secure:
            state_delta["flag_secure"] = after_state.flag_secure

    def _window_effect() -> str:
        if before_state is not None and after_state is not None:
            bw = (before_state.focused_window or "").strip()
            aw = (after_state.focused_window or "").strip()
            bw_low = bw.lower()
            overlay_tokens = ("notificationshade", "statusbar", "popupwindow", "dialog", "inputmethod", "keyguard")
            was_overlay = (not bw) or ("/" not in bw) or any(tok in bw_low for tok in overlay_tokens)
            back_to_activity = bool(aw) and ("/" in aw) and not any(tok in aw.lower() for tok in overlay_tokens)
            if was_overlay and back_to_activity:
                return "modal_dismissed"
        return "modal_appeared"

    def _fit_full_ui_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
        env_len = len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))) + 16
        inner_cap = max(0, max_chars - env_len)
        envelope["ui"] = after.to_compact_dict(max_chars=inner_cap)
        return envelope

    if before is None or not before.elements:
        effect = "navigated" if navigated else (_window_effect() if window_changed else "ui_updated")
        out: dict[str, Any] = {
            "effect": effect,
            "ui_epoch": after.ui_epoch,
            "ui_hash": after.ui_hash,
        }
        if state_delta:
            out["state_delta"] = state_delta
        return _fit_full_ui_envelope(out)

    same_hash = bool(before.ui_hash and after.ui_hash and before.ui_hash == after.ui_hash)
    if mode != "full" and same_hash and not state_delta:
        return {
            "effect": "unchanged",
            "ui_epoch": after.ui_epoch,
            "ui_hash": after.ui_hash,
            "count": len(after.elements),
            "sparse": after.is_sparse,
        }
    if mode != "full" and same_hash and ime_toggled and not navigated and not window_changed and "flag_secure" not in state_delta:
        return {
            "effect": "ime_toggled",
            "state_delta": state_delta,
            "ui_epoch": after.ui_epoch,
            "ui_hash": after.ui_hash,
            "count": len(after.elements),
        }

    def _sig_key(el: UiElement) -> tuple[str, str, int, int]:
        cx, cy = el.center
        return (el.cls, el.res_id, cx // 48, cy // 48)

    def _qbounds(el: UiElement) -> tuple[int, int, int, int]:
        l, t, r, b = el.bounds
        return (l // 32, t // 32, r // 32, b // 32)

    before_by_sig: dict[tuple[str, str, int, int], UiElement] = {}
    before_exact: set[tuple[str, str, str, str, bool, bool, bool, tuple[int, int, int, int]]] = set()
    before_ref_map: dict[tuple[str, str, str, str, tuple[int, int, int, int]], int] = {}
    for el in before.elements:
        qb = _qbounds(el)
        before_by_sig.setdefault(_sig_key(el), el)
        before_exact.add((el.cls, el.res_id, el.text, el.desc, el.checked, el.focused, el.enabled, qb))
        before_ref_map.setdefault((el.cls, el.res_id, el.text, el.desc, qb), el.ref)

    after_exact: set[tuple[str, str, str, str, bool, bool, bool, tuple[int, int, int, int]]] = set()
    added: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    refs_shifted = False
    for el in after.elements:
        qb = _qbounds(el)
        ek = (el.cls, el.res_id, el.text, el.desc, el.checked, el.focused, el.enabled, qb)
        after_exact.add(ek)
        prev_ref = before_ref_map.get((el.cls, el.res_id, el.text, el.desc, qb))
        if prev_ref is not None and prev_ref != el.ref:
            refs_shifted = True
        if ek in before_exact:
            continue
        prev = before_by_sig.get(_sig_key(el))
        if prev is not None and (
            prev.text != el.text
            or prev.desc != el.desc
            or prev.checked != el.checked
            or prev.focused != el.focused
            or prev.enabled != el.enabled
            or _qbounds(prev) != qb
        ):
            item = el.compact_dict()
            if prev.text and prev.text != el.text:
                item["prev_text"] = prev.text
            changed.append(item)
        else:
            added.append(el.compact_dict())

    removed_count = max(0, len(before_exact - after_exact) - len(changed))
    denom = max(1, len(before.elements), len(after.elements))
    change_ratio = round(min(1.0, (len(added) + len(changed) + removed_count) / float(denom)), 3)

    if navigated:
        effect = "navigated"
    elif window_changed:
        effect = _window_effect()
    elif not added and not changed and removed_count == 0 and not refs_shifted:
        if "flag_secure" in state_delta:
            effect = "ui_updated"
        else:
            effect = "ime_toggled" if ime_toggled else "unchanged"
    else:
        effect = "ui_updated"

    # Full UI dump on navigation, major screen replacement (>45% change), #ref shift, or explicit `mode="full"` (R2B-M1/L1)
    if mode == "full" or navigated or refs_shifted or change_ratio > 0.45:
        out_full: dict[str, Any] = {
            "effect": effect,
            "change_ratio": change_ratio,
            "ui_epoch": after.ui_epoch,
            "ui_hash": after.ui_hash,
        }
        if refs_shifted:
            out_full["refs_shifted"] = True
        if state_delta:
            out_full["state_delta"] = state_delta
        return _fit_full_ui_envelope(out_full)

    # Enforce strict `max_chars` budget using exact serialized envelope length (L1)
    out_diff: dict[str, Any] = {
        "effect": effect,
        "change_ratio": change_ratio,
        "ui_epoch": after.ui_epoch,
        "ui_hash": after.ui_hash,
        "count": len(after.elements),
        "added": [],
        "changed": [],
        "removed_count": removed_count,
    }
    if state_delta:
        out_diff["state_delta"] = state_delta
    if after.is_sparse:
        out_diff["sparse"] = True
    if after.text_omitted:
        out_diff["text_omitted"] = True

    used = len(json.dumps(out_diff, ensure_ascii=False, separators=(",", ":"))) + 24
    kept_added: list[dict[str, Any]] = []
    kept_changed: list[dict[str, Any]] = []
    diff_truncated = False
    for item in changed:
        clen = len(json.dumps(item, ensure_ascii=False, separators=(",", ":"))) + 1
        if used + clen > max_chars:
            diff_truncated = True
            break
        kept_changed.append(item)
        used += clen
    for item in added:
        clen = len(json.dumps(item, ensure_ascii=False, separators=(",", ":"))) + 1
        if used + clen > max_chars:
            diff_truncated = True
            break
        kept_added.append(item)
        used += clen

    out_diff["added"] = kept_added
    out_diff["changed"] = kept_changed
    if diff_truncated:
        out_diff["diff_truncated"] = True
    return out_diff


def _parse_uiautomator_xml_full(
    raw_output: str,
    *,
    budget: UiBudgetConfig | None = None,
) -> tuple[list[UiElement], int, bool, dict[str, Any]]:
    """Parse `uiautomator dump` XML with pre-prune security scan, zone-protected budget, and viewport metrics."""
    cfg = (budget or UiBudgetConfig()).validated()
    xml_str = _extract_xml_payload(raw_output)
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as exc:
        raise AdbTransportError(
            f"Failed to parse uiautomator XML: {exc}",
            details={"stage": "uiautomator_dump"},
        ) from exc

    total_raw = 0
    root_area = 0
    root_height = 0
    raw_has_password = False
    raw_texts: list[str] = []

    # Compute viewport geometry from top-level window root(s) so off-screen ScrollView children
    # (e.g. bottom=8000) never distort `root_height` or `viewport_coverage` (M2).
    is_multi_window = root.tag == "displays"
    parsed_windows: list[tuple[int, int, dict[str, Any], ET.Element, tuple[int, int, int, int] | None]] = []
    if is_multi_window:
        displays = list(root.findall("display"))
        primary_disp = next((d for d in displays if d.attrib.get("id") == "0"), displays[0] if displays else root)
        for w_idx, win_el in enumerate(primary_disp.iter("window")):
            try:
                layer = int(win_el.attrib.get("layer", "0"))
            except ValueError:
                layer = 0
            wtype = (win_el.attrib.get("type") or "").strip()
            active = win_el.attrib.get("active") == "true"
            focused = win_el.attrib.get("focused") == "true"
            title = _clean_text(win_el.attrib.get("title", ""), max_len=48)
            wb = _node_bounds(win_el)
            if wb is not None and wtype == "TYPE_APPLICATION":
                wa = (wb[2] - wb[0]) * (wb[3] - wb[1])
                if wa > root_area:
                    root_area = wa
                if wb[3] > root_height:
                    root_height = wb[3]
            w_meta: dict[str, Any] = {
                "type": wtype.replace("TYPE_", "").lower() if wtype.startswith("TYPE_") else wtype,
                "layer": layer,
                "active": active,
                "focused": focused,
            }
            if title:
                w_meta["title"] = title
            if wb is not None:
                w_meta["bounds"] = list(wb)
            parsed_windows.append((layer, -w_idx, w_meta, win_el, wb))
    else:
        for top in root:
            if top.tag == "node":
                tb = _node_bounds(top)
                if tb is not None:
                    ta = (tb[2] - tb[0]) * (tb[3] - tb[1])
                    if ta > root_area:
                        root_area = ta
                    if tb[3] > root_height:
                        root_height = tb[3]

    # Pre-prune pass: capture ALL visible text/password flags across ALL windows BEFORE truncation (V2)
    fallback_area = 0
    fallback_height = 0
    for nd in root.iter("node"):
        total_raw += 1
        nb = _node_bounds(nd)
        if nb is not None:
            area = (nb[2] - nb[0]) * (nb[3] - nb[1])
            if area > fallback_area:
                fallback_area = area
            if nb[3] > fallback_height:
                fallback_height = nb[3]
            if nd.attrib.get("password") == "true":
                raw_has_password = True
            rt = " ".join(nd.attrib.get("text", "").split())
            if rt:
                raw_texts.append(rt)
            rd = " ".join(nd.attrib.get("content-desc", "").split())
            if rd and rd != rt:
                raw_texts.append(rd)
    if root_area == 0:
        root_area = fallback_area
    if root_height == 0:
        root_height = fallback_height

    candidates: list[tuple[int, UiElement]] = []
    seen_keys: set[tuple[str, str, tuple[int, int, int, int]]] = set()
    folded_texts: list[str] = []
    occluding_rects: list[tuple[int, int, int, int]] = []
    windows_summary: list[dict[str, Any]] = []

    def _is_occluded(bounds: tuple[int, int, int, int]) -> bool:
        if not occluding_rects:
            return False
        cx = (bounds[0] + bounds[2]) // 2
        cy = (bounds[1] + bounds[3]) // 2
        for ol, ot, or_, ob in occluding_rects:
            if ol <= cx <= or_ and ot <= cy <= ob:
                return True
        return False

    def _emit_node(
        node: ET.Element,
        *,
        bounds: tuple[int, int, int, int],
        text_override: str | None = None,
        desc_override: str | None = None,
        res_id_override: str | None = None,
    ) -> None:
        text = text_override if text_override is not None else _clean_text(node.attrib.get("text", ""))
        desc = desc_override if desc_override is not None else _clean_text(node.attrib.get("content-desc", ""))
        res_id = res_id_override if res_id_override is not None else _short_res_id(node.attrib.get("resource-id", ""))
        cls_full = node.attrib.get("class", "")
        cls = _short_class(cls_full)
        clickable, long_clickable, scrollable, checkable, checked, enabled, focused, password, editable = _node_flags(node)
        focused_input = is_focused_input_candidate(
            cls,
            editable=editable,
            focused=focused,
            bounds=bounds,
            root_area=root_area,
            root_height=root_height,
        )

        interactive = clickable or long_clickable or editable or checkable or scrollable or focused_input
        has_label = bool(text or desc)

        if not interactive and not (cfg.include_non_interactive_text and has_label):
            return
        if not has_label and not editable and not checkable and not focused_input and not res_id and cls in _GENERIC_CONTAINERS:
            if not scrollable:
                return

        if _is_occluded(bounds):
            return

        dedup_key = (text, desc, bounds)
        if dedup_key in seen_keys:
            return
        seen_keys.add(dedup_key)

        if text_override:
            folded_texts.append(text_override)
        if desc_override:
            folded_texts.append(desc_override)

        # Zone-protected priority (V5):
        # 0 = editable/password/focused OR critical/commit action button (never truncated)
        # 1 = bottom action bar (y >= 0.82H) or top nav/close bar (y <= 0.14H) interactive controls & icons
        # 2 = other interactive with label
        # 3 = non-interactive labeled text
        # 4 = other interactive unlabeled
        cy = (bounds[1] + bounds[3]) // 2
        el_h = bounds[3] - bounds[1]
        el_area = (bounds[2] - bounds[0]) * el_h
        in_protected_zone = root_height >= 400 and (cy >= int(root_height * 0.82) or cy <= int(root_height * 0.14))
        not_backdrop = (root_height == 0 or el_h < int(root_height * 0.35)) and (
            root_area == 0 or el_area < int(root_area * 0.45)
        )
        label_low = _normalize_kw_text(f"{text} {desc}")
        is_security_action = has_label and any(
            kw.lower() in label_low for kw in (CRITICAL_MODAL_KEYWORDS + COMMIT_UI_KEYWORDS)
        )
        if editable or password or focused_input or is_security_action:
            prio = 0
        elif interactive and in_protected_zone and not_backdrop:
            prio = 1
        elif interactive and has_label:
            prio = 2
        elif has_label:
            prio = 3
        else:
            prio = 4

        candidates.append(
            (
                prio,
                UiElement(
                    ref=0,
                    text=text,
                    desc=desc,
                    res_id=res_id,
                    cls=cls,
                    bounds=bounds,
                    clickable=clickable,
                    long_clickable=long_clickable,
                    editable=editable,
                    scrollable=scrollable,
                    checkable=checkable,
                    checked=checked,
                    enabled=enabled,
                    focused=focused,
                    password=password,
                ),
            )
        )

    def _walk(node: ET.Element) -> None:
        bounds = _node_bounds(node)
        if bounds is not None:
            text = _clean_text(node.attrib.get("text", ""))
            desc = _clean_text(node.attrib.get("content-desc", ""))
            clickable, long_clickable, scrollable, checkable, _, _, _, password, editable = _node_flags(node)
            area = (bounds[2] - bounds[0]) * (bounds[3] - bounds[1])

            # Fold lossless non-interactive descendant labels up into unlabeled clickable containers
            can_fold = (
                (clickable or long_clickable or checkable)
                and not (text or desc)
                and not editable
                and not scrollable
                and not password
                and (root_area <= 0 or area < 0.6 * root_area)
            )
            if can_fold:
                t_labels, d_labels, child_rids, interactive_subtrees, lossless_ok = _collect_foldable_child_labels(
                    node,
                    root_area=root_area,
                    root_height=root_height,
                )
                if (t_labels or d_labels) and lossless_ok:
                    parent_rid = _short_res_id(node.attrib.get("resource-id", ""))
                    rid_override = child_rids[0] if (not parent_rid and len(child_rids) == 1) else None
                    _emit_node(
                        node,
                        bounds=bounds,
                        text_override=(_FOLD_SEP.join(t_labels) if t_labels else None),
                        desc_override=(_FOLD_SEP.join(d_labels) if d_labels else None),
                        res_id_override=rid_override,
                    )
                    for sub in interactive_subtrees:
                        _walk(sub)
                    return

            _emit_node(node, bounds=bounds)

        for child in node:
            if child.tag == "node":
                _walk(child)

    if is_multi_window:
        # Walk highest Z-order windows first; track occluding dialogs/IMEs so covered buttons behind them are dropped
        parsed_windows.sort(key=lambda item: (item[0], item[1]), reverse=True)
        for layer, _neg_idx, w_meta, win_el, wb in parsed_windows:
            wtype = (win_el.attrib.get("type") or "").strip()
            active = bool(w_meta["active"])
            focused = bool(w_meta["focused"])
            wh = (wb[3] - wb[1]) if wb is not None else 0
            warea = ((wb[2] - wb[0]) * wh) if wb is not None else 0
            # Skip non-active thin system status/nav bars and non-active OEM floating edge handles
            if wtype == "TYPE_SYSTEM" and not active and not focused and wh < max(220, int(root_height * 0.12)):
                continue
            if "UNKNOWN" in wtype and not active and not focused:
                continue
            windows_summary.append(w_meta)
            before_cands = len(candidates)
            for hier in win_el.findall("hierarchy"):
                for top in hier:
                    if top.tag == "node":
                        _walk(top)
            emitted_in_win = len(candidates) - before_cands
            # Register opaque/interactive higher-layer windows as Z-order occluders for lower layers
            # (require visible nodes emitted for TYPE_SYSTEM so transparent/empty overlays never blank out app UI)
            if wb is not None and warea > 0:
                is_occluder = (
                    wtype in ("TYPE_APPLICATION", "TYPE_INPUT_METHOD")
                    or (
                        wtype == "TYPE_SYSTEM"
                        and emitted_in_win > 0
                        and (active or focused or (root_area > 0 and warea >= int(root_area * 0.25)))
                    )
                )
                if is_occluder:
                    occluding_rects.append(wb)
    else:
        for top in root:
            if top.tag == "node":
                _walk(top)

    elements, total_raw_out, truncated = _finalize_ui_candidates(candidates, total_raw, cfg)
    all_raw = raw_texts + folded_texts
    crit_hits, commit_hits, passive_hits = _scan_security_keywords(all_raw)
    vp_cov, content_cnt = _compute_viewport_metrics(elements, root_area, root_height)
    meta = {
        "ui_hash": compute_ui_hash(elements),
        "viewport_coverage": vp_cov,
        "content_zone_labeled": content_cnt,
        "raw_has_password": raw_has_password,
        "raw_critical_modal_hits": crit_hits,
        "raw_commit_hits": commit_hits,
        "raw_passive_hits": passive_hits,
        "raw_norm_texts": tuple(_normalize_kw_text(t) for t in all_raw if t),
        "windows": tuple(windows_summary[:6]),
    }
    return elements, total_raw_out, truncated, meta


def parse_uiautomator_xml(
    raw_output: str,
    *,
    budget: UiBudgetConfig | None = None,
) -> tuple[list[UiElement], int, bool]:
    """Parse `uiautomator dump` XML into pruned, semantically folded `#ref` `UiElement` list."""
    elements, total_raw, truncated, _ = _parse_uiautomator_xml_full(raw_output, budget=budget)
    return elements, total_raw, truncated


def parse_dumpsys_top_views(
    raw_output: str,
    *,
    budget: UiBudgetConfig | None = None,
) -> tuple[list[UiElement], int, bool]:
    """Fast (~60–180 ms) fallback parser for `dumpsys activity top` View Hierarchy.

    Android `dumpsys activity top` lists tasks bottom-to-top, including stopped background
    activities before the resumed foreground activity. Always prefer the last `mResumed=true`
    activity's View Hierarchy (falling back to the last View Hierarchy block when no activity
    headers are present) and prioritize editable/focused controls within `max_nodes`.
    """
    cfg = (budget or UiBudgetConfig()).validated()

    # Collect (is_resumed, total_raw, [(priority, UiElement)]) per View Hierarchy block
    blocks: list[tuple[bool, int, list[tuple[int, UiElement]]]] = []
    cur_resumed = False
    cur_resumed_seen = False
    in_hierarchy = False
    cur_raw = 0
    cur_candidates: list[tuple[int, UiElement]] = []
    stack: list[tuple[int, int, int]] = []

    def _flush_block() -> None:
        nonlocal in_hierarchy, cur_raw, cur_candidates
        if in_hierarchy and (cur_raw > 0 or cur_candidates):
            blocks.append((cur_resumed, cur_raw, cur_candidates))
        in_hierarchy = False
        cur_raw = 0
        cur_candidates = []
        stack.clear()

    for line in raw_output.splitlines():
        stripped = line.strip()
        if stripped.startswith("TASK ") or stripped.startswith("ACTIVITY "):
            _flush_block()
            cur_resumed = False
            cur_resumed_seen = False
            continue
        if not in_hierarchy and not cur_resumed_seen:
            rm = _MRESUMED_RE.search(stripped)
            if rm:
                cur_resumed = rm.group(1) == "true"
                cur_resumed_seen = True

        if stripped == "View Hierarchy:":
            _flush_block()
            in_hierarchy = True
            continue
        if not in_hierarchy:
            continue
        if stripped.startswith("Looper ") or stripped.startswith("Local FragmentActivity"):
            _flush_block()
            continue

        m = _DUMPSYS_VIEW_RE.match(line)
        if not m:
            continue
        cur_raw += 1
        indent = len(m.group("indent"))
        flags = m.group("flags")
        vis = flags[0]  # 'V' visible, 'I' invisible, 'G' gone
        if vis != "V":
            continue

        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent_x = stack[-1][1] if stack else 0
        parent_y = stack[-1][2] if stack else 0

        l = parent_x + int(m.group("l"))
        t = parent_y + int(m.group("t"))
        r = parent_x + int(m.group("r"))
        b = parent_y + int(m.group("b"))
        stack.append((indent, l, t))

        if r <= l or b <= t:
            continue

        cls_full = m.group("cls")
        cls = _short_class(cls_full)
        res_id = _short_res_id(m.group("resid") or "")
        clickable = "C" in flags
        long_clickable = "L" in flags
        focused = "F" in flags
        editable = "EditText" in cls_full or "AutoComplete" in cls_full
        enabled = "E" in flags

        text = ""
        tm = _TEXT_SNIPPET_RE.search(line)
        if tm:
            text = _clean_text(tm.group(1))

        if not (clickable or long_clickable or editable or res_id or text):
            continue
        if not text and not editable and not clickable and cls in ("LinearLayout", "FrameLayout", "ViewGroup"):
            continue

        if editable:
            prio = 0
        elif (clickable or long_clickable) and (text or res_id):
            prio = 1
        elif text:
            prio = 2
        else:
            prio = 3

        cur_candidates.append(
            (
                prio,
                UiElement(
                    ref=0,
                    text=text,
                    desc="",
                    res_id=res_id,
                    cls=cls,
                    bounds=(l, t, r, b),
                    clickable=clickable,
                    long_clickable=long_clickable,
                    editable=editable,
                    enabled=enabled,
                    focused=focused,
                ),
            )
        )

    _flush_block()
    if not blocks:
        return [], 0, False

    resumed_blocks = [blk for blk in blocks if blk[0]]
    _, total_raw, candidates = resumed_blocks[-1] if resumed_blocks else blocks[-1]
    return _finalize_ui_candidates(candidates, total_raw, cfg)


def _has_fastui_fatal_error(output: str) -> bool:
    return any(tok in output for tok in _FASTUI_FATAL_TOKENS)


def _has_complete_hierarchy(output: str) -> bool:
    return ("<hierarchy" in output and "</hierarchy>" in output) or (
        "<displays" in output and "</displays>" in output
    )


def dump_ui_tree(
    transport: AdbTransport,
    serial: str,
    *,
    mode: str = "full",
    budget: UiBudgetConfig | None = None,
    fastui: FastUiSession | None = None,
    cancel_token: CancelLike | None = None,
) -> UiSnapshot:
    """Capture and prune the UI hierarchy with zero temp files left on the phone.

    For `mode="full"`:
    1. When `budget.use_fastui` is enabled and `fastui` is provided, uses zero-APK transient
       `TspiFastUi` (skips `waitForIdle(1000, 10000)` so animated/video apps never stall 10s).
    2. Falls back transparently to stock `uiautomator dump --compressed /dev/tty` if `fastui`
       is unavailable or incompatible with a vendor ROM.
    """
    cfg = (budget or UiBudgetConfig()).validated()
    t0 = time.perf_counter()

    if mode == "fast":
        res = transport.shell(serial, "dumpsys activity top", timeout_sec=10.0, cancel_token=cancel_token)
        if not res.ok:
            raise AdbTransportError(
                f"dumpsys activity top failed (rc={res.exit_code}): {res.combined[:200]}",
                details={"stage": "dumpsys_fast", "exit_code": res.exit_code},
            )
        elements, total_raw, truncated = parse_dumpsys_top_views(res.stdout, budget=cfg)
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return UiSnapshot(
            mode="fast",
            elements=tuple(elements),
            total_raw_nodes=total_raw,
            pruned_nodes=max(0, total_raw - len(elements)),
            truncated=truncated,
            elapsed_ms=dt_ms,
            timestamp=time.monotonic(),
            source="dumpsys",
            text_omitted=True,
            ui_hash=compute_ui_hash(elements),
        )

    # Tier 1: zero-waitForIdle transient TspiFastUi DEX via app_process
    if cfg.use_fastui and fastui is not None:
        fast_xml = ""
        for compressed in (True, False):
            try:
                try:
                    cand_xml = fastui.dump_xml(
                        compressed=compressed,
                        all_windows=cfg.multi_window,
                        timeout_sec=10.0,
                        cancel_token=cancel_token,
                    )
                except TypeError as exc:
                    if "all_windows" not in str(exc):
                        raise
                    cand_xml = fastui.dump_xml(
                        compressed=compressed,
                        timeout_sec=10.0,
                        cancel_token=cancel_token,
                    )
            except AdbTransportError as exc:
                if cancel_token is not None:
                    cancel_token.check()
                if exc.details.get("stage") == "fastui_unavailable":
                    fast_xml = ""
                    break
                if "timed out" in str(exc).lower():
                    raise AdbTransportError(
                        str(exc),
                        details={"stage": "uiautomator_dump", "reason": "fastui_timeout"},
                    ) from exc
                raise

            if _has_complete_hierarchy(cand_xml):
                fast_xml = cand_xml
                break
            if _has_fastui_fatal_error(cand_xml):
                fastui.mark_failed(permanent=True)
                fast_xml = ""
                break
            if "null root node" in cand_xml.lower():
                raise AdbTransportError(
                    "TspiFastUi returned null root node",
                    details={"stage": "uiautomator_dump", "reason": "fastui_null_root", "output_head": cand_xml[:200]},
                )
            if not compressed:
                fastui.mark_failed(permanent=False)
                fast_xml = ""

        if _has_complete_hierarchy(fast_xml):
            elements, total_raw, truncated, meta = _parse_uiautomator_xml_full(fast_xml, budget=cfg)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return UiSnapshot(
                mode="full",
                elements=tuple(elements),
                total_raw_nodes=total_raw,
                pruned_nodes=max(0, total_raw - len(elements)),
                truncated=truncated,
                elapsed_ms=dt_ms,
                timestamp=time.monotonic(),
                source="fastui",
                text_omitted=False,
                **meta,
            )

    # Tier 2: stock uiautomator dump streaming via /dev/tty (never creates /sdcard/window_dump.xml)
    raw_bytes = transport.exec_bytes(
        serial,
        "uiautomator dump --compressed /dev/tty",
        timeout_sec=15.0,
        cancel_token=cancel_token,
    )
    xml_text = raw_bytes.decode("utf-8", errors="replace")
    if "could not get idle state" in xml_text.lower():
        raise AdbTransportError(
            "uiautomator timed out waiting for idle state",
            details={"stage": "uiautomator_dump", "reason": "uiautomator_idle_timeout", "output_head": xml_text[:200]},
        )
    if "<hierarchy" not in xml_text:
        # Retry once without --compressed in case a vendor ROM rejects --compressed on specific views
        raw_bytes = transport.exec_bytes(
            serial,
            "uiautomator dump /dev/tty",
            timeout_sec=15.0,
            cancel_token=cancel_token,
        )
        xml_text = raw_bytes.decode("utf-8", errors="replace")
        if "could not get idle state" in xml_text.lower():
            raise AdbTransportError(
                "uiautomator timed out waiting for idle state",
                details={"stage": "uiautomator_dump", "reason": "uiautomator_idle_timeout", "output_head": xml_text[:200]},
            )

    elements, total_raw, truncated, meta = _parse_uiautomator_xml_full(xml_text, budget=cfg)
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return UiSnapshot(
        mode="full",
        elements=tuple(elements),
        total_raw_nodes=total_raw,
        pruned_nodes=max(0, total_raw - len(elements)),
        truncated=truncated,
        elapsed_ms=dt_ms,
        timestamp=time.monotonic(),
        source="uiautomator",
        text_omitted=False,
        **meta,
    )
