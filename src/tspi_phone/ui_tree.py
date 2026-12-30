"""Low-context UI hierarchy parser, token-budget pruner, `#ref` cache, and fast dumpsys mode."""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any

from .config import UiBudgetConfig
from .exceptions import AdbTransportError
from .fastui_dex import FastUiSession
from .transport import AdbTransport, CancelLike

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
        """Minimal JSON dict omitting False/empty attributes to save agent context tokens."""
        d: dict[str, Any] = {
            "ref": self.ref,
            "bounds": list(self.bounds),
            "center": list(self.center),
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
    """Pruned, token-budgeted UI snapshot with `#ref` lookup and locator helpers."""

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

    def find_by_ref(self, ref: int) -> UiElement | None:
        for el in self.elements:
            if el.ref == ref:
                return el
        return None

    def element_at(self, x: int, y: int) -> UiElement | None:
        """Return the smallest-area element covering (x, y) (preferring labeled/clickable)."""
        hits = [el for el in self.elements if el.contains(x, y)]
        if not hits:
            return None
        hits.sort(key=lambda e: (0 if (e.text or e.desc) else 1, e.area))
        return hits[0]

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
                    if cand_t != t_q and cand_d != t_q:
                        continue
                elif t_q not in cand_t and t_q not in cand_d:
                    continue
            if d_q is not None:
                cand_d = el.desc.lower()
                if exact and cand_d != d_q:
                    continue
                if not exact and d_q not in cand_d:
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
        return any(el.password for el in self.elements)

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
        """True when the UI tree lacks actionable text/labels (e.g. Canvas, video, Flutter, WebView)."""
        if not self.elements:
            return True
        if self.text_omitted:
            return False
        labeled_or_editable = sum(1 for el in self.elements if el.text or el.desc or el.editable)
        return labeled_or_editable == 0 and len(self.elements) <= 2

    def to_compact_dict(self, *, max_chars: int = 4500) -> dict[str, Any]:
        """Serialize snapshot within a strict `max_chars` JSON character budget."""
        meta_skeleton: dict[str, Any] = {
            "mode": self.mode,
            "count": len(self.elements),
            "raw_nodes": self.total_raw_nodes,
            "elapsed_ms": self.elapsed_ms,
            "elements": [],
        }
        if self.source:
            meta_skeleton["source"] = self.source
        if self.cached:
            meta_skeleton["cached"] = True
        if self.degraded_from is not None:
            meta_skeleton["degraded_from"] = self.degraded_from
            meta_skeleton["degraded_reason"] = self.degraded_reason or "uiautomator_dump_failed"
        if self.text_omitted:
            meta_skeleton["text_omitted"] = True
        if self.is_sparse:
            meta_skeleton["sparse"] = True

        # Reserve exact wrapper size plus truncation suffix overhead so total JSON never overflows max_chars
        base_overhead = len(json.dumps(meta_skeleton, ensure_ascii=False, separators=(",", ":"))) + 36
        kept: list[dict[str, Any]] = []
        used = base_overhead
        truncated = self.truncated

        for el in self.elements:
            item = el.compact_dict()
            chunk_len = len(json.dumps(item, ensure_ascii=False, separators=(",", ":"))) + 1
            if kept and used + chunk_len > max_chars:
                truncated = True
                break
            kept.append(item)
            used += chunk_len

        out: dict[str, Any] = {
            "mode": self.mode,
            "count": len(kept),
            "raw_nodes": self.total_raw_nodes,
            "elapsed_ms": self.elapsed_ms,
            "elements": kept,
        }
        if self.source:
            out["source"] = self.source
        if self.cached:
            out["cached"] = True
        if self.degraded_from is not None:
            out["degraded_from"] = self.degraded_from
            out["degraded_reason"] = self.degraded_reason or "uiautomator_dump_failed"
        if self.text_omitted:
            out["text_omitted"] = True
        if self.is_sparse:
            out["sparse"] = True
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


def parse_uiautomator_xml(
    raw_output: str,
    *,
    budget: UiBudgetConfig | None = None,
) -> tuple[list[UiElement], int, bool]:
    """Parse `uiautomator dump` XML into pruned, `#ref`-indexed `UiElement` list."""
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
    candidates: list[tuple[int, UiElement]] = []
    seen_keys: set[tuple[str, str, tuple[int, int, int, int]]] = set()

    for node in root.iter("node"):
        total_raw += 1
        b_str = node.attrib.get("bounds", "")
        m = _BOUNDS_RE.match(b_str)
        if not m:
            continue
        l, t, r, b = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        if r <= l or b <= t:
            continue

        text = _clean_text(node.attrib.get("text", ""))
        desc = _clean_text(node.attrib.get("content-desc", ""))
        res_id = _short_res_id(node.attrib.get("resource-id", ""))
        cls_full = node.attrib.get("class", "")
        cls = _short_class(cls_full)

        clickable = node.attrib.get("clickable") == "true"
        long_clickable = node.attrib.get("long-clickable") == "true"
        scrollable = node.attrib.get("scrollable") == "true"
        checkable = node.attrib.get("checkable") == "true"
        checked = node.attrib.get("checked") == "true"
        enabled = node.attrib.get("enabled", "true") != "false"
        focused = node.attrib.get("focused") == "true"
        password = node.attrib.get("password") == "true"
        editable = "EditText" in cls_full or "AutoComplete" in cls_full or password

        interactive = clickable or long_clickable or editable or checkable or scrollable
        has_label = bool(text or desc)

        if not interactive and not (cfg.include_non_interactive_text and has_label):
            continue
        # Drop huge nameless container layouts unless scrollable/editable
        if not has_label and not editable and not checkable and not res_id and cls in (
            "View",
            "ViewGroup",
            "FrameLayout",
            "LinearLayout",
            "RelativeLayout",
            "ConstraintLayout",
        ):
            if not scrollable:
                continue

        dedup_key = (text, desc, (l, t, r, b))
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        # Priority: 0 = editable/password, 1 = interactive with label, 2 = labeled text, 3 = interactive unlabeled
        if editable or password:
            prio = 0
        elif interactive and has_label:
            prio = 1
        elif has_label:
            prio = 2
        else:
            prio = 3

        candidates.append(
            (
                prio,
                UiElement(
                    ref=0,
                    text=text,
                    desc=desc,
                    res_id=res_id,
                    cls=cls,
                    bounds=(l, t, r, b),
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

    truncated = len(candidates) > cfg.max_nodes
    if truncated:
        # Keep highest-priority elements first, then restore natural reading order (top-to-bottom, left-to-right)
        candidates.sort(key=lambda pair: (pair[0], pair[1].bounds[1], pair[1].bounds[0]))
        kept_raw = [el for _, el in candidates[: cfg.max_nodes]]
        kept_raw.sort(key=lambda el: (el.bounds[1], el.bounds[0]))
    else:
        kept_raw = [el for _, el in candidates]

    indexed = [
        UiElement(
            ref=idx,
            text=el.text,
            desc=el.desc,
            res_id=el.res_id,
            cls=el.cls,
            bounds=el.bounds,
            clickable=el.clickable,
            long_clickable=el.long_clickable,
            editable=el.editable,
            scrollable=el.scrollable,
            checkable=el.checkable,
            checked=el.checked,
            enabled=el.enabled,
            focused=el.focused,
            password=el.password,
        )
        for idx, el in enumerate(kept_raw, start=1)
    ]
    return indexed, total_raw, truncated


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

    truncated = len(candidates) > cfg.max_nodes
    if truncated:
        candidates.sort(key=lambda pair: (pair[0], pair[1].bounds[1], pair[1].bounds[0]))
        kept_raw = [el for _, el in candidates[: cfg.max_nodes]]
        kept_raw.sort(key=lambda el: (el.bounds[1], el.bounds[0]))
    else:
        kept_raw = [el for _, el in candidates]

    indexed = [
        UiElement(
            ref=idx,
            text=el.text,
            desc=el.desc,
            res_id=el.res_id,
            cls=el.cls,
            bounds=el.bounds,
            clickable=el.clickable,
            long_clickable=el.long_clickable,
            editable=el.editable,
            enabled=el.enabled,
            focused=el.focused,
        )
        for idx, el in enumerate(kept_raw, start=1)
    ]
    return indexed, total_raw, truncated


def _has_fastui_fatal_error(output: str) -> bool:
    return any(tok in output for tok in _FASTUI_FATAL_TOKENS)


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
        )

    # Tier 1: zero-waitForIdle transient TspiFastUi DEX via app_process
    if cfg.use_fastui and fastui is not None:
        try:
            fast_xml = fastui.dump_xml(compressed=True, timeout_sec=10.0, cancel_token=cancel_token)
        except AdbTransportError as exc:
            if cancel_token is not None:
                cancel_token.check()
            if exc.details.get("stage") == "fastui_unavailable":
                fast_xml = ""
            elif "timed out" in str(exc).lower():
                raise AdbTransportError(
                    str(exc),
                    details={"stage": "uiautomator_dump", "reason": "fastui_timeout"},
                ) from exc
            else:
                raise
        else:
            if "<hierarchy" not in fast_xml:
                if _has_fastui_fatal_error(fast_xml):
                    fastui.mark_failed()
                    fast_xml = ""
                elif "null root node" in fast_xml.lower():
                    raise AdbTransportError(
                        "TspiFastUi returned null root node",
                        details={"stage": "uiautomator_dump", "reason": "fastui_null_root", "output_head": fast_xml[:200]},
                    )
                else:
                    fast_xml = fastui.dump_xml(compressed=False, timeout_sec=10.0, cancel_token=cancel_token)
                    if "<hierarchy" not in fast_xml:
                        if _has_fastui_fatal_error(fast_xml):
                            fastui.mark_failed()
                            fast_xml = ""
                        elif "null root node" in fast_xml.lower():
                            raise AdbTransportError(
                                "TspiFastUi returned null root node",
                                details={"stage": "uiautomator_dump", "reason": "fastui_null_root", "output_head": fast_xml[:200]},
                            )
                        else:
                            fastui.mark_failed()
                            fast_xml = ""

            if "<hierarchy" in fast_xml:
                elements, total_raw, truncated = parse_uiautomator_xml(fast_xml, budget=cfg)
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

    elements, total_raw, truncated = parse_uiautomator_xml(xml_text, budget=cfg)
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
    )
