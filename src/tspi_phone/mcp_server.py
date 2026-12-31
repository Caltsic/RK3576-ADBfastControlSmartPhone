"""Zero-dependency low-context MCP (Model Context Protocol, JSON-RPC 2.0 over stdio) server."""

from __future__ import annotations

import json
import math
import os
import queue
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .config import (
    DEFAULT_MAX_INLINE_BYTES,
    DEFAULT_MCP_IDLE_TIMEOUT_SEC,
    DEFAULT_SCREENSHOT_MAX_WIDTH,
    DEFAULT_UI_MAX_CHARS,
    DEFAULT_UI_MAX_NODES,
    PACKAGE_VERSION,
    PhoneConfig,
)
from .controller import PhoneController
from .exceptions import GuardBlockedError, PhoneError
from .fastpath import FastPathRouter, is_interrupt_command
from .guard import ActionGuard
from .tasks import CancellationToken, TaskController

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "tspi-phone",
    "version": PACKAGE_VERSION,
}

MCP_INSTRUCTIONS = (
    "TaishanPi RK3576 fast ADB smartphone control engine. "
    "1) Shortest path first: use phone_app(action='open_deeplink'|'launch'|'open_setting'|'open_url'|'open_search'|'app_functions') "
    "or phone_fastpath instead of paging across launchers. "
    "2) Low-context perception & Act-and-Diff: call phone_observe once for state + #ref pruned UI (with ui_epoch/ui_hash) + <=96KiB JPEG. "
    "On subsequent actions, pass observe_after='diff' on phone_tap/phone_swipe/phone_input/phone_key/phone_app to get atomic post-action state+UI diff in 1 round-trip! "
    "Prefer #ref (+ expected_epoch) or text/desc/res_id locators over raw pixel coords; for scaled images pass normalized=true in [0,1]. "
    "If ui.sparse=true or ui.text_omitted=true or tiny text is unreadable, call phone_observe_roi(roi=[x1,y1,x2,y2], annotate_som=true) for a native-res zoomed crop (<=96KiB). "
    "Clients that offload MCP images to disk (e.g. agy) should pass return_image=false and read screenshot.path directly. "
    "3) High-leverage local primitives (save LLM round-trips): "
    "use phone_plan for 2-3 step deterministic sequences (hard cap 5; never use #ref after step 0; never pass confirm_token; non-final steps cannot commit/submit); "
    "use phone_scroll_find to scroll-and-locate items locally on RK3576; use phone_collect_list to aggregate multi-page lists in 1 call; "
    "use phone_status(include_sysinfo=true, include_ime=true) for zero-screenshot telemetry & IME/password focus checks. "
    "4) Pass Chinese/Unicode directly to phone_input (zero-APK clipboard+paste or ADBKeyboard). "
    "5) Two-Tier ActionGuard: payment/banking/password/biometric/FLAG_SECURE/permission/commit actions return blocked=true with a single-use confirm_token (60s TTL); "
    "ALWAYS ask the human before retrying that exact single action with confirm_token. Safe escape keys (back/home/sleep) never block."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "phone_status",
        "description": "Fast (~60-200ms) state: screen on/off/dozing, locked, foreground package/activity, flag_secure, resolution, rotation; optional sysinfo & IME focus/password/Enter action.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_sysinfo": {"type": "boolean", "description": "Also fetch battery, Wi-Fi, Bluetooth, and media volume."},
                "include_ime": {"type": "boolean", "description": "Also fetch zero-screenshot IME visibility, focus, password inputType, and Enter action."},
            },
        },
    },
    {
        "name": "phone_observe",
        "description": (
            "Unified low-context perception: state + pruned #ref interactive UI elements (with ui_epoch/ui_hash/sparse) + fast downscaled JPEG screenshot "
            "(<=96KiB inline preview when return_image=true; set return_image=false to read screenshot.path directly)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_screenshot": {"type": "boolean", "description": "Capture fast JPEG screenshot (default true)."},
                "ui_mode": {"type": "string", "enum": ["auto", "full", "fast", "none"], "description": "UI tree mode (default auto=full)."},
                "output_path": {"type": "string", "description": "Optional save path for screenshot."},
                "max_width": {"type": "integer", "description": "Screenshot width cap in px (default 540)."},
                "return_image": {"type": "boolean", "description": "Include MCP inline image block (default true; false for agy read_file)."},
                "max_inline_bytes": {"type": "integer", "description": "Inline JPEG byte cap (default 98304)."},
                "max_nodes": {"type": "integer", "description": "Max pruned UI elements (default 60)."},
                "max_chars": {"type": "integer", "description": "Max JSON chars for UI block (default 4500)."},
                "force_refresh": {"type": "boolean", "description": "Bypass short UI TTL cache."},
                "annotate_som": {"type": "boolean", "description": "Draw #ref Set-of-Mark boxes onto screenshot (default false)."},
            },
        },
    },
    {
        "name": "phone_observe_roi",
        "description": "Native-resolution normalized ROI crop & zoom (2-4x sharper than 540px preview, optional crop-local #ref SoM, <=96KiB inline JPEG) for dense icons/small text/sparse UI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "roi": {
                    "type": "array",
                    "items": {"type": "number"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Normalized crop box [x1, y1, x2, y2] in [0.0, 1.0] with span >= 0.05.",
                },
                "output_path": {"type": "string", "description": "Optional save path for cropped image."},
                "max_width": {"type": "integer", "description": "Output crop width cap in px (default 1080; 0 for unscaled native crop)."},
                "return_image": {"type": "boolean", "description": "Include MCP inline image block (default true; false for agy read_file)."},
                "max_inline_bytes": {"type": "integer", "description": "Inline JPEG byte cap (default 98304)."},
                "annotate_som": {"type": "boolean", "description": "Draw crop-local #ref Set-of-Mark boxes (default false)."},
            },
            "required": ["roi"],
        },
    },
    {
        "name": "phone_tap",
        "description": "Tap, double-tap, or long-press by #ref (+ optional expected_epoch), text/desc/res_id locator, or (x,y). Supports atomic observe_after='diff'|'full'. Guard-checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ref": {"type": "integer", "description": "Element #ref from last phone_observe."},
                "expected_epoch": {"type": "integer", "description": "Optional ui_epoch guard to reject stale #ref taps."},
                "text": {"type": "string", "description": "Match element by visible text or content-desc."},
                "desc": {"type": "string"},
                "res_id": {"type": "string"},
                "exact": {"type": "boolean"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "normalized": {"type": "boolean", "description": "Interpret (x,y) in [0.0, 1.0] screen ratio."},
                "double_tap": {"type": "boolean", "description": "Perform a fast double-tap."},
                "interval_ms": {"type": "integer", "description": "Gap between double-tap clicks in ms (default 80)."},
                "long_press_ms": {"type": "integer", "description": "Hold duration in ms (>0 for long press; mutually exclusive with double_tap)."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Atomic post-action Act-and-Diff perception (default none)."},
                "settle_sec": {"type": "number", "description": "Settle wait before observe_after (default 0.25)."},
                "confirm_token": {"type": "string", "description": "Single-use token from prior GuardBlockedError after human confirmation."},
            },
        },
    },
    {
        "name": "phone_swipe",
        "description": "Scroll by direction (up|down|left|right), swipe (x1,y1)->(x2,y2), or drag-and-drop (drag=true). Supports normalized 0..1 coords and observe_after='diff'. Guard-checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
                "x1": {"type": "number"},
                "y1": {"type": "number"},
                "x2": {"type": "number"},
                "y2": {"type": "number"},
                "normalized": {"type": "boolean", "description": "Interpret endpoint coords in [0.0, 1.0] screen ratio."},
                "drag": {"type": "boolean", "description": "Use native Android drag-and-drop (requires x1,y1,x2,y2)."},
                "distance_ratio": {"type": "number", "description": "Swipe span ratio 0.15..0.85 (default 0.55)."},
                "duration_ms": {"type": "integer", "description": "Gesture duration ms (default 280 swipe / 600 drag)."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Atomic post-action Act-and-Diff perception (default none)."},
                "settle_sec": {"type": "number", "description": "Settle wait before observe_after (default 0.25)."},
                "confirm_token": {"type": "string"},
            },
        },
    },
    {
        "name": "phone_input",
        "description": "Input Chinese, Unicode, Emoji, or ASCII text (zero-APK clipboard+paste or ADBKeyboard). Optionally tap ref/locator first and attach observe_after='diff'. Guard-checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to input."},
                "ref": {"type": "integer", "description": "Optional #ref of input box to tap first."},
                "expected_epoch": {"type": "integer", "description": "Optional ui_epoch guard for #ref."},
                "locator_text": {"type": "string"},
                "desc": {"type": "string"},
                "res_id": {"type": "string"},
                "strategy": {"type": "string", "enum": ["auto", "clipboard", "adb_keyboard", "ascii"]},
                "clear_first": {"type": "boolean"},
                "submit": {"type": "boolean", "description": "Press Enter after input."},
                "clear_clipboard_after": {"type": "boolean"},
                "restore_clipboard": {"type": "boolean", "description": "Backup and restore previous clipboard around paste."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Atomic post-action Act-and-Diff perception (default none)."},
                "settle_sec": {"type": "number", "description": "Settle wait before observe_after (default 0.25)."},
                "confirm_token": {"type": "string"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "phone_key",
        "description": "Press single key (key='home'|'back'|'enter'|...) OR simultaneous key combo (keys=['ctrl','a']). Supports observe_after='diff'. Safe escape keys never block.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"description": "Single key alias or Android keycode."},
                "keys": {"type": "array", "items": {"type": "string"}, "description": "Two or more keys for simultaneous key_combo."},
                "long_press": {"type": "boolean"},
                "hold_ms": {"type": "integer", "description": "Hold duration in ms for key_combo."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Atomic post-action Act-and-Diff perception (default none)."},
                "settle_sec": {"type": "number", "description": "Settle wait before observe_after (default 0.25)."},
                "confirm_token": {"type": "string"},
            },
        },
    },
    {
        "name": "phone_clipboard",
        "description": "Read, write, or clear Android primary clipboard (UTF-8/Chinese supported). Guard-checked on secure/payment screens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "set", "clear"]},
                "text": {"type": "string", "description": "Text to write (for action='set')."},
                "max_chars": {"type": "integer", "description": "Max returned chars for action='get' (default 4500)."},
                "confirm_token": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_app",
        "description": "Launch/stop/list apps, open allowlisted deep-links, discover Android 16 AppFunctions, open URL/Settings/global search, or control statusbar. Supports observe_after='diff'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "launch",
                        "stop",
                        "list",
                        "open_deeplink",
                        "list_deeplinks",
                        "app_functions",
                        "open_url",
                        "open_setting",
                        "open_search",
                        "statusbar",
                    ],
                },
                "app": {"type": "string", "description": "Alias, package, or pkg/.Activity (for launch/stop/open_deeplink)."},
                "route": {"type": "string", "description": "Allowlisted deep-link route like search|route|video (for open_deeplink)."},
                "params": {"type": "object", "description": "Template params dict e.g. {'query':'咖啡'} (for open_deeplink)."},
                "url": {"type": "string", "description": "HTTP(S) URL or deep-link URI (for open_url)."},
                "setting": {"type": "string", "description": "Setting name like wifi|bluetooth|display|sound|battery|storage|apps|app_details (for open_setting)."},
                "package": {"type": "string", "description": "Target package for open_setting(setting='app_details') or app_functions."},
                "panel": {"type": "string", "enum": ["notifications", "settings", "collapse"], "description": "Statusbar action (for statusbar)."},
                "query": {"type": "string", "description": "Substring filter (for list)."},
                "third_party_only": {"type": "boolean"},
                "limit": {"type": "integer"},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Atomic post-action Act-and-Diff perception (default none)."},
                "settle_sec": {"type": "number", "description": "Settle wait before observe_after (default 0.35)."},
                "confirm_token": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_plan",
        "description": (
            "Controlled speculative micro-plan (2-3 steps typical, hard cap 5) enforcing 5 safety laws: "
            "no batch confirm_token, no #ref after step 0, no irreversible non-final steps, per-step fresh ActionGuard, and fail-fast expect assertions + final diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {"type": "object"},
                    "minItems": 1,
                    "maxItems": 5,
                    "description": "Ordered list of 1..5 step objects with 'op' (tap|double_tap|swipe|input|key|wait|launch|open_deeplink|open_setting|open_search|sleep) and optional 'expect'.",
                },
                "settle_sec": {"type": "number", "description": "Default inter-step settle wait in seconds (default 0.25)."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Post-plan perception mode (default diff)."},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "phone_scroll_find",
        "description": "Scroll locally on RK3576 until a target UI element (text/desc/res_id) appears or end-of-list is reached (zero per-swipe LLM turns). Optional tap_on_found (guard-checked).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "res_id": {"type": "string"},
                "exact": {"type": "boolean"},
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Scroll direction (default down)."},
                "max_swipes": {"type": "integer", "description": "Max swipe iterations 0..15 (default 6)."},
                "distance_ratio": {"type": "number", "description": "Swipe span ratio 0.15..0.85 (default 0.48)."},
                "duration_ms": {"type": "integer", "description": "Swipe duration ms (default 500)."},
                "settle_sec": {"type": "number", "description": "Wait after each swipe in seconds (default 0.3)."},
                "tap_on_found": {"type": "boolean", "description": "Tap matched element immediately upon finding (guard-checked, default false)."},
                "observe_after": {"type": "string", "enum": ["none", "diff", "full"], "description": "Post-tap observation when tap_on_found=true (default none)."},
            },
        },
    },
    {
        "name": "phone_collect_list",
        "description": "Scroll locally across pages and return deduplicated visible items (with end-of-list detection and live #ref for items on final page) for 1-turn synthesis/comparison.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Scroll direction (default down)."},
                "max_pages": {"type": "integer", "description": "Max pages to scan 1..10 (default 4)."},
                "max_items": {"type": "integer", "description": "Max deduplicated items 1..100 (default 40)."},
                "max_chars": {"type": "integer", "description": "Max JSON chars budget for collected items (default 4500)."},
                "distance_ratio": {"type": "number", "description": "Swipe span ratio (default 0.45)."},
                "duration_ms": {"type": "integer", "description": "Swipe duration ms (default 500)."},
                "settle_sec": {"type": "number", "description": "Wait after each swipe in seconds (default 0.35)."},
                "clickable_only": {"type": "boolean", "description": "Only keep clickable/editable items (default false)."},
            },
        },
    },
    {
        "name": "phone_wait",
        "description": "Interruptibly wait for foreground package change and/or UI element match (fast state-only polling when only package is specified).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "res_id": {"type": "string"},
                "package": {"type": "string", "description": "Wait for foreground package substring/exact match."},
                "exact": {"type": "boolean"},
                "timeout_sec": {"type": "number", "description": "Max wait seconds (default 10.0)."},
                "poll_interval_sec": {"type": "number", "description": "Poll interval seconds (default 0.5)."},
            },
        },
    },
    {
        "name": "phone_fastpath",
        "description": "Stage-2 L0 deterministic fast-path command (e.g. 'back', 'scroll_down', 'open:settings', 'setting:bluetooth', 'search', 'stop' to preempt active task).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "L0 command or short Chinese/English utterance."},
                "confirm_token": {"type": "string"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "phone_doctor",
        "description": "Non-destructive diagnostics: anti-emulator check, non-root plugdev, touch INJECT_EVENTS, Chinese clipboard, fastcap speed, zero-residue audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_screenshot_test": {"type": "boolean"},
            },
        },
    },
]


def _compact_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _req_str(args: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if key not in args or args[key] is None:
        raise ValueError(f"Missing required string argument {key!r}")
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Argument {key!r} must be a string, got {type(val).__name__}")
    if not allow_empty and not val.strip():
        raise ValueError(f"Argument {key!r} must not be empty")
    return val


def _opt_str(args: dict[str, Any], key: str, default: str | None = None) -> str | None:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, str):
        raise ValueError(f"Argument {key!r} must be a string, got {type(val).__name__}")
    return val


def _opt_nonempty_str(args: dict[str, Any], key: str, default: str) -> str:
    """Optional string parameter that rejects empty/whitespace-only explicit strings instead of silently defaulting (L1)."""
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, str):
        raise ValueError(f"Argument {key!r} must be a string, got {type(val).__name__}")
    if not val.strip():
        raise ValueError(f"Argument {key!r} must not be empty")
    return val.strip()


def _opt_bool(args: dict[str, Any], key: str, default: bool) -> bool:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"Argument {key!r} must be a boolean, got {val!r}")
    return val


def _opt_int(args: dict[str, Any], key: str, default: int | None = None) -> int | None:
    val = args.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Argument {key!r} must be an integer, got {val!r}")
    return val


def _opt_num(args: dict[str, Any], key: str, default: float | None = None) -> float | None:
    val = args.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Argument {key!r} must be a finite number, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Argument {key!r} must be finite, got {val!r}")
    return f


def _resolve_idle_timeout(idle_timeout_sec: float | None = None) -> float:
    if idle_timeout_sec is not None:
        v = float(idle_timeout_sec)
        if not math.isfinite(v):
            raise ValueError("idle_timeout_sec must be finite")
        return max(2.0, min(300.0, v))
    raw = os.environ.get("TSPI_PHONE_MCP_IDLE_TIMEOUT", "").strip()
    if raw:
        try:
            v = float(raw)
            if math.isfinite(v):
                return max(2.0, min(300.0, v))
        except ValueError:
            pass
    return DEFAULT_MCP_IDLE_TIMEOUT_SEC


class MCPPhoneSession:
    """In-process auto-cleaning warm phone session for `tspi-phone mcp`.

    Reuses `fastcap` push & capability cache across rapid multi-step agent loops, while
    unconditionally removing on-phone temporary files and releasing device locks on idle timeout,
    stdin EOF, or SIGTERM. Keeps `ActionGuard` persistent so 60s `confirm_token`s survive idle sleep.
    """

    def __init__(
        self,
        config: PhoneConfig | None = None,
        *,
        idle_timeout_sec: float | None = None,
        controller_factory: Any = None,
    ) -> None:
        self.config = (config or PhoneConfig()).validated()
        self.idle_timeout_sec = _resolve_idle_timeout(idle_timeout_sec)
        self.guard = ActionGuard(self.config.guard)
        self.tasks = TaskController()
        self._factory = controller_factory or (lambda cfg, guard: PhoneController(cfg, guard=guard))
        self._mu = threading.RLock()
        self._in_flight_cv = threading.Condition(self._mu)
        self._interrupt_lock = threading.Lock()
        self._interrupt_gen: int = 0
        self._pending_worker_tasks: int = 0
        self._ctrl: PhoneController | None = None
        self._router: FastPathRouter | None = None
        self._timer: threading.Timer | None = None
        self._timer_gen: int = 0
        self._last_activity: float = 0.0
        self._in_flight: int = 0
        self._closed = False
        self._shutdown_tok = CancellationToken(name="mcp_shutdown")
        self._session_auto_temps: list[Path] = []

    def _cancel_timer_locked(self) -> None:
        self._timer_gen += 1
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _arm_timer_locked(self) -> None:
        self._cancel_timer_locked()
        if self._closed or self._in_flight > 0 or self._ctrl is None or not self._ctrl.is_open:
            return
        self._last_activity = time.monotonic()
        gen = self._timer_gen
        t = threading.Timer(self.idle_timeout_sec, self._on_idle_timeout, args=(gen,))
        t.daemon = True
        t.start()
        self._timer = t

    def _on_idle_timeout(self, gen: int) -> None:
        with self._mu:
            if gen != self._timer_gen or self._closed or self._in_flight > 0 or self._ctrl is None:
                return
            # Hold session & UI cache alive while a 60s confirm_token is awaiting human approval (V6)
            if self.guard.has_pending_tokens():
                self._timer_gen += 1
                recheck = min(self.idle_timeout_sec, 5.0)
                t = threading.Timer(recheck, self._on_idle_timeout, args=(self._timer_gen,))
                t.daemon = True
                t.start()
                self._timer = t
                return
            remaining = self.idle_timeout_sec - (time.monotonic() - self._last_activity)
            if remaining > 0.05:
                self._timer_gen += 1
                t = threading.Timer(remaining, self._on_idle_timeout, args=(self._timer_gen,))
                t.daemon = True
                t.start()
                self._timer = t
                return
            self._close_ctrl_locked(remove_auto_temps=False)

    def _set_task_ttl_safe(self, ctrl: PhoneController | None, active: bool) -> None:
        if ctrl is not None and hasattr(ctrl, "set_active_task_ttl"):
            try:
                ctrl.set_active_task_ttl(active, max_idle_sec=self.idle_timeout_sec)
            except TypeError:
                try:
                    ctrl.set_active_task_ttl(active)
                except Exception:
                    pass
            except Exception:
                pass

    def _close_ctrl_locked(self, *, remove_auto_temps: bool) -> None:
        self._cancel_timer_locked()
        ctrl = self._ctrl
        self._ctrl = None
        self._router = None
        if ctrl is not None:
            for p in getattr(ctrl, "_auto_temp_files", ()):
                if isinstance(p, Path) and p not in self._session_auto_temps:
                    self._session_auto_temps.append(p)
            ctrl.close(remove_auto_temps=remove_auto_temps)
        if remove_auto_temps:
            for p in self._session_auto_temps:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            self._session_auto_temps.clear()
        elif len(self._session_auto_temps) > 8:
            for p in self._session_auto_temps[:-8]:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            self._session_auto_temps = self._session_auto_temps[-8:]

    def _ensure_ctrl_locked(self, *, cancel_token: Any = None) -> tuple[PhoneController, FastPathRouter]:
        if self._closed:
            raise RuntimeError("MCPPhoneSession is closed")
        if self._ctrl is None or not self._ctrl.is_open:
            ctrl = self._factory(self.config, self.guard)
            ctrl.open(cancel_token=cancel_token)
            self._ctrl = ctrl
            self._router = FastPathRouter(ctrl, task_controller=self.tasks)
        assert self._router is not None
        return self._ctrl, self._router

    @property
    def interrupt_gen(self) -> int:
        with self._interrupt_lock:
            return self._interrupt_gen

    def enqueue_worker_task(self) -> int:
        """Stamp and register a queued/opening worker task for race-free preemption (R2-M2)."""
        with self._interrupt_lock:
            self._pending_worker_tasks += 1
            return self._interrupt_gen

    def finish_worker_task(self) -> None:
        with self._interrupt_lock:
            self._pending_worker_tasks = max(0, self._pending_worker_tasks - 1)

    def trigger_interrupt(self, reason: str = "l0_fastpath_stop") -> bool:
        """Atomically advance interrupt generation and preempt both active and queued/opening tasks."""
        with self._interrupt_lock:
            self._interrupt_gen += 1
            had_pending = self._pending_worker_tasks > 0
        interrupted_active = self.tasks.interrupt(reason)
        return bool(interrupted_active or had_pending)

    def close(self) -> None:
        self._shutdown_tok.cancel("mcp_shutdown")
        self.tasks.interrupt("mcp_shutdown")
        with self._mu:
            self._closed = True
            # Wait boundedly for unlocked in-flight workers (status/wait/plan/scroll) before releasing DeviceLock (H3)
            deadline = time.monotonic() + 3.0
            while self._in_flight > 0:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                self._in_flight_cv.wait(timeout=rem)
            self._close_ctrl_locked(remove_auto_temps=True)

    @staticmethod
    def _mcp_error(code: str, message: str) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": _compact_json({"error": code, "message": message})}],
            "isError": True,
        }

    @classmethod
    def _mcp_exception(cls, exc: Exception) -> dict[str, Any]:
        if isinstance(exc, GuardBlockedError):
            return {"content": [{"type": "text", "text": _compact_json(exc.to_response_dict())}], "isError": True}
        if isinstance(exc, ValueError):
            return cls._mcp_error("invalid_argument", str(exc))
        if isinstance(exc, PhoneError):
            return {"content": [{"type": "text", "text": _compact_json(exc.to_dict())}], "isError": True}
        return cls._mcp_error("internal_error", str(exc))

    def handle_tool(
        self,
        name: str,
        args: dict[str, Any],
        *,
        expected_interrupt_gen: int | None = None,
    ) -> dict[str, Any]:
        # Fast lock-free path for L0 emergency stop so voice/agent barge-in never blocks on I/O!
        if name == "phone_fastpath":
            raw_cmd = args.get("command")
            if isinstance(raw_cmd, str) and is_interrupt_command(raw_cmd):
                interrupted = self.trigger_interrupt("l0_fastpath_stop")
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": _compact_json(
                                {
                                    "matched": True,
                                    "executed": True,
                                    "intent": {"action": "interrupt", "raw": raw_cmd.strip()},
                                    "result": {"interrupted": interrupted},
                                }
                            ),
                        }
                    ]
                }

        # Read-only status runs outside MCPPhoneSession._mu so concurrent probes during
        # phone_wait / phone_plan / phone_scroll_find / phone_collect_list never block.
        if name == "phone_status":
            try:
                include_sys = _opt_bool(args, "include_sysinfo", False)
                include_ime = _opt_bool(args, "include_ime", False)
            except ValueError as exc:
                return self._mcp_exception(exc)

            tok = self._shutdown_tok
            with self._mu:
                if self._closed or tok.is_cancelled:
                    return self._mcp_error("task_cancelled", "MCPPhoneSession is closed")
                self._cancel_timer_locked()
                try:
                    ctrl, _ = self._ensure_ctrl_locked(cancel_token=tok)
                except Exception as exc:
                    self._arm_timer_locked()
                    return self._mcp_exception(exc)
                self._in_flight += 1

            try:
                tok.check()
                st = ctrl.state(cancel_token=tok)
                caps = ctrl.capabilities(cancel_token=tok)
                out: dict[str, Any] = {
                    "serial": ctrl.serial,
                    "model": caps.model,
                    "market_name": caps.market_name,
                    "sdk": caps.sdk,
                    "state": st.as_dict(),
                    "active_task": self.tasks.active_task,
                    "idle_timeout_sec": self.idle_timeout_sec,
                }
                if include_sys:
                    out["sysinfo"] = ctrl.system_info(cancel_token=tok).as_dict()
                if include_ime:
                    out["ime"] = ctrl.ime_state(cancel_token=tok).as_dict()
                return {"content": [{"type": "text", "text": _compact_json(out)}]}
            except Exception as exc:
                return self._mcp_exception(exc)
            finally:
                with self._mu:
                    self._in_flight = max(0, self._in_flight - 1)
                    if self._in_flight == 0:
                        self._in_flight_cv.notify_all()
                    self._arm_timer_locked()

        # Multi-step / waiting tools publish `tasks.run_task()` BEFORE `_ensure_ctrl_locked()` so
        # barge-in interrupts arriving during dequeue or cold `ctrl.open()` never slip through (R2-M2).
        if name in ("phone_wait", "phone_plan", "phone_scroll_find", "phone_collect_list"):
            try:
                parsed = self._parse_long_tool_args(name, args)
            except ValueError as exc:
                return self._mcp_exception(exc)

            in_flight_counted = False
            try:
                with self.tasks.run_task(f"mcp:{name}", preempt_current=False) as tok:
                    if expected_interrupt_gen is not None and self.interrupt_gen > expected_interrupt_gen:
                        tok.cancel("l0_fastpath_stop")
                        tok.check()
                    with self._mu:
                        self._cancel_timer_locked()
                        ctrl, _ = self._ensure_ctrl_locked(cancel_token=tok)
                        self._set_task_ttl_safe(ctrl, True)
                        self._in_flight += 1
                        in_flight_counted = True
                    if name == "phone_wait":
                        res = ctrl.wait_for(**parsed, cancel_token=tok)
                    elif name == "phone_plan":
                        res = ctrl.run_plan(**parsed, cancel_token=tok)
                    elif name == "phone_scroll_find":
                        res = ctrl.scroll_find(**parsed, cancel_token=tok)
                    else:
                        res = ctrl.collect_list(**parsed, cancel_token=tok)
                return {"content": [{"type": "text", "text": _compact_json(res)}]}
            except Exception as exc:
                return self._mcp_exception(exc)
            finally:
                with self._mu:
                    if in_flight_counted:
                        self._in_flight = max(0, self._in_flight - 1)
                    if self._in_flight == 0:
                        self._in_flight_cv.notify_all()
                    self._arm_timer_locked()

        with self._mu:
            self._cancel_timer_locked()
            self._in_flight += 1
            try:
                with self.tasks.run_task(f"mcp:{name}", preempt_current=False) as tok:
                    if expected_interrupt_gen is not None and self.interrupt_gen > expected_interrupt_gen:
                        tok.cancel("l0_fastpath_stop")
                        tok.check()
                    ctrl, router = self._ensure_ctrl_locked(cancel_token=tok)
                    self._set_task_ttl_safe(ctrl, True)
                    return self._dispatch_locked(name, args, ctrl, router, cancel_token=tok)
            except Exception as exc:
                return self._mcp_exception(exc)
            finally:
                self._in_flight = max(0, self._in_flight - 1)
                if self._in_flight == 0:
                    self._in_flight_cv.notify_all()
                self._arm_timer_locked()

    @staticmethod
    def _parse_long_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "phone_wait":
            w_timeout = _opt_num(args, "timeout_sec", 10.0)
            w_interval = _opt_num(args, "poll_interval_sec", 0.5)
            assert w_timeout is not None and w_interval is not None
            return {
                "text": _opt_str(args, "text"),
                "desc": _opt_str(args, "desc"),
                "res_id": _opt_str(args, "res_id"),
                "package": _opt_str(args, "package"),
                "exact": _opt_bool(args, "exact", False),
                "timeout_sec": w_timeout,
                "poll_interval_sec": w_interval,
            }
        if name == "phone_plan":
            steps = args.get("steps")
            if not isinstance(steps, list) or not steps:
                raise ValueError("phone_plan requires a non-empty 'steps' array")
            settle = _opt_num(args, "settle_sec", 0.25)
            assert settle is not None
            return {
                "steps": steps,
                "settle_sec": settle,
                "observe_after": _opt_nonempty_str(args, "observe_after", "diff"),
            }
        if name == "phone_scroll_find":
            max_swipes = _opt_int(args, "max_swipes", 6)
            dist = _opt_num(args, "distance_ratio", 0.48)
            dur = _opt_int(args, "duration_ms", 500)
            settle = _opt_num(args, "settle_sec", 0.3)
            assert max_swipes is not None and dist is not None and dur is not None and settle is not None
            return {
                "text": _opt_str(args, "text"),
                "desc": _opt_str(args, "desc"),
                "res_id": _opt_str(args, "res_id"),
                "exact": _opt_bool(args, "exact", False),
                "direction": _opt_nonempty_str(args, "direction", "down"),
                "max_swipes": max_swipes,
                "distance_ratio": dist,
                "duration_ms": dur,
                "settle_sec": settle,
                "tap_on_found": _opt_bool(args, "tap_on_found", False),
                "observe_after": _opt_nonempty_str(args, "observe_after", "none"),
            }
        # phone_collect_list
        max_pages = _opt_int(args, "max_pages", 4)
        max_items = _opt_int(args, "max_items", 40)
        max_chars = _opt_int(args, "max_chars", None)
        dist = _opt_num(args, "distance_ratio", 0.45)
        dur = _opt_int(args, "duration_ms", 500)
        settle = _opt_num(args, "settle_sec", 0.35)
        assert max_pages is not None and max_items is not None and dist is not None and dur is not None and settle is not None
        return {
            "direction": _opt_nonempty_str(args, "direction", "down"),
            "max_pages": max_pages,
            "max_items": max_items,
            "max_chars": max_chars,
            "distance_ratio": dist,
            "duration_ms": dur,
            "settle_sec": settle,
            "clickable_only": _opt_bool(args, "clickable_only", False),
        }

    def _dispatch_locked(
        self,
        name: str,
        args: dict[str, Any],
        ctrl: PhoneController,
        router: FastPathRouter,
        *,
        cancel_token: Any = None,
    ) -> dict[str, Any]:
        if name == "phone_observe":
            include_ss = _opt_bool(args, "include_screenshot", True)
            ui_mode = _opt_nonempty_str(args, "ui_mode", "auto")
            out_path = _opt_str(args, "output_path", None)
            max_width = _opt_int(args, "max_width", DEFAULT_SCREENSHOT_MAX_WIDTH)
            return_image = _opt_bool(args, "return_image", True)
            max_inline_bytes = _opt_int(args, "max_inline_bytes", DEFAULT_MAX_INLINE_BYTES)
            max_nodes = _opt_int(args, "max_nodes", DEFAULT_UI_MAX_NODES)
            max_chars = _opt_int(args, "max_chars", DEFAULT_UI_MAX_CHARS)
            force_refresh = _opt_bool(args, "force_refresh", False)
            annotate_som = _opt_bool(args, "annotate_som", False)
            assert max_width is not None and max_inline_bytes is not None and max_nodes is not None and max_chars is not None

            obs = ctrl.observe(
                include_screenshot=include_ss,
                ui_mode=ui_mode,
                output_path=out_path,
                max_width=max_width,
                include_base64=(include_ss and return_image),
                max_inline_bytes=max_inline_bytes,
                max_nodes=max_nodes,
                max_chars=max_chars,
                force_refresh=force_refresh,
                annotate_som=annotate_som,
                cancel_token=cancel_token,
            )
            meta = obs.to_compact_dict(max_ui_chars=max_chars, include_base64=False)
            content: list[dict[str, Any]] = [{"type": "text", "text": _compact_json(meta)}]
            if include_ss and return_image and obs.screenshot and obs.screenshot.inline_base64:
                content.append(
                    {
                        "type": "image",
                        "data": obs.screenshot.inline_base64,
                        "mimeType": obs.screenshot.inline_mime or "image/jpeg",
                    }
                )
            return {"content": content}

        if name == "phone_observe_roi":
            raw_roi = args.get("roi")
            if not isinstance(raw_roi, list) or len(raw_roi) != 4:
                raise ValueError("phone_observe_roi requires 'roi' as a 4-number array [x1, y1, x2, y2]")
            out_path = _opt_str(args, "output_path", None)
            max_width = _opt_int(args, "max_width", None)
            return_image = _opt_bool(args, "return_image", True)
            max_inline_bytes = _opt_int(args, "max_inline_bytes", DEFAULT_MAX_INLINE_BYTES)
            annotate_som = _opt_bool(args, "annotate_som", False)
            assert max_inline_bytes is not None

            res = ctrl.observe_roi(
                raw_roi,
                output_path=out_path,
                max_width=max_width,
                include_base64=return_image,
                max_inline_bytes=max_inline_bytes,
                annotate_som=annotate_som,
                cancel_token=cancel_token,
            )
            ss_dict = dict(res.get("screenshot") or {})
            inline_b64 = ss_dict.pop("base64_data", None)
            inline_mime = ss_dict.get("inline_mime")
            res_meta = dict(res)
            res_meta["screenshot"] = ss_dict
            content_roi: list[dict[str, Any]] = [{"type": "text", "text": _compact_json(res_meta)}]
            if return_image and isinstance(inline_b64, str) and inline_b64:
                content_roi.append(
                    {
                        "type": "image",
                        "data": inline_b64,
                        "mimeType": str(inline_mime or "image/jpeg"),
                    }
                )
            return {"content": content_roi}

        if name == "phone_tap":
            is_double = _opt_bool(args, "double_tap", False)
            long_press_ms = _opt_int(args, "long_press_ms", 0)
            interval_ms = _opt_int(args, "interval_ms", 80)
            assert long_press_ms is not None and interval_ms is not None
            if is_double and long_press_ms > 0:
                raise ValueError("phone_tap cannot combine double_tap=true with long_press_ms > 0")
            tx = _opt_num(args, "x", None)
            ty = _opt_num(args, "y", None)
            ref = _opt_int(args, "ref", None)
            expected_epoch = _opt_int(args, "expected_epoch", None)
            exact = _opt_bool(args, "exact", False)
            normalized = _opt_bool(args, "normalized", False)
            observe_after = _opt_nonempty_str(args, "observe_after", "none")
            settle_sec = _opt_num(args, "settle_sec", 0.25)
            assert settle_sec is not None
            confirm_token = _opt_str(args, "confirm_token", None)
            if is_double:
                res = ctrl.double_tap(
                    x=tx,
                    y=ty,
                    ref=ref,
                    expected_epoch=expected_epoch,
                    text=_opt_str(args, "text", None),
                    desc=_opt_str(args, "desc", None),
                    res_id=_opt_str(args, "res_id", None),
                    exact=exact,
                    normalized=normalized,
                    interval_ms=interval_ms,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            else:
                res = ctrl.tap(
                    x=tx,
                    y=ty,
                    ref=ref,
                    expected_epoch=expected_epoch,
                    text=_opt_str(args, "text", None),
                    desc=_opt_str(args, "desc", None),
                    res_id=_opt_str(args, "res_id", None),
                    exact=exact,
                    normalized=normalized,
                    long_press_ms=long_press_ms,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_swipe":
            is_drag = _opt_bool(args, "drag", False)
            normalized = _opt_bool(args, "normalized", False)
            x1 = _opt_num(args, "x1", None)
            y1 = _opt_num(args, "y1", None)
            x2 = _opt_num(args, "x2", None)
            y2 = _opt_num(args, "y2", None)
            observe_after = _opt_nonempty_str(args, "observe_after", "none")
            settle_sec = _opt_num(args, "settle_sec", 0.25)
            assert settle_sec is not None
            confirm_token = _opt_str(args, "confirm_token", None)
            if is_drag:
                if None in (x1, y1, x2, y2):
                    raise ValueError("phone_swipe(drag=true) requires x1, y1, x2, y2")
                dur = _opt_int(args, "duration_ms", 600)
                assert dur is not None and x1 is not None and y1 is not None and x2 is not None and y2 is not None
                res = ctrl.drag_and_drop(
                    x1,
                    y1,
                    x2,
                    y2,
                    normalized=normalized,
                    duration_ms=dur,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            else:
                dur = _opt_int(args, "duration_ms", 280)
                dist = _opt_num(args, "distance_ratio", 0.55)
                assert dur is not None and dist is not None
                res = ctrl.swipe(
                    direction=_opt_str(args, "direction", None),
                    x1=x1,
                    y1=y1,
                    x2=x2,
                    y2=y2,
                    normalized=normalized,
                    distance_ratio=dist,
                    duration_ms=dur,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_input":
            text = _req_str(args, "text", allow_empty=True)
            observe_after = _opt_nonempty_str(args, "observe_after", "none")
            settle_sec = _opt_num(args, "settle_sec", 0.25)
            assert settle_sec is not None
            res = ctrl.input_text(
                text,
                ref=_opt_int(args, "ref", None),
                expected_epoch=_opt_int(args, "expected_epoch", None),
                locator_text=_opt_str(args, "locator_text", None),
                desc=_opt_str(args, "desc", None),
                res_id=_opt_str(args, "res_id", None),
                strategy=_opt_nonempty_str(args, "strategy", "auto"),
                clear_first=_opt_bool(args, "clear_first", False),
                submit=_opt_bool(args, "submit", False),
                clear_clipboard_after=_opt_bool(args, "clear_clipboard_after", False),
                restore_clipboard=_opt_bool(args, "restore_clipboard", False),
                observe_after=observe_after,
                settle_sec=settle_sec,
                confirm_token=_opt_str(args, "confirm_token", None),
                cancel_token=cancel_token,
            )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_key":
            has_single = args.get("key") is not None
            has_combo = args.get("keys") is not None
            if has_single == has_combo:
                raise ValueError("phone_key requires exactly one of 'key' (single) or 'keys' (combo list)")
            observe_after = _opt_nonempty_str(args, "observe_after", "none")
            settle_sec = _opt_num(args, "settle_sec", 0.25)
            assert settle_sec is not None
            confirm_token = _opt_str(args, "confirm_token", None)
            if has_combo:
                keys = args["keys"]
                if not isinstance(keys, list) or len(keys) < 2:
                    raise ValueError("phone_key 'keys' must be a list of at least 2 keys")
                hold_ms = _opt_int(args, "hold_ms", 0)
                assert hold_ms is not None
                res = ctrl.key_combo(
                    keys,
                    hold_ms=hold_ms,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            else:
                res = ctrl.key(
                    args["key"],
                    long_press=_opt_bool(args, "long_press", False),
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_clipboard":
            action = _req_str(args, "action").strip().lower()
            confirm_token = _opt_str(args, "confirm_token", None)
            if action == "get":
                max_chars = _opt_int(args, "max_chars", DEFAULT_UI_MAX_CHARS)
                assert max_chars is not None
                if not (128 <= max_chars <= 65536):
                    raise ValueError(f"max_chars must be in 128..65536, got {max_chars}")
                res = ctrl.clipboard_get(confirm_token=confirm_token, cancel_token=cancel_token)
                txt = res.get("text")
                if isinstance(txt, str) and len(txt) > max_chars:
                    res = dict(res)
                    res["total_chars"] = len(txt)
                    res["truncated"] = True
                    res["text"] = txt[:max_chars]
            elif action == "set":
                text = _req_str(args, "text", allow_empty=True)
                res = ctrl.clipboard_set(text, confirm_token=confirm_token, cancel_token=cancel_token)
            elif action == "clear":
                res = ctrl.clipboard_clear(confirm_token=confirm_token, cancel_token=cancel_token)
            else:
                raise ValueError(f"Unknown phone_clipboard action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_app":
            action = _req_str(args, "action").strip().lower()
            confirm_token = _opt_str(args, "confirm_token", None)
            observe_after = _opt_nonempty_str(args, "observe_after", "none")
            settle_sec = _opt_num(args, "settle_sec", 0.35)
            assert settle_sec is not None
            if action == "launch":
                res = ctrl.launch_app(
                    _req_str(args, "app"),
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "stop":
                res = ctrl.stop_app(
                    _req_str(args, "app"),
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "list":
                limit = _opt_int(args, "limit", 60)
                assert limit is not None
                res = ctrl.list_apps(
                    query=_opt_str(args, "query", None),
                    third_party_only=_opt_bool(args, "third_party_only", True),
                    limit=limit,
                    cancel_token=cancel_token,
                )
            elif action == "list_deeplinks":
                res = {"routes": ctrl.list_safe_deeplinks()}
            elif action == "open_deeplink":
                raw_params = args.get("params")
                if raw_params is not None and not isinstance(raw_params, dict):
                    raise ValueError("phone_app(action='open_deeplink') 'params' must be an object")
                res = ctrl.open_deeplink(
                    _req_str(args, "app"),
                    _req_str(args, "route"),
                    raw_params,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "app_functions":
                limit = _opt_int(args, "limit", 40)
                assert limit is not None
                res = ctrl.list_app_functions(
                    package=_opt_str(args, "package", None),
                    limit=limit,
                    cancel_token=cancel_token,
                )
            elif action == "open_url":
                res = ctrl.open_url(
                    _req_str(args, "url"),
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "open_setting":
                res = ctrl.open_setting(
                    _req_str(args, "setting"),
                    package=_opt_str(args, "package", None),
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "open_search":
                res = ctrl.open_global_search(
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            elif action == "statusbar":
                panel = _opt_nonempty_str(args, "panel", "notifications")
                res = ctrl.statusbar(
                    panel,
                    observe_after=observe_after,
                    settle_sec=settle_sec,
                    confirm_token=confirm_token,
                    cancel_token=cancel_token,
                )
            else:
                raise ValueError(f"Unknown phone_app action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_fastpath":
            cmd = _req_str(args, "command")
            res = router.execute(cmd, confirm_token=_opt_str(args, "confirm_token", None), cancel_token=cancel_token)
            return {"content": [{"type": "text", "text": _compact_json(res.as_dict())}]}

        if name == "phone_doctor":
            res = ctrl.doctor(
                run_screenshot_test=_opt_bool(args, "run_screenshot_test", True),
                cancel_token=cancel_token,
            )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_message(
    msg: dict[str, Any],
    session: MCPPhoneSession,
    *,
    expected_interrupt_gen: int | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request; return None for notifications."""
    req_id = msg.get("id")
    method = msg.get("method")

    def _ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    if not isinstance(method, str) or not method:
        return _err(-32600, "Invalid Request: 'method' must be a non-empty string")

    raw_params = msg.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return _err(-32602, "Invalid params: 'params' must be a JSON object")

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    if method == "initialize":
        return _ok(
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
                "instructions": MCP_INSTRUCTIONS,
            }
        )
    if method == "ping":
        return _ok({})
    if method == "tools/list":
        return _ok({"tools": TOOL_DEFINITIONS})
    if method == "tools/call":
        tool_name = params.get("name")
        raw_args = params.get("arguments")
        tool_args = {} if raw_args is None else raw_args
        if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
            return _err(-32602, "tools/call requires string 'name' and object 'arguments'")
        result = session.handle_tool(tool_name, tool_args, expected_interrupt_gen=expected_interrupt_gen)
        return _ok(result)
    if method in ("resources/list", "prompts/list"):
        key = "resources" if method.startswith("resources") else "prompts"
        return _ok({key: []})

    return _err(-32601, f"Method not found: {method}")


def _is_stdio_interrupt_msg(msg: dict[str, Any]) -> bool:
    if msg.get("method") != "tools/call":
        return False
    params = msg.get("params")
    if not isinstance(params, dict) or params.get("name") != "phone_fastpath":
        return False
    tool_args = params.get("arguments")
    if not isinstance(tool_args, dict):
        return False
    raw_cmd = tool_args.get("command")
    return isinstance(raw_cmd, str) and is_interrupt_command(raw_cmd)


def _classify_stdio_dispatch(msg: dict[str, Any]) -> str:
    """Route JSON-RPC requests into 'inline' (lock-free), 'status' (read-only), or 'worker' (FIFO)."""
    method = msg.get("method", "")
    if method != "tools/call":
        return "inline"
    params = msg.get("params")
    if not isinstance(params, dict):
        return "inline"
    if _is_stdio_interrupt_msg(msg):
        return "inline"
    if params.get("name") == "phone_status":
        return "status"
    return "worker"


def run_mcp_stdio(
    config: PhoneConfig | None = None,
    *,
    idle_timeout_sec: float | None = None,
    stdin: Any = None,
    stdout: Any = None,
    session: MCPPhoneSession | None = None,
    eof_drain_timeout_sec: float = 15.0,
) -> int:
    """Run the async JSON-RPC 2.0 MCP stdio loop until EOF or termination signal (V6/H3).

    The stdin reader thread stays non-blocking so lock-free `phone_fastpath('stop')` interrupts
    preempt both in-flight AND queued tasks immediately, while normal tool calls execute in
    strict FIFO order on a dedicated worker thread.
    """
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    sess = session or MCPPhoneSession(config, idle_timeout_sec=idle_timeout_sec)
    write_lock = threading.Lock()
    pipe_closed = False
    tool_q: queue.Queue[tuple[int, dict[str, Any]] | None] = queue.Queue()
    status_q: queue.Queue[dict[str, Any] | None] = queue.Queue()

    def _emit_reply(reply: dict[str, Any] | None) -> bool:
        nonlocal pipe_closed
        if reply is None:
            return True
        payload = json.dumps(reply, ensure_ascii=False) + "\n"
        with write_lock:
            if pipe_closed:
                return False
            try:
                out_stream.write(payload)
                out_stream.flush()
                return True
            except (BrokenPipeError, OSError):
                pipe_closed = True
                sess.trigger_interrupt("stdout_closed")
                return False

    def _tool_worker_loop() -> None:
        while True:
            item = tool_q.get()
            if item is None:
                return
            item_gen, msg = item
            try:
                if item_gen < sess.interrupt_gen:
                    _emit_reply(
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": _compact_json(
                                            {
                                                "error": "task_cancelled",
                                                "message": "Queued task cancelled by l0_fastpath_stop before start",
                                            }
                                        ),
                                    }
                                ],
                                "isError": True,
                            },
                        }
                    )
                    continue
                _emit_reply(handle_jsonrpc_message(msg, sess, expected_interrupt_gen=item_gen))
            except Exception as exc:
                _emit_reply(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {"code": -32603, "message": f"Internal error: {exc}"},
                    }
                )
            finally:
                sess.finish_worker_task()

    def _status_worker_loop() -> None:
        while True:
            msg = status_q.get()
            if msg is None:
                return
            try:
                _emit_reply(handle_jsonrpc_message(msg, sess))
            except Exception as exc:
                _emit_reply(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {"code": -32603, "message": f"Internal error: {exc}"},
                    }
                )

    tool_worker = threading.Thread(target=_tool_worker_loop, name="tspi-mcp-worker", daemon=True)
    status_worker = threading.Thread(target=_status_worker_loop, name="tspi-mcp-status", daemon=True)
    tool_worker.start()
    status_worker.start()

    # Lock-free signal handler: never acquire session/task locks inside signal context (H3)
    def _on_signal(_sig: int, _frame: Any) -> None:
        raise SystemExit(0)

    if session is None:
        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _on_signal)
                except (OSError, ValueError):
                    pass

    try:
        for raw_line in in_stream:
            if pipe_closed:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit_reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
                continue
            if not isinstance(msg, dict):
                _emit_reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                continue
            lane = _classify_stdio_dispatch(msg)
            if lane == "inline":
                try:
                    _emit_reply(handle_jsonrpc_message(msg, sess))
                except Exception as exc:
                    _emit_reply(
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {"code": -32603, "message": f"Internal error: {exc}"},
                        }
                    )
            elif lane == "status":
                status_q.put(msg)
            else:
                gen_stamp = sess.enqueue_worker_task()
                tool_q.put((gen_stamp, msg))

        # Bounded drain on normal stdin EOF (interrupting lingering long waits if client disconnected)
        tool_q.put(None)
        status_q.put(None)
        drain_sec = max(0.2, float(eof_drain_timeout_sec))
        tool_worker.join(timeout=drain_sec)
        status_worker.join(timeout=min(drain_sec, 3.0))
        if tool_worker.is_alive():
            sess.trigger_interrupt("stdin_eof")
            tool_worker.join(timeout=3.0)
        return 0
    finally:
        sess.trigger_interrupt("mcp_shutdown")
        tool_q.put(None)
        status_q.put(None)
        tool_worker.join(timeout=2.0)
        status_worker.join(timeout=2.0)
        sess.close()
