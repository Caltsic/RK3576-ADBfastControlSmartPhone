"""Zero-dependency low-context MCP (Model Context Protocol, JSON-RPC 2.0 over stdio) server."""

from __future__ import annotations

import json
import math
import os
import signal
import sys
import threading
import time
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
from .fastpath import FastPathRouter
from .guard import ActionGuard
from .tasks import TaskController

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "tspi-phone",
    "version": PACKAGE_VERSION,
}

MCP_INSTRUCTIONS = (
    "TaishanPi RK3576 fast ADB smartphone control engine. "
    "1) Be smart with shortcuts first: use phone_app(action='launch'|'open_setting'|'open_url'|'open_search') or phone_fastpath "
    "instead of paging across launcher screens to find apps or settings. "
    "2) Call phone_observe once for compact state, #ref-indexed pruned UI elements, and a <=96KiB JPEG preview. "
    "Prefer phone_tap(ref=...) / phone_input(ref=..., text=...) over raw pixel coordinates; when using coordinates from a scaled image, pass normalized=true in [0,1]. "
    "3) Clients that offload MCP images to disk (e.g. agy) should pass return_image=false and read screenshot.path directly. "
    "4) Use phone_status(include_sysinfo=true) for fast screen/lock/app/FLAG_SECURE/battery/wifi/bt/volume reads, phone_tap(double_tap=true or long_press_ms>0), "
    "phone_swipe(drag=true for drag-and-drop), phone_key(keys=[...] for chords), phone_clipboard, and phone_wait(package/text). "
    "5) Pass Chinese/Unicode text directly to phone_input (zero-APK clipboard+paste or ADBKeyboard). "
    "6) Payment/banking/password/FLAG_SECURE/sensitive-URI actions return blocked=true with a single-use confirm_token (60s TTL); "
    "ALWAYS ask the human before retrying with confirm_token. Safe escape keys (back/home/sleep) are always allowed."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "phone_status",
        "description": "Fast (~60-200ms) state: screen on/off/dozing, locked, foreground package/activity, flag_secure, resolution, rotation; optional battery/wifi/bt/volume.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_sysinfo": {"type": "boolean", "description": "Also fetch battery, Wi-Fi, Bluetooth, and media volume."},
            },
        },
    },
    {
        "name": "phone_observe",
        "description": (
            "Unified low-context perception: state + pruned #ref interactive UI elements + fast downscaled JPEG screenshot "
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
            },
        },
    },
    {
        "name": "phone_tap",
        "description": "Tap, double-tap, or long-press by #ref, text/desc/res_id locator, or (x,y) (pixel or normalized 0..1). Guard-checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ref": {"type": "integer", "description": "Element #ref from last phone_observe."},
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
                "confirm_token": {"type": "string", "description": "Single-use token from prior GuardBlockedError after human confirmation."},
            },
        },
    },
    {
        "name": "phone_swipe",
        "description": "Scroll by direction (up|down|left|right), swipe (x1,y1)->(x2,y2), or drag-and-drop (drag=true). Supports normalized 0..1 coords. Guard-checked.",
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
                "confirm_token": {"type": "string"},
            },
        },
    },
    {
        "name": "phone_input",
        "description": "Input Chinese, Unicode, Emoji, or ASCII text (zero-APK clipboard+paste or ADBKeyboard). Optionally tap ref/locator first. Guard-checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to input."},
                "ref": {"type": "integer", "description": "Optional #ref of input box to tap first."},
                "locator_text": {"type": "string"},
                "desc": {"type": "string"},
                "res_id": {"type": "string"},
                "strategy": {"type": "string", "enum": ["auto", "clipboard", "adb_keyboard", "ascii"]},
                "clear_first": {"type": "boolean"},
                "submit": {"type": "boolean", "description": "Press Enter after input."},
                "clear_clipboard_after": {"type": "boolean"},
                "restore_clipboard": {"type": "boolean", "description": "Backup and restore previous clipboard around paste."},
                "confirm_token": {"type": "string"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "phone_key",
        "description": "Press single key (key='home'|'back'|'enter'|...) OR simultaneous key combo (keys=['ctrl','a']). Safe escape keys never block.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"description": "Single key alias or Android keycode."},
                "keys": {"type": "array", "items": {"type": "string"}, "description": "Two or more keys for simultaneous key_combo."},
                "long_press": {"type": "boolean"},
                "hold_ms": {"type": "integer", "description": "Hold duration in ms for key_combo."},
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
                "confirm_token": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_app",
        "description": "Launch/stop/list apps, open URL/deep-link, open Android Settings (wifi/bluetooth/display/...), open global search, or control statusbar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["launch", "stop", "list", "open_url", "open_setting", "open_search", "statusbar"],
                },
                "app": {"type": "string", "description": "Alias, package, or pkg/.Activity (for launch/stop)."},
                "url": {"type": "string", "description": "HTTP(S) URL or deep-link URI (for open_url)."},
                "setting": {"type": "string", "description": "Setting name like wifi|bluetooth|display|sound|battery|storage|apps|app_details (for open_setting)."},
                "package": {"type": "string", "description": "Target package for open_setting(setting='app_details')."},
                "panel": {"type": "string", "enum": ["notifications", "settings", "collapse"], "description": "Statusbar action (for statusbar)."},
                "query": {"type": "string", "description": "Substring filter (for list)."},
                "third_party_only": {"type": "boolean"},
                "limit": {"type": "integer"},
                "confirm_token": {"type": "string"},
            },
            "required": ["action"],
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


def _arg(args: dict[str, Any], key: str, default: Any) -> Any:
    val = args.get(key)
    return default if val is None else val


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
        self._ctrl: PhoneController | None = None
        self._router: FastPathRouter | None = None
        self._timer: threading.Timer | None = None
        self._timer_gen: int = 0
        self._last_activity: float = 0.0
        self._closed = False

    def _cancel_timer_locked(self) -> None:
        self._timer_gen += 1
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _arm_timer_locked(self) -> None:
        self._cancel_timer_locked()
        if self._closed or self._ctrl is None or not self._ctrl.is_open:
            return
        self._last_activity = time.monotonic()
        gen = self._timer_gen
        t = threading.Timer(self.idle_timeout_sec, self._on_idle_timeout, args=(gen,))
        t.daemon = True
        t.start()
        self._timer = t

    def _on_idle_timeout(self, gen: int) -> None:
        with self._mu:
            if gen != self._timer_gen or self._closed or self._ctrl is None:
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

    def _close_ctrl_locked(self, *, remove_auto_temps: bool) -> None:
        self._cancel_timer_locked()
        ctrl = self._ctrl
        self._ctrl = None
        self._router = None
        if ctrl is not None:
            ctrl.close(remove_auto_temps=remove_auto_temps)

    def _ensure_ctrl_locked(self) -> tuple[PhoneController, FastPathRouter]:
        if self._closed:
            raise RuntimeError("MCPPhoneSession is closed")
        if self._ctrl is None or not self._ctrl.is_open:
            ctrl = self._factory(self.config, self.guard)
            ctrl.open()
            self._ctrl = ctrl
            self._router = FastPathRouter(ctrl, task_controller=self.tasks)
        assert self._router is not None
        return self._ctrl, self._router

    def close(self) -> None:
        self.tasks.interrupt("mcp_shutdown")
        with self._mu:
            self._closed = True
            self._close_ctrl_locked(remove_auto_temps=True)

    def handle_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        # Fast lock-free path for L0 emergency stop so voice/agent barge-in never blocks on I/O!
        if name == "phone_fastpath":
            cmd = str(_arg(args, "command", "")).strip()
            if cmd.lower().strip(" 。，！？!.,;；") in ("stop", "cancel", "abort", "停", "停止", "别动", "取消"):
                interrupted = self.tasks.interrupt("l0_fastpath_stop")
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": _compact_json(
                                {
                                    "matched": True,
                                    "executed": True,
                                    "intent": {"action": "interrupt", "raw": cmd},
                                    "result": {"interrupted": interrupted},
                                }
                            ),
                        }
                    ]
                }

        with self._mu:
            self._cancel_timer_locked()
            try:
                ctrl, router = self._ensure_ctrl_locked()
                result = self._dispatch_locked(name, args, ctrl, router)
                self._arm_timer_locked()
                return result
            except GuardBlockedError as exc:
                self._arm_timer_locked()
                payload = {
                    "ok": False,
                    "error": exc.code,
                    "message": str(exc),
                    **exc.confirmation,
                }
                return {"content": [{"type": "text", "text": _compact_json(payload)}], "isError": True}
            except PhoneError as exc:
                self._arm_timer_locked()
                return {"content": [{"type": "text", "text": _compact_json(exc.to_dict())}], "isError": True}
            except Exception as exc:
                self._arm_timer_locked()
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "internal_error", "message": str(exc)})}],
                    "isError": True,
                }

    def _dispatch_locked(
        self,
        name: str,
        args: dict[str, Any],
        ctrl: PhoneController,
        router: FastPathRouter,
    ) -> dict[str, Any]:
        if name == "phone_status":
            st = ctrl.state()
            caps = ctrl.capabilities()
            out: dict[str, Any] = {
                "serial": ctrl.serial,
                "model": caps.model,
                "market_name": caps.market_name,
                "sdk": caps.sdk,
                "state": st.as_dict(),
                "active_task": self.tasks.active_task,
                "idle_timeout_sec": self.idle_timeout_sec,
            }
            if bool(_arg(args, "include_sysinfo", False)):
                out["sysinfo"] = ctrl.system_info().as_dict()
            return {"content": [{"type": "text", "text": _compact_json(out)}]}

        if name == "phone_observe":
            include_ss = bool(_arg(args, "include_screenshot", True))
            ui_mode = str(_arg(args, "ui_mode", "auto"))
            out_path = _arg(args, "output_path", None)
            max_width = int(_arg(args, "max_width", DEFAULT_SCREENSHOT_MAX_WIDTH))
            return_image = bool(_arg(args, "return_image", True))
            max_inline_bytes = int(_arg(args, "max_inline_bytes", DEFAULT_MAX_INLINE_BYTES))
            max_nodes = int(_arg(args, "max_nodes", DEFAULT_UI_MAX_NODES))
            max_chars = int(_arg(args, "max_chars", DEFAULT_UI_MAX_CHARS))
            force_refresh = bool(_arg(args, "force_refresh", False))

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

        if name == "phone_tap":
            is_double = bool(_arg(args, "double_tap", False))
            long_press_ms = int(_arg(args, "long_press_ms", 0))
            if is_double and long_press_ms > 0:
                raise ValueError("phone_tap cannot combine double_tap=true with long_press_ms > 0")
            if is_double:
                res = ctrl.double_tap(
                    x=args.get("x"),
                    y=args.get("y"),
                    ref=args.get("ref"),
                    text=args.get("text"),
                    desc=args.get("desc"),
                    res_id=args.get("res_id"),
                    exact=bool(_arg(args, "exact", False)),
                    normalized=bool(_arg(args, "normalized", False)),
                    interval_ms=int(_arg(args, "interval_ms", 80)),
                    confirm_token=args.get("confirm_token"),
                )
            else:
                res = ctrl.tap(
                    x=args.get("x"),
                    y=args.get("y"),
                    ref=args.get("ref"),
                    text=args.get("text"),
                    desc=args.get("desc"),
                    res_id=args.get("res_id"),
                    exact=bool(_arg(args, "exact", False)),
                    normalized=bool(_arg(args, "normalized", False)),
                    long_press_ms=long_press_ms,
                    confirm_token=args.get("confirm_token"),
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_swipe":
            is_drag = bool(_arg(args, "drag", False))
            normalized = bool(_arg(args, "normalized", False))
            if is_drag:
                if None in (args.get("x1"), args.get("y1"), args.get("x2"), args.get("y2")):
                    raise ValueError("phone_swipe(drag=true) requires x1, y1, x2, y2")
                res = ctrl.drag_and_drop(
                    float(args["x1"]),
                    float(args["y1"]),
                    float(args["x2"]),
                    float(args["y2"]),
                    normalized=normalized,
                    duration_ms=int(_arg(args, "duration_ms", 600)),
                    confirm_token=args.get("confirm_token"),
                )
            else:
                res = ctrl.swipe(
                    direction=args.get("direction"),
                    x1=args.get("x1"),
                    y1=args.get("y1"),
                    x2=args.get("x2"),
                    y2=args.get("y2"),
                    normalized=normalized,
                    distance_ratio=float(_arg(args, "distance_ratio", 0.55)),
                    duration_ms=int(_arg(args, "duration_ms", 280)),
                    confirm_token=args.get("confirm_token"),
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_input":
            res = ctrl.input_text(
                str(args["text"]),
                ref=args.get("ref"),
                locator_text=args.get("locator_text"),
                desc=args.get("desc"),
                res_id=args.get("res_id"),
                strategy=str(_arg(args, "strategy", "auto")),
                clear_first=bool(_arg(args, "clear_first", False)),
                submit=bool(_arg(args, "submit", False)),
                clear_clipboard_after=bool(_arg(args, "clear_clipboard_after", False)),
                restore_clipboard=bool(_arg(args, "restore_clipboard", False)),
                confirm_token=args.get("confirm_token"),
            )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_key":
            has_single = args.get("key") is not None
            has_combo = args.get("keys") is not None
            if has_single == has_combo:
                raise ValueError("phone_key requires exactly one of 'key' (single) or 'keys' (combo list)")
            if has_combo:
                keys = args["keys"]
                if not isinstance(keys, list) or len(keys) < 2:
                    raise ValueError("phone_key 'keys' must be a list of at least 2 keys")
                res = ctrl.key_combo(
                    keys,
                    hold_ms=int(_arg(args, "hold_ms", 0)),
                    confirm_token=args.get("confirm_token"),
                )
            else:
                res = ctrl.key(
                    args["key"],
                    long_press=bool(_arg(args, "long_press", False)),
                    confirm_token=args.get("confirm_token"),
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_clipboard":
            action = str(args["action"]).strip().lower()
            if action == "get":
                res = ctrl.clipboard_get(confirm_token=args.get("confirm_token"))
            elif action == "set":
                if args.get("text") is None:
                    raise ValueError("phone_clipboard(action='set') requires 'text'")
                res = ctrl.clipboard_set(str(args["text"]), confirm_token=args.get("confirm_token"))
            elif action == "clear":
                res = ctrl.clipboard_clear(confirm_token=args.get("confirm_token"))
            else:
                raise ValueError(f"Unknown phone_clipboard action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_app":
            action = str(args["action"]).strip().lower()
            if action == "launch":
                app = str(_arg(args, "app", "")).strip()
                if not app:
                    raise ValueError("phone_app(action='launch') requires 'app'")
                res = ctrl.launch_app(app, confirm_token=args.get("confirm_token"))
            elif action == "stop":
                app = str(_arg(args, "app", "")).strip()
                if not app:
                    raise ValueError("phone_app(action='stop') requires 'app'")
                res = ctrl.stop_app(app, confirm_token=args.get("confirm_token"))
            elif action == "list":
                res = ctrl.list_apps(
                    query=args.get("query"),
                    third_party_only=bool(_arg(args, "third_party_only", True)),
                    limit=int(_arg(args, "limit", 60)),
                )
            elif action == "open_url":
                url = str(_arg(args, "url", "")).strip()
                if not url:
                    raise ValueError("phone_app(action='open_url') requires 'url'")
                res = ctrl.open_url(url, confirm_token=args.get("confirm_token"))
            elif action == "open_setting":
                setting = str(_arg(args, "setting", "")).strip()
                if not setting:
                    raise ValueError("phone_app(action='open_setting') requires 'setting'")
                res = ctrl.open_setting(
                    setting,
                    package=args.get("package"),
                    confirm_token=args.get("confirm_token"),
                )
            elif action == "open_search":
                res = ctrl.open_global_search(confirm_token=args.get("confirm_token"))
            elif action == "statusbar":
                panel = str(_arg(args, "panel", "notifications")).strip()
                res = ctrl.statusbar(panel, confirm_token=args.get("confirm_token"))
            else:
                raise ValueError(f"Unknown phone_app action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_wait":
            with self.tasks.run_task("mcp:phone_wait", preempt_current=False) as wtok:
                res = ctrl.wait_for(
                    text=args.get("text"),
                    desc=args.get("desc"),
                    res_id=args.get("res_id"),
                    package=args.get("package"),
                    exact=bool(_arg(args, "exact", False)),
                    timeout_sec=float(_arg(args, "timeout_sec", 10.0)),
                    poll_interval_sec=float(_arg(args, "poll_interval_sec", 0.5)),
                    cancel_token=wtok,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_fastpath":
            res = router.execute(str(args["command"]), confirm_token=args.get("confirm_token"))
            return {"content": [{"type": "text", "text": _compact_json(res.as_dict())}]}

        if name == "phone_doctor":
            res = ctrl.doctor(run_screenshot_test=bool(_arg(args, "run_screenshot_test", True)))
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_message(
    msg: dict[str, Any],
    session: MCPPhoneSession,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request; return None for notifications."""
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    def _ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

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
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
            return _err(-32602, "tools/call requires string 'name' and object 'arguments'")
        result = session.handle_tool(tool_name, tool_args)
        return _ok(result)
    if method in ("resources/list", "prompts/list"):
        key = "resources" if method.startswith("resources") else "prompts"
        return _ok({key: []})

    return _err(-32601, f"Method not found: {method}")


def run_mcp_stdio(
    config: PhoneConfig | None = None,
    *,
    idle_timeout_sec: float | None = None,
) -> int:
    """Run the JSON-RPC 2.0 MCP stdio loop until EOF or termination signal."""
    session = MCPPhoneSession(config, idle_timeout_sec=idle_timeout_sec)

    def _on_signal(_sig: int, _frame: Any) -> None:
        session.close()
        raise SystemExit(0)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (OSError, ValueError):
                pass

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue
            if not isinstance(msg, dict):
                continue
            reply = handle_jsonrpc_message(msg, session)
            if reply is not None:
                sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        return 0
    finally:
        session.close()
