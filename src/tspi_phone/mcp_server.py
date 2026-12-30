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
    "2) Call phone_observe once for compact state, #ref-indexed pruned UI elements (fastui zero-idle accessibility by default), and a <=96KiB JPEG preview. "
    "Prefer phone_tap(ref=...) / phone_input(ref=..., text=...) over raw pixel coordinates; when using coordinates from a scaled image, pass normalized=true in [0,1]. "
    "If ui.text_omitted=true (degraded fast dumpsys) or ui.sparse=true (Canvas/video/Flutter/WebView), call phone_observe(include_screenshot=true, ui_mode='none') to inspect visually via fastcap. "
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
                "max_chars": {"type": "integer", "description": "Max returned chars for action='get' (default 4500)."},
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
        self._ctrl: PhoneController | None = None
        self._router: FastPathRouter | None = None
        self._timer: threading.Timer | None = None
        self._timer_gen: int = 0
        self._last_activity: float = 0.0
        self._in_flight: int = 0
        self._closed = False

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
            raw_cmd = args.get("command")
            if isinstance(raw_cmd, str) and raw_cmd.strip().lower().strip(" 。，！？!.,;；") in (
                "stop",
                "cancel",
                "abort",
                "停",
                "停止",
                "别动",
                "取消",
            ):
                interrupted = self.tasks.interrupt("l0_fastpath_stop")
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

        # Execute phone_wait WITHOUT holding MCPPhoneSession._mu so concurrent phone_status
        # (observing active_task) and safe escape keys (back/home) are never blocked.
        if name == "phone_wait":
            try:
                w_text = _opt_str(args, "text")
                w_desc = _opt_str(args, "desc")
                w_res_id = _opt_str(args, "res_id")
                w_pkg = _opt_str(args, "package")
                w_exact = _opt_bool(args, "exact", False)
                w_timeout = _opt_num(args, "timeout_sec", 10.0)
                w_interval = _opt_num(args, "poll_interval_sec", 0.5)
                assert w_timeout is not None and w_interval is not None
            except ValueError as exc:
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "invalid_argument", "message": str(exc)})}],
                    "isError": True,
                }

            with self._mu:
                self._cancel_timer_locked()
                try:
                    ctrl, _ = self._ensure_ctrl_locked()
                except PhoneError as exc:
                    self._arm_timer_locked()
                    return {"content": [{"type": "text", "text": _compact_json(exc.to_dict())}], "isError": True}
                except Exception as exc:
                    self._arm_timer_locked()
                    return {
                        "content": [{"type": "text", "text": _compact_json({"error": "internal_error", "message": str(exc)})}],
                        "isError": True,
                    }
                self._in_flight += 1

            try:
                with self.tasks.run_task("mcp:phone_wait", preempt_current=False) as wtok:
                    res = ctrl.wait_for(
                        text=w_text,
                        desc=w_desc,
                        res_id=w_res_id,
                        package=w_pkg,
                        exact=w_exact,
                        timeout_sec=w_timeout,
                        poll_interval_sec=w_interval,
                        cancel_token=wtok,
                    )
                return {"content": [{"type": "text", "text": _compact_json(res)}]}
            except ValueError as exc:
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "invalid_argument", "message": str(exc)})}],
                    "isError": True,
                }
            except PhoneError as exc:
                return {"content": [{"type": "text", "text": _compact_json(exc.to_dict())}], "isError": True}
            except Exception as exc:
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "internal_error", "message": str(exc)})}],
                    "isError": True,
                }
            finally:
                with self._mu:
                    self._in_flight = max(0, self._in_flight - 1)
                    self._arm_timer_locked()

        with self._mu:
            self._cancel_timer_locked()
            self._in_flight += 1
            try:
                ctrl, router = self._ensure_ctrl_locked()
                return self._dispatch_locked(name, args, ctrl, router)
            except GuardBlockedError as exc:
                payload = {
                    "ok": False,
                    "error": exc.code,
                    "message": str(exc),
                    **exc.confirmation,
                }
                return {"content": [{"type": "text", "text": _compact_json(payload)}], "isError": True}
            except ValueError as exc:
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "invalid_argument", "message": str(exc)})}],
                    "isError": True,
                }
            except PhoneError as exc:
                return {"content": [{"type": "text", "text": _compact_json(exc.to_dict())}], "isError": True}
            except Exception as exc:
                return {
                    "content": [{"type": "text", "text": _compact_json({"error": "internal_error", "message": str(exc)})}],
                    "isError": True,
                }
            finally:
                self._in_flight = max(0, self._in_flight - 1)
                self._arm_timer_locked()

    def _dispatch_locked(
        self,
        name: str,
        args: dict[str, Any],
        ctrl: PhoneController,
        router: FastPathRouter,
    ) -> dict[str, Any]:
        if name == "phone_status":
            include_sys = _opt_bool(args, "include_sysinfo", False)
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
            if include_sys:
                out["sysinfo"] = ctrl.system_info().as_dict()
            return {"content": [{"type": "text", "text": _compact_json(out)}]}

        if name == "phone_observe":
            include_ss = _opt_bool(args, "include_screenshot", True)
            ui_mode = _opt_str(args, "ui_mode", "auto") or "auto"
            out_path = _opt_str(args, "output_path", None)
            max_width = _opt_int(args, "max_width", DEFAULT_SCREENSHOT_MAX_WIDTH)
            return_image = _opt_bool(args, "return_image", True)
            max_inline_bytes = _opt_int(args, "max_inline_bytes", DEFAULT_MAX_INLINE_BYTES)
            max_nodes = _opt_int(args, "max_nodes", DEFAULT_UI_MAX_NODES)
            max_chars = _opt_int(args, "max_chars", DEFAULT_UI_MAX_CHARS)
            force_refresh = _opt_bool(args, "force_refresh", False)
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
            is_double = _opt_bool(args, "double_tap", False)
            long_press_ms = _opt_int(args, "long_press_ms", 0)
            interval_ms = _opt_int(args, "interval_ms", 80)
            assert long_press_ms is not None and interval_ms is not None
            if is_double and long_press_ms > 0:
                raise ValueError("phone_tap cannot combine double_tap=true with long_press_ms > 0")
            tx = _opt_num(args, "x", None)
            ty = _opt_num(args, "y", None)
            ref = _opt_int(args, "ref", None)
            exact = _opt_bool(args, "exact", False)
            normalized = _opt_bool(args, "normalized", False)
            confirm_token = _opt_str(args, "confirm_token", None)
            if is_double:
                res = ctrl.double_tap(
                    x=tx,
                    y=ty,
                    ref=ref,
                    text=_opt_str(args, "text", None),
                    desc=_opt_str(args, "desc", None),
                    res_id=_opt_str(args, "res_id", None),
                    exact=exact,
                    normalized=normalized,
                    interval_ms=interval_ms,
                    confirm_token=confirm_token,
                )
            else:
                res = ctrl.tap(
                    x=tx,
                    y=ty,
                    ref=ref,
                    text=_opt_str(args, "text", None),
                    desc=_opt_str(args, "desc", None),
                    res_id=_opt_str(args, "res_id", None),
                    exact=exact,
                    normalized=normalized,
                    long_press_ms=long_press_ms,
                    confirm_token=confirm_token,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_swipe":
            is_drag = _opt_bool(args, "drag", False)
            normalized = _opt_bool(args, "normalized", False)
            x1 = _opt_num(args, "x1", None)
            y1 = _opt_num(args, "y1", None)
            x2 = _opt_num(args, "x2", None)
            y2 = _opt_num(args, "y2", None)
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
                    confirm_token=confirm_token,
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
                    confirm_token=confirm_token,
                )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_input":
            text = _req_str(args, "text", allow_empty=True)
            res = ctrl.input_text(
                text,
                ref=_opt_int(args, "ref", None),
                locator_text=_opt_str(args, "locator_text", None),
                desc=_opt_str(args, "desc", None),
                res_id=_opt_str(args, "res_id", None),
                strategy=_opt_str(args, "strategy", "auto") or "auto",
                clear_first=_opt_bool(args, "clear_first", False),
                submit=_opt_bool(args, "submit", False),
                clear_clipboard_after=_opt_bool(args, "clear_clipboard_after", False),
                restore_clipboard=_opt_bool(args, "restore_clipboard", False),
                confirm_token=_opt_str(args, "confirm_token", None),
            )
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_key":
            has_single = args.get("key") is not None
            has_combo = args.get("keys") is not None
            if has_single == has_combo:
                raise ValueError("phone_key requires exactly one of 'key' (single) or 'keys' (combo list)")
            confirm_token = _opt_str(args, "confirm_token", None)
            if has_combo:
                keys = args["keys"]
                if not isinstance(keys, list) or len(keys) < 2:
                    raise ValueError("phone_key 'keys' must be a list of at least 2 keys")
                hold_ms = _opt_int(args, "hold_ms", 0)
                assert hold_ms is not None
                res = ctrl.key_combo(keys, hold_ms=hold_ms, confirm_token=confirm_token)
            else:
                res = ctrl.key(
                    args["key"],
                    long_press=_opt_bool(args, "long_press", False),
                    confirm_token=confirm_token,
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
                res = ctrl.clipboard_get(confirm_token=confirm_token)
                txt = res.get("text")
                if isinstance(txt, str) and len(txt) > max_chars:
                    res = dict(res)
                    res["total_chars"] = len(txt)
                    res["truncated"] = True
                    res["text"] = txt[:max_chars]
            elif action == "set":
                text = _req_str(args, "text", allow_empty=True)
                res = ctrl.clipboard_set(text, confirm_token=confirm_token)
            elif action == "clear":
                res = ctrl.clipboard_clear(confirm_token=confirm_token)
            else:
                raise ValueError(f"Unknown phone_clipboard action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_app":
            action = _req_str(args, "action").strip().lower()
            confirm_token = _opt_str(args, "confirm_token", None)
            if action == "launch":
                res = ctrl.launch_app(_req_str(args, "app"), confirm_token=confirm_token)
            elif action == "stop":
                res = ctrl.stop_app(_req_str(args, "app"), confirm_token=confirm_token)
            elif action == "list":
                limit = _opt_int(args, "limit", 60)
                assert limit is not None
                res = ctrl.list_apps(
                    query=_opt_str(args, "query", None),
                    third_party_only=_opt_bool(args, "third_party_only", True),
                    limit=limit,
                )
            elif action == "open_url":
                res = ctrl.open_url(_req_str(args, "url"), confirm_token=confirm_token)
            elif action == "open_setting":
                res = ctrl.open_setting(
                    _req_str(args, "setting"),
                    package=_opt_str(args, "package", None),
                    confirm_token=confirm_token,
                )
            elif action == "open_search":
                res = ctrl.open_global_search(confirm_token=confirm_token)
            elif action == "statusbar":
                panel = _opt_str(args, "panel", "notifications") or "notifications"
                res = ctrl.statusbar(panel, confirm_token=confirm_token)
            else:
                raise ValueError(f"Unknown phone_app action: {action!r}")
            return {"content": [{"type": "text", "text": _compact_json(res)}]}

        if name == "phone_fastpath":
            cmd = _req_str(args, "command")
            res = router.execute(cmd, confirm_token=_opt_str(args, "confirm_token", None))
            return {"content": [{"type": "text", "text": _compact_json(res.as_dict())}]}

        if name == "phone_doctor":
            res = ctrl.doctor(run_screenshot_test=_opt_bool(args, "run_screenshot_test", True))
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
