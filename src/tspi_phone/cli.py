"""Command-line interface (`tspi-phone`) with stable `--json` output and clean exit codes."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from typing import Any, Sequence

from .config import (
    DEFAULT_SCREENSHOT_JPEG_QUALITY,
    DEFAULT_SCREENSHOT_MAX_WIDTH,
    DEFAULT_UI_MAX_CHARS,
    DEFAULT_UI_MAX_NODES,
    PACKAGE_VERSION,
    PhoneConfig,
    ScreenshotConfig,
    UiBudgetConfig,
)
from .controller import PhoneController
from .discovery import list_devices
from .exceptions import (
    EmulatorBlockedError,
    GuardBlockedError,
    PermissionMonitorError,
    PhoneError,
)
from .fastpath import FastPathRouter
from .mcp_server import run_mcp_stdio
from .tasks import TaskController
from .transport import AdbTransport


def _emit(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tspi-phone",
        description="Fast, stable, low-context ADB smartphone control engine for TaishanPi RK3576",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {PACKAGE_VERSION}")
    p.add_argument("--serial", "-s", default=None, help="Explicit physical phone serial (default: auto USB)")
    p.add_argument("--adb-path", default=None, help="Explicit adb executable path")
    p.add_argument("--timeout", type=float, default=15.0, help="ADB command timeout in seconds")
    p.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-parseable JSON output")

    sub = p.add_subparsers(dest="cmd", required=True)

    # devices
    sp_dev = sub.add_parser("devices", help="List physical ADB devices (filtering blocked emulator-* targets)")
    sp_dev.add_argument("--include-blocked", action="store_true", help="Show blocked local emulators in listing")
    sp_dev.add_argument("--json", dest="as_json", action="store_true")

    # doctor
    sp_doc = sub.add_parser("doctor", help="Run non-destructive hardware, permission, Chinese input, and speed audit")
    sp_doc.add_argument("--no-screenshot", action="store_true", help="Skip screenshot benchmark")
    sp_doc.add_argument("--json", dest="as_json", action="store_true")

    # state
    sp_st = sub.add_parser("state", help="Fast single-round-trip screen/lock/app/FLAG_SECURE snapshot")
    sp_st.add_argument("--json", dest="as_json", action="store_true")

    # observe
    sp_obs = sub.add_parser("observe", help="Unified low-context observation (state + pruned #ref UI + fast screenshot)")
    sp_obs.add_argument("-o", "--output", default=None, help="Screenshot output path")
    sp_obs.add_argument("--no-screenshot", action="store_true", help="Omit screenshot capture")
    sp_obs.add_argument("--ui-mode", choices=["auto", "full", "fast", "none"], default="auto")
    sp_obs.add_argument("--max-width", type=int, default=DEFAULT_SCREENSHOT_MAX_WIDTH)
    sp_obs.add_argument("--max-nodes", type=int, default=DEFAULT_UI_MAX_NODES)
    sp_obs.add_argument("--max-chars", type=int, default=DEFAULT_UI_MAX_CHARS)
    sp_obs.add_argument("--no-fastcap", action="store_true")
    sp_obs.add_argument("--json", dest="as_json", action="store_true")

    # screenshot
    sp_ss = sub.add_parser("screenshot", help="Capture fast downscaled JPEG or PNG screenshot")
    sp_ss.add_argument("-o", "--output", default=None, help="Output file path")
    sp_ss.add_argument("--max-width", type=int, default=DEFAULT_SCREENSHOT_MAX_WIDTH)
    sp_ss.add_argument("--format", dest="image_format", choices=["jpeg", "png"], default="jpeg")
    sp_ss.add_argument("--quality", type=int, default=DEFAULT_SCREENSHOT_JPEG_QUALITY)
    sp_ss.add_argument("--no-fastcap", action="store_true")
    sp_ss.add_argument("--json", dest="as_json", action="store_true")

    # ui
    sp_ui = sub.add_parser("ui", help="Dump pruned, token-budgeted #ref interactive UI tree")
    sp_ui.add_argument("--mode", choices=["full", "fast"], default="full")
    sp_ui.add_argument("--max-nodes", type=int, default=DEFAULT_UI_MAX_NODES)
    sp_ui.add_argument("--max-chars", type=int, default=DEFAULT_UI_MAX_CHARS)
    sp_ui.add_argument("--json", dest="as_json", action="store_true")

    # tap
    sp_tap = sub.add_parser("tap", help="Tap or long-press by coordinates, #ref, or UI locator (guard-checked)")
    sp_tap.add_argument("--x", type=float, default=None)
    sp_tap.add_argument("--y", type=float, default=None)
    sp_tap.add_argument("--normalized", action="store_true")
    sp_tap.add_argument("--ref", type=int, default=None)
    sp_tap.add_argument("--text", default=None)
    sp_tap.add_argument("--desc", default=None)
    sp_tap.add_argument("--res-id", default=None)
    sp_tap.add_argument("--exact", action="store_true")
    sp_tap.add_argument("--long-press-ms", type=int, default=0)
    sp_tap.add_argument("--confirm-token", default=None)
    sp_tap.add_argument("--json", dest="as_json", action="store_true")

    # swipe
    sp_sw = sub.add_parser("swipe", help="Swipe by direction or coordinates (guard-checked)")
    sp_sw.add_argument("--direction", choices=["up", "down", "left", "right"], default=None)
    sp_sw.add_argument("--x1", type=int, default=None)
    sp_sw.add_argument("--y1", type=int, default=None)
    sp_sw.add_argument("--x2", type=int, default=None)
    sp_sw.add_argument("--y2", type=int, default=None)
    sp_sw.add_argument("--distance-ratio", type=float, default=0.55)
    sp_sw.add_argument("--duration-ms", type=int, default=280)
    sp_sw.add_argument("--confirm-token", default=None)
    sp_sw.add_argument("--json", dest="as_json", action="store_true")

    # key
    sp_key = sub.add_parser("key", help="Send Android keyevent (escape keys never block)")
    sp_key.add_argument("key", help="Key alias (home, back, sleep, wake, enter, ...) or numeric keycode")
    sp_key.add_argument("--long-press", action="store_true")
    sp_key.add_argument("--confirm-token", default=None)
    sp_key.add_argument("--json", dest="as_json", action="store_true")

    # input
    sp_in = sub.add_parser("input", help="Input Chinese/Unicode/ASCII text (zero-APK clipboard+paste or ADBKeyboard)")
    sp_in.add_argument("text", help="Text to input")
    sp_in.add_argument("--ref", type=int, default=None)
    sp_in.add_argument("--locator-text", default=None)
    sp_in.add_argument("--desc", default=None)
    sp_in.add_argument("--res-id", default=None)
    sp_in.add_argument("--strategy", choices=["auto", "clipboard", "adb_keyboard", "ascii"], default="auto")
    sp_in.add_argument("--clear", dest="clear_first", action="store_true")
    sp_in.add_argument("--submit", action="store_true")
    sp_in.add_argument("--clear-clipboard", dest="clear_clipboard_after", action="store_true")
    sp_in.add_argument("--confirm-token", default=None)
    sp_in.add_argument("--json", dest="as_json", action="store_true")

    # app
    sp_app = sub.add_parser("app", help="Launch, force-stop, or list Android applications")
    app_sub = sp_app.add_subparsers(dest="app_cmd", required=True)
    sp_al = app_sub.add_parser("launch", help="Launch app by alias, package, or component")
    sp_al.add_argument("app")
    sp_al.add_argument("--confirm-token", default=None)
    sp_al.add_argument("--json", dest="as_json", action="store_true")
    sp_as = app_sub.add_parser("stop", help="Force-stop app package")
    sp_as.add_argument("app")
    sp_as.add_argument("--confirm-token", default=None)
    sp_as.add_argument("--json", dest="as_json", action="store_true")
    sp_als = app_sub.add_parser("list", help="List installed packages")
    sp_als.add_argument("--query", default=None)
    sp_als.add_argument("--all", dest="all_pkgs", action="store_true", help="Include system packages")
    sp_als.add_argument("--limit", type=int, default=60)
    sp_als.add_argument("--json", dest="as_json", action="store_true")

    # wait
    sp_wait = sub.add_parser("wait", help="Wait interruptibly until a matching UI element appears")
    sp_wait.add_argument("--text", default=None)
    sp_wait.add_argument("--desc", default=None)
    sp_wait.add_argument("--res-id", default=None)
    sp_wait.add_argument("--exact", action="store_true")
    sp_wait.add_argument("--wait-timeout", type=float, default=10.0)
    sp_wait.add_argument("--interval", type=float, default=0.5)
    sp_wait.add_argument("--json", dest="as_json", action="store_true")

    # fastpath
    sp_fp = sub.add_parser("fastpath", help="Execute an L0 deterministic fast-path command")
    sp_fp.add_argument("command", help="Command or short utterance (e.g. 'back', 'scroll_down', 'open:settings')")
    sp_fp.add_argument("--confirm-token", default=None)
    sp_fp.add_argument("--json", dest="as_json", action="store_true")

    # mcp
    sp_mcp = sub.add_parser("mcp", help="Run zero-dependency low-context MCP server over stdio")
    sp_mcp.add_argument("--idle-timeout", type=float, default=None, help="Auto-cleanup idle timeout in seconds")

    return p


def _make_config(ns: argparse.Namespace) -> PhoneConfig:
    no_fastcap = bool(getattr(ns, "no_fastcap", False))
    ss_cfg = ScreenshotConfig(
        max_width=getattr(ns, "max_width", DEFAULT_SCREENSHOT_MAX_WIDTH),
        image_format=getattr(ns, "image_format", "jpeg"),
        jpeg_quality=getattr(ns, "quality", DEFAULT_SCREENSHOT_JPEG_QUALITY),
        use_fastcap=not no_fastcap,
    )
    ui_cfg = UiBudgetConfig(
        max_nodes=getattr(ns, "max_nodes", DEFAULT_UI_MAX_NODES),
        max_chars=getattr(ns, "max_chars", DEFAULT_UI_MAX_CHARS),
    )
    return PhoneConfig(
        serial=ns.serial,
        adb_path=ns.adb_path,
        command_timeout_sec=ns.timeout,
        screenshot=ss_cfg,
        ui=ui_cfg,
    ).validated()


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    as_json = bool(getattr(ns, "as_json", False))

    if ns.cmd == "mcp":
        cfg = _make_config(ns)
        return run_mcp_stdio(cfg, idle_timeout_sec=ns.idle_timeout)

    if ns.cmd == "devices":
        transport = AdbTransport(adb_path=ns.adb_path, default_timeout_sec=ns.timeout)
        devs = list_devices(transport, include_blocked=bool(ns.include_blocked))
        _emit({"count": len(devs), "devices": [d.as_dict() for d in devs]}, as_json=as_json)
        return 0

    cfg = _make_config(ns)
    tasks = TaskController()
    token = tasks.begin_task(f"cli:{ns.cmd}")

    def _on_sig(_sig: int, _frame: Any) -> None:
        tasks.interrupt("signal")

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_sig)
            except (OSError, ValueError):
                pass

    try:
        with PhoneController(cfg) as phone:
            if ns.cmd == "doctor":
                res = phone.doctor(run_screenshot_test=not ns.no_screenshot, cancel_token=token)
                _emit(res, as_json=as_json)
                return 0 if res.get("ok") else 1

            if ns.cmd == "state":
                _emit(phone.state(cancel_token=token).as_dict(), as_json=as_json)
                return 0

            if ns.cmd == "observe":
                obs = phone.observe(
                    include_screenshot=not ns.no_screenshot,
                    ui_mode=ns.ui_mode,
                    output_path=ns.output,
                    max_width=ns.max_width,
                    max_nodes=ns.max_nodes,
                    max_chars=ns.max_chars,
                    cancel_token=token,
                )
                _emit(obs.to_compact_dict(max_ui_chars=ns.max_chars), as_json=as_json)
                return 0

            if ns.cmd == "screenshot":
                ss = phone.screenshot(
                    output_path=ns.output,
                    max_width=ns.max_width,
                    image_format=ns.image_format,
                    jpeg_quality=ns.quality,
                    use_fastcap=not ns.no_fastcap,
                    cancel_token=token,
                )
                _emit(ss.as_dict(), as_json=as_json)
                return 0

            if ns.cmd == "ui":
                snap = phone.ui_tree(
                    mode=ns.mode,
                    max_nodes=ns.max_nodes,
                    max_chars=ns.max_chars,
                    force_refresh=True,
                    cancel_token=token,
                )
                _emit(snap.to_compact_dict(max_chars=ns.max_chars), as_json=as_json)
                return 0

            if ns.cmd == "tap":
                res = phone.tap(
                    x=ns.x,
                    y=ns.y,
                    ref=ns.ref,
                    text=ns.text,
                    desc=ns.desc,
                    res_id=ns.res_id,
                    exact=ns.exact,
                    normalized=ns.normalized,
                    long_press_ms=ns.long_press_ms,
                    confirm_token=ns.confirm_token,
                    cancel_token=token,
                )
                _emit(res, as_json=as_json)
                return 0

            if ns.cmd == "swipe":
                res = phone.swipe(
                    direction=ns.direction,
                    x1=ns.x1,
                    y1=ns.y1,
                    x2=ns.x2,
                    y2=ns.y2,
                    distance_ratio=ns.distance_ratio,
                    duration_ms=ns.duration_ms,
                    confirm_token=ns.confirm_token,
                    cancel_token=token,
                )
                _emit(res, as_json=as_json)
                return 0

            if ns.cmd == "key":
                res = phone.key(
                    ns.key,
                    long_press=ns.long_press,
                    confirm_token=ns.confirm_token,
                    cancel_token=token,
                )
                _emit(res, as_json=as_json)
                return 0

            if ns.cmd == "input":
                res = phone.input_text(
                    ns.text,
                    ref=ns.ref,
                    locator_text=ns.locator_text,
                    desc=ns.desc,
                    res_id=ns.res_id,
                    strategy=ns.strategy,
                    clear_first=ns.clear_first,
                    submit=ns.submit,
                    clear_clipboard_after=ns.clear_clipboard_after,
                    confirm_token=ns.confirm_token,
                    cancel_token=token,
                )
                _emit(res, as_json=as_json)
                return 0

            if ns.cmd == "app":
                if ns.app_cmd == "launch":
                    res = phone.launch_app(ns.app, confirm_token=ns.confirm_token, cancel_token=token)
                elif ns.app_cmd == "stop":
                    res = phone.stop_app(ns.app, confirm_token=ns.confirm_token, cancel_token=token)
                else:
                    res = phone.list_apps(
                        query=ns.query,
                        third_party_only=not ns.all_pkgs,
                        limit=ns.limit,
                        cancel_token=token,
                    )
                _emit(res, as_json=as_json)
                return 0

            if ns.cmd == "wait":
                res = phone.wait_for_ui(
                    text=ns.text,
                    desc=ns.desc,
                    res_id=ns.res_id,
                    exact=ns.exact,
                    timeout_sec=ns.wait_timeout,
                    poll_interval_sec=ns.interval,
                    cancel_token=token,
                )
                _emit(res, as_json=as_json)
                return 0 if res.get("found") else 1

            if ns.cmd == "fastpath":
                router = FastPathRouter(phone, task_controller=tasks)
                res = router.execute(ns.command, confirm_token=ns.confirm_token, cancel_token=token)
                _emit(res.as_dict(), as_json=as_json)
                return 0 if res.executed else 1

    except GuardBlockedError as exc:
        _emit({"ok": False, "error": exc.code, "message": str(exc), **exc.confirmation}, as_json=as_json)
        return 2
    except PermissionMonitorError as exc:
        _emit({"ok": False, **exc.to_dict()}, as_json=as_json)
        return 3
    except EmulatorBlockedError as exc:
        _emit({"ok": False, **exc.to_dict()}, as_json=as_json)
        return 4
    except PhoneError as exc:
        _emit({"ok": False, **exc.to_dict()}, as_json=as_json)
        return 1
    except ValueError as exc:
        _emit({"ok": False, "error": "invalid_argument", "message": str(exc)}, as_json=as_json)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
