"""App management, system intents, wait loops, and doctor diagnostics for `PhoneController`."""

from __future__ import annotations

import math
import os
import shlex
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

try:
    import grp
except ImportError:  # Windows local test environment
    grp = None  # type: ignore[assignment]

from .config import get_runtime_dir
from .discovery import list_devices
from .exceptions import AdbTransportError
from .fastpath import DEFAULT_APP_ALIASES
from .fastui_dex import ensure_local_fastui_dex
from .input_engine import check_touch_injection, probe_clipboard_write
from .screenshot import ensure_local_fastcap_binary
from .state import ScreenState
from .system_ops import (
    build_safe_deeplink,
    control_statusbar as _control_statusbar,
    is_am_start_failed,
    normalize_statusbar_panel,
    open_deeplink as _open_deeplink,
    open_global_search as _open_global_search,
    open_setting as _open_setting,
    open_url as _open_url,
    resolve_setting_action,
    validate_package_name,
    validate_url_uri,
)
from .tasks import cancellable_sleep
from .transport import CancelLike

if TYPE_CHECKING:
    from .controller import PhoneController


def launch_app_impl(
    ctrl: PhoneController,
    app_or_package: str,
    *,
    observe_after: str = "none",
    settle_sec: float = 0.35,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Launch an Android app by friendly alias, package name, or `pkg/.Activity` component."""
    raw = app_or_package.strip()
    if not raw:
        raise ValueError("app_or_package must not be empty")
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    resolved = DEFAULT_APP_ALIASES.get(raw.lower(), raw)

    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="launch_app",
            action_target=resolved,
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )

        before_ui = guard_ui or ctrl._ui_cache
        t0 = time.perf_counter()
        if "/" in resolved:
            cmd = f"am start -W -n {shlex.quote(resolved)}"
            res = ctrl.transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
        else:
            # Resolve canonical launcher component first (avoids noisy `monkey` injection)
            r_comp = ctrl.transport.shell(
                serial,
                f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {shlex.quote(resolved)}",
                timeout_sec=8.0,
                cancel_token=cancel_token,
            )
            lines = [ln.strip() for ln in r_comp.stdout.splitlines() if "/" in ln]
            if lines:
                comp = lines[-1]
                res = ctrl.transport.shell(
                    serial,
                    f"am start -W -n {shlex.quote(comp)}",
                    timeout_sec=12.0,
                    cancel_token=cancel_token,
                )
                resolved = comp
            else:
                res = ctrl.transport.shell(
                    serial,
                    f"monkey -p {shlex.quote(resolved)} -c android.intent.category.LAUNCHER 1",
                    timeout_sec=12.0,
                    cancel_token=cancel_token,
                )

        if is_am_start_failed(res.ok, res.combined):
            raise AdbTransportError(
                f"Failed to launch app {resolved!r}: {res.combined[:260]}",
                details={"target": resolved},
            )
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {
            "ok": True,
            "action": "launch_app",
            "target": resolved,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def stop_app_impl(
    ctrl: PhoneController,
    app_or_package: str,
    *,
    observe_after: str = "none",
    settle_sec: float = 0.25,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Force-stop an app package (guard-checked)."""
    raw = app_or_package.strip()
    if not raw:
        raise ValueError("app_or_package must not be empty")
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    pkg = DEFAULT_APP_ALIASES.get(raw.lower(), raw).split("/", 1)[0]

    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="stop_app",
            action_target=pkg,
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = ctrl.transport.shell(
            serial, f"am force-stop {shlex.quote(pkg)}", timeout_sec=8.0, cancel_token=cancel_token
        )
        if not res.ok:
            raise AdbTransportError(f"am force-stop {pkg!r} failed: {res.combined[:200]}")
        ctrl.invalidate_ui_cache()
        out: dict[str, Any] = {"ok": True, "action": "stop_app", "package": pkg, "elapsed_ms": res.elapsed_ms}
        return ctrl._attach_post_observe_locked(
            out,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def list_apps_impl(
    ctrl: PhoneController,
    *,
    query: str | None = None,
    third_party_only: bool = True,
    limit: int = 60,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """List installed Android packages with optional substring filter."""
    with ctrl._mu:
        flag = "-3" if third_party_only else ""
        res = ctrl.transport.shell(
            ctrl.serial, f"pm list packages {flag}".strip(), timeout_sec=10.0, cancel_token=cancel_token
        )
        pkgs = [
            ln.split("package:", 1)[1].strip()
            for ln in res.stdout.splitlines()
            if ln.startswith("package:")
        ]
        if query:
            q = query.strip().lower()
            pkgs = [p for p in pkgs if q in p.lower()]
        pkgs.sort()
        cap = max(1, min(300, int(limit)))
        return {
            "count": len(pkgs[:cap]),
            "total_matched": len(pkgs),
            "truncated": len(pkgs) > cap,
            "packages": pkgs[:cap],
        }


def open_deeplink_impl(
    ctrl: PhoneController,
    app: str,
    route: str,
    params: dict[str, Any] | None = None,
    *,
    observe_after: str = "none",
    settle_sec: float = 0.35,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an allowlisted read-only/search deep-link pinned to `-p <exact_package>` (guard-checked)."""
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    spec, uri = build_safe_deeplink(app, route, params)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="open_deeplink",
            action_target=f"{spec.package}|{uri}",
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = _open_deeplink(ctrl.transport, serial, app, route, params, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
        return ctrl._attach_post_observe_locked(
            res,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def open_url_impl(
    ctrl: PhoneController,
    url: str,
    *,
    observe_after: str = "none",
    settle_sec: float = 0.35,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an HTTP(S) URL or Android deep-link URI (guard-checked for sensitive schemes)."""
    clean = validate_url_uri(url)
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="open_url",
            action_target=clean,
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = _open_url(ctrl.transport, serial, clean, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
        return ctrl._attach_post_observe_locked(
            res,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def open_setting_impl(
    ctrl: PhoneController,
    setting: str,
    *,
    package: str | None = None,
    clear_top: bool | None = None,
    observe_after: str = "none",
    settle_sec: float = 0.35,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an Android Settings screen directly via standard Intent action (guard-checked)."""
    intent_action = resolve_setting_action(setting)
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    validated_pkg: str | None = None
    guard_target = intent_action
    if intent_action == "android.settings.APPLICATION_DETAILS_SETTINGS":
        validated_pkg = validate_package_name(package)
        guard_target = f"{intent_action}:{validated_pkg}"

    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="open_setting",
            action_target=guard_target,
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = _open_setting(
            ctrl.transport,
            serial,
            setting,
            package=validated_pkg,
            clear_top=clear_top,
            cancel_token=cancel_token,
        )
        ctrl.invalidate_ui_cache()
        return ctrl._attach_post_observe_locked(
            res,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def open_global_search_impl(
    ctrl: PhoneController,
    *,
    clear_task: bool = True,
    observe_after: str = "none",
    settle_sec: float = 0.35,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Launch system global search (`android.search.action.GLOBAL_SEARCH`, guard-checked)."""
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st = ctrl.state(cancel_token=cancel_token)
        guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
        ctrl.guard.check_or_raise(
            action_kind="open_search",
            action_target="GLOBAL_SEARCH",
            state=st,
            ui_snapshot=guard_ui,
            confirm_token=confirm_token,
        )
        before_ui = guard_ui or ctrl._ui_cache
        res = _open_global_search(
            ctrl.transport,
            serial,
            clear_task=clear_task,
            cancel_token=cancel_token,
        )
        ctrl.invalidate_ui_cache()
        return ctrl._attach_post_observe_locked(
            res,
            observe_after=obs_mode,
            settle_sec=eff_settle,
            before_state=st,
            before_ui=before_ui,
            cancel_token=cancel_token,
        )


def statusbar_impl(
    ctrl: PhoneController,
    panel: str = "notifications",
    *,
    observe_after: str = "none",
    settle_sec: float = 0.25,
    confirm_token: str | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Control notification shade (`notifications` | `settings` | `collapse`)."""
    canonical, _ = normalize_statusbar_panel(panel)
    obs_mode, eff_settle = ctrl._validate_observe_after(observe_after, settle_sec)
    with ctrl._mu:
        serial = ctrl.serial
        st: ScreenState | None = None
        before_ui = ctrl._ui_cache
        if canonical != "collapse":
            st = ctrl.state(cancel_token=cancel_token)
            guard_ui = ctrl._ensure_ui_for_guard(cancel_token=cancel_token)
            ctrl.guard.check_or_raise(
                action_kind="statusbar",
                action_target=canonical,
                state=st,
                ui_snapshot=guard_ui,
                confirm_token=confirm_token,
            )
            before_ui = guard_ui or ctrl._ui_cache
        elif obs_mode != "none":
            st = ctrl.state(cancel_token=cancel_token)
        res = _control_statusbar(ctrl.transport, serial, panel=canonical, cancel_token=cancel_token)
        ctrl.invalidate_ui_cache()
        if obs_mode != "none" and st is not None:
            return ctrl._attach_post_observe_locked(
                res,
                observe_after=obs_mode,
                settle_sec=eff_settle,
                before_state=st,
                before_ui=before_ui,
                cancel_token=cancel_token,
            )
        return res


def wait_for_impl(
    ctrl: PhoneController,
    *,
    text: str | None = None,
    desc: str | None = None,
    res_id: str | None = None,
    package: str | None = None,
    exact: bool = False,
    timeout_sec: float = 10.0,
    poll_interval_sec: float = 0.5,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Interruptibly wait for a foreground package change and/or matching UI element."""

    def _clean_opt_query(val: str | None, name: str) -> str | None:
        if val is None:
            return None
        if not isinstance(val, str):
            raise ValueError(f"{name} must be a string, got {type(val).__name__}")
        s = val.strip()
        if not s:
            raise ValueError(f"{name} must not be empty or whitespace-only")
        return s

    c_text = _clean_opt_query(text, "text")
    c_desc = _clean_opt_query(desc, "desc")
    c_res_id = _clean_opt_query(res_id, "res_id")
    c_pkg = _clean_opt_query(package, "package")

    if c_text is None and c_desc is None and c_res_id is None and c_pkg is None:
        raise ValueError("wait_for requires at least one non-empty text, desc, res_id, or package")

    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
        raise ValueError(f"timeout_sec must be a finite number, got {timeout_sec!r}")
    t_sec = float(timeout_sec)
    if not math.isfinite(t_sec) or t_sec <= 0.0 or t_sec > 300.0:
        raise ValueError(f"timeout_sec must be in (0, 300], got {timeout_sec!r}")

    if isinstance(poll_interval_sec, bool) or not isinstance(poll_interval_sec, (int, float)):
        raise ValueError(f"poll_interval_sec must be a finite number, got {poll_interval_sec!r}")
    p_sec = float(poll_interval_sec)
    if not math.isfinite(p_sec) or p_sec <= 0.0 or p_sec > 30.0:
        raise ValueError(f"poll_interval_sec must be in (0, 30], got {poll_interval_sec!r}")

    deadline = time.monotonic() + t_sec
    attempts = 0
    pkg_only = c_pkg is not None and c_text is None and c_desc is None and c_res_id is None
    pkg_q = c_pkg.lower() if c_pkg is not None else None

    while True:
        if cancel_token is not None:
            cancel_token.check()
        attempts += 1

        pkg_ok = True
        st: ScreenState | None = None
        if pkg_q is not None:
            st = ctrl.state(cancel_token=cancel_token)
            cur_pkg = st.package.lower()
            pkg_ok = (cur_pkg == pkg_q) if exact else (pkg_q in cur_pkg)

        if pkg_only:
            if pkg_ok and st is not None:
                return {"found": True, "attempts": attempts, "state": st.as_dict()}
        elif pkg_ok:
            snap = ctrl.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
            matches = snap.find_matches(text=c_text, desc=c_desc, res_id=c_res_id, exact=exact)
            if matches:
                out: dict[str, Any] = {
                    "found": True,
                    "attempts": attempts,
                    "element": matches[0].compact_dict(),
                }
                if st is not None:
                    out["state"] = st.as_dict()
                return out

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return {"found": False, "attempts": attempts, "timeout_sec": t_sec}
        wait_s = min(max(0.05, p_sec), remaining)
        cancellable_sleep(cancel_token, wait_s)


def doctor_impl(
    ctrl: PhoneController,
    *,
    run_screenshot_test: bool = True,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Run a non-destructive end-to-end health, permission, speed, and hygiene check."""
    t0 = time.perf_counter()
    uid = os.getuid() if hasattr(os, "getuid") else -1
    groups: list[str] = []
    if hasattr(os, "getgroups") and grp is not None:
        for gid in os.getgroups():
            try:
                groups.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                groups.append(str(gid))

    all_devices = list_devices(ctrl.transport, include_blocked=True)
    blocked_seen = [d.serial for d in all_devices if d.is_blocked]
    physical_devices = [d.as_dict() for d in all_devices if not d.is_blocked]

    with ctrl._mu:
        serial = ctrl.serial
        caps = ctrl.capabilities(force_refresh=True, cancel_token=cancel_token)
        st = ctrl.state(cancel_token=cancel_token)
        touch_chk = check_touch_injection(ctrl.transport, serial, cancel_token=cancel_token)
        clip_chk = probe_clipboard_write(ctrl.transport, serial, cancel_token=cancel_token)
        fastcap_local = ensure_local_fastcap_binary(ctrl.config.cache_dir)
        try:
            fastui_local: Path | None = ensure_local_fastui_dex(ctrl.config.cache_dir)
        except OSError:
            fastui_local = None

        shot_info: dict[str, Any] | None = None
        if run_screenshot_test:
            tmp_shot = get_runtime_dir(ctrl.config.runtime_dir) / f"doctor_{os.getpid()}.jpg"
            try:
                sres = ctrl.screenshot(output_path=str(tmp_shot), include_base64=False, cancel_token=cancel_token)
                shot_info = sres.as_dict()
                shot_info["ok"] = True
            except Exception as exc:
                shot_info = {"ok": False, "error": str(exc)}
            finally:
                tmp_shot.unlink(missing_ok=True)

        # Always clean up any warm session artifacts before hygiene audit (even if run_screenshot_test=False)
        if ctrl._fastcap is not None:
            ctrl._fastcap.cleanup()
        if ctrl._fastui is not None:
            ctrl._fastui.cleanup()

        # Zero-residue audit on device (fail-closed; bracket globs avoid sh -c self-match).
        # `stray_procs` gates `hygiene.clean` on engine-owned processes; external `screenrecord`
        # processes (never spawned by tspi_phone) are surfaced separately for observability.
        hygiene_res = ctrl.transport.shell(
            serial,
            "echo tmp_bins=$(ls /data/local/tmp/[t]spi_fastcap_* 2>/dev/null | wc -l);"
            "echo tmp_dex=$(ls /data/local/tmp/[t]spi_fastui_*.dex /data/local/tmp/oat/*/[t]spi_fastui_* 2>/dev/null | wc -l);"
            "echo win_xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0);"
            "echo stray_procs=$( (ps -A -o ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E '[t]spi_fastcap|[u]iautomator|Tspi[F]astUi' | wc -l );"
            "echo ext_sr=$( (ps -A -o ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E '(^|/|[[:space:]])[s]creenrecord($|[[:space:]])' | wc -l )",
            timeout_sec=6.0,
            cancel_token=cancel_token,
        )

    counts: dict[str, int] = {
        "tmp_bins": -1,
        "tmp_dex": -1,
        "win_xml": -1,
        "stray_procs": -1,
        "ext_sr": -1,
    }
    for line in hygiene_res.stdout.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k in counts:
            try:
                counts[k] = int(v.strip())
            except ValueError:
                counts[k] = -1
    leftover_bins = counts["tmp_bins"]
    leftover_dex = counts["tmp_dex"]
    leftover_xml = counts["win_xml"]
    stray_procs = counts["stray_procs"]
    ext_screenrecord = counts["ext_sr"]

    hygiene_clean = (
        hygiene_res.ok
        and leftover_bins == 0
        and leftover_dex == 0
        and leftover_xml == 0
        and stray_procs == 0
    )
    overall_ok = (
        touch_chk["ok"]
        and (clip_chk["ok"] or caps.has_adb_keyboard)
        and (shot_info is None or shot_info.get("ok", False))
        and hygiene_clean
    )

    return {
        "ok": overall_ok,
        "host": {
            "uid": uid,
            "non_root": uid != 0,
            "plugdev_member": "plugdev" in groups,
            "adb_binary": ctrl.transport.adb_binary,
            "fastcap_local_binary": str(fastcap_local) if fastcap_local else None,
            "fastui_local_dex": str(fastui_local) if fastui_local else None,
        },
        "adb": {
            "selected_serial": serial,
            "physical_devices": physical_devices,
            "blocked_emulators_filtered": blocked_seen,
        },
        "capabilities": caps.as_dict(),
        "state": st.as_dict(),
        "touch_injection": touch_chk,
        "chinese_input": {
            "adb_keyboard_installed": caps.has_adb_keyboard,
            "clipboard_write_probe": clip_chk,
        },
        "screenshot_benchmark": shot_info,
        "hygiene": {
            "leftover_fastcap_binaries": leftover_bins,
            "leftover_fastui_dex": leftover_dex,
            "leftover_window_dump_xml": leftover_xml,
            "stray_engine_processes": stray_procs,
            "external_screenrecord_processes": ext_screenrecord,
            "clean": hygiene_clean,
        },
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
