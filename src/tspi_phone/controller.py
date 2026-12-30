"""High-level `PhoneController` facade tying transport, perception, input, guardrails, and lifecycle."""

from __future__ import annotations

import atexit
import os
import shlex
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import grp
except ImportError:  # Windows local test environment
    grp = None  # type: ignore[assignment]

from .config import PhoneConfig, ScreenshotConfig, UiBudgetConfig, get_runtime_dir
from .discovery import (
    DeviceInfo,
    DeviceLock,
    PhoneCapabilities,
    list_devices,
    probe_capabilities,
    select_device,
)
from .exceptions import AdbTransportError, ElementNotFoundError
from .fastpath import DEFAULT_APP_ALIASES
from .guard import ActionGuard, HumanConfirmCallback
from .input_engine import (
    check_touch_injection,
    compute_direction_swipe,
    input_text as _input_text,
    keyevent as _keyevent,
    probe_clipboard_write,
    resolve_keycode,
    swipe as _swipe,
    tap as _tap,
)
from .screenshot import (
    FastcapSession,
    ScreenshotResult,
    capture_screenshot,
    ensure_local_fastcap_binary,
)
from .state import ScreenState, query_screen_state
from .transport import AdbTransport, CancelLike
from .ui_tree import UiElement, UiSnapshot, dump_ui_tree


@dataclass(frozen=True)
class ObservationResult:
    """Combined low-context perception snapshot returned by `PhoneController.observe()`."""

    state: ScreenState
    ui: UiSnapshot | None
    screenshot: ScreenshotResult | None
    elapsed_ms: float

    def to_compact_dict(
        self,
        *,
        max_ui_chars: int = 4500,
        include_base64: bool = False,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "state": self.state.as_dict(),
            "elapsed_ms": self.elapsed_ms,
        }
        if self.ui is not None:
            out["ui"] = self.ui.to_compact_dict(max_chars=max_ui_chars)
        if self.screenshot is not None:
            out["screenshot"] = self.screenshot.as_dict(include_base64=include_base64)
        return out


class PhoneController:
    """High-speed, zero-residue, guardrailed ADB controller for a physical Android phone.

    Use as a context manager (`with PhoneController() as phone:`) or call `open()` / `close()`.
    Closing unconditionally removes any transient `/data/local/tmp/tspi_fastcap_*` binary on the
    phone and releases the cross-process per-device `flock`.
    """

    def __init__(
        self,
        config: PhoneConfig | None = None,
        *,
        transport: AdbTransport | None = None,
        guard: ActionGuard | None = None,
        confirm_callback: HumanConfirmCallback | None = None,
    ) -> None:
        self.config = (config or PhoneConfig()).validated()
        self.transport = transport or AdbTransport(
            host=self.config.adb_host,
            port=self.config.adb_port,
            adb_path=self.config.adb_path,
            default_timeout_sec=self.config.command_timeout_sec,
        )
        self.guard = guard or ActionGuard(self.config.guard, confirm_callback=confirm_callback)
        if confirm_callback is not None and guard is not None:
            self.guard.set_confirm_callback(confirm_callback)

        self._mu = threading.RLock()
        self._device: DeviceInfo | None = None
        self._caps: PhoneCapabilities | None = None
        self._lock: DeviceLock | None = None
        self._fastcap: FastcapSession | None = None
        self._ui_cache: UiSnapshot | None = None
        self._auto_temp_files: list[Path] = []
        self._is_open = False
        self._atexit_registered = False

    @property
    def is_open(self) -> bool:
        with self._mu:
            return self._is_open

    @property
    def serial(self) -> str:
        with self._mu:
            if self._device is None:
                self.open()
            assert self._device is not None
            return self._device.serial

    @property
    def device(self) -> DeviceInfo:
        with self._mu:
            if self._device is None:
                self.open()
            assert self._device is not None
            return self._device

    def open(self, *, cancel_token: CancelLike | None = None) -> "PhoneController":
        """Discover/validate the physical phone, acquire per-device lock, and open session."""
        with self._mu:
            if self._is_open:
                return self
            dev = select_device(self.transport, preferred_serial=self.config.resolved_serial())
            lock = DeviceLock(
                dev.serial,
                runtime_dir=self.config.runtime_dir,
                timeout_sec=self.config.lock_timeout_sec,
            )
            lock.acquire(cancel_token=cancel_token)
            self._device = dev
            self._lock = lock
            self._fastcap = FastcapSession(
                self.transport,
                dev.serial,
                cache_dir=self.config.cache_dir,
            )
            self._caps = None
            self._ui_cache = None
            self._is_open = True
            if not self._atexit_registered:
                atexit.register(self._atexit_cleanup)
                self._atexit_registered = True
            return self

    def _atexit_cleanup(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def close(self, *, remove_auto_temps: bool = False) -> None:
        """Clean up on-phone transient binaries, release device lock, and reset caches."""
        with self._mu:
            fastcap = self._fastcap
            lock = self._lock
            self._fastcap = None
            self._lock = None
            self._is_open = False
            self._ui_cache = None
            temps = list(self._auto_temp_files) if remove_auto_temps else []
            if remove_auto_temps:
                self._auto_temp_files.clear()

        if fastcap is not None:
            fastcap.cleanup()
        if lock is not None:
            lock.release()
        for p in temps:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> "PhoneController":
        return self.open()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def invalidate_ui_cache(self) -> None:
        with self._mu:
            self._ui_cache = None

    def _track_auto_temp(self, path: str, *, max_keep: int = 8) -> None:
        p = Path(path)
        self._auto_temp_files.append(p)
        while len(self._auto_temp_files) > max_keep:
            old = self._auto_temp_files.pop(0)
            try:
                old.unlink(missing_ok=True)
            except OSError:
                pass

    def capabilities(self, *, force_refresh: bool = False, cancel_token: CancelLike | None = None) -> PhoneCapabilities:
        with self._mu:
            serial = self.serial
            if self._caps is None or force_refresh:
                self._caps = probe_capabilities(self.transport, serial, cancel_token=cancel_token)
            return self._caps

    def state(self, *, cancel_token: CancelLike | None = None) -> ScreenState:
        with self._mu:
            return query_screen_state(self.transport, self.serial, cancel_token=cancel_token)

    def screenshot(
        self,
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
        with self._mu:
            serial = self.serial
            caps = self.capabilities(cancel_token=cancel_token)
            base = self.config.screenshot
            cfg = ScreenshotConfig(
                max_width=base.max_width if max_width is None else int(max_width),
                image_format=(base.image_format if image_format is None else image_format),  # type: ignore[arg-type]
                jpeg_quality=base.jpeg_quality if jpeg_quality is None else int(jpeg_quality),
                max_inline_bytes=base.max_inline_bytes if max_inline_bytes is None else int(max_inline_bytes),
                use_fastcap=base.use_fastcap if use_fastcap is None else bool(use_fastcap),
                prefer_raw_fallback=base.prefer_raw_fallback,
            ).validated()
            res = capture_screenshot(
                self.transport,
                serial,
                output_path=output_path,
                config=cfg,
                capabilities=caps,
                fastcap_session=self._fastcap,
                include_base64=include_base64,
                runtime_dir=self.config.runtime_dir,
                cancel_token=cancel_token,
            )
            if not output_path:
                self._track_auto_temp(res.path)
            return res

    def ui_tree(
        self,
        *,
        mode: str = "auto",
        max_nodes: int | None = None,
        max_chars: int | None = None,
        force_refresh: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> UiSnapshot:
        with self._mu:
            serial = self.serial
            base = self.config.ui
            eff_mode = "full" if mode == "auto" else mode
            if eff_mode not in ("full", "fast"):
                raise ValueError(f"ui_tree mode must be 'auto', 'full', or 'fast', got {mode!r}")

            now = time.monotonic()
            if (
                not force_refresh
                and self._ui_cache is not None
                and self._ui_cache.mode == eff_mode
                and (now - self._ui_cache.timestamp) <= base.cache_ttl_sec
            ):
                c = self._ui_cache
                return UiSnapshot(
                    mode=c.mode,
                    elements=c.elements,
                    total_raw_nodes=c.total_raw_nodes,
                    pruned_nodes=c.pruned_nodes,
                    truncated=c.truncated,
                    elapsed_ms=0.0,
                    timestamp=c.timestamp,
                    cached=True,
                )

            budget = UiBudgetConfig(
                max_nodes=base.max_nodes if max_nodes is None else int(max_nodes),
                max_chars=base.max_chars if max_chars is None else int(max_chars),
                cache_ttl_sec=base.cache_ttl_sec,
                include_non_interactive_text=base.include_non_interactive_text,
                default_mode=base.default_mode,
            ).validated()
            snap = dump_ui_tree(self.transport, serial, mode=eff_mode, budget=budget, cancel_token=cancel_token)
            self._ui_cache = snap
            return snap

    def observe(
        self,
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
        cancel_token: CancelLike | None = None,
    ) -> ObservationResult:
        """Unified low-context perception: state + pruned UI tree + optional fast screenshot."""
        t0 = time.perf_counter()
        with self._mu:
            st = self.state(cancel_token=cancel_token)
            ui_snap: UiSnapshot | None = None
            shot: ScreenshotResult | None = None

            if ui_mode != "none":
                eff_ui_mode = "full" if ui_mode == "auto" else ui_mode
                ui_snap = self.ui_tree(
                    mode=eff_ui_mode,
                    max_nodes=max_nodes,
                    max_chars=max_chars,
                    force_refresh=force_refresh,
                    cancel_token=cancel_token,
                )

            if include_screenshot:
                shot = self.screenshot(
                    output_path=output_path,
                    max_width=max_width,
                    include_base64=include_base64,
                    max_inline_bytes=max_inline_bytes,
                    cancel_token=cancel_token,
                )

            return ObservationResult(
                state=st,
                ui=ui_snap,
                screenshot=shot,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    def _resolve_target_element(
        self,
        *,
        ref: int | None = None,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        cancel_token: CancelLike | None = None,
    ) -> UiElement:
        if ref is not None:
            snap = self._ui_cache
            if snap is None:
                snap = self.ui_tree(mode="full", cancel_token=cancel_token)
            el = snap.find_by_ref(int(ref))
            if el is None:
                raise ElementNotFoundError(
                    f"UI element ref #{ref} not found in current UI snapshot (call observe first).",
                    details={"ref": ref, "available_refs": len(snap.elements)},
                )
            return el

        snap = self.ui_tree(mode="full", cancel_token=cancel_token)
        matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
        if not matches:
            # Force fresh dump once in case cache was stale
            snap = self.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
            matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
        if not matches:
            raise ElementNotFoundError(
                f"No UI element matched locator (text={text!r}, desc={desc!r}, res_id={res_id!r}).",
                details={"text": text, "desc": desc, "res_id": res_id},
            )
        # Prefer clickable/editable match first
        matches.sort(key=lambda e: (0 if (e.clickable or e.editable) else 1, e.area))
        return matches[0]

    def _fresh_cached_ui_for_guard(self) -> UiSnapshot | None:
        if self._ui_cache is None:
            return None
        if (time.monotonic() - self._ui_cache.timestamp) <= max(5.0, self.config.ui.cache_ttl_sec * 3):
            return self._ui_cache
        return None

    def tap(
        self,
        *,
        x: float | None = None,
        y: float | None = None,
        ref: int | None = None,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        normalized: bool = False,
        long_press_ms: int = 0,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Tap or long-press by `#ref`, locator (`text`/`desc`/`res_id`), or `(x, y)` coordinates."""
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            target_el: UiElement | None = None

            if ref is not None or text is not None or desc is not None or res_id is not None:
                target_el = self._resolve_target_element(
                    ref=ref,
                    text=text,
                    desc=desc,
                    res_id=res_id,
                    exact=exact,
                    cancel_token=cancel_token,
                )
                px, py = target_el.center
                target_str = f"ref:{target_el.ref}:{target_el.label}"
            elif x is not None and y is not None:
                if normalized:
                    if not (0.0 <= x <= 1.0 and 0.0 <= y <= 1.0):
                        raise ValueError(f"Normalized coordinates must be in [0, 1], got ({x}, {y})")
                    w = st.width or self.capabilities(cancel_token=cancel_token).width or 1080
                    h = st.height or self.capabilities(cancel_token=cancel_token).height or 2400
                    px, py = int(round(x * w)), int(round(y * h))
                else:
                    px, py = int(round(x)), int(round(y))
                cached_ui = self._fresh_cached_ui_for_guard()
                if cached_ui is not None:
                    target_el = cached_ui.element_at(px, py)
                target_str = f"{px},{py}"
            else:
                raise ValueError("tap requires either (x, y), ref, or text/desc/res_id locator")

            self.guard.check_or_raise(
                action_kind="long_press" if long_press_ms > 0 else "tap",
                action_target=target_str,
                state=st,
                target_element=target_el,
                ui_snapshot=self._fresh_cached_ui_for_guard(),
                confirm_token=confirm_token,
            )

            res = _tap(self.transport, serial, px, py, long_press_ms=long_press_ms, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            out: dict[str, Any] = {
                "ok": True,
                "action": "long_press" if long_press_ms > 0 else "tap",
                "x": px,
                "y": py,
                "elapsed_ms": res.elapsed_ms,
            }
            if target_el is not None:
                out["element"] = target_el.compact_dict()
            return out

    def tap_ref(
        self,
        ref: int,
        *,
        long_press_ms: int = 0,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        return self.tap(ref=ref, long_press_ms=long_press_ms, confirm_token=confirm_token, cancel_token=cancel_token)

    def swipe(
        self,
        *,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        direction: str | None = None,
        distance_ratio: float = 0.55,
        duration_ms: int = 280,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Swipe by explicit endpoints or semantic scroll direction (`up`/`down`/`left`/`right`)."""
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            if direction is not None:
                w = st.width or self.capabilities(cancel_token=cancel_token).width or 1080
                h = st.height or self.capabilities(cancel_token=cancel_token).height or 2400
                sx1, sy1, sx2, sy2 = compute_direction_swipe(direction, w, h, distance_ratio=distance_ratio)
                target_str = f"dir:{direction}"
            elif None not in (x1, y1, x2, y2):
                sx1, sy1, sx2, sy2 = int(x1), int(y1), int(x2), int(y2)  # type: ignore[arg-type]
                target_str = f"{sx1},{sy1}->{sx2},{sy2}"
            else:
                raise ValueError("swipe requires either direction or (x1, y1, x2, y2)")

            self.guard.check_or_raise(
                action_kind="swipe",
                action_target=target_str,
                state=st,
                ui_snapshot=self._fresh_cached_ui_for_guard(),
                confirm_token=confirm_token,
            )

            res = _swipe(
                self.transport,
                serial,
                sx1,
                sy1,
                sx2,
                sy2,
                duration_ms=duration_ms,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            return {
                "ok": True,
                "action": "swipe",
                "from": [sx1, sy1],
                "to": [sx2, sy2],
                "duration_ms": duration_ms,
                "elapsed_ms": res.elapsed_ms,
            }

    def key(
        self,
        key: str | int,
        *,
        long_press: bool = False,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Inject an Android key event (safe escape keys bypass guard automatically)."""
        kc = resolve_keycode(key)
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="key",
                action_target=kc,
                state=st,
                ui_snapshot=self._fresh_cached_ui_for_guard(),
                confirm_token=confirm_token,
            )
            res = _keyevent(self.transport, serial, kc, long_press=long_press, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            return {
                "ok": True,
                "action": "key",
                "keycode": kc,
                "elapsed_ms": res.elapsed_ms,
            }

    def input_text(
        self,
        text: str,
        *,
        ref: int | None = None,
        locator_text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        strategy: str = "auto",
        clear_first: bool = False,
        submit: bool = False,
        clear_clipboard_after: bool = False,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Input Chinese/Unicode/ASCII text, optionally focusing a target element first."""
        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            caps = self.capabilities(cancel_token=cancel_token)

            target_el: UiElement | None = None
            if ref is not None or locator_text is not None or desc is not None or res_id is not None:
                target_el = self._resolve_target_element(
                    ref=ref,
                    text=locator_text,
                    desc=desc,
                    res_id=res_id,
                    cancel_token=cancel_token,
                )

            target_summary = f"ref:{target_el.ref}" if target_el is not None else "focused_field"
            self.guard.check_or_raise(
                action_kind="input_text",
                action_target=f"{target_summary}:len={len(text)}",
                state=st,
                target_element=target_el,
                ui_snapshot=self._fresh_cached_ui_for_guard(),
                confirm_token=confirm_token,
            )

            if target_el is not None:
                px, py = target_el.center
                _tap(self.transport, serial, px, py, cancel_token=cancel_token)
                time.sleep(0.15)

            res = _input_text(
                self.transport,
                serial,
                text,
                strategy=strategy,
                capabilities=caps,
                state=st,
                clear_first=clear_first,
                submit=submit,
                clear_clipboard_after=clear_clipboard_after,
                cancel_token=cancel_token,
            )
            self.invalidate_ui_cache()
            out = res.as_dict()
            out["ok"] = True
            if target_el is not None:
                out["element"] = target_el.compact_dict()
            return out

    def launch_app(
        self,
        app_or_package: str,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Launch an Android app by friendly alias, package name, or `pkg/.Activity` component."""
        raw = app_or_package.strip()
        if not raw:
            raise ValueError("app_or_package must not be empty")
        resolved = DEFAULT_APP_ALIASES.get(raw.lower(), raw)

        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="launch_app",
                action_target=resolved,
                state=st,
                confirm_token=confirm_token,
            )

            t0 = time.perf_counter()
            if "/" in resolved:
                cmd = f"am start -W -n {shlex.quote(resolved)}"
                res = self.transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
            else:
                # Resolve canonical launcher component first (avoids noisy `monkey` injection)
                r_comp = self.transport.shell(
                    serial,
                    f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {shlex.quote(resolved)}",
                    timeout_sec=8.0,
                    cancel_token=cancel_token,
                )
                lines = [ln.strip() for ln in r_comp.stdout.splitlines() if "/" in ln]
                if lines:
                    comp = lines[-1]
                    res = self.transport.shell(
                        serial,
                        f"am start -W -n {shlex.quote(comp)}",
                        timeout_sec=12.0,
                        cancel_token=cancel_token,
                    )
                    resolved = comp
                else:
                    res = self.transport.shell(
                        serial,
                        f"monkey -p {shlex.quote(resolved)} -c android.intent.category.LAUNCHER 1",
                        timeout_sec=12.0,
                        cancel_token=cancel_token,
                    )

            if not res.ok or "Error type" in res.combined or "No activities found" in res.combined:
                raise AdbTransportError(
                    f"Failed to launch app {resolved!r}: {res.combined[:260]}",
                    details={"target": resolved},
                )
            self.invalidate_ui_cache()
            return {
                "ok": True,
                "action": "launch_app",
                "target": resolved,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    def stop_app(
        self,
        app_or_package: str,
        *,
        confirm_token: str | None = None,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Force-stop an app package (guard-checked)."""
        raw = app_or_package.strip()
        if not raw:
            raise ValueError("app_or_package must not be empty")
        pkg = DEFAULT_APP_ALIASES.get(raw.lower(), raw).split("/", 1)[0]

        with self._mu:
            serial = self.serial
            st = self.state(cancel_token=cancel_token)
            self.guard.check_or_raise(
                action_kind="stop_app",
                action_target=pkg,
                state=st,
                confirm_token=confirm_token,
            )
            res = self.transport.shell(serial, f"am force-stop {shlex.quote(pkg)}", timeout_sec=8.0, cancel_token=cancel_token)
            if not res.ok:
                raise AdbTransportError(f"am force-stop {pkg!r} failed: {res.combined[:200]}")
            self.invalidate_ui_cache()
            return {"ok": True, "action": "stop_app", "package": pkg, "elapsed_ms": res.elapsed_ms}

    def list_apps(
        self,
        *,
        query: str | None = None,
        third_party_only: bool = True,
        limit: int = 60,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """List installed Android packages with optional substring filter."""
        with self._mu:
            flag = "-3" if third_party_only else ""
            res = self.transport.shell(self.serial, f"pm list packages {flag}".strip(), timeout_sec=10.0, cancel_token=cancel_token)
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

    def expand_statusbar(
        self,
        *,
        panel: str = "notifications",
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Expand notification shade or quick settings panel via `cmd statusbar`."""
        sub = "expand-settings" if panel == "settings" else "expand-notifications"
        with self._mu:
            res = self.transport.shell(self.serial, f"cmd statusbar {sub}", timeout_sec=6.0, cancel_token=cancel_token)
            self.invalidate_ui_cache()
            return {"ok": res.ok, "panel": panel, "elapsed_ms": res.elapsed_ms}

    def wait_for_ui(
        self,
        *,
        text: str | None = None,
        desc: str | None = None,
        res_id: str | None = None,
        exact: bool = False,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.5,
        cancel_token: CancelLike | None = None,
    ) -> dict[str, Any]:
        """Interruptibly wait until a matching UI element appears or timeout expires."""
        if text is None and desc is None and res_id is None:
            raise ValueError("wait_for_ui requires at least one of text, desc, or res_id")
        deadline = time.monotonic() + max(0.1, float(timeout_sec))
        attempts = 0
        while True:
            if cancel_token is not None:
                cancel_token.check()
            attempts += 1
            snap = self.ui_tree(mode="full", force_refresh=True, cancel_token=cancel_token)
            matches = snap.find_matches(text=text, desc=desc, res_id=res_id, exact=exact)
            if matches:
                return {
                    "found": True,
                    "attempts": attempts,
                    "element": matches[0].compact_dict(),
                }
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return {
                    "found": False,
                    "attempts": attempts,
                    "timeout_sec": timeout_sec,
                }
            wait_s = min(max(0.05, poll_interval_sec), remaining)
            if cancel_token is not None and hasattr(cancel_token, "sleep"):
                cancel_token.sleep(wait_s)
            else:
                time.sleep(wait_s)

    def doctor(
        self,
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

        all_devices = list_devices(self.transport, include_blocked=True)
        blocked_seen = [d.serial for d in all_devices if d.is_blocked]
        physical_devices = [d.as_dict() for d in all_devices if not d.is_blocked]

        with self._mu:
            serial = self.serial
            caps = self.capabilities(force_refresh=True, cancel_token=cancel_token)
            st = self.state(cancel_token=cancel_token)
            touch_chk = check_touch_injection(self.transport, serial, cancel_token=cancel_token)
            clip_chk = probe_clipboard_write(self.transport, serial, cancel_token=cancel_token)
            fastcap_local = ensure_local_fastcap_binary(self.config.cache_dir)

            shot_info: dict[str, Any] | None = None
            if run_screenshot_test:
                tmp_shot = get_runtime_dir(self.config.runtime_dir) / f"doctor_{os.getpid()}.jpg"
                try:
                    sres = self.screenshot(output_path=str(tmp_shot), include_base64=False, cancel_token=cancel_token)
                    shot_info = sres.as_dict()
                    shot_info["ok"] = True
                except Exception as exc:
                    shot_info = {"ok": False, "error": str(exc)}
                finally:
                    tmp_shot.unlink(missing_ok=True)
                    if self._fastcap is not None:
                        self._fastcap.cleanup()

            # Zero-residue audit on device
            hygiene_res = self.transport.shell(
                serial,
                "echo tmp_bins=$(ls /data/local/tmp/tspi_fastcap_* 2>/dev/null | wc -l);"
                "echo win_xml=$(test -f /sdcard/window_dump.xml && echo 1 || echo 0);"
                "echo stray_procs=$(ps -ef 2>/dev/null | grep -E 'tspi_fastcap|uiautomator' | grep -v grep | wc -l)",
                timeout_sec=6.0,
                cancel_token=cancel_token,
            )

        leftover_bins = 0
        leftover_xml = 0
        stray_procs = 0
        for line in hygiene_res.stdout.splitlines():
            if line.startswith("tmp_bins="):
                try:
                    leftover_bins = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("win_xml="):
                try:
                    leftover_xml = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("stray_procs="):
                try:
                    stray_procs = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass

        overall_ok = (
            touch_chk["ok"]
            and (clip_chk["ok"] or caps.has_adb_keyboard)
            and (shot_info is None or shot_info.get("ok", False))
            and leftover_bins == 0
            and leftover_xml == 0
            and stray_procs == 0
        )

        return {
            "ok": overall_ok,
            "host": {
                "uid": uid,
                "non_root": uid != 0,
                "plugdev_member": "plugdev" in groups,
                "adb_binary": self.transport.adb_binary,
                "fastcap_local_binary": str(fastcap_local) if fastcap_local else None,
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
                "leftover_window_dump_xml": leftover_xml,
                "stray_engine_processes": stray_procs,
                "clean": leftover_bins == 0 and leftover_xml == 0 and stray_procs == 0,
            },
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
