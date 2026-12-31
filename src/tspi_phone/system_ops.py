"""System-level Android primitives: settings intents, URI/URL open, global search, statusbar, sysinfo."""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote

from .exceptions import AdbTransportError
from .transport import AdbTransport, CancelLike

# Standard Android Settings Intent actions (verified resolving on Android 16 / ColorOS V16.1.0)
SETTING_ACTIONS: dict[str, str] = {
    "settings": "android.settings.SETTINGS",
    "设置": "android.settings.SETTINGS",
    "wifi": "android.settings.WIFI_SETTINGS",
    "wi-fi": "android.settings.WIFI_SETTINGS",
    "无线网络": "android.settings.WIFI_SETTINGS",
    "bluetooth": "android.settings.BLUETOOTH_SETTINGS",
    "蓝牙": "android.settings.BLUETOOTH_SETTINGS",
    "sound": "android.settings.SOUND_SETTINGS",
    "声音": "android.settings.SOUND_SETTINGS",
    "display": "android.settings.DISPLAY_SETTINGS",
    "显示": "android.settings.DISPLAY_SETTINGS",
    "battery": "android.intent.action.POWER_USAGE_SUMMARY",
    "电池": "android.intent.action.POWER_USAGE_SUMMARY",
    "battery_saver": "android.settings.BATTERY_SAVER_SETTINGS",
    "省电": "android.settings.BATTERY_SAVER_SETTINGS",
    "storage": "android.settings.INTERNAL_STORAGE_SETTINGS",
    "存储": "android.settings.INTERNAL_STORAGE_SETTINGS",
    "apps": "android.settings.APPLICATION_SETTINGS",
    "应用": "android.settings.APPLICATION_SETTINGS",
    "应用管理": "android.settings.APPLICATION_SETTINGS",
    "app_details": "android.settings.APPLICATION_DETAILS_SETTINGS",
    "应用详情": "android.settings.APPLICATION_DETAILS_SETTINGS",
    "accessibility": "android.settings.ACCESSIBILITY_SETTINGS",
    "无障碍": "android.settings.ACCESSIBILITY_SETTINGS",
    "developer": "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
    "开发者选项": "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
    "location": "android.settings.LOCATION_SOURCE_SETTINGS",
    "定位": "android.settings.LOCATION_SOURCE_SETTINGS",
    "security": "android.settings.SECURITY_SETTINGS",
    "安全": "android.settings.SECURITY_SETTINGS",
}

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_SAFE_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
_EXPLICIT_SETTINGS_ACTION_RE = re.compile(r"^android\.settings\.[A-Z0-9_]+$")
_AM_START_ERROR_TOKENS: tuple[str, ...] = (
    "Error type",
    "Error:",
    "SecurityException",
    "Permission Denial",
    "unable to resolve Intent",
    "No activities found",
    "Exception occurred",
)
_STATUSBAR_SUBCOMMANDS: dict[str, tuple[str, str]] = {
    "notifications": ("notifications", "expand-notifications"),
    "expand": ("notifications", "expand-notifications"),
    "settings": ("settings", "expand-settings"),
    "quick_settings": ("settings", "expand-settings"),
    "collapse": ("collapse", "collapse"),
    "close": ("collapse", "collapse"),
}
_BATTERY_STATUS_MAP: dict[int, str] = {
    1: "unknown",
    2: "charging",
    3: "discharging",
    4: "not_charging",
    5: "full",
}


@dataclass(frozen=True)
class SystemInfo:
    """Lightweight read-only device telemetry (battery, connectivity, media volume)."""

    battery_level: int | None = None
    battery_scale: int = 100
    battery_status: str = "unknown"
    power_source: str = "none"
    temperature_c: float | None = None
    wifi_enabled: bool | None = None
    bluetooth_enabled: bool | None = None
    media_volume: int | None = None
    media_volume_max: int | None = None
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "battery": {
                "level": self.battery_level,
                "scale": self.battery_scale,
                "status": self.battery_status,
                "power_source": self.power_source,
                "temperature_c": self.temperature_c,
            },
            "wifi_enabled": self.wifi_enabled,
            "bluetooth_enabled": self.bluetooth_enabled,
            "media_volume": self.media_volume,
            "media_volume_max": self.media_volume_max,
            "elapsed_ms": self.elapsed_ms,
        }


def resolve_setting_action(name: str) -> str:
    """Resolve a friendly setting name (English/Chinese) or explicit `android.settings.*` action.

    Arbitrary `android.intent.action.*` strings outside `SETTING_ACTIONS` are rejected so
    dangerous intents (e.g. FACTORY_RESET, CALL, UNINSTALL_PACKAGE) cannot be invoked here.
    """
    if not isinstance(name, str):
        raise ValueError("setting name must be a string")
    raw = name.strip()
    if not raw:
        raise ValueError("setting name must not be empty")
    low = raw.lower()
    if low in SETTING_ACTIONS:
        return SETTING_ACTIONS[low]
    if _EXPLICIT_SETTINGS_ACTION_RE.match(raw):
        return raw
    raise ValueError(
        f"Unknown or disallowed setting {name!r}. Supported aliases: "
        f"{', '.join(sorted(k for k in SETTING_ACTIONS if k.isascii()))} or explicit android.settings.*"
    )


def validate_package_name(package: str | None) -> str:
    """Validate an Android package identifier (e.g. `com.android.settings`)."""
    if not isinstance(package, str):
        raise ValueError("package must be a non-empty valid Android package string")
    pkg = package.strip()
    if not pkg or not _SAFE_PACKAGE_RE.match(pkg):
        raise ValueError(f"Invalid Android package name: {package!r}")
    return pkg


def validate_url_uri(uri: str) -> str:
    """Validate an http(s) URL or Android deep-link URI before invoking `am start -a VIEW`."""
    if not isinstance(uri, str):
        raise ValueError("url/uri must be a string")
    clean = uri.strip()
    if not clean:
        raise ValueError("url/uri must not be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise ValueError("url/uri must not contain control characters")
    if not _URI_SCHEME_RE.match(clean):
        raise ValueError(f"url/uri must start with a valid scheme (e.g. https://...): {uri!r}")
    return clean


def normalize_statusbar_panel(panel: str) -> tuple[str, str]:
    """Validate statusbar panel and return `(canonical_panel, cmd_statusbar_subcommand)`."""
    if not isinstance(panel, str):
        raise ValueError("statusbar panel must be a string")
    p = panel.strip().lower()
    if p not in _STATUSBAR_SUBCOMMANDS:
        raise ValueError(f"statusbar panel must be notifications|settings|collapse, got {panel!r}")
    return _STATUSBAR_SUBCOMMANDS[p]


def is_am_start_failed(res_ok: bool, combined: str) -> bool:
    """Return True if an `am start` / `monkey` launch failed (even when Android exits 0)."""
    if not res_ok:
        return True
    return any(tok in combined for tok in _AM_START_ERROR_TOKENS)


def _check_am_start_failed(res_ok: bool, combined: str) -> bool:
    return is_am_start_failed(res_ok, combined)


def open_url(
    transport: AdbTransport,
    serial: str,
    url: str,
    *,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an HTTP(S) URL or Android deep-link URI via `am start -a android.intent.action.VIEW`."""
    clean = validate_url_uri(url)
    t0 = time.perf_counter()
    cmd = f"am start -W -a android.intent.action.VIEW -d {shlex.quote(clean)}"
    res = transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
    if _check_am_start_failed(res.ok, res.combined):
        raise AdbTransportError(
            f"Failed to open URI {clean!r}: {res.combined[:260]}",
            details={"url": clean},
        )
    return {
        "ok": True,
        "action": "open_url",
        "url": clean,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def open_setting(
    transport: AdbTransport,
    serial: str,
    setting: str,
    *,
    package: str | None = None,
    clear_top: bool | None = None,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an Android Settings screen directly via standard Settings Intent action."""
    intent_action = resolve_setting_action(setting)
    t0 = time.perf_counter()
    use_clear_top = (intent_action == "android.settings.SETTINGS") if clear_top is None else bool(clear_top)
    cmd_parts = ["am", "start", "-W"]
    if use_clear_top:
        # FLAG_ACTIVITY_NEW_TASK (0x10000000) | FLAG_ACTIVITY_CLEAR_TASK (0x00008000) reliably resets
        # even cross-package Settings subpages (e.g. com.oplus.battery / com.oplus.wirelesssettings) on ColorOS 16
        cmd_parts += ["-f", "0x10008000"]
    cmd_parts += ["-a", intent_action]
    resolved_pkg: str | None = None
    if intent_action == "android.settings.APPLICATION_DETAILS_SETTINGS":
        resolved_pkg = validate_package_name(package)
        cmd_parts += ["-d", f"package:{resolved_pkg}"]
    cmd = " ".join(shlex.quote(p) for p in cmd_parts)
    res = transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
    if _check_am_start_failed(res.ok, res.combined):
        raise AdbTransportError(
            f"Failed to open setting {setting!r} ({intent_action}): {res.combined[:260]}",
            details={"setting": setting, "intent_action": intent_action},
        )
    out: dict[str, Any] = {
        "ok": True,
        "action": "open_setting",
        "setting": setting,
        "intent_action": intent_action,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if resolved_pkg is not None:
        out["package"] = resolved_pkg
    return out


def open_global_search(
    transport: AdbTransport,
    serial: str,
    *,
    clear_task: bool = True,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Launch Android system global search (`android.search.action.GLOBAL_SEARCH`).

    When `clear_task=True` (default), passes `-f 0x10008000`
    (`FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_CLEAR_TASK`) so warm-reopened
    OEM search activities (e.g. ColorOS `SearchHomeActivity`) reliably regain input focus.
    """
    t0 = time.perf_counter()
    cmd = (
        "am start -W -f 0x10008000 -a android.search.action.GLOBAL_SEARCH"
        if clear_task
        else "am start -W -a android.search.action.GLOBAL_SEARCH"
    )
    res = transport.shell(
        serial,
        cmd,
        timeout_sec=12.0,
        cancel_token=cancel_token,
    )
    if _check_am_start_failed(res.ok, res.combined):
        raise AdbTransportError(
            f"Failed to launch global search: {res.combined[:260]}",
            details={"intent_action": "android.search.action.GLOBAL_SEARCH"},
        )
    return {
        "ok": True,
        "action": "open_search",
        "intent_action": "android.search.action.GLOBAL_SEARCH",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def control_statusbar(
    transport: AdbTransport,
    serial: str,
    *,
    panel: str = "notifications",
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Expand notifications, expand quick settings, or collapse status bar."""
    canonical, sub = normalize_statusbar_panel(panel)
    res = transport.shell(serial, f"cmd statusbar {sub}", timeout_sec=6.0, cancel_token=cancel_token)
    if not res.ok:
        raise AdbTransportError(f"cmd statusbar {sub} failed: {res.combined[:200]}")
    return {
        "ok": True,
        "action": "statusbar",
        "panel": canonical,
        "command": sub,
        "elapsed_ms": res.elapsed_ms,
    }


def parse_system_info_output(raw_output: str, *, elapsed_ms: float = 0.0) -> SystemInfo:
    """Parse batched battery, Wi-Fi, Bluetooth, and media volume output into `SystemInfo`."""
    sections: dict[str, list[str]] = {"BAT": [], "WIFI": [], "BT": [], "VOL": []}
    cur = "BAT"
    for line in raw_output.splitlines():
        s = line.strip()
        if s.startswith("===") and s.endswith("==="):
            tag = s.strip("=").strip()
            if tag in sections:
                cur = tag
                continue
        sections[cur].append(s)

    level: int | None = None
    scale = 100
    status = "unknown"
    temp_c: float | None = None
    ac = usb = wireless = False

    for line in sections["BAT"]:
        if line.startswith("AC powered:"):
            ac = line.endswith("true")
        elif line.startswith("USB powered:"):
            usb = line.endswith("true")
        elif line.startswith("Wireless powered:"):
            wireless = line.endswith("true")
        elif line.startswith("level:"):
            try:
                level = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("scale:"):
            try:
                scale = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("status:"):
            try:
                status = _BATTERY_STATUS_MAP.get(int(line.split(":", 1)[1].strip()), "unknown")
            except ValueError:
                pass
        elif line.startswith("temperature:"):
            try:
                temp_c = round(int(line.split(":", 1)[1].strip()) / 10.0, 1)
            except ValueError:
                pass

    power_source = "ac" if ac else ("usb" if usb else ("wireless" if wireless else "none"))

    wifi_enabled: bool | None = None
    for line in sections["WIFI"]:
        low = line.lower()
        if "wi-fi is enabled" in low:
            wifi_enabled = True
            break
        if "wi-fi is disabled" in low:
            wifi_enabled = False
            break

    bt_enabled: bool | None = None
    for line in sections["BT"]:
        low = line.lower()
        if low.startswith("enabled:"):
            bt_enabled = low.endswith("true")
            break

    vol: int | None = None
    vol_max: int | None = None
    for line in sections["VOL"]:
        m = re.search(r"volume is (\d+) in range \[\d+\.\.(\d+)\]", line)
        if m:
            vol, vol_max = int(m.group(1)), int(m.group(2))
            break

    return SystemInfo(
        battery_level=level,
        battery_scale=scale,
        battery_status=status,
        power_source=power_source,
        temperature_c=temp_c,
        wifi_enabled=wifi_enabled,
        bluetooth_enabled=bt_enabled,
        media_volume=vol,
        media_volume_max=vol_max,
        elapsed_ms=round(elapsed_ms, 2),
    )


def query_system_info(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> SystemInfo:
    """Query battery, Wi-Fi, Bluetooth, and media volume in ONE fast read-only round-trip."""
    t0 = time.perf_counter()
    cmd = (
        "echo ===BAT===;"
        "dumpsys battery 2>/dev/null | grep -E 'AC powered|USB powered|Wireless powered|status:|level:|scale:|temperature:';"
        "echo ===WIFI===;"
        "dumpsys wifi 2>/dev/null | grep -m1 -E 'Wi-Fi is ';"
        "echo ===BT===;"
        "dumpsys bluetooth_manager 2>/dev/null | grep -m2 -E 'enabled:|state:';"
        "echo ===VOL===;"
        "cmd media_session volume --get --stream 3 2>/dev/null"
    )
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    return parse_system_info_output(res.stdout, elapsed_ms=(time.perf_counter() - t0) * 1000.0)


# ---------------------------------------------------------------------------
# SafeDeepLinkRegistry: Read-only / search allowlisted 1-hop Deep-Links
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeepLinkRoute:
    """Allowlisted non-sensitive Android deep-link template pinned to an exact target package."""

    app: str
    route: str
    package: str
    template: str
    required_params: tuple[str, ...]
    description: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "app": self.app,
            "route": self.route,
            "package": self.package,
            "required_params": list(self.required_params),
            "description": self.description,
        }


_DEEPLINK_APP_ALIASES: dict[str, str] = {
    "amap": "amap",
    "gaode": "amap",
    "高德": "amap",
    "高德地图": "amap",
    "bilibili": "bilibili",
    "b站": "bilibili",
    "哔哩哔哩": "bilibili",
    "taobao": "taobao",
    "淘宝": "taobao",
    "meituan": "meituan",
    "美团": "meituan",
    "douyin": "douyin",
    "抖音": "douyin",
}

SAFE_DEEPLINK_ROUTES: dict[tuple[str, str], DeepLinkRoute] = {
    ("amap", "search"): DeepLinkRoute(
        app="amap",
        route="search",
        package="com.autonavi.minimap",
        template="androidamap://poi?sourceApplication=tspi&keywords={query}&dev=0",
        required_params=("query",),
        description="Search POI/place in Amap (Gaode Maps)",
    ),
    ("amap", "route"): DeepLinkRoute(
        app="amap",
        route="route",
        package="com.autonavi.minimap",
        template="androidamap://route/plan/?sourceApplication=tspi&dname={destination}&dev=0&t=0",
        required_params=("destination",),
        description="Open route planning in Amap (Gaode Maps)",
    ),
    ("bilibili", "search"): DeepLinkRoute(
        app="bilibili",
        route="search",
        package="tv.danmaku.bili",
        template="bilibili://search?keyword={query}",
        required_params=("query",),
        description="Search videos in Bilibili",
    ),
    ("bilibili", "video"): DeepLinkRoute(
        app="bilibili",
        route="video",
        package="tv.danmaku.bili",
        template="bilibili://video/{bvid}",
        required_params=("bvid",),
        description="Open a Bilibili video by BV/AV id",
    ),
    ("taobao", "search"): DeepLinkRoute(
        app="taobao",
        route="search",
        package="com.taobao.taobao",
        template="taobao://s.taobao.com/search?q={query}",
        required_params=("query",),
        description="Search products in Taobao",
    ),
    ("meituan", "search"): DeepLinkRoute(
        app="meituan",
        route="search",
        package="com.sankuai.meituan",
        template="imeituan://www.meituan.com/search?q={query}",
        required_params=("query",),
        description="Search shops/food in Meituan",
    ),
    ("douyin", "search"): DeepLinkRoute(
        app="douyin",
        route="search",
        package="com.ss.android.ugc.aweme",
        template="snssdk1128://search/tabs?keyword={query}",
        required_params=("query",),
        description="Search videos/creators in Douyin",
    ),
}


def list_safe_deeplinks() -> list[dict[str, Any]]:
    """Return metadata for all allowlisted read-only/search deep-link templates."""
    return [r.as_dict() for r in SAFE_DEEPLINK_ROUTES.values()]


def build_safe_deeplink(
    app: str,
    route: str,
    params: Mapping[str, Any] | None = None,
) -> tuple[DeepLinkRoute, str]:
    """Resolve and strictly URL-encode an allowlisted safe deep-link URI.

    Every parameter is validated (non-empty string, no control chars, <=256 chars) and
    percent-encoded with `urllib.parse.quote(val, safe="")` to prevent URI/query injection.
    """
    if not isinstance(app, str) or not app.strip():
        raise ValueError("app must be a non-empty string")
    if not isinstance(route, str) or not route.strip():
        raise ValueError("route must be a non-empty string")
    canon_app = _DEEPLINK_APP_ALIASES.get(app.strip().lower(), app.strip().lower())
    canon_route = route.strip().lower()
    spec = SAFE_DEEPLINK_ROUTES.get((canon_app, canon_route))
    if spec is None:
        supported = ", ".join(f"{a}:{r}" for a, r in sorted(SAFE_DEEPLINK_ROUTES))
        raise ValueError(f"Unsupported or disallowed deep-link {app!r}:{route!r}. Supported: {supported}")

    raw_params = dict(params or {})
    encoded: dict[str, str] = {}
    for key in spec.required_params:
        val = raw_params.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Deep-link {spec.app}:{spec.route} requires non-empty string param {key!r}")
        clean = val.strip()
        if len(clean) > 256:
            raise ValueError(f"Deep-link param {key!r} exceeds 256 chars")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
            raise ValueError(f"Deep-link param {key!r} must not contain control characters")
        if key == "bvid" and not re.match(r"^[A-Za-z0-9_-]{3,32}$", clean):
            raise ValueError(f"Invalid Bilibili video id: {clean!r}")
        encoded[key] = quote(clean, safe="")
    uri = spec.template.format(**encoded)
    return spec, uri


def open_deeplink(
    transport: AdbTransport,
    serial: str,
    app: str,
    route: str,
    params: Mapping[str, Any] | None = None,
    *,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an allowlisted read-only/search deep-link pinned to `-p <exact_package>`."""
    spec, uri = build_safe_deeplink(app, route, params)
    t0 = time.perf_counter()
    cmd = (
        f"am start -W -a android.intent.action.VIEW "
        f"-p {shlex.quote(spec.package)} -d {shlex.quote(uri)}"
    )
    res = transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
    if _check_am_start_failed(res.ok, res.combined):
        raise AdbTransportError(
            f"Failed to open deep-link {spec.app}:{spec.route} ({spec.package}): {res.combined[:260]}",
            details={"app": spec.app, "route": spec.route, "package": spec.package, "uri": uri},
        )
    return {
        "ok": True,
        "action": "open_deeplink",
        "app": spec.app,
        "route": spec.route,
        "package": spec.package,
        "uri": uri,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


# ---------------------------------------------------------------------------
# Zero-Screenshot IME Sensor (`dumpsys input_method`)
# ---------------------------------------------------------------------------

_IME_ACTION_MAP: dict[int, str] = {
    0: "unspecified",
    1: "none",
    2: "go",
    3: "search",
    4: "send",
    5: "next",
    6: "done",
    7: "previous",
}
_IME_INT_RE = re.compile(r"\binputType=(0x[0-9a-fA-F]+|\d+)")
_IME_OPT_RE = re.compile(r"\bimeOptions=(0x[0-9a-fA-F]+|\d+)")
_IME_FOCUSED_RE = re.compile(r"mCurFocusedWindow=Window\{[0-9a-fA-F]+\s+u\d+\s+([^}\r\n]+)\}")
_IME_EDITOR_PKG_RE = re.compile(r"\bpackageName=([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\b")
_IME_FRAME_RE = re.compile(
    r"(?:mShownFrame|contentInsets|visibleInsets)=.*?(?:\[(\d+),(\d+)\]\[(\d+),(\d+)\]|Rect\(\s*(\d+),\s*(\d+)\s*-\s*(\d+),\s*(\d+)\s*\))"
)
_IME_SKREGION_BODY_RE = re.compile(r"touchableRegion=SkRegion\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
_IME_SKREGION_RECT_RE = re.compile(r"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)\s*\)")


def _is_password_input_type(input_type: int) -> bool:
    cls = input_type & 0x0000000F
    var = input_type & 0x00000FF0
    if cls == 0x1 and var in (0x80, 0x90, 0xE0):  # TEXT password / visible password / web password
        return True
    if cls == 0x2 and var == 0x10:  # NUMBER password
        return True
    return False


@dataclass(frozen=True)
class ImeState:
    """Zero-screenshot IME focus, password-field, Enter-key action, and keyboard geometry snapshot."""

    ime_visible: bool = False
    field_focused: bool = False
    focused_window: str = ""
    input_type: int | None = None
    is_password_input: bool = False
    ime_action: str = "unspecified"
    ime_height_px: int | None = None
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ime_visible": self.ime_visible,
            "field_focused": self.field_focused,
            "focused_window": self.focused_window,
            "is_password_input": self.is_password_input,
            "ime_action": self.ime_action,
            "elapsed_ms": self.elapsed_ms,
        }
        if self.input_type is not None:
            out["input_type"] = hex(self.input_type)
        if self.ime_height_px is not None:
            out["ime_height_px"] = self.ime_height_px
        return out


def parse_ime_state_output(raw_output: str, *, elapsed_ms: float = 0.0) -> ImeState:
    """Parse `dumpsys input_method` output into structured `ImeState` (Android 12-16 / ColorOS 16)."""
    ime_visible = False
    field_focused = False
    focused_window = ""
    editor_pkg = ""
    input_type: int | None = None
    ime_options: int | None = None
    ime_height: int | None = None
    skregion_height: int | None = None

    has_client_section = False
    in_client_section = False
    has_service_section = False
    in_service_section = False
    in_editor_info = False

    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("Input method client state"):
            # Discard stale history lines emitted earlier in `dumpsys input_method`
            has_client_section = True
            in_client_section = True
            in_service_section = False
            in_editor_info = False
            field_focused = False
            input_type = None
            ime_options = None
            editor_pkg = ""
            continue
        if s.startswith("Input method service state"):
            in_client_section = False
            has_service_section = True
            in_service_section = True
            in_editor_info = False
            skregion_height = None
            continue

        if in_service_section:
            if "mDecorViewVisible=true" in s and "mWindowVisible=true" in s:
                ime_visible = True
            elif "mDecorViewVisible=false" in s or "mWindowVisible=false" in s:
                ime_visible = False
        elif "mInputShown=true" in s or "isInputViewShown=true" in s:
            ime_visible = True

        fm = _IME_FOCUSED_RE.search(s)
        if fm:
            focused_window = fm.group(1).strip()

        if in_client_section and s.startswith("mCurrentEditorInfo"):
            if s.endswith("null"):
                in_editor_info = False
                continue
            in_editor_info = True
            if s.endswith(":"):
                continue

        # Parse served view & EditorInfo (prefer live client section; fallback to flat snippet if no header)
        if in_client_section or not has_client_section:
            if s.startswith("mServedView="):
                sv = s.split("mServedView=", 1)[1].strip()
                sv_low = sv.lower()
                # Ignore fallback connections, null views, and unfocused root DecorView on Android 16 Launcher
                if sv and not sv_low.startswith("null") and "decorview" not in sv_low:
                    field_focused = True
            if in_editor_info or not has_client_section:
                if input_type is None:
                    im = _IME_INT_RE.search(s)
                    if im:
                        try:
                            input_type = int(im.group(1), 0)
                            if input_type != 0:
                                field_focused = True
                        except ValueError:
                            pass
                if ime_options is None:
                    om = _IME_OPT_RE.search(s)
                    if om:
                        try:
                            ime_options = int(om.group(1), 0)
                        except ValueError:
                            pass
                if not editor_pkg and ("autofillId=" in s or "fieldId=" in s or in_editor_info):
                    pm = _IME_EDITOR_PKG_RE.search(s)
                    if pm:
                        editor_pkg = pm.group(1)

        if ime_height is None:
            fr = _IME_FRAME_RE.search(s)
            if fr:
                top_y = int(fr.group(2) if fr.group(2) is not None else fr.group(6))
                bot_y = int(fr.group(4) if fr.group(4) is not None else fr.group(8))
                if bot_y > top_y:
                    ime_height = bot_y - top_y
        if "touchableRegion=" in s:
            sb = _IME_SKREGION_BODY_RE.search(s)
            if sb:
                rects = _IME_SKREGION_RECT_RE.findall(sb.group(1))
                if rects:
                    min_t = min(int(r[1]) for r in rects)
                    max_b = max(int(r[3]) for r in rects)
                    if max_b > min_t:
                        skregion_height = max_b - min_t

    if ime_height is None and ime_visible and skregion_height is not None:
        ime_height = skregion_height
    if not ime_visible and has_service_section:
        ime_height = None
    if has_client_section and input_type == 0 and not ime_visible:
        field_focused = False

    if not focused_window and editor_pkg:
        focused_window = editor_pkg

    is_pwd = _is_password_input_type(input_type) if input_type is not None else False
    action_id = (ime_options & 0x000000FF) if ime_options is not None else 0
    ime_action = _IME_ACTION_MAP.get(action_id, "unspecified")

    return ImeState(
        ime_visible=ime_visible,
        field_focused=field_focused,
        focused_window=focused_window,
        input_type=input_type,
        is_password_input=is_pwd,
        ime_action=ime_action,
        ime_height_px=ime_height,
        elapsed_ms=round(elapsed_ms, 2),
    )


def query_ime_state(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> ImeState:
    """Query live IME visibility, focus, password inputType, and Enter action via `dumpsys input_method`."""
    t0 = time.perf_counter()
    # Android 16 emits historical events first and live visibility/client/service state at the tail;
    # keep the tail matching lines so live `mInputShown` & `Input method client state` are never truncated.
    cmd = (
        "dumpsys input_method 2>/dev/null | "
        "grep -E 'mInputShown=|isInputViewShown=|mDecorViewVisible=|mWindowVisible=|mCurFocusedWindow=|"
        "Input method client state|Input method service state|mServedView=|mCurrentEditorInfo|"
        "inputType=|imeOptions=|packageName=.*(autofillId|fieldId)|mShownFrame=|contentInsets=|visibleInsets=|touchableRegion=' | "
        "tail -n 120"
    )
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    return parse_ime_state_output(res.stdout, elapsed_ms=(time.perf_counter() - t0) * 1000.0)


# ---------------------------------------------------------------------------
# Android 16 AppFunctions Read-Only Discovery (`dumpsys app_function` / `cmd app_function`)
# ---------------------------------------------------------------------------

_APP_FUNC_ID_RE = re.compile(r"([A-Za-z0-9_.]+(?:\$[A-Za-z0-9_]+)*#[A-Za-z0-9_]+)")
_AF_DOC_PKG_RE = re.compile(r"AppFunctionDocument\(s\)\s+for\s+package:\s*([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)")
_AF_META_FOR_RE = re.compile(r"AppFunctionMetadata\s+for:\s*(\S+)")
_AF_STATIC_STR_RE = re.compile(r'"(schemaCategory|schemaName)"\s*:\s*\[\s*"([^"]+)"\s*\]')
_AF_STATIC_BOOL_RE = re.compile(r'"enabledByDefault"\s*:\s*\[\s*(true|false)\s*\]')


def parse_app_functions_output(
    raw_output: str,
    *,
    package: str | None = None,
    ok: bool = True,
    limit: int = 40,
    elapsed_ms: float = 0.0,
) -> dict[str, Any]:
    """Parse Android 16 `dumpsys app_function` (or `cmd app_function`) output cleanly."""
    low = raw_output.lower()
    if (not ok) or any(
        tok in low
        for tok in ("can't find service", "unknown service", "unknown command", "cmd: not found", "inaccessible or not found")
    ):
        return {
            "supported": False,
            "count": 0,
            "functions": [],
            "elapsed_ms": round(elapsed_ms, 2),
        }

    cap = max(1, min(200, int(limit)))
    funcs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    has_dumpsys_blocks = "AppFunctionMetadata for:" in raw_output or "AppFunctionDocument(s) for package:" in raw_output

    if has_dumpsys_blocks:
        cur_pkg = ""
        cur_entry: dict[str, Any] | None = None
        in_runtime = False
        for line in raw_output.splitlines():
            s = line.strip()
            if not s:
                continue
            dm = _AF_DOC_PKG_RE.search(s)
            if dm:
                cur_pkg = dm.group(1)
                cur_entry = None
                in_runtime = False
                continue
            mm = _AF_META_FOR_RE.search(s)
            if mm:
                fid = mm.group(1).strip()
                in_runtime = False
                key = (cur_pkg, fid)
                if key not in seen:
                    seen.add(key)
                    cur_entry = {"id": fid}
                    if cur_pkg:
                        cur_entry["package"] = cur_pkg
                    funcs.append(cur_entry)
                else:
                    cur_entry = None
                continue
            if s.startswith("Runtime Metadata"):
                in_runtime = True
                continue
            if s.startswith("Static Metadata"):
                in_runtime = False
                continue
            if cur_entry is not None and not in_runtime:
                sm = _AF_STATIC_STR_RE.search(s)
                if sm:
                    k_map = {"schemaCategory": "schema_category", "schemaName": "schema_name"}
                    cur_entry[k_map[sm.group(1)]] = sm.group(2)
                bm = _AF_STATIC_BOOL_RE.search(s)
                if bm:
                    cur_entry["enabled_by_default"] = bm.group(1) == "true"
    else:
        cur_pkg = ""
        for line in raw_output.splitlines():
            s = line.strip()
            if not s or "android$apps-db/" in s:
                continue
            pm = re.search(r"(?:package(?:Name)?[=:\s]+)([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)", s)
            if pm:
                cur_pkg = pm.group(1)
            for m in _APP_FUNC_ID_RE.finditer(s):
                fid = m.group(1)
                key = (cur_pkg, fid)
                if key not in seen:
                    seen.add(key)
                    entry: dict[str, Any] = {"id": fid}
                    if cur_pkg:
                        entry["package"] = cur_pkg
                    funcs.append(entry)

    if package is not None:
        pkg_clean = package.strip()
        funcs = [
            f
            for f in funcs
            if f.get("package") == pkg_clean
            or (not f.get("package") and str(f.get("id", "")).startswith(pkg_clean + "."))
        ]

    return {
        "supported": True,
        "count": len(funcs[:cap]),
        "total_matched": len(funcs),
        "truncated": len(funcs) > cap,
        "functions": funcs[:cap],
        "elapsed_ms": round(elapsed_ms, 2),
    }


def list_app_functions(
    transport: AdbTransport,
    serial: str,
    *,
    package: str | None = None,
    limit: int = 40,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Discover registered Android 16 `@AppFunction` entries via `dumpsys app_function` (with `cmd` fallback)."""
    t0 = time.perf_counter()
    pkg = validate_package_name(package) if package is not None else None

    # Android 16 (SDK 36) AOSP/ColorOS exposes registered AppFunctions via `dumpsys app_function`
    res_dump = transport.shell(serial, "dumpsys app_function", timeout_sec=8.0, cancel_token=cancel_token)
    dump_low = res_dump.combined.lower()
    if res_dump.ok and "appfunction" in dump_low and "can't find service" not in dump_low:
        return parse_app_functions_output(
            res_dump.combined,
            package=pkg,
            ok=True,
            limit=limit,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    parts = ["cmd", "app_function", "list-app-functions"]
    if pkg is not None:
        parts += ["--package", pkg]
    cmd = " ".join(shlex.quote(p) for p in parts)
    res = transport.shell(serial, cmd, timeout_sec=8.0, cancel_token=cancel_token)
    return parse_app_functions_output(
        res.combined,
        package=pkg,
        ok=res.ok,
        limit=limit,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )
