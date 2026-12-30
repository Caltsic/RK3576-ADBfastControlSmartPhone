"""System-level Android primitives: settings intents, URI/URL open, global search, statusbar, sysinfo."""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass
from typing import Any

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
    """Resolve a friendly setting name (English/Chinese) or explicit `android.settings.*` action."""
    raw = (name or "").strip()
    if not raw:
        raise ValueError("setting name must not be empty")
    low = raw.lower()
    if low in SETTING_ACTIONS:
        return SETTING_ACTIONS[low]
    if re.match(r"^android\.(?:settings|intent\.action)\.[A-Z0-9_]+$", raw):
        return raw
    raise ValueError(
        f"Unknown setting {name!r}. Supported: {', '.join(sorted(k for k in SETTING_ACTIONS if k.isascii()))}"
    )


def validate_url_uri(uri: str) -> str:
    """Validate an http(s) URL or Android deep-link URI before invoking `am start -a VIEW`."""
    clean = (uri or "").strip()
    if not clean:
        raise ValueError("url/uri must not be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise ValueError("url/uri must not contain control characters")
    if not _URI_SCHEME_RE.match(clean):
        raise ValueError(f"url/uri must start with a valid scheme (e.g. https://...): {uri!r}")
    return clean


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
    if not res.ok or "Error type" in res.combined or "Activity not started, unable to resolve Intent" in res.combined:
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
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Open an Android Settings screen directly via standard Settings Intent action."""
    intent_action = resolve_setting_action(setting)
    t0 = time.perf_counter()
    cmd_parts = ["am", "start", "-W", "-a", intent_action]
    if intent_action == "android.settings.APPLICATION_DETAILS_SETTINGS":
        pkg = (package or "").strip()
        if not pkg or not _SAFE_PACKAGE_RE.match(pkg):
            raise ValueError("open_setting('app_details') requires a valid Android package name")
        cmd_parts += ["-d", f"package:{pkg}"]
    cmd = " ".join(shlex.quote(p) for p in cmd_parts)
    res = transport.shell(serial, cmd, timeout_sec=12.0, cancel_token=cancel_token)
    if not res.ok or "Error type" in res.combined or "unable to resolve Intent" in res.combined:
        raise AdbTransportError(
            f"Failed to open setting {setting!r} ({intent_action}): {res.combined[:260]}",
            details={"setting": setting, "intent_action": intent_action},
        )
    return {
        "ok": True,
        "action": "open_setting",
        "setting": setting,
        "intent_action": intent_action,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def open_global_search(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> dict[str, Any]:
    """Launch Android system global search (`android.search.action.GLOBAL_SEARCH`)."""
    t0 = time.perf_counter()
    res = transport.shell(
        serial,
        "am start -W -a android.search.action.GLOBAL_SEARCH",
        timeout_sec=12.0,
        cancel_token=cancel_token,
    )
    if not res.ok or "Error type" in res.combined or "unable to resolve Intent" in res.combined:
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
    p = (panel or "").strip().lower()
    mapping = {
        "notifications": "expand-notifications",
        "expand": "expand-notifications",
        "settings": "expand-settings",
        "quick_settings": "expand-settings",
        "collapse": "collapse",
        "close": "collapse",
    }
    if p not in mapping:
        raise ValueError(f"statusbar panel must be notifications|settings|collapse, got {panel!r}")
    sub = mapping[p]
    res = transport.shell(serial, f"cmd statusbar {sub}", timeout_sec=6.0, cancel_token=cancel_token)
    if not res.ok:
        raise AdbTransportError(f"cmd statusbar {sub} failed: {res.combined[:200]}")
    return {
        "ok": True,
        "action": "statusbar",
        "panel": p,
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
