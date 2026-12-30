"""Physical Android phone discovery, capability probing, and cross-process device lock."""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import DEFAULT_LOCK_TIMEOUT_SEC, get_runtime_dir
from .exceptions import (
    DeviceAmbiguousError,
    DeviceNotFoundError,
    LockTimeoutError,
)
from .tasks import cancellable_sleep
from .transport import AdbTransport, CancelLike, ensure_allowed_serial, is_blocked_serial

try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]


@dataclass(frozen=True)
class DeviceInfo:
    """Single ADB transport record parsed from `host:devices-l`."""

    serial: str
    state: str
    usb: str = ""
    product: str = ""
    model: str = ""
    device: str = ""
    transport_id: str = ""
    is_blocked: bool = False

    @property
    def is_usb(self) -> bool:
        return bool(self.usb)

    @property
    def is_ready(self) -> bool:
        return self.state == "device" and not self.is_blocked

    def as_dict(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "state": self.state,
            "usb": self.usb,
            "product": self.product,
            "model": self.model,
            "device": self.device,
            "transport_id": self.transport_id,
            "is_usb": self.is_usb,
            "is_blocked": self.is_blocked,
        }


@dataclass(frozen=True)
class PhoneCapabilities:
    """Static and runtime capability snapshot for a connected physical phone."""

    serial: str
    model: str = ""
    market_name: str = ""
    sdk: int = 0
    release: str = ""
    abi: str = ""
    rom_version: str = ""
    permission_monitor_prop: str = ""
    width: int = 0
    height: int = 0
    density: int = 0
    default_ime: str = ""
    enabled_imes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_arm64(self) -> bool:
        return self.abi.lower() in ("arm64-v8a", "aarch64")

    @property
    def has_adb_keyboard(self) -> bool:
        return any("adbkeyboard" in ime.lower() or "adbime" in ime.lower() for ime in self.enabled_imes)

    @property
    def screencap_header_bytes(self) -> int:
        # Android 10+ (API 29+) screencap raw stream has a 16-byte header (w, h, fmt, dataspace).
        return 16 if (self.sdk == 0 or self.sdk >= 29) else 12

    def as_dict(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "model": self.model,
            "market_name": self.market_name,
            "sdk": self.sdk,
            "release": self.release,
            "abi": self.abi,
            "rom_version": self.rom_version,
            "permission_monitor_prop": self.permission_monitor_prop,
            "width": self.width,
            "height": self.height,
            "density": self.density,
            "default_ime": self.default_ime,
            "enabled_imes": list(self.enabled_imes),
            "has_adb_keyboard": self.has_adb_keyboard,
            "is_arm64": self.is_arm64,
        }


def parse_devices_l(raw_output: str) -> list[DeviceInfo]:
    """Parse `adb devices -l` / `host:devices-l` lines into DeviceInfo objects."""
    devices: list[DeviceInfo] = []
    for line in raw_output.splitlines():
        s = line.strip()
        if not s or s.startswith("List of devices") or s.startswith("*"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        kv: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                kv[k] = v
        devices.append(
            DeviceInfo(
                serial=serial,
                state=state,
                usb=kv.get("usb", ""),
                product=kv.get("product", ""),
                model=kv.get("model", ""),
                device=kv.get("device", ""),
                transport_id=kv.get("transport_id", ""),
                is_blocked=is_blocked_serial(serial),
            )
        )
    return devices


def list_devices(transport: AdbTransport, *, include_blocked: bool = False) -> list[DeviceInfo]:
    """List ADB devices from local server, filtering blocked emulator-* targets by default."""
    raw = transport.host_query("host:devices-l")
    devices = parse_devices_l(raw)
    if include_blocked:
        return devices
    return [d for d in devices if not d.is_blocked]


def select_device(transport: AdbTransport, preferred_serial: str | None = None) -> DeviceInfo:
    """Resolve and validate a single authorized physical Android phone."""
    if preferred_serial is not None:
        clean = ensure_allowed_serial(preferred_serial)
        devices = list_devices(transport, include_blocked=False)
        for dev in devices:
            if dev.serial == clean:
                if dev.state != "device":
                    raise DeviceNotFoundError(
                        f"Device {clean!r} is present but not ready (state={dev.state!r}). "
                        "Check USB authorization dialog on the phone.",
                        details={"serial": clean, "state": dev.state},
                    )
                return dev
        raise DeviceNotFoundError(
            f"Requested physical device {clean!r} was not found among attached devices.",
            details={"serial": clean, "attached": [d.as_dict() for d in devices]},
        )

    devices = list_devices(transport, include_blocked=False)
    ready = [d for d in devices if d.is_ready]
    if not ready:
        unauth = [d for d in devices if d.state == "unauthorized"]
        if unauth:
            raise DeviceNotFoundError(
                f"Phone {unauth[0].serial!r} is unauthorized. Accept the USB debugging prompt on the phone.",
                details={"devices": [d.as_dict() for d in devices]},
            )
        raise DeviceNotFoundError(
            "No authorized physical Android phone connected over ADB.",
            details={"devices": [d.as_dict() for d in devices]},
        )

    usb_ready = [d for d in ready if d.is_usb]
    candidates = usb_ready if usb_ready else ready
    if len(candidates) > 1:
        raise DeviceAmbiguousError(
            "Multiple physical Android phones are connected; specify `serial` or set TSPI_PHONE_SERIAL.",
            details={"serials": [d.serial for d in candidates]},
        )
    return candidates[0]


def parse_capabilities_output(serial: str, output: str) -> PhoneCapabilities:
    """Parse batched capability probe output into PhoneCapabilities."""
    kv: dict[str, str] = {}
    imes: list[str] = []
    width, height, density = 0, 0, 0
    in_imes = False

    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s == "===IMES===":
            in_imes = True
            continue
        if s == "===WM===":
            in_imes = False
            continue
        if in_imes:
            if "/" in s and not s.startswith("Error"):
                imes.append(s)
            continue
        if s.startswith("Physical size:") or s.startswith("Override size:"):
            m = re.search(r"(\d+)x(\d+)", s)
            if m:
                width, height = int(m.group(1)), int(m.group(2))
            continue
        if s.startswith("Physical density:") or s.startswith("Override density:"):
            m = re.search(r"(\d+)", s)
            if m:
                density = int(m.group(1))
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            kv[k.strip()] = v.strip()

    try:
        sdk = int(kv.get("sdk", "0") or "0")
    except ValueError:
        sdk = 0

    return PhoneCapabilities(
        serial=serial,
        model=kv.get("model", ""),
        market_name=kv.get("market", ""),
        sdk=sdk,
        release=kv.get("rel", ""),
        abi=kv.get("abi", ""),
        rom_version=kv.get("rom", ""),
        permission_monitor_prop=kv.get("perm_mon", ""),
        width=width,
        height=height,
        density=density,
        default_ime=kv.get("default_ime", ""),
        enabled_imes=tuple(imes),
    )


def probe_capabilities(
    transport: AdbTransport,
    serial: str,
    *,
    cancel_token: CancelLike | None = None,
) -> PhoneCapabilities:
    """Fetch device props, display dimensions, and IME list in a single ADB round-trip."""
    cmd = (
        "echo model=$(getprop ro.product.model);"
        "echo market=$(getprop ro.vendor.oplus.market.name);"
        "echo sdk=$(getprop ro.build.version.sdk);"
        "echo rel=$(getprop ro.build.version.release);"
        "echo abi=$(getprop ro.product.cpu.abi);"
        "echo rom=$(getprop ro.build.version.oplusrom);"
        "echo perm_mon=$(getprop persist.sys.permission.enable);"
        "echo default_ime=$(settings get secure default_input_method 2>/dev/null);"
        "echo ===WM===;"
        "wm size 2>/dev/null; wm density 2>/dev/null;"
        "echo ===IMES===;"
        "ime list -s 2>/dev/null"
    )
    res = transport.shell(serial, cmd, timeout_sec=10.0, cancel_token=cancel_token)
    return parse_capabilities_output(serial, res.stdout)


class DeviceLock:
    """Cross-process exclusive `flock` per physical phone serial."""

    def __init__(
        self,
        serial: str,
        *,
        runtime_dir: str | None = None,
        timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    ) -> None:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", serial)
        self.path: Path = get_runtime_dir(runtime_dir) / f"{safe}.lock"
        self.timeout_sec = timeout_sec
        self._fd: int | None = None

    @property
    def is_locked(self) -> bool:
        return self._fd is not None

    def acquire(self, cancel_token: CancelLike | None = None) -> None:
        if self._fd is not None:
            return
        if fcntl is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.monotonic() + max(0.0, self.timeout_sec)
        try:
            while True:
                if cancel_token is not None:
                    cancel_token.check()
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._fd = fd
                    return
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeoutError(
                            f"Phone lock {self.path} is busy after {self.timeout_sec:.1f}s",
                            details={"lock_path": str(self.path)},
                        )
                    cancellable_sleep(cancel_token, 0.025)
        except BaseException:
            os.close(fd)
            raise

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "DeviceLock":
        self.acquire()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()
