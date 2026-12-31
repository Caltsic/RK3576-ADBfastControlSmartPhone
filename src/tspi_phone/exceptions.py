"""Structured exception hierarchy for `tspi_phone`."""

from __future__ import annotations

from typing import Any


class PhoneError(RuntimeError):
    """Base error for all smartphone control engine failures."""

    code: str = "phone_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "error": self.code,
            "message": str(self),
        }
        if self.details:
            out["details"] = self.details
        return out


class EmulatorBlockedError(PhoneError):
    """Raised when attempting to target a blocked local emulator / localhost:5555 endpoint."""

    code = "emulator_blocked"


class DeviceNotFoundError(PhoneError):
    """Raised when no authorized physical Android phone is available."""

    code = "device_not_found"


class DeviceAmbiguousError(PhoneError):
    """Raised when multiple physical devices are connected and no serial is specified."""

    code = "device_ambiguous"


class DeviceLockedError(PhoneError):
    """Raised when an operation requires an unlocked screen."""

    code = "device_locked"


class AdbTransportError(PhoneError):
    """Raised on ADB server protocol, timeout, or command failures."""

    code = "adb_transport_error"


class PermissionMonitorError(PhoneError):
    """Raised when OEM permission monitoring (e.g. ColorOS/MIUI) blocks INJECT_EVENTS."""

    code = "permission_monitor_blocked"


class GuardBlockedError(PhoneError):
    """Raised when ActionGuard blocks a payment or sensitive-screen action pending human confirmation."""

    code = "confirmation_required"

    def __init__(self, message: str, *, confirmation: dict[str, Any]) -> None:
        super().__init__(message, details=confirmation)
        self.confirmation = confirmation

    def to_response_dict(self) -> dict[str, Any]:
        """Structured flat payload used by CLI and MCP when human confirmation is required."""
        return {
            "ok": False,
            "error": self.code,
            "message": str(self),
            **self.confirmation,
        }


class TaskCancelledError(PhoneError):
    """Raised when an operation is preempted or cancelled via CancellationToken."""

    code = "task_cancelled"


class ElementNotFoundError(PhoneError):
    """Raised when a UI element locator or `#ref` cannot be resolved."""

    code = "element_not_found"


class StaleElementError(PhoneError):
    """Raised when a `#ref` targets an expired, invalidated, or mismatched `ui_epoch` snapshot."""

    code = "stale_element"


class LockTimeoutError(PhoneError):
    """Raised when the per-device cross-process lock cannot be acquired in time."""

    code = "lock_timeout"
