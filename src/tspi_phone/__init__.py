"""Public Python SDK exports for `tspi_phone`."""

from .config import (
    GuardConfig,
    PACKAGE_VERSION,
    PhoneConfig,
    ScreenshotConfig,
    UiBudgetConfig,
)
from .controller import ObservationResult, PhoneController
from .discovery import DeviceInfo, DeviceLock, PhoneCapabilities, list_devices, select_device
from .exceptions import (
    AdbTransportError,
    DeviceAmbiguousError,
    DeviceLockedError,
    DeviceNotFoundError,
    ElementNotFoundError,
    EmulatorBlockedError,
    GuardBlockedError,
    LockTimeoutError,
    PermissionMonitorError,
    PhoneError,
    TaskCancelledError,
)
from .fastpath import DEFAULT_APP_ALIASES, FastPathIntent, FastPathResult, FastPathRouter
from .guard import ActionGuard, GuardDecision, HumanConfirmCallback
from .input_engine import InputResult, resolve_keycode
from .screenshot import ScreenshotResult
from .state import ScreenState
from .tasks import CancellationToken, TaskController, TaskEvent
from .transport import AdbTransport, ShellResult
from .ui_tree import UiElement, UiSnapshot

__version__ = PACKAGE_VERSION

__all__ = [
    "PACKAGE_VERSION",
    "__version__",
    "PhoneConfig",
    "ScreenshotConfig",
    "UiBudgetConfig",
    "GuardConfig",
    "PhoneController",
    "ObservationResult",
    "AdbTransport",
    "ShellResult",
    "DeviceInfo",
    "DeviceLock",
    "PhoneCapabilities",
    "list_devices",
    "select_device",
    "ScreenState",
    "ScreenshotResult",
    "UiElement",
    "UiSnapshot",
    "InputResult",
    "resolve_keycode",
    "ActionGuard",
    "GuardDecision",
    "HumanConfirmCallback",
    "TaskController",
    "CancellationToken",
    "TaskEvent",
    "FastPathRouter",
    "FastPathIntent",
    "FastPathResult",
    "DEFAULT_APP_ALIASES",
    "PhoneError",
    "EmulatorBlockedError",
    "DeviceNotFoundError",
    "DeviceAmbiguousError",
    "DeviceLockedError",
    "AdbTransportError",
    "PermissionMonitorError",
    "GuardBlockedError",
    "TaskCancelledError",
    "ElementNotFoundError",
    "LockTimeoutError",
]
