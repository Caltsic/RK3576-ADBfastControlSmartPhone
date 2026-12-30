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
from .system_ops import SETTING_ACTIONS, SystemInfo, resolve_setting_action
from .tasks import CancellationToken, TaskController, TaskEvent
from .transport import AdbTransport, ShellResult, ShellV2Stream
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
    "ShellV2Stream",
    "DeviceInfo",
    "DeviceLock",
    "PhoneCapabilities",
    "list_devices",
    "select_device",
    "ScreenState",
    "SystemInfo",
    "SETTING_ACTIONS",
    "resolve_setting_action",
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
