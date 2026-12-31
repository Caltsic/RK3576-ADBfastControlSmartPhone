"""Public Python SDK exports for `tspi_phone`."""

from .config import (
    GuardConfig,
    PACKAGE_VERSION,
    PhoneConfig,
    ScreenshotConfig,
    UiBudgetConfig,
)
from .controller import ObservationResult, PhoneController
from .daemon import PhoneDaemon, PhoneDaemonClient, resolve_socket_path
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
    StaleElementError,
    TaskCancelledError,
)
from .fastpath import DEFAULT_APP_ALIASES, FastPathIntent, FastPathResult, FastPathRouter
from .guard import ActionGuard, GuardDecision, HumanConfirmCallback
from .input_engine import InputResult, resolve_keycode
from .screenshot import ScreenshotResult
from .state import ScreenState
from .system_ops import (
    SAFE_DEEPLINK_ROUTES,
    SETTING_ACTIONS,
    DeepLinkRoute,
    ImeState,
    SystemInfo,
    build_safe_deeplink,
    list_safe_deeplinks,
    resolve_setting_action,
)
from .tasks import CancellationToken, TaskController, TaskEvent
from .transport import AdbTransport, ShellResult, ShellV2Stream
from .ui_tree import (
    COMMIT_UI_KEYWORDS,
    CRITICAL_MODAL_KEYWORDS,
    GENERIC_CONFIRM_KEYWORDS,
    PASSIVE_PAYMENT_KEYWORDS,
    UiElement,
    UiSnapshot,
    compute_ui_diff,
    compute_ui_hash,
)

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
    "PhoneDaemon",
    "PhoneDaemonClient",
    "resolve_socket_path",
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
    "ImeState",
    "DeepLinkRoute",
    "SAFE_DEEPLINK_ROUTES",
    "list_safe_deeplinks",
    "build_safe_deeplink",
    "SETTING_ACTIONS",
    "resolve_setting_action",
    "ScreenshotResult",
    "UiElement",
    "UiSnapshot",
    "compute_ui_diff",
    "compute_ui_hash",
    "CRITICAL_MODAL_KEYWORDS",
    "COMMIT_UI_KEYWORDS",
    "PASSIVE_PAYMENT_KEYWORDS",
    "GENERIC_CONFIRM_KEYWORDS",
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
    "StaleElementError",
    "LockTimeoutError",
]
