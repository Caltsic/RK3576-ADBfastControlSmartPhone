"""Configuration dataclasses and runtime directory helpers for `tspi_phone`."""

from __future__ import annotations

import math
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

PACKAGE_VERSION = "0.2.0"

DEFAULT_ADB_HOST = "127.0.0.1"
DEFAULT_ADB_PORT = 5037
DEFAULT_COMMAND_TIMEOUT_SEC = 15.0
DEFAULT_LOCK_TIMEOUT_SEC = 5.0

DEFAULT_SCREENSHOT_MAX_WIDTH = 540
DEFAULT_SCREENSHOT_JPEG_QUALITY = 75
DEFAULT_MAX_INLINE_BYTES = 98_304  # 96 KiB cap for low-context MCP image blocks

DEFAULT_UI_MAX_NODES = 60
DEFAULT_UI_MAX_CHARS = 4500
DEFAULT_UI_CACHE_TTL_SEC = 1.5
DEFAULT_FASTUI_DAEMON_IDLE_SEC = 8.0

DEFAULT_GUARD_CONFIRM_TTL_SEC = 60.0
DEFAULT_GUARD_UI_MAX_AGE_SEC = 3.0
DEFAULT_MCP_IDLE_TIMEOUT_SEC = 20.0
DEFAULT_FASTUI_DAEMON_ACTIVE_IDLE_SEC = 18.0
DEFAULT_FASTUI_DAEMON_POST_TASK_IDLE_SEC = 3.0


def get_runtime_dir(explicit: str | None = None) -> Path:
    """Return a private per-user runtime directory (safe against sticky-bit protected_regular)."""
    if explicit:
        p = Path(explicit)
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg and os.path.isdir(xdg) and os.access(xdg, os.W_OK):
            p = Path(xdg) / "tspi-phone"
        else:
            uid = os.getuid() if hasattr(os, "getuid") else 0
            p = Path(tempfile.gettempdir()) / f"tspi-phone-{uid}"
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def get_cache_dir(explicit: str | None = None) -> Path:
    """Return persistent user cache directory for compiled native helper binaries."""
    if explicit:
        p = Path(explicit)
    else:
        xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
        if xdg:
            p = Path(xdg) / "tspi-phone"
        else:
            p = Path.home() / ".cache" / "tspi-phone"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _is_valid_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_finite_number(val: object) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


@dataclass(frozen=True)
class ScreenshotConfig:
    """Screenshot acceleration and inline token-budget settings."""

    max_width: int = DEFAULT_SCREENSHOT_MAX_WIDTH
    image_format: Literal["jpeg", "png"] = "jpeg"
    jpeg_quality: int = DEFAULT_SCREENSHOT_JPEG_QUALITY
    max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES
    use_fastcap: bool = True
    prefer_raw_fallback: bool = True
    use_tspi_ctrl_shot: bool = True

    def validated(self) -> "ScreenshotConfig":
        if not _is_valid_int(self.max_width) or self.max_width < 0 or self.max_width > 4096:
            raise ValueError(f"max_width must be an int in 0..4096, got {self.max_width!r}")
        if self.image_format not in ("jpeg", "png"):
            raise ValueError(f"image_format must be 'jpeg' or 'png', got {self.image_format!r}")
        if not _is_valid_int(self.jpeg_quality) or not (10 <= self.jpeg_quality <= 95):
            raise ValueError(f"jpeg_quality must be an int in 10..95, got {self.jpeg_quality!r}")
        if not _is_valid_int(self.max_inline_bytes) or self.max_inline_bytes < 4096:
            raise ValueError(f"max_inline_bytes must be an int >= 4096, got {self.max_inline_bytes!r}")
        if not isinstance(self.use_fastcap, bool):
            raise ValueError(f"use_fastcap must be a bool, got {self.use_fastcap!r}")
        if not isinstance(self.prefer_raw_fallback, bool):
            raise ValueError(f"prefer_raw_fallback must be a bool, got {self.prefer_raw_fallback!r}")
        if not isinstance(self.use_tspi_ctrl_shot, bool):
            raise ValueError(f"use_tspi_ctrl_shot must be a bool, got {self.use_tspi_ctrl_shot!r}")
        return self


@dataclass(frozen=True)
class UiBudgetConfig:
    """Low-context UI hierarchy pruning and cache budget settings."""

    max_nodes: int = DEFAULT_UI_MAX_NODES
    max_chars: int = DEFAULT_UI_MAX_CHARS
    cache_ttl_sec: float = DEFAULT_UI_CACHE_TTL_SEC
    include_non_interactive_text: bool = True
    default_mode: Literal["auto", "full", "fast", "none"] = "auto"
    use_fastui: bool = True
    fastui_daemon: bool = True
    fastui_daemon_idle_sec: float = DEFAULT_FASTUI_DAEMON_IDLE_SEC
    multi_window: bool = True

    def validated(self) -> "UiBudgetConfig":
        if not _is_valid_int(self.max_nodes) or not (1 <= self.max_nodes <= 500):
            raise ValueError(f"max_nodes must be an int in 1..500, got {self.max_nodes!r}")
        if not _is_valid_int(self.max_chars) or not (256 <= self.max_chars <= 65536):
            raise ValueError(f"max_chars must be an int in 256..65536, got {self.max_chars!r}")
        if not _is_valid_finite_number(self.cache_ttl_sec) or self.cache_ttl_sec < 0.0:
            raise ValueError(f"cache_ttl_sec must be a finite number >= 0, got {self.cache_ttl_sec!r}")
        if self.default_mode not in ("auto", "full", "fast", "none"):
            raise ValueError(f"invalid default_mode: {self.default_mode!r}")
        if not isinstance(self.use_fastui, bool):
            raise ValueError(f"use_fastui must be a bool, got {self.use_fastui!r}")
        if not isinstance(self.fastui_daemon, bool):
            raise ValueError(f"fastui_daemon must be a bool, got {self.fastui_daemon!r}")
        if not isinstance(self.multi_window, bool):
            raise ValueError(f"multi_window must be a bool, got {self.multi_window!r}")
        if not _is_valid_finite_number(self.fastui_daemon_idle_sec) or not (0.5 <= self.fastui_daemon_idle_sec <= 60.0):
            raise ValueError(
                f"fastui_daemon_idle_sec must be a number in 0.5..60.0, got {self.fastui_daemon_idle_sec!r}"
            )
        return self


@dataclass(frozen=True)
class GuardConfig:
    """Payment and sensitive-screen confirmation guardrail settings."""

    enabled: bool = True
    confirm_ttl_sec: float = DEFAULT_GUARD_CONFIRM_TTL_SEC
    block_flag_secure: bool = True
    block_sensitive_packages: bool = True
    block_sensitive_keywords: bool = True
    refresh_ui_for_guard: bool = True
    guard_ui_max_age_sec: float = DEFAULT_GUARD_UI_MAX_AGE_SEC
    extra_blocked_packages: tuple[str, ...] = ()
    extra_sensitive_keywords: tuple[str, ...] = ()

    def validated(self) -> "GuardConfig":
        if (
            isinstance(self.confirm_ttl_sec, bool)
            or not isinstance(self.confirm_ttl_sec, (int, float))
            or not math.isfinite(self.confirm_ttl_sec)
            or self.confirm_ttl_sec <= 0.0
            or self.confirm_ttl_sec > 600.0
        ):
            raise ValueError(f"confirm_ttl_sec must be a finite number in (0, 600], got {self.confirm_ttl_sec!r}")
        if not isinstance(self.refresh_ui_for_guard, bool):
            raise ValueError(f"refresh_ui_for_guard must be a bool, got {self.refresh_ui_for_guard!r}")
        if (
            isinstance(self.guard_ui_max_age_sec, bool)
            or not isinstance(self.guard_ui_max_age_sec, (int, float))
            or not math.isfinite(self.guard_ui_max_age_sec)
            or not (0.0 <= self.guard_ui_max_age_sec <= 60.0)
        ):
            raise ValueError(f"guard_ui_max_age_sec must be in [0, 60], got {self.guard_ui_max_age_sec!r}")
        return self


@dataclass(frozen=True)
class PhoneConfig:
    """Top-level configuration for `PhoneController`."""

    serial: str | None = None
    adb_path: str | None = None
    adb_host: str = DEFAULT_ADB_HOST
    adb_port: int = DEFAULT_ADB_PORT
    command_timeout_sec: float = DEFAULT_COMMAND_TIMEOUT_SEC
    lock_timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC
    runtime_dir: str | None = None
    cache_dir: str | None = None
    screenshot: ScreenshotConfig = field(default_factory=ScreenshotConfig)
    ui: UiBudgetConfig = field(default_factory=UiBudgetConfig)
    guard: GuardConfig = field(default_factory=GuardConfig)

    def resolved_serial(self) -> str | None:
        raw = self.serial if self.serial is not None else os.environ.get("TSPI_PHONE_SERIAL")
        if raw is None:
            return None
        s = raw.strip()
        return s or None

    def validated(self) -> "PhoneConfig":
        if (
            isinstance(self.command_timeout_sec, bool)
            or not isinstance(self.command_timeout_sec, (int, float))
            or not math.isfinite(self.command_timeout_sec)
            or self.command_timeout_sec <= 0.0
        ):
            raise ValueError(f"command_timeout_sec must be a finite number > 0, got {self.command_timeout_sec!r}")
        if (
            isinstance(self.lock_timeout_sec, bool)
            or not isinstance(self.lock_timeout_sec, (int, float))
            or not math.isfinite(self.lock_timeout_sec)
            or self.lock_timeout_sec < 0.0
        ):
            raise ValueError(f"lock_timeout_sec must be a finite number >= 0, got {self.lock_timeout_sec!r}")
        if not _is_valid_int(self.adb_port) or not (1 <= self.adb_port <= 65535):
            raise ValueError(f"adb_port must be an int in 1..65535, got {self.adb_port!r}")
        self.screenshot.validated()
        self.ui.validated()
        self.guard.validated()
        return self
