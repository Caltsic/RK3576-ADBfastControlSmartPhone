"""Payment & sensitive-screen mandatory human confirmation guardrail (`ActionGuard`)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from .config import GuardConfig
from .exceptions import GuardBlockedError
from .state import ScreenState
from .ui_tree import UiElement, UiSnapshot

# Packages where ANY mutating action requires human confirmation
SENSITIVE_PACKAGES: frozenset[str] = frozenset(
    {
        "com.unionpay",
        "com.finshell.wallet",
        "com.heytap.wallet",
        "com.huawei.wallet",
        "com.mipay.wallet",
        "com.google.android.apps.walletnfcrel",
        "com.paypal.android.p2pmobile",
        "com.icbc",
        "com.ccb",
        "com.chinamworld.main",
        "com.chinamworld.bocmbci",
        "com.cmbchina",
        "pb.cmbchina",
        "com.bankcomm",
        "com.abchina",
        "com.boc",
        "com.psbc",
        "com.spdb",
        "com.pingan.paces.ccms",
        "com.cib",
        "com.citiccard",
        "com.cebbank",
        "com.hxb",
        "cn.com.cmbc",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.oplus.securitypermission",
    }
)

# Activity / window substrings that ALWAYS trigger confirmation (e.g. WeChat Pay, Alipay Cashier, Biometrics)
SENSITIVE_ACTIVITY_TOKENS: tuple[str, ...] = (
    "wallet",
    "cashier",
    "remittance",
    "luckymoney",
    "alipay.android.msp",
    "flybird",
    "payui",
    "payactivity",
    "payment",
    "transfer",
    "checkout",
    "confirmlockpassword",
    "confirmlockpattern",
    "confirmlockpin",
    "biometricprompt",
    "masterclear",
    "factoryreset",
    "deviceadminadd",
    "grantpermissionsactivity",
    "uninstalleractivity",
    "installinstalling",
    "privacy.password",
    "applock",
)

# Sensitive visible UI button/dialog keywords (Chinese + English)
SENSITIVE_UI_KEYWORDS: tuple[str, ...] = (
    "确认支付",
    "立即支付",
    "确认付款",
    "立即付款",
    "去支付",
    "免密支付",
    "刷脸支付",
    "指纹支付",
    "微信支付",
    "支付宝支付",
    "确认转账",
    "立即转账",
    "输入支付密码",
    "支付密码",
    "验证支付密码",
    "恢复出厂",
    "清除所有数据",
    "格式化",
    "确认卸载",
    "激活设备管理器",
    "永久删除",
    "注销账号",
    "confirm payment",
    "pay now",
    "complete purchase",
    "transfer money",
    "enter payment password",
    "factory reset",
    "erase all data",
    "delete account",
)

# Safe escape keys that MUST always remain unblocked so an agent/user can exit a sensitive screen
SAFE_ESCAPE_KEYS: frozenset[str] = frozenset(
    {
        "back",
        "keycode_back",
        "home",
        "keycode_home",
        "sleep",
        "keycode_sleep",
        "recents",
        "keycode_app_switch",
        "volume_up",
        "keycode_volume_up",
        "volume_down",
        "keycode_volume_down",
        "mute",
        "keycode_volume_mute",
    }
)


# Payment / cashier universal-link hosts that require confirmation even over http(s)
SENSITIVE_PAYMENT_HOST_SUFFIXES: tuple[str, ...] = (
    "qr.alipay.com",
    "d.alipay.com",
    "render.alipay.com",
    "mclient.alipay.com",
    "cashier.alipay.com",
    "wx.tenpay.com",
    "payapp.weixin.qq.com",
    "pay.weixin.qq.com",
    "cashier.95516.com",
    "pay.95516.com",
    "paypal.me",
    "paypal.com",
)

# Safe-allowlist for `open_setting`: all other settings actions require human confirmation by default
SAFE_SETTING_ACTIONS: frozenset[str] = frozenset(
    {
        "android.settings.SETTINGS",
        "android.settings.WIFI_SETTINGS",
        "android.settings.BLUETOOTH_SETTINGS",
        "android.settings.SOUND_SETTINGS",
        "android.settings.DISPLAY_SETTINGS",
        "android.intent.action.POWER_USAGE_SUMMARY",
        "android.settings.BATTERY_SAVER_SETTINGS",
        "android.settings.INTERNAL_STORAGE_SETTINGS",
        "android.settings.APPLICATION_SETTINGS",
        "android.settings.LOCATION_SOURCE_SETTINGS",
    }
)


_UNICODE_DOT_TABLE = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_DNS_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")


def _normalize_http_url_host(url: str) -> tuple[str | None, str | None]:
    """Strictly extract and normalize an http(s) hostname; return `(host, rejection_reason)`.

    Fails closed on malformed URLs/ports (`ValueError`), opaque/empty-authority URLs
    (`https:host`, `https:///host`), backslash or NFKC/percent-encoded authority differentials
    (`\\`, `%5c`, `%2f`, `%40`, `%3f`, `%23`, fullwidth `＼`/`：`/`／`/`＠`/`？`/`＃`),
    residual `%`, and any post-IDNA host failing strict DNS label syntax.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None, "invalid URL syntax"

    scheme = parsed.scheme.lower()
    if not url.lower().startswith(f"{scheme}://"):
        return None, f"opaque/missing-authority {scheme} URL"
    if not parsed.netloc or not parsed.hostname:
        return None, f"missing host in {scheme} URL"

    try:
        _ = parsed.port
    except ValueError:
        return None, "invalid URL port"

    pre_query = url.split("?", 1)[0].split("#", 1)[0]
    if "\\" in parsed.netloc or "\\" in pre_query:
        return None, "backslash in URL authority/path"

    decoded_netloc = unquote(parsed.netloc)
    nfkc_netloc = unicodedata.normalize("NFKC", decoded_netloc)
    for cand in (decoded_netloc, nfkc_netloc):
        if any(ch in cand for ch in ("\\", "/", "?", "#")) or any(
            ord(ch) <= 32 or ord(ch) == 127 for ch in cand
        ):
            return None, "ambiguous/encoded delimiter in URL authority"
    if nfkc_netloc.count("@") != parsed.netloc.count("@"):
        return None, "encoded/NFKC userinfo delimiter in URL authority"

    decoded_host = unquote(parsed.hostname).strip()
    nfkc_host = unicodedata.normalize("NFKC", decoded_host)
    for cand in (decoded_host, nfkc_host):
        if not cand or any(ch in cand for ch in ("\\", "/", "@", "?", "#")) or any(
            ord(ch) <= 32 or ord(ch) == 127 for ch in cand
        ):
            return None, "ambiguous/encoded character in URL host"

    # Allow valid ASCII IPv4/IPv6 literals cleanly (IPv6 contains ':')
    if decoded_host.isascii() and decoded_host == nfkc_host:
        try:
            ip = ipaddress.ip_address(decoded_host)
            return str(ip).lower(), None
        except ValueError:
            pass

    if "%" in decoded_host or "%" in nfkc_host:
        return None, "residual percent encoding in URL host"
    if ":" in decoded_host or ":" in nfkc_host:
        return None, "unexpected colon in non-IP URL host"

    ascii_dots = decoded_host.translate(_UNICODE_DOT_TABLE).rstrip(".")
    if not ascii_dots:
        return None, "empty normalized URL host"
    try:
        norm = ascii_dots.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError:
        return None, "invalid IDNA/Unicode URL host"
    if not norm or len(norm) > 253 or not all(_DNS_LABEL_RE.match(lbl) for lbl in norm.split(".")):
        return None, "invalid normalized DNS hostname"
    return norm, None


@dataclass(frozen=True)
class GuardDecision:
    """Outcome of an `ActionGuard.evaluate()` check."""

    allowed: bool
    risk_level: str
    reasons: tuple[str, ...]
    action_summary: str
    screen_context: dict[str, Any]
    confirm_token: str | None = None
    expires_in_sec: float | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "blocked": not self.allowed,
            "risk_level": self.risk_level,
            "reasons": list(self.reasons),
            "action_summary": self.action_summary,
            "screen_context": self.screen_context,
        }
        if self.confirm_token is not None:
            out["confirm_token"] = self.confirm_token
            out["expires_in_sec"] = self.expires_in_sec
        return out


HumanConfirmCallback = Callable[[GuardDecision], bool]


class ActionGuard:
    """Defense-in-depth safety guardrail requiring explicit human confirmation on sensitive screens."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        *,
        confirm_callback: HumanConfirmCallback | None = None,
    ) -> None:
        self.config = (config or GuardConfig()).validated()
        self._confirm_callback = confirm_callback
        self._lock = threading.Lock()
        # token -> (action_fingerprint, expires_monotonic)
        self._pending_tokens: dict[str, tuple[str, float]] = {}

    def set_confirm_callback(self, callback: HumanConfirmCallback | None) -> None:
        """Attach or detach an interactive Stage-2 voice/UI human confirmation callback."""
        with self._lock:
            self._confirm_callback = callback

    def _prune_expired_locked(self, now: float) -> None:
        expired = [tok for tok, (_, exp) in self._pending_tokens.items() if exp <= now]
        for tok in expired:
            del self._pending_tokens[tok]
        if len(self._pending_tokens) > 64:
            oldest = sorted(self._pending_tokens.items(), key=lambda kv: kv[1][1])
            for tok, _ in oldest[: len(self._pending_tokens) - 64]:
                del self._pending_tokens[tok]

    @staticmethod
    def _fingerprint(action_kind: str, action_target: str, state: ScreenState) -> str:
        raw = f"{action_kind}|{action_target}|{state.package}|{state.activity}|{state.focused_window}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _issue_token(self, fingerprint: str) -> tuple[str, float]:
        now = time.monotonic()
        ttl = float(self.config.confirm_ttl_sec)
        token = f"confirm_{secrets.token_urlsafe(12)}"
        with self._lock:
            self._prune_expired_locked(now)
            self._pending_tokens[token] = (fingerprint, now + ttl)
        return token, ttl

    def _consume_token(self, token: str, fingerprint: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            entry = self._pending_tokens.get(token)
            if entry is None:
                return False
            expected_fp, expires_at = entry
            if expires_at <= now or expected_fp != fingerprint:
                return False
            # Single-use: consume immediately so token cannot be replayed
            del self._pending_tokens[token]
            return True

    def assess_risk(
        self,
        *,
        action_kind: str,
        action_target: str,
        state: ScreenState,
        target_element: UiElement | None = None,
        ui_snapshot: UiSnapshot | None = None,
    ) -> tuple[str, list[str]]:
        """Inspect screen state, window flags, and UI text for payment/sensitive risks."""
        if not self.config.enabled:
            return "none", []

        # Safe escape keys are never blocked
        if action_kind == "key" and action_target.strip().lower() in SAFE_ESCAPE_KEYS:
            return "none", []

        reasons: list[str] = []
        risk = "none"

        def _escalate(level: str, reason: str) -> None:
            nonlocal risk
            reasons.append(reason)
            if level == "critical" or risk == "none":
                risk = level

        # 1. Window FLAG_SECURE (payments, banking, passwords, OTP screens)
        if self.config.block_flag_secure and state.flag_secure:
            _escalate("critical", f"focused window has FLAG_SECURE ({state.focused_window or state.package})")

        # 2. Sensitive packages & activity names
        if self.config.block_sensitive_packages:
            pkg_low = (state.package or "").lower()
            act_low = f"{state.activity} {state.focused_window}".lower()
            blocked_pkgs = {p.lower() for p in SENSITIVE_PACKAGES} | {
                p.lower() for p in self.config.extra_blocked_packages
            }
            if pkg_low in blocked_pkgs:
                _escalate("critical", f"sensitive package in foreground: {state.package}")
            for tok in SENSITIVE_ACTIVITY_TOKENS:
                if tok in act_low:
                    _escalate("critical", f"sensitive activity/window detected ({tok}): {state.activity or state.focused_window}")
                    break

            # Special handling for launch_app / stop_app / open_url / open_setting (safe-by-default)
            target_clean = (action_target or "").strip()
            target_low = target_clean.lower()
            if action_kind in ("launch_app", "stop_app"):
                target_pkg = target_low.split("/", 1)[0]
                if (
                    target_pkg in blocked_pkgs
                    or any(tok in target_pkg for tok in ("wallet", "alipay", "unionpay", "bank"))
                ):
                    _escalate("high", f"{action_kind} targets sensitive app: {target_clean}")
                else:
                    for tok in SENSITIVE_ACTIVITY_TOKENS:
                        if tok in target_low:
                            _escalate("critical", f"{action_kind} targets sensitive component ({tok}): {target_clean}")
                            break
            elif action_kind == "open_url":
                try:
                    parsed = urlsplit(target_clean)
                except ValueError:
                    _escalate("critical", f"open_url has invalid URL syntax: {target_clean}")
                else:
                    scheme = parsed.scheme.lower()
                    if scheme not in ("http", "https"):
                        _escalate("critical", f"open_url targets non-http(s) URI scheme ({scheme or 'unknown'}): {target_clean}")
                    else:
                        host, reject_reason = _normalize_http_url_host(target_clean)
                        if reject_reason is not None or not host:
                            _escalate(
                                "critical",
                                f"open_url has malformed/ambiguous authority ({reject_reason or 'empty host'}): {target_clean}",
                            )
                        elif any(host == suf or host.endswith("." + suf) for suf in SENSITIVE_PAYMENT_HOST_SUFFIXES):
                            _escalate("critical", f"open_url targets payment/cashier host ({host}): {target_clean}")
            elif action_kind == "open_setting":
                base_action = target_clean.split(":", 1)[0]
                if base_action not in SAFE_SETTING_ACTIONS:
                    _escalate("high", f"open_setting targets sensitive/unlisted setting: {target_clean}")

        # 3. Password fields & sensitive UI keywords
        if self.config.block_sensitive_keywords:
            keywords = tuple(k.lower() for k in (SENSITIVE_UI_KEYWORDS + self.config.extra_sensitive_keywords))

            if target_element is not None:
                if target_element.password:
                    _escalate("critical", "target UI element is a password input field")
                target_text = f"{target_element.text} {target_element.desc}".replace(" · ", " ").lower()
                for kw in keywords:
                    if kw in target_text:
                        _escalate("critical", f"target element matches sensitive keyword {kw!r}")
                        break

            if ui_snapshot is not None:
                if ui_snapshot.has_password_field():
                    _escalate("high", "password input field visible on screen")
                all_text = " ".join(ui_snapshot.visible_texts()).replace(" · ", " ").lower()
                for kw in keywords:
                    if kw in all_text:
                        _escalate("critical", f"sensitive screen text detected: {kw!r}")
                        break

        return risk, reasons

    def check_or_raise(
        self,
        *,
        action_kind: str,
        action_target: str,
        state: ScreenState,
        target_element: UiElement | None = None,
        ui_snapshot: UiSnapshot | None = None,
        confirm_token: str | None = None,
    ) -> GuardDecision:
        """Evaluate guard policy; raise `GuardBlockedError` with single-use `confirm_token` if blocked."""
        risk, reasons = self.assess_risk(
            action_kind=action_kind,
            action_target=action_target,
            state=state,
            target_element=target_element,
            ui_snapshot=ui_snapshot,
        )
        screen_ctx = {
            "package": state.package,
            "activity": state.activity,
            "focused_window": state.focused_window,
            "flag_secure": state.flag_secure,
            "locked": state.locked,
        }
        summary = f"{action_kind}({action_target})"

        if risk == "none":
            return GuardDecision(
                allowed=True,
                risk_level="none",
                reasons=(),
                action_summary=summary,
                screen_context=screen_ctx,
            )

        fp = self._fingerprint(action_kind, action_target, state)

        # Check explicit single-use confirmation token first
        if confirm_token and self._consume_token(confirm_token, fp):
            return GuardDecision(
                allowed=True,
                risk_level=risk,
                reasons=tuple(reasons),
                action_summary=summary,
                screen_context=screen_ctx,
            )

        # Check optional synchronous human confirmation callback (Stage-2 voice/UI hook)
        cb = self._confirm_callback
        if cb is not None:
            pending = GuardDecision(
                allowed=False,
                risk_level=risk,
                reasons=tuple(reasons),
                action_summary=summary,
                screen_context=screen_ctx,
            )
            if cb(pending):
                return GuardDecision(
                    allowed=True,
                    risk_level=risk,
                    reasons=tuple(reasons),
                    action_summary=summary,
                    screen_context=screen_ctx,
                )

        token, ttl = self._issue_token(fp)
        decision = GuardDecision(
            allowed=False,
            risk_level=risk,
            reasons=tuple(reasons),
            action_summary=summary,
            screen_context=screen_ctx,
            confirm_token=token,
            expires_in_sec=ttl,
        )
        raise GuardBlockedError(
            f"Human confirmation required before `{summary}` ({'; '.join(reasons)}). "
            f"Confirm with the user and retry with confirm_token={token!r} within {int(ttl)}s.",
            confirmation=decision.as_dict(),
        )
