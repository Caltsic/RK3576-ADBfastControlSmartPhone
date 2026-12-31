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
from .ui_tree import (
    COMMIT_UI_KEYWORDS,
    CRITICAL_MODAL_KEYWORDS,
    GENERIC_CONFIRM_KEYWORDS,
    PASSIVE_PAYMENT_KEYWORDS,
    SENSITIVE_UI_KEYWORDS,
    UiElement,
    UiSnapshot,
)

# Packages where ANY mutating action requires human confirmation (Tier-A full-screen lock)
SENSITIVE_PACKAGES: frozenset[str] = frozenset(
    {
        "com.eg.android.AlipayGphone",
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
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.oplus.permissioncontroller",
        "com.oplus.securitypermission",
        "com.miui.securitycenter",
        "com.lbe.security.miui",
        "com.huawei.systemmanager",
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

# Sensitive UI keyword tiers are sourced from `ui_tree` so pre-prune scans and ActionGuard stay in sync.
_GENERIC_CONFIRM_EXACT: frozenset[str] = frozenset(k.lower() for k in GENERIC_CONFIRM_KEYWORDS)
# Canonical submit/activation keys (shared with `run_plan` Law 4; includes numeric Android keycodes)
SUBMIT_KEYS: frozenset[str] = frozenset(
    {
        "enter",
        "return",
        "keycode_enter",
        "66",
        "center",
        "keycode_dpad_center",
        "23",
        "keycode_numpad_enter",
        "160",
        "space",
        "keycode_space",
        "62",
        "keycode_button_a",
        "96",
    }
)
# Token-delimited resource-id tokens checked on target widgets (prevents e.g. 'display' matching 'pay')
RES_ID_HARD_SENSITIVE_TOKENS: frozenset[str] = frozenset(
    {"pay", "payment", "checkout", "cashier", "transfer", "password", "passwd", "pwd", "uninstall", "reset"}
)
RES_ID_COMMIT_SENSITIVE_TOKENS: frozenset[str] = RES_ID_HARD_SENSITIVE_TOKENS | frozenset(
    {"confirm", "submit", "buy", "purchase", "delete", "grant", "allow", "send"}
)
_RES_ID_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+|[0-9]+")


def matches_sensitive_res_id(res_id: str, *, include_commit_tokens: bool = True) -> str | None:
    """Match sensitive tokens along camelCase/punctuation boundaries inside an Android `resource-id`."""
    if not res_id:
        return None
    token_set = RES_ID_COMMIT_SENSITIVE_TOKENS if include_commit_tokens else RES_ID_HARD_SENSITIVE_TOKENS
    for raw_tok in _RES_ID_TOKEN_RE.findall(res_id):
        tok = raw_tok.lower()
        if tok in token_set:
            return tok
    return None


def _is_opaque_target(el: UiElement | None) -> bool:
    """True if target is missing, unlabeled, or a scrollable container (fail-closed on Tier-B commit screens)."""
    if el is None:
        return True
    if el.scrollable:
        return True
    return not (el.text.strip() or el.desc.strip())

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

    def has_pending_tokens(self) -> bool:
        """Return True if any non-expired confirmation tokens are awaiting human approval."""
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            return bool(self._pending_tokens)

    @staticmethod
    def _matches_generic_confirm(label: str) -> str | None:
        cleaned = " ".join(label.replace(" · ", " ").strip().lower().split())
        if not cleaned:
            return None
        if cleaned in _GENERIC_CONFIRM_EXACT:
            return cleaned
        # Match standalone ASCII tokens (e.g. "ok", "confirm") or short Chinese confirm labels (<=6 chars)
        tokens = re.findall(r"[a-z]+|[\u4e00-\u9fff]+", cleaned)
        for tok in tokens:
            if tok in _GENERIC_CONFIRM_EXACT:
                return tok
        return None

    def assess_risk(
        self,
        *,
        action_kind: str,
        action_target: str,
        state: ScreenState,
        target_element: UiElement | None = None,
        ui_snapshot: UiSnapshot | None = None,
        submit: bool = False,
        swipe_span_px: float | None = None,
    ) -> tuple[str, list[str]]:
        """Inspect screen state, window flags, and pre-prune UI tiers for payment/sensitive risks.

        Enforces Two-Tier Action-Scoped policy (V2 + C1 + H2):
        - Tier-A (full-screen hard lock): FLAG_SECURE, sensitive packages/activities, password fields,
          or CRITICAL_MODAL_KEYWORDS anywhere on screen (pre-prune or visible) block ALL non-escape mutations.
        - Tier-B (action-scoped + fail-closed commit gate):
          * Targeting COMMIT_UI_KEYWORDS, PASSIVE_PAYMENT_KEYWORDS, extra_sensitive_keywords, or sensitive res_id blocks.
          * When screen carries commit keywords (pre-prune or visible): opaque/unlabeled/scrollable targets,
            generic confirm buttons ("确定"/"确认"/etc.), coordinate swipes that are short (<80px) or start on
            opaque/sensitive/confirm widgets, `input_text` with `submit=True` or tapping an opaque/confirm target,
            any `SUBMIT_KEYS` (including numeric keycodes 66/23/160/62/96), and `key_combo` all block fail-closed —
            while semantic direction scrolls (`dir:up|down|left|right`), resolved non-sensitive taps, and focused
            non-submit order-note typing remain unblocked.
        """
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

        # 1. Window FLAG_SECURE (payments, banking, passwords, OTP screens) — Tier-A
        if self.config.block_flag_secure and state.flag_secure:
            _escalate("critical", f"focused window has FLAG_SECURE ({state.focused_window or state.package})")

        # 2. Sensitive packages & activity names — Tier-A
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

            # Special handling for launch_app / stop_app / open_url / open_setting / open_deeplink (safe-by-default)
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
            elif action_kind == "open_deeplink":
                # action_target format: "<package>|<uri>"
                dl_pkg, _, dl_uri = target_clean.partition("|")
                dl_pkg_low = dl_pkg.strip().lower()
                dl_uri_low = dl_uri.strip().lower()
                if (
                    not dl_pkg_low
                    or dl_pkg_low in blocked_pkgs
                    or any(tok in dl_pkg_low for tok in ("wallet", "alipay", "unionpay", "bank"))
                ):
                    _escalate("critical", f"open_deeplink targets sensitive package: {dl_pkg}")
                for tok in SENSITIVE_ACTIVITY_TOKENS:
                    if tok in dl_uri_low:
                        _escalate("critical", f"open_deeplink targets sensitive URI token ({tok}): {dl_uri}")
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

        # 3. Password fields & Two-Tier UI keywords (Pre-Prune + Action-Scoped, V2/C1/H2)
        if self.config.block_sensitive_keywords:
            extra_kws = tuple(k.lower() for k in self.config.extra_sensitive_keywords)
            crit_kws = tuple(k.lower() for k in CRITICAL_MODAL_KEYWORDS)
            commit_kws = tuple(k.lower() for k in COMMIT_UI_KEYWORDS) + extra_kws
            all_target_kws = crit_kws + commit_kws + tuple(k.lower() for k in PASSIVE_PAYMENT_KEYWORDS)

            if target_element is not None:
                if target_element.password:
                    _escalate("critical", "target UI element is a password input field")
                target_text = f"{target_element.text} {target_element.desc}".replace(" · ", " ").lower()
                target_compact = target_text.replace(" ", "")
                for kw in all_target_kws:
                    if kw in target_text or (not kw.isascii() and kw in target_compact):
                        _escalate("critical", f"target element matches sensitive keyword {kw!r}")
                        break
                hard_rid = matches_sensitive_res_id(target_element.res_id, include_commit_tokens=False)
                if hard_rid is not None:
                    _escalate("critical", f"target element resource-id matches sensitive token {hard_rid!r}")

            if ui_snapshot is not None:
                # Tier-A: Password field anywhere (pre-prune or visible) -> full-screen lock
                if ui_snapshot.has_password_field():
                    _escalate("high", "password input field visible on screen")

                # Join distinct nodes with '\n' so intra-node spacing is normalized WITHOUT cross-node merging (H2)
                vis_items = [t.replace(" · ", " ").lower() for t in ui_snapshot.visible_texts() if t]
                all_text = "\n".join(vis_items)
                all_compact = "\n".join(t.replace(" ", "") for t in vis_items)

                # Tier-A: Critical modal/destructive keywords anywhere (pre-prune or visible) -> full-screen lock
                crit_hit: str | None = ui_snapshot.raw_critical_modal_hits[0] if ui_snapshot.raw_critical_modal_hits else None
                if crit_hit is None:
                    for kw in crit_kws:
                        if kw in all_text or (not kw.isascii() and kw in all_compact):
                            crit_hit = kw
                            break
                if crit_hit is not None:
                    _escalate("critical", f"critical sensitive modal/screen text detected: {crit_hit!r}")

                # Tier-B: Commit/payment presence (pre-prune or visible, incl. pre-prune extra_sensitive_keywords)
                commit_hit: str | None = ui_snapshot.raw_commit_hits[0] if ui_snapshot.raw_commit_hits else None
                if commit_hit is None and extra_kws and ui_snapshot.raw_norm_texts:
                    raw_text_nl = "\n".join(ui_snapshot.raw_norm_texts)
                    raw_compact_nl = "\n".join(t.replace(" ", "") for t in ui_snapshot.raw_norm_texts)
                    for kw in extra_kws:
                        if kw in raw_text_nl or (not kw.isascii() and kw in raw_compact_nl):
                            commit_hit = kw
                            break
                if commit_hit is None:
                    for kw in commit_kws:
                        if kw in all_text or (not kw.isascii() and kw in all_compact):
                            commit_hit = kw
                            break

                if commit_hit is not None:
                    def _check_commit_target(el: UiElement | None, kind: str) -> None:
                        if _is_opaque_target(el):
                            _escalate(
                                "critical",
                                f"opaque/unlabeled/container {kind} target blocked fail-closed on commit screen ({commit_hit!r})",
                            )
                            return
                        assert el is not None
                        gen = self._matches_generic_confirm(f"{el.text} {el.desc}")
                        if gen is not None:
                            _escalate(
                                "critical",
                                f"generic confirm action ({gen!r}) blocked on commit screen ({commit_hit!r})",
                            )
                        rid_tok = matches_sensitive_res_id(el.res_id, include_commit_tokens=True)
                        if rid_tok is not None:
                            _escalate(
                                "critical",
                                f"sensitive resource-id ({rid_tok!r}) blocked on commit screen ({commit_hit!r})",
                            )

                    if action_kind in ("tap", "double_tap", "long_press", "drag_and_drop"):
                        _check_commit_target(target_element, action_kind)
                    elif action_kind == "swipe":
                        # Semantic direction scrolls ('dir:up|down|left|right') remain allowed;
                        # coordinate swipes must not simulate taps (<80px) or start on opaque/confirm widgets (C1).
                        if not action_target.startswith("dir:"):
                            if swipe_span_px is None or swipe_span_px < 80.0:
                                _escalate(
                                    "critical",
                                    f"short-distance coordinate swipe ({swipe_span_px}) blocked fail-closed on commit screen ({commit_hit!r})",
                                )
                            else:
                                _check_commit_target(target_element, "coordinate_swipe")
                    elif action_kind == "key" and action_target.strip().lower() in SUBMIT_KEYS:
                        _escalate("critical", f"submit key {action_target!r} blocked on commit screen ({commit_hit!r})")
                    elif action_kind == "key_combo":
                        _escalate("critical", f"key_combo blocked on commit screen ({commit_hit!r})")
                    elif action_kind == "input_text":
                        if submit:
                            _escalate("critical", f"input_text(submit=True) blocked on commit screen ({commit_hit!r})")
                        if target_element is not None:
                            # input_text with ref/locator taps target_element.center first -> apply Tier-B target gate
                            _check_commit_target(target_element, "input_text_focus")

        return risk, reasons

    def check_or_raise(
        self,
        *,
        action_kind: str,
        action_target: str,
        state: ScreenState,
        target_element: UiElement | None = None,
        ui_snapshot: UiSnapshot | None = None,
        submit: bool = False,
        swipe_span_px: float | None = None,
        confirm_token: str | None = None,
    ) -> GuardDecision:
        """Evaluate guard policy; raise `GuardBlockedError` with single-use `confirm_token` if blocked."""
        risk, reasons = self.assess_risk(
            action_kind=action_kind,
            action_target=action_target,
            state=state,
            target_element=target_element,
            ui_snapshot=ui_snapshot,
            submit=submit,
            swipe_span_px=swipe_span_px,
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
