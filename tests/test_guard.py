"""Unit tests for ActionGuard payment/sensitive-screen human confirmation guardrails."""

from __future__ import annotations

import time

import pytest

from tspi_phone.config import GuardConfig
from tspi_phone.exceptions import GuardBlockedError
from tspi_phone.guard import ActionGuard
from tspi_phone.state import ScreenState
from tspi_phone.ui_tree import UiElement, UiSnapshot


def _normal_state() -> ScreenState:
    return ScreenState(
        wakefulness="awake",
        screen_on=True,
        locked=False,
        package="com.android.settings",
        activity="com.android.settings/.Settings",
        focused_window="com.android.settings/com.android.settings.Settings",
        flag_secure=False,
        width=1264,
        height=2780,
    )


def test_guard_allows_normal_settings_tap() -> None:
    guard = ActionGuard()
    dec = guard.check_or_raise(action_kind="tap", action_target="500,600", state=_normal_state())
    assert dec.allowed is True
    assert dec.risk_level == "none"


def test_guard_blocks_flag_secure_and_allows_escape_keys() -> None:
    guard = ActionGuard()
    secure_state = ScreenState(
        wakefulness="awake",
        screen_on=True,
        locked=False,
        package="com.example.bank",
        activity="com.example.bank/.MainActivity",
        focused_window="com.example.bank/com.example.bank.MainActivity",
        flag_secure=True,
    )

    # Escape keys MUST always remain unblocked
    for esc in ("back", "KEYCODE_BACK", "home", "sleep"):
        assert guard.check_or_raise(action_kind="key", action_target=esc, state=secure_state).allowed is True

    # Tap MUST block and issue a single-use confirm_token
    with pytest.raises(GuardBlockedError) as exc_info:
        guard.check_or_raise(action_kind="tap", action_target="500,800", state=secure_state)

    conf = exc_info.value.confirmation
    assert conf["blocked"] is True
    assert conf["risk_level"] == "critical"
    token = conf["confirm_token"]
    assert token.startswith("confirm_")

    # Token MUST NOT work for a different target
    with pytest.raises(GuardBlockedError):
        guard.check_or_raise(action_kind="tap", action_target="900,900", state=secure_state, confirm_token=token)

    # Token works ONCE for the exact matching action & screen
    dec = guard.check_or_raise(action_kind="tap", action_target="500,800", state=secure_state, confirm_token=token)
    assert dec.allowed is True

    # Replay MUST be rejected (single-use)
    with pytest.raises(GuardBlockedError):
        guard.check_or_raise(action_kind="tap", action_target="500,800", state=secure_state, confirm_token=token)


def test_guard_blocks_wechat_pay_and_chinese_payment_keywords() -> None:
    guard = ActionGuard()
    wx_pay = ScreenState(
        wakefulness="awake",
        screen_on=True,
        package="com.tencent.mm",
        activity="com.tencent.mm/.plugin.wallet_core.ui.WalletCheckPwdUI",
        flag_secure=False,
    )
    with pytest.raises(GuardBlockedError) as exc1:
        guard.check_or_raise(action_kind="tap", action_target="600,1500", state=wx_pay)
    assert "wallet" in " ".join(exc1.value.confirmation["reasons"]).lower()

    # Even on an unknown app without FLAG_SECURE, a "确认支付" button triggers critical block
    pay_btn = UiElement(ref=1, text="确认支付 ¥99.00", desc="", res_id="btn_pay", cls="Button", bounds=(100, 1000, 900, 1150), clickable=True)
    snap = UiSnapshot(mode="full", elements=(pay_btn,), total_raw_nodes=1, pruned_nodes=0, truncated=False, elapsed_ms=1.0, timestamp=0.0)
    with pytest.raises(GuardBlockedError) as exc2:
        guard.check_or_raise(
            action_kind="tap",
            action_target="ref:1",
            state=_normal_state(),
            target_element=pay_btn,
            ui_snapshot=snap,
        )
    assert any("确认支付" in r for r in exc2.value.confirmation["reasons"])


def test_guard_confirm_token_ttl_and_stage2_callback() -> None:
    guard = ActionGuard(GuardConfig(confirm_ttl_sec=0.08))
    wallet_state = ScreenState(wakefulness="awake", screen_on=True, package="com.finshell.wallet", activity="com.finshell.wallet/.Main")

    with pytest.raises(GuardBlockedError) as exc_info:
        guard.check_or_raise(action_kind="tap", action_target="100,100", state=wallet_state)
    token = exc_info.value.confirmation["confirm_token"]

    time.sleep(0.12)
    with pytest.raises(GuardBlockedError):
        guard.check_or_raise(action_kind="tap", action_target="100,100", state=wallet_state, confirm_token=token)

    # Interactive Stage-2 voice/UI callback approval
    seen: list[str] = []
    guard.set_confirm_callback(lambda d: (seen.append(d.action_summary), True)[1])
    dec = guard.check_or_raise(action_kind="tap", action_target="100,100", state=wallet_state)
    assert dec.allowed is True
    assert seen == ["tap(100,100)"]


def test_guard_blocks_sensitive_uris_settings_and_secure_clipboard_or_gestures() -> None:
    guard = ActionGuard()
    normal = _normal_state()

    # Normal https URL, IPv6 literal, and benign Wi-Fi setting are allowed on normal screen
    assert guard.check_or_raise(action_kind="open_url", action_target="https://example.com", state=normal).allowed is True
    assert guard.check_or_raise(action_kind="open_url", action_target="http://[::1]:8080/status", state=normal).allowed is True
    assert guard.check_or_raise(action_kind="open_setting", action_target="android.settings.WIFI_SETTINGS", state=normal).allowed is True

    # Sensitive URI schemes, non-http(s) schemes, and payment universal links MUST block
    for bad_uri in (
        "alipays://platformapi/startapp",
        "alipayqr://platformapi/startapp?saId=10000007",
        "unionpay://uppay",
        "upwrp://uppayservice",
        "weixin://dl/pay",
        "tel:10086",
        "sms:10086",
        "mmsto:10086",
        "intent:#Intent;scheme=alipays;end",
        "file:///sdcard/secret.txt",
        "content://settings/secure",
        "package:com.android.settings",
        "market://details?id=com.example",
        "https://qr.alipay.com/fkx12345",
        "https://qr.alipay.com./fkx12345",
        "https://QR.ALIPAY.COM..:443/fkx12345",
        "https:qr.alipay.com/fkx12345",
        "https:///qr.alipay.com/fkx12345",
        "https://qr.alipay.com\\@evil.com/fkx",
        "https://qr.alipay.com\\fkx12345",
        "https://qr.alipay.com%5c@evil.com/fkx",
        "https://%71%72.alipay.com/fkx12345",
        "https://qr.alipay.com%2e/fkx12345",
        "https://qr.alipay.com\u3002/fkx12345",
        "https://qr\u3002alipay\u3002com/fkx12345",
        "https://\uff51\uff52.alipay.com/fkx12345",
        "https://qr.alipay.com%40evil.com/fkx",
        "https://qr.alipay.com\uff3cfkx",
        "https://qr.alipay.com%ef%bc%9a443/fkx",
        "https://qr.alipay.com%ef%bc%8ffkx",
        "https://qr.alipay.com%ef%bc%a0evil.com/fkx",
        "https://evil.com%ef%bc%a0qr.alipay.com/fkx",
        "https://qr.alipay.com%ef%bc%9ffkx",
        "https://qr.alipay.com%ef%bc%83fkx",
        "https://qr.alipay.com%ef%bc%bc@evil.com/fkx",
        "https://qr.alipay.com%252e/fkx",
        "https://example.com:notaport/x",
        "https://example.com:99999/x",
        "https://qr.alipay.com\uff1a443/fkx",
        "https://qr.alipay.com\uff0ffkx",
        "https://qr.alipay.com\uff20evil.com/fkx",
        "https://[qr.alipay.com]/fkx",
        "https://[::1/fkx",
        "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb",
        "https://wx.tenpay.com./cgi-bin/mmpayweb-bin/checkmweb",
        "https://payapp.weixin.qq.com/sjt/qr",
    ):
        with pytest.raises(GuardBlockedError):
            guard.check_or_raise(action_kind="open_url", action_target=bad_uri, state=normal)

    # Safe-allowlist for open_setting: high-risk and unlisted android.settings.* MUST block
    for bad_setting in (
        "android.settings.ACCESSIBILITY_SETTINGS",
        "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
        "android.settings.SECURITY_SETTINGS",
        "android.settings.APPLICATION_DETAILS_SETTINGS:com.example.app",
        "android.settings.MANAGE_UNKNOWN_APP_SOURCES",
        "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
        "android.settings.BIOMETRIC_ENROLL",
        "android.settings.PRIVACY_SETTINGS",
    ):
        with pytest.raises(GuardBlockedError):
            guard.check_or_raise(action_kind="open_setting", action_target=bad_setting, state=normal)

    # Regression: launch_app / stop_app with pkg/.Activity component string MUST still block sensitive pkgs/activities
    for bad_comp in (
        "com.icbc/.MainActivity",
        "com.android.packageinstaller/.UninstallerActivity",
        "com.tencent.mm/.plugin.remittance.ui.RemittanceUI",
    ):
        with pytest.raises(GuardBlockedError):
            guard.check_or_raise(action_kind="launch_app", action_target=bad_comp, state=normal)

    # On FLAG_SECURE screen, double_tap, drag_and_drop, key_combo, and clipboard_get MUST all block
    secure = ScreenState(
        wakefulness="awake",
        screen_on=True,
        package="com.example.app",
        activity="com.example.app/.PinActivity",
        flag_secure=True,
    )
    for kind, target in (
        ("double_tap", "100,200"),
        ("drag_and_drop", "10,20->30,40"),
        ("key_combo", "KEYCODE_CTRL_LEFT+KEYCODE_V"),
        ("clipboard_get", "primary_clip"),
    ):
        with pytest.raises(GuardBlockedError):
            guard.check_or_raise(action_kind=kind, action_target=target, state=secure)
