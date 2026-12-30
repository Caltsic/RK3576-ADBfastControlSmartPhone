"""Unit tests for ScreenState parsing, FLAG_SECURE scoping, and low-context UI tree pruning."""

from __future__ import annotations

import json

from tspi_phone.config import UiBudgetConfig
from tspi_phone.state import parse_screen_state_output
from tspi_phone.ui_tree import parse_dumpsys_top_views, parse_uiautomator_xml


def test_parse_screen_state_ignores_display_hardware_flag_secure() -> None:
    # Real Android 16 RMX5090 output: DisplayInfo has hardware FLAG_SECURE, focused Launcher does not
    sample = """===WM===
Physical size: 1264x2780
===POWER===
  mWakefulness=Awake
===POLICY===
      showing=false
        mIsShowing=false
===DISPLAY===
    mCurrentOrientation=0
===ACT===
  ResumedActivity: ActivityRecord{135954257 u0 com.android.launcher/.Launcher t9166}
===WIN===
  Window #4 Window{ed45398 u0 ScreenDecorOverlayBottom}:
      fl=NOT_FOCUSABLE NOT_TOUCHABLE LAYOUT_IN_SCREEN FLAG_SLIPPERY
    mViewVisibility=0x0 mHaveFrame=true mObscured=false
    isOnScreen=true
  Window #12 Window{abc1234 u0 com.android.launcher/com.android.launcher.Launcher}:
      fl=LAYOUT_IN_SCREEN HARDWARE_ACCELERATED
    mViewVisibility=0x0 mHaveFrame=true mObscured=false
    isOnScreen=true
  mCurrentFocus=Window{abc1234 u0 com.android.launcher/com.android.launcher.Launcher}
"""
    st = parse_screen_state_output(sample, elapsed_ms=75.0)
    assert st.screen_on is True
    assert st.locked is False
    assert st.package == "com.android.launcher"
    assert st.activity == "com.android.launcher/.Launcher"
    assert st.flag_secure is False
    assert st.width == 1264 and st.height == 2780 and st.rotation == 0


def test_parse_screen_state_detects_focused_window_secure_and_rotation() -> None:
    sample = """===WM===
Physical size: 1264x2780
===POWER===
  mWakefulness=Awake
===POLICY===
      showing=false
===DISPLAY===
    mCurrentOrientation=1
===ACT===
  ResumedActivity: ActivityRecord{111 u0 com.eg.android.AlipayGphone/.CashierActivity t42}
===WIN===
  Window #8 Window{def5678 u0 com.eg.android.AlipayGphone/com.eg.android.AlipayGphone.CashierActivity}:
      fl=DIM_BEHIND SECURE HARDWARE_ACCELERATED
    mViewVisibility=0x0 mHaveFrame=true
    isOnScreen=true
  Window #9 Window{999 u0 InputMethod}:
      fl=NOT_FOCUSABLE
    isOnScreen=true
  mCurrentFocus=Window{def5678 u0 com.eg.android.AlipayGphone/com.eg.android.AlipayGphone.CashierActivity}
"""
    st = parse_screen_state_output(sample)
    assert st.flag_secure is True
    assert st.ime_visible is True
    assert st.rotation == 90
    assert st.width == 2780 and st.height == 1264


def test_parse_uiautomator_xml_pruning_budget_and_locators() -> None:
    xml_out = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" bounds="[0,0][1264,2780]" clickable="false">
    <node index="0" text="" resource-id="" class="android.view.View" bounds="[0,0][0,0]" clickable="true" />
    <node index="1" text="搜索应用或网页" resource-id="com.android.settings:id/search_bar" class="android.widget.EditText" bounds="[48,160][1216,280]" clickable="true" focused="true" />
    <node index="2" text="蓝牙" content-desc="蓝牙开关" resource-id="android:id/title" class="android.widget.TextView" bounds="[60,400][500,480]" clickable="true" />
    <node index="3" text="" content-desc="" resource-id="com.app:id/pwd" class="android.widget.EditText" bounds="[60,600][800,700]" password="true" clickable="true" />
  </node>
</hierarchy>UI hierchary dumped to: /dev/tty
"""
    elements, raw_count, truncated = parse_uiautomator_xml(xml_out, budget=UiBudgetConfig(max_nodes=10))
    assert raw_count == 5
    assert truncated is False
    # FrameLayout wrapper + zero-area node pruned -> 3 meaningful elements
    assert len(elements) == 3
    assert elements[0].ref == 1 and elements[0].editable is True and elements[0].res_id == "search_bar"
    assert elements[1].text == "蓝牙" and elements[1].center == (280, 440)
    assert elements[2].password is True

    # Verify strict max_chars truncation
    from tspi_phone.ui_tree import UiSnapshot

    snap = UiSnapshot(
        mode="full",
        elements=tuple(elements),
        total_raw_nodes=raw_count,
        pruned_nodes=2,
        truncated=False,
        elapsed_ms=10.0,
        timestamp=0.0,
    )
    compact = snap.to_compact_dict(max_chars=260)
    assert compact["truncated"] is True
    assert len(json.dumps(compact, ensure_ascii=False, separators=(",", ":"))) <= 360
    assert snap.element_at(280, 440) == elements[1]
    assert snap.find_matches(text="蓝牙")[0] == elements[1]
    assert snap.has_password_field() is True


def test_parse_dumpsys_top_views_fast_mode() -> None:
    sample = """
    View Hierarchy:
      com.android.internal.policy.DecorView{111 V.E...... R.....ID 0,0-1264,2780}
        android.widget.LinearLayout{222 V.E...... .......D 100,200-1164,2000}
          android.widget.Button{333 VFE...CL. .......D 20,30-320,130 #7f0a0001 app:id/btn_ok}
          com.android.launcher3.GroupCardView{555 VFE...CL. .......D 10,10-200,200 #2e0 alpha=1.0 viewInfo = }
          android.widget.TextView{444 G.E...... .......D 0,0-100,100 #7f0a0002 app:id/hidden}
    Looper (main, tid 2)
"""
    elements, raw_count, _ = parse_dumpsys_top_views(sample)
    assert raw_count == 5
    # Hidden 'G' node excluded; absolute coords computed from parent (100,200) + (20,30..320,130)
    btn = [e for e in elements if e.res_id == "btn_ok"][0]
    assert btn.bounds == (120, 230, 420, 330)
    assert btn.clickable is True
    assert btn.long_clickable is True
    # Numeric-only resource IDs followed by `alpha=1.0` must NOT pollute res_id
    card = [e for e in elements if e.cls == "GroupCardView"][0]
    assert card.res_id == ""
