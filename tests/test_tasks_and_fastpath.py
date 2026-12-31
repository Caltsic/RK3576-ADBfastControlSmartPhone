"""Unit tests for Stage-2 TaskController preemption and L0 FastPathRouter."""

from __future__ import annotations

import threading
import time

import pytest

from tspi_phone.config import PhoneConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import GuardBlockedError, TaskCancelledError
from tspi_phone.fastpath import FastPathRouter
from tspi_phone.tasks import CancellationToken, TaskController, TaskEvent
from tspi_phone.transport import AdbTransport, ShellResult


def test_cancellation_token_sleep_and_hooks() -> None:
    tok = CancellationToken()
    hook_fired = threading.Event()
    tok.register_cancel_hook(hook_fired.set)

    threading.Timer(0.08, lambda: tok.cancel("voice_barge_in")).start()
    t0 = time.perf_counter()
    with pytest.raises(TaskCancelledError, match="voice_barge_in"):
        tok.sleep(3.0)
    assert (time.perf_counter() - t0) < 0.8
    assert hook_fired.is_set()

    # Post-cancel registration fires immediately
    late = []
    tok.register_cancel_hook(lambda: late.append(1))
    assert late == [1]


def test_task_controller_preemption_and_events() -> None:
    tc = TaskController()
    events: list[TaskEvent] = []
    tc.add_listener(events.append)

    t1 = tc.begin_task("step_a")
    assert tc.active_task is not None and tc.active_task["name"] == "step_a"

    # Starting a new task preempts the first
    t2 = tc.begin_task("step_b", preempt_current=True)
    assert t1.is_cancelled is True
    assert "preempted_by:step_b" in t1.reason
    assert t2.is_cancelled is False

    # Interrupt cancels t2
    assert tc.interrupt("user_stop") is True
    assert t2.is_cancelled is True
    kinds = [e.kind for e in events]
    assert kinds == ["started", "cancelled", "started", "cancelled"]
    assert [e.name for e in events] == ["step_a", "step_a", "step_b", "step_b"]

    # run_task preempted by another task emits strictly ONE terminal cancelled event with real name
    events.clear()
    with pytest.raises(TaskCancelledError):
        with tc.run_task("voice_long_flow") as tok_a:
            tok_b = tc.begin_task("barge_in_flow", preempt_current=True)
            assert tok_a.is_cancelled is True
            tok_a.check()
    tc.finish_task(tok_b, status="completed")
    a_terms = [e for e in events if e.task_id == tok_a.task_id and e.kind != "started"]
    assert len(a_terms) == 1
    assert a_terms[0].kind == "cancelled"
    assert a_terms[0].name == "voice_long_flow"
    b_terms = [e for e in events if e.task_id == tok_b.task_id and e.kind != "started"]
    assert len(b_terms) == 1
    assert b_terms[0].kind == "completed"
    assert b_terms[0].name == "barge_in_flow"


def test_fastpath_router_matches_and_respects_guard() -> None:
    class FakeTransport(AdbTransport):
        def __init__(self, *, secure: bool = False) -> None:
            super().__init__(auto_start_server=False)
            self.secure = secure
            self.cmds: list[str] = []

        def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
            return "3B157Q00CAX00000 device usb:1-1 model:RMX5090\n"

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            return b"<hierarchy rotation='0'></hierarchy>"

        def shell(self, serial: str, shell_cmd: str, **kwargs):  # type: ignore[override]
            self.cmds.append(shell_cmd)
            if "===WM===" in shell_cmd:
                fl = "fl=SECURE HARDWARE_ACCELERATED" if self.secure else "fl=HARDWARE_ACCELERATED"
                return ShellResult(
                    f"===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    f"===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{{1 u0 com.android.launcher/.Launcher}}\n"
                    f"===WIN===\n  Window #1 Window{{1 u0 com.android.launcher/com.android.launcher.Launcher}}:\n    {fl}\n    isOnScreen=true\n"
                    f"  mCurrentFocus=Window{{1 u0 com.android.launcher/com.android.launcher.Launcher}}\n===END===\n",
                    "",
                    0,
                    5.0,
                )
            if "resolve-activity" in shell_cmd:
                return ShellResult("priority=0\ncom.android.settings/.Settings\n", "", 0, 5.0)
            return ShellResult("Status: ok\n", "", 0, 5.0)

    tr = FakeTransport(secure=False)
    tc = TaskController()
    active = tc.begin_task("long_task")
    ctrl = PhoneController(PhoneConfig(serial="3B157Q00CAX00000"), transport=tr)
    ctrl.open()
    try:
        router = FastPathRouter(ctrl, task_controller=tc)

        # L0 stop immediately interrupts TaskController
        r_stop = router.execute("停！")
        assert r_stop.matched is True and r_stop.result["interrupted"] is True
        assert active.is_cancelled is True

        # Chinese natural L0 commands
        r_back = router.execute("返回")
        assert r_back.executed is True and r_back.result["keycode"] == "KEYCODE_BACK"

        r_open = router.execute("打开设置")
        assert r_open.executed is True and "com.android.settings" in r_open.result["target"]

        # Natural Chinese/English sub-settings route directly to open_setting (not broken launch_app)
        r_bt = router.execute("打开蓝牙设置")
        assert r_bt.executed is True and r_bt.intent is not None and r_bt.intent.action == "open_setting"
        assert r_bt.result["intent_action"] == "android.settings.BLUETOOTH_SETTINGS"

        r_wifi = router.execute("open wifi")
        assert r_wifi.executed is True and r_wifi.result["intent_action"] == "android.settings.WIFI_SETTINGS"

        # Sensitive sub-settings via natural phrasing MUST still be blocked by ActionGuard
        with pytest.raises(GuardBlockedError):
            router.execute("打开安全设置")

        # Parameterized settings (app_details requires package) fall through cleanly rather than raising ValueError (M2)
        assert router.match("打开应用详情") is None
        assert router.match("open app_details") is None

        r_miss = router.execute("帮我写一首关于春天的诗")
        assert r_miss.matched is False and r_miss.executed is False

        # Mutating L0 command MUST still be blocked by ActionGuard on sensitive apps/screens
        tr.secure = True
        with pytest.raises(GuardBlockedError):
            router.execute("下滑")

        # But escape key L0 command ("返回") still works on FLAG_SECURE screen!
        r_esc = router.execute("返回")
        assert r_esc.executed is True
    finally:
        ctrl.close()
