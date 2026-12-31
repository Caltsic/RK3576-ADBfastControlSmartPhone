"""Core lifecycle, synchronization, UI dump, and input method builders for `TspiFastUi` DEX 035.

Each function emits Dalvik bytecode mirroring the corresponding static method in
`docs/TspiCtrl.java`. Frozen against new commands per `AGENTS.md` Rule 7.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ._dex_asm import (
    ACC_CONSTRUCTOR,
    ACC_PRIVATE,
    ACC_STATIC,
    DexMethodAssembler,
    EncodedMethodSpec,
)

if TYPE_CHECKING:
    from ._tspi_ctrl_builder import _CtrlSym

# Android framework constants used by lifecycle, dump, and input methods
_FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES = 1
_FLAG_RETRIEVE_INTERACTIVE_WINDOWS = 0x40
_SOURCE_KEYBOARD = 257
_SOURCE_TOUCHSCREEN = 4098
_TYPE_WINDOW_CONTENT_CHANGED = 2048


def _build_clinit(sym: _CtrlSym) -> EncodedMethodSpec:
    """1) `<clinit>()V`: initialize dedicated monitor lock + 8-slot toast ring buffers."""
    t_idx, f_idx, m_idx = sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[sym.cls_obj])
    a.invoke_direct(m_idx[sym.m_obj_init], 0)
    a.sput_object(0, f_idx[sym.f_s_lock])
    a.const16(0, 8)
    a.new_array(1, 0, t_idx[sym.cls_long_arr])
    a.sput_object(1, f_idx[sym.f_s_ttimes])
    a.new_array(1, 0, t_idx[sym.cls_str_arr])
    a.sput_object(1, f_idx[sym.f_s_tmsgs])
    a.return_void()
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_clinit, ACC_STATIC | ACC_CONSTRUCTOR, 2, 0, 1, insns)


def _build_record_struct(sym: _CtrlSym) -> EncodedMethodSpec:
    """2) `recordStruct(int etype, long now)` guarded by `monitor-enter`/`monitor-exit(sLock)`."""
    # registers=10: v0..v5 locals, v6=lock, v7=etype, v8:v9=now
    f_idx = sym.f_idx
    a = DexMethodAssembler()
    a.sget_object(6, f_idx[sym.f_s_lock])
    a.monitor_enter(6)
    a.label("rs_try_s")
    a.const_int(0, _TYPE_WINDOW_CONTENT_CHANGED)
    a.if_ne(7, 0, "hard_struct")
    # Inter-event noisy-node damper for continuous TYPE_WINDOW_CONTENT_CHANGED tickers:
    # sBurstStartMs tracks the previous content-changed timestamp. Continuous ticks (gap <= 300ms)
    # advance sBurstStartMs and stay damped after 3 events so WAIT_QUIET is never starved by 5-60Hz tickers.
    a.sget_wide(0, f_idx[sym.f_s_burst_ms])
    a.sub_long(2, 8, 0)  # v2:v3 = now - lastContentMs
    a.sput_wide(8, f_idx[sym.f_s_burst_ms])
    a.const_wide16(4, 300)
    a.cmp_long(0, 2, 4)
    a.if_gtz(0, "new_burst")
    a.sget(0, f_idx[sym.f_s_burst_cnt])
    a.const4(1, 3)
    a.if_ge(0, 1, "rs_unlock")
    a.add_int_lit8(0, 0, 1)
    a.sput(0, f_idx[sym.f_s_burst_cnt])
    a.goto16("update_s")
    a.label("new_burst")
    a.const4(0, 1)
    a.sput(0, f_idx[sym.f_s_burst_cnt])
    a.goto16("update_s")
    a.label("hard_struct")
    a.const_wide16(0, 0)
    a.sput_wide(0, f_idx[sym.f_s_burst_ms])
    a.const4(0, 0)
    a.sput(0, f_idx[sym.f_s_burst_cnt])
    a.label("update_s")
    a.sput_wide(8, f_idx[sym.f_s_last_ms])
    a.sget(0, f_idx[sym.f_s_seq])
    a.add_int_lit8(0, 0, 1)
    a.sput(0, f_idx[sym.f_s_seq])
    a.label("rs_unlock")
    a.label("rs_try_e")
    a.monitor_exit(6)
    a.return_void()
    a.label("rs_catch")
    a.move_exception(0)
    a.monitor_exit(6)
    a.throw(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_rec_struct,
        ACC_STATIC,
        10,
        3,
        0,
        insns,
        tries=[(lbl["rs_try_s"], lbl["rs_try_e"], lbl["rs_catch"])],
    )


def _build_record_action(sym: _CtrlSym) -> EncodedMethodSpec:
    """2b) `recordAction()V`: stamp `sLastStructMs` on injected actions so `WAIT_QUIET` waits."""
    # registers=5: v0:v1=now, v2=lock, v3:v4=zero/tmp
    f_idx, m_idx = sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(0)
    a.sget_object(2, f_idx[sym.f_s_lock])
    a.monitor_enter(2)
    a.label("ra_try_s")
    a.sput_wide(0, f_idx[sym.f_s_last_ms])
    a.const_wide16(3, 0)
    a.sput_wide(3, f_idx[sym.f_s_burst_ms])
    a.const4(3, 0)
    a.sput(3, f_idx[sym.f_s_burst_cnt])
    a.label("ra_try_e")
    a.monitor_exit(2)
    a.return_void()
    a.label("ra_catch")
    a.move_exception(3)
    a.monitor_exit(2)
    a.throw(3)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_rec_action,
        ACC_PRIVATE | ACC_STATIC,
        5,
        0,
        0,
        insns,
        tries=[(lbl["ra_try_s"], lbl["ra_try_e"], lbl["ra_catch"])],
    )


def _build_record_toast(sym: _CtrlSym) -> EncodedMethodSpec:
    """3) `recordToast(long now, String pkg, String msg)` guarded by `sLock`."""
    # registers=10: v0..v4 locals, v5=lock, v6:v7=now, v8=pkg, v9=msg
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.sget_object(5, f_idx[sym.f_s_lock])
    a.monitor_enter(5)
    a.label("rt_try_s")
    a.sget(0, f_idx[sym.f_s_thead])
    a.sget_object(1, f_idx[sym.f_s_ttimes])
    a.aput_wide(6, 1, 0)
    a.new_instance(2, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 2)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 8)
    a.const_string(3, s_idx["\t"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 9)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(3, f_idx[sym.f_s_tmsgs])
    a.aput_object(2, 3, 0)
    a.add_int_lit8(0, 0, 1)
    a.and_int_lit8(0, 0, 7)
    a.sput(0, f_idx[sym.f_s_thead])
    a.label("rt_try_e")
    a.monitor_exit(5)
    a.return_void()
    a.label("rt_catch")
    a.move_exception(0)
    a.monitor_exit(5)
    a.throw(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_rec_toast,
        ACC_STATIC,
        10,
        4,
        2,
        insns,
        tries=[(lbl["rt_try_s"], lbl["rt_try_e"], lbl["rt_catch"])],
    )


def _build_connect_automation(sym: _CtrlSym) -> EncodedMethodSpec:
    """4) `connectAutomation() -> UiAutomation`: connect without suppressing TalkBack/a11y."""
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[sym.cls_ht])
    a.const_string(1, s_idx["TspiCtrl"])
    a.invoke_direct(m_idx[sym.m_ht_init], 0, 1)
    a.invoke_virtual(m_idx[sym.m_ht_start], 0)
    a.sput_object(0, f_idx[sym.f_s_ht])
    a.invoke_static(m_idx[sym.m_looper_prep])
    a.invoke_virtual(m_idx[sym.m_ht_looper], 0)
    a.move_result_object(1)
    a.new_instance(2, t_idx[sym.cls_ua_conn])
    a.invoke_direct(m_idx[sym.m_uaconn_init], 2)
    a.new_instance(0, t_idx[sym.cls_ua])
    a.invoke_direct(m_idx[sym.m_ua_init], 0, 1, 2)
    a.sput_object(0, f_idx[sym.f_s_ua])
    a.label("c_try_s")
    a.const4(1, _FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
    a.invoke_virtual(m_idx[sym.m_ua_conn1], 0, 1)
    a.label("c_try_e")
    a.goto16("c_ok")
    a.label("c_catch")
    a.move_exception(1)
    a.invoke_virtual(m_idx[sym.m_ua_conn0], 0)
    a.label("c_ok")
    # Configure interactive windows + all accessibility events + listener
    a.label("si_try_s")
    a.invoke_virtual(m_idx[sym.m_ua_getsi], 0)
    a.move_result_object(1)
    a.if_eqz(1, "si_skip")
    a.iget(2, 1, f_idx[sym.f_asi_flags])
    a.const16(3, _FLAG_RETRIEVE_INTERACTIVE_WINDOWS)
    a.or_int(2, 2, 3)
    a.iput(2, 1, f_idx[sym.f_asi_flags])
    a.const4(2, -1)
    a.iput(2, 1, f_idx[sym.f_asi_evtypes])
    a.invoke_virtual(m_idx[sym.m_ua_setsi], 0, 1)
    a.label("si_skip")
    a.new_instance(1, t_idx[sym.cls_evt])
    a.invoke_direct(m_idx[sym.m_evt_init], 1)
    a.invoke_virtual(m_idx[sym.m_ua_setlst], 0, 1)
    a.label("si_try_e")
    a.goto16("c_ret")
    a.label("si_catch")
    a.move_exception(1)
    a.label("c_ret")
    a.return_object(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_connect,
        ACC_PRIVATE | ACC_STATIC,
        5,
        0,
        3,
        insns,
        tries=[
            (lbl["c_try_s"], lbl["c_try_e"], lbl["c_catch"]),
            (lbl["si_try_s"], lbl["si_try_e"], lbl["si_catch"]),
        ],
    )


def _build_disconnect_automation(sym: _CtrlSym) -> EncodedMethodSpec:
    """5) `disconnectAutomation()V`: release `UiAutomation` and `HandlerThread` best-effort."""
    f_idx, m_idx = sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.sget_object(0, f_idx[sym.f_s_ua])
    a.if_eqz(0, "d_ht")
    a.label("d1_s")
    a.invoke_virtual(m_idx[sym.m_ua_disconn], 0)
    a.label("d1_e")
    a.goto16("d_ht")
    a.label("d1_c")
    a.move_exception(1)
    a.label("d_ht")
    a.sget_object(0, f_idx[sym.f_s_ht])
    a.if_eqz(0, "d_ret")
    a.label("d2_s")
    a.invoke_virtual(m_idx[sym.m_ht_quit], 0)
    a.label("d2_e")
    a.goto16("d_ret")
    a.label("d2_c")
    a.move_exception(1)
    a.label("d_ret")
    a.return_void()
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_disconn,
        ACC_PRIVATE | ACC_STATIC,
        2,
        0,
        1,
        insns,
        tries=[
            (lbl["d1_s"], lbl["d1_e"], lbl["d1_c"]),
            (lbl["d2_s"], lbl["d2_e"], lbl["d2_c"]),
        ],
    )


def _build_set_compressed(sym: _CtrlSym) -> EncodedMethodSpec:
    """6) `setCompressed(UiAutomation ua, boolean compressed)` preserving interactive-windows flag."""
    # v4=ua, v5=compressed
    f_idx, m_idx = sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.invoke_virtual(m_idx[sym.m_ua_getsi], 4)
    a.move_result_object(0)
    a.if_eqz(0, "sc_ret")
    a.iget(1, 0, f_idx[sym.f_asi_flags])
    a.const16(2, _FLAG_RETRIEVE_INTERACTIVE_WINDOWS)
    a.or_int(1, 1, 2)
    a.if_eqz(5, "sc_uncomp")
    a.const4(2, -3)  # ~2 (clear FLAG_INCLUDE_NOT_IMPORTANT_VIEWS)
    a.and_int(1, 1, 2)
    a.goto16("sc_put")
    a.label("sc_uncomp")
    a.or_int_lit8(1, 1, 2)
    a.label("sc_put")
    a.iput(1, 0, f_idx[sym.f_asi_flags])
    a.invoke_virtual(m_idx[sym.m_ua_setsi], 4, 0)
    a.label("sc_ret")
    a.return_void()
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_set_comp, ACC_PRIVATE | ACC_STATIC, 6, 2, 2, insns)


def _build_dump_once(sym: _CtrlSym) -> EncodedMethodSpec:
    """7) `dumpOnce(UiAutomation ua, boolean compressed, boolean allWindows, File outFile) -> int`."""
    # registers=12: v0..v7 locals, v8=ua, v9=compressed, v10=allWindows, v11=outFile
    t_idx, f_idx, m_idx = sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.invoke_static(m_idx[sym.m_set_comp], 8, 9)
    a.if_eqz(10, "active_only")
    a.label("mw_try_s")
    a.invoke_virtual(m_idx[sym.m_ua_wins], 8)
    a.move_result_object(0)
    a.if_eqz(0, "active_only")
    a.invoke_virtual(m_idx[sym.m_sa_size], 0)
    a.move_result(1)
    a.if_lez(1, "active_only")
    # Ensure display 0 actually has >= 1 window before dumping; else fall back to active_only retry
    a.const4(2, 0)
    a.invoke_virtual(m_idx[sym.m_sa_get], 0, 2)
    a.move_result_object(1)
    a.if_eqz(1, "active_only")
    a.check_cast(1, t_idx[sym.cls_list])
    a.invoke_interface(m_idx[sym.m_list_size], 1)
    a.move_result(2)
    a.if_lez(2, "active_only")
    a.invoke_static(m_idx[sym.m_dmg_inst])
    a.move_result_object(2)
    a.invoke_static(m_idx[sym.m_dump_wins], 0, 11, 2)
    a.const4(0, 1)
    a.return_int(0)
    a.label("mw_try_e")
    a.label("mw_catch")
    a.move_exception(0)

    a.label("active_only")
    a.const4(0, 0)  # attempt = 0
    a.const4(1, 4)  # max_attempts = 4
    a.label("r_loop")
    a.invoke_virtual(m_idx[sym.m_ua_root], 8)
    a.move_result_object(2)  # root
    a.if_nez(2, "have_root")
    a.add_int_lit8(0, 0, 1)
    a.if_ge(0, 1, "ret_null")
    a.const_wide16(4, 60)
    a.invoke_static(m_idx[sym.m_thread_sleep], 4, 5)
    a.goto16("r_loop")

    a.label("have_root")
    a.invoke_static(m_idx[sym.m_dmg_inst])
    a.move_result_object(3)
    a.const4(4, 0)
    a.invoke_virtual(m_idx[sym.m_dmg_disp], 3, 4)
    a.move_result_object(3)
    a.invoke_virtual(m_idx[sym.m_disp_rot], 3)
    a.move_result(4)  # rot
    a.new_instance(5, t_idx[sym.cls_pt])
    a.invoke_direct(m_idx[sym.m_pt_init], 5)
    a.invoke_virtual(m_idx[sym.m_disp_size], 3, 5)
    a.iget(6, 5, f_idx[sym.f_pt_x])  # width
    a.iget(7, 5, f_idx[sym.f_pt_y])  # height
    a.invoke_static(m_idx[sym.m_dump_win], 2, 11, 4, 6, 7)
    a.const4(0, 1)
    a.return_int(0)
    a.label("ret_null")
    a.const4(0, 0)
    a.return_int(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_dump_once,
        ACC_PRIVATE | ACC_STATIC,
        12,
        4,
        5,
        insns,
        tries=[(lbl["mw_try_s"], lbl["mw_try_e"], lbl["mw_catch"])],
    )


def _build_do_tap(sym: _CtrlSym) -> EncodedMethodSpec:
    """8) `doTap(UiAutomation ua, int x, int y, int durMs) -> int`."""
    # registers=16: v0..v11 locals, v12=ua, v13=x, v14=y, v15=durMs
    m_idx = sym.m_idx
    a = DexMethodAssembler()
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(0)  # v0:v1 = downTime
    a.move_wide(2, 0)  # v2:v3 = downTime
    a.const4(4, 0)  # ACTION_DOWN
    a.int_to_float(5, 13)
    a.int_to_float(6, 14)
    a.const4(7, 0)  # metaState
    a.invoke_static_range(m_idx[sym.m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[sym.m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 8, 9)
    a.move_result(10)  # ok1
    a.invoke_virtual(m_idx[sym.m_me_rec], 8)
    a.if_lez(15, "tap_up")
    a.int_to_long(2, 15)
    a.invoke_static(m_idx[sym.m_thread_sleep], 2, 3)
    a.label("tap_up")
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(2)  # v2:v3 = upTime
    a.const4(4, 1)  # ACTION_UP
    a.invoke_static_range(m_idx[sym.m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[sym.m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 8, 9)
    a.move_result(11)  # ok2
    a.invoke_virtual(m_idx[sym.m_me_rec], 8)
    a.and_int(10, 10, 11)
    a.if_eqz(10, "tap_ret")
    a.invoke_static(m_idx[sym.m_rec_action])
    a.label("tap_ret")
    a.return_int(10)
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_do_tap, ACC_PRIVATE | ACC_STATIC, 16, 4, 8, insns)


def _build_do_swipe(sym: _CtrlSym) -> EncodedMethodSpec:
    """9) `doSwipe(UiAutomation ua, int x1, int y1, int x2, int y2, int durMs, int steps, int holdMs) -> int`."""
    # registers=24: v0..v15 locals, v16=ua, v17=x1, v18=y1, v19=x2, v20=y2, v21=durMs, v22=steps, v23=holdMs
    m_idx = sym.m_idx
    a = DexMethodAssembler()
    a.move_object(12, 16)  # v12 = ua (in 0..15)
    a.move(10, 22)  # v10 = steps
    a.const4(9, 1)
    a.if_ge(10, 9, "sw_smin_ok")
    a.const4(10, 1)
    a.label("sw_smin_ok")
    a.const16(9, 60)
    a.if_le(10, 9, "sw_smax_ok")
    a.const16(10, 60)
    a.label("sw_smax_ok")
    # stepSleep = durMs / steps in v11
    a.move(11, 21)
    a.div_int(11, 11, 10)
    # ACTION_DOWN at (x1, y1)
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(0)  # v0:v1 = downTime
    a.move_wide(2, 0)
    a.const4(4, 0)
    a.move(8, 17)
    a.int_to_float(5, 8)
    a.move(8, 18)
    a.int_to_float(6, 8)
    a.const4(7, 0)
    a.invoke_static_range(m_idx[sym.m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[sym.m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 8, 9)
    a.move_result(14)  # v14 = ok1
    a.invoke_virtual(m_idx[sym.m_me_rec], 8)
    # Optional holdMs (for drag_and_drop)
    a.move(8, 23)
    a.if_lez(8, "sw_loop_init")
    a.int_to_long(2, 8)
    a.invoke_static(m_idx[sym.m_thread_sleep], 2, 3)
    a.label("sw_loop_init")
    a.const4(13, 1)  # i = 1
    a.label("sw_loop")
    a.if_gt(13, 10, "sw_up")
    a.if_lez(11, "sw_nosleep")
    a.int_to_long(2, 11)
    a.invoke_static(m_idx[sym.m_thread_sleep], 2, 3)
    a.label("sw_nosleep")
    # cx = x1 + ((x2 - x1) * i) / steps
    a.sub_int(8, 19, 17)
    a.mul_int(8, 8, 13)
    a.div_int(8, 8, 10)
    a.add_int(8, 8, 17)
    a.int_to_float(5, 8)
    # cy = y1 + ((y2 - y1) * i) / steps
    a.sub_int(8, 20, 18)
    a.mul_int(8, 8, 13)
    a.div_int(8, 8, 10)
    a.add_int(8, 8, 18)
    a.int_to_float(6, 8)
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(2)
    a.const4(4, 2)  # ACTION_MOVE
    a.const4(7, 0)
    a.invoke_static_range(m_idx[sym.m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[sym.m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 8, 9)
    a.invoke_virtual(m_idx[sym.m_me_rec], 8)
    a.add_int_lit8(13, 13, 1)
    a.goto16("sw_loop")
    a.label("sw_up")
    a.move(8, 19)
    a.int_to_float(5, 8)
    a.move(8, 20)
    a.int_to_float(6, 8)
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(2)
    a.const4(4, 1)  # ACTION_UP
    a.const4(7, 0)
    a.invoke_static_range(m_idx[sym.m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[sym.m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 8, 9)
    a.move_result(15)  # ok2
    a.invoke_virtual(m_idx[sym.m_me_rec], 8)
    a.and_int(14, 14, 15)
    a.if_eqz(14, "sw_ret")
    a.invoke_static(m_idx[sym.m_rec_action])
    a.label("sw_ret")
    a.return_int(14)
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_do_swipe, ACC_PRIVATE | ACC_STATIC, 24, 8, 8, insns)


def _build_do_key(sym: _CtrlSym) -> EncodedMethodSpec:
    """10) `doKey(UiAutomation ua, int code, int meta, int longPressMs) -> int`."""
    # registers=16: v0..v11 locals, v12=ua, v13=code, v14=meta, v15=longPressMs
    t_idx, m_idx = sym.t_idx, sym.m_idx
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[sym.cls_ke])
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(1)  # v1:v2 = downTime
    a.move_wide(3, 1)  # v3:v4 = downTime
    a.const4(5, 0)  # ACTION_DOWN
    a.move(6, 13)
    a.const4(7, 0)  # repeat
    a.move(8, 14)  # meta
    a.invoke_direct_range(m_idx[sym.m_ke_init], 0, 9)
    a.const16(9, _SOURCE_KEYBOARD)
    a.invoke_virtual(m_idx[sym.m_ke_src], 0, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 0, 9)
    a.move_result(10)  # ok1
    a.if_lez(15, "key_up")
    a.int_to_long(3, 15)
    a.invoke_static(m_idx[sym.m_thread_sleep], 3, 4)
    a.label("key_up")
    a.new_instance(0, t_idx[sym.cls_ke])
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(3)  # v3:v4 = upTime
    a.const4(5, 1)  # ACTION_UP
    a.move(6, 13)
    a.const4(7, 0)
    a.move(8, 14)
    a.invoke_direct_range(m_idx[sym.m_ke_init], 0, 9)
    a.const16(9, _SOURCE_KEYBOARD)
    a.invoke_virtual(m_idx[sym.m_ke_src], 0, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[sym.m_ua_inject], 12, 0, 9)
    a.move_result(11)  # ok2
    a.and_int(10, 10, 11)
    a.if_eqz(10, "key_ret")
    a.invoke_static(m_idx[sym.m_rec_action])
    a.label("key_ret")
    a.return_int(10)
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_do_key, ACC_PRIVATE | ACC_STATIC, 16, 4, 9, insns)


def build_core_ops_methods(sym: _CtrlSym) -> list[EncodedMethodSpec]:
    """Build `TspiFastUi` lifecycle, state-lock, dump, and input injection methods (in DEX order)."""
    return [
        _build_clinit(sym),
        _build_record_struct(sym),
        _build_record_action(sym),
        _build_record_toast(sym),
        _build_connect_automation(sym),
        _build_disconnect_automation(sym),
        _build_set_compressed(sym),
        _build_dump_once(sym),
        _build_do_tap(sym),
        _build_do_swipe(sym),
        _build_do_key(sym),
    ]
