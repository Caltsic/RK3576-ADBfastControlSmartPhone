"""Media, text, quiescence-event, and CLI/daemon wire-protocol builders for `TspiFastUi` DEX 035.

Each function emits Dalvik bytecode mirroring the corresponding static method in
`docs/TspiCtrl.java`. Frozen against new commands per `AGENTS.md` Rule 7.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ._dex_asm import (
    ACC_PRIVATE,
    ACC_PUBLIC,
    ACC_STATIC,
    DexMethodAssembler,
    EncodedMethodSpec,
)

if TYPE_CHECKING:
    from ._tspi_ctrl_builder import _CtrlSym

_ACTION_SET_TEXT = 0x200000


def _build_do_shot(sym: _CtrlSym) -> EncodedMethodSpec:
    """11) `doShot(UiAutomation ua, int maxW, int quality, String nonce) -> int`."""
    # registers=14: v0..v9 locals, v10=ua, v11=maxW, v12=quality, v13=nonce
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.invoke_virtual(m_idx[sym.m_ua_shot], 10)
    a.move_result_object(0)  # bmp
    a.if_eqz(0, "sh_null")
    a.invoke_virtual(m_idx[sym.m_bmp_w], 0)
    a.move_result(1)  # origW
    a.invoke_virtual(m_idx[sym.m_bmp_h], 0)
    a.move_result(2)  # origH
    a.move(3, 1)  # outW
    a.move(4, 2)  # outH
    a.if_lez(11, "sh_comp")
    a.if_le(1, 11, "sh_comp")
    a.move(3, 11)  # outW = maxW
    a.mul_int(4, 2, 11)
    a.div_int(4, 4, 1)  # outH = origH * maxW / origW
    a.if_gtz(4, "sh_hout_ok")
    a.const4(4, 1)
    a.label("sh_hout_ok")
    a.const4(5, 1)
    a.invoke_static(m_idx[sym.m_bmp_scale], 0, 3, 4, 5)
    a.move_result_object(5)  # scaled
    a.if_eq(5, 0, "sh_comp")
    a.invoke_virtual(m_idx[sym.m_bmp_rec], 0)
    a.move_object(0, 5)

    a.label("sh_comp")
    a.new_instance(5, t_idx[sym.cls_baos])
    a.const32(6, 32768)
    a.invoke_direct(m_idx[sym.m_baos_init], 5, 6)
    a.sget_object(6, f_idx[sym.f_fmt_jpeg])
    a.invoke_virtual(m_idx[sym.m_bmp_comp], 0, 6, 12, 5)
    a.move_result(7)
    a.invoke_virtual(m_idx[sym.m_bmp_rec], 0)
    a.if_eqz(7, "sh_null")
    a.invoke_virtual(m_idx[sym.m_baos_bytes], 5)
    a.move_result_object(6)  # byte[]
    a.array_length(7, 6)  # blen
    a.const4(8, 2)  # Base64.NO_WRAP
    a.invoke_static(m_idx[sym.m_b64_enc], 6, 8)
    a.move_result_object(8)  # b64 string
    # Print header: TSPI_SHOT_<nonce> <origW> <origH> <outW> <outH> <blen>
    a.new_instance(9, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 9)
    a.const_string(5, s_idx["TSPI_SHOT_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 9, 5)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 9, 13)
    a.const_string(5, s_idx[" "])
    for r in (1, 2, 3, 4, 7):
        a.invoke_virtual(m_idx[sym.m_sb_app_s], 9, 5)
        a.invoke_virtual(m_idx[sym.m_sb_app_i], 9, r)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 9)
    a.move_result_object(9)
    a.sget_object(5, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 5, 9)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 5, 8)
    # Print TSPI_END_<nonce>
    a.new_instance(9, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 9)
    a.const_string(6, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 9, 6)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 9, 13)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 9)
    a.move_result_object(9)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 5, 9)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 5)
    a.const4(0, 1)
    a.return_int(0)
    a.label("sh_null")
    a.const4(0, 0)
    a.return_int(0)
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_do_shot, ACC_PRIVATE | ACC_STATIC, 14, 4, 4, insns)


def _build_do_set_text(sym: _CtrlSym) -> EncodedMethodSpec:
    """12) `doSetText(UiAutomation ua, String b64Text, String nonce) -> int`."""
    # registers=12: v0..v8 locals, v9=ua, v10=b64Text, v11=nonce
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.const4(1, 0)
    a.invoke_static(m_idx[sym.m_b64_dec], 10, 1)
    a.move_result_object(1)  # byte[]
    a.new_instance(0, t_idx[sym.cls_str])
    a.const_string(2, s_idx["UTF-8"])
    a.invoke_direct(m_idx[sym.m_str_from_bytes], 0, 1, 2)  # v0 = decoded UTF-8 text
    a.invoke_virtual(m_idx[sym.m_ua_root], 9)
    a.move_result_object(1)  # root
    a.if_eqz(1, "st_fail")
    a.const4(2, 1)  # FOCUS_INPUT
    a.invoke_virtual(m_idx[sym.m_ani_focus], 1, 2)
    a.move_result_object(2)  # focus
    a.if_eq(2, 1, "st_same_rf")
    a.invoke_virtual(m_idx[sym.m_ani_rec], 1)
    a.label("st_same_rf")
    a.if_eqz(2, "st_fail")
    a.new_instance(3, t_idx[sym.cls_bundle])
    a.invoke_direct(m_idx[sym.m_bundle_init], 3)
    a.const_string(4, s_idx["ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE"])
    a.invoke_virtual(m_idx[sym.m_bundle_putcs], 3, 4, 0)
    a.const32(4, _ACTION_SET_TEXT)
    a.invoke_virtual(m_idx[sym.m_ani_act], 2, 4, 3)
    a.move_result(5)  # ok (0 or 1)
    a.invoke_virtual(m_idx[sym.m_ani_ref], 2)
    a.invoke_virtual(m_idx[sym.m_ani_text], 2)
    a.move_result_object(6)  # CharSequence
    a.invoke_virtual(m_idx[sym.m_ani_rec], 2)
    a.if_nez(6, "st_has_rb")
    a.const_string(6, s_idx[""])
    a.goto16("st_enc_rb")
    a.label("st_has_rb")
    a.invoke_static(m_idx[sym.m_str_valof], 6)
    a.move_result_object(6)
    a.label("st_enc_rb")
    a.const_string(7, s_idx["UTF-8"])
    a.invoke_virtual(m_idx[sym.m_str_bytes], 6, 7)
    a.move_result_object(6)
    a.const4(7, 2)  # Base64.NO_WRAP
    a.invoke_static(m_idx[sym.m_b64_enc], 6, 7)
    a.move_result_object(7)  # rbB64
    # Print TSPI_TEXT_<nonce> <ok> <rbB64>
    a.new_instance(8, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 8)
    a.const_string(4, s_idx["TSPI_TEXT_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 11)
    a.const_string(4, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[sym.m_sb_app_i], 8, 5)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 8)
    a.move_result_object(8)
    a.sget_object(4, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 4, 8)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 4)
    a.if_eqz(5, "st_ret_ok")
    a.invoke_static(m_idx[sym.m_rec_action])
    a.label("st_ret_ok")
    a.const4(0, 1)
    a.return_int(0)
    a.label("st_fail")
    a.const4(0, 0)
    a.return_int(0)
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_do_settext, ACC_PRIVATE | ACC_STATIC, 12, 3, 3, insns)


def _build_drain_events(sym: _CtrlSym) -> EncodedMethodSpec:
    """13) `drainEvents(String nonce)` guarded by `monitor-enter`/`monitor-exit(sLock)`."""
    # registers=13: v0:v1=now, v2:v3=tmpLong, v4:v5=quiet/age, v6=seq/i, v7=8/lim,
    # v8=sb, v9=out, v10=arr/msg, v11=lock, v12=nonce
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.sget_object(11, f_idx[sym.f_s_lock])
    a.monitor_enter(11)
    a.label("ev_try_s")
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(0)  # v0:v1 = now (sampled inside sLock -> guaranteed >= any recorded toast/struct ts)
    a.sget_wide(2, f_idx[sym.f_s_last_ms])
    a.const_wide16(4, 0)
    a.cmp_long(6, 2, 4)
    a.if_gtz(6, "ev_has_s")
    a.const_wide32(4, 99999)
    a.goto16("ev_hdr")
    a.label("ev_has_s")
    a.sub_long(4, 0, 2)  # v4:v5 = now - lastStructMs
    a.label("ev_hdr")
    a.sget(6, f_idx[sym.f_s_seq])
    a.new_instance(8, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 8)
    a.const_string(7, s_idx["TSPI_EVTS_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 12)
    a.const_string(7, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[sym.m_sb_app_j], 8, 4, 5)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[sym.m_sb_app_i], 8, 6)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 8)
    a.move_result_object(8)
    a.sget_object(9, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 9, 8)

    # Emit and clear ring buffer slots <= 5000ms old
    a.const4(6, 0)  # i = 0
    a.const16(7, 8)  # lim = 8
    a.label("ev_loop")
    a.if_ge(6, 7, "ev_end")
    a.sget_object(10, f_idx[sym.f_s_tmsgs])
    a.aget_object(8, 10, 6)  # msg
    a.if_eqz(8, "ev_next")
    # Clear slot immediately
    a.const4(2, 0)  # null
    a.aput_object(2, 10, 6)
    a.sget_object(10, f_idx[sym.f_s_ttimes])
    a.aget_wide(2, 10, 6)  # ts
    a.const_wide16(4, 0)
    a.aput_wide(4, 10, 6)
    a.sub_long(4, 0, 2)  # v4:v5 = age
    a.const_wide16(2, 5000)
    a.cmp_long(10, 4, 2)
    a.if_gtz(10, "ev_next")
    a.const_wide16(2, 0)
    a.cmp_long(10, 4, 2)
    a.if_ltz(10, "ev_next")
    # Print "<age>\t<pkg>\t<msg>"
    a.new_instance(10, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 10)
    a.invoke_virtual(m_idx[sym.m_sb_app_j], 10, 4, 5)
    a.const_string(2, s_idx["\t"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 10, 2)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 10, 8)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 10)
    a.move_result_object(10)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 9, 10)
    a.label("ev_next")
    a.add_int_lit8(6, 6, 1)
    a.goto16("ev_loop")

    a.label("ev_end")
    a.new_instance(8, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 8)
    a.const_string(7, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 8, 12)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 8)
    a.move_result_object(8)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 9, 8)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 9)
    a.label("ev_try_e")
    a.monitor_exit(11)
    a.return_void()
    a.label("ev_catch")
    a.move_exception(0)
    a.monitor_exit(11)
    a.throw(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_drain_evts,
        ACC_PRIVATE | ACC_STATIC,
        13,
        1,
        3,
        insns,
        tries=[(lbl["ev_try_s"], lbl["ev_try_e"], lbl["ev_catch"])],
    )


def _build_is_quiet_since(sym: _CtrlSym) -> EncodedMethodSpec:
    """14) `isQuietSince(int quietMs) -> int` guarded by `sLock`."""
    # registers=9: v0..v6 locals, v7=lock, v8=quietMs
    f_idx, m_idx = sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.sget_object(7, f_idx[sym.f_s_lock])
    a.monitor_enter(7)
    a.label("iq_try_s")
    a.sget_wide(0, f_idx[sym.f_s_last_ms])
    a.const_wide16(2, 0)
    a.cmp_long(4, 0, 2)
    a.if_lez(4, "iq_yes")
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(2)
    a.sub_long(2, 2, 0)  # since
    a.int_to_long(4, 8)  # quietMs as long
    a.cmp_long(6, 2, 4)
    a.if_gez(6, "iq_yes")
    a.const4(0, 0)
    a.goto16("iq_unlock")
    a.label("iq_yes")
    a.const4(0, 1)
    a.label("iq_unlock")
    a.label("iq_try_e")
    a.monitor_exit(7)
    a.return_int(0)
    a.label("iq_catch")
    a.move_exception(0)
    a.monitor_exit(7)
    a.throw(0)
    insns, lbl = a.finalize()
    return EncodedMethodSpec(
        sym.m_is_quiet,
        ACC_PRIVATE | ACC_STATIC,
        9,
        1,
        2,
        insns,
        tries=[(lbl["iq_try_s"], lbl["iq_try_e"], lbl["iq_catch"])],
    )


def _build_do_wait_quiet(sym: _CtrlSym) -> EncodedMethodSpec:
    """15) `doWaitQuiet(int quietMs, int timeoutMs, String nonce) -> void`."""
    # v9=quietMs, v10=timeoutMs, v11=nonce
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    a = DexMethodAssembler()
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(0)  # v0:v1 = start
    a.int_to_long(2, 10)  # v2:v3 = timeoutMs
    a.label("wq_loop")
    a.invoke_static(m_idx[sym.m_is_quiet], 9)
    a.move_result(6)
    a.if_nez(6, "wq_ok")
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(4)
    a.sub_long(4, 4, 0)  # elapsed
    a.cmp_long(6, 4, 2)
    a.if_gez(6, "wq_to")
    a.const_wide16(4, 20)
    a.invoke_static(m_idx[sym.m_thread_sleep], 4, 5)
    a.goto16("wq_loop")
    a.label("wq_ok")
    a.const4(6, 1)
    a.goto16("wq_emit")
    a.label("wq_to")
    a.const4(6, 0)
    a.label("wq_emit")
    a.new_instance(7, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 7)
    a.const_string(8, s_idx["TSPI_OK_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 7, 8)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 7, 11)
    a.const_string(8, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 7, 8)
    a.invoke_virtual(m_idx[sym.m_sb_app_i], 7, 6)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 7)
    a.move_result_object(7)
    a.sget_object(8, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 8, 7)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 8)
    a.return_void()
    insns, _ = a.finalize()
    return EncodedMethodSpec(sym.m_wait_quiet, ACC_PRIVATE | ACC_STATIC, 12, 3, 3, insns)


def _emit_main_arg_parser(a: DexMethodAssembler, sym: _CtrlSym) -> None:
    """Emit CLI argument parsing + `File(outPath)` setup for `main(String[] args)`."""
    s_idx, t_idx, m_idx = sym.s_idx, sym.t_idx, sym.m_idx
    a.const4(7, 1)  # compressed = true
    a.const4(8, 0)  # allWindows = false
    a.const4(9, 0)  # daemonMode = false
    a.const_string(11, s_idx["/dev/tty"])  # outPath (String initially)
    a.const_string(12, s_idx[""])  # nonce
    a.const4(0, 0)  # i = 0
    a.move_object(1, 23)  # args in v1
    a.array_length(2, 1)  # argc
    a.label("arg_loop")
    a.if_ge(0, 2, "arg_done")
    a.aget_object(3, 1, 0)
    a.const_string(4, s_idx["--uncompressed"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_c")
    a.const4(7, 0)
    a.goto16("arg_next")
    a.label("chk_c")
    a.const_string(4, s_idx["--compressed"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_w")
    a.const4(7, 1)
    a.goto16("arg_next")
    a.label("chk_w")
    a.const_string(4, s_idx["--windows"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_d")
    a.const4(8, 1)
    a.goto16("arg_next")
    a.label("chk_d")
    a.const_string(4, s_idx["--daemon"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_p")
    a.const4(9, 1)
    a.add_int_lit8(6, 0, 1)
    a.if_ge(6, 2, "arg_next")
    a.move(0, 6)
    a.aget_object(12, 1, 0)  # nonce
    a.goto16("arg_next")
    a.label("chk_p")
    a.const_string(4, s_idx["-"])
    a.invoke_virtual(m_idx[sym.m_str_sw], 3, 4)
    a.move_result(5)
    a.if_nez(5, "arg_next")
    a.move_object(11, 3)  # outPath
    a.label("arg_next")
    a.add_int_lit8(0, 0, 1)
    a.goto16("arg_loop")

    a.label("arg_done")
    # Convert outPath -> File in v11
    a.move_object(3, 11)
    a.new_instance(11, t_idx[sym.cls_file])
    a.invoke_direct(m_idx[sym.m_file_init], 11, 3)


def _emit_main_daemon_preamble_and_dumps(a: DexMethodAssembler, sym: _CtrlSym) -> None:
    """Emit `UiAutomation` connect, one-shot path, daemon `TSPI_READY`, and `QUIT`/`DUMP_*` commands."""
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx
    # Connect UiAutomation inside outer try so HandlerThread is always cleaned up on failure (H2)
    a.label("try_outer_s")
    a.invoke_static(m_idx[sym.m_connect])
    a.move_result_object(10)  # v10 = ua
    a.if_nez(9, "daemon_start")
    # One-shot mode
    a.invoke_static(m_idx[sym.m_dump_once], 10, 7, 8, 11)
    a.move_result(0)
    a.if_nez(0, "exit_ok")
    a.goto16("exit_null")

    # Daemon mode
    a.label("daemon_start")
    a.sget_object(0, f_idx[sym.f_sys_in])
    a.new_instance(1, t_idx[sym.cls_isr])
    a.invoke_direct(m_idx[sym.m_isr_init], 1, 0)
    a.new_instance(13, t_idx[sym.cls_br])
    a.invoke_direct(m_idx[sym.m_br_init], 13, 1)
    # Emit TSPI_READY_<nonce> <pid> v2
    a.invoke_static(m_idx[sym.m_proc_pid])
    a.move_result(0)
    a.new_instance(1, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 1)
    a.const_string(2, s_idx["TSPI_READY_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 1, 12)
    a.const_string(2, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[sym.m_sb_app_i], 1, 0)
    a.const_string(2, s_idx[" v2"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 1)
    a.move_result_object(1)
    a.sget_object(2, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 2, 1)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 2)

    # Command loop
    a.label("cmd_loop")
    a.invoke_virtual(m_idx[sym.m_br_rl], 13)
    a.move_result_object(0)
    a.if_eqz(0, "exit_ok")  # stdin EOF -> clean exit
    a.invoke_virtual(m_idx[sym.m_str_trim], 0)
    a.move_result_object(0)
    a.invoke_virtual(m_idx[sym.m_str_len], 0)
    a.move_result(1)
    a.if_eqz(1, "cmd_loop")
    a.const_string(1, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_str_split], 0, 1)
    a.move_result_object(14)  # v14 = parts[]
    a.const4(1, 0)
    a.aget_object(15, 14, 1)  # v15 = cmd

    # QUIT
    a.const_string(1, s_idx["QUIT"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_nez(2, "exit_ok")

    # DUMP_C / DUMP_U / DUMP_W_C / DUMP_W_U
    a.const_string(1, s_idx["DUMP_C"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpu")
    a.const4(7, 1)
    a.const4(8, 0)
    a.goto16("run_dump")

    a.label("c_dumpu")
    a.const_string(1, s_idx["DUMP_U"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpwc")
    a.const4(7, 0)
    a.const4(8, 0)
    a.goto16("run_dump")

    a.label("c_dumpwc")
    a.const_string(1, s_idx["DUMP_W_C"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpwu")
    a.const4(7, 1)
    a.const4(8, 1)
    a.goto16("run_dump")

    a.label("c_dumpwu")
    a.const_string(1, s_idx["DUMP_W_U"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_tap")
    a.const4(7, 0)
    a.const4(8, 1)
    a.goto16("run_dump")

    a.label("run_dump")
    a.label("try_req_s")
    a.invoke_static(m_idx[sym.m_dump_once], 10, 7, 8, 11)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    # Emit "\nTSPI_END_<nonce>"
    a.sget_object(1, f_idx[sym.f_sys_out])
    a.const_string(2, s_idx[""])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.new_instance(2, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 2)
    a.move_result_object(2)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.goto16("cmd_loop")


def _emit_main_action_commands(a: DexMethodAssembler, sym: _CtrlSym) -> None:
    """Emit `TAP`, `SWIPE`, `KEY`, `SHOT`, `SET_TEXT`, `EVENTS`, and `WAIT_QUIET` handlers."""
    s_idx, m_idx = sym.s_idx, sym.m_idx

    # TAP x y durMs
    a.label("c_tap")
    a.const_string(1, s_idx["TAP"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_swipe")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(3)  # x
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(4)  # y
    a.const4(1, 3)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(5)  # durMs
    a.invoke_static(m_idx[sym.m_do_tap], 10, 3, 4, 5)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # SWIPE x1 y1 x2 y2 durMs steps holdMs
    a.label("c_swipe")
    a.const_string(1, s_idx["SWIPE"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_key")
    # Put 8 args into contiguous v0..v7 for invoke_static_range!
    a.move_object(0, 10)  # v0 = ua
    for slot in range(1, 8):
        a.const4(8, slot)
        a.aget_object(9, 14, 8)
        a.invoke_static(m_idx[sym.m_int_parse], 9)
        a.move_result(slot)
    a.invoke_static_range(m_idx[sym.m_do_swipe], 0, 8)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # KEY code meta longPressMs
    a.label("c_key")
    a.const_string(1, s_idx["KEY"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_shot")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(4)
    a.const4(1, 3)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(5)
    a.invoke_static(m_idx[sym.m_do_key], 10, 3, 4, 5)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # SHOT maxW quality
    a.label("c_shot")
    a.const_string(1, s_idx["SHOT"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_settext")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(4)
    a.invoke_static(m_idx[sym.m_do_shot], 10, 3, 4, 12)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    a.goto16("cmd_loop")

    # SET_TEXT b64
    a.label("c_settext")
    a.const_string(1, s_idx["SET_TEXT"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_events")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_do_settext], 10, 2, 12)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    a.goto16("cmd_loop")

    # EVENTS
    a.label("c_events")
    a.const_string(1, s_idx["EVENTS"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_waitq")
    a.invoke_static(m_idx[sym.m_drain_evts], 12)
    a.goto16("cmd_loop")

    # WAIT_QUIET quietMs timeoutMs
    a.label("c_waitq")
    a.const_string(1, s_idx["WAIT_QUIET"])
    a.invoke_virtual(m_idx[sym.m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "emit_null")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[sym.m_int_parse], 2)
    a.move_result(4)
    a.invoke_static(m_idx[sym.m_wait_quiet], 3, 4, 12)
    a.goto16("cmd_loop")


def _emit_main_emitters_and_exits(a: DexMethodAssembler, sym: _CtrlSym) -> None:
    """Emit `TSPI_OK`/`TSPI_NULL`/`TSPI_ERR` response writers, catch blocks, and clean exits."""
    s_idx, t_idx, f_idx, m_idx = sym.s_idx, sym.t_idx, sym.f_idx, sym.m_idx

    # Common response emitters
    a.label("emit_ok_int")
    a.new_instance(2, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_OK_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 12)
    a.const_string(3, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_i], 2, 0)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(1, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.goto16("cmd_loop")

    a.label("emit_null")
    a.new_instance(2, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_NULL_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(1, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.label("try_req_e")
    a.goto16("cmd_loop")

    # Request-level catch: print stack trace to stderr + emit TSPI_ERR_<nonce> & exit cleanly
    a.label("catch_req")
    a.move_exception(0)
    a.sget_object(1, f_idx[sym.f_sys_err])
    a.invoke_virtual(m_idx[sym.m_thr_pst], 0, 1)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.sget_object(1, f_idx[sym.f_sys_out])
    a.const_string(2, s_idx[""])
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.new_instance(2, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_ERR_"])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 2)
    a.move_result_object(2)
    a.invoke_virtual(m_idx[sym.m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.label("try_outer_e")
    a.goto16("exit_err")

    a.label("catch_outer")
    a.move_exception(0)
    a.sget_object(1, f_idx[sym.f_sys_err])
    a.invoke_virtual(m_idx[sym.m_thr_pst], 0, 1)
    a.invoke_virtual(m_idx[sym.m_ps_flush], 1)
    a.goto16("exit_err")

    a.label("exit_ok")
    a.invoke_static(m_idx[sym.m_disconn])
    a.sget_object(0, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_flush], 0)
    a.sget_object(0, f_idx[sym.f_sys_err])
    a.invoke_virtual(m_idx[sym.m_ps_flush], 0)
    a.const4(0, 0)
    a.invoke_static(m_idx[sym.m_sys_exit], 0)
    a.return_void()

    a.label("exit_null")
    a.invoke_static(m_idx[sym.m_disconn])
    a.sget_object(0, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_flush], 0)
    a.const4(0, 2)
    a.invoke_static(m_idx[sym.m_sys_exit], 0)
    a.return_void()

    a.label("exit_err")
    a.invoke_static(m_idx[sym.m_disconn])
    a.sget_object(0, f_idx[sym.f_sys_out])
    a.invoke_virtual(m_idx[sym.m_ps_flush], 0)
    a.sget_object(0, f_idx[sym.f_sys_err])
    a.invoke_virtual(m_idx[sym.m_ps_flush], 0)
    a.const4(0, 1)
    a.invoke_static(m_idx[sym.m_sys_exit], 0)
    a.return_void()


def _build_main_method(sym: _CtrlSym) -> EncodedMethodSpec:
    """16) `main(String[] args)`: registers=24 (v0..v22 locals, v23=args), ins=1, outs=8."""
    # Key persistent locals in main (all <=15 except v16..v22 helper ints for SWIPE):
    #   v10 = ua, v11 = outFile, v12 = nonce, v13 = br, v14 = parts (String[]), v15 = cmd (String)
    #   v7 = compressed, v8 = allWindows, v9 = daemonMode
    a = DexMethodAssembler()
    _emit_main_arg_parser(a, sym)
    _emit_main_daemon_preamble_and_dumps(a, sym)
    _emit_main_action_commands(a, sym)
    _emit_main_emitters_and_exits(a, sym)
    insns, lbl = a.finalize()
    # Non-overlapping try ranges: outer1 [try_outer_s..try_req_s), req [try_req_s..try_req_e), outer2 [try_req_e..try_outer_e)
    main_tries = [
        (lbl["try_outer_s"], lbl["try_req_s"], lbl["catch_outer"]),
        (lbl["try_req_s"], lbl["try_req_e"], lbl["catch_req"]),
        (lbl["try_req_e"], lbl["try_outer_e"], lbl["catch_outer"]),
    ]
    return EncodedMethodSpec(sym.m_main, ACC_PUBLIC | ACC_STATIC, 24, 1, 8, insns, tries=main_tries)


def build_protocol_methods(sym: _CtrlSym) -> list[EncodedMethodSpec]:
    """Build `TspiFastUi` media, text, event, and `main` wire-protocol methods (in DEX order)."""
    return [
        _build_do_shot(sym),
        _build_do_set_text(sym),
        _build_drain_events(sym),
        _build_is_quiet_since(sym),
        _build_do_wait_quiet(sym),
        _build_main_method(sym),
    ]
