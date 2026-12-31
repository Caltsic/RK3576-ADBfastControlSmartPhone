"""Pure-Python DEX 035 bytecode builder for `TspiFastUi v2 / TspiCtrl` unified burst daemon.

Generates a tiny (~5-7 KiB), zero-APK, zero-JDK standalone DEX 035 module containing two classes:
  - `TspiFastUi` — unified short-lived burst daemon & one-shot tool over `UiAutomation`
  - `TspiFastUi$EvtListener` — `UiAutomation.OnAccessibilityEventListener` capturing live
    Toast/Snackbar notifications (5 s ring buffer) and structural UI events with a
    Noisy-Node Damper for event-driven quiescence (`WAIT_QUIET`).

Capabilities (all verified on Android 16 / SDK 36 without root or external compiler):
  - `UiAutomation.connect(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)` (never kills TalkBack/etc.)
  - `DUMP_C` / `DUMP_U` — active-window zero-waitForIdle XML dump (backward compatible)
  - `DUMP_W_C` / `DUMP_W_U` — multi-window `getWindowsOnAllDisplays()` + Z-order layer XML dump
  - `TAP <x> <y> <durMs>` — `<15 ms` in-process `MotionEvent` tap / long-press injection
  - `SWIPE <x1> <y1> <x2> <y2> <durMs> <steps> <holdMs>` — smooth in-process swipe / drag-and-drop
  - `KEY <code > <meta> <longPressMs>` — `<10 ms` in-process `KeyEvent` injection
  - `SHOT <maxW> <quality>` — in-process `UiAutomation.takeScreenshot()` + Skia scale & JPEG
  - `SET_TEXT <b64Utf8>` — direct `ACTION_SET_TEXT` + live readback (zero clipboard mutation)
  - `EVENTS` — drain 5 s Toast/Snackbar ring buffer + structural quiet age & event sequence
  - `WAIT_QUIET <quietMs> <timeoutMs>` — in-JVM event-driven quiescence gate (zero ADB polling)
  - `QUIT` — synchronous `disconnect()` + `HandlerThread.quitSafely()` + `System.exit(0)`
"""

from __future__ import annotations

from ._dex_asm import (
    ACC_CONSTRUCTOR,
    ACC_DECLARED_SYNCHRONIZED,
    ACC_FINAL,
    ACC_PRIVATE,
    ACC_PUBLIC,
    ACC_STATIC,
    ClassDefSpec,
    DexMethodAssembler,
    DexSymbolPool,
    EncodedMethodSpec,
)

# Android framework constants
_FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES = 1
_FLAG_RETRIEVE_INTERACTIVE_WINDOWS = 0x40
_SOURCE_KEYBOARD = 257
_SOURCE_TOUCHSCREEN = 4098
_ACTION_SET_TEXT = 0x200000
_TYPE_WINDOW_STATE_CHANGED = 32
_TYPE_NOTIFICATION_STATE_CHANGED = 64
_TYPE_WINDOW_CONTENT_CHANGED = 2048
_TYPE_VIEW_SCROLLED = 4096
_TYPE_ANNOUNCEMENT = 16384


def build_tspi_ctrl_dex() -> bytes:
    """Assemble the standalone two-class `TspiFastUi` v2 / `TspiCtrl` DEX 035 binary."""
    pool = DexSymbolPool()

    # --- Classes & types ---
    cls_self = pool.add_type("LTspiFastUi;")
    cls_evt = pool.add_type("LTspiFastUi$EvtListener;")
    cls_obj = pool.add_type("Ljava/lang/Object;")
    cls_str = pool.add_type("Ljava/lang/String;")
    cls_str_arr = pool.add_type("[Ljava/lang/String;")
    cls_byte_arr = pool.add_type("[B")
    cls_long_arr = pool.add_type("[J")
    cls_cs = pool.add_type("Ljava/lang/CharSequence;")
    cls_sb = pool.add_type("Ljava/lang/StringBuilder;")
    cls_int = pool.add_type("Ljava/lang/Integer;")
    cls_thr = pool.add_type("Ljava/lang/Throwable;")
    cls_sys = pool.add_type("Ljava/lang/System;")
    cls_thread = pool.add_type("Ljava/lang/Thread;")
    cls_file = pool.add_type("Ljava/io/File;")
    cls_is = pool.add_type("Ljava/io/InputStream;")
    cls_os = pool.add_type("Ljava/io/OutputStream;")
    cls_baos = pool.add_type("Ljava/io/ByteArrayOutputStream;")
    cls_reader = pool.add_type("Ljava/io/Reader;")
    cls_isr = pool.add_type("Ljava/io/InputStreamReader;")
    cls_br = pool.add_type("Ljava/io/BufferedReader;")
    cls_ps = pool.add_type("Ljava/io/PrintStream;")
    cls_list = pool.add_type("Ljava/util/List;")

    cls_proc = pool.add_type("Landroid/os/Process;")
    cls_clock = pool.add_type("Landroid/os/SystemClock;")
    cls_ht = pool.add_type("Landroid/os/HandlerThread;")
    cls_looper = pool.add_type("Landroid/os/Looper;")
    cls_bundle = pool.add_type("Landroid/os/Bundle;")
    cls_b64 = pool.add_type("Landroid/util/Base64;")
    cls_sa = pool.add_type("Landroid/util/SparseArray;")
    cls_ua = pool.add_type("Landroid/app/UiAutomation;")
    cls_ua_conn = pool.add_type("Landroid/app/UiAutomationConnection;")
    cls_iua_conn = pool.add_type("Landroid/app/IUiAutomationConnection;")
    cls_ua_listener = pool.add_type("Landroid/app/UiAutomation$OnAccessibilityEventListener;")
    cls_asi = pool.add_type("Landroid/accessibilityservice/AccessibilityServiceInfo;")
    cls_ae = pool.add_type("Landroid/view/accessibility/AccessibilityEvent;")
    cls_ar = pool.add_type("Landroid/view/accessibility/AccessibilityRecord;")
    cls_ani = pool.add_type("Landroid/view/accessibility/AccessibilityNodeInfo;")
    cls_ie = pool.add_type("Landroid/view/InputEvent;")
    cls_me = pool.add_type("Landroid/view/MotionEvent;")
    cls_ke = pool.add_type("Landroid/view/KeyEvent;")
    cls_dmg = pool.add_type("Landroid/hardware/display/DisplayManagerGlobal;")
    cls_disp = pool.add_type("Landroid/view/Display;")
    cls_pt = pool.add_type("Landroid/graphics/Point;")
    cls_bmp = pool.add_type("Landroid/graphics/Bitmap;")
    cls_fmt = pool.add_type("Landroid/graphics/Bitmap$CompressFormat;")
    cls_dumper = pool.add_type("Lcom/android/uiautomator/core/AccessibilityNodeInfoDumper;")

    # --- String constants ---
    for s in (
        "",
        " ",
        " v2",
        "\t",
        "-",
        "UTF-8",
        "TspiCtrl",
        "/dev/tty",
        "--uncompressed",
        "--compressed",
        "--windows",
        "--daemon",
        "QUIT",
        "DUMP_C",
        "DUMP_U",
        "DUMP_W_C",
        "DUMP_W_U",
        "TAP",
        "SWIPE",
        "KEY",
        "SHOT",
        "SET_TEXT",
        "EVENTS",
        "WAIT_QUIET",
        "TSPI_READY_",
        "TSPI_END_",
        "TSPI_NULL_",
        "TSPI_ERR_",
        "TSPI_OK_",
        "TSPI_SHOT_",
        "TSPI_TEXT_",
        "TSPI_EVTS_",
        "ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE",
    ):
        pool.add_string(s)

    # --- Fields ---
    f_sys_in = pool.add_field(cls_sys, "in", cls_is)
    f_sys_out = pool.add_field(cls_sys, "out", cls_ps)
    f_sys_err = pool.add_field(cls_sys, "err", cls_ps)
    f_pt_x = pool.add_field(cls_pt, "x", "I")
    f_pt_y = pool.add_field(cls_pt, "y", "I")
    f_asi_flags = pool.add_field(cls_asi, "flags", "I")
    f_asi_evtypes = pool.add_field(cls_asi, "eventTypes", "I")
    f_fmt_jpeg = pool.add_field(cls_fmt, "JPEG", cls_fmt)

    # Static fields on TspiFastUi
    f_s_lock = pool.add_field(cls_self, "sLock", cls_obj)
    f_s_ht = pool.add_field(cls_self, "sHandlerThread", cls_ht)
    f_s_ua = pool.add_field(cls_self, "sUa", cls_ua)
    f_s_last_ms = pool.add_field(cls_self, "sLastStructMs", "J")
    f_s_seq = pool.add_field(cls_self, "sEventSeq", "I")
    f_s_burst_ms = pool.add_field(cls_self, "sBurstStartMs", "J")
    f_s_burst_cnt = pool.add_field(cls_self, "sBurstCount", "I")
    f_s_ttimes = pool.add_field(cls_self, "sToastTimes", cls_long_arr)
    f_s_tmsgs = pool.add_field(cls_self, "sToastMsgs", cls_str_arr)
    f_s_thead = pool.add_field(cls_self, "sToastHead", "I")

    # --- External Methods ---
    m_obj_init = pool.add_method(cls_obj, "<init>", "V")
    m_str_eq = pool.add_method(cls_str, "equals", "Z", (cls_obj,))
    m_str_sw = pool.add_method(cls_str, "startsWith", "Z", (cls_str,))
    m_str_split = pool.add_method(cls_str, "split", cls_str_arr, (cls_str,))
    m_str_trim = pool.add_method(cls_str, "trim", cls_str)
    m_str_len = pool.add_method(cls_str, "length", "I")
    m_str_rep = pool.add_method(cls_str, "replace", cls_str, ("C", "C"))
    m_str_valof = pool.add_method(cls_str, "valueOf", cls_str, (cls_obj,))
    m_str_bytes = pool.add_method(cls_str, "getBytes", cls_byte_arr, (cls_str,))
    m_str_from_bytes = pool.add_method(cls_str, "<init>", "V", (cls_byte_arr, cls_str))
    m_int_parse = pool.add_method(cls_int, "parseInt", "I", (cls_str,))

    m_sb_init = pool.add_method(cls_sb, "<init>", "V")
    m_sb_app_s = pool.add_method(cls_sb, "append", cls_sb, (cls_str,))
    m_sb_app_o = pool.add_method(cls_sb, "append", cls_sb, (cls_obj,))
    m_sb_app_i = pool.add_method(cls_sb, "append", cls_sb, ("I",))
    m_sb_app_j = pool.add_method(cls_sb, "append", cls_sb, ("J",))
    m_sb_len = pool.add_method(cls_sb, "length", "I")
    m_sb_tostr = pool.add_method(cls_sb, "toString", cls_str)

    m_thr_pst = pool.add_method(cls_thr, "printStackTrace", "V", (cls_ps,))
    m_sys_exit = pool.add_method(cls_sys, "exit", "V", ("I",))
    m_thread_sleep = pool.add_method(cls_thread, "sleep", "V", ("J",))
    m_file_init = pool.add_method(cls_file, "<init>", "V", (cls_str,))
    m_isr_init = pool.add_method(cls_isr, "<init>", "V", (cls_is,))
    m_br_init = pool.add_method(cls_br, "<init>", "V", (cls_reader,))
    m_br_rl = pool.add_method(cls_br, "readLine", cls_str)
    m_ps_pln = pool.add_method(cls_ps, "println", "V", (cls_str,))
    m_ps_flush = pool.add_method(cls_ps, "flush", "V")
    m_baos_init = pool.add_method(cls_baos, "<init>", "V", ("I",))
    m_baos_bytes = pool.add_method(cls_baos, "toByteArray", cls_byte_arr)
    m_list_size = pool.add_method(cls_list, "size", "I")
    m_list_get = pool.add_method(cls_list, "get", cls_obj, ("I",))

    m_proc_pid = pool.add_method(cls_proc, "myPid", "I")
    m_clock_up = pool.add_method(cls_clock, "uptimeMillis", "J")
    m_ht_init = pool.add_method(cls_ht, "<init>", "V", (cls_str,))
    m_ht_start = pool.add_method(cls_ht, "start", "V")
    m_ht_looper = pool.add_method(cls_ht, "getLooper", cls_looper)
    m_ht_quit = pool.add_method(cls_ht, "quitSafely", "Z")
    m_looper_prep = pool.add_method(cls_looper, "prepareMainLooper", "V")
    m_bundle_init = pool.add_method(cls_bundle, "<init>", "V")
    m_bundle_putcs = pool.add_method(cls_bundle, "putCharSequence", "V", (cls_str, cls_cs))
    m_b64_enc = pool.add_method(cls_b64, "encodeToString", cls_str, (cls_byte_arr, "I"))
    m_b64_dec = pool.add_method(cls_b64, "decode", cls_byte_arr, (cls_str, "I"))
    m_sa_size = pool.add_method(cls_sa, "size", "I")
    m_sa_get = pool.add_method(cls_sa, "get", cls_obj, ("I",))

    m_uaconn_init = pool.add_method(cls_ua_conn, "<init>", "V")
    m_ua_init = pool.add_method(cls_ua, "<init>", "V", (cls_looper, cls_iua_conn))
    m_ua_conn0 = pool.add_method(cls_ua, "connect", "V")
    m_ua_conn1 = pool.add_method(cls_ua, "connect", "V", ("I",))
    m_ua_disconn = pool.add_method(cls_ua, "disconnect", "V")
    m_ua_getsi = pool.add_method(cls_ua, "getServiceInfo", cls_asi)
    m_ua_setsi = pool.add_method(cls_ua, "setServiceInfo", "V", (cls_asi,))
    m_ua_setlst = pool.add_method(cls_ua, "setOnAccessibilityEventListener", "V", (cls_ua_listener,))
    m_ua_root = pool.add_method(cls_ua, "getRootInActiveWindow", cls_ani)
    m_ua_wins = pool.add_method(cls_ua, "getWindowsOnAllDisplays", cls_sa)
    m_ua_inject = pool.add_method(cls_ua, "injectInputEvent", "Z", (cls_ie, "Z"))
    m_ua_shot = pool.add_method(cls_ua, "takeScreenshot", cls_bmp)

    m_ae_type = pool.add_method(cls_ae, "getEventType", "I")
    m_ae_pkg = pool.add_method(cls_ae, "getPackageName", cls_cs)
    m_ae_text = pool.add_method(cls_ar, "getText", cls_list)
    m_ani_focus = pool.add_method(cls_ani, "findFocus", cls_ani, ("I",))
    m_ani_act = pool.add_method(cls_ani, "performAction", "Z", ("I", cls_bundle))
    m_ani_ref = pool.add_method(cls_ani, "refresh", "Z")
    m_ani_text = pool.add_method(cls_ani, "getText", cls_cs)
    m_ani_rec = pool.add_method(cls_ani, "recycle", "V")

    m_me_obtain = pool.add_method(cls_me, "obtain", cls_me, ("J", "J", "I", "F", "F", "I"))
    m_me_src = pool.add_method(cls_me, "setSource", "V", ("I",))
    m_me_rec = pool.add_method(cls_me, "recycle", "V")
    m_ke_init = pool.add_method(cls_ke, "<init>", "V", ("J", "J", "I", "I", "I", "I"))
    m_ke_src = pool.add_method(cls_ke, "setSource", "V", ("I",))

    m_dmg_inst = pool.add_method(cls_dmg, "getInstance", cls_dmg)
    m_dmg_disp = pool.add_method(cls_dmg, "getRealDisplay", cls_disp, ("I",))
    m_disp_rot = pool.add_method(cls_disp, "getRotation", "I")
    m_disp_size = pool.add_method(cls_disp, "getRealSize", "V", (cls_pt,))
    m_pt_init = pool.add_method(cls_pt, "<init>", "V")

    m_bmp_w = pool.add_method(cls_bmp, "getWidth", "I")
    m_bmp_h = pool.add_method(cls_bmp, "getHeight", "I")
    m_bmp_scale = pool.add_method(cls_bmp, "createScaledBitmap", cls_bmp, (cls_bmp, "I", "I", "Z"))
    m_bmp_comp = pool.add_method(cls_bmp, "compress", "Z", (cls_fmt, "I", cls_os))
    m_bmp_rec = pool.add_method(cls_bmp, "recycle", "V")

    m_dump_win = pool.add_method(cls_dumper, "dumpWindowToFile", "V", (cls_ani, cls_file, "I", "I", "I"))
    m_dump_wins = pool.add_method(cls_dumper, "dumpWindowsToFile", "V", (cls_sa, cls_file, cls_dmg))

    # --- Internal methods ---
    m_evt_init = pool.add_method(cls_evt, "<init>", "V")
    m_evt_on = pool.add_method(cls_evt, "onAccessibilityEvent", "V", (cls_ae,))

    m_clinit = pool.add_method(cls_self, "<clinit>", "V")
    m_rec_struct = pool.add_method(cls_self, "recordStruct", "V", ("I", "J"))
    m_rec_action = pool.add_method(cls_self, "recordAction", "V")
    m_rec_toast = pool.add_method(cls_self, "recordToast", "V", ("J", cls_str, cls_str))
    m_connect = pool.add_method(cls_self, "connectAutomation", cls_ua)
    m_disconn = pool.add_method(cls_self, "disconnectAutomation", "V")
    m_set_comp = pool.add_method(cls_self, "setCompressed", "V", (cls_ua, "Z"))
    m_dump_once = pool.add_method(cls_self, "dumpOnce", "I", (cls_ua, "Z", "Z", cls_file))
    m_do_tap = pool.add_method(cls_self, "doTap", "I", (cls_ua, "I", "I", "I"))
    m_do_swipe = pool.add_method(cls_self, "doSwipe", "I", (cls_ua, "I", "I", "I", "I", "I", "I", "I"))
    m_do_key = pool.add_method(cls_self, "doKey", "I", (cls_ua, "I", "I", "I"))
    m_do_shot = pool.add_method(cls_self, "doShot", "I", (cls_ua, "I", "I", cls_str))
    m_do_settext = pool.add_method(cls_self, "doSetText", "I", (cls_ua, cls_str, cls_str))
    m_drain_evts = pool.add_method(cls_self, "drainEvents", "V", (cls_str,))
    m_is_quiet = pool.add_method(cls_self, "isQuietSince", "I", ("I",))
    m_wait_quiet = pool.add_method(cls_self, "doWaitQuiet", "V", ("I", "I", cls_str))
    m_main = pool.add_method(cls_self, "main", "V", (cls_str_arr,))

    pool.freeze()
    s_idx, t_idx, f_idx, m_idx = pool.s_idx, pool.t_idx, pool.f_idx, pool.m_idx

    # =========================================================================
    # Class 1: TspiFastUi$EvtListener
    # =========================================================================
    a = DexMethodAssembler()
    a.invoke_direct(m_idx[m_obj_init], 0)
    a.return_void()
    insns_evt_init, _ = a.finalize()

    # onAccessibilityEvent(AccessibilityEvent ev): registers=9 (v0..v6 locals, v7=this, v8=ev), ins=2, outs=4
    a = DexMethodAssembler()
    a.label("try_s")
    a.if_eqz(8, "done")
    a.invoke_virtual(m_idx[m_ae_type], 8)
    a.move_result(0)  # v0 = etype
    a.const_int(1, _TYPE_WINDOW_STATE_CHANGED)
    a.if_eq(0, 1, "do_struct")
    a.const_int(1, _TYPE_VIEW_SCROLLED)
    a.if_eq(0, 1, "do_struct")
    a.const_int(1, _TYPE_WINDOW_CONTENT_CHANGED)
    a.if_eq(0, 1, "do_struct")
    a.const_int(1, _TYPE_NOTIFICATION_STATE_CHANGED)
    a.if_eq(0, 1, "do_toast")
    a.const_int(1, _TYPE_ANNOUNCEMENT)
    a.if_eq(0, 1, "do_toast")
    a.goto16("done")

    a.label("do_struct")
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(1)  # v1:v2 = now
    a.invoke_static(m_idx[m_rec_struct], 0, 1, 2)
    a.goto16("done")

    a.label("do_toast")
    a.invoke_virtual(m_idx[m_ae_text], 8)
    a.move_result_object(3)  # v3 = List
    a.if_eqz(3, "done")
    a.invoke_interface(m_idx[m_list_size], 3)
    a.move_result(4)  # v4 = size
    a.if_lez(4, "done")
    a.new_instance(5, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 5)
    a.const4(6, 0)  # i = 0
    a.label("t_loop")
    a.if_ge(6, 4, "t_end")
    a.invoke_interface(m_idx[m_list_get], 3, 6)
    a.move_result_object(1)
    a.if_eqz(1, "t_next")
    a.invoke_virtual(m_idx[m_sb_len], 5)
    a.move_result(2)
    a.if_eqz(2, "t_nosp")
    a.const_string(2, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 5, 2)
    a.label("t_nosp")
    a.invoke_virtual(m_idx[m_sb_app_o], 5, 1)
    a.label("t_next")
    a.add_int_lit8(6, 6, 1)
    a.goto16("t_loop")

    a.label("t_end")
    a.invoke_virtual(m_idx[m_sb_tostr], 5)
    a.move_result_object(5)  # v5 = msg
    a.const16(1, 10)  # '\n'
    a.const16(2, 32)  # ' '
    a.invoke_virtual(m_idx[m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.const16(1, 13)  # '\r'
    a.invoke_virtual(m_idx[m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.const16(1, 9)  # '\t'
    a.invoke_virtual(m_idx[m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.invoke_virtual(m_idx[m_str_trim], 5)
    a.move_result_object(5)
    a.invoke_virtual(m_idx[m_str_len], 5)
    a.move_result(6)
    a.if_eqz(6, "done")
    a.invoke_virtual(m_idx[m_ae_pkg], 8)
    a.move_result_object(3)
    a.if_nez(3, "has_pkg")
    a.const_string(4, s_idx[""])
    a.goto16("got_pkg")
    a.label("has_pkg")
    a.invoke_static(m_idx[m_str_valof], 3)
    a.move_result_object(4)
    a.label("got_pkg")
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(1)  # v1:v2 = now
    a.invoke_static(m_idx[m_rec_toast], 1, 2, 4, 5)
    a.label("try_e")
    a.label("done")
    a.return_void()
    a.label("catch")
    a.move_exception(0)
    a.return_void()
    insns_evt_on, lbl_evt = a.finalize()

    evt_cls = ClassDefSpec(
        cls=cls_evt,
        access_flags=ACC_PUBLIC | ACC_FINAL,
        superclass=cls_obj,
        interfaces=(cls_ua_listener,),
        methods=[
            EncodedMethodSpec(m_evt_init, ACC_PUBLIC | ACC_CONSTRUCTOR, 1, 1, 1, insns_evt_init),
            EncodedMethodSpec(
                m_evt_on,
                ACC_PUBLIC,
                9,
                2,
                4,
                insns_evt_on,
                tries=[(lbl_evt["try_s"], lbl_evt["try_e"], lbl_evt["catch"])],
                virtual=True,
            ),
        ],
    )

    # =========================================================================
    # Class 2: TspiFastUi
    # =========================================================================
    # 1) <clinit>()V: init dedicated monitor lock + 8-slot toast ring buffers
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[cls_obj])
    a.invoke_direct(m_idx[m_obj_init], 0)
    a.sput_object(0, f_idx[f_s_lock])
    a.const16(0, 8)
    a.new_array(1, 0, t_idx[cls_long_arr])
    a.sput_object(1, f_idx[f_s_ttimes])
    a.new_array(1, 0, t_idx[cls_str_arr])
    a.sput_object(1, f_idx[f_s_tmsgs])
    a.return_void()
    insns_clinit, _ = a.finalize()

    # 2) recordStruct(int etype, long now) guarded by monitor-enter/exit(sLock)
    # registers=10: v0..v5 locals, v6=lock, v7=etype, v8:v9=now
    a = DexMethodAssembler()
    a.sget_object(6, f_idx[f_s_lock])
    a.monitor_enter(6)
    a.label("rs_try_s")
    a.const_int(0, _TYPE_WINDOW_CONTENT_CHANGED)
    a.if_ne(7, 0, "hard_struct")
    # Inter-event noisy-node damper for continuous TYPE_WINDOW_CONTENT_CHANGED tickers:
    # sBurstStartMs tracks the previous content-changed timestamp. Continuous ticks (gap <= 300ms)
    # advance sBurstStartMs and stay damped after 3 events so WAIT_QUIET is never starved by 5-60Hz tickers.
    a.sget_wide(0, f_idx[f_s_burst_ms])
    a.sub_long(2, 8, 0)  # v2:v3 = now - lastContentMs
    a.sput_wide(8, f_idx[f_s_burst_ms])
    a.const_wide16(4, 300)
    a.cmp_long(0, 2, 4)
    a.if_gtz(0, "new_burst")
    a.sget(0, f_idx[f_s_burst_cnt])
    a.const4(1, 3)
    a.if_ge(0, 1, "rs_unlock")
    a.add_int_lit8(0, 0, 1)
    a.sput(0, f_idx[f_s_burst_cnt])
    a.goto16("update_s")
    a.label("new_burst")
    a.const4(0, 1)
    a.sput(0, f_idx[f_s_burst_cnt])
    a.goto16("update_s")
    a.label("hard_struct")
    a.const_wide16(0, 0)
    a.sput_wide(0, f_idx[f_s_burst_ms])
    a.const4(0, 0)
    a.sput(0, f_idx[f_s_burst_cnt])
    a.label("update_s")
    a.sput_wide(8, f_idx[f_s_last_ms])
    a.sget(0, f_idx[f_s_seq])
    a.add_int_lit8(0, 0, 1)
    a.sput(0, f_idx[f_s_seq])
    a.label("rs_unlock")
    a.label("rs_try_e")
    a.monitor_exit(6)
    a.return_void()
    a.label("rs_catch")
    a.move_exception(0)
    a.monitor_exit(6)
    a.throw(0)
    insns_rec_struct, lbl_rs = a.finalize()

    # 2b) recordAction()V: stamp sLastStructMs on injected tap/swipe/key/set_text so WAIT_QUIET never returns in 3ms
    # registers=5: v0:v1=now, v2=lock, v3:v4=zero/tmp
    a = DexMethodAssembler()
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(0)
    a.sget_object(2, f_idx[f_s_lock])
    a.monitor_enter(2)
    a.label("ra_try_s")
    a.sput_wide(0, f_idx[f_s_last_ms])
    a.const_wide16(3, 0)
    a.sput_wide(3, f_idx[f_s_burst_ms])
    a.const4(3, 0)
    a.sput(3, f_idx[f_s_burst_cnt])
    a.label("ra_try_e")
    a.monitor_exit(2)
    a.return_void()
    a.label("ra_catch")
    a.move_exception(3)
    a.monitor_exit(2)
    a.throw(3)
    insns_rec_action, lbl_ra = a.finalize()

    # 3) recordToast(long now, String pkg, String msg) guarded by monitor-enter/exit(sLock)
    # registers=10: v0..v4 locals, v5=lock, v6:v7=now, v8=pkg, v9=msg
    a = DexMethodAssembler()
    a.sget_object(5, f_idx[f_s_lock])
    a.monitor_enter(5)
    a.label("rt_try_s")
    a.sget(0, f_idx[f_s_thead])
    a.sget_object(1, f_idx[f_s_ttimes])
    a.aput_wide(6, 1, 0)
    a.new_instance(2, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 2)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 8)
    a.const_string(3, s_idx["\t"])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 9)
    a.invoke_virtual(m_idx[m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(3, f_idx[f_s_tmsgs])
    a.aput_object(2, 3, 0)
    a.add_int_lit8(0, 0, 1)
    a.and_int_lit8(0, 0, 7)
    a.sput(0, f_idx[f_s_thead])
    a.label("rt_try_e")
    a.monitor_exit(5)
    a.return_void()
    a.label("rt_catch")
    a.move_exception(0)
    a.monitor_exit(5)
    a.throw(0)
    insns_rec_toast, lbl_rt = a.finalize()

    # 4) connectAutomation() -> UiAutomation
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[cls_ht])
    a.const_string(1, s_idx["TspiCtrl"])
    a.invoke_direct(m_idx[m_ht_init], 0, 1)
    a.invoke_virtual(m_idx[m_ht_start], 0)
    a.sput_object(0, f_idx[f_s_ht])
    a.invoke_static(m_idx[m_looper_prep])
    a.invoke_virtual(m_idx[m_ht_looper], 0)
    a.move_result_object(1)
    a.new_instance(2, t_idx[cls_ua_conn])
    a.invoke_direct(m_idx[m_uaconn_init], 2)
    a.new_instance(0, t_idx[cls_ua])
    a.invoke_direct(m_idx[m_ua_init], 0, 1, 2)
    a.sput_object(0, f_idx[f_s_ua])
    a.label("c_try_s")
    a.const4(1, _FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
    a.invoke_virtual(m_idx[m_ua_conn1], 0, 1)
    a.label("c_try_e")
    a.goto16("c_ok")
    a.label("c_catch")
    a.move_exception(1)
    a.invoke_virtual(m_idx[m_ua_conn0], 0)
    a.label("c_ok")
    # Configure interactive windows + all accessibility events + listener
    a.label("si_try_s")
    a.invoke_virtual(m_idx[m_ua_getsi], 0)
    a.move_result_object(1)
    a.if_eqz(1, "si_skip")
    a.iget(2, 1, f_idx[f_asi_flags])
    a.const16(3, _FLAG_RETRIEVE_INTERACTIVE_WINDOWS)
    a.or_int(2, 2, 3)
    a.iput(2, 1, f_idx[f_asi_flags])
    a.const4(2, -1)
    a.iput(2, 1, f_idx[f_asi_evtypes])
    a.invoke_virtual(m_idx[m_ua_setsi], 0, 1)
    a.label("si_skip")
    a.new_instance(1, t_idx[cls_evt])
    a.invoke_direct(m_idx[m_evt_init], 1)
    a.invoke_virtual(m_idx[m_ua_setlst], 0, 1)
    a.label("si_try_e")
    a.goto16("c_ret")
    a.label("si_catch")
    a.move_exception(1)
    a.label("c_ret")
    a.return_object(0)
    insns_connect, lbl_conn = a.finalize()

    # 5) disconnectAutomation()V
    a = DexMethodAssembler()
    a.sget_object(0, f_idx[f_s_ua])
    a.if_eqz(0, "d_ht")
    a.label("d1_s")
    a.invoke_virtual(m_idx[m_ua_disconn], 0)
    a.label("d1_e")
    a.goto16("d_ht")
    a.label("d1_c")
    a.move_exception(1)
    a.label("d_ht")
    a.sget_object(0, f_idx[f_s_ht])
    a.if_eqz(0, "d_ret")
    a.label("d2_s")
    a.invoke_virtual(m_idx[m_ht_quit], 0)
    a.label("d2_e")
    a.goto16("d_ret")
    a.label("d2_c")
    a.move_exception(1)
    a.label("d_ret")
    a.return_void()
    insns_disconn, lbl_dis = a.finalize()

    # 6) setCompressed(UiAutomation ua, boolean compressed): v4=ua, v5=compressed
    a = DexMethodAssembler()
    a.invoke_virtual(m_idx[m_ua_getsi], 4)
    a.move_result_object(0)
    a.if_eqz(0, "sc_ret")
    a.iget(1, 0, f_idx[f_asi_flags])
    a.const16(2, _FLAG_RETRIEVE_INTERACTIVE_WINDOWS)
    a.or_int(1, 1, 2)
    a.if_eqz(5, "sc_uncomp")
    a.const4(2, -3)  # ~2 (clear FLAG_INCLUDE_NOT_IMPORTANT_VIEWS)
    a.and_int(1, 1, 2)
    a.goto16("sc_put")
    a.label("sc_uncomp")
    a.or_int_lit8(1, 1, 2)
    a.label("sc_put")
    a.iput(1, 0, f_idx[f_asi_flags])
    a.invoke_virtual(m_idx[m_ua_setsi], 4, 0)
    a.label("sc_ret")
    a.return_void()
    insns_set_comp, _ = a.finalize()

    # 7) dumpOnce(UiAutomation ua, boolean compressed, boolean allWindows, File outFile) -> int
    # registers=12: v0..v7 locals, v8=ua, v9=compressed, v10=allWindows, v11=outFile
    a = DexMethodAssembler()
    a.invoke_static(m_idx[m_set_comp], 8, 9)
    a.if_eqz(10, "active_only")
    a.label("mw_try_s")
    a.invoke_virtual(m_idx[m_ua_wins], 8)
    a.move_result_object(0)
    a.if_eqz(0, "active_only")
    a.invoke_virtual(m_idx[m_sa_size], 0)
    a.move_result(1)
    a.if_lez(1, "active_only")
    # Ensure display 0 actually has >= 1 window before dumping; else fall back to active_only retry
    a.const4(2, 0)
    a.invoke_virtual(m_idx[m_sa_get], 0, 2)
    a.move_result_object(1)
    a.if_eqz(1, "active_only")
    a.check_cast(1, t_idx[cls_list])
    a.invoke_interface(m_idx[m_list_size], 1)
    a.move_result(2)
    a.if_lez(2, "active_only")
    a.invoke_static(m_idx[m_dmg_inst])
    a.move_result_object(2)
    a.invoke_static(m_idx[m_dump_wins], 0, 11, 2)
    a.const4(0, 1)
    a.return_int(0)
    a.label("mw_try_e")
    a.label("mw_catch")
    a.move_exception(0)

    a.label("active_only")
    a.const4(0, 0)  # attempt = 0
    a.const4(1, 4)  # max_attempts = 4
    a.label("r_loop")
    a.invoke_virtual(m_idx[m_ua_root], 8)
    a.move_result_object(2)  # root
    a.if_nez(2, "have_root")
    a.add_int_lit8(0, 0, 1)
    a.if_ge(0, 1, "ret_null")
    a.const_wide16(4, 60)
    a.invoke_static(m_idx[m_thread_sleep], 4, 5)
    a.goto16("r_loop")

    a.label("have_root")
    a.invoke_static(m_idx[m_dmg_inst])
    a.move_result_object(3)
    a.const4(4, 0)
    a.invoke_virtual(m_idx[m_dmg_disp], 3, 4)
    a.move_result_object(3)
    a.invoke_virtual(m_idx[m_disp_rot], 3)
    a.move_result(4)  # rot
    a.new_instance(5, t_idx[cls_pt])
    a.invoke_direct(m_idx[m_pt_init], 5)
    a.invoke_virtual(m_idx[m_disp_size], 3, 5)
    a.iget(6, 5, f_idx[f_pt_x])  # width
    a.iget(7, 5, f_idx[f_pt_y])  # height
    a.invoke_static(m_idx[m_dump_win], 2, 11, 4, 6, 7)
    a.const4(0, 1)
    a.return_int(0)
    a.label("ret_null")
    a.const4(0, 0)
    a.return_int(0)
    insns_dump, lbl_dump = a.finalize()

    # 8) doTap(UiAutomation ua, int x, int y, int durMs) -> int
    # registers=16: v0..v11 locals, v12=ua, v13=x, v14=y, v15=durMs
    a = DexMethodAssembler()
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(0)  # v0:v1 = downTime
    a.move_wide(2, 0)  # v2:v3 = downTime
    a.const4(4, 0)  # ACTION_DOWN
    a.int_to_float(5, 13)
    a.int_to_float(6, 14)
    a.const4(7, 0)  # metaState
    a.invoke_static_range(m_idx[m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 8, 9)
    a.move_result(10)  # ok1
    a.invoke_virtual(m_idx[m_me_rec], 8)
    a.if_lez(15, "tap_up")
    a.int_to_long(2, 15)
    a.invoke_static(m_idx[m_thread_sleep], 2, 3)
    a.label("tap_up")
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(2)  # v2:v3 = upTime
    a.const4(4, 1)  # ACTION_UP
    a.invoke_static_range(m_idx[m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 8, 9)
    a.move_result(11)  # ok2
    a.invoke_virtual(m_idx[m_me_rec], 8)
    a.and_int(10, 10, 11)
    a.if_eqz(10, "tap_ret")
    a.invoke_static(m_idx[m_rec_action])
    a.label("tap_ret")
    a.return_int(10)
    insns_tap, _ = a.finalize()

    # 9) doSwipe(UiAutomation ua, int x1, int y1, int x2, int y2, int durMs, int steps, int holdMs) -> int
    # registers=24: v0..v15 locals, v16=ua, v17=x1, v18=y1, v19=x2, v20=y2, v21=durMs, v22=steps, v23=holdMs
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
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(0)  # v0:v1 = downTime
    a.move_wide(2, 0)
    a.const4(4, 0)
    a.move(8, 17)
    a.int_to_float(5, 8)
    a.move(8, 18)
    a.int_to_float(6, 8)
    a.const4(7, 0)
    a.invoke_static_range(m_idx[m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 8, 9)
    a.move_result(14)  # v14 = ok1
    a.invoke_virtual(m_idx[m_me_rec], 8)
    # Optional holdMs (for drag_and_drop)
    a.move(8, 23)
    a.if_lez(8, "sw_loop_init")
    a.int_to_long(2, 8)
    a.invoke_static(m_idx[m_thread_sleep], 2, 3)
    a.label("sw_loop_init")
    a.const4(13, 1)  # i = 1
    a.label("sw_loop")
    a.if_gt(13, 10, "sw_up")
    a.if_lez(11, "sw_nosleep")
    a.int_to_long(2, 11)
    a.invoke_static(m_idx[m_thread_sleep], 2, 3)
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
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(2)
    a.const4(4, 2)  # ACTION_MOVE
    a.const4(7, 0)
    a.invoke_static_range(m_idx[m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 8, 9)
    a.invoke_virtual(m_idx[m_me_rec], 8)
    a.add_int_lit8(13, 13, 1)
    a.goto16("sw_loop")
    a.label("sw_up")
    a.move(8, 19)
    a.int_to_float(5, 8)
    a.move(8, 20)
    a.int_to_float(6, 8)
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(2)
    a.const4(4, 1)  # ACTION_UP
    a.const4(7, 0)
    a.invoke_static_range(m_idx[m_me_obtain], 0, 8)
    a.move_result_object(8)
    a.const16(9, _SOURCE_TOUCHSCREEN)
    a.invoke_virtual(m_idx[m_me_src], 8, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 8, 9)
    a.move_result(15)  # ok2
    a.invoke_virtual(m_idx[m_me_rec], 8)
    a.and_int(14, 14, 15)
    a.if_eqz(14, "sw_ret")
    a.invoke_static(m_idx[m_rec_action])
    a.label("sw_ret")
    a.return_int(14)
    insns_swipe, _ = a.finalize()

    # 10) doKey(UiAutomation ua, int code, int meta, int longPressMs) -> int
    # registers=16: v0..v11 locals, v12=ua, v13=code, v14=meta, v15=longPressMs
    a = DexMethodAssembler()
    a.new_instance(0, t_idx[cls_ke])
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(1)  # v1:v2 = downTime
    a.move_wide(3, 1)  # v3:v4 = downTime
    a.const4(5, 0)  # ACTION_DOWN
    a.move(6, 13)
    a.const4(7, 0)  # repeat
    a.move(8, 14)  # meta
    a.invoke_direct_range(m_idx[m_ke_init], 0, 9)
    a.const16(9, _SOURCE_KEYBOARD)
    a.invoke_virtual(m_idx[m_ke_src], 0, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 0, 9)
    a.move_result(10)  # ok1
    a.if_lez(15, "key_up")
    a.int_to_long(3, 15)
    a.invoke_static(m_idx[m_thread_sleep], 3, 4)
    a.label("key_up")
    a.new_instance(0, t_idx[cls_ke])
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(3)  # v3:v4 = upTime
    a.const4(5, 1)  # ACTION_UP
    a.move(6, 13)
    a.const4(7, 0)
    a.move(8, 14)
    a.invoke_direct_range(m_idx[m_ke_init], 0, 9)
    a.const16(9, _SOURCE_KEYBOARD)
    a.invoke_virtual(m_idx[m_ke_src], 0, 9)
    a.const4(9, 1)
    a.invoke_virtual(m_idx[m_ua_inject], 12, 0, 9)
    a.move_result(11)  # ok2
    a.and_int(10, 10, 11)
    a.if_eqz(10, "key_ret")
    a.invoke_static(m_idx[m_rec_action])
    a.label("key_ret")
    a.return_int(10)
    insns_key, _ = a.finalize()

    # 11) doShot(UiAutomation ua, int maxW, int quality, String nonce) -> int
    # registers=14: v0..v9 locals, v10=ua, v11=maxW, v12=quality, v13=nonce
    a = DexMethodAssembler()
    a.invoke_virtual(m_idx[m_ua_shot], 10)
    a.move_result_object(0)  # bmp
    a.if_eqz(0, "sh_null")
    a.invoke_virtual(m_idx[m_bmp_w], 0)
    a.move_result(1)  # origW
    a.invoke_virtual(m_idx[m_bmp_h], 0)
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
    a.invoke_static(m_idx[m_bmp_scale], 0, 3, 4, 5)
    a.move_result_object(5)  # scaled
    a.if_eq(5, 0, "sh_comp")
    a.invoke_virtual(m_idx[m_bmp_rec], 0)
    a.move_object(0, 5)

    a.label("sh_comp")
    a.new_instance(5, t_idx[cls_baos])
    a.const32(6, 32768)
    a.invoke_direct(m_idx[m_baos_init], 5, 6)
    a.sget_object(6, f_idx[f_fmt_jpeg])
    a.invoke_virtual(m_idx[m_bmp_comp], 0, 6, 12, 5)
    a.move_result(7)
    a.invoke_virtual(m_idx[m_bmp_rec], 0)
    a.if_eqz(7, "sh_null")
    a.invoke_virtual(m_idx[m_baos_bytes], 5)
    a.move_result_object(6)  # byte[]
    a.array_length(7, 6)  # blen
    a.const4(8, 2)  # Base64.NO_WRAP
    a.invoke_static(m_idx[m_b64_enc], 6, 8)
    a.move_result_object(8)  # b64 string
    # Print header: TSPI_SHOT_<nonce> <origW> <origH> <outW> <outH> <blen>
    a.new_instance(9, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 9)
    a.const_string(5, s_idx["TSPI_SHOT_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 9, 5)
    a.invoke_virtual(m_idx[m_sb_app_s], 9, 13)
    a.const_string(5, s_idx[" "])
    for r in (1, 2, 3, 4, 7):
        a.invoke_virtual(m_idx[m_sb_app_s], 9, 5)
        a.invoke_virtual(m_idx[m_sb_app_i], 9, r)
    a.invoke_virtual(m_idx[m_sb_tostr], 9)
    a.move_result_object(9)
    a.sget_object(5, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 5, 9)
    a.invoke_virtual(m_idx[m_ps_pln], 5, 8)
    # Print TSPI_END_<nonce>
    a.new_instance(9, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 9)
    a.const_string(6, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 9, 6)
    a.invoke_virtual(m_idx[m_sb_app_s], 9, 13)
    a.invoke_virtual(m_idx[m_sb_tostr], 9)
    a.move_result_object(9)
    a.invoke_virtual(m_idx[m_ps_pln], 5, 9)
    a.invoke_virtual(m_idx[m_ps_flush], 5)
    a.const4(0, 1)
    a.return_int(0)
    a.label("sh_null")
    a.const4(0, 0)
    a.return_int(0)
    insns_shot, _ = a.finalize()

    # 12) doSetText(UiAutomation ua, String b64Text, String nonce) -> int
    # registers=12: v0..v8 locals, v9=ua, v10=b64Text, v11=nonce
    a = DexMethodAssembler()
    a.const4(1, 0)
    a.invoke_static(m_idx[m_b64_dec], 10, 1)
    a.move_result_object(1)  # byte[]
    a.new_instance(0, t_idx[cls_str])
    a.const_string(2, s_idx["UTF-8"])
    a.invoke_direct(m_idx[m_str_from_bytes], 0, 1, 2)  # v0 = decoded UTF-8 text
    a.invoke_virtual(m_idx[m_ua_root], 9)
    a.move_result_object(1)  # root
    a.if_eqz(1, "st_fail")
    a.const4(2, 1)  # FOCUS_INPUT
    a.invoke_virtual(m_idx[m_ani_focus], 1, 2)
    a.move_result_object(2)  # focus
    a.if_eq(2, 1, "st_same_rf")
    a.invoke_virtual(m_idx[m_ani_rec], 1)
    a.label("st_same_rf")
    a.if_eqz(2, "st_fail")
    a.new_instance(3, t_idx[cls_bundle])
    a.invoke_direct(m_idx[m_bundle_init], 3)
    a.const_string(4, s_idx["ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE"])
    a.invoke_virtual(m_idx[m_bundle_putcs], 3, 4, 0)
    a.const32(4, _ACTION_SET_TEXT)
    a.invoke_virtual(m_idx[m_ani_act], 2, 4, 3)
    a.move_result(5)  # ok (0 or 1)
    a.invoke_virtual(m_idx[m_ani_ref], 2)
    a.invoke_virtual(m_idx[m_ani_text], 2)
    a.move_result_object(6)  # CharSequence
    a.invoke_virtual(m_idx[m_ani_rec], 2)
    a.if_nez(6, "st_has_rb")
    a.const_string(6, s_idx[""])
    a.goto16("st_enc_rb")
    a.label("st_has_rb")
    a.invoke_static(m_idx[m_str_valof], 6)
    a.move_result_object(6)
    a.label("st_enc_rb")
    a.const_string(7, s_idx["UTF-8"])
    a.invoke_virtual(m_idx[m_str_bytes], 6, 7)
    a.move_result_object(6)
    a.const4(7, 2)  # Base64.NO_WRAP
    a.invoke_static(m_idx[m_b64_enc], 6, 7)
    a.move_result_object(7)  # rbB64
    # Print TSPI_TEXT_<nonce> <ok> <rbB64>
    a.new_instance(8, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 8)
    a.const_string(4, s_idx["TSPI_TEXT_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 11)
    a.const_string(4, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[m_sb_app_i], 8, 5)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 4)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[m_sb_tostr], 8)
    a.move_result_object(8)
    a.sget_object(4, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 4, 8)
    a.invoke_virtual(m_idx[m_ps_flush], 4)
    a.if_eqz(5, "st_ret_ok")
    a.invoke_static(m_idx[m_rec_action])
    a.label("st_ret_ok")
    a.const4(0, 1)
    a.return_int(0)
    a.label("st_fail")
    a.const4(0, 0)
    a.return_int(0)
    insns_settext, _ = a.finalize()

    # 13) drainEvents(String nonce) guarded by monitor-enter/exit(sLock)
    # registers=13: v0:v1=now, v2:v3=tmpLong, v4:v5=quiet/age, v6=seq/i, v7=8/lim, v8=sb, v9=out, v10=arr/msg, v11=lock, v12=nonce
    a = DexMethodAssembler()
    a.sget_object(11, f_idx[f_s_lock])
    a.monitor_enter(11)
    a.label("ev_try_s")
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(0)  # v0:v1 = now (sampled inside sLock -> guaranteed >= any recorded toast/struct ts)
    a.sget_wide(2, f_idx[f_s_last_ms])
    a.const_wide16(4, 0)
    a.cmp_long(6, 2, 4)
    a.if_gtz(6, "ev_has_s")
    a.const_wide32(4, 99999)
    a.goto16("ev_hdr")
    a.label("ev_has_s")
    a.sub_long(4, 0, 2)  # v4:v5 = now - lastStructMs
    a.label("ev_hdr")
    a.sget(6, f_idx[f_s_seq])
    a.new_instance(8, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 8)
    a.const_string(7, s_idx["TSPI_EVTS_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 12)
    a.const_string(7, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[m_sb_app_j], 8, 4, 5)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[m_sb_app_i], 8, 6)
    a.invoke_virtual(m_idx[m_sb_tostr], 8)
    a.move_result_object(8)
    a.sget_object(9, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 9, 8)

    # Emit and clear ring buffer slots <= 5000ms old
    a.const4(6, 0)  # i = 0
    a.const16(7, 8)  # lim = 8
    a.label("ev_loop")
    a.if_ge(6, 7, "ev_end")
    a.sget_object(10, f_idx[f_s_tmsgs])
    a.aget_object(8, 10, 6)  # msg
    a.if_eqz(8, "ev_next")
    # Clear slot immediately
    a.const4(2, 0)  # null
    a.aput_object(2, 10, 6)
    a.sget_object(10, f_idx[f_s_ttimes])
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
    a.new_instance(10, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 10)
    a.invoke_virtual(m_idx[m_sb_app_j], 10, 4, 5)
    a.const_string(2, s_idx["\t"])
    a.invoke_virtual(m_idx[m_sb_app_s], 10, 2)
    a.invoke_virtual(m_idx[m_sb_app_s], 10, 8)
    a.invoke_virtual(m_idx[m_sb_tostr], 10)
    a.move_result_object(10)
    a.invoke_virtual(m_idx[m_ps_pln], 9, 10)
    a.label("ev_next")
    a.add_int_lit8(6, 6, 1)
    a.goto16("ev_loop")

    a.label("ev_end")
    a.new_instance(8, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 8)
    a.const_string(7, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 7)
    a.invoke_virtual(m_idx[m_sb_app_s], 8, 12)
    a.invoke_virtual(m_idx[m_sb_tostr], 8)
    a.move_result_object(8)
    a.invoke_virtual(m_idx[m_ps_pln], 9, 8)
    a.invoke_virtual(m_idx[m_ps_flush], 9)
    a.label("ev_try_e")
    a.monitor_exit(11)
    a.return_void()
    a.label("ev_catch")
    a.move_exception(0)
    a.monitor_exit(11)
    a.throw(0)
    insns_drain, lbl_ev = a.finalize()

    # 14) isQuietSince(int quietMs) guarded by monitor-enter/exit(sLock) -> int
    # registers=9: v0..v6 locals, v7=lock, v8=quietMs
    a = DexMethodAssembler()
    a.sget_object(7, f_idx[f_s_lock])
    a.monitor_enter(7)
    a.label("iq_try_s")
    a.sget_wide(0, f_idx[f_s_last_ms])
    a.const_wide16(2, 0)
    a.cmp_long(4, 0, 2)
    a.if_lez(4, "iq_yes")
    a.invoke_static(m_idx[m_clock_up])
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
    insns_quiet, lbl_iq = a.finalize()

    # 15) doWaitQuiet(int quietMs, int timeoutMs, String nonce) -> void: v9=quietMs, v10=timeoutMs, v11=nonce
    a = DexMethodAssembler()
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(0)  # v0:v1 = start
    a.int_to_long(2, 10)  # v2:v3 = timeoutMs
    a.label("wq_loop")
    a.invoke_static(m_idx[m_is_quiet], 9)
    a.move_result(6)
    a.if_nez(6, "wq_ok")
    a.invoke_static(m_idx[m_clock_up])
    a.move_result_wide(4)
    a.sub_long(4, 4, 0)  # elapsed
    a.cmp_long(6, 4, 2)
    a.if_gez(6, "wq_to")
    a.const_wide16(4, 20)
    a.invoke_static(m_idx[m_thread_sleep], 4, 5)
    a.goto16("wq_loop")
    a.label("wq_ok")
    a.const4(6, 1)
    a.goto16("wq_emit")
    a.label("wq_to")
    a.const4(6, 0)
    a.label("wq_emit")
    a.new_instance(7, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 7)
    a.const_string(8, s_idx["TSPI_OK_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 7, 8)
    a.invoke_virtual(m_idx[m_sb_app_s], 7, 11)
    a.const_string(8, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 7, 8)
    a.invoke_virtual(m_idx[m_sb_app_i], 7, 6)
    a.invoke_virtual(m_idx[m_sb_tostr], 7)
    a.move_result_object(7)
    a.sget_object(8, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 8, 7)
    a.invoke_virtual(m_idx[m_ps_flush], 8)
    a.return_void()
    insns_waitq, _ = a.finalize()

    # 16) main(String[] args): registers=24 (v0..v22 locals, v23=args), ins=1, outs=8
    # Key persistent locals in main (all <=15 except v16..v22 helper ints for SWIPE):
    #   v10 = ua, v11 = outFile, v12 = nonce, v13 = br, v14 = parts (String[]), v15 = cmd (String)
    #   v7 = compressed, v8 = allWindows, v9 = daemonMode
    a = DexMethodAssembler()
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
    a.invoke_virtual(m_idx[m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_c")
    a.const4(7, 0)
    a.goto16("arg_next")
    a.label("chk_c")
    a.const_string(4, s_idx["--compressed"])
    a.invoke_virtual(m_idx[m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_w")
    a.const4(7, 1)
    a.goto16("arg_next")
    a.label("chk_w")
    a.const_string(4, s_idx["--windows"])
    a.invoke_virtual(m_idx[m_str_eq], 3, 4)
    a.move_result(5)
    a.if_eqz(5, "chk_d")
    a.const4(8, 1)
    a.goto16("arg_next")
    a.label("chk_d")
    a.const_string(4, s_idx["--daemon"])
    a.invoke_virtual(m_idx[m_str_eq], 3, 4)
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
    a.invoke_virtual(m_idx[m_str_sw], 3, 4)
    a.move_result(5)
    a.if_nez(5, "arg_next")
    a.move_object(11, 3)  # outPath
    a.label("arg_next")
    a.add_int_lit8(0, 0, 1)
    a.goto16("arg_loop")

    a.label("arg_done")
    # Convert outPath -> File in v11
    a.move_object(3, 11)
    a.new_instance(11, t_idx[cls_file])
    a.invoke_direct(m_idx[m_file_init], 11, 3)

    # Connect UiAutomation inside outer try so HandlerThread is always cleaned up on failure (H2)
    a.label("try_outer_s")
    a.invoke_static(m_idx[m_connect])
    a.move_result_object(10)  # v10 = ua
    a.if_nez(9, "daemon_start")
    # One-shot mode
    a.invoke_static(m_idx[m_dump_once], 10, 7, 8, 11)
    a.move_result(0)
    a.if_nez(0, "exit_ok")
    a.goto16("exit_null")

    # Daemon mode
    a.label("daemon_start")
    a.sget_object(0, f_idx[f_sys_in])
    a.new_instance(1, t_idx[cls_isr])
    a.invoke_direct(m_idx[m_isr_init], 1, 0)
    a.new_instance(13, t_idx[cls_br])
    a.invoke_direct(m_idx[m_br_init], 13, 1)
    # Emit TSPI_READY_<nonce> <pid> v2
    a.invoke_static(m_idx[m_proc_pid])
    a.move_result(0)
    a.new_instance(1, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 1)
    a.const_string(2, s_idx["TSPI_READY_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[m_sb_app_s], 1, 12)
    a.const_string(2, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[m_sb_app_i], 1, 0)
    a.const_string(2, s_idx[" v2"])
    a.invoke_virtual(m_idx[m_sb_app_s], 1, 2)
    a.invoke_virtual(m_idx[m_sb_tostr], 1)
    a.move_result_object(1)
    a.sget_object(2, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 2, 1)
    a.invoke_virtual(m_idx[m_ps_flush], 2)

    # Command loop
    a.label("cmd_loop")
    a.invoke_virtual(m_idx[m_br_rl], 13)
    a.move_result_object(0)
    a.if_eqz(0, "exit_ok")  # stdin EOF -> clean exit
    a.invoke_virtual(m_idx[m_str_trim], 0)
    a.move_result_object(0)
    a.invoke_virtual(m_idx[m_str_len], 0)
    a.move_result(1)
    a.if_eqz(1, "cmd_loop")
    a.const_string(1, s_idx[" "])
    a.invoke_virtual(m_idx[m_str_split], 0, 1)
    a.move_result_object(14)  # v14 = parts[]
    a.const4(1, 0)
    a.aget_object(15, 14, 1)  # v15 = cmd

    # QUIT
    a.const_string(1, s_idx["QUIT"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_nez(2, "exit_ok")

    # DUMP_C / DUMP_U / DUMP_W_C / DUMP_W_U
    a.const_string(1, s_idx["DUMP_C"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpu")
    a.const4(7, 1)
    a.const4(8, 0)
    a.goto16("run_dump")

    a.label("c_dumpu")
    a.const_string(1, s_idx["DUMP_U"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpwc")
    a.const4(7, 0)
    a.const4(8, 0)
    a.goto16("run_dump")

    a.label("c_dumpwc")
    a.const_string(1, s_idx["DUMP_W_C"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_dumpwu")
    a.const4(7, 1)
    a.const4(8, 1)
    a.goto16("run_dump")

    a.label("c_dumpwu")
    a.const_string(1, s_idx["DUMP_W_U"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_tap")
    a.const4(7, 0)
    a.const4(8, 1)
    a.goto16("run_dump")

    a.label("run_dump")
    a.label("try_req_s")
    a.invoke_static(m_idx[m_dump_once], 10, 7, 8, 11)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    # Emit "\nTSPI_END_<nonce>"
    a.sget_object(1, f_idx[f_sys_out])
    a.const_string(2, s_idx[""])
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.new_instance(2, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_END_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[m_sb_tostr], 2)
    a.move_result_object(2)
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.goto16("cmd_loop")

    # TAP x y durMs
    a.label("c_tap")
    a.const_string(1, s_idx["TAP"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_swipe")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(3)  # x
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(4)  # y
    a.const4(1, 3)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(5)  # durMs
    a.invoke_static(m_idx[m_do_tap], 10, 3, 4, 5)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # SWIPE x1 y1 x2 y2 durMs steps holdMs
    a.label("c_swipe")
    a.const_string(1, s_idx["SWIPE"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_key")
    # Put 8 args into contiguous v0..v7 for invoke_static_range!
    a.move_object(0, 10)  # v0 = ua
    for slot in range(1, 8):
        a.const4(8, slot)
        a.aget_object(9, 14, 8)
        a.invoke_static(m_idx[m_int_parse], 9)
        a.move_result(slot)
    a.invoke_static_range(m_idx[m_do_swipe], 0, 8)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # KEY code meta longPressMs
    a.label("c_key")
    a.const_string(1, s_idx["KEY"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_shot")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(4)
    a.const4(1, 3)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(5)
    a.invoke_static(m_idx[m_do_key], 10, 3, 4, 5)
    a.move_result(0)
    a.goto16("emit_ok_int")

    # SHOT maxW quality
    a.label("c_shot")
    a.const_string(1, s_idx["SHOT"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_settext")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(4)
    a.invoke_static(m_idx[m_do_shot], 10, 3, 4, 12)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    a.goto16("cmd_loop")

    # SET_TEXT b64
    a.label("c_settext")
    a.const_string(1, s_idx["SET_TEXT"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_events")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_do_settext], 10, 2, 12)
    a.move_result(0)
    a.if_eqz(0, "emit_null")
    a.goto16("cmd_loop")

    # EVENTS
    a.label("c_events")
    a.const_string(1, s_idx["EVENTS"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "c_waitq")
    a.invoke_static(m_idx[m_drain_evts], 12)
    a.goto16("cmd_loop")

    # WAIT_QUIET quietMs timeoutMs
    a.label("c_waitq")
    a.const_string(1, s_idx["WAIT_QUIET"])
    a.invoke_virtual(m_idx[m_str_eq], 15, 1)
    a.move_result(2)
    a.if_eqz(2, "emit_null")
    a.const4(1, 1)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(3)
    a.const4(1, 2)
    a.aget_object(2, 14, 1)
    a.invoke_static(m_idx[m_int_parse], 2)
    a.move_result(4)
    a.invoke_static(m_idx[m_wait_quiet], 3, 4, 12)
    a.goto16("cmd_loop")

    # Common response emitters
    a.label("emit_ok_int")
    a.new_instance(2, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_OK_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 12)
    a.const_string(3, s_idx[" "])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_i], 2, 0)
    a.invoke_virtual(m_idx[m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(1, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.goto16("cmd_loop")

    a.label("emit_null")
    a.new_instance(2, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_NULL_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[m_sb_tostr], 2)
    a.move_result_object(2)
    a.sget_object(1, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.label("try_req_e")
    a.goto16("cmd_loop")

    # Request-level catch: print stack trace to stderr + emit TSPI_ERR_<nonce> & exit cleanly
    a.label("catch_req")
    a.move_exception(0)
    a.sget_object(1, f_idx[f_sys_err])
    a.invoke_virtual(m_idx[m_thr_pst], 0, 1)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.sget_object(1, f_idx[f_sys_out])
    a.const_string(2, s_idx[""])
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.new_instance(2, t_idx[cls_sb])
    a.invoke_direct(m_idx[m_sb_init], 2)
    a.const_string(3, s_idx["TSPI_ERR_"])
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 3)
    a.invoke_virtual(m_idx[m_sb_app_s], 2, 12)
    a.invoke_virtual(m_idx[m_sb_tostr], 2)
    a.move_result_object(2)
    a.invoke_virtual(m_idx[m_ps_pln], 1, 2)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.label("try_outer_e")
    a.goto16("exit_err")

    a.label("catch_outer")
    a.move_exception(0)
    a.sget_object(1, f_idx[f_sys_err])
    a.invoke_virtual(m_idx[m_thr_pst], 0, 1)
    a.invoke_virtual(m_idx[m_ps_flush], 1)
    a.goto16("exit_err")

    a.label("exit_ok")
    a.invoke_static(m_idx[m_disconn])
    a.sget_object(0, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_flush], 0)
    a.sget_object(0, f_idx[f_sys_err])
    a.invoke_virtual(m_idx[m_ps_flush], 0)
    a.const4(0, 0)
    a.invoke_static(m_idx[m_sys_exit], 0)
    a.return_void()

    a.label("exit_null")
    a.invoke_static(m_idx[m_disconn])
    a.sget_object(0, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_flush], 0)
    a.const4(0, 2)
    a.invoke_static(m_idx[m_sys_exit], 0)
    a.return_void()

    a.label("exit_err")
    a.invoke_static(m_idx[m_disconn])
    a.sget_object(0, f_idx[f_sys_out])
    a.invoke_virtual(m_idx[m_ps_flush], 0)
    a.sget_object(0, f_idx[f_sys_err])
    a.invoke_virtual(m_idx[m_ps_flush], 0)
    a.const4(0, 1)
    a.invoke_static(m_idx[m_sys_exit], 0)
    a.return_void()

    insns_main, lbl_m = a.finalize()
    # Non-overlapping try ranges: outer1 [try_outer_s..try_req_s), req [try_req_s..try_req_e), outer2 [try_req_e..try_outer_e)
    main_tries = [
        (lbl_m["try_outer_s"], lbl_m["try_req_s"], lbl_m["catch_outer"]),
        (lbl_m["try_req_s"], lbl_m["try_req_e"], lbl_m["catch_req"]),
        (lbl_m["try_req_e"], lbl_m["try_outer_e"], lbl_m["catch_outer"]),
    ]

    self_cls = ClassDefSpec(
        cls=cls_self,
        access_flags=ACC_PUBLIC | ACC_FINAL,
        superclass=cls_obj,
        static_fields=[
            (f_s_lock, ACC_PRIVATE | ACC_STATIC | ACC_FINAL),
            (f_s_ht, ACC_PRIVATE | ACC_STATIC),
            (f_s_ua, ACC_PRIVATE | ACC_STATIC),
            (f_s_last_ms, ACC_PRIVATE | ACC_STATIC),
            (f_s_seq, ACC_PRIVATE | ACC_STATIC),
            (f_s_burst_ms, ACC_PRIVATE | ACC_STATIC),
            (f_s_burst_cnt, ACC_PRIVATE | ACC_STATIC),
            (f_s_ttimes, ACC_PRIVATE | ACC_STATIC),
            (f_s_tmsgs, ACC_PRIVATE | ACC_STATIC),
            (f_s_thead, ACC_PRIVATE | ACC_STATIC),
        ],
        methods=[
            EncodedMethodSpec(m_clinit, ACC_STATIC | ACC_CONSTRUCTOR, 2, 0, 1, insns_clinit),
            EncodedMethodSpec(
                m_rec_struct,
                ACC_STATIC,
                10,
                3,
                0,
                insns_rec_struct,
                tries=[(lbl_rs["rs_try_s"], lbl_rs["rs_try_e"], lbl_rs["rs_catch"])],
            ),
            EncodedMethodSpec(
                m_rec_action,
                ACC_PRIVATE | ACC_STATIC,
                5,
                0,
                0,
                insns_rec_action,
                tries=[(lbl_ra["ra_try_s"], lbl_ra["ra_try_e"], lbl_ra["ra_catch"])],
            ),
            EncodedMethodSpec(
                m_rec_toast,
                ACC_STATIC,
                10,
                4,
                2,
                insns_rec_toast,
                tries=[(lbl_rt["rt_try_s"], lbl_rt["rt_try_e"], lbl_rt["rt_catch"])],
            ),
            EncodedMethodSpec(
                m_connect,
                ACC_PRIVATE | ACC_STATIC,
                5,
                0,
                3,
                insns_connect,
                tries=[
                    (lbl_conn["c_try_s"], lbl_conn["c_try_e"], lbl_conn["c_catch"]),
                    (lbl_conn["si_try_s"], lbl_conn["si_try_e"], lbl_conn["si_catch"]),
                ],
            ),
            EncodedMethodSpec(
                m_disconn,
                ACC_PRIVATE | ACC_STATIC,
                2,
                0,
                1,
                insns_disconn,
                tries=[
                    (lbl_dis["d1_s"], lbl_dis["d1_e"], lbl_dis["d1_c"]),
                    (lbl_dis["d2_s"], lbl_dis["d2_e"], lbl_dis["d2_c"]),
                ],
            ),
            EncodedMethodSpec(m_set_comp, ACC_PRIVATE | ACC_STATIC, 6, 2, 2, insns_set_comp),
            EncodedMethodSpec(
                m_dump_once,
                ACC_PRIVATE | ACC_STATIC,
                12,
                4,
                5,
                insns_dump,
                tries=[(lbl_dump["mw_try_s"], lbl_dump["mw_try_e"], lbl_dump["mw_catch"])],
            ),
            EncodedMethodSpec(m_do_tap, ACC_PRIVATE | ACC_STATIC, 16, 4, 8, insns_tap),
            EncodedMethodSpec(m_do_swipe, ACC_PRIVATE | ACC_STATIC, 24, 8, 8, insns_swipe),
            EncodedMethodSpec(m_do_key, ACC_PRIVATE | ACC_STATIC, 16, 4, 9, insns_key),
            EncodedMethodSpec(m_do_shot, ACC_PRIVATE | ACC_STATIC, 14, 4, 4, insns_shot),
            EncodedMethodSpec(m_do_settext, ACC_PRIVATE | ACC_STATIC, 12, 3, 3, insns_settext),
            EncodedMethodSpec(
                m_drain_evts,
                ACC_PRIVATE | ACC_STATIC,
                13,
                1,
                3,
                insns_drain,
                tries=[(lbl_ev["ev_try_s"], lbl_ev["ev_try_e"], lbl_ev["ev_catch"])],
            ),
            EncodedMethodSpec(
                m_is_quiet,
                ACC_PRIVATE | ACC_STATIC,
                9,
                1,
                2,
                insns_quiet,
                tries=[(lbl_iq["iq_try_s"], lbl_iq["iq_try_e"], lbl_iq["iq_catch"])],
            ),
            EncodedMethodSpec(m_wait_quiet, ACC_PRIVATE | ACC_STATIC, 12, 3, 3, insns_waitq),
            EncodedMethodSpec(m_main, ACC_PUBLIC | ACC_STATIC, 24, 1, 8, insns_main, tries=main_tries),
        ],
    )

    return pool.pack_dex([evt_cls, self_cls])
