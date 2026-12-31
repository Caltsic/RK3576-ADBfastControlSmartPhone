"""Pure-Python DEX 035 bytecode builder for `TspiFastUi v2 / TspiCtrl` unified burst daemon.

Generates a deterministic `10,940 B`, zero-APK, zero-JDK standalone DEX 035 module containing
two classes (readable equivalent Java reference & `javac`/`d8` migration analysis in
`docs/TspiCtrl.java`):
  - `TspiFastUi` — unified short-lived burst daemon & one-shot tool over `UiAutomation`
  - `TspiFastUi$EvtListener` — `UiAutomation.OnAccessibilityEventListener` capturing live
    Toast/Snackbar notifications (5 s ring buffer) and structural UI events with a
    Noisy-Node Damper for event-driven quiescence (`WAIT_QUIET`).

Capabilities (all verified on Android 16 / SDK 36 without root or external compiler;
frozen against new hand-assembled commands per `AGENTS.md` Rule 7):
  - `UiAutomation.connect(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)` (never kills TalkBack/etc.)
  - `DUMP_C` / `DUMP_U` — active-window zero-waitForIdle XML dump (backward compatible)
  - `DUMP_W_C` / `DUMP_W_U` — multi-window `getWindowsOnAllDisplays()` + Z-order layer XML dump
  - `TAP <x> <y> <durMs>` — `<15 ms` in-process `MotionEvent` tap / long-press injection
  - `SWIPE <x1> <y1> <x2> <y2> <durMs> <steps> <holdMs>` — smooth in-process swipe / drag-and-drop
  - `KEY <code> <meta> <longPressMs>` — `<10 ms` in-process `KeyEvent` injection
  - `SHOT <maxW> <quality>` — in-process `UiAutomation.takeScreenshot()` + Skia scale & JPEG
  - `SET_TEXT <b64Utf8>` — direct `ACTION_SET_TEXT` + live readback (zero clipboard mutation)
  - `EVENTS` — drain 5 s Toast/Snackbar ring buffer + structural quiet age & event sequence
  - `WAIT_QUIET <quietMs> <timeoutMs>` — in-JVM event-driven quiescence gate (zero ADB polling)
  - `QUIT` — synchronous `disconnect()` + `HandlerThread.quitSafely()` + `System.exit(0)`

Module layout:
  - `_tspi_ctrl_builder.py`  — symbol pool, `TspiFastUi$EvtListener`, top-level DEX assembly
  - `_tspi_ctrl_ops.py`      — lifecycle, `sLock` state helpers, UI dump, and input injection
  - `_tspi_ctrl_protocol.py` — screenshot, `SET_TEXT`, event/quiescence queries, and `main()`
"""

from __future__ import annotations

from dataclasses import dataclass

from ._dex_asm import (
    ACC_CONSTRUCTOR,
    ACC_FINAL,
    ACC_PRIVATE,
    ACC_PUBLIC,
    ACC_STATIC,
    ClassDefSpec,
    DexMethodAssembler,
    DexSymbolPool,
    EncodedMethodSpec,
    FieldKey,
    MethodKey,
)
from ._tspi_ctrl_ops import build_core_ops_methods
from ._tspi_ctrl_protocol import build_protocol_methods

# Accessibility event constants used by TspiFastUi$EvtListener
_TYPE_WINDOW_STATE_CHANGED = 32
_TYPE_NOTIFICATION_STATE_CHANGED = 64
_TYPE_WINDOW_CONTENT_CHANGED = 2048
_TYPE_VIEW_SCROLLED = 4096
_TYPE_ANNOUNCEMENT = 16384

_STRING_CONSTANTS: tuple[str, ...] = (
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
)


@dataclass(frozen=True, slots=True)
class _CtrlSym:
    """Frozen DEX symbol table shared across modular `TspiFastUi` bytecode builders."""

    pool: DexSymbolPool
    s_idx: dict[str, int]
    t_idx: dict[str, int]
    f_idx: dict[FieldKey, int]
    m_idx: dict[MethodKey, int]

    # Classes & types
    cls_self: str
    cls_evt: str
    cls_obj: str
    cls_str: str
    cls_str_arr: str
    cls_byte_arr: str
    cls_long_arr: str
    cls_cs: str
    cls_sb: str
    cls_int: str
    cls_thr: str
    cls_sys: str
    cls_thread: str
    cls_file: str
    cls_is: str
    cls_os: str
    cls_baos: str
    cls_reader: str
    cls_isr: str
    cls_br: str
    cls_ps: str
    cls_list: str
    cls_proc: str
    cls_clock: str
    cls_ht: str
    cls_looper: str
    cls_bundle: str
    cls_b64: str
    cls_sa: str
    cls_ua: str
    cls_ua_conn: str
    cls_iua_conn: str
    cls_ua_listener: str
    cls_asi: str
    cls_ae: str
    cls_ar: str
    cls_ani: str
    cls_ie: str
    cls_me: str
    cls_ke: str
    cls_dmg: str
    cls_disp: str
    cls_pt: str
    cls_bmp: str
    cls_fmt: str
    cls_dumper: str

    # External fields
    f_sys_in: FieldKey
    f_sys_out: FieldKey
    f_sys_err: FieldKey
    f_pt_x: FieldKey
    f_pt_y: FieldKey
    f_asi_flags: FieldKey
    f_asi_evtypes: FieldKey
    f_fmt_jpeg: FieldKey

    # Static fields on TspiFastUi
    f_s_lock: FieldKey
    f_s_ht: FieldKey
    f_s_ua: FieldKey
    f_s_last_ms: FieldKey
    f_s_seq: FieldKey
    f_s_burst_ms: FieldKey
    f_s_burst_cnt: FieldKey
    f_s_ttimes: FieldKey
    f_s_tmsgs: FieldKey
    f_s_thead: FieldKey

    # External methods
    m_obj_init: MethodKey
    m_str_eq: MethodKey
    m_str_sw: MethodKey
    m_str_split: MethodKey
    m_str_trim: MethodKey
    m_str_len: MethodKey
    m_str_rep: MethodKey
    m_str_valof: MethodKey
    m_str_bytes: MethodKey
    m_str_from_bytes: MethodKey
    m_int_parse: MethodKey
    m_sb_init: MethodKey
    m_sb_app_s: MethodKey
    m_sb_app_o: MethodKey
    m_sb_app_i: MethodKey
    m_sb_app_j: MethodKey
    m_sb_len: MethodKey
    m_sb_tostr: MethodKey
    m_thr_pst: MethodKey
    m_sys_exit: MethodKey
    m_thread_sleep: MethodKey
    m_file_init: MethodKey
    m_isr_init: MethodKey
    m_br_init: MethodKey
    m_br_rl: MethodKey
    m_ps_pln: MethodKey
    m_ps_flush: MethodKey
    m_baos_init: MethodKey
    m_baos_bytes: MethodKey
    m_list_size: MethodKey
    m_list_get: MethodKey
    m_proc_pid: MethodKey
    m_clock_up: MethodKey
    m_ht_init: MethodKey
    m_ht_start: MethodKey
    m_ht_looper: MethodKey
    m_ht_quit: MethodKey
    m_looper_prep: MethodKey
    m_bundle_init: MethodKey
    m_bundle_putcs: MethodKey
    m_b64_enc: MethodKey
    m_b64_dec: MethodKey
    m_sa_size: MethodKey
    m_sa_get: MethodKey
    m_uaconn_init: MethodKey
    m_ua_init: MethodKey
    m_ua_conn0: MethodKey
    m_ua_conn1: MethodKey
    m_ua_disconn: MethodKey
    m_ua_getsi: MethodKey
    m_ua_setsi: MethodKey
    m_ua_setlst: MethodKey
    m_ua_root: MethodKey
    m_ua_wins: MethodKey
    m_ua_inject: MethodKey
    m_ua_shot: MethodKey
    m_ae_type: MethodKey
    m_ae_pkg: MethodKey
    m_ae_text: MethodKey
    m_ani_focus: MethodKey
    m_ani_act: MethodKey
    m_ani_ref: MethodKey
    m_ani_text: MethodKey
    m_ani_rec: MethodKey
    m_me_obtain: MethodKey
    m_me_src: MethodKey
    m_me_rec: MethodKey
    m_ke_init: MethodKey
    m_ke_src: MethodKey
    m_dmg_inst: MethodKey
    m_dmg_disp: MethodKey
    m_disp_rot: MethodKey
    m_disp_size: MethodKey
    m_pt_init: MethodKey
    m_bmp_w: MethodKey
    m_bmp_h: MethodKey
    m_bmp_scale: MethodKey
    m_bmp_comp: MethodKey
    m_bmp_rec: MethodKey
    m_dump_win: MethodKey
    m_dump_wins: MethodKey

    # Internal methods
    m_evt_init: MethodKey
    m_evt_on: MethodKey
    m_clinit: MethodKey
    m_rec_struct: MethodKey
    m_rec_action: MethodKey
    m_rec_toast: MethodKey
    m_connect: MethodKey
    m_disconn: MethodKey
    m_set_comp: MethodKey
    m_dump_once: MethodKey
    m_do_tap: MethodKey
    m_do_swipe: MethodKey
    m_do_key: MethodKey
    m_do_shot: MethodKey
    m_do_settext: MethodKey
    m_drain_evts: MethodKey
    m_is_quiet: MethodKey
    m_wait_quiet: MethodKey
    m_main: MethodKey


def _build_symbol_pool() -> _CtrlSym:
    """Register all DEX types, strings, fields, and methods, then freeze index tables."""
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
    for s in _STRING_CONSTANTS:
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
    return _CtrlSym(
        pool=pool,
        s_idx=pool.s_idx,
        t_idx=pool.t_idx,
        f_idx=pool.f_idx,
        m_idx=pool.m_idx,
        cls_self=cls_self,
        cls_evt=cls_evt,
        cls_obj=cls_obj,
        cls_str=cls_str,
        cls_str_arr=cls_str_arr,
        cls_byte_arr=cls_byte_arr,
        cls_long_arr=cls_long_arr,
        cls_cs=cls_cs,
        cls_sb=cls_sb,
        cls_int=cls_int,
        cls_thr=cls_thr,
        cls_sys=cls_sys,
        cls_thread=cls_thread,
        cls_file=cls_file,
        cls_is=cls_is,
        cls_os=cls_os,
        cls_baos=cls_baos,
        cls_reader=cls_reader,
        cls_isr=cls_isr,
        cls_br=cls_br,
        cls_ps=cls_ps,
        cls_list=cls_list,
        cls_proc=cls_proc,
        cls_clock=cls_clock,
        cls_ht=cls_ht,
        cls_looper=cls_looper,
        cls_bundle=cls_bundle,
        cls_b64=cls_b64,
        cls_sa=cls_sa,
        cls_ua=cls_ua,
        cls_ua_conn=cls_ua_conn,
        cls_iua_conn=cls_iua_conn,
        cls_ua_listener=cls_ua_listener,
        cls_asi=cls_asi,
        cls_ae=cls_ae,
        cls_ar=cls_ar,
        cls_ani=cls_ani,
        cls_ie=cls_ie,
        cls_me=cls_me,
        cls_ke=cls_ke,
        cls_dmg=cls_dmg,
        cls_disp=cls_disp,
        cls_pt=cls_pt,
        cls_bmp=cls_bmp,
        cls_fmt=cls_fmt,
        cls_dumper=cls_dumper,
        f_sys_in=f_sys_in,
        f_sys_out=f_sys_out,
        f_sys_err=f_sys_err,
        f_pt_x=f_pt_x,
        f_pt_y=f_pt_y,
        f_asi_flags=f_asi_flags,
        f_asi_evtypes=f_asi_evtypes,
        f_fmt_jpeg=f_fmt_jpeg,
        f_s_lock=f_s_lock,
        f_s_ht=f_s_ht,
        f_s_ua=f_s_ua,
        f_s_last_ms=f_s_last_ms,
        f_s_seq=f_s_seq,
        f_s_burst_ms=f_s_burst_ms,
        f_s_burst_cnt=f_s_burst_cnt,
        f_s_ttimes=f_s_ttimes,
        f_s_tmsgs=f_s_tmsgs,
        f_s_thead=f_s_thead,
        m_obj_init=m_obj_init,
        m_str_eq=m_str_eq,
        m_str_sw=m_str_sw,
        m_str_split=m_str_split,
        m_str_trim=m_str_trim,
        m_str_len=m_str_len,
        m_str_rep=m_str_rep,
        m_str_valof=m_str_valof,
        m_str_bytes=m_str_bytes,
        m_str_from_bytes=m_str_from_bytes,
        m_int_parse=m_int_parse,
        m_sb_init=m_sb_init,
        m_sb_app_s=m_sb_app_s,
        m_sb_app_o=m_sb_app_o,
        m_sb_app_i=m_sb_app_i,
        m_sb_app_j=m_sb_app_j,
        m_sb_len=m_sb_len,
        m_sb_tostr=m_sb_tostr,
        m_thr_pst=m_thr_pst,
        m_sys_exit=m_sys_exit,
        m_thread_sleep=m_thread_sleep,
        m_file_init=m_file_init,
        m_isr_init=m_isr_init,
        m_br_init=m_br_init,
        m_br_rl=m_br_rl,
        m_ps_pln=m_ps_pln,
        m_ps_flush=m_ps_flush,
        m_baos_init=m_baos_init,
        m_baos_bytes=m_baos_bytes,
        m_list_size=m_list_size,
        m_list_get=m_list_get,
        m_proc_pid=m_proc_pid,
        m_clock_up=m_clock_up,
        m_ht_init=m_ht_init,
        m_ht_start=m_ht_start,
        m_ht_looper=m_ht_looper,
        m_ht_quit=m_ht_quit,
        m_looper_prep=m_looper_prep,
        m_bundle_init=m_bundle_init,
        m_bundle_putcs=m_bundle_putcs,
        m_b64_enc=m_b64_enc,
        m_b64_dec=m_b64_dec,
        m_sa_size=m_sa_size,
        m_sa_get=m_sa_get,
        m_uaconn_init=m_uaconn_init,
        m_ua_init=m_ua_init,
        m_ua_conn0=m_ua_conn0,
        m_ua_conn1=m_ua_conn1,
        m_ua_disconn=m_ua_disconn,
        m_ua_getsi=m_ua_getsi,
        m_ua_setsi=m_ua_setsi,
        m_ua_setlst=m_ua_setlst,
        m_ua_root=m_ua_root,
        m_ua_wins=m_ua_wins,
        m_ua_inject=m_ua_inject,
        m_ua_shot=m_ua_shot,
        m_ae_type=m_ae_type,
        m_ae_pkg=m_ae_pkg,
        m_ae_text=m_ae_text,
        m_ani_focus=m_ani_focus,
        m_ani_act=m_ani_act,
        m_ani_ref=m_ani_ref,
        m_ani_text=m_ani_text,
        m_ani_rec=m_ani_rec,
        m_me_obtain=m_me_obtain,
        m_me_src=m_me_src,
        m_me_rec=m_me_rec,
        m_ke_init=m_ke_init,
        m_ke_src=m_ke_src,
        m_dmg_inst=m_dmg_inst,
        m_dmg_disp=m_dmg_disp,
        m_disp_rot=m_disp_rot,
        m_disp_size=m_disp_size,
        m_pt_init=m_pt_init,
        m_bmp_w=m_bmp_w,
        m_bmp_h=m_bmp_h,
        m_bmp_scale=m_bmp_scale,
        m_bmp_comp=m_bmp_comp,
        m_bmp_rec=m_bmp_rec,
        m_dump_win=m_dump_win,
        m_dump_wins=m_dump_wins,
        m_evt_init=m_evt_init,
        m_evt_on=m_evt_on,
        m_clinit=m_clinit,
        m_rec_struct=m_rec_struct,
        m_rec_action=m_rec_action,
        m_rec_toast=m_rec_toast,
        m_connect=m_connect,
        m_disconn=m_disconn,
        m_set_comp=m_set_comp,
        m_dump_once=m_dump_once,
        m_do_tap=m_do_tap,
        m_do_swipe=m_do_swipe,
        m_do_key=m_do_key,
        m_do_shot=m_do_shot,
        m_do_settext=m_do_settext,
        m_drain_evts=m_drain_evts,
        m_is_quiet=m_is_quiet,
        m_wait_quiet=m_wait_quiet,
        m_main=m_main,
    )


def _build_evt_listener_class(sym: _CtrlSym) -> ClassDefSpec:
    """Assemble Class 1: `TspiFastUi$EvtListener` (`<init>` + `onAccessibilityEvent`)."""
    s_idx, t_idx, m_idx = sym.s_idx, sym.t_idx, sym.m_idx

    a = DexMethodAssembler()
    a.invoke_direct(m_idx[sym.m_obj_init], 0)
    a.return_void()
    insns_evt_init, _ = a.finalize()

    # onAccessibilityEvent(AccessibilityEvent ev): registers=9 (v0..v6 locals, v7=this, v8=ev), ins=2, outs=4
    a = DexMethodAssembler()
    a.label("try_s")
    a.if_eqz(8, "done")
    a.invoke_virtual(m_idx[sym.m_ae_type], 8)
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
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(1)  # v1:v2 = now
    a.invoke_static(m_idx[sym.m_rec_struct], 0, 1, 2)
    a.goto16("done")

    a.label("do_toast")
    a.invoke_virtual(m_idx[sym.m_ae_text], 8)
    a.move_result_object(3)  # v3 = List
    a.if_eqz(3, "done")
    a.invoke_interface(m_idx[sym.m_list_size], 3)
    a.move_result(4)  # v4 = size
    a.if_lez(4, "done")
    a.new_instance(5, t_idx[sym.cls_sb])
    a.invoke_direct(m_idx[sym.m_sb_init], 5)
    a.const4(6, 0)  # i = 0
    a.label("t_loop")
    a.if_ge(6, 4, "t_end")
    a.invoke_interface(m_idx[sym.m_list_get], 3, 6)
    a.move_result_object(1)
    a.if_eqz(1, "t_next")
    a.invoke_virtual(m_idx[sym.m_sb_len], 5)
    a.move_result(2)
    a.if_eqz(2, "t_nosp")
    a.const_string(2, s_idx[" "])
    a.invoke_virtual(m_idx[sym.m_sb_app_s], 5, 2)
    a.label("t_nosp")
    a.invoke_virtual(m_idx[sym.m_sb_app_o], 5, 1)
    a.label("t_next")
    a.add_int_lit8(6, 6, 1)
    a.goto16("t_loop")

    a.label("t_end")
    a.invoke_virtual(m_idx[sym.m_sb_tostr], 5)
    a.move_result_object(5)  # v5 = msg
    a.const16(1, 10)  # '\n'
    a.const16(2, 32)  # ' '
    a.invoke_virtual(m_idx[sym.m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.const16(1, 13)  # '\r'
    a.invoke_virtual(m_idx[sym.m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.const16(1, 9)  # '\t'
    a.invoke_virtual(m_idx[sym.m_str_rep], 5, 1, 2)
    a.move_result_object(5)
    a.invoke_virtual(m_idx[sym.m_str_trim], 5)
    a.move_result_object(5)
    a.invoke_virtual(m_idx[sym.m_str_len], 5)
    a.move_result(6)
    a.if_eqz(6, "done")
    a.invoke_virtual(m_idx[sym.m_ae_pkg], 8)
    a.move_result_object(3)
    a.if_nez(3, "has_pkg")
    a.const_string(4, s_idx[""])
    a.goto16("got_pkg")
    a.label("has_pkg")
    a.invoke_static(m_idx[sym.m_str_valof], 3)
    a.move_result_object(4)
    a.label("got_pkg")
    a.invoke_static(m_idx[sym.m_clock_up])
    a.move_result_wide(1)  # v1:v2 = now
    a.invoke_static(m_idx[sym.m_rec_toast], 1, 2, 4, 5)
    a.label("try_e")
    a.label("done")
    a.return_void()
    a.label("catch")
    a.move_exception(0)
    a.return_void()
    insns_evt_on, lbl_evt = a.finalize()

    return ClassDefSpec(
        cls=sym.cls_evt,
        access_flags=ACC_PUBLIC | ACC_FINAL,
        superclass=sym.cls_obj,
        interfaces=(sym.cls_ua_listener,),
        methods=[
            EncodedMethodSpec(sym.m_evt_init, ACC_PUBLIC | ACC_CONSTRUCTOR, 1, 1, 1, insns_evt_init),
            EncodedMethodSpec(
                sym.m_evt_on,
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


def build_tspi_ctrl_dex() -> bytes:
    """Assemble the standalone two-class `TspiFastUi` v2 / `TspiCtrl` DEX 035 binary."""
    sym = _build_symbol_pool()
    evt_cls = _build_evt_listener_class(sym)
    self_cls = ClassDefSpec(
        cls=sym.cls_self,
        access_flags=ACC_PUBLIC | ACC_FINAL,
        superclass=sym.cls_obj,
        static_fields=[
            (sym.f_s_lock, ACC_PRIVATE | ACC_STATIC | ACC_FINAL),
            (sym.f_s_ht, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_ua, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_last_ms, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_seq, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_burst_ms, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_burst_cnt, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_ttimes, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_tmsgs, ACC_PRIVATE | ACC_STATIC),
            (sym.f_s_thead, ACC_PRIVATE | ACC_STATIC),
        ],
        methods=[
            *build_core_ops_methods(sym),
            *build_protocol_methods(sym),
        ],
    )
    return sym.pool.pack_dex([evt_cls, self_cls])
