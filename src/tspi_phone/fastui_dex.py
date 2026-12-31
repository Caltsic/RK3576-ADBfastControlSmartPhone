"""Zero-dependency pure-Python DEX 035 assembler for `TspiFastUi` (no-waitForIdle UI dumper).

Why this exists:
    Android's stock `/system/bin/uiautomator dump` hardcodes `uiAutomation.waitForIdle(1000, 10000)`
    inside `com.android.commands.uiautomator.DumpCommand`, which:
    1) Forces >= 1.0s stall even on static screens (2.2–3.4s total dump time);
    2) Fails after 10s with `ERROR: could not get idle state.` on any screen with continuous
       animations (Douyin/Bilibili video, Taobao carousels, maps, blinking search cursors).

Design:
    Generates a tiny (~3.1 KiB) standalone DEX 035 bytecode module containing a single class
    `TspiFastUi` that uses the exact same AOSP framework classes already shipped on-device in
    `/system/framework/uiautomator.jar` (`UiAutomationShellWrapper`, `UiAutomation`,
    `AccessibilityNodeInfoDumper`), but skips `waitForIdle(1000, 10000)` and fetches
    `getRootInActiveWindow()` immediately (with up to 4x60ms brief retries only if null during
    window transitions), streaming XML directly to `/dev/tty` or `/proc/self/fd/1` with zero APK
    installation, zero external compiler/SDK dependency, and zero opaque binary blobs in git.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

from .config import DEFAULT_FASTUI_DAEMON_IDLE_SEC, get_cache_dir
from .exceptions import AdbTransportError, TaskCancelledError
from .transport import AdbTransport, CancelLike, ShellV2Stream

DEX_MAGIC_035 = b"dex\n035\x00"
ENDIAN_CONSTANT = 0x12345678
NO_INDEX = 0xFFFFFFFF

# DEX map item type codes
_TYPE_HEADER_ITEM = 0x0000
_TYPE_STRING_ID_ITEM = 0x0001
_TYPE_TYPE_ID_ITEM = 0x0002
_TYPE_PROTO_ID_ITEM = 0x0003
_TYPE_FIELD_ID_ITEM = 0x0004
_TYPE_METHOD_ID_ITEM = 0x0005
_TYPE_CLASS_DEF_ITEM = 0x0006
_TYPE_TYPE_LIST = 0x1001
_TYPE_CLASS_DATA_ITEM = 0x2000
_TYPE_CODE_ITEM = 0x2001
_TYPE_STRING_DATA_ITEM = 0x2002
_TYPE_MAP_LIST = 0x1000

# Access flags
_ACC_PUBLIC = 0x0001
_ACC_PRIVATE = 0x0002
_ACC_STATIC = 0x0008
_ACC_FINAL = 0x0010


def _uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"uleb128 requires non-negative int, got {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _sleb128(value: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and (byte & 0x40) == 0) or (value == -1 and (byte & 0x40) != 0):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def _align4(buf: bytearray) -> None:
    rem = len(buf) % 4
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def _shorty_char(desc: str) -> str:
    return "L" if desc.startswith(("L", "[")) else desc[0]


@dataclass(frozen=True)
class _ProtoKey:
    ret: str
    params: tuple[str, ...]

    @property
    def shorty(self) -> str:
        return _shorty_char(self.ret) + "".join(_shorty_char(p) for p in self.params)


@dataclass(frozen=True)
class _FieldKey:
    cls: str
    name: str
    typ: str


@dataclass(frozen=True)
class _MethodKey:
    cls: str
    name: str
    proto: _ProtoKey


class _DexMethodAssembler:
    """Minimal symbolic Dalvik instruction assembler with forward/backward label patching."""

    def __init__(self) -> None:
        self._units: list[int] = []
        self._labels: dict[str, int] = {}
        self._fixups: list[tuple[int, int, str, str]] = []  # (origin_pc, patch_unit_idx, label, kind)

    @property
    def pc(self) -> int:
        return len(self._units)

    def label(self, name: str) -> None:
        if name in self._labels:
            raise ValueError(f"Duplicate label: {name}")
        self._labels[name] = self.pc

    def emit(self, *units: int) -> None:
        for u in units:
            self._units.append(u & 0xFFFF)

    def const4(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 15 and -8 <= val <= 7
        self.emit(0x12 | (dst << 8) | ((val & 0xF) << 12))

    def const_wide16(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 255 and -32768 <= val <= 32767
        self.emit(0x16 | (dst << 8), val & 0xFFFF)

    def const_string(self, dst: int, str_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= str_idx <= 0xFFFF
        self.emit(0x1A | (dst << 8), str_idx)

    def move_object(self, dst: int, src: int) -> None:
        assert 0 <= dst <= 15 and 0 <= src <= 15
        self.emit(0x07 | (dst << 8) | (src << 12))

    def move_result(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0A | (dst << 8))

    def move_result_object(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0C | (dst << 8))

    def move_exception(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0D | (dst << 8))

    def return_void(self) -> None:
        self.emit(0x0E)

    def return_int(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x0F | (reg << 8))

    def throw(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x27 | (reg << 8))

    def array_length(self, dst: int, arr: int) -> None:
        assert 0 <= dst <= 15 and 0 <= arr <= 15
        self.emit(0x21 | (dst << 8) | (arr << 12))

    def new_instance(self, dst: int, type_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= type_idx <= 0xFFFF
        self.emit(0x22 | (dst << 8), type_idx)

    def aget_object(self, dst: int, arr: int, idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= arr <= 255 and 0 <= idx <= 255
        self.emit(0x46 | (dst << 8), arr | (idx << 8))

    def iget(self, dst: int, obj: int, field_idx: int) -> None:
        assert 0 <= dst <= 15 and 0 <= obj <= 15 and 0 <= field_idx <= 0xFFFF
        self.emit(0x52 | (dst << 8) | (obj << 12), field_idx)

    def sget_object(self, dst: int, field_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x62 | (dst << 8), field_idx)

    def add_int_lit8(self, dst: int, src: int, lit: int) -> None:
        assert 0 <= dst <= 255 and 0 <= src <= 255 and -128 <= lit <= 127
        self.emit(0xD8 | (dst << 8), src | ((lit & 0xFF) << 8))

    def _invoke_35c(self, opcode: int, method_idx: int, regs: tuple[int, ...]) -> None:
        count = len(regs)
        assert 0 <= count <= 5 and 0 <= method_idx <= 0xFFFF
        padded = list(regs) + [0] * (5 - count)
        for r in padded:
            assert 0 <= r <= 15
        c, d, e, f, g = padded
        w0 = opcode | (g << 8) | (count << 12)
        w2 = c | (d << 4) | (e << 8) | (f << 12)
        self.emit(w0, method_idx, w2)

    def invoke_virtual(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x6E, method_idx, regs)

    def invoke_direct(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x70, method_idx, regs)

    def invoke_static(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x71, method_idx, regs)

    def goto16(self, target: str) -> None:
        origin = self.pc
        self.emit(0x29, 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def if_ge(self, a: int, b: int, target: str) -> None:
        assert 0 <= a <= 15 and 0 <= b <= 15
        origin = self.pc
        self.emit(0x35 | (a << 8) | (b << 12), 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def if_eqz(self, reg: int, target: str) -> None:
        assert 0 <= reg <= 255
        origin = self.pc
        self.emit(0x38 | (reg << 8), 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def if_nez(self, reg: int, target: str) -> None:
        assert 0 <= reg <= 255
        origin = self.pc
        self.emit(0x39 | (reg << 8), 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def finalize(self) -> tuple[list[int], dict[str, int]]:
        units = list(self._units)
        for origin, patch_idx, label, kind in self._fixups:
            if label not in self._labels:
                raise ValueError(f"Unresolved branch label: {label}")
            delta = self._labels[label] - origin
            if kind == "i16":
                if not (-32768 <= delta <= 32767):
                    raise ValueError(f"Branch delta out of int16 range: {delta}")
                units[patch_idx] = delta & 0xFFFF
            else:
                raise ValueError(f"Unsupported fixup kind: {kind}")
        return units, dict(self._labels)


def build_fastui_dex() -> bytes:
    """Assemble the standalone `TspiFastUi` DEX 035 binary purely in Python stdlib.

    Supports both one-shot mode (`--compressed` / `--uncompressed <outPath>`) and short-lived
    burst daemon mode (`--daemon <nonce> <outPath>`), reading `DUMP_C` / `DUMP_U` / `QUIT`
    lines from stdin and framing responses with per-session unspoofable nonce markers:
      - Startup: `TSPI_READY_<nonce> <pid>\\n`
      - XML frame: `<xml>\\nTSPI_END_<nonce>\\n`
      - Null root: `TSPI_NULL_<nonce>\\n`
      - Request error: stack trace on stderr + `\\nTSPI_ERR_<nonce>\\n` followed by clean exit

    Always disconnects `UiAutomationShellWrapper` in `finally` on `QUIT`, stdin EOF, or error.
    """
    # --- Declare all symbols ---
    cls_self = "LTspiFastUi;"
    cls_obj = "Ljava/lang/Object;"
    cls_str = "Ljava/lang/String;"
    cls_str_arr = "[Ljava/lang/String;"
    cls_thr = "Ljava/lang/Throwable;"
    cls_file = "Ljava/io/File;"
    cls_is = "Ljava/io/InputStream;"
    cls_reader = "Ljava/io/Reader;"
    cls_isr = "Ljava/io/InputStreamReader;"
    cls_br = "Ljava/io/BufferedReader;"
    cls_sys = "Ljava/lang/System;"
    cls_ps = "Ljava/io/PrintStream;"
    cls_thread = "Ljava/lang/Thread;"
    cls_proc = "Landroid/os/Process;"
    cls_ua = "Landroid/app/UiAutomation;"
    cls_ani = "Landroid/view/accessibility/AccessibilityNodeInfo;"
    cls_dmg = "Landroid/hardware/display/DisplayManagerGlobal;"
    cls_disp = "Landroid/view/Display;"
    cls_pt = "Landroid/graphics/Point;"
    cls_wrap = "Lcom/android/uiautomator/core/UiAutomationShellWrapper;"
    cls_dumper = "Lcom/android/uiautomator/core/AccessibilityNodeInfoDumper;"

    const_strings = [
        "/dev/tty",
        "--uncompressed",
        "--compressed",
        "--daemon",
        "-",
        " ",
        "QUIT",
        "DUMP_C",
        "DUMP_U",
        "TSPI_READY_",
        "TSPI_END_",
        "TSPI_NULL_",
        "TSPI_ERR_",
        "ERROR: null root node returned by TspiFastUi.",
        "TspiFastUi.java",
    ]

    p_main = _ProtoKey("V", (cls_str_arr,))
    p_dump_once = _ProtoKey("I", (cls_wrap, cls_ua, "Z", cls_str))
    p_v = _ProtoKey("V", ())
    p_vi = _ProtoKey("V", ("I",))
    p_vz = _ProtoKey("V", ("Z",))
    p_vj = _ProtoKey("V", ("J",))
    p_vs = _ProtoKey("V", (cls_str,))
    p_vis = _ProtoKey("V", (cls_is,))
    p_vr = _ProtoKey("V", (cls_reader,))
    p_vps = _ProtoKey("V", (cls_ps,))
    p_vpt = _ProtoKey("V", (cls_pt,))
    p_zo = _ProtoKey("Z", (cls_obj,))
    p_zs = _ProtoKey("Z", (cls_str,))
    p_i = _ProtoKey("I", ())
    p_s = _ProtoKey(cls_str, ())
    p_ua = _ProtoKey(cls_ua, ())
    p_ani = _ProtoKey(cls_ani, ())
    p_dmg = _ProtoKey(cls_dmg, ())
    p_disp_i = _ProtoKey(cls_disp, ("I",))
    p_dump = _ProtoKey("V", (cls_ani, cls_file, "I", "I", "I"))

    fields = [
        _FieldKey(cls_sys, "in", cls_is),
        _FieldKey(cls_sys, "out", cls_ps),
        _FieldKey(cls_sys, "err", cls_ps),
        _FieldKey(cls_pt, "x", "I"),
        _FieldKey(cls_pt, "y", "I"),
    ]

    methods = [
        _MethodKey(cls_self, "main", p_main),
        _MethodKey(cls_self, "dumpOnce", p_dump_once),
        _MethodKey(cls_str, "equals", p_zo),
        _MethodKey(cls_str, "startsWith", p_zs),
        _MethodKey(cls_thr, "printStackTrace", p_vps),
        _MethodKey(cls_isr, "<init>", p_vis),
        _MethodKey(cls_br, "<init>", p_vr),
        _MethodKey(cls_br, "readLine", p_s),
        _MethodKey(cls_ps, "print", p_vs),
        _MethodKey(cls_ps, "println", p_v),
        _MethodKey(cls_ps, "println", p_vi),
        _MethodKey(cls_ps, "println", p_vs),
        _MethodKey(cls_ps, "flush", p_v),
        _MethodKey(cls_sys, "exit", p_vi),
        _MethodKey(cls_proc, "myPid", p_i),
        _MethodKey(cls_wrap, "<init>", p_v),
        _MethodKey(cls_wrap, "connect", p_v),
        _MethodKey(cls_wrap, "disconnect", p_v),
        _MethodKey(cls_wrap, "setCompressedLayoutHierarchy", p_vz),
        _MethodKey(cls_wrap, "getUiAutomation", p_ua),
        _MethodKey(cls_ua, "getRootInActiveWindow", p_ani),
        _MethodKey(cls_thread, "sleep", p_vj),
        _MethodKey(cls_dmg, "getInstance", p_dmg),
        _MethodKey(cls_dmg, "getRealDisplay", p_disp_i),
        _MethodKey(cls_disp, "getRotation", p_i),
        _MethodKey(cls_disp, "getRealSize", p_vpt),
        _MethodKey(cls_pt, "<init>", p_v),
        _MethodKey(cls_file, "<init>", p_vs),
        _MethodKey(cls_dumper, "dumpWindowToFile", p_dump),
    ]

    # Collect unique types, protos, strings
    types_set: set[str] = {cls_self, cls_obj, "V", "Z", "I", "J"}
    protos_set: set[_ProtoKey] = set()
    strings_set: set[str] = set(const_strings)

    for f in fields:
        types_set.add(f.cls)
        types_set.add(f.typ)
        strings_set.add(f.name)
    for m in methods:
        types_set.add(m.cls)
        types_set.add(m.proto.ret)
        types_set.update(m.proto.params)
        protos_set.add(m.proto)
        strings_set.add(m.name)
        strings_set.add(m.proto.shorty)
    strings_set.update(types_set)

    # Sort tables strictly according to DEX spec
    strings_sorted = sorted(strings_set, key=lambda s: s.encode("utf-8"))
    s_idx = {s: i for i, s in enumerate(strings_sorted)}

    types_sorted = sorted(types_set, key=lambda t: s_idx[t])
    t_idx = {t: i for i, t in enumerate(types_sorted)}

    protos_sorted = sorted(
        protos_set,
        key=lambda p: (t_idx[p.ret], tuple(t_idx[x] for x in p.params)),
    )
    p_idx = {p: i for i, p in enumerate(protos_sorted)}

    fields_sorted = sorted(
        fields,
        key=lambda f: (t_idx[f.cls], s_idx[f.name], t_idx[f.typ]),
    )
    f_idx = {f: i for i, f in enumerate(fields_sorted)}

    methods_sorted = sorted(
        methods,
        key=lambda m: (t_idx[m.cls], s_idx[m.name], p_idx[m.proto]),
    )
    m_idx = {m: i for i, m in enumerate(methods_sorted)}

    # --- Assemble `TspiFastUi.dumpOnce(wrapper, ua, compressed, outPath) -> int` ---
    # registers=11 (v0..v10), ins=4 (v7=wrapper, v8=ua, v9=compressed, v10=outPath), outs=5, tries=0
    asm_d = _DexMethodAssembler()
    d_root, d_att, d_max = 0, 1, 2
    d_wrap, d_ua, d_comp, d_path = 7, 8, 9, 10

    asm_d.invoke_virtual(m_idx[_MethodKey(cls_wrap, "setCompressedLayoutHierarchy", p_vz)], d_wrap, d_comp)
    asm_d.const4(d_root, 0)
    asm_d.const4(d_att, 0)
    asm_d.const4(d_max, 4)

    asm_d.label("loop_root")
    asm_d.invoke_virtual(m_idx[_MethodKey(cls_ua, "getRootInActiveWindow", p_ani)], d_ua)
    asm_d.move_result_object(d_root)
    asm_d.if_nez(d_root, "have_root")
    asm_d.add_int_lit8(d_att, d_att, 1)
    asm_d.if_ge(d_att, d_max, "ret_null")
    asm_d.const_wide16(3, 60)  # 60ms in v3:v4
    asm_d.invoke_static(m_idx[_MethodKey(cls_thread, "sleep", p_vj)], 3, 4)
    asm_d.goto16("loop_root")

    asm_d.label("ret_null")
    asm_d.const4(d_root, 0)
    asm_d.return_int(d_root)

    asm_d.label("have_root")
    asm_d.invoke_static(m_idx[_MethodKey(cls_dmg, "getInstance", p_dmg)])
    asm_d.move_result_object(3)
    asm_d.const4(4, 0)
    asm_d.invoke_virtual(m_idx[_MethodKey(cls_dmg, "getRealDisplay", p_disp_i)], 3, 4)
    asm_d.move_result_object(3)  # Display
    asm_d.invoke_virtual(m_idx[_MethodKey(cls_disp, "getRotation", p_i)], 3)
    asm_d.move_result(4)  # rotation
    asm_d.new_instance(5, t_idx[cls_pt])
    asm_d.invoke_direct(m_idx[_MethodKey(cls_pt, "<init>", p_v)], 5)
    asm_d.invoke_virtual(m_idx[_MethodKey(cls_disp, "getRealSize", p_vpt)], 3, 5)
    asm_d.iget(6, 5, f_idx[_FieldKey(cls_pt, "y", "I")])  # size.y before overwriting v5
    asm_d.iget(5, 5, f_idx[_FieldKey(cls_pt, "x", "I")])  # size.x
    asm_d.new_instance(3, t_idx[cls_file])
    asm_d.invoke_direct(m_idx[_MethodKey(cls_file, "<init>", p_vs)], 3, d_path)
    asm_d.invoke_static(
        m_idx[_MethodKey(cls_dumper, "dumpWindowToFile", p_dump)],
        d_root,
        3,
        4,
        5,
        6,
    )
    asm_d.const4(d_root, 1)
    asm_d.return_int(d_root)
    dump_insns, _ = asm_d.finalize()

    # --- Assemble `TspiFastUi.main(String[] args)` ---
    # registers=13 (v0..v12), ins=1 (v12=args), outs=4, tries=3
    asm_m = _DexMethodAssembler()
    v_comp, v_path, v_nonce = 0, 1, 2
    v_wrap, v_ua, v_out, v_br, v_line, v_reqc = 3, 4, 5, 6, 7, 8
    v_t1, v_t2 = 9, 10
    v_args = 12
    # Scratch aliases during arg parsing only (reassigned cleanly at after_args)
    v_len, v_i, v_arg, v_tmp = 9, 10, 3, 4

    asm_m.const4(v_comp, 1)  # compressed = true
    asm_m.const_string(v_path, s_idx["/dev/tty"])
    asm_m.const4(v_nonce, 0)  # daemonNonce = null
    asm_m.array_length(v_len, v_args)
    asm_m.const4(v_i, 0)

    asm_m.label("loop_args")
    asm_m.if_ge(v_i, v_len, "after_args")
    asm_m.aget_object(v_arg, v_args, v_i)

    asm_m.const_string(v_tmp, s_idx["--uncompressed"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_tmp, v_arg)
    asm_m.move_result(v_tmp)
    asm_m.if_eqz(v_tmp, "check_compressed")
    asm_m.const4(v_comp, 0)
    asm_m.goto16("next_arg")

    asm_m.label("check_compressed")
    asm_m.const_string(v_tmp, s_idx["--compressed"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_tmp, v_arg)
    asm_m.move_result(v_tmp)
    asm_m.if_eqz(v_tmp, "check_daemon")
    asm_m.const4(v_comp, 1)
    asm_m.goto16("next_arg")

    asm_m.label("check_daemon")
    asm_m.const_string(v_tmp, s_idx["--daemon"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_tmp, v_arg)
    asm_m.move_result(v_tmp)
    asm_m.if_eqz(v_tmp, "check_path")
    asm_m.add_int_lit8(v_i, v_i, 1)
    asm_m.if_ge(v_i, v_len, "after_args")
    asm_m.aget_object(v_nonce, v_args, v_i)
    asm_m.goto16("next_arg")

    asm_m.label("check_path")
    asm_m.if_eqz(v_arg, "next_arg")
    asm_m.const_string(v_tmp, s_idx["-"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "startsWith", p_zs)], v_arg, v_tmp)
    asm_m.move_result(v_tmp)
    asm_m.if_nez(v_tmp, "next_arg")
    asm_m.move_object(v_path, v_arg)

    asm_m.label("next_arg")
    asm_m.add_int_lit8(v_i, v_i, 1)
    asm_m.goto16("loop_args")

    # Connect UiAutomationShellWrapper once for one-shot or burst daemon loop
    asm_m.label("after_args")
    asm_m.new_instance(v_wrap, t_idx[cls_wrap])
    asm_m.invoke_direct(m_idx[_MethodKey(cls_wrap, "<init>", p_v)], v_wrap)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_wrap, "connect", p_v)], v_wrap)

    asm_m.label("outer_try_1_start")
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_wrap, "getUiAutomation", p_ua)], v_wrap)
    asm_m.move_result_object(v_ua)
    asm_m.if_nez(v_nonce, "daemon_start")

    # --- One-shot path ---
    asm_m.invoke_static(m_idx[_MethodKey(cls_self, "dumpOnce", p_dump_once)], v_wrap, v_ua, v_comp, v_path)
    asm_m.move_result(v_t1)
    asm_m.if_nez(v_t1, "finish_ok")
    asm_m.sget_object(v_t1, f_idx[_FieldKey(cls_sys, "err", cls_ps)])
    asm_m.const_string(v_t2, s_idx["ERROR: null root node returned by TspiFastUi."])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vs)], v_t1, v_t2)
    asm_m.goto16("finish_ok")

    # --- Persistent burst-daemon path ---
    asm_m.label("daemon_start")
    asm_m.sget_object(v_out, f_idx[_FieldKey(cls_sys, "out", cls_ps)])
    asm_m.const_string(v_t1, s_idx["TSPI_READY_"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_t1)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_nonce)
    asm_m.const_string(v_t1, s_idx[" "])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_t1)
    asm_m.invoke_static(m_idx[_MethodKey(cls_proc, "myPid", p_i)])
    asm_m.move_result(v_t1)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vi)], v_out, v_t1)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_out)

    asm_m.sget_object(v_t1, f_idx[_FieldKey(cls_sys, "in", cls_is)])
    asm_m.new_instance(v_t2, t_idx[cls_isr])
    asm_m.invoke_direct(m_idx[_MethodKey(cls_isr, "<init>", p_vis)], v_t2, v_t1)
    asm_m.new_instance(v_br, t_idx[cls_br])
    asm_m.invoke_direct(m_idx[_MethodKey(cls_br, "<init>", p_vr)], v_br, v_t2)

    asm_m.label("daemon_loop")
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_br, "readLine", p_s)], v_br)
    asm_m.move_result_object(v_line)
    asm_m.if_eqz(v_line, "finish_ok")  # stdin EOF -> disconnect & exit cleanly

    asm_m.const_string(v_t1, s_idx["QUIT"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_t1, v_line)
    asm_m.move_result(v_t1)
    asm_m.if_nez(v_t1, "finish_ok")

    asm_m.const_string(v_t1, s_idx["DUMP_C"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_t1, v_line)
    asm_m.move_result(v_t1)
    asm_m.if_eqz(v_t1, "check_dump_u")
    asm_m.const4(v_reqc, 1)
    asm_m.goto16("req_try_start")

    asm_m.label("check_dump_u")
    asm_m.const_string(v_t1, s_idx["DUMP_U"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_t1, v_line)
    asm_m.move_result(v_t1)
    asm_m.if_eqz(v_t1, "daemon_loop")
    asm_m.const4(v_reqc, 0)

    # Inner per-request try block (range 1 -> req_catch)
    asm_m.label("req_try_start")
    asm_m.invoke_static(m_idx[_MethodKey(cls_self, "dumpOnce", p_dump_once)], v_wrap, v_ua, v_reqc, v_path)
    asm_m.move_result(v_t1)
    asm_m.if_nez(v_t1, "dump_ok")
    asm_m.const_string(v_t1, s_idx["TSPI_NULL_"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_t1)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vs)], v_out, v_nonce)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_out)
    asm_m.goto16("daemon_loop")

    asm_m.label("dump_ok")
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_v)], v_out)
    asm_m.const_string(v_t1, s_idx["TSPI_END_"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_t1)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vs)], v_out, v_nonce)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_out)
    asm_m.goto16("daemon_loop")

    # End of inner request try; req_catch itself is protected by outer_catch (range 2)
    asm_m.label("req_try_end")
    asm_m.label("req_catch")
    asm_m.move_exception(v_t1)
    asm_m.sget_object(v_t2, f_idx[_FieldKey(cls_sys, "err", cls_ps)])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_thr, "printStackTrace", p_vps)], v_t1, v_t2)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_v)], v_out)
    asm_m.const_string(v_t2, s_idx["TSPI_ERR_"])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "print", p_vs)], v_out, v_t2)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vs)], v_out, v_nonce)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_out)
    asm_m.goto16("finish_ok")
    asm_m.label("outer_try_end")

    asm_m.label("finish_ok")
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_wrap, "disconnect", p_v)], v_wrap)
    asm_m.sget_object(v_t1, f_idx[_FieldKey(cls_sys, "out", cls_ps)])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_t1)
    asm_m.sget_object(v_t1, f_idx[_FieldKey(cls_sys, "err", cls_ps)])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_t1)
    asm_m.const4(v_t1, 0)
    asm_m.invoke_static(m_idx[_MethodKey(cls_sys, "exit", p_vi)], v_t1)
    asm_m.return_void()

    asm_m.label("outer_catch")
    asm_m.move_exception(v_t1)
    asm_m.sget_object(v_t2, f_idx[_FieldKey(cls_sys, "err", cls_ps)])
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_thr, "printStackTrace", p_vps)], v_t1, v_t2)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_ps, "flush", p_v)], v_t2)
    asm_m.invoke_virtual(m_idx[_MethodKey(cls_wrap, "disconnect", p_v)], v_wrap)
    asm_m.const4(v_t1, 1)
    asm_m.invoke_static(m_idx[_MethodKey(cls_sys, "exit", p_vi)], v_t1)
    asm_m.return_void()

    main_insns, main_labels = asm_m.finalize()

    # --- Compute fixed table offsets ---
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings_sorted) * 4
    proto_ids_off = type_ids_off + len(types_sorted) * 4
    field_ids_off = proto_ids_off + len(protos_sorted) * 12
    method_ids_off = field_ids_off + len(fields_sorted) * 8
    class_defs_off = method_ids_off + len(methods_sorted) * 8
    data_off = class_defs_off + 32  # 1 class_def_item

    # --- Build data section ---
    data = bytearray()
    map_entries: list[tuple[int, int, int]] = [
        (_TYPE_HEADER_ITEM, 1, 0),
        (_TYPE_STRING_ID_ITEM, len(strings_sorted), string_ids_off),
        (_TYPE_TYPE_ID_ITEM, len(types_sorted), type_ids_off),
        (_TYPE_PROTO_ID_ITEM, len(protos_sorted), proto_ids_off),
        (_TYPE_FIELD_ID_ITEM, len(fields_sorted), field_ids_off),
        (_TYPE_METHOD_ID_ITEM, len(methods_sorted), method_ids_off),
        (_TYPE_CLASS_DEF_ITEM, 1, class_defs_off),
    ]

    # 1. type_list items (for protos with params)
    type_list_offsets: dict[tuple[str, ...], int] = {}
    unique_param_lists = []
    for p in protos_sorted:
        if p.params and p.params not in type_list_offsets:
            type_list_offsets[p.params] = 0
            unique_param_lists.append(p.params)

    if unique_param_lists:
        _align4(data)
        type_lists_section_off = data_off + len(data)
        for plist in unique_param_lists:
            _align4(data)
            type_list_offsets[plist] = data_off + len(data)
            data.extend(struct.pack("<I", len(plist)))
            for t in plist:
                data.extend(struct.pack("<H", t_idx[t]))
        map_entries.append((_TYPE_TYPE_LIST, len(unique_param_lists), type_lists_section_off))

    # 2. code_item entries (2 static methods: dumpOnce and main)
    _align4(data)
    code_items_section_off = data_off + len(data)

    # 2a. dumpOnce code_item (tries_size=0)
    dump_code_off = data_off + len(data)
    data.extend(struct.pack("<HHHHII", 11, 4, 5, 0, 0, len(dump_insns)))
    for u in dump_insns:
        data.extend(struct.pack("<H", u))

    # 2b. main code_item (tries_size=3, strictly ascending non-overlapping ranges)
    _align4(data)
    main_code_off = data_off + len(data)
    handlers_buf = bytearray()
    handlers_buf.extend(_uleb128(2))
    off_outer = len(handlers_buf)
    handlers_buf.extend(_sleb128(0))
    handlers_buf.extend(_uleb128(main_labels["outer_catch"]))
    off_req = len(handlers_buf)
    handlers_buf.extend(_sleb128(0))
    handlers_buf.extend(_uleb128(main_labels["req_catch"]))

    main_tries = (
        (
            main_labels["outer_try_1_start"],
            main_labels["req_try_start"] - main_labels["outer_try_1_start"],
            off_outer,
        ),
        (
            main_labels["req_try_start"],
            main_labels["req_try_end"] - main_labels["req_try_start"],
            off_req,
        ),
        (
            main_labels["req_try_end"],
            main_labels["outer_try_end"] - main_labels["req_try_end"],
            off_outer,
        ),
    )
    data.extend(struct.pack("<HHHHII", 13, 1, 4, len(main_tries), 0, len(main_insns)))
    for u in main_insns:
        data.extend(struct.pack("<H", u))
    if len(main_insns) % 2 == 1:
        data.extend(b"\x00\x00")
    for start_addr, insn_cnt, handler_off in main_tries:
        assert insn_cnt > 0
        data.extend(struct.pack("<IHH", start_addr, insn_cnt, handler_off))
    data.extend(handlers_buf)
    map_entries.append((_TYPE_CODE_ITEM, 2, code_items_section_off))

    # 3. string_data_item entries
    string_data_section_off = data_off + len(data)
    string_data_offsets: list[int] = []
    for s in strings_sorted:
        string_data_offsets.append(data_off + len(data))
        utf8 = s.encode("utf-8")
        # All DEX strings here are pure ASCII, so UTF-16 code-unit length == len(s)
        data.extend(_uleb128(len(s)))
        data.extend(utf8)
        data.append(0)
    map_entries.append((_TYPE_STRING_DATA_ITEM, len(strings_sorted), string_data_section_off))

    # 4. class_data_item (2 direct methods sorted strictly by ascending method_idx)
    class_data_off = data_off + len(data)
    direct_methods = sorted(
        [
            (m_idx[_MethodKey(cls_self, "dumpOnce", p_dump_once)], _ACC_PRIVATE | _ACC_STATIC, dump_code_off),
            (m_idx[_MethodKey(cls_self, "main", p_main)], _ACC_PUBLIC | _ACC_STATIC, main_code_off),
        ],
        key=lambda item: item[0],
    )
    data.extend(_uleb128(0))  # static_fields_size
    data.extend(_uleb128(0))  # instance_fields_size
    data.extend(_uleb128(len(direct_methods)))  # direct_methods_size
    data.extend(_uleb128(0))  # virtual_methods_size
    prev_midx = 0
    for midx, acc, coff in direct_methods:
        data.extend(_uleb128(midx - prev_midx))
        data.extend(_uleb128(acc))
        data.extend(_uleb128(coff))
        prev_midx = midx
    map_entries.append((_TYPE_CLASS_DATA_ITEM, 1, class_data_off))

    # 5. map_list (must be 4-byte aligned and include itself)
    _align4(data)
    map_off = data_off + len(data)
    map_entries.append((_TYPE_MAP_LIST, 1, map_off))
    data.extend(struct.pack("<I", len(map_entries)))
    for item_type, count, off in map_entries:
        data.extend(struct.pack("<HHII", item_type, 0, count, off))

    data_size = len(data)
    file_size = data_off + data_size

    # --- Assemble full DEX image ---
    out = bytearray()
    # Placeholder header (checksum & sha1 filled at the end)
    out.extend(
        struct.pack(
            "<8sI20sIIIIIIIIIIIIIIIIIIII",
            DEX_MAGIC_035,
            0,  # checksum placeholder
            b"\x00" * 20,  # signature placeholder
            file_size,
            header_size,
            ENDIAN_CONSTANT,
            0,  # link_size
            0,  # link_off
            map_off,
            len(strings_sorted),
            string_ids_off,
            len(types_sorted),
            type_ids_off,
            len(protos_sorted),
            proto_ids_off,
            len(fields_sorted),
            field_ids_off,
            len(methods_sorted),
            method_ids_off,
            1,  # class_defs_size
            class_defs_off,
            data_size,
            data_off,
        )
    )
    assert len(out) == header_size

    for off in string_data_offsets:
        out.extend(struct.pack("<I", off))
    for t in types_sorted:
        out.extend(struct.pack("<I", s_idx[t]))
    for p in protos_sorted:
        param_off = type_list_offsets[p.params] if p.params else 0
        out.extend(struct.pack("<III", s_idx[p.shorty], t_idx[p.ret], param_off))
    for f in fields_sorted:
        out.extend(struct.pack("<HHI", t_idx[f.cls], t_idx[f.typ], s_idx[f.name]))
    for m in methods_sorted:
        out.extend(struct.pack("<HHI", t_idx[m.cls], p_idx[m.proto], s_idx[m.name]))

    # class_def_item
    out.extend(
        struct.pack(
            "<IIIIIIII",
            t_idx[cls_self],
            _ACC_PUBLIC | _ACC_FINAL,
            t_idx[cls_obj],
            0,  # interfaces_off
            s_idx["TspiFastUi.java"],
            0,  # annotations_off
            class_data_off,
            0,  # static_values_off
        )
    )
    assert len(out) == data_off
    out.extend(data)
    assert len(out) == file_size

    # Compute DEX SHA-1 signature (bytes [32:]) and Adler-32 checksum (bytes [12:])
    sha1 = hashlib.sha1(out[32:]).digest()
    out[12:32] = sha1
    checksum = zlib.adler32(out[12:]) & 0xFFFFFFFF
    out[8:12] = struct.pack("<I", checksum)
    return bytes(out)


def fastui_dex_sha256_prefix() -> str:
    """Short deterministic content digest for caching the generated `TspiFastUi` DEX."""
    return hashlib.sha256(build_fastui_dex()).hexdigest()[:12]


def ensure_local_fastui_dex(cache_dir: str | None = None) -> Path:
    """Write `TspiFastUi` DEX 035 atomically to the user cache directory and return its path."""
    dex_bytes = build_fastui_dex()
    digest = hashlib.sha256(dex_bytes).hexdigest()[:12]
    target = get_cache_dir(cache_dir) / f"fastui-{digest}.dex"
    if target.is_file() and target.stat().st_size == len(dex_bytes):
        return target

    tmp_out = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        tmp_out.write_bytes(dex_bytes)
        try:
            os.chmod(tmp_out, 0o644)
        except OSError:
            pass
        os.replace(tmp_out, target)
        return target
    finally:
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass


class FastUiSession:
    """Manages a transient read-only (`chmod 444`) on-phone `TspiFastUi` DEX with burst-daemon reuse.

    When `use_daemon=True` and the transport supports bidirectional `shell,v2` streams, keeps a
    single `TspiFastUi --daemon` `app_process` warm across back-to-back UI dumps (~35–80 ms/dump
    vs ~1.2 s cold ART boot) and automatically disconnects `UiAutomation` + exits after
    `daemon_idle_sec` of inactivity (or immediately on `stop_daemon()` / `cleanup()` / stdin EOF).
    """

    def __init__(
        self,
        transport: AdbTransport,
        serial: str,
        *,
        cache_dir: str | None = None,
        use_daemon: bool = True,
        daemon_idle_sec: float = DEFAULT_FASTUI_DAEMON_IDLE_SEC,
    ) -> None:
        self._transport = transport
        self._serial = serial
        self._cache_dir = cache_dir
        self._use_daemon = bool(use_daemon)
        self._daemon_idle_sec = max(0.05, float(daemon_idle_sec))
        self._remote_path: str | None = None
        self._failed: bool = False
        self._failed_until: float = 0.0
        self._transient_cooldown_sec: float = 20.0
        self._daemon_unsupported: bool = False
        self._op_lock = threading.Lock()
        self._daemon: ShellV2Stream | None = None
        self._daemon_nonce: str = ""
        self._daemon_pid: int | None = None
        self._idle_timer: threading.Timer | None = None
        self._idle_gen: int = 0
        self._last_dump_mode: str = ""

    @property
    def remote_path(self) -> str | None:
        return self._remote_path

    @property
    def failed(self) -> bool:
        return self._failed or (self._failed_until > time.monotonic())

    def set_daemon_idle_sec(self, idle_sec: float) -> None:
        """Dynamically adjust burst-daemon idle TTL (e.g. longer during active tasks, shorter after)."""
        val = max(0.05, min(60.0, float(idle_sec)))
        with self._op_lock:
            self._daemon_idle_sec = val
            if self._daemon is not None and not self._daemon.closed and not self._daemon.eof and self._idle_timer is not None:
                self._schedule_idle_timer_locked()

    def reset_failure(self) -> None:
        """Clear transient cooldown so fastui can be retried cleanly."""
        with self._op_lock:
            self._failed_until = 0.0

    @property
    def daemon_active(self) -> bool:
        d = self._daemon
        return d is not None and not d.closed and not d.eof

    @property
    def daemon_pid(self) -> int | None:
        return self._daemon_pid

    @property
    def last_dump_mode(self) -> str:
        return self._last_dump_mode

    def _cancel_idle_timer_locked(self) -> None:
        t = self._idle_timer
        self._idle_timer = None
        self._idle_gen += 1
        if t is not None:
            t.cancel()

    def _schedule_idle_timer_locked(self) -> None:
        self._cancel_idle_timer_locked()
        if self._daemon is None or self._daemon.closed or self._daemon.eof:
            return
        gen = self._idle_gen
        t = threading.Timer(self._daemon_idle_sec, self._on_idle_timeout, args=(gen,))
        t.daemon = True
        self._idle_timer = t
        t.start()

    def _on_idle_timeout(self, expected_gen: int) -> None:
        with self._op_lock:
            if expected_gen != self._idle_gen or self._daemon is None:
                return
            self._stop_daemon_locked(graceful=True)

    def _stop_daemon_locked(self, *, graceful: bool) -> None:
        self._cancel_idle_timer_locked()
        stream = self._daemon
        pid = self._daemon_pid
        nonce = self._daemon_nonce
        self._daemon = None
        self._daemon_nonce = ""
        self._daemon_pid = None
        if stream is None:
            return

        # Require confirmed ID_EXIT (exit_code is not None), not raw TCP EOF, before skipping kill -TERM
        clean_exited = stream.exit_code is not None
        try:
            if graceful and not stream.closed and not stream.eof:
                try:
                    stream.write_stdin(b"QUIT\n", timeout_sec=1.0)
                    rc = stream.wait_exit(timeout_sec=1.5)
                    if rc is not None:
                        clean_exited = True
                except Exception:
                    pass
            elif not stream.closed:
                try:
                    stream.close_stdin(timeout_sec=0.2)
                except Exception:
                    pass
        finally:
            stream.close()

        if not clean_exited:
            self._kill_daemon_best_effort(pid=pid, nonce=nonce)

    def _kill_daemon_best_effort(self, *, pid: int | None, nonce: str) -> None:
        """Best-effort nonce-scoped, self-match-safe terminate for daemon `app_process` + `sh -c` wrapper."""
        if nonce:
            pid_part = ""
            if pid is not None and pid > 1:
                pid_part = (
                    f"(tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null | grep -Fq 'TspiFastUi --daemon {nonce}' "
                    f"&& kill -TERM {pid} 2>/dev/null || true); "
                )
            # Single `ps` scan (~15 ms) terminates both `app_process` and its `adbd` `sh -c ... | exec cat`
            # wrapper process group (excluding our own kill shell PID/PGID and split-quoting `exec app_process`
            # so this kill shell's own `sh -c` cmdline can never self-match), then briefly reaps before return.
            cmd = (
                pid_part
                + "mypg=$$; "
                + "if read -r _s < /proc/$$/stat 2>/dev/null; then "
                + "_s=${_s##*) }; set -- $_s; [ -n \"${3:-}\" ] && mypg=$3; fi; "
                + "(ps -A -o PID,PGID,ARGS 2>/dev/null) | while read -r p pg args; do "
                + "case \"$p\" in ''|*[!0-9]*) continue ;; esac; "
                + "[ \"$p\" -le 1 ] && continue; "
                + "[ \"$p\" = \"$$\" ] && continue; "
                + "[ -n \"$pg\" ] && [ \"$pg\" = \"$mypg\" ] && continue; "
                + "case \"$args\" in "
                + "app_process*\\ *|*/app_process*\\ *|*'exec ''app_process'*) "
                + f"case \"$args\" in *'TspiFastUi --daemon {nonce}'*) "
                + "kill -TERM \"$p\" 2>/dev/null || true; "
                + "if [ \"$p\" = \"$pg\" ]; then kill -TERM -- \"-$pg\" 2>/dev/null || true; fi; "
                + "i=0; while [ \"$i\" -lt 8 ] && kill -0 \"$p\" 2>/dev/null; do sleep 0.02 2>/dev/null || break; i=$((i+1)); done; "
                + "if kill -0 \"$p\" 2>/dev/null; then "
                + "kill -KILL \"$p\" 2>/dev/null || true; "
                + "if [ \"$p\" = \"$pg\" ]; then kill -KILL -- \"-$pg\" 2>/dev/null || true; fi; "
                + "fi ;; esac ;; esac; "
                + "done"
            )
        elif pid is not None and pid > 1:
            cmd = (
                f"tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null | grep -Fq 'TspiFastUi' "
                f"&& kill -TERM {pid} 2>/dev/null || true"
            )
        else:
            return
        try:
            self._transport.shell(self._serial, cmd, timeout_sec=2.0)
        except Exception:
            pass

    def stop_daemon(self, *, graceful: bool = True) -> None:
        """Explicitly disconnect `UiAutomation` and stop any active burst daemon (keeps DEX)."""
        with self._op_lock:
            self._stop_daemon_locked(graceful=graceful)

    def _mark_failed_locked(self, *, permanent: bool = True, cooldown_sec: float | None = None) -> None:
        if permanent:
            self._failed = True
        else:
            cd = self._transient_cooldown_sec if cooldown_sec is None else max(0.01, float(cooldown_sec))
            self._failed_until = time.monotonic() + cd
        self._cleanup_locked()

    def mark_failed(self, *, permanent: bool = True, cooldown_sec: float | None = None) -> None:
        """Disable `fastui` permanently (linkage/API incompatibility) or for a transient cooldown."""
        with self._op_lock:
            self._mark_failed_locked(permanent=permanent, cooldown_sec=cooldown_sec)

    def _ensure_ready_locked(self, *, cancel_token: CancelLike | None = None) -> str | None:
        if self._remote_path is not None:
            return self._remote_path
        if self._failed or (self._failed_until > time.monotonic()):
            return None
        if cancel_token is not None:
            cancel_token.check()
        try:
            local_dex = ensure_local_fastui_dex(self._cache_dir)
        except OSError:
            self._failed_until = time.monotonic() + self._transient_cooldown_sec
            return None

        remote = f"/data/local/tmp/tspi_fastui_{os.getpid()}_{secrets.token_hex(4)}.dex"
        try:
            self._transport.push(self._serial, str(local_dex), remote, timeout_sec=10.0, cancel_token=cancel_token)
            # Android 14-16 Safer Dynamic Code Loading requires DEX files loaded by app_process to be read-only
            res = self._transport.shell(self._serial, f"chmod 444 {remote}", timeout_sec=5.0, cancel_token=cancel_token)
            if not res.ok:
                self._remove_remote_best_effort(remote)
                self._failed_until = time.monotonic() + self._transient_cooldown_sec
                return None
            self._remote_path = remote
            return remote
        except BaseException as exc:
            self._remove_remote_best_effort(remote)
            if isinstance(exc, (TaskCancelledError, SystemExit, KeyboardInterrupt)):
                raise
            self._failed_until = time.monotonic() + self._transient_cooldown_sec
            return None

    def ensure_ready(self, *, cancel_token: CancelLike | None = None) -> str | None:
        with self._op_lock:
            return self._ensure_ready_locked(cancel_token=cancel_token)

    def _start_daemon_locked(
        self,
        remote: str,
        *,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> tuple[bool, str]:
        nonce = secrets.token_hex(8)
        ready_mk = f"TSPI_READY_{nonce}".encode("ascii")
        cmd = (
            f"[ -r {remote} ] || {{ echo TSPI_FASTUI_MISSING >&2; exit 42; }}; "
            f"(CLASSPATH=/system/framework/uiautomator.jar:{remote} "
            f"exec app_process /system/bin TspiFastUi --daemon {nonce} /proc/self/fd/1) | exec cat"
        )
        try:
            stream = self._transport.open_shell_v2_stream(
                self._serial,
                cmd,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
        except AdbTransportError as exc:
            adb_err = str(exc.details.get("adb_error") or "").lower()
            if any(tok in adb_err for tok in ("unknown", "unsupported", "invalid", "shell,v2")):
                self._daemon_unsupported = True
                return False, "__UNSUPPORTED__"
            raise

        try:
            mk, body, mk_line, stderr = stream.read_until_any_marker(
                (ready_mk,),
                timeout_sec=min(max(0.05, float(timeout_sec)), 10.0),
                cancel_token=cancel_token,
            )
        except BaseException:
            try:
                stream.close_stdin(timeout_sec=0.2)
            finally:
                stream.close()
            self._kill_daemon_best_effort(pid=None, nonce=nonce)
            raise

        if mk is None:
            exit_code = stream.exit_code
            try:
                if exit_code is None:
                    stream.close_stdin(timeout_sec=0.2)
            finally:
                stream.close()
            if exit_code is None:
                self._kill_daemon_best_effort(pid=None, nonce=nonce)
            if exit_code == 42 or "TSPI_FASTUI_MISSING" in stderr:
                return False, "TSPI_FASTUI_MISSING"
            body_txt = body.decode("utf-8", errors="replace").strip()
            combined = f"{body_txt}\n{stderr.strip()}".strip() if body_txt and stderr.strip() else (body_txt or stderr.strip())
            return False, combined

        parts = mk_line.decode("ascii", errors="ignore").split()
        pid = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        self._daemon = stream
        self._daemon_nonce = nonce
        self._daemon_pid = pid
        return True, ""

    def _dump_xml_daemon_locked(
        self,
        *,
        compressed: bool,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> str | None:
        """Execute a dump over the burst daemon. Returns `None` only when falling back to one-shot."""
        req_cmd = b"DUMP_C\n" if compressed else b"DUMP_U\n"
        restarted = False
        dex_repushed = False
        deadline = time.monotonic() + max(0.05, float(timeout_sec))

        for _ in range(3):
            fresh_start = False
            if self._daemon is None or self._daemon.closed or self._daemon.eof:
                self._stop_daemon_locked(graceful=False)
                remote = self._ensure_ready_locked(cancel_token=cancel_token)
                if remote is None:
                    raise AdbTransportError(
                        "fastui DEX is unavailable for this session",
                        details={"stage": "fastui_unavailable"},
                    )
                rem_start = deadline - time.monotonic()
                if rem_start <= 0.0:
                    raise AdbTransportError(f"TspiFastUi daemon timed out after {timeout_sec}s")
                ok, err_txt = self._start_daemon_locked(
                    remote,
                    timeout_sec=rem_start,
                    cancel_token=cancel_token,
                )
                if not ok:
                    if err_txt == "__UNSUPPORTED__":
                        return None
                    if err_txt == "TSPI_FASTUI_MISSING":
                        self._remote_path = None
                        self._remove_remote_best_effort(remote)
                        if not dex_repushed:
                            dex_repushed = True
                            continue
                        self._mark_failed_locked()
                        raise AdbTransportError(
                            "fastui DEX is unavailable after re-push",
                            details={"stage": "fastui_unavailable"},
                        )
                    return err_txt
                fresh_start = True

            stream = self._daemon
            assert stream is not None
            nonce = self._daemon_nonce
            end_mk = f"TSPI_END_{nonce}".encode("ascii")
            null_mk = f"TSPI_NULL_{nonce}".encode("ascii")
            err_mk = f"TSPI_ERR_{nonce}".encode("ascii")
            stream.take_stderr()  # Discard stale startup warnings before this request

            try:
                rem_write = deadline - time.monotonic()
                if rem_write <= 0.0:
                    raise AdbTransportError(f"TspiFastUi daemon timed out after {timeout_sec}s")
                stream.write_stdin(req_cmd, timeout_sec=min(rem_write, 5.0), cancel_token=cancel_token)
                rem_read = deadline - time.monotonic()
                if rem_read <= 0.0:
                    raise AdbTransportError(f"TspiFastUi daemon timed out after {timeout_sec}s")
                mk, body, _, stderr = stream.read_until_any_marker(
                    (end_mk, null_mk, err_mk),
                    timeout_sec=rem_read,
                    cancel_token=cancel_token,
                )
            except TaskCancelledError:
                self._stop_daemon_locked(graceful=False)
                raise
            except AdbTransportError as exc:
                self._stop_daemon_locked(graceful=False)
                low_err = str(exc).lower()
                if not fresh_start and not restarted and "timed out" not in low_err and "max_bytes" not in low_err:
                    restarted = True
                    continue
                raise
            except BaseException:
                self._stop_daemon_locked(graceful=False)
                raise

            if mk is None:
                body_txt = body.decode("utf-8", errors="replace").strip()
                err_out = f"{body_txt}\n{stderr.strip()}".strip() if body_txt and stderr.strip() else (body_txt or stderr.strip())
                self._stop_daemon_locked(graceful=False)
                low_out = err_out.lower()
                is_signal_death = not body_txt and (
                    not err_out
                    or (
                        ("killed" in low_out or "terminated" in low_out)
                        and "exception" not in low_out
                        and "error" not in low_out
                    )
                )
                if not fresh_start and not restarted and is_signal_death:
                    restarted = True
                    continue
                return err_out

            if mk == null_mk:
                self._last_dump_mode = "daemon"
                self._schedule_idle_timer_locked()
                return "ERROR: null root node returned by TspiFastUi."

            if mk == err_mk:
                # Daemon exits cleanly right after TSPI_ERR; drain late ID_STDERR packets before stopping
                late_stderr = ""
                try:
                    stream.wait_exit(timeout_sec=0.4)
                    late_stderr = stream.take_stderr()
                finally:
                    self._stop_daemon_locked(graceful=False)
                full_stderr = f"{stderr}{late_stderr}".strip()
                body_txt = body.decode("utf-8", errors="replace").strip()
                return full_stderr or body_txt or "ERROR: TspiFastUi daemon request failed."

            self._last_dump_mode = "daemon"
            self._schedule_idle_timer_locked()
            xml_text = body.decode("utf-8", errors="replace")
            if "<hierarchy" in xml_text and "</hierarchy>" in xml_text:
                return xml_text
            return f"{xml_text}\n{stderr}".strip() if stderr else xml_text.strip()

        raise AdbTransportError(
            "fastui daemon failed after restart attempts",
            details={"stage": "fastui_unavailable"},
        )

    def _dump_xml_oneshot_locked(
        self,
        *,
        compressed: bool,
        timeout_sec: float,
        cancel_token: CancelLike | None,
    ) -> str:
        flag = "--compressed" if compressed else "--uncompressed"
        for attempt in range(2):
            remote = self._ensure_ready_locked(cancel_token=cancel_token)
            if remote is None:
                raise AdbTransportError(
                    "fastui DEX is unavailable for this session",
                    details={"stage": "fastui_unavailable"},
                )
            # Pipe stdout through `cat` so app_process fd 1 is a Linux pipe rather than adbd's
            # AF_UNIX socketpair (Linux returns ENXIO on open("/proc/self/fd/1") for sockets),
            # while preserving separate shell,v2 stderr capture for diagnostics/errors.
            cmd = (
                f"[ -r {remote} ] || {{ echo TSPI_FASTUI_MISSING >&2; exit 42; }}; "
                f"(CLASSPATH=/system/framework/uiautomator.jar:{remote} "
                f"app_process /system/bin TspiFastUi {flag} /proc/self/fd/1) | cat"
            )
            res = self._transport.shell(
                self._serial,
                cmd,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )
            if res.exit_code == 42 or "TSPI_FASTUI_MISSING" in res.stderr:
                # Best-effort remove stale/unreadable path before re-pushing or disabling
                self._remote_path = None
                self._remove_remote_best_effort(remote)
                if attempt == 0:
                    continue
                self._mark_failed_locked()
                raise AdbTransportError(
                    "fastui DEX is unavailable after re-push",
                    details={"stage": "fastui_unavailable"},
                )
            self._last_dump_mode = "oneshot"
            if "<hierarchy" in res.stdout and "</hierarchy>" in res.stdout:
                return res.stdout
            return res.combined
        raise AdbTransportError(
            "fastui DEX is unavailable after re-push",
            details={"stage": "fastui_unavailable"},
        )

    def dump_xml(
        self,
        *,
        compressed: bool = True,
        timeout_sec: float = 10.0,
        cancel_token: CancelLike | None = None,
    ) -> str:
        """Capture UI hierarchy XML via burst-daemon `TspiFastUi` (falling back to one-shot)."""
        if cancel_token is not None:
            cancel_token.check()
        with self._op_lock:
            self._cancel_idle_timer_locked()
            want_daemon = (
                self._use_daemon
                and not self._daemon_unsupported
                and bool(getattr(self._transport, "supports_shell_v2_stream", False))
            )
            if want_daemon:
                res = self._dump_xml_daemon_locked(
                    compressed=compressed,
                    timeout_sec=timeout_sec,
                    cancel_token=cancel_token,
                )
                if res is not None:
                    return res
            return self._dump_xml_oneshot_locked(
                compressed=compressed,
                timeout_sec=timeout_sec,
                cancel_token=cancel_token,
            )

    def _remove_remote_best_effort(self, path: str) -> None:
        stem = Path(path).stem
        try:
            self._transport.shell(
                self._serial,
                f"rm -f {path} /data/local/tmp/oat/*/{stem}.* 2>/dev/null || true",
                timeout_sec=4.0,
            )
        except Exception:
            pass

    def _cleanup_locked(self) -> bool:
        path = self._remote_path
        self._remote_path = None
        try:
            self._stop_daemon_locked(graceful=True)
        finally:
            if path:
                self._remove_remote_best_effort(path)
        return bool(path)

    def cleanup(self) -> bool:
        """Stop any burst daemon and delete transient on-phone `TspiFastUi` DEX unconditionally."""
        with self._op_lock:
            return self._cleanup_locked()
