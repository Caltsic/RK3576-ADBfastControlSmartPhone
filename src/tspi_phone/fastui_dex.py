"""Zero-dependency pure-Python DEX 035 assembler for `TspiFastUi` (no-waitForIdle UI dumper).

Why this exists:
    Android's stock `/system/bin/uiautomator dump` hardcodes `uiAutomation.waitForIdle(1000, 10000)`
    inside `com.android.commands.uiautomator.DumpCommand`, which:
    1) Forces >= 1.0s stall even on static screens (2.2–3.4s total dump time);
    2) Fails after 10s with `ERROR: could not get idle state.` on any screen with continuous
       animations (Douyin/Bilibili video, Taobao carousels, maps, blinking search cursors).

Design:
    Generates a tiny (~1.8 KiB) standalone DEX 035 bytecode module containing a single class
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
import zlib
from dataclasses import dataclass
from pathlib import Path

from .config import get_cache_dir
from .exceptions import AdbTransportError, TaskCancelledError
from .transport import AdbTransport, CancelLike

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

    Equivalent Java implementation:
        public final class TspiFastUi {
            public static void main(String[] args) throws Throwable {
                boolean compressed = true;
                String outPath = "/dev/tty";
                for (int i = 0; i < args.length; i++) {
                    String arg = args[i];
                    if ("--uncompressed".equals(arg)) {
                        compressed = false;
                    } else if ("--compressed".equals(arg)) {
                        compressed = true;
                    } else if (arg != null && !arg.startsWith("-")) {
                        outPath = arg;
                    }
                }
                UiAutomationShellWrapper wrapper = new UiAutomationShellWrapper();
                wrapper.connect();
                try {
                    wrapper.setCompressedLayoutHierarchy(compressed);
                    UiAutomation ua = wrapper.getUiAutomation();
                    AccessibilityNodeInfo root = null;
                    for (int attempt = 0; attempt < 4; attempt++) {
                        root = ua.getRootInActiveWindow();
                        if (root != null) break;
                        Thread.sleep(60L);
                    }
                    if (root == null) {
                        System.err.println("ERROR: null root node returned by TspiFastUi.");
                        return;
                    }
                    Display display = DisplayManagerGlobal.getInstance().getRealDisplay(0);
                    int rot = display.getRotation();
                    Point size = new Point();
                    display.getRealSize(size);
                    AccessibilityNodeInfoDumper.dumpWindowToFile(
                        root, new File(outPath), rot, size.x, size.y
                    );
                } finally {
                    wrapper.disconnect();
                }
            }
        }
    """
    # --- Declare all symbols ---
    cls_self = "LTspiFastUi;"
    cls_obj = "Ljava/lang/Object;"
    cls_str = "Ljava/lang/String;"
    cls_str_arr = "[Ljava/lang/String;"
    cls_file = "Ljava/io/File;"
    cls_sys = "Ljava/lang/System;"
    cls_ps = "Ljava/io/PrintStream;"
    cls_thread = "Ljava/lang/Thread;"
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
        "-",
        "ERROR: null root node returned by TspiFastUi.",
        "TspiFastUi.java",
    ]

    p_main = _ProtoKey("V", (cls_str_arr,))
    p_v = _ProtoKey("V", ())
    p_vz = _ProtoKey("V", ("Z",))
    p_vj = _ProtoKey("V", ("J",))
    p_vs = _ProtoKey("V", (cls_str,))
    p_vpt = _ProtoKey("V", (cls_pt,))
    p_zo = _ProtoKey("Z", (cls_obj,))
    p_zs = _ProtoKey("Z", (cls_str,))
    p_i = _ProtoKey("I", ())
    p_ua = _ProtoKey(cls_ua, ())
    p_ani = _ProtoKey(cls_ani, ())
    p_dmg = _ProtoKey(cls_dmg, ())
    p_disp_i = _ProtoKey(cls_disp, ("I",))
    p_dump = _ProtoKey("V", (cls_ani, cls_file, "I", "I", "I"))

    fields = [
        _FieldKey(cls_sys, "err", cls_ps),
        _FieldKey(cls_pt, "x", "I"),
        _FieldKey(cls_pt, "y", "I"),
    ]

    methods = [
        _MethodKey(cls_self, "main", p_main),
        _MethodKey(cls_str, "equals", p_zo),
        _MethodKey(cls_str, "startsWith", p_zs),
        _MethodKey(cls_wrap, "<init>", p_v),
        _MethodKey(cls_wrap, "connect", p_v),
        _MethodKey(cls_wrap, "disconnect", p_v),
        _MethodKey(cls_wrap, "setCompressedLayoutHierarchy", p_vz),
        _MethodKey(cls_wrap, "getUiAutomation", p_ua),
        _MethodKey(cls_ua, "getRootInActiveWindow", p_ani),
        _MethodKey(cls_thread, "sleep", p_vj),
        _MethodKey(cls_ps, "println", p_vs),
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

    # --- Assemble `TspiFastUi.main(String[] args)` ---
    # registers=12 (v0..v11), ins=1 (v11=args), outs=5
    asm = _DexMethodAssembler()
    v_comp, v_path, v_len, v_i, v_arg, v_tmp = 0, 1, 2, 3, 4, 5
    v_args = 11

    asm.const4(v_comp, 1)  # compressed = true
    asm.const_string(v_path, s_idx["/dev/tty"])
    asm.array_length(v_len, v_args)
    asm.const4(v_i, 0)

    asm.label("loop_args")
    asm.if_ge(v_i, v_len, "after_args")
    asm.aget_object(v_arg, v_args, v_i)

    asm.const_string(v_tmp, s_idx["--uncompressed"])
    asm.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_tmp, v_arg)
    asm.move_result(v_tmp)
    asm.if_eqz(v_tmp, "check_compressed")
    asm.const4(v_comp, 0)
    asm.goto16("next_arg")

    asm.label("check_compressed")
    asm.const_string(v_tmp, s_idx["--compressed"])
    asm.invoke_virtual(m_idx[_MethodKey(cls_str, "equals", p_zo)], v_tmp, v_arg)
    asm.move_result(v_tmp)
    asm.if_eqz(v_tmp, "check_path")
    asm.const4(v_comp, 1)
    asm.goto16("next_arg")

    asm.label("check_path")
    asm.if_eqz(v_arg, "next_arg")
    asm.const_string(v_tmp, s_idx["-"])
    asm.invoke_virtual(m_idx[_MethodKey(cls_str, "startsWith", p_zs)], v_arg, v_tmp)
    asm.move_result(v_tmp)
    asm.if_nez(v_tmp, "next_arg")
    asm.move_object(v_path, v_arg)

    asm.label("next_arg")
    asm.add_int_lit8(v_i, v_i, 1)
    asm.goto16("loop_args")

    # Connect UiAutomationShellWrapper and fetch root immediately without waitForIdle
    v_wrap, v_ua, v_root, v_att, v_max = 2, 3, 4, 5, 6
    asm.label("after_args")
    asm.new_instance(v_wrap, t_idx[cls_wrap])
    asm.invoke_direct(m_idx[_MethodKey(cls_wrap, "<init>", p_v)], v_wrap)
    asm.invoke_virtual(m_idx[_MethodKey(cls_wrap, "connect", p_v)], v_wrap)

    asm.label("try_start")
    asm.invoke_virtual(m_idx[_MethodKey(cls_wrap, "setCompressedLayoutHierarchy", p_vz)], v_wrap, v_comp)
    asm.invoke_virtual(m_idx[_MethodKey(cls_wrap, "getUiAutomation", p_ua)], v_wrap)
    asm.move_result_object(v_ua)

    asm.const4(v_root, 0)
    asm.const4(v_att, 0)
    asm.const4(v_max, 4)

    asm.label("loop_root")
    asm.invoke_virtual(m_idx[_MethodKey(cls_ua, "getRootInActiveWindow", p_ani)], v_ua)
    asm.move_result_object(v_root)
    asm.if_nez(v_root, "have_root")
    asm.add_int_lit8(v_att, v_att, 1)
    asm.if_ge(v_att, v_max, "null_root")
    asm.const_wide16(7, 60)  # 60ms in v7:v8
    asm.invoke_static(m_idx[_MethodKey(cls_thread, "sleep", p_vj)], 7, 8)
    asm.goto16("loop_root")

    asm.label("null_root")
    asm.sget_object(5, f_idx[_FieldKey(cls_sys, "err", cls_ps)])
    asm.const_string(6, s_idx["ERROR: null root node returned by TspiFastUi."])
    asm.invoke_virtual(m_idx[_MethodKey(cls_ps, "println", p_vs)], 5, 6)
    asm.goto16("finish_ok")

    asm.label("have_root")
    asm.invoke_static(m_idx[_MethodKey(cls_dmg, "getInstance", p_dmg)])
    asm.move_result_object(5)
    asm.const4(6, 0)
    asm.invoke_virtual(m_idx[_MethodKey(cls_dmg, "getRealDisplay", p_disp_i)], 5, 6)
    asm.move_result_object(5)  # Display
    asm.invoke_virtual(m_idx[_MethodKey(cls_disp, "getRotation", p_i)], 5)
    asm.move_result(6)  # rotation
    asm.new_instance(7, t_idx[cls_pt])
    asm.invoke_direct(m_idx[_MethodKey(cls_pt, "<init>", p_v)], 7)
    asm.invoke_virtual(m_idx[_MethodKey(cls_disp, "getRealSize", p_vpt)], 5, 7)
    asm.iget(8, 7, f_idx[_FieldKey(cls_pt, "x", "I")])
    asm.iget(9, 7, f_idx[_FieldKey(cls_pt, "y", "I")])
    asm.new_instance(5, t_idx[cls_file])
    asm.invoke_direct(m_idx[_MethodKey(cls_file, "<init>", p_vs)], 5, v_path)
    asm.invoke_static(
        m_idx[_MethodKey(cls_dumper, "dumpWindowToFile", p_dump)],
        v_root,
        5,
        6,
        8,
        9,
    )
    asm.label("try_end")

    asm.label("finish_ok")
    asm.invoke_virtual(m_idx[_MethodKey(cls_wrap, "disconnect", p_v)], v_wrap)
    asm.return_void()

    asm.label("catch_all")
    asm.move_exception(4)
    asm.invoke_virtual(m_idx[_MethodKey(cls_wrap, "disconnect", p_v)], v_wrap)
    asm.throw(4)

    insns, labels = asm.finalize()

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

    # 2. code_item (1 method: TspiFastUi.main)
    _align4(data)
    code_item_off = data_off + len(data)
    registers_size = 12
    ins_size = 1
    outs_size = 5
    tries_size = 1
    data.extend(
        struct.pack(
            "<HHHHI I",
            registers_size,
            ins_size,
            outs_size,
            tries_size,
            0,  # debug_info_off
            len(insns),
        )
    )
    for u in insns:
        data.extend(struct.pack("<H", u))
    if len(insns) % 2 == 1:
        data.extend(b"\x00\x00")
    try_start = labels["try_start"]
    try_count = labels["try_end"] - try_start
    # encoded_catch_handler_list: list size=1 (1 byte: 0x01), so handler 0 starts at offset 1
    data.extend(struct.pack("<IHH", try_start, try_count, 1))
    # encoded_catch_handler_list
    data.extend(_uleb128(1))
    # encoded_catch_handler: size=0 (catch_all only), catch_all_addr
    data.extend(_sleb128(0))
    data.extend(_uleb128(labels["catch_all"]))
    map_entries.append((_TYPE_CODE_ITEM, 1, code_item_off))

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

    # 4. class_data_item (1 direct method: TspiFastUi.main)
    class_data_off = data_off + len(data)
    main_method_idx = m_idx[_MethodKey(cls_self, "main", p_main)]
    data.extend(_uleb128(0))  # static_fields_size
    data.extend(_uleb128(0))  # instance_fields_size
    data.extend(_uleb128(1))  # direct_methods_size
    data.extend(_uleb128(0))  # virtual_methods_size
    data.extend(_uleb128(main_method_idx))
    data.extend(_uleb128(_ACC_PUBLIC | _ACC_STATIC))
    data.extend(_uleb128(code_item_off))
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
    """Manages a transient read-only (`chmod 444`) on-phone `TspiFastUi` DEX with zero-residue cleanup."""

    def __init__(
        self,
        transport: AdbTransport,
        serial: str,
        *,
        cache_dir: str | None = None,
    ) -> None:
        self._transport = transport
        self._serial = serial
        self._cache_dir = cache_dir
        self._remote_path: str | None = None
        self._failed: bool = False

    @property
    def remote_path(self) -> str | None:
        return self._remote_path

    @property
    def failed(self) -> bool:
        return self._failed

    def mark_failed(self) -> None:
        """Disable `fastui` for the rest of this session and remove its remote DEX immediately."""
        self._failed = True
        self.cleanup()

    def ensure_ready(self, *, cancel_token: CancelLike | None = None) -> str | None:
        if self._remote_path is not None:
            return self._remote_path
        if self._failed:
            return None
        if cancel_token is not None:
            cancel_token.check()
        try:
            local_dex = ensure_local_fastui_dex(self._cache_dir)
        except OSError:
            self._failed = True
            return None

        remote = f"/data/local/tmp/tspi_fastui_{os.getpid()}_{secrets.token_hex(4)}.dex"
        try:
            self._transport.push(self._serial, str(local_dex), remote, timeout_sec=10.0, cancel_token=cancel_token)
            # Android 14-16 Safer Dynamic Code Loading requires DEX files loaded by app_process to be read-only
            res = self._transport.shell(self._serial, f"chmod 444 {remote}", timeout_sec=5.0, cancel_token=cancel_token)
            if not res.ok:
                self._remove_remote_best_effort(remote)
                self._failed = True
                return None
            self._remote_path = remote
            return remote
        except TaskCancelledError:
            self._remove_remote_best_effort(remote)
            raise
        except Exception:
            self._remove_remote_best_effort(remote)
            self._failed = True
            return None

    def dump_xml(
        self,
        *,
        compressed: bool = True,
        timeout_sec: float = 10.0,
        cancel_token: CancelLike | None = None,
    ) -> str:
        """Run `TspiFastUi` via `shell,v2` (`app_process`) streaming XML from `/proc/self/fd/1`.

        Uses `shell,v2` rather than `exec:` so `stdout` (pure XML) and `stderr` (ART warnings or
        fatal linkage/null-root errors) remain cleanly separated. Automatically re-pushes once if
        the transient remote DEX disappeared mid-session (e.g. after phone reboot/cleanup).
        """
        flag = "--compressed" if compressed else "--uncompressed"
        for attempt in range(2):
            remote = self.ensure_ready(cancel_token=cancel_token)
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
                self.mark_failed()
                raise AdbTransportError(
                    "fastui DEX is unavailable after re-push",
                    details={"stage": "fastui_unavailable"},
                )
            if "<hierarchy" in res.stdout and "</hierarchy>" in res.stdout:
                return res.stdout
            return res.combined
        raise AdbTransportError(
            "fastui DEX is unavailable after re-push",
            details={"stage": "fastui_unavailable"},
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

    def cleanup(self) -> bool:
        """Delete transient on-phone `TspiFastUi` DEX unconditionally. Returns True if removed."""
        path = self._remote_path
        self._remote_path = None
        if not path:
            return False
        self._remove_remote_best_effort(path)
        return True
