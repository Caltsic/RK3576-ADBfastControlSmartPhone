"""Zero-dependency pure-Python multi-class DEX 035 assembler and binary packer."""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

DEX_MAGIC_035 = b"dex\n035\x00"
ENDIAN_CONSTANT = 0x12345678
NO_INDEX = 0xFFFFFFFF

# DEX map item type codes
TYPE_HEADER_ITEM = 0x0000
TYPE_STRING_ID_ITEM = 0x0001
TYPE_TYPE_ID_ITEM = 0x0002
TYPE_PROTO_ID_ITEM = 0x0003
TYPE_FIELD_ID_ITEM = 0x0004
TYPE_METHOD_ID_ITEM = 0x0005
TYPE_CLASS_DEF_ITEM = 0x0006
TYPE_TYPE_LIST = 0x1001
TYPE_CLASS_DATA_ITEM = 0x2000
TYPE_CODE_ITEM = 0x2001
TYPE_STRING_DATA_ITEM = 0x2002
TYPE_MAP_LIST = 0x1000

# DEX access flags
ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_CONSTRUCTOR = 0x10000
ACC_DECLARED_SYNCHRONIZED = 0x20000


def uleb128(value: int) -> bytes:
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


def sleb128(value: int) -> bytes:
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


def align4(buf: bytearray) -> None:
    rem = len(buf) % 4
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def shorty_char(desc: str) -> str:
    return "L" if desc.startswith(("L", "[")) else desc[0]


@dataclass(frozen=True)
class ProtoKey:
    ret: str
    params: tuple[str, ...]

    @property
    def shorty(self) -> str:
        return shorty_char(self.ret) + "".join(shorty_char(p) for p in self.params)


@dataclass(frozen=True)
class FieldKey:
    cls: str
    name: str
    typ: str


@dataclass(frozen=True)
class MethodKey:
    cls: str
    name: str
    proto: ProtoKey


@dataclass
class EncodedMethodSpec:
    key: MethodKey
    access_flags: int
    registers: int
    ins: int
    outs: int
    insns: list[int]
    tries: list[tuple[int, int, int]] = field(default_factory=list)  # (start_pc, end_pc, catchall_pc)
    virtual: bool = False


@dataclass
class ClassDefSpec:
    cls: str
    access_flags: int = ACC_PUBLIC | ACC_FINAL
    superclass: str = "Ljava/lang/Object;"
    interfaces: tuple[str, ...] = ()
    static_fields: list[tuple[FieldKey, int]] = field(default_factory=list)
    instance_fields: list[tuple[FieldKey, int]] = field(default_factory=list)
    methods: list[EncodedMethodSpec] = field(default_factory=list)


class DexMethodAssembler:
    """Symbolic Dalvik instruction assembler with forward/backward label patching."""

    def __init__(self) -> None:
        self._units: list[int] = []
        self._labels: dict[str, int] = {}
        self._fixups: list[tuple[int, int, str, str]] = []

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

    # --- Moves & results ---
    def move(self, dst: int, src: int) -> None:
        if dst <= 15 and src <= 15:
            self.emit(0x01 | (dst << 8) | (src << 12))
        else:
            assert 0 <= dst <= 255 and 0 <= src <= 0xFFFF
            self.emit(0x02 | (dst << 8), src)

    def move_wide(self, dst: int, src: int) -> None:
        if dst <= 15 and src <= 15:
            self.emit(0x04 | (dst << 8) | (src << 12))
        else:
            assert 0 <= dst <= 255 and 0 <= src <= 0xFFFF
            self.emit(0x05 | (dst << 8), src)

    def move_object(self, dst: int, src: int) -> None:
        if dst <= 15 and src <= 15:
            self.emit(0x07 | (dst << 8) | (src << 12))
        else:
            assert 0 <= dst <= 255 and 0 <= src <= 0xFFFF
            self.emit(0x08 | (dst << 8), src)

    def move_result(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0A | (dst << 8))

    def move_result_wide(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0B | (dst << 8))

    def move_result_object(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0C | (dst << 8))

    def move_exception(self, dst: int) -> None:
        assert 0 <= dst <= 255
        self.emit(0x0D | (dst << 8))

    # --- Returns & throws ---
    def return_void(self) -> None:
        self.emit(0x0E)

    def return_int(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x0F | (reg << 8))

    def return_object(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x11 | (reg << 8))

    def throw(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x27 | (reg << 8))

    # --- Constants ---
    def const4(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 15 and -8 <= val <= 7
        self.emit(0x12 | (dst << 8) | ((val & 0xF) << 12))

    def const16(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 255 and -32768 <= val <= 32767
        self.emit(0x13 | (dst << 8), val & 0xFFFF)

    def const32(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 255
        u = val & 0xFFFFFFFF
        self.emit(0x14 | (dst << 8), u & 0xFFFF, (u >> 16) & 0xFFFF)

    def const_int(self, dst: int, val: int) -> None:
        if 0 <= dst <= 15 and -8 <= val <= 7:
            self.const4(dst, val)
        elif -32768 <= val <= 32767:
            self.const16(dst, val)
        else:
            self.const32(dst, val)

    def const_wide16(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 255 and -32768 <= val <= 32767
        self.emit(0x16 | (dst << 8), val & 0xFFFF)

    def const_wide32(self, dst: int, val: int) -> None:
        assert 0 <= dst <= 255
        u = val & 0xFFFFFFFF
        self.emit(0x17 | (dst << 8), u & 0xFFFF, (u >> 16) & 0xFFFF)

    def const_string(self, dst: int, str_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= str_idx <= 0xFFFF
        self.emit(0x1A | (dst << 8), str_idx)

    # --- Objects, arrays, monitors & casts ---
    def monitor_enter(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x1D | (reg << 8))

    def monitor_exit(self, reg: int) -> None:
        assert 0 <= reg <= 255
        self.emit(0x1E | (reg << 8))

    def check_cast(self, reg: int, type_idx: int) -> None:
        assert 0 <= reg <= 255 and 0 <= type_idx <= 0xFFFF
        self.emit(0x1F | (reg << 8), type_idx)

    def array_length(self, dst: int, arr: int) -> None:
        assert 0 <= dst <= 15 and 0 <= arr <= 15
        self.emit(0x21 | (dst << 8) | (arr << 12))

    def new_instance(self, dst: int, type_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= type_idx <= 0xFFFF
        self.emit(0x22 | (dst << 8), type_idx)

    def new_array(self, dst: int, size_reg: int, type_idx: int) -> None:
        assert 0 <= dst <= 15 and 0 <= size_reg <= 15 and 0 <= type_idx <= 0xFFFF
        self.emit(0x23 | (dst << 8) | (size_reg << 12), type_idx)

    def aget_wide(self, dst: int, arr: int, idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= arr <= 255 and 0 <= idx <= 255
        self.emit(0x45 | (dst << 8), arr | (idx << 8))

    def aget_object(self, dst: int, arr: int, idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= arr <= 255 and 0 <= idx <= 255
        self.emit(0x46 | (dst << 8), arr | (idx << 8))

    def aput_wide(self, val: int, arr: int, idx: int) -> None:
        assert 0 <= val <= 255 and 0 <= arr <= 255 and 0 <= idx <= 255
        self.emit(0x4C | (val << 8), arr | (idx << 8))

    def aput_object(self, val: int, arr: int, idx: int) -> None:
        assert 0 <= val <= 255 and 0 <= arr <= 255 and 0 <= idx <= 255
        self.emit(0x4D | (val << 8), arr | (idx << 8))

    # --- Fields ---
    def iget(self, dst: int, obj: int, field_idx: int) -> None:
        assert 0 <= dst <= 15 and 0 <= obj <= 15 and 0 <= field_idx <= 0xFFFF
        self.emit(0x52 | (dst << 8) | (obj << 12), field_idx)

    def iget_object(self, dst: int, obj: int, field_idx: int) -> None:
        assert 0 <= dst <= 15 and 0 <= obj <= 15 and 0 <= field_idx <= 0xFFFF
        self.emit(0x54 | (dst << 8) | (obj << 12), field_idx)

    def iput(self, val: int, obj: int, field_idx: int) -> None:
        assert 0 <= val <= 15 and 0 <= obj <= 15 and 0 <= field_idx <= 0xFFFF
        self.emit(0x59 | (val << 8) | (obj << 12), field_idx)

    def iput_object(self, val: int, obj: int, field_idx: int) -> None:
        assert 0 <= val <= 15 and 0 <= obj <= 15 and 0 <= field_idx <= 0xFFFF
        self.emit(0x5B | (val << 8) | (obj << 12), field_idx)

    def sget(self, dst: int, field_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x60 | (dst << 8), field_idx)

    def sget_wide(self, dst: int, field_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x61 | (dst << 8), field_idx)

    def sget_object(self, dst: int, field_idx: int) -> None:
        assert 0 <= dst <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x62 | (dst << 8), field_idx)

    def sput(self, val: int, field_idx: int) -> None:
        assert 0 <= val <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x67 | (val << 8), field_idx)

    def sput_wide(self, val: int, field_idx: int) -> None:
        assert 0 <= val <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x68 | (val << 8), field_idx)

    def sput_object(self, val: int, field_idx: int) -> None:
        assert 0 <= val <= 255 and 0 <= field_idx <= 0xFFFF
        self.emit(0x69 | (val << 8), field_idx)

    # --- Conversions & Arithmetic ---
    def int_to_long(self, dst: int, src: int) -> None:
        assert 0 <= dst <= 15 and 0 <= src <= 15
        self.emit(0x81 | (dst << 8) | (src << 12))

    def int_to_float(self, dst: int, src: int) -> None:
        assert 0 <= dst <= 15 and 0 <= src <= 15
        self.emit(0x82 | (dst << 8) | (src << 12))

    def cmp_long(self, dst: int, a: int, b: int) -> None:
        assert 0 <= dst <= 255 and 0 <= a <= 255 and 0 <= b <= 255
        self.emit(0x31 | (dst << 8), a | (b << 8))

    def add_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x90 | (dst << 8), a | (b << 8))

    def sub_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x91 | (dst << 8), a | (b << 8))

    def mul_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x92 | (dst << 8), a | (b << 8))

    def div_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x93 | (dst << 8), a | (b << 8))

    def and_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x95 | (dst << 8), a | (b << 8))

    def or_int(self, dst: int, a: int, b: int) -> None:
        self.emit(0x96 | (dst << 8), a | (b << 8))

    def sub_long(self, dst: int, a: int, b: int) -> None:
        self.emit(0x9C | (dst << 8), a | (b << 8))

    def add_int_lit8(self, dst: int, src: int, lit: int) -> None:
        assert 0 <= dst <= 255 and 0 <= src <= 255 and -128 <= lit <= 127
        self.emit(0xD8 | (dst << 8), src | ((lit & 0xFF) << 8))

    def and_int_lit8(self, dst: int, src: int, lit: int) -> None:
        assert 0 <= dst <= 255 and 0 <= src <= 255 and -128 <= lit <= 127
        self.emit(0xDD | (dst << 8), src | ((lit & 0xFF) << 8))

    def or_int_lit8(self, dst: int, src: int, lit: int) -> None:
        assert 0 <= dst <= 255 and 0 <= src <= 255 and -128 <= lit <= 127
        self.emit(0xDE | (dst << 8), src | ((lit & 0xFF) << 8))

    # --- Invocations ---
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

    def _invoke_3rc(self, opcode: int, method_idx: int, first_reg: int, count: int) -> None:
        assert 0 <= count <= 255 and 0 <= first_reg <= 0xFFFF and 0 <= method_idx <= 0xFFFF
        self.emit(opcode | (count << 8), method_idx, first_reg)

    def invoke_virtual(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x6E, method_idx, regs)

    def invoke_direct(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x70, method_idx, regs)

    def invoke_static(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x71, method_idx, regs)

    def invoke_interface(self, method_idx: int, *regs: int) -> None:
        self._invoke_35c(0x72, method_idx, regs)

    def invoke_virtual_range(self, method_idx: int, first_reg: int, count: int) -> None:
        self._invoke_3rc(0x74, method_idx, first_reg, count)

    def invoke_direct_range(self, method_idx: int, first_reg: int, count: int) -> None:
        self._invoke_3rc(0x76, method_idx, first_reg, count)

    def invoke_static_range(self, method_idx: int, first_reg: int, count: int) -> None:
        self._invoke_3rc(0x77, method_idx, first_reg, count)

    # --- Branches ---
    def goto16(self, target: str) -> None:
        origin = self.pc
        self.emit(0x29, 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def _if_22t(self, opcode: int, a: int, b: int, target: str) -> None:
        assert 0 <= a <= 15 and 0 <= b <= 15
        origin = self.pc
        self.emit(opcode | (a << 8) | (b << 12), 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def _if_21t(self, opcode: int, reg: int, target: str) -> None:
        assert 0 <= reg <= 255
        origin = self.pc
        self.emit(opcode | (reg << 8), 0)
        self._fixups.append((origin, origin + 1, target, "i16"))

    def if_eq(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x32, a, b, target)

    def if_ne(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x33, a, b, target)

    def if_lt(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x34, a, b, target)

    def if_ge(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x35, a, b, target)

    def if_gt(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x36, a, b, target)

    def if_le(self, a: int, b: int, target: str) -> None:
        self._if_22t(0x37, a, b, target)

    def if_eqz(self, reg: int, target: str) -> None:
        self._if_21t(0x38, reg, target)

    def if_nez(self, reg: int, target: str) -> None:
        self._if_21t(0x39, reg, target)

    def if_ltz(self, reg: int, target: str) -> None:
        self._if_21t(0x3A, reg, target)

    def if_gez(self, reg: int, target: str) -> None:
        self._if_21t(0x3B, reg, target)

    def if_gtz(self, reg: int, target: str) -> None:
        self._if_21t(0x3C, reg, target)

    def if_lez(self, reg: int, target: str) -> None:
        self._if_21t(0x3D, reg, target)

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


class DexSymbolPool:
    """Collects strings, types, protos, fields, and methods and resolves sorted DEX indices."""

    def __init__(self) -> None:
        self._strings: set[str] = set()
        self._types: set[str] = set()
        self._protos: set[ProtoKey] = set()
        self._fields: set[FieldKey] = set()
        self._methods: set[MethodKey] = set()
        self.s_idx: dict[str, int] = {}
        self.t_idx: dict[str, int] = {}
        self.p_idx: dict[ProtoKey, int] = {}
        self.f_idx: dict[FieldKey, int] = {}
        self.m_idx: dict[MethodKey, int] = {}

    def add_string(self, s: str) -> str:
        self._strings.add(s)
        return s

    def add_type(self, desc: str) -> str:
        self._types.add(desc)
        self._strings.add(desc)
        return desc

    def add_proto(self, ret: str, params: tuple[str, ...] = ()) -> ProtoKey:
        pk = ProtoKey(ret, params)
        self._protos.add(pk)
        self.add_type(ret)
        for p in params:
            self.add_type(p)
        self._strings.add(pk.shorty)
        return pk

    def add_field(self, cls: str, name: str, typ: str) -> FieldKey:
        fk = FieldKey(cls, name, typ)
        self._fields.add(fk)
        self.add_type(cls)
        self.add_type(typ)
        self._strings.add(name)
        return fk

    def add_method(self, cls: str, name: str, ret: str, params: tuple[str, ...] = ()) -> MethodKey:
        pk = self.add_proto(ret, params)
        mk = MethodKey(cls, name, pk)
        self._methods.add(mk)
        self.add_type(cls)
        self._strings.add(name)
        return mk

    def freeze(self) -> None:
        strings = sorted(self._strings, key=lambda s: s.encode("utf-8"))
        self.s_idx = {s: i for i, s in enumerate(strings)}

        types = sorted(self._types, key=lambda t: self.s_idx[t])
        self.t_idx = {t: i for i, t in enumerate(types)}

        protos = sorted(
            self._protos,
            key=lambda p: (self.t_idx[p.ret], tuple(self.t_idx[x] for x in p.params)),
        )
        self.p_idx = {p: i for i, p in enumerate(protos)}

        fields = sorted(
            self._fields,
            key=lambda f: (self.t_idx[f.cls], self.s_idx[f.name], self.t_idx[f.typ]),
        )
        self.f_idx = {f: i for i, f in enumerate(fields)}

        methods = sorted(
            self._methods,
            key=lambda m: (self.t_idx[m.cls], self.s_idx[m.name], self.p_idx[m.proto]),
        )
        self.m_idx = {m: i for i, m in enumerate(methods)}

        self._sorted_strings = strings
        self._sorted_types = types
        self._sorted_protos = protos
        self._sorted_fields = fields
        self._sorted_methods = methods

    def pack_dex(self, class_defs: list[ClassDefSpec]) -> bytes:
        """Pack all registered symbols and classes into a valid DEX 035 binary."""
        strings = self._sorted_strings
        types = self._sorted_types
        protos = self._sorted_protos
        fields = self._sorted_fields
        methods = self._sorted_methods

        header_size = 0x70
        string_ids_off = header_size
        type_ids_off = string_ids_off + 4 * len(strings)
        proto_ids_off = type_ids_off + 4 * len(types)
        field_ids_off = proto_ids_off + 12 * len(protos)
        method_ids_off = field_ids_off + 8 * len(fields)
        class_defs_off = method_ids_off + 8 * len(methods)
        data_off = class_defs_off + 32 * len(class_defs)

        data = bytearray()
        map_entries: list[tuple[int, int, int]] = []

        # 1. type_list items (for proto params AND class interfaces)
        type_lists_off = data_off + len(data)
        proto_param_offs: dict[ProtoKey, int] = {}
        iface_list_offs: dict[str, int] = {}
        type_list_count = 0
        for p in protos:
            if p.params:
                align4(data)
                proto_param_offs[p] = data_off + len(data)
                data.extend(struct.pack("<I", len(p.params)))
                for param in p.params:
                    data.extend(struct.pack("<H", self.t_idx[param]))
                align4(data)
                type_list_count += 1
        for cdef in class_defs:
            if cdef.interfaces:
                align4(data)
                iface_list_offs[cdef.cls] = data_off + len(data)
                data.extend(struct.pack("<I", len(cdef.interfaces)))
                for iface in cdef.interfaces:
                    data.extend(struct.pack("<H", self.t_idx[iface]))
                align4(data)
                type_list_count += 1
        if type_list_count:
            map_entries.append((TYPE_TYPE_LIST, type_list_count, type_lists_off))

        # 2. code_item section
        align4(data)
        code_section_off = data_off + len(data)
        code_offs: dict[MethodKey, int] = {}
        total_code_items = 0

        def _append_code_item(spec: EncodedMethodSpec) -> int:
            align4(data)
            off = data_off + len(data)
            insns = spec.insns
            tries = sorted(spec.tries, key=lambda t: t[0])
            data.extend(
                struct.pack(
                    "<HHHHI",
                    spec.registers,
                    spec.ins,
                    spec.outs,
                    len(tries),
                    0,  # debug_info_off
                )
            )
            data.extend(struct.pack("<I", len(insns)))
            for u in insns:
                data.extend(struct.pack("<H", u))
            if tries:
                if len(insns) % 2 == 1:
                    data.extend(b"\x00\x00")
                handlers_blob = bytearray()
                handlers_blob.extend(uleb128(len(tries)))
                handler_offsets: list[int] = []
                for _start_pc, _end_pc, catchall_pc in tries:
                    handler_offsets.append(len(handlers_blob))
                    handlers_blob.extend(sleb128(0))  # 0 typed handlers -> catch-all only
                    handlers_blob.extend(uleb128(catchall_pc))
                for (start_pc, end_pc, _catchall_pc), h_off in zip(tries, handler_offsets):
                    data.extend(struct.pack("<IHH", start_pc, end_pc - start_pc, h_off))
                data.extend(handlers_blob)
            align4(data)
            return off

        for cdef in class_defs:
            for mspec in cdef.methods:
                code_offs[mspec.key] = _append_code_item(mspec)
                total_code_items += 1
        if total_code_items:
            map_entries.append((TYPE_CODE_ITEM, total_code_items, code_section_off))

        # 3. string_data_item section
        str_section_off = data_off + len(data)
        string_data_offs: list[int] = []
        for s in strings:
            string_data_offs.append(data_off + len(data))
            utf8_bytes = s.encode("utf-8")
            # UTF-16 code unit count (MUTF-8 length header in DEX)
            utf16_len = len(s.encode("utf-16-le")) // 2
            data.extend(uleb128(utf16_len))
            data.extend(utf8_bytes)
            data.append(0)
        map_entries.append((TYPE_STRING_DATA_ITEM, len(strings), str_section_off))

        # 4. class_data_item section
        class_data_section_off = data_off + len(data)
        class_data_offs: dict[str, int] = {}
        for cdef in class_defs:
            class_data_offs[cdef.cls] = data_off + len(data)
            s_fields = sorted(cdef.static_fields, key=lambda pair: self.f_idx[pair[0]])
            i_fields = sorted(cdef.instance_fields, key=lambda pair: self.f_idx[pair[0]])
            d_methods = sorted([m for m in cdef.methods if not m.virtual], key=lambda m: self.m_idx[m.key])
            v_methods = sorted([m for m in cdef.methods if m.virtual], key=lambda m: self.m_idx[m.key])

            data.extend(uleb128(len(s_fields)))
            data.extend(uleb128(len(i_fields)))
            data.extend(uleb128(len(d_methods)))
            data.extend(uleb128(len(v_methods)))

            prev = 0
            for fk, flags in s_fields:
                idx = self.f_idx[fk]
                data.extend(uleb128(idx - prev))
                data.extend(uleb128(flags))
                prev = idx

            prev = 0
            for fk, flags in i_fields:
                idx = self.f_idx[fk]
                data.extend(uleb128(idx - prev))
                data.extend(uleb128(flags))
                prev = idx

            prev = 0
            for mspec in d_methods:
                idx = self.m_idx[mspec.key]
                data.extend(uleb128(idx - prev))
                data.extend(uleb128(mspec.access_flags))
                data.extend(uleb128(code_offs[mspec.key]))
                prev = idx

            prev = 0
            for mspec in v_methods:
                idx = self.m_idx[mspec.key]
                data.extend(uleb128(idx - prev))
                data.extend(uleb128(mspec.access_flags))
                data.extend(uleb128(code_offs[mspec.key]))
                prev = idx
        map_entries.append((TYPE_CLASS_DATA_ITEM, len(class_defs), class_data_section_off))

        # 5. map_list
        align4(data)
        map_off = data_off + len(data)
        full_map: list[tuple[int, int, int]] = [
            (TYPE_HEADER_ITEM, 1, 0),
            (TYPE_STRING_ID_ITEM, len(strings), string_ids_off),
            (TYPE_TYPE_ID_ITEM, len(types), type_ids_off),
            (TYPE_PROTO_ID_ITEM, len(protos), proto_ids_off),
        ]
        if fields:
            full_map.append((TYPE_FIELD_ID_ITEM, len(fields), field_ids_off))
        full_map.append((TYPE_METHOD_ID_ITEM, len(methods), method_ids_off))
        full_map.append((TYPE_CLASS_DEF_ITEM, len(class_defs), class_defs_off))
        full_map.extend(map_entries)
        full_map.append((TYPE_MAP_LIST, 1, map_off))

        data.extend(struct.pack("<I", len(full_map)))
        for item_type, count, off in full_map:
            data.extend(struct.pack("<HHII", item_type, 0, count, off))

        file_size = data_off + len(data)
        data_size = len(data)

        # Assemble top tables + header
        buf = bytearray()
        buf.extend(DEX_MAGIC_035)
        buf.extend(b"\x00" * 4)  # checksum placeholder
        buf.extend(b"\x00" * 20)  # sha1 placeholder
        buf.extend(
            struct.pack(
                "<IIIIIIIIIIIIIIIIIIII",
                file_size,
                header_size,
                ENDIAN_CONSTANT,
                0,
                0,
                map_off,
                len(strings),
                string_ids_off,
                len(types),
                type_ids_off,
                len(protos),
                proto_ids_off,
                len(fields),
                field_ids_off if fields else 0,
                len(methods),
                method_ids_off,
                len(class_defs),
                class_defs_off,
                data_size,
                data_off,
            )
        )
        assert len(buf) == header_size

        for off in string_data_offs:
            buf.extend(struct.pack("<I", off))
        for t in types:
            buf.extend(struct.pack("<I", self.s_idx[t]))
        for p in protos:
            buf.extend(
                struct.pack(
                    "<III",
                    self.s_idx[p.shorty],
                    self.t_idx[p.ret],
                    proto_param_offs.get(p, 0),
                )
            )
        for f in fields:
            buf.extend(struct.pack("<HHI", self.t_idx[f.cls], self.t_idx[f.typ], self.s_idx[f.name]))
        for m in methods:
            buf.extend(struct.pack("<HHI", self.t_idx[m.cls], self.p_idx[m.proto], self.s_idx[m.name]))
        for cdef in class_defs:
            buf.extend(
                struct.pack(
                    "<IIIIIIII",
                    self.t_idx[cdef.cls],
                    cdef.access_flags,
                    self.t_idx[cdef.superclass],
                    iface_list_offs.get(cdef.cls, 0),
                    NO_INDEX,
                    0,
                    class_data_offs[cdef.cls],
                    0,
                )
            )
        assert len(buf) == data_off
        buf.extend(data)
        assert len(buf) == file_size

        sha1 = hashlib.sha1(buf[32:]).digest()
        buf[12:32] = sha1
        checksum = zlib.adler32(buf[12:]) & 0xFFFFFFFF
        buf[8:12] = struct.pack("<I", checksum)
        return bytes(buf)
