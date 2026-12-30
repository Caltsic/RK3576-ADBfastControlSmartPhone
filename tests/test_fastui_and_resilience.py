"""Unit tests for pure-Python `TspiFastUi` DEX 035 builder, `FastUiSession`, and 3-tier UI cascade."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

import pytest

from tspi_phone.config import PhoneConfig, UiBudgetConfig
from tspi_phone.controller import PhoneController
from tspi_phone.exceptions import AdbTransportError, TaskCancelledError
from tspi_phone.fastui_dex import (
    DEX_MAGIC_035,
    ENDIAN_CONSTANT,
    FastUiSession,
    build_fastui_dex,
    ensure_local_fastui_dex,
)
from tspi_phone.tasks import CancellationToken
from tspi_phone.transport import AdbTransport, ShellResult


def test_build_fastui_dex_valid_header_checksum_sha1_and_cache(tmp_path: Path) -> None:
    dex = build_fastui_dex()
    assert len(dex) > 512
    assert dex[:8] == DEX_MAGIC_035

    checksum, sha1, file_size, header_size, endian = struct.unpack_from("<I20sIII", dex, 8)
    assert file_size == len(dex)
    assert header_size == 0x70
    assert endian == ENDIAN_CONSTANT
    assert sha1 == hashlib.sha1(dex[32:]).digest()
    assert checksum == (zlib.adler32(dex[12:]) & 0xFFFFFFFF)

    # Atomic local cache write and idempotent reuse
    p1 = ensure_local_fastui_dex(str(tmp_path))
    p2 = ensure_local_fastui_dex(str(tmp_path))
    assert p1 == p2
    assert p1.is_file() and p1.read_bytes() == dex


class _FakeFastUiTransport(AdbTransport):
    def __init__(self) -> None:
        super().__init__(auto_start_server=False)
        self.pushed: list[tuple[str, str]] = []
        self.shell_cmds: list[str] = []
        self.exec_cmds: list[str] = []
        self.fastui_stdout: str = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
            "<hierarchy rotation='0'>"
            "<node text='泰山派测试' "
            "resource-id='app:id/search_box' class='android.widget.EditText' "
            "bounds='[100,100][800,220]' clickable='true' focused='true' />"
            "</hierarchy>"
        )
        self.fastui_stderr: str = ""
        self.fastui_exit_code: int = 0
        self.simulate_missing_once: bool = False
        self.stock_reply: bytes = (
            b"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
            b"<hierarchy rotation='0'>"
            b"<node text='StockLabel' resource-id='app:id/lbl' class='android.widget.TextView' "
            b"bounds='[10,10][200,80]' clickable='true' />"
            b"</hierarchy>"
        )
        self.push_raises: Exception | None = None

    def host_query(self, service: str, *, timeout_sec: float | None = None) -> str:
        return "3B157Q00CAX00000 device usb:1-1\n"

    def push(self, serial: str, local_path: str, remote_path: str, **kwargs) -> None:  # type: ignore[override]
        if self.push_raises is not None:
            raise self.push_raises
        self.pushed.append((local_path, remote_path))

    def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
        self.shell_cmds.append(shell_cmd)
        if "TspiFastUi" in shell_cmd:
            if self.simulate_missing_once:
                self.simulate_missing_once = False
                return ShellResult("", "TSPI_FASTUI_MISSING\n", 42, 2.0)
            return ShellResult(self.fastui_stdout, self.fastui_stderr, self.fastui_exit_code, 8.0)
        if "dumpsys activity top" in shell_cmd:
            return ShellResult(
                "View Hierarchy:\n"
                "  android.widget.EditText{111 VFE...CL. .......D 10,20-400,120 #7f0a0001 app:id/search_box}\n"
                "Looper (main, tid 2)\n",
                "",
                0,
                10.0,
            )
        return ShellResult("", "", 0, 1.0)

    def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
        self.exec_cmds.append(shell_cmd)
        if "uiautomator dump" in shell_cmd:
            return self.stock_reply
        raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")


def test_fastui_session_chmod444_cleanup_and_cancel_propagation(tmp_path: Path) -> None:
    tr = _FakeFastUiTransport()
    # ART warnings on stderr must never corrupt valid XML stdout
    tr.fastui_stderr = "WARNING: hidden API access warning\n"
    cfg = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "run"),
        cache_dir=str(tmp_path / "cache"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg, transport=tr) as ctrl:
        snap = ctrl.ui_tree(mode="auto", force_refresh=True)
        assert snap.mode == "full"
        assert snap.source == "fastui"
        assert snap.text_omitted is False
        assert snap.degraded_from is None
        assert snap.elements[0].text == "泰山派测试"
        assert any(cmd.startswith("chmod 444 /data/local/tmp/tspi_fastui_") for cmd in tr.shell_cmds)
        compact = snap.to_compact_dict()
        assert compact["source"] == "fastui"
        assert "text_omitted" not in compact
        assert "degraded_from" not in compact

        # If transient remote DEX vanishes mid-session, FastUiSession re-pushes once transparently
        tr.simulate_missing_once = True
        # Valid UI XML containing exception words in visible text must NOT trip fatal error detection
        tr.fastui_stdout = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
            "<hierarchy rotation='0'>"
            "<node text='SecurityException Permission denied' "
            "resource-id='app:id/log' class='android.widget.TextView' "
            "bounds='[10,10][600,120]' clickable='true' />"
            "</hierarchy>"
        )
        snap_again = ctrl.ui_tree(mode="auto", force_refresh=True)
        assert snap_again.source == "fastui"
        assert "SecurityException" in snap_again.elements[0].text
        assert len(tr.pushed) == 2

    # Context exit MUST unconditionally delete both transient remote .dex and any oat sidecars
    assert any(
        cmd.startswith("rm -f /data/local/tmp/tspi_fastui_") and "/data/local/tmp/oat/*" in cmd
        for cmd in tr.shell_cmds
    )

    # TaskCancelledError during push MUST propagate and never silently disable fastui
    tr2 = _FakeFastUiTransport()
    tr2.push_raises = TaskCancelledError("barge_in")
    sess = FastUiSession(tr2, "3B157Q00CAX00000", cache_dir=str(tmp_path / "cache"))
    with pytest.raises(TaskCancelledError):
        sess.ensure_ready(cancel_token=CancellationToken())
    assert sess.failed is False


def test_fastui_3tier_fallback_and_explicit_degradation_metadata(tmp_path: Path) -> None:
    import json

    # Case 1: Fatal linkage/security error on stderr disables fastui, deletes DEX, falls back to stock uiautomator
    tr1 = _FakeFastUiTransport()
    tr1.fastui_stdout = ""
    tr1.fastui_stderr = "java.lang.NoSuchMethodError: dumpWindowToFile\n"
    tr1.fastui_exit_code = 1
    cfg1 = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r1"),
        cache_dir=str(tmp_path / "c1"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg1, transport=tr1) as ctrl1:
        snap1 = ctrl1.ui_tree(mode="auto", force_refresh=True)
        assert snap1.mode == "full"
        assert snap1.source == "uiautomator"
        assert snap1.text_omitted is False
        assert snap1.elements[0].text == "StockLabel"
        assert any(cmd.startswith("rm -f /data/local/tmp/tspi_fastui_") for cmd in tr1.shell_cmds)

    # Case 2: Transient null root on stderr from fastui degrades `auto` to dumpsys with explicit degradation metadata
    tr2 = _FakeFastUiTransport()
    tr2.fastui_stdout = ""
    tr2.fastui_stderr = "ERROR: null root node returned by TspiFastUi.\n"
    cfg2 = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r2"),
        cache_dir=str(tmp_path / "c2"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg2, transport=tr2) as ctrl2:
        snap2 = ctrl2.ui_tree(mode="auto", force_refresh=True)
        assert snap2.mode == "fast"
        assert snap2.source == "dumpsys"
        assert snap2.degraded_from == "full"
        assert snap2.degraded_reason == "fastui_null_root"
        assert snap2.text_omitted is True
        compact2 = snap2.to_compact_dict(max_chars=500)
        assert compact2["degraded_from"] == "full"
        assert compact2["degraded_reason"] == "fastui_null_root"
        assert compact2["text_omitted"] is True
        assert len(json.dumps(compact2, ensure_ascii=False, separators=(",", ":"))) <= 500

        # Cached follow-up preserves all degradation metadata
        cached2 = ctrl2.ui_tree(mode="auto")
        assert cached2.cached is True
        assert cached2.degraded_from == "full"
        assert cached2.degraded_reason == "fastui_null_root"
        assert cached2.text_omitted is True

        # Explicit mode="full" still raises honestly rather than silently returning text-omitted fast tree
        with pytest.raises(AdbTransportError):
            ctrl2.ui_tree(mode="full", force_refresh=True)

    # Case 3: Sparse unlabeled Canvas/video tree emits `sparse: true` hint within max_chars budget
    tr3 = _FakeFastUiTransport()
    tr3.fastui_stdout = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
        "<hierarchy rotation='0'>"
        "<node text='' content-desc='' resource-id='app:id/surface' class='android.view.SurfaceView' "
        "bounds='[0,0][1264,2780]' clickable='true' />"
        "</hierarchy>"
    )
    cfg3 = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r3"),
        cache_dir=str(tmp_path / "c3"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg3, transport=tr3) as ctrl3:
        snap3 = ctrl3.ui_tree(mode="auto", force_refresh=True)
        assert snap3.source == "fastui"
        assert snap3.is_sparse is True
        compact3 = snap3.to_compact_dict(max_chars=500)
        assert compact3.get("sparse") is True
        assert len(json.dumps(compact3, ensure_ascii=False, separators=(",", ":"))) <= 500


def test_fastcap_session_cancel_propagation_and_missing_repush(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import struct
    from tspi_phone.screenshot import FastcapSession, capture_screenshot

    fake_bin = tmp_path / "fastcap-fake"
    fake_bin.write_bytes(b"ELF")
    monkeypatch.setattr("tspi_phone.screenshot.ensure_local_fastcap_binary", lambda cache_dir=None: fake_bin)

    # 1) TaskCancelledError during push must propagate without disabling fastcap
    tr_cancel = _FakeFastUiTransport()
    tr_cancel.push_raises = TaskCancelledError("barge_in")
    sess_cancel = FastcapSession(tr_cancel, "3B157Q00CAX00000", cache_dir=str(tmp_path))
    with pytest.raises(TaskCancelledError):
        sess_cancel.ensure_ready(cancel_token=CancellationToken())
    assert sess_cancel._failed is False

    # 2) Missing remote fastcap binary mid-session triggers a single transparent re-push
    class _RePushTransport(_FakeFastUiTransport):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            self.calls += 1
            if self.calls == 1:
                return b"TSPI_FASTCAP_MISSING\n"
            # Valid 2x2 RGB fastcap payload: magic "FCAP" + ow=2, oh=2, ch=3 + 12 bytes RGB
            return b"FCAP" + struct.pack("<III", 2, 2, 3) + (b"\x20\x40\x60" * 4)

    tr_re = _RePushTransport()
    sess_re = FastcapSession(tr_re, "3B157Q00CAX00000", cache_dir=str(tmp_path))
    res = capture_screenshot(
        tr_re,
        "3B157Q00CAX00000",
        output_path=str(tmp_path / "shot.jpg"),
        fastcap_session=sess_re,
    )
    assert res.method == "fastcap"
    assert len(tr_re.pushed) == 2
    assert tr_re.calls == 2
