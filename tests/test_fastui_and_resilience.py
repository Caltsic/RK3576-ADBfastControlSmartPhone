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

        # Cached follow-up preserves all degradation metadata for mode="auto"
        cached2 = ctrl2.ui_tree(mode="auto")
        assert cached2.cached is True
        assert cached2.degraded_from == "full"
        assert cached2.degraded_reason == "fastui_null_root"
        assert cached2.text_omitted is True

        # Explicit mode="fast" cache hit strips auto-degradation metadata (M4)
        cached_fast = ctrl2.ui_tree(mode="fast")
        assert cached_fast.cached is True
        assert cached_fast.mode == "fast"
        assert cached_fast.degraded_from is None
        assert cached_fast.degraded_reason is None
        assert cached_fast.text_omitted is True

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
    # invalidate_remote must clean up stale remote path before re-push (M3)
    assert any(cmd.startswith("rm -f /data/local/tmp/tspi_fastcap_") for cmd in tr_re.shell_cmds)


def test_fastui_retry_timeout_double_missing_truncated_stderr_and_strict_max_chars(tmp_path: Path) -> None:
    import json
    from tspi_phone.ui_tree import UiElement, UiSnapshot

    # B1: compressed=False retry timeout must degrade cleanly to dumpsys instead of crashing
    class _RetryTimeoutTransport(_FakeFastUiTransport):
        def __init__(self) -> None:
            super().__init__()
            self.fastui_calls = 0

        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "TspiFastUi" in shell_cmd:
                self.shell_cmds.append(shell_cmd)
                self.fastui_calls += 1
                if self.fastui_calls == 1:
                    return ShellResult("", "transient warning\n", 0, 5.0)
                raise AdbTransportError("ADB shell timed out after 10.0s: TspiFastUi")
            return super().shell(serial, shell_cmd, **kwargs)

    tr_to = _RetryTimeoutTransport()
    cfg_to = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r_to"),
        cache_dir=str(tmp_path / "c_to"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg_to, transport=tr_to) as ctrl_to:
        snap_to = ctrl_to.ui_tree(mode="auto", force_refresh=True)
        assert snap_to.mode == "fast"
        assert snap_to.source == "dumpsys"
        assert snap_to.degraded_from == "full"
        assert snap_to.degraded_reason == "fastui_timeout"

    # B4a: Repeated TSPI_FASTUI_MISSING removes stale path, marks failed, and falls straight back to stock uiautomator
    class _DoubleMissingTransport(_FakeFastUiTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            if "TspiFastUi" in shell_cmd:
                self.shell_cmds.append(shell_cmd)
                return ShellResult("", "TSPI_FASTUI_MISSING\n", 42, 1.0)
            return super().shell(serial, shell_cmd, **kwargs)

    tr_dm = _DoubleMissingTransport()
    cfg_dm = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r_dm"),
        cache_dir=str(tmp_path / "c_dm"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg_dm, transport=tr_dm) as ctrl_dm:
        snap_dm = ctrl_dm.ui_tree(mode="auto", force_refresh=True)
        assert snap_dm.source == "uiautomator"
        assert snap_dm.elements[0].text == "StockLabel"
        assert len(tr_dm.pushed) == 2
        # Only 2 TspiFastUi attempts (attempt 0 + attempt 1), NO wasted uncompressed retry
        assert sum(1 for c in tr_dm.shell_cmds if "TspiFastUi" in c) == 2
        assert sum(1 for c in tr_dm.shell_cmds if c.startswith("rm -f /data/local/tmp/tspi_fastui_")) >= 2

    # B4b: Truncated <hierarchy stdout + fatal stderr preserves stderr and falls back to stock uiautomator
    tr_trunc = _FakeFastUiTransport()
    tr_trunc.fastui_stdout = "<?xml version='1.0'?><hierarchy rotation='0'><node text='partial'"
    tr_trunc.fastui_stderr = "java.lang.NoSuchMethodError: broken\n"
    cfg_tr = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r_tr"),
        cache_dir=str(tmp_path / "c_tr"),
        ui=UiBudgetConfig(use_fastui=True),
    )
    with PhoneController(cfg_tr, transport=tr_trunc) as ctrl_tr:
        snap_tr = ctrl_tr.ui_tree(mode="auto", force_refresh=True)
        assert snap_tr.source == "uiautomator"
        assert snap_tr.elements[0].text == "StockLabel"

    # B3: Strict max_chars=256 enforcement even when element #0 overflows budget
    huge_el = UiElement(
        ref=1,
        text="A" * 96,
        desc="B" * 96,
        res_id="very_long_resource_identifier_name",
        cls="AppCompatTextView",
        bounds=(10, 20, 1200, 300),
        clickable=True,
    )
    snap_big = UiSnapshot(
        mode="fast",
        elements=(huge_el,),
        total_raw_nodes=50,
        pruned_nodes=49,
        truncated=False,
        elapsed_ms=123.45,
        timestamp=1.0,
        source="dumpsys",
        degraded_from="full",
        degraded_reason="uiautomator_idle_timeout",
        text_omitted=True,
    )
    compact_256 = snap_big.to_compact_dict(max_chars=256)
    serialized = json.dumps(compact_256, ensure_ascii=False, separators=(",", ":"))
    assert len(serialized) <= 256
    assert compact_256["count"] == 0
    assert compact_256["truncated"] is True
    assert compact_256["omitted"] == 1


def test_r2_fastcap_double_missing_precancelled_ensure_ready_and_doctor_warm_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import struct
    from tspi_phone.screenshot import FastcapSession, capture_screenshot

    fake_bin = tmp_path / "fastcap-fake"
    fake_bin.write_bytes(b"ELF")
    build_calls: list[str] = []

    def _tracked_fastcap_bin(cache_dir=None):
        build_calls.append("fastcap")
        return fake_bin

    monkeypatch.setattr("tspi_phone.screenshot.ensure_local_fastcap_binary", _tracked_fastcap_bin)

    # R2-M3: Pre-cancelled cancel_token fails before local prep or ADB I/O in both sessions
    cancelled = CancellationToken()
    cancelled.cancel("already_cancelled")
    tr_pre = _FakeFastUiTransport()
    sess_fc = FastcapSession(tr_pre, "3B157Q00CAX00000", cache_dir=str(tmp_path))
    with pytest.raises(TaskCancelledError):
        sess_fc.ensure_ready(cancel_token=cancelled)
    assert build_calls == []
    assert tr_pre.pushed == []
    assert tr_pre.shell_cmds == []

    sess_fu = FastUiSession(tr_pre, "3B157Q00CAX00000", cache_dir=str(tmp_path / "unused_dex_dir"))
    with pytest.raises(TaskCancelledError):
        sess_fu.ensure_ready(cancel_token=cancelled)
    assert not (tmp_path / "unused_dex_dir").exists()
    assert tr_pre.pushed == []
    assert tr_pre.shell_cmds == []

    # R2-M1: Repeated TSPI_FASTCAP_MISSING cleans up 2nd binary, disables fastcap for session, falls back to raw RGBA
    class _DoubleMissingFastcapTransport(_FakeFastUiTransport):
        def exec_bytes(self, serial: str, shell_cmd: str, **kwargs) -> bytes:  # type: ignore[override]
            if "TSPI_FASTCAP_MISSING" in shell_cmd:
                return b"TSPI_FASTCAP_MISSING\n"
            if shell_cmd == "screencap":
                # Valid 2x2 RGBA raw screencap: 16-byte header + 16 RGBA bytes
                return struct.pack("<IIII", 2, 2, 1, 0) + (b"\x10\x20\x30\xff" * 4)
            raise AssertionError(f"Unexpected exec_bytes: {shell_cmd}")

    tr_dmf = _DoubleMissingFastcapTransport()
    sess_dmf = FastcapSession(tr_dmf, "3B157Q00CAX00000", cache_dir=str(tmp_path))
    shot = capture_screenshot(
        tr_dmf,
        "3B157Q00CAX00000",
        output_path=str(tmp_path / "fallback.jpg"),
        fastcap_session=sess_dmf,
    )
    assert shot.method == "raw_rgba"
    assert sess_dmf._failed is True
    assert sess_dmf.remote_path is None
    assert len(tr_dmf.pushed) == 2
    assert sum(1 for c in tr_dmf.shell_cmds if c.startswith("rm -f /data/local/tmp/tspi_fastcap_")) == 2

    # R2-M2: doctor(run_screenshot_test=False) cleans warm fastcap binary BEFORE running hygiene check
    class _WarmDoctorTransport(_FakeFastUiTransport):
        def shell(self, serial: str, shell_cmd: str, **kwargs) -> ShellResult:  # type: ignore[override]
            self.shell_cmds.append(shell_cmd)
            if "tmp_bins=" in shell_cmd:
                return ShellResult(
                    "tmp_bins=0\ntmp_dex=0\nwin_xml=0\nstray_procs=0\next_sr=1\n",
                    "",
                    0,
                    2.0,
                )
            if "===WM===" in shell_cmd:
                return ShellResult(
                    "===WM===\nPhysical size: 1264x2780\n===POWER===\nmWakefulness=Awake\n===POLICY===\nshowing=false\n"
                    "===DISPLAY===\nmCurrentOrientation=0\n===ACT===\nResumedActivity: ActivityRecord{1 u0 com.android.launcher/.Launcher}\n"
                    "===WIN===\n  mCurrentFocus=Window{1 u0 com.android.launcher/com.android.launcher.Launcher}\n===END===\n",
                    "",
                    0,
                    2.0,
                )
            return ShellResult("", "", 0, 1.0)

    tr_doc = _WarmDoctorTransport()
    cfg_doc = PhoneConfig(
        serial="3B157Q00CAX00000",
        runtime_dir=str(tmp_path / "r_doc"),
        cache_dir=str(tmp_path / "c_doc"),
    )
    with PhoneController(cfg_doc, transport=tr_doc) as ctrl_doc:
        assert ctrl_doc._fastcap is not None
        ctrl_doc._fastcap._remote_path = "/data/local/tmp/tspi_fastcap_999_deadbeef"
        doc = ctrl_doc.doctor(run_screenshot_test=False)
        assert doc["hygiene"]["clean"] is True
        assert doc["hygiene"]["external_screenrecord_processes"] == 1
        rm_idx = next(i for i, c in enumerate(tr_doc.shell_cmds) if "rm -f /data/local/tmp/tspi_fastcap_999_deadbeef" in c)
        hyg_idx = next(i for i, c in enumerate(tr_doc.shell_cmds) if "tmp_bins=" in c)
        assert rm_idx < hyg_idx
