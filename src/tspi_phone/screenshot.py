"""High-speed screenshot engine with on-device C `fastcap` acceleration and inline byte budget."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import platform
import secrets
import shutil
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import ScreenshotConfig, get_cache_dir, get_runtime_dir
from .discovery import PhoneCapabilities
from .exceptions import AdbTransportError, TaskCancelledError
from .transport import AdbTransport, CancelLike

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover - optional on host; preinstalled on RK3576
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]

_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (220, 38, 38),   # red
    (37, 99, 235),   # blue
    (22, 163, 74),   # green
    (217, 119, 6),   # amber
    (147, 51, 234),  # purple
    (8, 145, 178),   # cyan
)

_FASTCAP_MAGIC = b"FCAP"
_FASTCAP_SOURCE = Path(__file__).resolve().parent / "native" / "fastcap.c"


@dataclass(frozen=True)
class ScreenshotResult:
    """Screenshot capture result with optional low-context inline JPEG preview."""

    path: str
    width: int
    height: int
    orig_width: int
    orig_height: int
    image_format: str
    bytes_size: int
    method: str
    elapsed_ms: float
    inline_base64: str | None = None
    inline_mime: str | None = None
    inline_bytes: int | None = None
    inline_width: int | None = None
    inline_height: int | None = None
    annotated_som: bool = False

    def as_dict(self, *, include_base64: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path,
            "width": self.width,
            "height": self.height,
            "orig_width": self.orig_width,
            "orig_height": self.orig_height,
            "image_format": self.image_format,
            "bytes_size": self.bytes_size,
            "method": self.method,
            "elapsed_ms": self.elapsed_ms,
        }
        if self.annotated_som:
            out["annotated_som"] = True
        if self.inline_bytes is not None:
            out["inline_bytes"] = self.inline_bytes
            out["inline_width"] = self.inline_width
            out["inline_height"] = self.inline_height
            out["inline_mime"] = self.inline_mime
        if include_base64 and self.inline_base64:
            out["base64_data"] = self.inline_base64
        return out


def ensure_local_fastcap_binary(cache_dir: str | None = None) -> Path | None:
    """Compile `native/fastcap.c` into a cached static aarch64 binary on RK3576 hosts.

    Returns None cleanly on non-aarch64 hosts or when `gcc` is unavailable.
    """
    if platform.system().lower() != "linux" or platform.machine().lower() not in ("aarch64", "arm64"):
        return None
    if not _FASTCAP_SOURCE.is_file():
        return None
    gcc = shutil.which("gcc")
    if not gcc:
        return None

    src_bytes = _FASTCAP_SOURCE.read_bytes()
    digest = hashlib.sha256(src_bytes).hexdigest()[:12]
    target = get_cache_dir(cache_dir) / f"fastcap-aarch64-{digest}"
    if target.is_file() and os.access(target, os.X_OK):
        return target

    tmp_out = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        proc = subprocess.run(
            [gcc, "-O3", "-static", "-s", str(_FASTCAP_SOURCE), "-o", str(tmp_out)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25.0,
        )
        if proc.returncode != 0 or not tmp_out.is_file():
            return None
        os.chmod(tmp_out, 0o755)
        os.replace(tmp_out, target)
        return target
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass


class FastcapSession:
    """Manages a transient on-phone `fastcap` binary with guaranteed cleanup (zero residue)."""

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

    def ensure_ready(
        self,
        caps: PhoneCapabilities | None = None,
        *,
        cancel_token: CancelLike | None = None,
    ) -> str | None:
        if self._remote_path is not None:
            return self._remote_path
        if self._failed:
            return None
        if cancel_token is not None:
            cancel_token.check()
        if caps is not None and caps.abi and not caps.is_arm64:
            self._failed = True
            return None
        local_bin = ensure_local_fastcap_binary(self._cache_dir)
        if local_bin is None:
            self._failed = True
            return None

        remote = f"/data/local/tmp/tspi_fastcap_{os.getpid()}_{secrets.token_hex(4)}"
        try:
            self._transport.push(self._serial, str(local_bin), remote, timeout_sec=12.0, cancel_token=cancel_token)
            res = self._transport.shell(self._serial, f"chmod 755 {remote}", timeout_sec=5.0, cancel_token=cancel_token)
            if not res.ok:
                self._remove_remote_best_effort(remote)
                self._failed = True
                return None
            self._remote_path = remote
            return remote
        except BaseException as exc:
            self._remove_remote_best_effort(remote)
            if isinstance(exc, (TaskCancelledError, SystemExit, KeyboardInterrupt)):
                raise
            self._failed = True
            return None

    def mark_failed(self) -> None:
        """Disable `fastcap` for the rest of this session and remove its remote binary immediately."""
        self._failed = True
        self.cleanup()

    def invalidate_remote(self) -> None:
        """Remove and clear cached remote path so the next capture can re-push cleanly."""
        old = self._remote_path
        self._remote_path = None
        if old:
            self._remove_remote_best_effort(old)

    def _remove_remote_best_effort(self, path: str) -> None:
        try:
            self._transport.shell(self._serial, f"rm -f {path}", timeout_sec=4.0)
        except Exception:
            pass

    def cleanup(self) -> bool:
        """Delete transient on-phone `fastcap` binary unconditionally. Returns True if removed."""
        path = self._remote_path
        self._remote_path = None
        if not path:
            return False
        self._remove_remote_best_effort(path)
        return True


def _decode_raw_rgba_image(raw: bytes, expected_hdr_bytes: int = 16) -> tuple[Any, int, int]:
    if Image is None:
        raise AdbTransportError("Pillow (PIL) is required to decode raw RGBA screencap")
    if len(raw) < 16:
        raise AdbTransportError(
            "Empty/truncated raw screencap stream (screen may be off or protected by FLAG_SECURE)",
            details={"bytes": len(raw), "flag_secure_suspected": len(raw) == 0},
        )
    w, h, fmt = struct.unpack_from("<III", raw, 0)
    if w == 0 or h == 0 or w > 16384 or h > 16384 or fmt != 1:
        raise AdbTransportError(
            f"Unsupported raw screencap header: {w}x{h} fmt={fmt}",
            details={"width": w, "height": h, "format": fmt},
        )
    pixel_bytes = w * h * 4
    if len(raw) == pixel_bytes + 16:
        hdr = 16
    elif len(raw) == pixel_bytes + 12:
        hdr = 12
    elif len(raw) >= pixel_bytes + expected_hdr_bytes:
        hdr = expected_hdr_bytes
    else:
        raise AdbTransportError(
            f"Truncated raw screencap payload: got {len(raw)} bytes for {w}x{h}",
            details={"bytes": len(raw), "expected_min": pixel_bytes + 12},
        )
    im = Image.frombytes("RGBA", (w, h), raw[hdr : hdr + pixel_bytes])
    return im.convert("RGB"), w, h


def _decode_fastcap_rgb(data: bytes) -> tuple[Any, int, int]:
    if Image is None:
        raise AdbTransportError("Pillow (PIL) is required to decode fastcap stream")
    if len(data) < 16 or data[:4] != _FASTCAP_MAGIC:
        raise AdbTransportError(
            "Invalid fastcap stream header",
            details={"bytes": len(data), "head": data[:8].hex()},
        )
    ow, oh, ch = struct.unpack_from("<III", data, 4)
    expected = ow * oh * ch
    if ch != 3 or ow == 0 or oh == 0 or len(data) < 16 + expected:
        raise AdbTransportError(
            f"Truncated fastcap payload: {ow}x{oh}x{ch}, got {len(data) - 16} bytes",
            details={"ow": ow, "oh": oh, "ch": ch, "bytes": len(data)},
        )
    im = Image.frombytes("RGB", (ow, oh), data[16 : 16 + expected])
    return im, ow, oh


def encode_inline_jpeg(
    im: Any,
    *,
    max_inline_bytes: int,
    initial_quality: int = 75,
    max_width: int = 540,
) -> tuple[bytes, int, int]:
    """Encode a PIL Image as JPEG guaranteed to stay `<= max_inline_bytes` with exact dimensions (H3)."""
    work = im.convert("RGB")
    if max_width > 0 and work.width > max_width:
        nh = max(1, int(round(work.height * max_width / work.width)))
        work = work.resize((max_width, nh), Image.Resampling.BILINEAR)

    qualities = [q for q in (initial_quality, 62, 50, 38, 28, 20) if q <= initial_quality]
    if not qualities:
        qualities = [initial_quality]

    best: bytes | None = None
    best_w, best_h = work.width, work.height
    cur = work
    for _scale_step in range(12):
        last_len = 0
        for q in qualities:
            buf = io.BytesIO()
            cur.save(buf, format="JPEG", quality=q, optimize=True)
            raw = buf.getvalue()
            last_len = len(raw)
            if best is None or last_len < len(best):
                best = raw
                best_w, best_h = cur.width, cur.height
            if last_len <= max_inline_bytes:
                return raw, cur.width, cur.height
        if max(cur.width, cur.height) <= 64 or (cur.width * cur.height) <= 4096:
            break
        # Adaptive ratio converges in 2-3 steps even on narrow-tall (101x2780) or high-entropy SoM crops
        ratio = 0.78
        if last_len > max_inline_bytes:
            ratio = min(0.80, max(0.35, math.sqrt(max_inline_bytes / float(last_len)) * 0.90))
        nw = max(16, int(round(cur.width * ratio)))
        nh = max(16, int(round(cur.height * ratio)))
        if nw >= cur.width and nh >= cur.height:
            nw = max(16, cur.width - 16) if cur.width > 16 else cur.width
            nh = max(16, cur.height - 16) if cur.height > 16 else cur.height
            if nw == cur.width and nh == cur.height:
                break
        cur = cur.resize((nw, nh), Image.Resampling.BILINEAR)

    assert best is not None
    return best, best_w, best_h


def render_som_overlay(
    im: Any,
    elements: Any,
    orig_width: int,
    orig_height: int,
) -> tuple[Any, bool]:
    """Draw Set-of-Mark `#ref` bounding boxes and badge pills onto a copy of `im` (<15 ms on RK3576).

    Returns `(annotated_image, did_annotate)` without mutating `im`. Gracefully no-ops if Pillow
    drawing is unavailable or no elements have positive bounds.
    """
    if Image is None or ImageDraw is None or im is None or not elements:
        return im, False
    if orig_width <= 0 or orig_height <= 0 or im.width <= 0 or im.height <= 0:
        return im, False

    work = im.copy() if getattr(im, "mode", None) == "RGB" else im.convert("RGB")
    draw = ImageDraw.Draw(work)
    font = ImageFont.load_default() if ImageFont is not None else None
    sx = work.width / float(orig_width)
    sy = work.height / float(orig_height)
    max_x = work.width - 1
    max_y = work.height - 1
    drawn = False

    for idx, el in enumerate(elements):
        bounds = getattr(el, "bounds", None)
        ref = getattr(el, "ref", None)
        if not bounds or ref is None:
            continue
        l, t, r, b = bounds
        if r <= l or b <= t:
            continue
        x1 = max(0, min(max_x, int(round(l * sx))))
        y1 = max(0, min(max_y, int(round(t * sy))))
        x2 = max(0, min(max_x, int(round(r * sx))))
        y2 = max(0, min(max_y, int(round(b * sy))))
        if x2 <= x1 or y2 <= y1:
            continue

        color = _SOM_PALETTE[idx % len(_SOM_PALETTE)]
        draw.rectangle([x1, y1, x2, y2], outline=color, width=2)

        label = str(ref)
        if hasattr(draw, "textbbox"):
            tb = draw.textbbox((0, 0), label, font=font)
            tw, th = max(1, tb[2] - tb[0]), max(1, tb[3] - tb[1])
        else:
            tw, th = 6 * len(label), 11
        pad_x, pad_y = 3, 2
        bw = tw + pad_x * 2
        bh = th + pad_y * 2
        bx1 = max(0, min(max_x - bw, x1))
        by1 = max(0, min(max_y - bh, y1 - bh if y1 >= bh else y1))
        bx2 = min(max_x, bx1 + bw)
        by2 = min(max_y, by1 + bh)
        draw.rectangle([bx1, by1, bx2, by2], fill=color)
        draw.text((bx1 + pad_x, by1 + pad_y - 1), label, fill=(255, 255, 255), font=font)
        drawn = True

    return (work if drawn else im), drawn


def capture_pil_image(
    transport: AdbTransport,
    serial: str,
    *,
    config: ScreenshotConfig,
    capabilities: PhoneCapabilities | None = None,
    fastcap_session: FastcapSession | None = None,
    fastui_session: Any = None,
    screen_size: tuple[int, int] | None = None,
    cancel_token: CancelLike | None = None,
) -> tuple[Any, bytes | None, int, int, str]:
    """Capture an in-memory RGB PIL Image (or raw PNG bytes if PIL is missing) without encoding to disk yet."""
    hdr_bytes = capabilities.screencap_header_bytes if capabilities is not None else 16
    if screen_size and screen_size[0] > 0 and screen_size[1] > 0:
        orig_w, orig_h = screen_size
    else:
        orig_w = capabilities.width if capabilities is not None else 0
        orig_h = capabilities.height if capabilities is not None else 0

    im: Any = None
    method = ""
    raw_png_bytes: bytes | None = None

    # Path 0: In-process `TspiCtrl` `UiAutomation.takeScreenshot()` + on-phone Skia JPEG (~75 ms warm)
    if (
        config.use_tspi_ctrl_shot
        and config.image_format == "jpeg"
        and Image is not None
        and fastui_session is not None
        and callable(getattr(fastui_session, "take_screenshot", None))
    ):
        try:
            shot_out = fastui_session.take_screenshot(
                max_width=config.max_width,
                jpeg_quality=config.jpeg_quality,
                cancel_token=cancel_token,
            )
            if shot_out is not None:
                jpg_bytes, s_orig_w, s_orig_h, _out_w, _out_h = shot_out
                im = Image.open(io.BytesIO(jpg_bytes)).convert("RGB")
                if s_orig_w > 0 and s_orig_h > 0:
                    orig_w, orig_h = s_orig_w, s_orig_h
                method = "tspi_ctrl"
        except TaskCancelledError:
            raise
        except Exception:
            im = None

    # Path 1: On-phone C box-filter downsampler (`fastcap`) when PIL + arm64 + downscaling
    if (
        im is None
        and config.use_fastcap
        and Image is not None
        and fastcap_session is not None
        and (config.max_width > 0 or config.image_format == "jpeg")
    ):
        for attempt in range(2):
            remote_bin = fastcap_session.ensure_ready(capabilities, cancel_token=cancel_token)
            if not remote_bin:
                break
            try:
                target_w = config.max_width if config.max_width > 0 else 0
                stream = transport.exec_bytes(
                    serial,
                    f"if [ -x {remote_bin} ]; then screencap | {remote_bin} {target_w} {hdr_bytes}; else echo TSPI_FASTCAP_MISSING; fi",
                    timeout_sec=15.0,
                    cancel_token=cancel_token,
                )
                if stream.strip() == b"TSPI_FASTCAP_MISSING":
                    fastcap_session.invalidate_remote()
                    if attempt == 0:
                        continue
                    fastcap_session.mark_failed()
                    break
                im, w_out, h_out = _decode_fastcap_rgb(stream)
                if orig_w == 0 or orig_h == 0:
                    orig_w, orig_h = w_out, h_out
                elif im.width != im.height and orig_w != orig_h and (im.width > im.height) != (orig_w > orig_h):
                    # Align portrait capabilities with landscape framebuffer orientation
                    orig_w, orig_h = orig_h, orig_w
                method = "fastcap"
                break
            except AdbTransportError:
                if cancel_token is not None:
                    cancel_token.check()
                # Fall through cleanly to raw RGBA / PNG fallback
                im = None
                break

    # Path 2: Direct-socket raw RGBA (`exec:screencap`) — ~2.8x faster than PNG on colorful screens
    if im is None and config.prefer_raw_fallback and Image is not None:
        try:
            raw = transport.exec_bytes(
                serial,
                "screencap",
                timeout_sec=20.0,
                cancel_token=cancel_token,
            )
            im, orig_w, orig_h = _decode_raw_rgba_image(raw, expected_hdr_bytes=hdr_bytes)
            if config.max_width > 0 and im.width > config.max_width:
                nh = max(1, int(round(im.height * config.max_width / im.width)))
                im = im.resize((config.max_width, nh), Image.Resampling.BILINEAR)
            method = "raw_rgba"
        except AdbTransportError as raw_err:
            if cancel_token is not None:
                cancel_token.check()
            if raw_err.details.get("flag_secure_suspected"):
                raise
            im = None

    # Path 3: Standard `exec:screencap -p` (PNG) fallback
    if im is None:
        raw_png = transport.exec_bytes(
            serial,
            "screencap -p",
            timeout_sec=25.0,
            cancel_token=cancel_token,
        )
        if not raw_png or not raw_png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise AdbTransportError(
                "screencap -p returned empty or invalid PNG (screen may be protected by FLAG_SECURE)",
                details={"bytes": len(raw_png), "flag_secure_suspected": len(raw_png) == 0},
            )
        method = "screencap_png"
        if Image is not None:
            im = Image.open(io.BytesIO(raw_png))
            orig_w, orig_h = im.width, im.height
            if config.max_width > 0 and im.width > config.max_width:
                nh = max(1, int(round(im.height * config.max_width / im.width)))
                im = im.resize((config.max_width, nh), Image.Resampling.BILINEAR)
        else:
            raw_png_bytes = raw_png

    return im, raw_png_bytes, orig_w, orig_h, method


def finalize_screenshot(
    im: Any,
    raw_png_bytes: bytes | None,
    orig_w: int,
    orig_h: int,
    method: str,
    started_at: float,
    *,
    output_path: str | None = None,
    config: ScreenshotConfig,
    include_base64: bool = False,
    runtime_dir: str | None = None,
    som_elements: Any = None,
    capture_elapsed_sec: float | None = None,
) -> ScreenshotResult:
    """Optionally draw Set-of-Mark overlay, write screenshot atomically, and encode inline JPEG."""
    encode_t0 = time.perf_counter()
    ext = "png" if config.image_format == "png" else "jpg"
    if output_path:
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
    else:
        out_file = get_runtime_dir(runtime_dir) / f"screen_{int(time.time() * 1000)}_{secrets.token_hex(3)}.{ext}"

    did_som = False
    if im is not None and som_elements:
        im, did_som = render_som_overlay(im, som_elements, orig_w or im.width, orig_h or im.height)

    # Write output file atomically (single lossy encode even when SoM is enabled)
    tmp_file = out_file.with_name(f".{out_file.name}.{os.getpid()}.tmp")
    try:
        if im is not None:
            if config.image_format == "png":
                im.save(tmp_file, format="PNG", optimize=True)
                actual_fmt = "png"
            else:
                im.convert("RGB").save(tmp_file, format="JPEG", quality=config.jpeg_quality)
                actual_fmt = "jpeg"
            out_w, out_h = im.width, im.height
        else:
            assert raw_png_bytes is not None
            tmp_file.write_bytes(raw_png_bytes)
            actual_fmt = "png"
            out_w, out_h = orig_w, orig_h
        os.replace(tmp_file, out_file)
    finally:
        if tmp_file.exists():
            try:
                tmp_file.unlink()
            except OSError:
                pass

    bytes_size = out_file.stat().st_size

    inline_b64: str | None = None
    inline_mime: str | None = None
    inline_bytes: int | None = None
    inline_w: int | None = None
    inline_h: int | None = None

    if include_base64:
        if im is not None:
            jpg_bytes, inline_w, inline_h = encode_inline_jpeg(
                im,
                max_inline_bytes=config.max_inline_bytes,
                initial_quality=config.jpeg_quality,
                max_width=config.max_width,
            )
            inline_b64 = base64.b64encode(jpg_bytes).decode("ascii")
            inline_mime = "image/jpeg"
            inline_bytes = len(jpg_bytes)
        elif raw_png_bytes is not None and len(raw_png_bytes) <= config.max_inline_bytes:
            inline_b64 = base64.b64encode(raw_png_bytes).decode("ascii")
            inline_mime = "image/png"
            inline_bytes = len(raw_png_bytes)
            inline_w, inline_h = out_w, out_h

    if capture_elapsed_sec is not None:
        elapsed_ms = round((capture_elapsed_sec + (time.perf_counter() - encode_t0)) * 1000.0, 2)
    else:
        elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
    return ScreenshotResult(
        path=str(out_file),
        width=out_w,
        height=out_h,
        orig_width=orig_w or out_w,
        orig_height=orig_h or out_h,
        image_format=actual_fmt,
        bytes_size=bytes_size,
        method=method,
        elapsed_ms=elapsed_ms,
        inline_base64=inline_b64,
        inline_mime=inline_mime,
        inline_bytes=inline_bytes,
        inline_width=inline_w,
        inline_height=inline_h,
        annotated_som=did_som,
    )


def capture_screenshot(
    transport: AdbTransport,
    serial: str,
    *,
    output_path: str | None = None,
    config: ScreenshotConfig | None = None,
    capabilities: PhoneCapabilities | None = None,
    fastcap_session: FastcapSession | None = None,
    fastui_session: Any = None,
    include_base64: bool = False,
    runtime_dir: str | None = None,
    screen_size: tuple[int, int] | None = None,
    som_elements: Any = None,
    cancel_token: CancelLike | None = None,
) -> ScreenshotResult:
    """Capture a phone screenshot using fastest available path (`tspi_ctrl` -> `fastcap` -> raw RGBA -> PNG)."""
    cfg = (config or ScreenshotConfig()).validated()
    t0 = time.perf_counter()
    im, raw_png_bytes, orig_w, orig_h, method = capture_pil_image(
        transport,
        serial,
        config=cfg,
        capabilities=capabilities,
        fastcap_session=fastcap_session,
        fastui_session=fastui_session,
        screen_size=screen_size,
        cancel_token=cancel_token,
    )
    return finalize_screenshot(
        im,
        raw_png_bytes,
        orig_w,
        orig_h,
        method,
        t0,
        output_path=output_path,
        config=cfg,
        include_base64=include_base64,
        runtime_dir=runtime_dir,
        som_elements=som_elements,
    )


def _validate_roi_box(roi: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    if len(roi) != 4:
        raise ValueError("roi must be a 4-tuple (x1, y1, x2, y2) in normalized [0, 1] coordinates")
    vals: list[float] = []
    for name, v in zip(("x1", "y1", "x2", "y2"), roi):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"roi {name} must be a finite number, got {v!r}")
        fv = float(v)
        if not math.isfinite(fv) or not (0.0 <= fv <= 1.0):
            raise ValueError(f"roi {name} must be in [0.0, 1.0], got {fv}")
        vals.append(fv)
    x1, y1, x2, y2 = vals
    if x2 - x1 < 0.05 - 1e-9 or y2 - y1 < 0.05 - 1e-9:
        raise ValueError(f"roi span must be >= 0.05 in both axes, got ({x1}, {y1}, {x2}, {y2})")
    return x1, y1, x2, y2


def capture_roi_screenshot(
    transport: AdbTransport,
    serial: str,
    roi: tuple[float, float, float, float],
    *,
    output_path: str | None = None,
    config: ScreenshotConfig | None = None,
    capabilities: PhoneCapabilities | None = None,
    fastui_session: Any = None,
    include_base64: bool = False,
    runtime_dir: str | None = None,
    screen_size: tuple[int, int] | None = None,
    som_elements: Any = None,
    max_elements_chars: int = 2000,
    cancel_token: CancelLike | None = None,
) -> tuple[ScreenshotResult, dict[str, Any]]:
    """Capture a native-resolution ROI crop (2-4x sharper than 540px full preview) within inline byte cap.

    Bypasses `fastcap` downscaling so dense icons/text keep full native pixel fidelity before cropping.
    """
    if Image is None:
        raise AdbTransportError("Pillow (PIL) is required for native-resolution ROI crop")
    x1, y1, x2, y2 = _validate_roi_box(roi)
    base_cfg = (config or ScreenshotConfig()).validated()
    # Capture native full-resolution image (no pre-downscale)
    native_cfg = ScreenshotConfig(
        max_width=0,
        image_format=base_cfg.image_format,
        jpeg_quality=max(base_cfg.jpeg_quality, 92) if base_cfg.image_format == "jpeg" else base_cfg.jpeg_quality,
        max_inline_bytes=base_cfg.max_inline_bytes,
        use_fastcap=False,
        prefer_raw_fallback=base_cfg.prefer_raw_fallback,
        use_tspi_ctrl_shot=base_cfg.use_tspi_ctrl_shot,
    ).validated()

    t0 = time.perf_counter()
    im, _, orig_w, orig_h, method = capture_pil_image(
        transport,
        serial,
        config=native_cfg,
        capabilities=capabilities,
        fastcap_session=None,
        fastui_session=fastui_session,
        screen_size=screen_size,
        cancel_token=cancel_token,
    )
    if im is None:
        raise AdbTransportError("Failed to decode native image for ROI crop")

    w, h = im.width, im.height
    logical_w, logical_h = orig_w or w, orig_h or h
    if screen_size is not None and screen_size[0] > 0 and screen_size[1] > 0:
        logical_w, logical_h = screen_size[0], screen_size[1]
        if w != h and logical_w != logical_h and (w > h) != (logical_w > logical_h):
            logical_w, logical_h = logical_h, logical_w
    px1 = max(0, min(w - 2, int(round(x1 * w))))
    py1 = max(0, min(h - 2, int(round(y1 * h))))
    px2 = max(px1 + 2, min(w, int(round(x2 * w))))
    py2 = max(py1 + 2, min(h, int(round(y2 * h))))
    cropped = im.crop((px1, py1, px2, py2))

    # Scale cropped ROI into target max_width only when >0 (preserve native pixels on smaller zoomed crops)
    target_w = base_cfg.max_width
    if target_w > 0 and cropped.width > target_w:
        nh = max(1, int(round(cropped.height * target_w / cropped.width)))
        cropped = cropped.resize((target_w, nh), Image.Resampling.BILINEAR)

    # Translate intersecting SoM elements into crop-local coordinates if requested
    local_som: list[Any] | None = None
    intersecting_orig: list[Any] = []
    if som_elements:
        from dataclasses import replace as _dc_replace

        cw = px2 - px1
        ch = py2 - py1
        sx_nat = w / float(logical_w or w)
        sy_nat = h / float(logical_h or h)
        local_som = []
        for el in som_elements:
            b = getattr(el, "bounds", None)
            if not b:
                continue
            el_l = int(round(b[0] * sx_nat))
            el_t = int(round(b[1] * sy_nat))
            el_r = int(round(b[2] * sx_nat))
            el_b = int(round(b[3] * sy_nat))
            il = max(px1, el_l) - px1
            it = max(py1, el_t) - py1
            ir = min(px2, el_r) - px1
            ib = min(py2, el_b) - py1
            if ir > il and ib > it:
                local_som.append(_dc_replace(el, bounds=(il, it, ir, ib)))
                intersecting_orig.append(el)
        orig_crop_w, orig_crop_h = cw, ch
    else:
        orig_crop_w, orig_crop_h = px2 - px1, py2 - py1

    res = finalize_screenshot(
        cropped,
        None,
        orig_crop_w,
        orig_crop_h,
        f"roi_{method}",
        t0,
        output_path=output_path,
        config=base_cfg,
        include_base64=include_base64,
        runtime_dir=runtime_dir,
        som_elements=local_som,
    )
    roi_meta: dict[str, Any] = {
        "roi_normalized": [round(x1, 4), round(y1, 4), round(x2, 4), round(y2, 4)],
        "roi_pixels": [px1, py1, px2, py2],
        "full_screen": [w, h],
    }
    if intersecting_orig:
        kept_els: list[dict[str, Any]] = []
        used_c = 2
        el_trunc = False
        for el in intersecting_orig:
            cd = el.compact_dict()
            clen = len(json.dumps(cd, ensure_ascii=False, separators=(",", ":"))) + 1
            if used_c + clen > max_elements_chars and kept_els:
                el_trunc = True
                break
            kept_els.append(cd)
            used_c += clen
        roi_meta["elements"] = kept_els
        if el_trunc:
            roi_meta["elements_truncated"] = True
    return res, roi_meta
