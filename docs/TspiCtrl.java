/*
 * TspiCtrl.java — Readable Java Reference Equivalent of `TspiFastUi v2 / TspiCtrl` DEX 035
 *
 * ============================================================================
 * 1. Relationship to Pure-Python DEX Builder (Frozen Stage-1 Baseline)
 * ============================================================================
 * This file is the faithful, method-for-method Java reference equivalent of the
 * deterministic `10,940 B` DEX 035 module assembled at runtime by:
 *   - `src/tspi_phone/_tspi_ctrl_builder.py`  (symbol pool + `TspiFastUi$EvtListener`)
 *   - `src/tspi_phone/_tspi_ctrl_ops.py`      (lifecycle, `sLock` state, dump, input)
 *   - `src/tspi_phone/_tspi_ctrl_protocol.py` (shot, set_text, events, wait_quiet, main)
 *   - `src/tspi_phone/_dex_asm.py`            (multi-class DEX 035 binary packer)
 *
 * Verified DEX fingerprint (Android 16 / SDK 36, `dexdump -c` `rc=0`):
 *   - Length : 10,940 bytes
 *   - SHA-256: 575a9842237099eb822d57b00e849caf48bf7881899ab82b68b40a4f2e4e2ceb
 *
 * Note on filename vs. class name:
 *   The file is named `docs/TspiCtrl.java` after the `TspiCtrl v2` architecture.
 *   The runtime DEX class retains the historical name `TspiFastUi` (with static
 *   nested class `TspiFastUi$EvtListener`) so existing `app_process` invocations
 *   and `tspi-phone doctor` process-hygiene checks remain 100% compatible.
 *   If compiling with `javac`, copy to `TspiFastUi.java` first.
 *
 * ============================================================================
 * 2. Architecture Evaluation: Frozen Pure-Python DEX vs. `javac` + `d8` Build
 * ============================================================================
 * Why Stage-1 (`v0.3.0`) retains the frozen pure-Python DEX builder:
 *   1. Zero external build/runtime dependencies (`pyproject.toml`: `dependencies = []`):
 *      neither the RK3576 board (Debian 12 arm64, 3.8 GB RAM) nor dev/CI hosts
 *      need OpenJDK (~250-400 MB) or Android SDK Build-Tools `d8` (~150 MB).
 *   2. Hidden AOSP framework APIs: `TspiFastUi` binds four `@hide`/`@SystemApi`
 *      classes absent from public `android.jar` (`UiAutomationConnection`,
 *      `IUiAutomationConnection`, `DisplayManagerGlobal`, and
 *      `com.android.uiautomator.core.AccessibilityNodeInfoDumper`) plus four
 *      `@hide` members on `android.app.UiAutomation` (`UiAutomation(Looper,
 *      IUiAutomationConnection)`, `connect()`, `connect(int)`, `disconnect()`),
 *      requiring compile-only framework stubs ahead of `android.jar` for `javac`.
 *   3. Zero opaque binary blobs in git, deterministic SHA-256 verification in
 *      unit tests, and complete coverage of all 12 Stage-1 commands.
 *
 * Migration trigger & reproducible `javac` + `d8` blueprint (per `AGENTS.md` Rule 7):
 *   - `_tspi_ctrl_builder.py`, `_tspi_ctrl_ops.py`, `_tspi_ctrl_protocol.py`,
 *     and `_dex_asm.py` are FROZEN against new hand-assembled commands
 *     (bug/security fixes only).
 *   - If Stage-2 (`liveFullDuplexRK3576drivePhone`) or Android 17+ ever requires
 *     expanding the on-phone companion protocol, migrate to compiling this Java
 *     source via a reproducible build pipeline:
 *       1. Compile minimal compile-only stubs (never shipped in the DEX) into
 *          `build/stubs` covering the 4 hidden classes above plus a shadowing
 *          `android.app.UiAutomation` stub exposing its 4 `@hide` members
 *          alongside the public methods used below.
 *       2. `cp docs/TspiCtrl.java build/TspiFastUi.java`
 *       3. `javac --release 11 -Xlint:all -cp build/stubs:android.jar -d build/classes build/TspiFastUi.java`
 *          (put `build/stubs` BEFORE API 30+ `android.jar` so hidden `UiAutomation`
 *          members shadow public `android.jar`; use `;` instead of `:` on Windows).
 *       4. `d8 --min-api 28 --release --output build/dex build/classes/TspiFastUi*.class`
 *       5. Verify `dexdump -c build/dex/classes.dex` (`rc=0`) and pin its SHA-256
 *          in a reproducible build test.
 */

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.app.UiAutomationConnection;
import android.graphics.Bitmap;
import android.graphics.Point;
import android.hardware.display.DisplayManagerGlobal;
import android.os.Bundle;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.util.Base64;
import android.util.SparseArray;
import android.view.Display;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import com.android.uiautomator.core.AccessibilityNodeInfoDumper;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.util.List;

public final class TspiFastUi {

    // Android framework constants matching `_tspi_ctrl_builder.py` / `_tspi_ctrl_ops.py` / `_tspi_ctrl_protocol.py`
    private static final int FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES = 1;
    private static final int FLAG_INCLUDE_NOT_IMPORTANT_VIEWS = 0x2;
    private static final int FLAG_RETRIEVE_INTERACTIVE_WINDOWS = 0x40;
    private static final int SOURCE_KEYBOARD = 257;
    private static final int SOURCE_TOUCHSCREEN = 4098;
    private static final int ACTION_SET_TEXT = 0x200000;
    private static final int TYPE_WINDOW_STATE_CHANGED = 32;
    private static final int TYPE_NOTIFICATION_STATE_CHANGED = 64;
    private static final int TYPE_WINDOW_CONTENT_CHANGED = 2048;
    private static final int TYPE_VIEW_SCROLLED = 4096;
    private static final int TYPE_ANNOUNCEMENT = 16384;

    // Dedicated monitor lock + shared daemon/event state (initialized in `<clinit>`)
    private static final Object sLock = new Object();
    private static HandlerThread sHandlerThread;
    private static UiAutomation sUa;
    private static long sLastStructMs;
    private static int sEventSeq;
    private static long sBurstStartMs;
    private static int sBurstCount;
    private static long[] sToastTimes = new long[8];
    private static String[] sToastMsgs = new String[8];
    private static int sToastHead;

    /**
     * Class 1: `TspiFastUi$EvtListener`
     * Receives live accessibility events on the `HandlerThread("TspiCtrl")` looper,
     * feeding structural quiescence tracking and the 8-slot / 5 s Toast ring buffer.
     */
    public static final class EvtListener implements UiAutomation.OnAccessibilityEventListener {
        public EvtListener() {}

        @Override
        public void onAccessibilityEvent(AccessibilityEvent ev) {
            try {
                if (ev == null) {
                    return;
                }
                int etype = ev.getEventType();
                if (etype == TYPE_WINDOW_STATE_CHANGED
                        || etype == TYPE_VIEW_SCROLLED
                        || etype == TYPE_WINDOW_CONTENT_CHANGED) {
                    recordStruct(etype, SystemClock.uptimeMillis());
                    return;
                }
                if (etype == TYPE_NOTIFICATION_STATE_CHANGED || etype == TYPE_ANNOUNCEMENT) {
                    List<CharSequence> texts = ev.getText();
                    if (texts == null || texts.size() <= 0) {
                        return;
                    }
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < texts.size(); i++) {
                        Object item = texts.get(i);
                        if (item != null) {
                            if (sb.length() != 0) {
                                sb.append(" ");
                            }
                            sb.append(item);
                        }
                    }
                    String msg = sb.toString()
                            .replace('\n', ' ')
                            .replace('\r', ' ')
                            .replace('\t', ' ')
                            .trim();
                    if (msg.length() == 0) {
                        return;
                    }
                    CharSequence pkgCs = ev.getPackageName();
                    String pkg = (pkgCs == null) ? "" : String.valueOf(pkgCs);
                    recordToast(SystemClock.uptimeMillis(), pkg, msg);
                }
            } catch (Throwable ignored) {
                // Never allow listener exceptions to terminate the UiAutomation looper.
            }
        }
    }

    /**
     * Record a structural UI change under `sLock`.
     *
     * Inter-event Noisy-Node Damper: continuous `TYPE_WINDOW_CONTENT_CHANGED`
     * ticks with gap <= 300 ms advance `sBurstStartMs` and are damped after 3
     * events so 5-60 Hz clocks/tickers never starve `WAIT_QUIET`. Hard events
     * (`TYPE_WINDOW_STATE_CHANGED` / `TYPE_VIEW_SCROLLED`) reset the damper.
     */
    static void recordStruct(int etype, long now) {
        synchronized (sLock) {
            if (etype == TYPE_WINDOW_CONTENT_CHANGED) {
                long gap = now - sBurstStartMs;
                sBurstStartMs = now;
                if (gap > 300L) {
                    sBurstCount = 1;
                } else {
                    if (sBurstCount >= 3) {
                        return;
                    }
                    sBurstCount += 1;
                }
            } else {
                sBurstStartMs = 0L;
                sBurstCount = 0;
            }
            sLastStructMs = now;
            sEventSeq += 1;
        }
    }

    /**
     * Stamp `sLastStructMs` right after a successful injected action
     * (`TAP`/`SWIPE`/`KEY`/`SET_TEXT`) so an immediate `WAIT_QUIET` waits for
     * the UI to settle instead of returning immediately.
     */
    private static void recordAction() {
        long now = SystemClock.uptimeMillis();
        synchronized (sLock) {
            sLastStructMs = now;
            sBurstStartMs = 0L;
            sBurstCount = 0;
        }
    }

    /** Write a Toast/Snackbar/Announcement entry into the 8-slot ring buffer. */
    static void recordToast(long now, String pkg, String msg) {
        synchronized (sLock) {
            int idx = sToastHead;
            sToastTimes[idx] = now;
            sToastMsgs[idx] = pkg + "\t" + msg;
            sToastHead = (idx + 1) & 7;
        }
    }

    /** Connect `UiAutomation` without suppressing user accessibility services. */
    private static UiAutomation connectAutomation() {
        HandlerThread ht = new HandlerThread("TspiCtrl");
        ht.start();
        sHandlerThread = ht;
        Looper.prepareMainLooper();
        UiAutomation ua = new UiAutomation(ht.getLooper(), new UiAutomationConnection());
        sUa = ua;
        try {
            ua.connect(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
        } catch (Throwable ignored) {
            ua.connect();
        }
        try {
            AccessibilityServiceInfo info = ua.getServiceInfo();
            if (info != null) {
                info.flags |= FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
                info.eventTypes = -1;
                ua.setServiceInfo(info);
            }
            ua.setOnAccessibilityEventListener(new EvtListener());
        } catch (Throwable ignored) {
            // Best-effort service info / listener setup on OEM ROMs.
        }
        return ua;
    }

    /** Best-effort teardown of `UiAutomation` and `HandlerThread`. */
    private static void disconnectAutomation() {
        if (sUa != null) {
            try {
                sUa.disconnect();
            } catch (Throwable ignored) {
            }
        }
        if (sHandlerThread != null) {
            try {
                sHandlerThread.quitSafely();
            } catch (Throwable ignored) {
            }
        }
    }

    /** Toggle `FLAG_INCLUDE_NOT_IMPORTANT_VIEWS` while preserving interactive windows. */
    private static void setCompressed(UiAutomation ua, boolean compressed) {
        AccessibilityServiceInfo info = ua.getServiceInfo();
        if (info == null) {
            return;
        }
        int flags = info.flags | FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        if (compressed) {
            flags &= ~FLAG_INCLUDE_NOT_IMPORTANT_VIEWS;
        } else {
            flags |= FLAG_INCLUDE_NOT_IMPORTANT_VIEWS;
        }
        info.flags = flags;
        ua.setServiceInfo(info);
    }

    /**
     * Zero-`waitForIdle` XML hierarchy dump.
     * Prefers multi-window `getWindowsOnAllDisplays()` when `allWindows=true`
     * and display 0 has at least 1 window; falls back to 4 x 60 ms retries of
     * `getRootInActiveWindow()` + `dumpWindowToFile()`.
     *
     * @return `1` on success, `0` if root remained null after retries.
     */
    private static int dumpOnce(UiAutomation ua, boolean compressed, boolean allWindows, File outFile)
            throws InterruptedException {
        setCompressed(ua, compressed);
        if (allWindows) {
            try {
                SparseArray<List<AccessibilityWindowInfo>> wins = ua.getWindowsOnAllDisplays();
                if (wins != null && wins.size() > 0) {
                    List<AccessibilityWindowInfo> display0 = wins.get(0);
                    if (display0 != null && display0.size() > 0) {
                        AccessibilityNodeInfoDumper.dumpWindowsToFile(
                                wins, outFile, DisplayManagerGlobal.getInstance());
                        return 1;
                    }
                }
            } catch (Throwable ignored) {
                // Fall back to active-window dump.
            }
        }
        int attempt = 0;
        while (true) {
            AccessibilityNodeInfo root = ua.getRootInActiveWindow();
            if (root != null) {
                Display disp = DisplayManagerGlobal.getInstance().getRealDisplay(0);
                int rot = disp.getRotation();
                Point pt = new Point();
                disp.getRealSize(pt);
                AccessibilityNodeInfoDumper.dumpWindowToFile(root, outFile, rot, pt.x, pt.y);
                return 1;
            }
            attempt += 1;
            if (attempt >= 4) {
                return 0;
            }
            Thread.sleep(60L);
        }
    }

    /** Inject touchscreen tap or long-press (`durMs > 0`) via `UiAutomation`. */
    private static int doTap(UiAutomation ua, int x, int y, int durMs) throws InterruptedException {
        long downTime = SystemClock.uptimeMillis();
        MotionEvent down = MotionEvent.obtain(
                downTime, downTime, MotionEvent.ACTION_DOWN, (float) x, (float) y, 0);
        down.setSource(SOURCE_TOUCHSCREEN);
        boolean ok1 = ua.injectInputEvent(down, true);
        down.recycle();

        if (durMs > 0) {
            Thread.sleep(durMs);
        }

        long upTime = SystemClock.uptimeMillis();
        MotionEvent up = MotionEvent.obtain(
                downTime, upTime, MotionEvent.ACTION_UP, (float) x, (float) y, 0);
        up.setSource(SOURCE_TOUCHSCREEN);
        boolean ok2 = ua.injectInputEvent(up, true);
        up.recycle();

        int ok = (ok1 && ok2) ? 1 : 0;
        if (ok != 0) {
            recordAction();
        }
        return ok;
    }

    /** Inject interpolated touchscreen swipe or drag-and-drop (`holdMs > 0`). */
    private static int doSwipe(
            UiAutomation ua, int x1, int y1, int x2, int y2, int durMs, int steps, int holdMs)
            throws InterruptedException {
        if (steps < 1) {
            steps = 1;
        }
        if (steps > 60) {
            steps = 60;
        }
        int stepSleep = durMs / steps;

        long downTime = SystemClock.uptimeMillis();
        MotionEvent down = MotionEvent.obtain(
                downTime, downTime, MotionEvent.ACTION_DOWN, (float) x1, (float) y1, 0);
        down.setSource(SOURCE_TOUCHSCREEN);
        boolean ok1 = ua.injectInputEvent(down, true);
        down.recycle();

        if (holdMs > 0) {
            Thread.sleep(holdMs);
        }

        for (int i = 1; i <= steps; i++) {
            if (stepSleep > 0) {
                Thread.sleep(stepSleep);
            }
            int cx = x1 + ((x2 - x1) * i) / steps;
            int cy = y1 + ((y2 - y1) * i) / steps;
            MotionEvent move = MotionEvent.obtain(
                    downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE,
                    (float) cx, (float) cy, 0);
            move.setSource(SOURCE_TOUCHSCREEN);
            ua.injectInputEvent(move, true);
            move.recycle();
        }

        MotionEvent up = MotionEvent.obtain(
                downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP,
                (float) x2, (float) y2, 0);
        up.setSource(SOURCE_TOUCHSCREEN);
        boolean ok2 = ua.injectInputEvent(up, true);
        up.recycle();

        int ok = (ok1 && ok2) ? 1 : 0;
        if (ok != 0) {
            recordAction();
        }
        return ok;
    }

    /** Inject hardware/navigation `KeyEvent` (optional `longPressMs > 0`). */
    private static int doKey(UiAutomation ua, int code, int meta, int longPressMs)
            throws InterruptedException {
        long downTime = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(downTime, downTime, KeyEvent.ACTION_DOWN, code, 0, meta);
        down.setSource(SOURCE_KEYBOARD);
        boolean ok1 = ua.injectInputEvent(down, true);

        if (longPressMs > 0) {
            Thread.sleep(longPressMs);
        }

        long upTime = SystemClock.uptimeMillis();
        KeyEvent up = new KeyEvent(downTime, upTime, KeyEvent.ACTION_UP, code, 0, meta);
        up.setSource(SOURCE_KEYBOARD);
        boolean ok2 = ua.injectInputEvent(up, true);

        int ok = (ok1 && ok2) ? 1 : 0;
        if (ok != 0) {
            recordAction();
        }
        return ok;
    }

    /**
     * Capture screenshot via `UiAutomation.takeScreenshot()`, proportionally
     * scale on-phone via Skia if `maxW > 0 && origW > maxW`, compress to JPEG,
     * and emit `TSPI_SHOT_<nonce>` + base64 + `TSPI_END_<nonce>`.
     */
    private static int doShot(UiAutomation ua, int maxW, int quality, String nonce) {
        Bitmap bmp = ua.takeScreenshot();
        if (bmp == null) {
            return 0;
        }
        int origW = bmp.getWidth();
        int origH = bmp.getHeight();
        int outW = origW;
        int outH = origH;
        if (maxW > 0 && origW > maxW) {
            outW = maxW;
            outH = (origH * maxW) / origW;
            if (outH <= 0) {
                outH = 1;
            }
            Bitmap scaled = Bitmap.createScaledBitmap(bmp, outW, outH, true);
            if (scaled != bmp) {
                bmp.recycle();
                bmp = scaled;
            }
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32768);
        boolean compressed = bmp.compress(Bitmap.CompressFormat.JPEG, quality, baos);
        bmp.recycle();
        if (!compressed) {
            return 0;
        }
        byte[] bytes = baos.toByteArray();
        String b64 = Base64.encodeToString(bytes, Base64.NO_WRAP);
        System.out.println("TSPI_SHOT_" + nonce + " " + origW + " " + origH
                + " " + outW + " " + outH + " " + bytes.length);
        System.out.println(b64);
        System.out.println("TSPI_END_" + nonce);
        System.out.flush();
        return 1;
    }

    /**
     * Decode UTF-8 base64 text, locate `FOCUS_INPUT` node, run `ACTION_SET_TEXT`,
     * refresh + read back live node text, and emit `TSPI_TEXT_<nonce> <ok> <rbB64>`.
     */
    private static int doSetText(UiAutomation ua, String b64Text, String nonce) throws Exception {
        String text = new String(Base64.decode(b64Text, Base64.DEFAULT), "UTF-8");
        AccessibilityNodeInfo root = ua.getRootInActiveWindow();
        if (root == null) {
            return 0;
        }
        AccessibilityNodeInfo focus = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
        if (focus != root) {
            root.recycle();
        }
        if (focus == null) {
            return 0;
        }
        Bundle args = new Bundle();
        args.putCharSequence("ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE", text);
        boolean ok = focus.performAction(ACTION_SET_TEXT, args);
        focus.refresh();
        CharSequence rbCs = focus.getText();
        focus.recycle();

        String rb = (rbCs == null) ? "" : String.valueOf(rbCs);
        String rbB64 = Base64.encodeToString(rb.getBytes("UTF-8"), Base64.NO_WRAP);
        System.out.println("TSPI_TEXT_" + nonce + " " + (ok ? 1 : 0) + " " + rbB64);
        System.out.flush();
        if (ok) {
            recordAction();
        }
        return 1;
    }

    /** Drain recent (<= 5000 ms) Toast/Snackbar entries and emit quiet age + seq. */
    private static void drainEvents(String nonce) {
        synchronized (sLock) {
            long now = SystemClock.uptimeMillis();
            long quietAge = (sLastStructMs > 0L) ? (now - sLastStructMs) : 99999L;
            System.out.println("TSPI_EVTS_" + nonce + " " + quietAge + " " + sEventSeq);
            for (int i = 0; i < 8; i++) {
                String msg = sToastMsgs[i];
                if (msg == null) {
                    continue;
                }
                sToastMsgs[i] = null;
                long ts = sToastTimes[i];
                sToastTimes[i] = 0L;
                long age = now - ts;
                if (age > 5000L || age < 0L) {
                    continue;
                }
                System.out.println(age + "\t" + msg);
            }
            System.out.println("TSPI_END_" + nonce);
            System.out.flush();
        }
    }

    /** Return `1` if no structural change occurred within the last `quietMs` ms. */
    private static int isQuietSince(int quietMs) {
        synchronized (sLock) {
            if (sLastStructMs <= 0L) {
                return 1;
            }
            long since = SystemClock.uptimeMillis() - sLastStructMs;
            return (since >= (long) quietMs) ? 1 : 0;
        }
    }

    /** Poll `isQuietSince` every 20 ms up to `timeoutMs` and emit `TSPI_OK_<nonce> <0|1>`. */
    private static void doWaitQuiet(int quietMs, int timeoutMs, String nonce)
            throws InterruptedException {
        long start = SystemClock.uptimeMillis();
        int quiet;
        while (true) {
            if (isQuietSince(quietMs) != 0) {
                quiet = 1;
                break;
            }
            if (SystemClock.uptimeMillis() - start >= (long) timeoutMs) {
                quiet = 0;
                break;
            }
            Thread.sleep(20L);
        }
        System.out.println("TSPI_OK_" + nonce + " " + quiet);
        System.out.flush();
    }

    /**
     * Entry point supporting both one-shot dump and `--daemon <nonce>` burst mode.
     * Exit codes: `0` clean exit, `1` fatal/request error, `2` one-shot null root.
     */
    public static void main(String[] args) {
        boolean compressed = true;
        boolean allWindows = false;
        boolean daemonMode = false;
        String outPath = "/dev/tty";
        String nonce = "";

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--uncompressed".equals(arg)) {
                compressed = false;
            } else if ("--compressed".equals(arg)) {
                compressed = true;
            } else if ("--windows".equals(arg)) {
                allWindows = true;
            } else if ("--daemon".equals(arg)) {
                daemonMode = true;
                if (i + 1 < args.length) {
                    i += 1;
                    nonce = args[i];
                }
            } else if (!arg.startsWith("-")) {
                outPath = arg;
            }
        }
        File outFile = new File(outPath);

        try {
            UiAutomation ua = connectAutomation();
            if (!daemonMode) {
                if (dumpOnce(ua, compressed, allWindows, outFile) != 0) {
                    exitClean(0);
                }
                exitNull();
                return;
            }

            BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
            System.out.println("TSPI_READY_" + nonce + " " + Process.myPid() + " v2");
            System.out.flush();

            while (true) {
                String line = br.readLine();
                if (line == null) {
                    exitClean(0);
                    return;
                }
                line = line.trim();
                if (line.length() == 0) {
                    continue;
                }
                String[] parts = line.split(" ");
                String cmd = parts[0];
                if ("QUIT".equals(cmd)) {
                    exitClean(0);
                    return;
                }

                // Request-level try boundary (`[try_req_s .. try_req_e)` in bytecode):
                // any request exception prints stack trace to stderr, emits
                // `\nTSPI_ERR_<nonce>` on stdout, disconnects, and exits 1.
                try {
                    if ("DUMP_C".equals(cmd) || "DUMP_U".equals(cmd)
                            || "DUMP_W_C".equals(cmd) || "DUMP_W_U".equals(cmd)) {
                        compressed = "DUMP_C".equals(cmd) || "DUMP_W_C".equals(cmd);
                        allWindows = "DUMP_W_C".equals(cmd) || "DUMP_W_U".equals(cmd);
                        if (dumpOnce(ua, compressed, allWindows, outFile) == 0) {
                            emitNull(nonce);
                        } else {
                            System.out.println("");
                            System.out.println("TSPI_END_" + nonce);
                            System.out.flush();
                        }
                    } else if ("TAP".equals(cmd)) {
                        int ok = doTap(
                                ua,
                                Integer.parseInt(parts[1]),
                                Integer.parseInt(parts[2]),
                                Integer.parseInt(parts[3]));
                        emitOkInt(nonce, ok);
                    } else if ("SWIPE".equals(cmd)) {
                        int ok = doSwipe(
                                ua,
                                Integer.parseInt(parts[1]),
                                Integer.parseInt(parts[2]),
                                Integer.parseInt(parts[3]),
                                Integer.parseInt(parts[4]),
                                Integer.parseInt(parts[5]),
                                Integer.parseInt(parts[6]),
                                Integer.parseInt(parts[7]));
                        emitOkInt(nonce, ok);
                    } else if ("KEY".equals(cmd)) {
                        int ok = doKey(
                                ua,
                                Integer.parseInt(parts[1]),
                                Integer.parseInt(parts[2]),
                                Integer.parseInt(parts[3]));
                        emitOkInt(nonce, ok);
                    } else if ("SHOT".equals(cmd)) {
                        if (doShot(ua, Integer.parseInt(parts[1]), Integer.parseInt(parts[2]), nonce) == 0) {
                            emitNull(nonce);
                        }
                    } else if ("SET_TEXT".equals(cmd)) {
                        if (doSetText(ua, parts[1], nonce) == 0) {
                            emitNull(nonce);
                        }
                    } else if ("EVENTS".equals(cmd)) {
                        drainEvents(nonce);
                    } else if ("WAIT_QUIET".equals(cmd)) {
                        doWaitQuiet(Integer.parseInt(parts[1]), Integer.parseInt(parts[2]), nonce);
                    } else {
                        emitNull(nonce);
                    }
                } catch (Throwable reqErr) {
                    reqErr.printStackTrace(System.err);
                    System.err.flush();
                    System.out.println("");
                    System.out.println("TSPI_ERR_" + nonce);
                    System.out.flush();
                    exitClean(1);
                    return;
                }
            }
        } catch (Throwable outerErr) {
            outerErr.printStackTrace(System.err);
            System.err.flush();
            exitClean(1);
        }
    }

    // Helpers below correspond to inline jump labels (`emit_ok_int`, `emit_null`,
    // `exit_ok`, `exit_err`, `exit_null`) in the flat DEX `main` method.
    private static void emitOkInt(String nonce, int ok) {
        System.out.println("TSPI_OK_" + nonce + " " + ok);
        System.out.flush();
    }

    private static void emitNull(String nonce) {
        System.out.println("TSPI_NULL_" + nonce);
        System.out.flush();
    }

    private static void exitClean(int code) {
        disconnectAutomation();
        System.out.flush();
        System.err.flush();
        System.exit(code);
    }

    private static void exitNull() {
        disconnectAutomation();
        System.out.flush();
        System.exit(2);
    }
}
