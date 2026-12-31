# Development Status, Honest Findings & Engineering Roadmap

This document candidly records the current verified state of `tspi_phone`, historical real-world findings uncovered on physical Android 16 hardware, and the Stage-1 convergence plan before shifting to Stage-2 (`liveFullDuplexRK3576drivePhone`) demand-driven adoption.

---

## 0. Current Verified Snapshot (`v0.3.0` — Stage-1 Final Sealed Release)

- **Repository Baseline**: PR #1 through PR #13 (`v0.3.0`, `pyproject.toml` & `PACKAGE_VERSION == "0.3.0"`), zero required third-party dependencies (`dependencies = []`), local unit suite **`123 passed, 6 skipped`**, and synced to TaishanPi 3M (RK3576, Debian 12 arm64, non-root `lckfb`) + `realme RMX5090` (Android 16 / SDK 36, ColorOS V16.1.0, unlocked hardware E2E **`6/6 PASS`**, `doctor` `ok=true, hygiene.clean=true`).
- **Key Verified Real-Hardware Metrics (`v0.3.0` on `RMX5090`, non-root `lckfb`)**:
  - `TspiCtrl v2` pure-Python DEX (`10,940 B`, `SHA-256: 575a9842237099eb822d57b00e849caf48bf7881899ab82b68b40a4f2e4e2ceb`, `dexdump -c` `rc=0`, readable reference in [TspiCtrl.java](TspiCtrl.java)): warm Skia JPEG `SHOT 540px` **`84.5 ms` (`43.1 KiB`)**, native `1264×2780` q=92 **`98.8 ms`**, zero-clipboard Chinese+Emoji `SET_TEXT` raw **`7.7–33.4 ms`** / post-PR #11 guarded E2E **`229.4–292.1 ms`** (20/20 exact match, 0 clipboard drift), warm `TAP`/`KEY` **`16–32 ms`**, cold `key("home")` **`227 ms`** (`daemon_active=False`), `WAIT_QUIET(180,600)` **`187.8 ms`**, `scroll_find('关于本机')` **`4.77–4.90 s`** (`drift_px=0`).
  - **Complex Multi-App & Tier-3 Acceptance**: 11/11 multi-window Z-order scenarios across Settings / Global Search / Bilibili / Amap / Taobao (`0` false-positive pruning), 30-step single-session soak (`30.99 s`, `0` errors, stable PID, `0` `oat`/DEX leaks), idle TTL auto-cleanup (`procs=0, dex=0`, re-wake `459.1 ms`), and Tier-3 `Gemini 4 Helium` MCP benchmark **`4/4 (100%)`** at `--effort low` (`exit=0, clean=True`, avg `34.79 s`, `2.75` MCP calls, `0` screenshots, `0` swipes) & **`3/3 (100%)`** at `--effort medium`.
  - **Security & Runtime Safety**: anti-`emulator-5554` isolation, Two-Tier Action-Scoped `ActionGuard` + cross-window Pre-Prune Security Scan, TOCTOU pre-action window-fingerprint lock (H4 `allow_callback=False`), fail-closed unfocused-input guard (`ElementNotFoundError(stage="no_focused_input")` filtering `FrameLayout`/`WebView`/backdrops), `ui_epoch` fencing, lock-free async MCP barge-in, and zero residue on board/phone.
- **Architectural Convergence, Scope Freeze & Engineering Cleanup (PR #9 – PR #13 Completed)**:
  - **Repository boundary locked (PR #9)**: `src/tspi_phone/` is sealed as the Stage-1 smartphone control engine; Phase 3 (Agent runtime / Live Voice) belongs to `liveFullDuplexRK3576drivePhone`, and Phase 4 (NPU/vision sidecar) belongs to separate plugin repos.
  - **Hand-assembled Dalvik bytecode frozen**: `_tspi_ctrl_builder.py` / `_tspi_ctrl_ops.py` / `_tspi_ctrl_protocol.py` / `_dex_asm.py` accept bug/security fixes only (no new hand-assembled commands; future protocol expansion migrates to `docs/TspiCtrl.java` + `javac`/`d8`).
  - **PR #10 (`v0.2.0`)**: Removed half-wired `daemon.py` / `tspi-phone daemon` and aligned version metadata.
  - **PR #11 (`main @ bfa2836`)**: Closed all 5 defects exposed by complex real-device acceptance + 7 dual-reviewer findings (`open_global_search` `-f 0x10008000`, fail-closed unfocused `input_text` + container filtering, single-`===WM===` TOCTOU ordering, `_scroll_ops` deduplicated settle sleep + `WAIT_QUIET` `min_quiet_sec`, idle TTL DEX/`oat` cleanup, word-boundary `screenrecord` audit).
  - **PR #12 (`main @ 89720f3`)**: Zero-behavior-change modularization slimming `controller.py` (`2874 → 1463` lines via `_controller_observe.py` / `_controller_input.py` / `_controller_system.py`), decomposing `run_plan_impl` (`589 → 137` lines), and unifying shared test fakes in `tests/_test_fakes.py` (`-420` duplicate lines).
  - **PR #13 (`v0.3.0`)**: Zero-behavior-change modularization of `_tspi_ctrl_builder.py` (`1645` lines → `_tspi_ctrl_builder.py` + `_tspi_ctrl_ops.py` + `_tspi_ctrl_protocol.py`) with bit-for-bit identical `10,940 B` DEX, readable Java equivalent & `javac`/`d8` build evaluation in [TspiCtrl.java](TspiCtrl.java), and final Stage-1 release seal.

---

## 1. [Historical] Early Verified Baseline (`main @ ecd4516`, PR #1–#2)

Tested on **LCSC TaishanPi 3M (RK3576, Debian 12 arm64, non-root `lckfb`)** + USB-attached **realme GT7 Pro Racing Edition (`RMX5090`, SM8750, Android 16 / SDK 36, ColorOS V16.1.0, `1264x2780`)**:

- **Anti-`emulator-5554` isolation & non-root hygiene**: Hard-blocked `emulator-*` / `localhost:5555` (`ADB_LOCAL_TRANSPORT_MAX_PORT=0`), `lckfb` + `plugdev` udev rules working without `sudo`, per-device cross-process `flock`, zero leftover temp files on board or phone.
- **Fast low-context screenshot (`fastcap`)**: On-device static arm64 C box-filter downsampler compiled on demand via RK3576 `gcc -O3 -static` -> **301–416 ms warm** (`<= 96 KiB` 540px JPEG, 6.4–10× faster than `screencap -p`).
- **Complete orthogonal primitives & zero-APK Chinese input**: `tap`, `double_tap`, `long_press`, `swipe`, `drag_and_drop`, normalized `[0, 1]` coordinates, `key`, `key_combo`, Android 14–16 `IClipboard` UTF-8/Emoji bidirectional read/write + `KEYCODE_PASTE` (`295 ms` live paste with original Chinese clipboard restoration), system intents (`open_setting`, `open_url`, `open_global_search`, `statusbar`, `sysinfo`), interruptible `wait_for`.
- **Hardened `ActionGuard`**: Mandatory human confirmation with single-use 60s action-bound `confirm_token` on payment/banking/wallet packages, `FLAG_SECURE` windows, password/payment UI text, non-allowlisted system settings, and strict NFKC/IDNA-validated HTTP(S) URLs (26 adversarial bypass vectors verified blocked).
- **11-tool low-context MCP & Stage-2 interfaces**: `tspi_phone` registered in board `agy 1.6.5`, decoupled `TaskController`/`CancellationToken` and `FastPathRouter` (L0) ready.

---

## 2. [Historical] Honest Diagnosis of Real-World Gaps Discovered in PR #2

During unlocked real-device E2E testing and the 20-trial Gemini 4 Helium MCP benchmark (`docs/BENCHMARK_HELIUM.md`), we observed a revealing anomaly: `--effort low` scored `5/5 (100%)` while `--effort medium/high/xhigh` scored `4/5 (80%)` on `T3_global_search_chinese`. Investigating the actual transcripts and Android 16 framework bytecode exposed **three concrete engineering gaps** rather than a mere test fluke:

### Gap A — Animated / Live-Updating Screens Break Stock `uiautomator dump` (Engine Gap)
- **Verified Root Cause (`dexdump` of `/system/framework/uiautomator.jar` on `RMX5090`)**:
  AOSP `DumpCommand.run()` hardcodes:
  ```java
  uiAutomation.waitForIdle(1000, 10000);
  ```
  It refuses to dump until the entire UI thread produces **zero frames for 1.0 continuous second** within a 10s timeout.
  - On static screens, this forces an unnecessary `>= 1.0 s` stall (`2.2–3.4 s` total dump latency).
  - On real-world dynamic apps — **Douyin, Bilibili, Taobao, Gaode/Baidu Maps, and ColorOS Global Search** (blinking cursor + live web suggestions) — the screen never sits idle for 1.0 s, causing a **10-second hang followed by `ERROR: could not get idle state.`**.
- **Verified Secondary Root Cause (`dumpsys activity top` is Text-Blind)**:
  When `ui_mode="auto"` degraded to `mode="fast"` (`dumpsys activity top`), real hardware inspection confirmed AOSP `View.toString()` prints class, bounds, and resource ID (`AppCompatTextView{... app:id/text_view}`) **without `TextView`/`EditText` text**.
  Moreover, `UiSnapshot` did not expose explicit degradation metadata (`degraded_from`, `degraded_reason`, `text_omitted`), so higher-effort agents saw nodes without `text`, misread active input boxes as empty or stale, and spent extra turns/screenshots recovering.

### Gap B — Benchmark Verifier Perverse Incentive & Low Task Ceiling (Evaluation Gap)
- **Perverse Incentive**: In PR #2's `T3`, `low` finished immediately after `phone_input` before ColorOS live search animations escalated, so the harness's post-run `uiautomator dump` happened to catch an idle window (`PASS`). Meanwhile, `medium`/`high`/`xhigh` prudently performed a trailing `phone_observe` verification (5–8 s later), causing the harness's post-run `uiautomator` check to hit `could not get idle state.`, degrade to text-blind `dumpsys`, and score `FAIL`. **The verifier rewarded skipping verification and penalized cautious self-checking.**
- **Low Task Ceiling**: The 5 core tasks are 1–3 step linear primitives that all four effort levels solve functionally (`5/5`), offering limited differentiation between `low`, `medium`, `high`, and `xhigh` on genuine multi-step planning and error recovery.

### Gap C — Cold-CLI Latency Distortion vs Stage-2 Runtime (Deployment Gap)
- PR #2 measured cold `agy --no-server` invocations (`17–28 s`), where **>90% of wall time** was CLI startup and lazy `read_file` loading of MCP tool schemas, while on-board `tspi_phone` execution took `< 1.0 s`. Stage-2 slow-brain architecture needs **warm-session latency data** (`agy server` / persistent session) alongside cold-start baselines.

---

## 3. [Historical] Resolution Plan Executed in PR #3–#5

1. **PR #3 (Completed) — Dynamic-Screen Zero-Idle UI Engine (`fastui`) + Explicit Degradation + Upgraded Benchmark**:
   - **Zero-APK, Zero-Idle `fastui` (`src/tspi_phone/fastui_dex.py`)**: Pure-Python stdlib DEX 035 generator (~2.1 KiB, zero `javac`/`d8`/SDK dependency, zero prebuilt blobs in git, zero APK installed on phone). Pushed transiently with `chmod 444` (Android 14–16 read-only DEX rule) and deleted unconditionally on `close()`/`atexit`/idle timeout. Invokes `UiAutomationShellWrapper` + `AccessibilityNodeInfoDumper` directly via `app_process /system/bin TspiFastUi` **without `waitForIdle(1000, 10000)`**, streaming XML directly to `/proc/self/fd/1` (zero `/sdcard/window_dump.xml`).
   - **3-Tier Perception Cascade & Explicit Degradation Metadata (`src/tspi_phone/ui_tree.py`, `controller.py`)**:
     1. `fastui` (zero-idle full accessibility XML, ~1.8× faster cold / 2.06× faster warm on static screens, immune to animation idle timeouts);
     2. Stock `uiautomator dump --compressed /dev/tty` (automatic fallback if `fastui` unavailable);
     3. `dumpsys activity top` (`mode="fast"`) with explicit `source`, `degraded_from`, `degraded_reason`, and `text_omitted: true` fields in `phone_observe` output so Agents never confuse text-omitted fallback with empty UI.
   - **Updated Zero-Residue Audit**: Extend both `tspi-phone doctor` and `scripts/benchmark_helium.py` to audit `tspi_fastui_*.dex` and `TspiFastUi` processes (fail-closed).
   - **Upgraded Benchmark Suite (`scripts/benchmark_helium.py`)**:
     - Eliminate timing-sensitive idle-wait bias on `T3` via `fastui`;
     - Add Tier-2 dynamic/multi-step tasks (`T6_dynamic_search_edit_recover`, `T7_multi_step_settings_nav`) to differentiate effort levels on real multi-step recovery and UI navigation;
     - Add `--warm-server` option to measure persistent-server vs cold `--no-server` latency honestly.
2. **Subsequent Polishing (Post-PR #3, Prior to Stage 2)**:
   - Stress-test `fastui` + `fastcap` across real animated third-party apps (Douyin / Bilibili / Taobao / Maps) and validate `ui.sparse` visual handoff on real Canvas/WebView/Flutter views.
   - Lock down Stage-2 L0 + persistent in-process Gemini 4 Helium slow-brain + full-duplex Live Voice orchestration architecture once Stage-1 perception is proven rock-solid under unlocked animation load.

---

## 4. Measured Hardware Profiling & Hardening Completed on `feat/fastui-dynamic-ui-resilience` (Locked Phone)

Because `RMX5090` has PIN/biometric lock enabled and was tested remotely, all hardware benchmarks below were executed on the **locked** physical phone (non-root `lckfb` on TaishanPi RK3576, zero lockscreen bypass):

### 4.1 `fastui` Warm-Session Reliability & Speedup (Android 16 / SDK 36)
- **Kernel/ADB transport discovery**: Android `adbd` `shell,v2` binds `fd 1` to an `AF_UNIX` socketpair, causing `open("/proc/self/fd/1", O_WRONLY)` inside `AccessibilityNodeInfoDumper.dumpWindowToFile()` to fail silently with `ENXIO`. Piping `(app_process ... /proc/self/fd/1) | cat` converts `fd 1` into a real Linux pipe while keeping `shell,v2` `stderr` cleanly isolated from XML `stdout`.
- **10 consecutive dumps in one `PhoneController` session vs 3 stock `uiautomator` dumps (static lockscreen)**:
  - `fastui` call #1 (cold push + `chmod 444` + dump): **`1288.4 ms`** (`6` nodes)
  - `fastui` calls #2–#10 (warm DEX reuse): **min `1107.6 ms`, avg `1146.3 ms`, p95 `1216.1 ms`** (`10/10` succeeded, zero `UiAutomation` leak, consistent `6` nodes)
  - Stock `uiautomator dump --compressed /dev/tty` (3x): **min `2128.5 ms`, avg `2357.6 ms`, max `2797.7 ms`**
  - **Result**: Warm `fastui` is **2.06× faster** even on a static screen (saving `~1.21 s` per dump) and removes `waitForIdle(1000, 10000)` completely; unconditional cleanup verified `bins=0, dex=0, xml=0, engine_procs=0`.

### 4.2 Stage-2 Barge-In Preemption Latency & Event Integrity
- Hardened `TaskController` to guarantee **strictly one terminal event** per task with its real `name` (eliminating duplicate empty-name `cancelled` events on preemption/interrupt), hardened `FastcapSession` & `FastUiSession` to propagate `TaskCancelledError` and recover once if a transient device file vanishes mid-session, expanded `FastPathRouter` to route natural Chinese/English sub-settings (`打开蓝牙设置`, `open wifi`) directly to `open_setting` while preserving `ActionGuard` blocks on sensitive settings (`打开安全设置`), and added `ui.sparse` visual-handoff hints for Canvas/video/Flutter/WebView screens.
- **Live barge-in preemption via `FastPathRouter.execute("停！")` on RK3576 + `RMX5090`**:
  - `wait_for` abort latency: **`1.77 ms`** (`1` terminal event: `('cancelled', 'wait_for_barge_in')`)
  - `fastui` abort latency: **`1.96 ms`** (`1` terminal event: `('cancelled', 'fastui_barge_in')`)
  - `fastcap` abort latency: **`1.72 ms`** (`1` terminal event: `('cancelled', 'fastcap_barge_in')`)
  - Post-abort hygiene: `bins=0, dex=0, xml=0, engine_procs=0`.

### 4.3 Honest Cold-CLI Phase Breakdown & `agy server` Finding (Gap C)
- On RK3576, `agy server start` currently exits with `Error: shared CLI server requires saved CLI credentials: not signed in; run agy login to sign in first` (whereas `agy --no-server` runs under existing board auth).
- Instrumenting `agy --no-server --output-format stream-json` line-by-line on `T1_sysinfo_fast` (`Gemini Helium (XHigh)`, `--effort low`, total wall **`18.61 s`**, `PASS`):

| Phase | Elapsed | Share | Cause |
| :--- | ---: | ---: | :--- |
| 1. CLI boot + MCP server handshake (`0.00 -> 1.44 s`) | `1.44 s` | 7.7% | Cold `agy --no-server` startup |
| 2. LLM Turn 1 — lazy schema discovery (`1.44 -> 6.19 s`) | `4.75 s` | 25.5% | Extra LLM round-trip solely to `read_file` `instructions.md` + `phone_status.json` (`0.07 s` I/O) |
| 3. LLM Turn 2 — tool call decision (`6.22 -> 9.78 s`) | `3.56 s` | 19.1% | Gemini 4 Helium (`low`) chooses `phone_status(include_sysinfo=true)` |
| 4. **`tspi_phone` real hardware execution (`9.80 -> 10.39 s`)** | **`0.61 s`** | **3.3%** | Actual ADB `state` + `sysinfo` read on `RMX5090` |
| 5. LLM Turn 3 — final answer (`10.39 -> 13.49 s`) | `3.10 s` | 16.7% | Gemini 4 Helium formats concise answer |
| 6. Post-`RESULT` CLI teardown (`13.52 -> 18.61 s`) | `5.09 s` | 27.4% | `agy --no-server` process cleanup before exit |

- **Architectural Takeaway for Stage 2**: **`60.6%` (`11.28 s`)** of `T1` wall time is cold-CLI scaffolding (`1.44 s` boot + `4.75 s` lazy MCP schema discovery + `5.09 s` teardown), while **`tspi_phone` hardware execution is only `0.61 s` (`3.3%`)**. Stage 2 should run a **persistent in-process controller** calling Gemini / Live API directly with preloaded tool schemas (reducing `T1` to `~7.3 s` for slow-brain LLM turns and `~0.6 s` for L0 fastpath) rather than spawning `agy` per utterance.

---

## 4.4 Unlocked Real-Device Verification Completed on `feat/fastui-dynamic-ui-resilience`

Once `RMX5090` was unlocked, all unlocked real-device gates passed cleanly as non-root `lckfb`:

1. **Dynamic ColorOS Global Search (`SearchHomeActivity`) Stress Test (after 5.5 s live cursor/suggestion animation)**:
   - `fastui` **5/5 PASS**: `mode="full"`, `source="fastui"`, `text_omitted=False`, exact Chinese query `"泰山派动效压测"` visible on all 5 runs (`42 -> 51` nodes), **`min 1117.1 ms`, `avg 1183.0 ms` (`1117–1194 ms` warm)** vs stock `uiautomator` **`2117.3 ms`** on the same screen.
   - Main Settings (`OplusSettingsHomepageActivity`): `fastui` **`1078.5 ms`** (`20` nodes, full Chinese labels).
   - **Continuous active-touch motion stress test** (continuous scroll gesture during dump): even when Android returns a transient null root mid-touch, `fastui` failed fast and degraded cleanly in **`1460.6 ms`** with explicit degradation metadata vs stock `uiautomator` hanging **`11,161.7 ms`** (`uiautomator_idle_timeout`) — **7.6× faster failure recovery**.
2. **Complete Unlocked Hardware E2E (`tests/test_hardware_e2e.py`)**:
   - `TSPI_PHONE_E2E=1 TSPI_PHONE_E2E_REQUIRE_UNLOCKED=1`: **6/6 PASS, 0 skipped, 0 failed**, `bins=0, dex=0, xml=0, engine_procs=0`.
3. **Round 2 Gemini 4 Helium MCP Benchmark (`T3` Regression + Tier-2 `T6`/`T7`, 12 Trials)**:
   - **12/12 (100.0%) strict pass rate** across all 4 efforts (`low` `40.14 s` avg / `352 tok` / `0` screenshots; `medium` `43.03 s` / `771 tok`; `high` `53.40 s` / `1249 tok`; `xhigh` `45.50 s` / `1115 tok`; `0` launcher swipes; `fastcap_bins=0, fastui_dex=0, window_dump_xml=0, engine_procs=0`).
   - Completely eliminated the PR #2 `T3` `80%` verifier paradox (`medium`/`high`/`xhigh` all passed `T3` with 4 MCP calls including post-action `phone_observe`), and verified 8/8 on multi-step dynamic edit-replace (`T6`) and `#ref` Settings subpage navigation (`T7`). Full tables in [BENCHMARK_HELIUM.md](BENCHMARK_HELIUM.md).

---

## 5. PR #4 Base Optimization & Real Third-Party App Stress Test (`feat/base-optimization-fast-observe-som`)

Following an independent codebase elegance & architecture audit, PR #4 delivers surgical performance, compression, spoken-L0, visual-grounding, and bug-fix hardening while keeping core complexity minimal:

1. **Parallel `observe()` (`state` + `fastui` + `fastcap` on concurrent ADB sockets)**:
   - Warm `observe()` on unlocked `RMX5090` dropped from `~1885 ms` (serial) to **`1180–1244 ms`** (`min 1160.2 ms`, saving **~640 ms** per call) with unlocked workers (no `RLock` deadlock), linked child `CancellationToken` aborting sibling sockets immediately on barge-in/fast error, and a clean-EOF cancellation race fix in `transport.py`.
2. **UI Tree Semantic Folding + Omitting Redundant `center` JSON Field**:
   - Recursive parent-child folding merges lossless non-interactive descendant labels (`<= 4` labels, `<= 96` chars) into unlabeled clickable containers (excluding scrollables, editables, passwords, and `>= 60%` viewport backdrops; preserving inline interactive/password children and `ActionGuard` keywords), while omitting redundant `"center"` from JSON (keeping `UiElement.center` intact in Python).
   - Launcher `observe()` compressed to `raw=87 -> kept=35` in **`3,316 chars`** (down from `5,219 chars`, **~36.5% reduction**).
3. **Spoken Chinese & Short-Video `FastPathRouter` + Anti-Greedy Fix**:
   - Fixed `_OPEN_CMD_RE` greedy trap (only matching registered aliases or valid `pkg` / `pkg/.Activity`), added strictly anchored polite filler stripping (preserving `"把"`), added short-video/volume/navigation/stop phrases (`下一个视频`, `刷下一个`, `双击点赞`, `音量调大一点`, `声音大点`, `帮我打开微信`, `返回桌面`, `停一下`), and unified `is_interrupt_command()` for lock-free MCP barge-in.
4. **Optional Set-of-Mark (`annotate_som=True`) & Real High-Dynamic Third-Party App Stress Test**:
   - Single-pass Pillow `#ref` box/badge overlay drawn in-memory before JPEG save & `encode_inline_jpeg()` (`<= 96 KiB`), plus landscape orientation fix in `fastcap`.
   - Live read-only stress tests on unlocked `RMX5090` (non-root `lckfb`):
     - **Douyin (`com.ss.android.ugc.aweme`, live video feed)**: **`1110 ms`**, `ui=fastui/full`, `nodes=32->25`, `2,340 chars`, `som=True`, `inline=37.5 KiB`, zero idle timeout;
     - **Bilibili (`tv.danmaku.bili`)**: **`1123 ms`**, `ui=fastui/full`, `nodes=5->4`, `485 chars`, `som=True`, `inline=52.6 KiB`;
     - **Taobao (`com.taobao.taobao` modal overlay)**: **`1117 ms`**, `ui=fastui/full`, `nodes=9->5`, `615 chars`, `som=True`, `inline=65.8 KiB`.
   - Local unit tests: **51 passed, 6 skipped**; unlocked hardware E2E: **6/6 PASS**; `doctor`: `ok=true, hygiene.clean=true`.
5. **Deferred for Dedicated PR #5 (Now Implemented Below)**:
   - Persistent `TspiFastUi --daemon` loop (`1236 ms -> ~83–127 ms`) was split into PR #5 so its Android global `UiAutomation` exclusivity, bidirectional `shell,v2` stdin framing, and short worker idle TTL (`8.0 s`) could be evaluated and soak-tested independently.

---

## 6. PR #5 Short-Lived Burst-Daemon `TspiFastUi --daemon` (`feat/fastui-daemon-burst-loop`)

PR #5 upgrades `TspiFastUi` and `AdbTransport` with a zero-APK, short-lived burst daemon architecture while preserving full one-shot fallback and zero-residue guarantees:

1. **Bidirectional `ShellV2Stream` (`src/tspi_phone/transport.py`)**:
   - Adds persistent `shell,v2,raw:` streaming (`ID_STDIN=0`, `ID_STDOUT=1`, `ID_STDERR=2`, `ID_EXIT=3`, `ID_CLOSE_STDIN=4`) with linear `O(N)` line-anchored unspoofable marker scanning, total wall-clock deadlines, 4 MiB frame cap, 32 KiB rolling stderr cap, and clean `CancellationToken` mid-frame EOF handling.
   - `AdbTransport.supports_shell_v2_stream` keeps mocked `shell()` test doubles on the one-shot path without touching live TCP sockets.
2. **Dual-Method Pure-Python DEX 035 (`src/tspi_phone/fastui_dex.py`)**:
   - Splits `TspiFastUi` into `dumpOnce` + `main` with 3 disjoint DEX `try_item` ranges, `--daemon <nonce>` protocol (`TSPI_READY_<nonce> <pid>`, `DUMP_C`/`DUMP_U`/`QUIT`, `TSPI_END_<nonce>`, `TSPI_NULL_<nonce>`, `TSPI_ERR_<nonce>`), and fast `System.exit(0)` right after synchronous `wrapper.disconnect()` + dual-stream `flush()` (eliminating the `~800 ms` Android 16 ART `HandlerThread` teardown stall for both daemon `QUIT` and one-shot runs).
3. **Burst-Idle Lifecycle & Zero-Leak Safety (`FastUiSession`, `UiBudgetConfig`)**:
   - Configurable via `UiBudgetConfig(fastui_daemon=True, fastui_daemon_idle_sec=8.0)` (bounded `0.5..60.0 s`).
   - Generation-guarded idle timer automatically sends `QUIT` and awaits confirmed `ID_EXIT` (`exit_code is not None`) to release Android's exclusive `UiAutomation` handle whenever idle, while abrupt TCP drops (host `SIGKILL` / USB unplug) trigger remote stdin EOF exit automatically, and mid-dump or cold-startup cancellations/timeouts/interrupts tear down cleanly with nonce-scoped NUL-safe `tr '\0' ' '` cmdline verification (`TspiFastUi --daemon <nonce>`) + `kill -TERM`.
4. **Verified Real-Hardware Measurements on RK3576 (non-root `lckfb`) + Unlocked `RMX5090`**:
   - **Daemon cold start + first dump**: **`294.4 ms`**; **warm burst dumps**: **`83.0 ms` min, `89.9–127.0 ms` avg** (10–15× faster than PR #3's `1,236 ms`).
   - **Warm parallel `observe()`**: plain **`341.2 ms` avg (min `309.5 ms`)**, `annotate_som=True` **`370.4 ms` avg (min `339.8 ms`, `<= 96 KiB`)**, UI-only (`include_screenshot=False`) **`187.5 ms` avg (min `173.7 ms`)** — **5.5–10× faster** than pre-PR #4 serial `~1,885 ms`.
   - **Graceful `stop_daemon()`**: **`46.3 ms`** (`phone_procs=0`), **idle TTL auto-disconnect**: `phone_procs=0`, **abrupt TCP drop (no `QUIT`)**: `app_process` exits `< 358 ms`, full shell pipeline `0` procs `< 1.1 s` with transparent auto-recovery on next dump; **20-dump soak**: 20/20 PASS on single PID; **one-shot `fastui_daemon=False`**: **`403.1–468.9 ms`** (2.7–3× faster via `System.exit(0)`).
   - **Unlocked E2E & `doctor`**: `6/6 PASS`, `ok=true, hygiene.clean=true` (`bins=0, dex=0, xml=0, stray_engine_processes=0`).

---

## 7. PR #6 Baseline Security Hardening (`V1–V6`) & High-Leverage Primitives (`feat/pr6-security-act-diff-primitives`)

PR #6 formalizes the 4-phase complex-task architecture roadmap ([ARCHITECTURE_AND_ROADMAP.md](ARCHITECTURE_AND_ROADMAP.md)), closes all 6 verified baseline security/correctness defects (`V1–V6`), and introduces zero-dependency round-trip-compression primitives:

1. **Formal Architecture & 4-Phase Roadmap (`docs/ARCHITECTURE_AND_ROADMAP.md`)**:
   - Unified 5-layer architecture (`L0 FastPath -> L1 Act-and-Diff + Local Loops + Micro-Plan -> L1.5 Skill Compiler -> L2 Agent Core + Stagnation Watchdog -> L3 RK3576 Hybrid Vision/NPU`), grounded in RK3576 3.8 GB RAM and `imx415-cam` hardware realities.
2. **Baseline Security & Reliability Hardening (`V1–V6`)**:
   - `V1`: `_ensure_ui_for_guard()` automatically refreshes stale/invalidated UI caches before mutating actions (`guard_ui_max_age_sec = 3.0s`), closing post-mutation blind-spot bypasses without clobbering `#ref` caches during confirmation retries.
   - `V2`: Pre-prune full-tree keyword/password scan (`raw_has_password`, `raw_critical_modal_hits`, `raw_commit_hits`) + Two-Tier Action-Scoped `ActionGuard` (Tier-A full-screen lock vs Tier-B fail-closed commit gate allowing safe checkout scrolling/editing while blocking commit/generic-confirm/blind-coord/Enter/`submit=True`).
   - `V3`: Added `com.eg.android.AlipayGphone` and Android/OEM permission-controller packages to `SENSITIVE_PACKAGES`.
   - `V4`: `AdbTransport.shell()` fails closed on premature `shell,v2` EOF before `ID_EXIT`; `query_screen_state()` fails closed on truncated/failed responses and checks `mViewVisibility=0x0` alongside `isOnScreen=true` to prevent off-screen `FLAG_SECURE` false positives.
   - `V5`: Viewport-coverage `is_sparse` detection (catching Mini-Program/Canvas chrome-only trees), zone-protected priority budgeting (preserving bottom bars, top action icons, and security buttons under tight `max_nodes`), and `ui_epoch` + `StaleElementError` epoch verification.
   - `V6`: Async multi-lane `run_mcp_stdio()` (lock-free `phone_fastpath('stop')` preempts blocked `phone_wait`/`phone_plan`/`phone_scroll_find` over stdio), `confirm_token`-aware MCP idle timer hold, `fastui` transient cooldown recovery, and task-aware daemon TTL (`18s` active / `3s` post-task).
3. **High-Leverage Zero-Dependency Primitives & Sensors (15 MCP Tools)**:
   - Atomic `Act-and-Diff` (`observe_after="none"|"diff"|"full"` + `compute_ui_diff()`), `phone_plan` (2–5 step controlled speculative micro-plan enforcing 5 safety laws), `phone_scroll_find`, `phone_collect_list`, `phone_observe_roi` (native-resolution ROI crop + local SoM), `SafeDeepLinkRegistry` (`open_deeplink` with `quote(safe="")` + `-p <exact_pkg>`), zero-screenshot IME sensor (`dumpsys input_method`), and Android 16 `cmd app_function list-app-functions` discovery.
4. **Tier-3 Complex Benchmark Suite (`T8–T14`)**:
   - Added 7 complex multi-step/recovery/cross-app/guardrail benchmark tasks in `scripts/benchmark_helium.py` (`--tasks complex`).

---

## 8. PR #7 Real-Device Audit Hardening (`main @ 0c6bf5e`) & PR #8 Phase-2 Unified `TspiCtrl v2`

### 8.1 PR #7 Real-Device Hardening Summary (`0c6bf5e`)
- Closed 12 initial live `RMX5090` audit findings + 11 additional Stage-1/Stage-2 dual-reviewer live-hardware findings: lock-free `SIGTERM` cleanup + nonce-scoped PGID wrapper reaping (`8/8` live trials zero stray at `+0.0s`), 25+ real Android 16 / ColorOS 16 banking/brokerage/FIDO2/credential packages + focused overlay blocking, 2D 8px-quantized 120Hz fling settlement, strict `4096 B` inline JPEG cap, Android 16 `SkRegion` IME height parsing, and `open_setting("settings")` `-f 0x10008000` cross-package reset.

### 8.2 PR #8 Phase-2 Unified `TspiCtrl v2` (`main @ 1c1348a`, Verified on `RMX5090`, Android 16 / SDK 36, non-root `lckfb`)
- **Pure-Python Multi-Class DEX 035 (`_dex_asm.py` + `_tspi_ctrl_builder.py`, `10,940 bytes`, `dexdump -c` `rc=0`, 5 `monitor-enter` / 10 `monitor-exit`, zero JDK/`d8`/APK — frozen post-PR #8)**:
  - `UiAutomation.connect(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)` + `"v2"` capability handshake on `TSPI_READY_<nonce> <pid> v2`, with fail-closed `tspi_ctrl_ambiguous_mutation` handling and UI cache invalidation on post-write transport failures.
  - **Multi-window `getWindowsOnAllDisplays()` (`DUMP_W_C` `64.0 ms`)** + Z-order occlusion filtering in `ui_tree.py` (Global Search live verified `[('input_method', layer=1), ('application', layer=0)]`, inactive thin status bar & ColorOS `<UNKNOWN:-1>` handle cleanly excluded; Pre-Prune Security Scan scans all windows).
  - **In-process warm input injection (`UiAutomation.injectInputEvent`)**: warm `tap()`/`key()` **`16–32 ms`** (10–16× faster than `adb shell input`); cold single-shot actions such as `key("home")` bypass ART cold boot (`227 ms`, `daemon_active=False`).
  - **On-phone Skia JPEG screenshot (`UiAutomation.takeScreenshot()`)**: warm `SHOT 540px` **`84.5 ms` (`43.1 KiB`)**, native `1264×2780` q=92 **`98.8 ms`**, full warm `observe()` **`278.3–315.5 ms` (avg `298.1 ms`, `<= 96 KiB`)**, native full-res `observe_roi()` **`216.2 ms` (`31.9 KiB`)**.
  - **Zero-clipboard self-verified Chinese `ACTION_SET_TEXT`**: live Chinese+Emoji input in **`7.7–33.4 ms`** (`strategy='tspi_ctrl_set_text'`, existing clipboard 100% preserved; excludes password/`FLAG_SECURE` fields and forces `clear_first=True` fallback on mismatch).
  - **Live `OnAccessibilityEventListener`**: 5 s synchronized Toast/Snackbar ring buffer (`EVENTS`, chronological sort) + inter-event continuous-ticker damper quiescence (`WAIT_QUIET(180,600)` `187.8 ms`) + TOCTOU pre-action window-fingerprint lock across mutating actions.
  - **Controller Modularization**: extracted `_plan_runner.py` & `_scroll_ops.py` from `controller.py`.
  - **Post-Merge Audit Disposition of `daemon.py`**: PR #8 shipped an experimental non-root Unix-socket `PhoneDaemon` (`tspi-phone daemon start|status|sleep|stop`). Post-PR #8 review identified that it remained half-wired (neither CLI nor MCP routed through it), used a single-threaded blocking lock that regressed lock-free barge-in, and forwarded `**params` without an explicit parameter allowlist; since Stage-2 uses in-process `PhoneController`, **`PhoneDaemon` was cleanly removed in PR #10**.

---

## 9. Stage-1 Final Real-Device Acceptance & `v0.3.0` Closure (PR #11 – PR #13)

Before pivoting to Stage-2 (`liveFullDuplexRK3576drivePhone`), Stage-1 underwent a dedicated complex real-device acceptance audit on unlocked `RMX5090` (non-root `lckfb`), followed by targeted defect closure (PR #11) and two zero-behavior-change structural cleanups (PR #12, PR #13):

1. **Complex Real-Device Acceptance Audit (Phase A on `v0.2.0`)**:
   - **Multi-window Z-order occlusion**: `11/11` real scenarios across Settings, Global Search, Bilibili (`tv.danmaku.bili`), Amap (`com.autonavi.minimap`), and Taobao (`com.taobao.taobao`) with **`0` false-positive pruning** of interactive modals, bottom bars, search bars, or IME buttons.
   - **Zero-clipboard `ACTION_SET_TEXT` & `IClipboard` readback**: `4` real input box types × `20` Chinese/Emoji/mixed cases = **`20/20` exact on-screen match, `0` residue, `100%` original clipboard sentinel restored** (`tspi_ctrl_set_text` `22.6–50.0 ms` raw; `clipboard_paste` `218–353 ms`).
   - **High-leverage primitives & 30-step soak**: `observe_roi` (`411–592 ms`, inline `<= 90.9 KiB`), `phone_plan` (`3/3` Settings nav, `2/2` search input, mid-plan `security` `GuardBlockedError`), and a 30-step continuous single-session soak (`30.99 s`, `0` errors, single `TspiFastUi` PID, zero RSS growth, zero `oat` sidecars).
   - **Tier-3 Complex Agent Benchmark (`scripts/benchmark_helium.py`)**: `--effort low` **`4/4 (100%)`** (`T8, T10, T13, T14`, avg `32.82 s`, `3.00` MCP calls); `--effort medium` **`3/3 (100%)`** (`T8, T10, T14`, avg `39.71 s`, `3.67` MCP calls). Full breakdown in [BENCHMARK_HELIUM.md](BENCHMARK_HELIUM.md).
2. **PR #11 (`main @ bfa2836`) — Real-Device Defect & Latency Hardening**:
   - Fixed all 5 defects surfaced in Phase A plus 7 dual-reviewer findings: `open_global_search(clear_task=True)` passes `-f 0x10008000`; `input_text()` fails closed with `ElementNotFoundError(stage="no_focused_input")` via unified `is_focused_input_candidate()` / `has_focused_input()` excluding `FrameLayout`/`WebView`/backdrops while preserving `EditText` & small custom focused views (including inside folded containers) and enforcing H4 TOCTOU-before-Guard (`allow_callback=False`); moved TOCTOU `st_ts = time.monotonic()` after `state()` across all 7 mutating actions (halving warm `===WM===` calls `2 → 1` and cutting guarded `SET_TEXT` E2E from `446–840 ms` to **`229.4–292.1 ms`**); removed duplicate post-swipe sleep in `_scroll_ops.py` & aligned `_wait_ui_settled(poll_sec=0.12)` with `WAIT_QUIET` `min_quiet_sec` guard (cutting `scroll_find('关于本机')` from `7.25 s` to **`4.77–4.90 s`**, `-32%..-34%`, `drift_px=0`); added idle-TTL `_cleanup_locked()` DEX/`oat` reaping (`procs=0, dex=0`, re-wake `459.1 ms`); aligned `benchmark_helium.py` & `doctor()` word-boundary `screenrecord` regex to exclude ColorOS `com.oplus.screenrecorder`.
   - Post-merge verification: `122 passed, 6 skipped`, unlocked E2E **`6/6 PASS`**, Tier-3 `--effort low` **`4/4 PASS (100%)`, `exit=0`, `clean=True`** (avg `34.79 s`, `2.75` MCP calls, `0` screenshots, `0` swipes).
3. **PR #12 (`main @ 89720f3`) — Zero-Behavior-Change Controller & Test Modularization**:
   - Slimmed `controller.py` (`2,874 → 1,463` lines, `-49.1%`) into `_controller_observe.py` (`500`), `_controller_input.py` (`1,139`), and `_controller_system.py` (`628`) preserving 72/72 `PhoneController` AST signatures; decomposed `run_plan_impl` (`589 → 137` lines, `-76.7%`); unified test fakes into `tests/_test_fakes.py` (`-420` duplicated lines) with `pythonpath = ["src", "tests"]`. Verified `122 passed, 6 skipped` (including `--import-mode=importlib` & `python -O`), `22/22` live `RMX5090` probes, wheel build check, and upstream `liveFullDuplexRK3576drivePhone` `18/18` green.
4. **PR #13 (`v0.3.0`) — Modular `TspiCtrl` DEX Builder, Readable Java Reference & Final Seal**:
   - Decomposed the monolithic `1,645`-line `_tspi_ctrl_builder.py` into `_tspi_ctrl_builder.py` (symbol pool + `EvtListener` + orchestrator), `_tspi_ctrl_ops.py` (lifecycle, `sLock`, dump, input), and `_tspi_ctrl_protocol.py` (shot, `SET_TEXT`, events, `WAIT_QUIET`, `main()`), verified **bit-for-bit identical** `10,940 B` DEX (`SHA-256: 575a9842237099eb822d57b00e849caf48bf7881899ab82b68b40a4f2e4e2ceb`).
   - Added complete method-for-method Java reference + honest `javac`/`d8` migration analysis in [TspiCtrl.java](TspiCtrl.java) and bumped package/MCP/CLI version to **`0.3.0`**, formally sealing Stage-1.
