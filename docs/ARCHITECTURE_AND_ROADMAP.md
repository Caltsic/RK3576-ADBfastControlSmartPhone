# Architecture & Multi-Phase Evolution Roadmap (`tspi-phone` v2)

> **Scope**: Formal unified engineering architecture & cross-repo boundary specification for **LCSC TaishanPi 3M (RK3576, 4 GB LPDDR4X / 3.8 GB usable RAM, 4×A72 + 4×A53, Dual-Core 6-TOPS NPU, MPP/RGA2-Pro, Debian 12 arm64 non-root `lckfb`)** controlling physical Android smartphones over USB ADB (verified baseline: `realme RMX5090`, Android 16 / SDK 36, ColorOS V16.1.0, `1264×2780`).
>
> **Scope Freeze & Repository Boundary Notice (Effective post-PR #8 / `main @ 1c1348a`)**:
> 1. **`RK3576-ADBfastControlSmartPhone` (`src/tspi_phone/`) is strictly locked as the Stage-1 low-level smartphone control engine** (transport, perception/action primitives, safety guardrails, CLI, and MCP). Horizontal feature additions are frozen pending real end-to-end evaluation from Stage-2.
> 2. **Upper-layer Phase 3 (Agent runtime, KV-cache/memory, skill compilation, Live Voice orchestration) belongs exclusively to `liveFullDuplexRK3576drivePhone` (or a dedicated Agent repo)** and **Phase 4 (RK3576 NPU vision / `scrcpy` / `imx415-cam` sidecar) belongs to independent optional plugin repos** — **NEVER merge either into `src/tspi_phone/`**.
> 3. **Hand-assembled Dalvik bytecode freeze**: `_tspi_ctrl_builder.py`, `_tspi_ctrl_ops.py`, `_tspi_ctrl_protocol.py`, and `_dex_asm.py` (`10,940 B` DEX) are frozen against adding new commands via hand-assembled bytecode (bug/security fixes only; future feature evolution must move to readable Java source [`docs/TspiCtrl.java`](TspiCtrl.java) + reproducible builds).

---

## 1. Strategic Reality: Amdahl's Law Inversion on Complex Tasks

PR #1–#5 optimized single-step hardware primitives dramatically (`TspiFastUi --daemon` warm tree `83–127 ms`, parallel `observe()` `341–370 ms`, UI-only `188 ms`, `fastcap` `301–416 ms`, zero-APK Chinese paste `295 ms`, `< 2 ms` barge-in preemption).

However, scaling from 1–4 step linear benchmarks (`T1–T7`) to **10–30 step real-world cross-app workflows** (dynamic ads/popups, WeChat Mini-Programs/WebViews, multi-screen comparisons, mid-flight voice changes, and payment/send boundaries) reveals three compounding limits:

1. **Latency Wall (Amdahl Inversion)**: Even after eliminating cold `agy --no-server` scaffolding (`11.28 s / 60.6%`) with a persistent direct-API runtime, **90%+ of wall-clock time** in naive step-by-step ReAct (`Act → Observe → Act → Observe`) is consumed by serial LLM round-trips rather than ADB I/O. Speeding up ADB alone by 70% cuts total wall time by only `~7%`.
2. **Reliability Wall ($P \approx p^N$)**: At `94%` per-step accuracy, a 20–25 step task collapses to `~21%–29%` end-to-end (and drops further under popups, sparse WebViews, stale `#ref`s, and silent no-op taps).
3. **Context Explosion ($O(N^2)$)**: Accumulating raw UI dumps and screenshots across 20+ turns bloats input context to `150k–300k+` tokens, degrading reasoning accuracy and latency.

**Qualitative Leap Principle**: High speed AND high reliability on complex tasks require four multiplicative levers working together:
1. **Turn Compression** — fuse `Act + Settle + UI Diff`, execute bounded assertion-guarded micro-plans (`phone_plan`), offload local scroll-search & multi-page list collection (`phone_scroll_find` / `phone_collect_list`), and use 1-hop safe Deep-Links / Android 16 `AppFunctions`.
2. **Compounding Reliability** — fix baseline safety/correctness gaps (`V1–V6`), enforce Two-Tier Action-Scoped `ActionGuard` + `ui_epoch` fencing, move to multi-window Z-order & event-driven `TspiCtrl`, and add state-graph loop detection & backtracking.
3. **Hardware-Aware RK3576 Co-Design** — stay strictly inside the `3.8 GB` RAM ceiling (`< 240 MB` optional NPU sidecar for `YOLO-UI` + selective `PP-OCRv4` + dual-scope visual `ActionGuard`; **never** load 2B–4B VLMs on 3.8 GB RAM).
4. **Tiered Execution & Skill Compilation** — persistent direct-API runtime with KV prefix caching, rolling working memory (`Notetaker`), anti-split-brain Stage-2 Live Voice steering, and local declarative parameterized skills (`Tier L1`).

---

## 2. Five-Layer Hybrid Architecture (`L0 → L1 → L1.5 → L2 → L3`)

```mermaid
flowchart TD
    U["User Text / Stage-2 Full-Duplex Voice"] --> RT["Persistent Python Runtime + TaskBlackboard (Epoch Fence)"]
    RT -->|"Barge-in / Steer (<2 ms)"| TC["TaskController + CancellationToken + TaskSteerQueue"]
    RT --> L0{"L0: FastPathRouter + SafeDeepLinkRegistry + Android 16 AppFunctions (<250 ms, 0 Token)"}
    L0 -->|"Hit"| PC["PhoneController + Two-Tier Action-Scoped ActionGuard"]
    L0 -->|"Miss"| L1{"L1: Declarative Parameterized Skills & App UTG (Anti-Obfuscation Multi-Anchor)"}
    L1 -->|"High Confidence (S>=0.85 + Text-Drift Veto)"| REPLAY["Local Skill Executor (Per-Step Guard + Human Dwell)"]
    REPLAY -->|"Every step guard-checked"| PC
    REPLAY -->|"Splash Ad / Sparse UI"| L15["L1.5: Optional RK3576 NPU Sidecar (<=170 MB: YOLO-UI + Selective PP-OCRv4 + Visual Guard)"]
    L15 -->|"Safe 4-Condition Skip / Virtual #ocr_ref"| REPLAY
    REPLAY -->|"Mismatch / Irreversible Verb"| L2["L2: Cloud Gemini 4 Helium (low/medium) + KV Prefix Cache + Act-and-Diff / phone_plan"]
    L1 -->|"Cold Task"| L2
    L2 -->|"Action / 2-3 Step Micro-Plan / scroll_find / collect_list"| PC
    PC -->|"TspiCtrl Multi-Window + Events + Toast + Diff"| LOOP{"Loop / Stagnation / Sparse / Ambiguity?"}
    LOOP -->|"Sparse UI / Visual Guard"| L15
    LOOP -->|"Stuck / Dense Icons / Cross-App Synthesis"| L3["L3: Escalation (Helium high + SoM + phone_observe_roi + Graph Backtrack + ask_user)"]
    L3 --> PC
    PC -->|"GuardBlockedError / CAPTCHA"| HITL["Voice/UI Risk Brief + Single-Use confirm_token / Human Takeover"]
    HITL -->|"Explicit Approval + Window Fingerprint Re-Check"| PC
```

---

## 3. Baseline Audit (`V1–V6`) & Hardware Constraints

### 3.1 Baseline Defects Targeted in PR #6

| ID | Severity | Location | Defect | Resolution (PR #6) |
| :-: | :---: | :--- | :--- | :--- |
| **V1** | Critical | `controller.py` (`_fresh_cached_ui_for_guard`) | Stale (`>5s`) or invalidated UI cache returns `None`, skipping password/sensitive-keyword checks on coordinate tap/swipe/enter/input. | Auto-refresh UI snapshot when cache is missing or `> guard_ui_max_age_sec` (`3.0s`); configurable via `GuardConfig`. |
| **V2** | Critical | `ui_tree.py` + `guard.py` | `max_nodes=60` truncates bottom payment/submit buttons before guard scan; conversely, full-screen passive keyword scan deadlocks safe scroll/edit on checkout screens. | **Pre-Prune Full-Tree Security Scan** paired with **Two-Tier Action-Scoped `ActionGuard`** (Tier-A full-screen lock + Tier-B commit/generic-confirm/blind-tap fail-closed gate). |
| **V3** | Critical | `guard.py` (`SENSITIVE_PACKAGES`) | Missing `com.eg.android.AlipayGphone` and AOSP/Google/OEM `permissioncontroller` packages when already in foreground. | Add Alipay, AOSP/Google/OEM permission controllers & security centers to `SENSITIVE_PACKAGES`. |
| **V4** | Critical | `transport.py` (`shell`) + `state.py` | Premature TCP EOF before `ID_EXIT` silently returned `exit_code=0` with partial stdout; `cur_on_screen or cur_visible` caused off-screen background secure windows to false-trigger `flag_secure`. | Require `ID_EXIT` in `AdbTransport.shell()` (fail-closed on premature EOF while preserving `TaskCancelledError`); require all 6 section sentinels in `query_screen_state()`; fix active window visibility check (`cur_on_screen and visible`). |
| **V5** | Critical | `ui_tree.py` (`is_sparse`, budget) + `controller.py` (`_resolve_target_element`) | 3 native navbar labels fooled `is_sparse=False` on Mini-Programs/WebViews; bottom action bars truncated; stale `ref` silently re-dumped a new tree and clicked the wrong widget. | Viewport-coverage `is_sparse`, zone-protected node budget (top/bottom action zones + clickable icons), and monotonic **`ui_epoch` fencing** raising `StaleElementError` on stale/missing snapshot. |
| **V6** | High | `mcp_server.py` + `fastui_dex.py` + `config.py` | Synchronous `for line in sys.stdin` blocked lock-free MCP interrupts during `phone_wait`/observe; 20s idle timeout cleared caches before 60s `confirm_token` TTL; transient `fastui` error permanently set `_failed=True`. | Asynchronous `stdin` dispatcher with lock-free interrupt preemption + thread-safe stdout serialization; hold idle close while `guard.has_pending_tokens()`; cooldown-based `fastui` retry & task-aware TTL. |

### 3.2 RK3576 Hardware & Safety Non-Negotiables

1. **RAM Ceiling (`3.8 GB` usable)**: Reserve `> 2.0 GB` headroom for Debian 12 + ADB + persistent Python runtime. Optional NPU sidecar stays `<= 170–240 MB` (`YOLO-UI` INT8 + selective `PP-OCRv4` INT8/FP16 + optional L0.5 intent router) with 60 s idle unload. **Reject** local 2B–4B VLMs on 4 GB boards.
2. **RK3576 Media Pitfalls (Verified in `imx415-cam`)**:
   - **Never use `mppjpegenc`** on RK3576 Debian 12 (emits corrupt solid-gray entropy streams); encode JPEG via Pillow / `libjpeg-turbo` / on-phone Skia or `gi` `videoconvert ! jpegenc`.
   - **Isolate C-level `fd 1` (`stdout`)** when invoking `librga` / `librknnrt` (native banners corrupt CLI `--json` and MCP stdio).
   - **Keep video streaming physically decoupled** from the exclusive `UiAutomation` control daemon (`TspiCtrl`), staged as an external optional Tier-B `rkmpp`/`scrcpy` plugin repo.
3. **Core Decoupling & Zero Residue (`AGENTS.md`)**: `src/tspi_phone/` depends strictly on Python stdlib + optional Pillow + system `adb` (and optional `gcc` for `fastcap`). Upper-layer Stage-2 agent runtimes (`liveFullDuplexRK3576drivePhone`) and optional NPU sidecars (`tspi-reflex-daemon`) live in **separate repositories** and plug in solely through clean SDK/protocol interfaces.

---

## 4. Phased Engineering Roadmap & Cross-Repo Boundaries

All `tspi_phone` PRs branch from `main`, run full unit tests + non-root `lckfb` RK3576 real-device verification (`RMX5090`), and undergo mandatory fresh dual-thread Gemini 4 Neon adversarial audits before Reviewer 1 squash-merges.

### Phase 1 — PR #6 & PR #7: Core Security Hardening, `Act-and-Diff`, High-Leverage Primitives & Real-Device Audit (Completed — `main @ 0c6bf5e`)
- **Scope (`src/tspi_phone/`, zero new external dependencies)**:
  - Fix all 6 baseline defects (`V1–V6`): Pre-Prune Security Scan + Two-Tier Action-Scoped `ActionGuard`, complete `SENSITIVE_PACKAGES`, `shell,v2` EOF fail-closed, strict `ScreenState` 6-section validation & active-window fix, viewport-coverage `is_sparse` + zone-protected budget + `ui_epoch` (`StaleElementError`), async MCP `stdin` interrupt dispatch + `confirm_token` idle hold + `fastui` cooldown/task-aware TTL.
  - Add atomic **`observe_after: "none" | "diff" | "full"`** (`Act-and-Diff`) with structured `effect` (`navigated | modal_appeared | modal_dismissed | ime_toggled | ui_updated | unchanged`) and compact delta elements.
  - Add **4 high-leverage MCP/SDK primitives**:
    - `phone_plan` (controlled 2–3 step speculative micro-plan, hard max 5, per-step fresh `ActionGuard`, no batch `confirm_token`, irreversibility fence, dynamic semantic locators for steps `1..k`, fail-fast assertions);
    - `phone_scroll_find` (local RK3576 scroll-until-found with 2D 8px-quantized fling-settlement gating, `ui_hash` end-of-list stagnation detection, and optional tap);
    - `phone_collect_list` (local multi-page scroll + deduplicated card aggregation in 1 LLM turn);
    - `phone_observe_roi` (native full-resolution normalized ROI crop & 2–4× zoom within `<= 96 KiB` JPEG budget + optional local SoM).
  - Add **`SafeDeepLinkRegistry`** (`phone_app(action="open_deeplink")` with strict allowlist templates, `quote(safe="")`, and `-p <exact_pkg>`), zero-screenshot **`dumpsys input_method` IME sensor** (with Android 16 `SkRegion` keyboard height parsing), and Android 16 **`dumpsys app_function` discovery** (`phone_app(action="app_functions")`; empirically verified `cmd app_function execute-app-function` requires root on Android 16).
  - PR #7 closed 12+ real-device `RMX5090` findings (lock-free `SIGTERM` unwinding, nonce-scoped PGID wrapper reaping, 25+ real Android 16 / ColorOS 16 financial/FIDO/credential packages, focused overlay window blocking, `open_setting("settings")` `-f 0x10008000` cross-package reset).

### Phase 2 — PR #8: Unified Burst Control Daemon (`TspiCtrl v2`) & Multi-Window Z-Order (Completed — `main @ 1c1348a`)
- **Zero-Dependency Pure-Python Multi-Class DEX 035 (`_dex_asm.py` + `_tspi_ctrl_builder.py` / `_tspi_ctrl_ops.py` / `_tspi_ctrl_protocol.py` + `fastui_dex.py`, `10,940 bytes`, `dexdump -c` `rc=0`, zero JDK/`d8`/APK — now frozen against new hand-assembled commands)**:
  - Connects `UiAutomation.connect(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)` so user accessibility services are never killed, and negotiates `"v2"` capability on `TSPI_READY_<nonce> <pid> v2`.
  - **Multi-window `getWindowsOnAllDisplays()` (`DUMP_W_C`/`DUMP_W_U`) + Z-order occlusion filtering (`ui_tree.py`)**: captures dialogs, overlays, and IME with `layer` ordering, drops occluded lower-layer elements behind active modals/IMEs, filters inactive system bars/edge handles, while preserving Pre-Prune Security Scan across ALL windows.
  - **In-process warm input injection (`TAP`, `SWIPE`, `KEY`)** via `UiAutomation.injectInputEvent` (`16–32 ms` warm; cold single-shot actions such as `key("home")` bypass cold ART boot at `~227 ms`), with fail-closed `tspi_ctrl_ambiguous_mutation` handling on post-write transport faults.
  - **In-process on-phone Skia JPEG screenshots (`SHOT`)** via `UiAutomation.takeScreenshot()` + `Bitmap.createScaledBitmap` + `Bitmap.compress(JPEG)` (`84.5 ms` at `540px` / `43.1 KiB`, `98.8 ms` native `1264×2780` q=92, `278–315 ms` full `observe()`, `216 ms` native ROI), falling back cleanly to `fastcap`/`screencap` on `FLAG_SECURE` or PNG.
  - **Zero-clipboard self-verified `ACTION_SET_TEXT` (`SET_TEXT`)** (`7.7–33.4 ms` live Chinese+Emoji input with readback verification & untouched clipboard, excluding password/`FLAG_SECURE` fields and forcing `clear_first=True` fallback on mismatch).
  - **Live `OnAccessibilityEventListener` (`TspiFastUi$EvtListener`)**: 5 s `monitor-enter`/`monitor-exit`-synchronized Toast/Snackbar ring buffer (`EVENTS`, sorted chronologically) + inter-event continuous-ticker damper quiescence (`WAIT_QUIET(180,600)` `187.8 ms`).
  - **TOCTOU Pre-Action Window-Fingerprint Lock**: re-verifies active package/window/`FLAG_SECURE` across `tap`/`double_tap`/`swipe`/`drag_and_drop`/non-escape `key`/`key_combo`/`input_text`.
  - **Controller Modularization**: extracted `_plan_runner.py` & `_scroll_ops.py` from `controller.py`.
  - **Post-Merge Audit Disposition of `daemon.py`**: PR #8 also included an experimental Unix-socket `PhoneDaemon` (`tspi-phone daemon`). Because Stage-2 runs an in-process `PhoneController` and `daemon.py` remained half-wired with a single-threaded blocking lock (regressing lock-free barge-in), **`PhoneDaemon` was cleanly removed in Convergence PR #10**.

### Convergence & Stage-1 Seal Track — PR #9 through PR #13 (`v0.2.0` → `v0.3.0`)
- **PR #9 (Docs & Governance Convergence — Completed, `main @ 797dbb9`)**: Synced documentation, froze horizontal features & hand-assembled Dalvik bytecode, locked cross-repo boundaries (moving Phase 3 & Phase 4 out of `src/tspi_phone/`), and pruned stale remote branch refs.
- **PR #10 (`PhoneDaemon` Removal & `v0.2.0` Milestone — Completed)**: Removed half-wired `src/tspi_phone/daemon.py` and `tspi-phone daemon` CLI subcommand, bumped `pyproject.toml` & `PACKAGE_VERSION` to `0.2.0`, and cut milestone tag `v0.2.0`.
- **PR #11 – PR #13 (Stage-1 Real-Device Acceptance, Modular Cleanup & `v0.3.0` Final Seal — Completed)**: Closed all 5 complex real-device acceptance defects & 7 dual-reviewer findings (PR #11), modularized `controller.py` / `run_plan_impl` / `tests/_test_fakes.py` with zero behavior change (PR #12), and decomposed `_tspi_ctrl_builder.py` into `_tspi_ctrl_builder.py` + `_tspi_ctrl_ops.py` + `_tspi_ctrl_protocol.py` emitting bit-for-bit identical `10,940 B` DEX alongside readable reference [TspiCtrl.java](TspiCtrl.java) (`v0.3.0`).

### Phase 3 (External Repository — NOT in `src/tspi_phone/`): Stage-2 Persistent Agent Runtime (`liveFullDuplexRK3576drivePhone`)
- **Ownership**: Lives strictly in the sibling Stage-2 repository **`liveFullDuplexRK3576drivePhone`** (or a dedicated upper-layer agent repo), consuming `tspi_phone.PhoneController` in-process.
- **Immediate Priority (Demand-Driven Pull)**: Before building new abstractions, integrate and benchmark existing PR #6–#8 Stage-1 primitives (`Act-and-Diff`, `phone_scroll_find`, `phone_plan`, `TspiCtrl v2`, TOCTOU guardrails) inside `liveFullDuplexRK3576drivePhone` to measure real end-to-end latency and success rate gains.
- **Planned Upper-Layer Capabilities**:
  - Persistent direct Gemini 4 Helium & Live API loop (eliminating `11.28 s` CLI scaffolding), byte-stable Tier-0 KV Prefix Cache, HiSA rolling perception window + structured `Notetaker` scratchpad (`O(N)` tokens).
  - 4-level state-graph loop & stagnation breaker + `NavGraph` checkpoint backtracking + dynamic effort escalation (`low → medium → high + ROI zoom`) + `ask_user` clarification for ambiguity/CAPTCHA.
  - Anti-split-brain Stage-2 Live Voice contract (`NON_BLOCKING` frontend with zero write tools, `do_not_claim_done` until authoritative `state_commit=true`, `session_epoch` fencing, and `TaskBlackboard` / `TaskSteerQueue` in-place mid-flight slot patching).
  - Local declarative L1 parameterized skill compiler (`~/.local/share/tspi_phone/memory/`, zero phone residue) with anti-obfuscation multi-anchor scoring (`S >= 0.85`, `ΔS >= 0.15`), semantic text-drift veto, irreversible commit verb veto, human-like dwell/jitter, App UTG, and per-package Tips.

### Phase 4 (External Optional Sidecar — NOT in `src/tspi_phone/`): RK3576 6-TOPS NPU Vision Sidecar (`tspi-reflex-daemon`) & Physical Synergy
- **Ownership**: Independent optional sidecar/plugin repository (`<= 170–240 MB` active, `< 25 MB` idle after 60 s unload, `fd 1` isolated), never merged into `src/tspi_phone/`.
- **Candidate Capabilities (Pulled Only After Stage-2 Real-World Evaluation)**:
  - `ScreenDeltaGuard` (`dHash` 1–3 ms, detects Canvas updates & black `FLAG_SECURE` frames);
  - `YOLO-UI` INT8 (`11–18 ms`) + selective `ch_PP-OCRv4` INT8/FP16 (triggered only on `is_sparse=True` Mini-Programs/WebViews/Canvas) fusing virtual `#ocr_ref` / `#v_ref` targets;
  - **Dual-Scope Visual `ActionGuard`** (full-screen text detect + selective recognition of target + top/center dialog headline + bottom checkout bar, closing Canvas/image payment bypasses);
  - Strict **4-condition cold-launch splash-ad skip** (normal modal `×` stays hint-only `v#close_*`, never auto-clicked without LLM) + optional L0.5 semantic intent router (`~8 ms`);
  - Optional decoupled `imx415-cam` zero-idle-power physical-to-digital workflows (receipts/labels/QR codes/out-of-band USB-debugging recovery; never optical capture of `FLAG_SECURE` screens);
  - Optional external Tier-B `rkmpp`/`scrcpy` plugin repo (`scrcpy-server v3.x` → `h264_rkmpp` + `RGA2-Pro`) for continuous high-FPS visual tasks.
