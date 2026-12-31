# AGENTS.md — Development, Review & Smartphone-Control Safety Workflow

This repository provides a fast, stable, low-context **ADB smartphone control engine** (CLI + Python SDK + MCP server) for on-board AI agents running on the **LCSC TaishanPi 3M (RK3576)**, with clean Stage-2 extension hooks (`TaskController` / `CancellationToken` & `FastPathRouter`) for future full-duplex Live Voice integration.

## Mandatory Git & PR Review Workflow

1. **Initial Baseline (`main`)**:
   - The Round 1 baseline implementation lives on `main`.
2. **All Subsequent Non-Trivial Changes (> ~few dozen lines)**:
   - **NEVER commit directly to `main`.**
   - Create a dedicated feature/fix branch from `main` (e.g. `feat/<topic>`, `fix/<topic>`, `refactor/<topic>`).
   - Push the branch and open a GitHub Pull Request against `main` via `gh pr create`.
   - **Mandatory Dual-Thread Adversarial Review (`Reviewer 1` → `Reviewer 2` → Squash Merge)**:
     - **Stage 1 (`Reviewer 1`)**: Spawn a **brand-new, independent Gemini 4 Neon thread** with a concise, factual, low-bias brief (hardware target, PR number/URL, scope summary, verification evidence). Fix every finding on the PR branch until `Reviewer 1` confirms zero remaining defects (hold PR open).
     - **Stage 2 (`Reviewer 2`)**: Spawn a **second brand-new, independent Gemini 4 Neon thread** from scratch with the same objective brief. Fix any findings and re-verify until **both `Reviewer 1` and `Reviewer 2`** explicitly confirm zero remaining objections.
     - **Stage 3 (Squash Merge)**: Only after `Reviewer 2` explicitly signs off with zero objections, instruct **`Reviewer 1`** to Squash-merge and close the PR (`gh pr merge <PR> --squash --delete-branch`).
     - **Autonomous Real-Device Adversarial Probing Authority (`Reviewer 1` & `Reviewer 2`)**:
       - Both `Reviewer 1` and `Reviewer 2` are **explicitly authorized and encouraged to design and run their own independent, non-destructive real-device tests** on the TaishanPi 3M (RK3576, non-root `lckfb`) + attached physical `realme RMX5090` (via `ssh taishanpi` on LAN or direct USB ADB when host PC Wi-Fi/TUN differs) to uncover edge cases, ROM quirks, races, or security gaps missed by the author's tests.
       - **Windows PowerShell → Board USB ADB Command Rule**: NEVER nest double quotes inside single quotes (`adb shell 'su - lckfb -c "..."'`), which Windows argument parsing mangles and hangs stdin; ALWAYS pipe a single-quoted PowerShell here-string (`@' ... '@ | adb -s <board_serial> shell "su - lckfb"`) and set `NotificationTimeoutSeconds`.
       - **Reviewer Context-Hygiene Budget**: Use **diff-first anchored reads** (`git diff --stat` + targeted `±60`-line slices around modified functions; NEVER read the full PR diff and then re-read multi-thousand-line files end-to-end). On subsequent review rounds, read only incremental `git diff <prev_sha>..<new_sha>`. Summarize on-board probe outputs in Python to `<= 30` lines (never dump raw `base64_data`, full `dumpsys`, or full `pm list` into context).
       - **Sequential & Safe**: Only one reviewer exercises the physical phone at a time (Stage 1 finishes before Stage 2 begins). Reviewers MUST NOT edit repository files during review; probes must be non-destructive (never confirm/execute real payments, transfers, deletions, account changes, or outbound messages) and leave clean state (Home screen, cleared clipboard, zero temp files, `tspi-phone doctor --json` reporting `hygiene.clean == true`).
     - **Fresh Threads Per PR**: Every subsequent PR MUST spawn brand-new `Reviewer 1` and `Reviewer 2` threads.

## Smartphone-Control Engineering Bottom Lines

1. **Anti-`emulator-5554` Isolation (Mandatory)**:
   - TaishanPi RK3576 runs its own local Linux `adbd` on `:5555`. Every ADB invocation MUST enforce `ADB_LOCAL_TRANSPORT_MAX_PORT=0` and prefer `/usr/local/bin/adb`.
   - Code MUST unconditionally reject `emulator-*`, `localhost:5555`, and `127.0.0.1:5555` serials (`EmulatorBlockedError`), and always target an explicitly selected physical phone serial (`-s <serial>` / `host:transport:<serial>`).
2. **Non-Root (`lckfb`) Real-Device Verification**:
   - All board-side commands, CLI, SDK, and MCP flows MUST run as non-root user `lckfb` (via `plugdev` udev rule `/etc/udev/rules.d/51-android-phone.rules`), NEVER requiring `sudo` at runtime.
   - Always run unit tests AND verify against the real RK3576 + physical Android phone (`RMX5090` or equivalent) when modifying ADB transport, screenshot capture, UI parsing, Chinese text input, touch injection, or safety guardrails.
3. **Low-Context Screenshot & UI Tree Budget**:
   - MCP and agent perception tools MUST enforce strict token/byte budgets:
     - Inline preview screenshots MUST be downscaled JPEG capped at `<= 96 KiB` by default (`max_width=540`, configurable `max_inline_bytes`), with `return_image=false` supported for clients that inspect saved file paths directly.
     - UI hierarchy dumps MUST prune invisible/empty container noise and enforce hard `max_nodes` and `max_chars` limits, exposing compact `#ref`-indexed interactive elements instead of raw multi-kilobyte XML.
4. **Payment & Sensitive-Screen Mandatory Human Confirmation Guardrail**:
   - Every mutating action (`tap`, `swipe`, `input`, confirm `key`, app stop/sensitive launch) MUST pass through `ActionGuard` before reaching the phone.
   - Payment apps/cashiers (Alipay, WeChat Pay, UnionPay, banking/wallet apps), system security/biometric/permission/installer/reset flows, windows with `FLAG_SECURE` (`fl=... SECURE`), and sensitive UI action keywords (支付/付款/转账/密码/卸载/恢复出厂/授权登录等) MUST block by default by raising `GuardBlockedError` (`code="confirmation_required"`, details on `exc.confirmation` / `exc.details`, flat CLI/MCP payload via `exc.to_response_dict()`) containing a single-use, short-TTL, action-bound `confirm_token`.
   - Safe read-only perception (`status`, `observe`, `doctor`) and safe escape keys (`back`, `home`, `sleep`) MUST remain unblocked so the agent/user can always safely exit a sensitive screen.
5. **Zero Leftover Processes & Temporary Files**:
   - Never leave orphaned `adb`, `uiautomator`, `TspiFastUi`, or `screenrecord` processes on the board or phone.
   - Always stream UI hierarchy directly (`TspiFastUi` -> `/proc/self/fd/1` or `uiautomator dump --compressed /dev/tty`, never leave `/sdcard/window_dump.xml`).
   - Any transient on-phone accelerator artifact (e.g. `/data/local/tmp/tspi_fastcap_<pid>_*`, `/data/local/tmp/tspi_fastui_<pid>_*.dex`, and any ART `oat` sidecars) MUST be cleaned up unconditionally on `close()`, context exit, idle timeout, `atexit`, or `SIGINT`/`SIGTERM`.
   - All subprocesses MUST pass `stdin=subprocess.DEVNULL` and bounded timeouts; sockets MUST close cleanly on cancellation.
6. **Strict Core-Engine Decoupling & Stage-2 Persistent Runtime Constraint**:
   - Core engine (`tspi_phone`) MUST depend only on Python stdlib + optional Pillow + system `adb` (and optional system `gcc` for on-device `fastcap`).
   - Keep core phone control strictly decoupled from upper-layer voice models, ASR/TTS, or web UIs — expose Stage-2 integration solely through clean interfaces (`TaskController` / `CancellationToken`, `TaskEvent` observers, `FastPathRouter`, and `HumanConfirmCallback`).
   - **Stage-2 Latency Constraint (Measured on RK3576)**: Profiling `agy --no-server` (`T1_sysinfo_fast`, `18.61 s`) showed `tspi_phone` real-device execution takes only **`0.61 s (3.3%)`**, while **`11.28 s (60.6%)`** is cold CLI boot (`1.44 s`), lazy MCP schema discovery (`4.75 s`), and post-`RESULT` teardown (`5.09 s`). Stage-2 full-duplex Live Voice MUST run as a **persistent on-board Python process + direct Gemini / Live API (preloaded tool schemas) + in-process `PhoneController`** rather than spawning CLI subprocesses per turn, compressing equivalent slow-brain turns from `~18.6 s` to **`~7.3 s`** (and L0 `FastPathRouter` to **`~0.6 s`**, with `< 2 ms` barge-in preemption).
7. **Scope Freeze, Repository Boundaries & Hand-Assembled Dalvik Redline**:
   - **Stage-1 Repository Boundary**: `RK3576-ADBfastControlSmartPhone` (`src/tspi_phone/`) is strictly scoped to the Stage-1 smartphone control engine (ADB transport, perception/action primitives, safety guardrails, CLI, and MCP server). Upper-layer Agent runtimes (LLM planning loops, KV-cache/memory, skill compilation, Live Voice orchestration -> `liveFullDuplexRK3576drivePhone`) and optional RK3576 NPU/vision/video sidecars (`YOLO-UI`, `PP-OCRv4`, `scrcpy`/`rkmpp`, `imx415-cam`) MUST live in separate repositories/packages and NEVER be merged into `src/tspi_phone/`.
   - **Hand-Assembled Dalvik Bytecode Freeze**: `src/tspi_phone/_tspi_ctrl_builder.py`, `src/tspi_phone/_tspi_ctrl_ops.py`, `src/tspi_phone/_tspi_ctrl_protocol.py`, and `src/tspi_phone/_dex_asm.py` are **frozen** against adding new commands or features via hand-assembled Dalvik bytecode (bug/security fixes only). Any future feature expansion of the on-phone companion MUST migrate to readable Java source (`docs/TspiCtrl.java`) with a reproducible build pipeline.
   - **Demand-Driven Evolution**: Pause speculative horizontal feature additions in `tspi_phone`; drive subsequent changes from real end-to-end bottlenecks verified in the upstream Stage-2 consumer (`liveFullDuplexRK3576drivePhone`), keeping each PR small and single-purpose.
