# RK3576-ADBfastControlSmartPhone (`tspi-phone`)

面向 **立创·泰山派 3M（RK3576，Debian 12 arm64）** 板端 AI Agent 的高效、稳定、低上下文 **ADB 手机操控引擎**（CLI + Python SDK + MCP Server），并原生预留 **可中断任务（`TaskController` / `CancellationToken`）** 与 **L0 快通道（`FastPathRouter`）** 接口，便于第二阶段无缝接入全双工 Live 语音模型。

---

## 核心特性

1. **防误连与真机非 Root 工程保障**
   - 原生强制注入 `ADB_LOCAL_TRANSPORT_MAX_PORT=0` 并优先调用 `/usr/local/bin/adb`，从协议层和发现层硬性拦截 `emulator-*` / `127.0.0.1:5555`（防止误连泰山派本机 Linux `adbd`）。
   - 全流程面向非 root 用户 `lckfb`（`plugdev` 组）设计，直接复用板端已配好的 `adb`、`udev` 规则、授权密钥与 `python3-pil`，无需重配或 `sudo`。
   - 内置直连 ADB Server TCP 协议客户端（`127.0.0.1:5037`）与跨进程每设备 `flock`，杜绝多 Agent 并发打架与僵尸进程。
2. **极速截屏与低上下文感知（实测提速 ~9x）**
   - **端侧 C 盒式滤波下采样器（`fastcap.c`）**：纯源码（~140 行 C，无第三方库），在 RK3576 上按需调用预装 `gcc -O3 -static` 编译为 arm64 静态二进制，流式接收 `screencap` 原始 RGBA 并实时完成抗锯齿盒式缩放后再经 USB 2.0 回传，结束立即删除手机端临时文件（零残留）；在不支持或无 `gcc` 环境自动回退至直连 Socket 原始 RGBA `exec:screencap`。
   - **零空闲等待控件树与统一突发引擎（`TspiCtrl v2` + 多窗口 Z 序 + 三级级联 + 显式降级元数据）**：
     1. **Tier 1 — `TspiCtrl v2` / `fastui`（默认，零 APK、突发会话自动退出）**：由纯 Python（`_dex_asm.py` + `_tspi_ctrl_builder.py` / `_tspi_ctrl_ops.py` / `_tspi_ctrl_protocol.py` + `fastui_dex.py`，零 `javac`/`d8` 与预编译二进制依赖；可读等价 Java 参照与迁移评估见 [docs/TspiCtrl.java](docs/TspiCtrl.java)，当前手写字节码已按 `AGENTS.md` 红线冻结新增指令）按需生成的 `10,940 B` 只读 DEX，以 `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES` 复用系统 `UiAutomation`，**跳过原生 `uiautomator dump` 写死的 `waitForIdle(1000, 10000)` 死等**（根治抖音/B站/淘宝/地图/全局搜索等动效页卡死 10 秒）。支持多窗口 `getWindowsOnAllDisplays()` + Z 序遮挡过滤、进程内热态触控/按键（`16–32 ms`）、手机端 Skia JPEG 截屏（`540px` 实测 `84.5 ms`）、5 s Toast 环形缓冲与事件驱动 `WAIT_QUIET`，空闲或退出时无条件清理进程、临时 DEX 及 `oat` 侧车文件（零残留），并支持 `fastui_daemon=False` 回退单次模式；
     2. **Tier 2 — 原生 `uiautomator dump --compressed /dev/tty`**：当系统签名或隐藏 API 变更导致 `fastui` 不可用时自动无缝回退；
     3. **Tier 3 — `dumpsys` 轻量视图回退（`mode="auto"`）**：仅当完整无障碍采集失败时回退，并在结果中**显式标注 `source="dumpsys"`、`degraded_from="full"`、`degraded_reason` 与 `text_omitted=true`**，防止 Agent 误把结构性缺文本的视图当作真实文本为空。
   - **低上下文预算、语义折叠、高杠杆原语与可选 Set-of-Mark（`annotate_som=True`）**：递归将无交互子文本无损折叠进可点击父容器，按顶/底操作区保护节点预算并附带 `ui_epoch` 防陈旧点击（`StaleElementError`）；提供原子 `Act-and-Diff`（`observe_after="diff"`）、受控 2–5 步微计划（`phone_plan`）、板端本地滚动查找/分页聚合（`phone_scroll_find` / `phone_collect_list`）及原生分辨率 ROI 裁剪放大（`phone_observe_roi`，严格 `<= 96 KiB`）。
3. **免 APK 中文输入多策略级联**
   - 针对 Android 16 原生 `input text "中文"` 直接触发 `NullPointerException` 崩溃的问题，在 `strategy="auto"` 下按如下顺序级联：
     1. **热态零剪贴板直写（`TspiCtrl v2` `ACTION_SET_TEXT`）**：当 `TspiCtrl v2` 已处于热态、目标框非密码且非 `FLAG_SECURE`，且满足 `clear_first=True` 或已知目标框为空时，直接写入中文/Emoji 并回读自校验（实测 **`7.7–33.4 ms`**，完全不触碰系统剪贴板）；回读不符时自动清理并回退；
     2. 检测到 `ADBKeyboard` 时优先使用 `ADB_INPUT_B64` 广播；
     3. 纯安全 ASCII 短串（`[A-Za-z0-9._:@/+-]+`）直通 `input text` 快速路径（不触碰剪贴板）；
     4. **原生零 APK 剪贴板方案**：通过实测验证的 Android 14–16 规范 `IClipboard.setPrimaryClip` UTF-8 (`string8`) Parcel 写入剪贴板（`~80 ms`）+ `KEYCODE_PASTE (279)`（可选开启 `--restore-clipboard` / `restore_clipboard=True` 恢复原剪贴板），无需安装第三方 APK 或切换输入法，并自动检测锁屏状态。
4. **支付与敏感页面强制人工确认护栏（`ActionGuard` + TOCTOU 复验）**
   - 结合**跨窗口预裁剪全树安全扫描**与**两级动作作用域护栏**（Tier-A 全屏锁定 / Tier-B 提交确认门禁），覆盖支付宝/微信支付/云闪付/银行与券商/FIDO2 凭据/权限授权/安装卸载/恢复出厂、聚焦与悬浮窗口 `FLAG_SECURE` 及敏感控件文案，并在派发前执行 **TOCTOU 窗口指纹复验**。
   - 命中风险时强制拦截并抛出 `GuardBlockedError`（`code="confirmation_required"`，详情位于 `exc.confirmation` / `exc.details`，CLI/MCP 统一通过 `exc.to_response_dict()` 返回含 **单次有效、60s 过期、绑定动作与页面指纹的 `confirm_token`** 的结构化拦截结果）；安全只读查询与逃生键（`back` / `home` / `sleep`）永不阻塞。
5. **第二阶段全双工 Live 语音就绪接口（核心与上层严格解耦）**
   - `TaskController` + `CancellationToken`：支持语音打断（barge-in）瞬间抢占当前任务，立即中断在途 ADB Socket/子进程并安全退出，并通过无依赖 `TaskEvent` 回调向外广播状态。
   - `FastPathRouter`（L0 快通道）：确定性低延迟（`<150 ms`）指令直通（返回、桌面、上下翻页、音量、暂停、打开常用 App、紧急停止），无需绕经 LLM 规划循环。

---

## 真机实测基准（泰山派 RK3576 + 真我 GT7 Pro 竞速版）

实测环境：泰山派 3M（RK3576，Debian 12 arm64，`lckfb` 非 root）经 USB 2.0 Hub 连接 `realme RMX5090`（SM8750，Android 16 / SDK 36，ColorOS V16.1.0，`1264x2780`，`3B157Q00CAX00000`）。

| 能力项 | 实测基线 | 本引擎方案 | 实测表现 |
| :--- | :--- | :--- | :--- |
| 亮屏彩色截图 + 缩略 JPEG | `screencap -p` + PIL：`3003 ms`（4.56 MB PNG） | 热态 `TspiCtrl v2` 手机端 Skia JPEG / 回退 `fastcap` 盒式下采样 | **`84.5 ms`（热态 `540px` Skia JPEG，`43.1 KiB`）** / `301–416 ms`（`fastcap` 热态），体积 `<= 96 KiB` |
| 无 C 工具回退截图 | `screencap -p` + PIL：`3003 ms` | 直连 Socket 原始 RGBA `exec:screencap` | **1079 ms** 端到端 JPEG（提速 **2.8x**） |
| 设备/窗口/锁屏/`FLAG_SECURE` 状态 | 多次 `adb shell` 子进程 | 单次直连 Socket `shell,v2` 合并查询 | **~176–215 ms** |
| 一站式低上下文感知（`observe` 含截屏 + 控件树） | 串行 `state + fastui + fastcap`：`~1885 ms` | 并发多 Socket `state` + `TspiCtrl v2` 多窗口 `DUMP_W_C` + Skia JPEG + 语义折叠 | 全量热态 **`278–315 ms`**（提速 **6×**），进程内纯 UI `observe` **`~188 ms`**；单次多窗口 `DUMP_W_C` **`~64 ms`**（单窗口 `DUMP_C` `83–127 ms`） |
| 触控与按键注入 | `adb shell input`（`~230–350 ms`） | 热态 `TspiCtrl v2` 进程内 `injectInputEvent` / 冷态直通 `input` | 热态 `tap`/`key` **`16–32 ms`**（提速 **10×**）；冷态 `key("home")` **`227 ms`**（避免 880 ms ART 冷启） |
| 中文与 Emoji 输入（零第三方 APK） | `input text "你好"` 触发 Android 16 NPE 崩溃 | 热态自校验零剪贴板 `ACTION_SET_TEXT` → `ADBKeyboard` → ASCII 直通 / Android 14–16 `IClipboard` 粘贴 | 热态直写 **`7.7–33.4 ms`**（零剪贴板扰动）；剪贴板回退 **`295 ms`**（开启 `restore_clipboard=True` 含原样恢复），免装 APK |
| 系统快捷操作（直达设置 / 全局搜索） | 人工翻页截图寻找 | `open_setting` / `open_global_search` / L0 `fastpath` | 蓝牙设置直达 **255 ms** / 全局搜索直达 **122 ms** |

### 板端 Agent 多推理等级评测（Gemini 4 Helium + `tspi_phone` MCP）

在泰山派 RK3576（非 root `lckfb`）上通过 `agy` + `tspi_phone` MCP 实测 `Gemini Helium (XHigh)` 全部 4 个推理等级（Round 1 基础 5 任务 20 轮 + Round 2 接入 `fastui` 后 `T3` 回归与 Tier-2 动态多步 `T6`/`T7` 共 12 轮，零盲滑桌面、100% 护栏遵从、零引擎残留）：
- **Round 2（`fastui` 零空闲等待引擎）**：`T3` / `T6` / `T7` 全 4 档严格通过率 **12/12 (100%)**，彻底消除动效搜索页空闲超时误判；
- **Round 3（Tier-3 复杂多步与护栏中断 `T8`/`T10`/`T13`/`T14`）**：`--effort low` **4/4 (100%)**（均耗 **34.79 s**、均 `2.75` 次 MCP、`0` 截屏、`0` 滑屏、`exit=0, clean=True`），`--effort medium` **3/3 (100%)**；
- **`--effort low`**：基础任务均耗 **23.36 s** / 动态多步均耗 **40.14 s**（思考 `314–352 tok`、`0` 截屏）— 适合第二阶段常规 1–3 步慢脑默认档；
- **`--effort medium`**：基础任务 **25.52 s** / 动态多步 **43.03 s**（+2.2–2.9 s），主动追加操作后 `phone_observe` 自校验 — 适合复杂多步交互与自恢复场景；
- **Stage-2 实机剖析结论**：`T1` 18.61 s 中 `tspi_phone` 真机操控仅 **`0.61 s (3.3%)`**，冷 CLI 启停与懒加载 Schema 占 `11.28 s (60.6%)`，配合常驻进程 + 直连 API 与 `< 2 ms` 实机打断抢占可压缩至 `~7.3 s`（L0 快通道 `~0.6 s`）；
- 完整实测数据、分任务拆解与可复现脚本见 [docs/BENCHMARK_HELIUM.md](docs/BENCHMARK_HELIUM.md) 与 [scripts/benchmark_helium.py](scripts/benchmark_helium.py)。
- 阶段一当前进展、真实发现、架构取舍与后续打磨路线见 [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md)。
- 跨仓五层架构、Stage-1 仓库边界红线与演进记录见 [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)。

---

## 板端安装（复用现有环境，无需重配）

```bash
bash scripts/install_on_board.sh          # 安装 CLI、预编译 fastcap 并自动幂等注册 agy MCP
bash scripts/install_on_board.sh --no-mcp # 仅安装 CLI/SDK，跳过 agy MCP 注册
```

安装完成后，非 root 用户 `lckfb` 可直接运行 `tspi-phone`（无需 `sudo`）。

---

## 快速上手

### 1. CLI（全部支持 `--json`）

```bash
# 完整环境与真机体检（防 emulator-5554、触控权限监控、剪贴板、截屏基准）
tspi-phone doctor --json

# 极速查询设备状态（亮屏/锁屏/前台包名/Activity/FLAG_SECURE）
tspi-phone state --json

# 一站式低上下文感知（状态 + #ref 控件列表 + 压缩截图）
tspi-phone observe -o /tmp/phone_view.jpg --max-width 540 --json

# 极速截屏（自动启用 fastcap，退出清理零残留）
tspi-phone screenshot -o /tmp/screen.jpg --max-width 540 --json

# 触控 / 双击 / 长按 / 滑动 / 拖拽 / 按键组合 / 中文输入 / 剪贴板
tspi-phone tap --x 0.5 --y 0.5 --normalized --json
tspi-phone double-tap --x 0.5 --y 0.5 --normalized --json
tspi-phone swipe --direction up --json
tspi-phone drag --x1 0.2 --y1 0.5 --x2 0.8 --y2 0.5 --normalized --json
tspi-phone key home --json
tspi-phone key-combo ctrl a --json
tspi-phone input "你好，泰山派RK3576！" --restore-clipboard --json
tspi-phone clipboard get --json

# 系统快捷原子操作（设置直达 / URL / 全局搜索 / 通知栏 / 设备只读状态）
tspi-phone open setting bluetooth --json
tspi-phone open search --json
tspi-phone open url "https://example.com" --json
tspi-phone statusbar collapse --json
tspi-phone sysinfo --json

# L0 快通道直达指令（Stage 2 语音直通同款接口）
tspi-phone fastpath "scroll_down" --json
tspi-phone fastpath "open:settings" --json
tspi-phone fastpath "setting:wifi" --json

# 启动低上下文 MCP Server（stdio）
tspi-phone mcp
```

### 2. Python SDK

```python
from tspi_phone import PhoneConfig, PhoneController, FastPathRouter, TaskController

with PhoneController(PhoneConfig()) as phone:
    # 1) 快速状态与一站式低上下文感知
    obs = phone.observe(include_screenshot=True, ui_mode="full")
    print(obs.state.package, obs.state.locked, len(obs.ui.elements) if obs.ui else 0)

    # 2) 按 #ref 点击并输入中文（自动经过 ActionGuard 护栏检查）
    phone.tap_ref(1)
    phone.input_text("打开蓝牙设置")

    # 3) Stage-2 就绪：L0 快通道 + 可抢占中断任务
    tasks = TaskController()
    router = FastPathRouter(phone, task_controller=tasks)
    router.execute("back")
# 退出 with 时自动清理手机端 fastcap 临时文件并释放文件锁
```

### 3. 接入板端 Agent（MCP Server）

- **Antigravity CLI (`agy`)**：
  ```bash
  agy mcp add --env ADB_LOCAL_TRANSPORT_MAX_PORT=0 tspi_phone ~/.local/bin/tspi-phone mcp
  agy mcp list
  ```
- **Codex (`~/.codex/config.toml`)**：
  ```toml
  [mcp_servers.tspi_phone]
  command = "tspi-phone"
  args = ["mcp"]
  ```

提供 15 个精简低上下文 MCP 工具：`phone_status`（含可选电量/网络/音量与零截图 IME 焦点检测）、`phone_observe`（含 `ui_epoch`/`ui_hash`/`sparse`）、`phone_observe_roi`（原生分辨率局部 ROI 裁剪放大）、`phone_tap`（单击/双击/长按 + `observe_after='diff'`）、`phone_swipe`（滑动/滚动/拖拽 + `observe_after='diff'`）、`phone_input`、`phone_key`（单键/组合键）、`phone_clipboard`、`phone_app`（应用启停列表/白名单 Deep-Link/Android 16 AppFunctions/URL/设置直达/全局搜索/通知栏）、`phone_plan`（受控 2–5 步微计划 + 5 条安全铁律）、`phone_scroll_find`（板端本地滚动查找）、`phone_collect_list`（板端分页聚合去重）、`phone_wait`、`phone_fastpath`（异步无锁急停）、`phone_doctor`。详见 [docs/mcp_instructions.md](docs/mcp_instructions.md) 与 [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)。

---

## 仓库边界与严苛审阅规范

- **仓库边界（Stage-1 引擎冻结）**：本仓库（`src/tspi_phone/`）严格定位为 **Stage-1 底层手机操控引擎**（ADB 传输、感知/执行原语、安全护栏、CLI 与 MCP），当前暂停横向功能扩张，优先由上游 Stage-2 全双工语音仓（`liveFullDuplexRK3576drivePhone`）以进程内 `PhoneController` 实机消化现有能力；上层 Agent 运行时与可选 RK3576 NPU/视觉 Sidecar 均独立分仓，**绝不合入 `src/tspi_phone/`**。（注：PR #8 曾引入的实验性跨进程 `PhoneDaemon` / `tspi-phone daemon` 已在收敛 PR #10 精简剥离。）
- **开发与双线程对抗审阅规范**：严格遵循 [AGENTS.md](AGENTS.md) 中的开发与审阅流程：
  - 初版基线位于 `main`；后续非平凡改动一律新建分支并提 PR，禁止直接推送 `main`；
  - 每个 PR 必须依次经过两个**全新独立 Gemini 4 Neon 线程（`Reviewer 1` → 独立复核 `Reviewer 2`）**的对抗式审阅（支持授权执行独立、非破坏性真机实测），待双方明确零异议后，由 **`Reviewer 1`** 执行 **Squash 合并并删除分支**。

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
