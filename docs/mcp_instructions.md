# `tspi_phone` MCP Instructions (TaishanPi RK3576 Android Control Engine)

1. **Choose Shortest Path First**:
   - Prefer `phone_app(action='launch'|'open_setting'|'open_url'|'open_search')` or `phone_fastpath` over paging across launcher screens to find apps or settings.
2. **Observe First, Act by `#ref` or Normalized Coords**:
   - Call `phone_observe` once to get compact device state, `#ref`-indexed interactive UI elements (zero-idle `fastui` accessibility tree by default, pruned and token-budgeted), and a fast downscaled JPEG preview (`<= 96 KiB`).
   - Prefer `phone_tap(ref=...)` / `phone_input(ref=..., text=...)` over raw pixel coordinates; when targeting a point from a scaled image, pass `normalized=true` in `[0, 1]`.
   - If `ui.text_omitted` is `true` (degraded `dumpsys` fallback where Android omits `TextView`/`EditText` text) or `ui.sparse` is `true` (Canvas/video/Flutter/WebView with few or unlabeled accessibility nodes), do **not** assume the screen or input box is empty — call `phone_observe(include_screenshot=true, ui_mode="none")` or `phone_observe(include_screenshot=true, annotate_som=true)` and inspect `screenshot.path`.
   - Clients that offload MCP image blocks to disk (e.g. `agy`) should pass `return_image=false` and inspect `screenshot.path` directly via `read_file`.
3. **Full Core Primitives**:
   - Touch & gestures: `phone_tap` (`double_tap=true` or `long_press_ms>0`), `phone_swipe` (`direction`, coordinates, or `drag=true` for drag-and-drop), `phone_key` (single `key` or `keys=[...]` combo).
   - Text & clipboard: pass Chinese/UTF-8 strings directly to `phone_input` (never raw shell `input text` on non-ASCII; optional `restore_clipboard=true`), or use `phone_clipboard(action='get'|'set'|'clear')`.
   - Telemetry & wait: `phone_status(include_sysinfo=true)` reads battery/Wi-Fi/Bluetooth/volume without screenshots; `phone_wait(package/text)` waits interruptibly.
4. **Payment & Sensitive-Screen Safety Guardrail**:
   - Payment, banking, password, biometric, `FLAG_SECURE`, sensitive URI schemes (`tel:`/`sms:`/`alipays:`/`weixin:`), and sensitive system settings (`accessibility`/`developer`/`security`) are blocked by default and return `blocked=true` with a single-use `confirm_token` (60s TTL).
   - **NEVER guess or bypass `confirm_token`**: pause, explain the pending action and screen context to the human, and only retry with `confirm_token` after explicit human confirmation.
   - Safe escape keys (`phone_key(key="back"|"home"|"sleep")`) and `phone_app(action="statusbar", panel="collapse")` are always permitted.
5. **Zero-Residue Lifecycle**:
   - Idle sessions automatically remove temporary on-phone `fastcap` binaries and `fastui` DEX files and close sockets after timeout and on exit.
