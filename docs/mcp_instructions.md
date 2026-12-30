# `tspi_phone` MCP Instructions (TaishanPi RK3576 Android Control Engine)

1. **Observe First, Act by `#ref`**:
   - Call `phone_observe` once to get compact device state, `#ref`-indexed interactive UI elements (pruned and token-budgeted), and a fast downscaled JPEG preview (`<= 96 KiB`).
   - Prefer `phone_tap(ref=...)` or `phone_input(ref=..., text=...)` over raw pixel coordinates whenever a matching `#ref` exists.
   - Clients that offload MCP image blocks to disk (e.g. `agy`) should pass `return_image=false` and inspect `screenshot.path` directly via `read_file`.
2. **Fast State & L0 Shortcuts**:
   - Use `phone_status` (`~60-150 ms`) when you only need screen on/off, lock state, foreground package/activity, or `flag_secure`.
   - Use `phone_fastpath` for immediate navigation/media/scroll/open-app/stop commands (`back`, `home`, `scroll_down`, `scroll_up`, `open:settings`, `stop`).
3. **Chinese & Unicode Input**:
   - Pass Chinese/UTF-8 strings directly to `phone_input(text="...")` (never try raw shell `input text` on non-ASCII; Android 16 crashes with NPE). The engine handles `ADBKeyboard` or native Android 14–16 clipboard+paste automatically.
4. **Payment & Sensitive-Screen Safety Guardrail**:
   - Payment, banking, password, biometric, `FLAG_SECURE`, and destructive screens are blocked by default and return `blocked=true` with a single-use `confirm_token` (60s TTL).
   - **NEVER guess or bypass `confirm_token`**: pause, explain the pending action and screen context to the human, and only retry with `confirm_token` after explicit human confirmation.
   - Safe escape keys (`phone_key(key="back"|"home"|"sleep")`) are always permitted.
5. **Zero-Residue Lifecycle**:
   - Idle sessions automatically remove temporary on-phone `fastcap` binaries and close sockets after timeout and on exit.
