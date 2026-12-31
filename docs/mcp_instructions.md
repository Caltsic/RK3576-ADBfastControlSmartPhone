# `tspi_phone` MCP Instructions (TaishanPi RK3576 Android Control Engine)

1. **Choose Shortest Path First**:
   - Prefer `phone_app(action='open_deeplink'|'launch'|'open_setting'|'open_url'|'open_search'|'app_functions')` or `phone_fastpath` over paging across launcher screens to find apps, settings, or in-app search pages.
   - Use `phone_app(action='list_deeplinks')` to inspect allowlisted 1-hop read-only/search deep-links (Amap, Bilibili, Taobao, Meituan, Douyin).
2. **Observe First, Then Atomic `Act-and-Diff`**:
   - Call `phone_observe` once to get compact device state, `#ref`-indexed interactive UI elements (with `ui_epoch`, `ui_hash`, and `sparse`), and a fast downscaled JPEG preview (`<= 96 KiB`).
   - On subsequent mutating calls (`phone_tap`, `phone_swipe`, `phone_input`, `phone_key`, `phone_app`), pass `observe_after="diff"` to receive the post-action state and compact UI delta in **one single round-trip** (cuts LLM turns by ~40–50%).
   - Prefer `phone_tap(ref=..., expected_epoch=...)` or `text`/`desc`/`res_id` locators over raw pixel coordinates; when targeting a point from a scaled image, pass `normalized=true` in `[0, 1]`.
   - If `ui.text_omitted` is `true`, `ui.sparse` is `true` (Canvas/Mini-Program/Flutter/WebView), or dense small text is unreadable in the 540px preview, call `phone_observe_roi(roi=[x1, y1, x2, y2], annotate_som=true)` for a native-resolution zoomed crop (`<= 96 KiB`).
   - Clients that offload MCP image blocks to disk (e.g. `agy`) should pass `return_image=false` and inspect `screenshot.path` directly via `read_file`.
3. **High-Leverage Local Primitives (Minimize LLM Turns)**:
   - **Controlled Speculative Micro-Plan (`phone_plan`)**: batch 2–3 deterministic non-destructive steps (hard cap 5), e.g. focus search box -> input Chinese query -> tap Search button. Never pass `confirm_token`, never use `#ref` in step index >= 1, and never place commit/submit/send/delete in non-final steps.
   - **Local Scroll & Aggregation (`phone_scroll_find`, `phone_collect_list`)**: run scroll loops locally on RK3576 (`~200 ms/swipe`) with hash-based end-of-list detection instead of round-tripping to the LLM per page.
   - **Full Core Primitives**: `phone_tap` (`double_tap=true` or `long_press_ms>0`), `phone_swipe` (`direction`, coords, or `drag=true`), `phone_key` (single `key` or `keys=[...]`), `phone_input` (Chinese/UTF-8 zero-APK clipboard+paste or ADBKeyboard), `phone_clipboard`, `phone_status(include_sysinfo=true, include_ime=true)` (zero-screenshot battery/Wi-Fi/BT/volume + IME focus/password/Enter action), `phone_wait`.
4. **Two-Tier `ActionGuard` Payment & Sensitive-Screen Safety Guardrail**:
   - **Tier-A full-screen lock**: `FLAG_SECURE`, Alipay/banking/wallet/permission-controller packages, sensitive activities, password fields, or critical modal text block ALL non-escape mutations.
   - **Tier-B action-scoped commit gate**: on checkout/payment pages, safe scrolling and resolved non-sensitive taps remain usable, while commit buttons (`立即支付`/`确认支付`/`付款`), generic confirm (`确定`/`确认`), blind coordinate taps, `Enter`, and `submit=true` are blocked fail-closed.
   - Blocked calls return `blocked=true` with a single-use `confirm_token` (60s TTL). **NEVER guess, batch, or bypass `confirm_token`**: pause, explain the pending action to the human, and retry that single action with `confirm_token` only after explicit human approval.
   - Safe escape keys (`phone_key(key="back"|"home"|"sleep")`) and `phone_app(action="statusbar", panel="collapse")` are always permitted.
5. **Zero-Residue Lifecycle & Async Preemption**:
   - `phone_fastpath(command="stop"|"停")` preempts in-flight `phone_wait`/`phone_plan`/`phone_scroll_find`/`phone_collect_list`/`phone_observe` immediately over async MCP stdio.
   - Idle sessions automatically remove temporary on-phone `fastcap` binaries and `fastui` DEX files and close sockets after timeout (while preserving `#ref` cache during an active 60s `confirm_token` window).
