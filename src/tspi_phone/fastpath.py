"""Stage-2 ready L0 Fast-Path deterministic command router (<150 ms bypass of LLM loop)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .system_ops import SETTING_ACTIONS, resolve_setting_action
from .tasks import CancellationToken, TaskController

if TYPE_CHECKING:
    from .controller import PhoneController

# Common Chinese & English app aliases -> Android package name (override/extend via register_app_alias)
DEFAULT_APP_ALIASES: dict[str, str] = {
    "settings": "com.android.settings",
    "设置": "com.android.settings",
    "wechat": "com.tencent.mm",
    "微信": "com.tencent.mm",
    "alipay": "com.eg.android.AlipayGphone",
    "支付宝": "com.eg.android.AlipayGphone",
    "camera": "com.oplus.camera",
    "相机": "com.oplus.camera",
    "chrome": "com.android.chrome",
    "browser": "com.heytap.browser",
    "浏览器": "com.heytap.browser",
    "clock": "com.coloros.alarmclock",
    "闹钟": "com.coloros.alarmclock",
    "时钟": "com.coloros.alarmclock",
    "calculator": "com.coloros.calculator",
    "计算器": "com.coloros.calculator",
    "calendar": "com.coloros.calendar",
    "日历": "com.coloros.calendar",
    "gallery": "com.coloros.gallery3d",
    "相册": "com.coloros.gallery3d",
    "files": "com.coloros.filemanager",
    "文件管理": "com.coloros.filemanager",
    "notes": "com.coloros.note",
    "便签": "com.coloros.note",
    "messages": "com.android.mms",
    "短信": "com.android.mms",
    "contacts": "com.android.contacts",
    "联系人": "com.android.contacts",
    "bilibili": "tv.danmaku.bili",
    "b站": "tv.danmaku.bili",
    "哔哩哔哩": "tv.danmaku.bili",
    "douyin": "com.ss.android.ugc.aweme",
    "抖音": "com.ss.android.ugc.aweme",
    "taobao": "com.taobao.taobao",
    "淘宝": "com.taobao.taobao",
    "jd": "com.jingdong.app.mall",
    "京东": "com.jingdong.app.mall",
    "meituan": "com.sankuai.meituan",
    "美团": "com.sankuai.meituan",
    "amap": "com.autonavi.minimap",
    "gaode": "com.autonavi.minimap",
    "高德": "com.autonavi.minimap",
    "高德地图": "com.autonavi.minimap",
    "netease_music": "com.netease.cloudmusic",
    "网易云音乐": "com.netease.cloudmusic",
    "qqmusic": "com.tencent.qqmusic",
    "qq音乐": "com.tencent.qqmusic",
    "wallet": "com.finshell.wallet",
    "钱包": "com.finshell.wallet",
}

_EXACT_COMMAND_MAP: dict[str, tuple[str, dict[str, Any]]] = {
    # Emergency interruption / barge-in
    "stop": ("interrupt", {}),
    "cancel": ("interrupt", {}),
    "abort": ("interrupt", {}),
    "停": ("interrupt", {}),
    "停下": ("interrupt", {}),
    "停止": ("interrupt", {}),
    "别动": ("interrupt", {}),
    "取消": ("interrupt", {}),
    "等一下": ("interrupt", {}),
    "先停": ("interrupt", {}),
    "先停下": ("interrupt", {}),
    "住手": ("interrupt", {}),
    "别操作了": ("interrupt", {}),
    # Navigation
    "back": ("key", {"key": "back"}),
    "返回": ("key", {"key": "back"}),
    "后退": ("key", {"key": "back"}),
    "home": ("key", {"key": "home"}),
    "桌面": ("key", {"key": "home"}),
    "回到桌面": ("key", {"key": "home"}),
    "回桌面": ("key", {"key": "home"}),
    "返回桌面": ("key", {"key": "home"}),
    "主页": ("key", {"key": "home"}),
    "回到主页": ("key", {"key": "home"}),
    "回主页": ("key", {"key": "home"}),
    "recents": ("key", {"key": "recents"}),
    "recent": ("key", {"key": "recents"}),
    "多任务": ("key", {"key": "recents"}),
    "最近任务": ("key", {"key": "recents"}),
    # Screen power
    "wake": ("key", {"key": "wake"}),
    "wakeup": ("key", {"key": "wake"}),
    "亮屏": ("key", {"key": "wake"}),
    "唤醒": ("key", {"key": "wake"}),
    "sleep": ("key", {"key": "sleep"}),
    "锁屏": ("key", {"key": "sleep"}),
    "息屏": ("key", {"key": "sleep"}),
    "熄屏": ("key", {"key": "sleep"}),
    # Volume & Media
    "volume_up": ("key", {"key": "volume_up"}),
    "vol_up": ("key", {"key": "volume_up"}),
    "大声": ("key", {"key": "volume_up"}),
    "大声点": ("key", {"key": "volume_up"}),
    "大声一点": ("key", {"key": "volume_up"}),
    "音量加": ("key", {"key": "volume_up"}),
    "音量调大": ("key", {"key": "volume_up"}),
    "音量大点": ("key", {"key": "volume_up"}),
    "音量大一点": ("key", {"key": "volume_up"}),
    "音量调大一点": ("key", {"key": "volume_up"}),
    "音量调大点": ("key", {"key": "volume_up"}),
    "声音大点": ("key", {"key": "volume_up"}),
    "声音大一点": ("key", {"key": "volume_up"}),
    "声音调大": ("key", {"key": "volume_up"}),
    "声音调大一点": ("key", {"key": "volume_up"}),
    "调大音量": ("key", {"key": "volume_up"}),
    "调大声音": ("key", {"key": "volume_up"}),
    "增大音量": ("key", {"key": "volume_up"}),
    "音量加大": ("key", {"key": "volume_up"}),
    "volume_down": ("key", {"key": "volume_down"}),
    "vol_down": ("key", {"key": "volume_down"}),
    "小声": ("key", {"key": "volume_down"}),
    "小声点": ("key", {"key": "volume_down"}),
    "小声一点": ("key", {"key": "volume_down"}),
    "音量减": ("key", {"key": "volume_down"}),
    "音量调小": ("key", {"key": "volume_down"}),
    "音量小点": ("key", {"key": "volume_down"}),
    "音量小一点": ("key", {"key": "volume_down"}),
    "音量调小一点": ("key", {"key": "volume_down"}),
    "音量调小点": ("key", {"key": "volume_down"}),
    "声音小点": ("key", {"key": "volume_down"}),
    "声音小一点": ("key", {"key": "volume_down"}),
    "声音调小": ("key", {"key": "volume_down"}),
    "声音调小一点": ("key", {"key": "volume_down"}),
    "调小音量": ("key", {"key": "volume_down"}),
    "调小声音": ("key", {"key": "volume_down"}),
    "减小音量": ("key", {"key": "volume_down"}),
    "音量减小": ("key", {"key": "volume_down"}),
    "mute": ("key", {"key": "mute"}),
    "静音": ("key", {"key": "mute"}),
    "play_pause": ("key", {"key": "media_play_pause"}),
    "media_play_pause": ("key", {"key": "media_play_pause"}),
    "暂停": ("key", {"key": "media_play_pause"}),
    "继续播放": ("key", {"key": "media_play_pause"}),
    "next": ("key", {"key": "media_next"}),
    "media_next": ("key", {"key": "media_next"}),
    "下一首": ("key", {"key": "media_next"}),
    "prev": ("key", {"key": "media_prev"}),
    "media_prev": ("key", {"key": "media_prev"}),
    "上一首": ("key", {"key": "media_prev"}),
    # Scrolling & short-video feeds (`direction="down"` scrolls content down = finger swipes up = next video)
    "scroll_down": ("swipe", {"direction": "down"}),
    "下滑": ("swipe", {"direction": "down"}),
    "往下滑": ("swipe", {"direction": "down"}),
    "往下翻": ("swipe", {"direction": "down"}),
    "下一页": ("swipe", {"direction": "down"}),
    "下一个": ("swipe", {"direction": "down"}),
    "下一个视频": ("swipe", {"direction": "down"}),
    "下个视频": ("swipe", {"direction": "down"}),
    "刷下一个": ("swipe", {"direction": "down"}),
    "下一条": ("swipe", {"direction": "down"}),
    "下一条视频": ("swipe", {"direction": "down"}),
    "换一个": ("swipe", {"direction": "down"}),
    "滑下一个": ("swipe", {"direction": "down"}),
    "next_video": ("swipe", {"direction": "down"}),
    "scroll_up": ("swipe", {"direction": "up"}),
    "上滑": ("swipe", {"direction": "up"}),
    "往上滑": ("swipe", {"direction": "up"}),
    "往上翻": ("swipe", {"direction": "up"}),
    "上一页": ("swipe", {"direction": "up"}),
    "上一个": ("swipe", {"direction": "up"}),
    "上一个视频": ("swipe", {"direction": "up"}),
    "上个视频": ("swipe", {"direction": "up"}),
    "刷上一个": ("swipe", {"direction": "up"}),
    "上一条": ("swipe", {"direction": "up"}),
    "上一条视频": ("swipe", {"direction": "up"}),
    "滑上一个": ("swipe", {"direction": "up"}),
    "prev_video": ("swipe", {"direction": "up"}),
    "scroll_left": ("swipe", {"direction": "left"}),
    "左滑": ("swipe", {"direction": "left"}),
    "往左滑": ("swipe", {"direction": "left"}),
    "scroll_right": ("swipe", {"direction": "right"}),
    "右滑": ("swipe", {"direction": "right"}),
    "往右滑": ("swipe", {"direction": "right"}),
    # Explicit double-tap center (e.g. Douyin double-tap like; generic "点个赞" stays with slow brain for #ref accuracy)
    "双击点赞": ("double_tap", {"x": 0.5, "y": 0.5, "normalized": True}),
    "双击屏幕": ("double_tap", {"x": 0.5, "y": 0.5, "normalized": True}),
    "double_tap": ("double_tap", {"x": 0.5, "y": 0.5, "normalized": True}),
    # System shade, search & quick read
    "notifications": ("statusbar", {"panel": "notifications"}),
    "通知栏": ("statusbar", {"panel": "notifications"}),
    "下拉通知栏": ("statusbar", {"panel": "notifications"}),
    "quick_settings": ("statusbar", {"panel": "settings"}),
    "控制中心": ("statusbar", {"panel": "settings"}),
    "collapse": ("statusbar", {"panel": "collapse"}),
    "收起通知栏": ("statusbar", {"panel": "collapse"}),
    "search": ("open_search", {}),
    "global_search": ("open_search", {}),
    "全局搜索": ("open_search", {}),
    "screen_state": ("state", {}),
    "状态": ("state", {}),
}

_OPEN_CMD_RE = re.compile(r"^(?:open[:\s]+|launch[:\s]+|打开\s*)(.+)$", re.IGNORECASE)
_SETTING_CMD_RE = re.compile(r"^setting[:\s]+(.+)$", re.IGNORECASE)
_VALID_APP_TARGET_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+(?:/[A-Za-z0-9_.$]+)?$"
)
_SPOKEN_PREFIX_RE = re.compile(
    r"^(?:麻烦你?|请你?|帮我|给我|帮忙|please\s+|can\s+you\s+|help\s+me\s+)\s*",
    re.IGNORECASE,
)
_SPOKEN_SUFFIX_RE = re.compile(
    r"\s*(?:一下|一哈|吧|呀|啊|呢|呗|哦|好吗|谢谢|\s+please)$",
    re.IGNORECASE,
)
_PUNCT_STRIP = " 。，！？!?.,;；"


def normalize_spoken_command(command: str) -> str:
    """Normalize ASR punctuation and strictly anchored polite prefixes/suffixes (never strips '把').

    Short-circuits immediately whenever an exact command in `_EXACT_COMMAND_MAP` is reached so
    phrases like `'等一下'` or `'请帮我等一下吧'` are never over-stripped into `'等'`.
    """
    s = (command or "").strip().strip(_PUNCT_STRIP)
    if not s or s.lower() in _EXACT_COMMAND_MAP:
        return s
    # Strip up to 2 polite prefixes, stopping as soon as an exact command matches
    for _ in range(2):
        nxt = _SPOKEN_PREFIX_RE.sub("", s, count=1).strip(_PUNCT_STRIP)
        if nxt and nxt != s:
            s = nxt
            if s.lower() in _EXACT_COMMAND_MAP:
                return s
        else:
            break
    # Strip up to 2 polite suffixes, stopping as soon as an exact command matches
    for _ in range(2):
        nxt = _SPOKEN_SUFFIX_RE.sub("", s, count=1).strip(_PUNCT_STRIP)
        if nxt and nxt != s:
            s = nxt
            if s.lower() in _EXACT_COMMAND_MAP:
                return s
        else:
            break
    return s


def is_interrupt_command(command: str) -> bool:
    """Return True if `command` maps to an L0 emergency interrupt (used by lock-free MCP barge-in)."""
    cleaned = normalize_spoken_command(command)
    if not cleaned:
        return False
    entry = _EXACT_COMMAND_MAP.get(cleaned.lower())
    return entry is not None and entry[0] == "interrupt"


@dataclass(frozen=True)
class FastPathIntent:
    """Deterministic L0 intent parsed from a structured command or voice utterance."""

    action: str
    args: dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    matched_rule: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "args": dict(self.args),
            "raw": self.raw,
            "matched_rule": self.matched_rule,
        }


@dataclass(frozen=True)
class FastPathResult:
    """Execution result from `FastPathRouter`."""

    matched: bool
    executed: bool
    intent: FastPathIntent | None
    result: dict[str, Any]
    elapsed_ms: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "executed": self.executed,
            "intent": self.intent.as_dict() if self.intent else None,
            "result": self.result,
            "elapsed_ms": self.elapsed_ms,
        }


CustomFastPathMatcher = Callable[[str], FastPathIntent | None]


class FastPathRouter:
    """L0 low-latency deterministic router bypassing LLM planning for common smartphone actions.

    All mutating routes execute through `PhoneController` (preserving `ActionGuard` safety),
    while `"stop"` / `"cancel"` directly preempts `TaskController` without waiting on I/O locks.
    """

    def __init__(
        self,
        controller: "PhoneController",
        *,
        task_controller: TaskController | None = None,
        app_aliases: dict[str, str] | None = None,
    ) -> None:
        self._controller = controller
        self._task_controller = task_controller
        self._aliases: dict[str, str] = {k.lower(): v for k, v in DEFAULT_APP_ALIASES.items()}
        if app_aliases:
            for k, v in app_aliases.items():
                self._aliases[k.strip().lower()] = v.strip()
        self._custom_matchers: list[CustomFastPathMatcher] = []

    def register_app_alias(self, alias: str, package: str) -> None:
        self._aliases[alias.strip().lower()] = package.strip()

    def resolve_app_alias(self, name: str) -> str:
        key = name.strip().lower()
        return self._aliases.get(key, name.strip())

    def register_matcher(self, matcher: CustomFastPathMatcher) -> None:
        """Plug in a custom Stage-2 L0 matcher evaluated before built-in rules."""
        self._custom_matchers.append(matcher)

    def _is_parameterized_setting(self, target: str) -> bool:
        """True for settings requiring extra parameters (e.g. `app_details` needs `package`)."""
        low = target.strip().lower()
        if not low or low in self._aliases:
            return False
        candidates = [low]
        for suffix in ("设置", " settings", " setting"):
            if low.endswith(suffix):
                stem = low[: -len(suffix)].strip()
                if stem:
                    candidates.append(stem)
        return any(
            SETTING_ACTIONS.get(c) == "android.settings.APPLICATION_DETAILS_SETTINGS"
            or c == "android.settings.application_details_settings"
            for c in candidates
        )

    def _match_open_setting_alias(self, target: str) -> str | None:
        """Match natural setting targets like '蓝牙' / '蓝牙设置' / 'wifi settings' (excluding generic/parameterized ones)."""
        low = target.strip().lower()
        if not low or low in ("settings", "设置") or low in self._aliases:
            return None

        def _is_direct_sub_setting(key: str) -> bool:
            action = SETTING_ACTIONS.get(key)
            return action is not None and action not in (
                "android.settings.SETTINGS",
                "android.settings.APPLICATION_DETAILS_SETTINGS",
            )

        if _is_direct_sub_setting(low):
            return low
        for suffix in ("设置", " settings", " setting"):
            if low.endswith(suffix):
                stem = low[: -len(suffix)].strip()
                if stem and _is_direct_sub_setting(stem):
                    return stem
        return None

    def match(self, command: str) -> FastPathIntent | None:
        """Deterministically match a command or short spoken utterance to an L0 intent."""
        raw = (command or "").strip()
        if not raw:
            return None
        # Try bare punctuation-stripped form first, then polite-filler normalized spoken form
        bare = raw.strip(_PUNCT_STRIP)
        cleaned = normalize_spoken_command(raw)
        candidates = [bare] if bare == cleaned else [bare, cleaned]

        for fn in self._custom_matchers:
            for cand in candidates:
                hit = fn(cand)
                if hit is not None:
                    return hit

        for cand in candidates:
            low = cand.lower()
            if low in _EXACT_COMMAND_MAP:
                action, args = _EXACT_COMMAND_MAP[low]
                return FastPathIntent(action=action, args=dict(args), raw=raw, matched_rule=f"exact:{low}")

        for cand in candidates:
            ms = _SETTING_CMD_RE.match(cand)
            if ms:
                setting_name = ms.group(1).strip()
                if setting_name:
                    if self._is_parameterized_setting(setting_name):
                        return None
                    try:
                        resolve_setting_action(setting_name)
                    except ValueError:
                        # Unrecognized target (or trailing polite filler on `bare`): try next candidate / fall through
                        continue
                    return FastPathIntent(
                        action="open_setting",
                        args={"setting": setting_name},
                        raw=raw,
                        matched_rule="prefix:setting",
                    )

            m = _OPEN_CMD_RE.match(cand)
            if m:
                target = m.group(1).strip()
                if target:
                    if self._is_parameterized_setting(target):
                        return None
                    setting_hit = self._match_open_setting_alias(target)
                    if setting_hit is not None:
                        return FastPathIntent(
                            action="open_setting",
                            args={"setting": setting_hit},
                            raw=raw,
                            matched_rule="prefix:open_setting",
                        )
                    # Guard against greedy free-form utterances (e.g. "帮我打开微信给张三发消息"):
                    # only launch via L0 when target is a registered alias or valid pkg / pkg/.Activity.
                    if target.lower() in self._aliases or _VALID_APP_TARGET_RE.match(target):
                        pkg = self.resolve_app_alias(target)
                        return FastPathIntent(
                            action="launch_app",
                            args={"app": pkg, "alias": target},
                            raw=raw,
                            matched_rule="prefix:open",
                        )
        return None

    def execute(
        self,
        command: str,
        *,
        confirm_token: str | None = None,
        cancel_token: CancellationToken | None = None,
    ) -> FastPathResult:
        """Match and execute an L0 fast-path command directly."""
        t0 = time.perf_counter()
        intent = self.match(command)
        if intent is None:
            return FastPathResult(
                matched=False,
                executed=False,
                intent=None,
                result={"reason": "no_l0_match"},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if intent.action == "interrupt":
            interrupted = self._task_controller.interrupt("l0_fastpath_stop") if self._task_controller else False
            return FastPathResult(
                matched=True,
                executed=True,
                intent=intent,
                result={"interrupted": interrupted},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if intent.action == "key":
            res = self._controller.key(
                intent.args["key"],
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "swipe":
            res = self._controller.swipe(
                direction=intent.args["direction"],
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "double_tap":
            res = self._controller.double_tap(
                x=intent.args["x"],
                y=intent.args["y"],
                normalized=bool(intent.args.get("normalized", True)),
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "launch_app":
            res = self._controller.launch_app(
                intent.args["app"],
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "statusbar":
            res = self._controller.statusbar(
                panel=intent.args.get("panel", "notifications"),
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "open_search":
            res = self._controller.open_global_search(
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "open_setting":
            res = self._controller.open_setting(
                intent.args["setting"],
                confirm_token=confirm_token,
                cancel_token=cancel_token,
            )
        elif intent.action == "state":
            res = self._controller.state(cancel_token=cancel_token).as_dict()
        else:
            return FastPathResult(
                matched=True,
                executed=False,
                intent=intent,
                result={"reason": f"unhandled_action:{intent.action}"},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        return FastPathResult(
            matched=True,
            executed=True,
            intent=intent,
            result=res,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
