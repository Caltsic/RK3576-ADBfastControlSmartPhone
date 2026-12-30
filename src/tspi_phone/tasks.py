"""Stage-2 ready interruptible task & preemption primitives (decoupled from voice/UI)."""

from __future__ import annotations

import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .exceptions import TaskCancelledError


@dataclass(frozen=True)
class TaskEvent:
    """Structured lifecycle event emitted by `TaskController` for external observers."""

    task_id: str
    kind: str  # started | step | guard_blocked | cancelled | completed | failed
    name: str
    timestamp: float
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "kind": self.kind,
            "name": self.name,
            "timestamp": self.timestamp,
            "detail": self.detail,
        }


TaskListener = Callable[[TaskEvent], None]


class CancellationToken:
    """Thread-safe cooperative + reactive cancellation token for in-flight phone tasks.

    Designed for Stage-2 full-duplex Live Voice barge-in: calling `cancel()` immediately
    sets the cancellation event, wakes any `sleep()` calls, and fires registered abort hooks
    (such as closing an active ADB TCP socket or killing an active subprocess).
    """

    def __init__(self, *, task_id: str = "", name: str = "") -> None:
        self.task_id = task_id or f"task_{secrets.token_hex(4)}"
        self.name = name
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str = ""
        self._next_handle: int = 1
        self._hooks: dict[int, Callable[[], None]] = {}
        self._terminal_emitted: bool = False

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason

    def check(self) -> None:
        """Raise `TaskCancelledError` immediately if this token has been cancelled."""
        if self._event.is_set():
            raise TaskCancelledError(
                f"Task {self.task_id} cancelled: {self.reason or 'cancelled'}",
                details={"task_id": self.task_id, "reason": self.reason or "cancelled"},
            )

    def sleep(self, seconds: float) -> None:
        """Sleep up to `seconds`, waking immediately and raising `TaskCancelledError` if cancelled."""
        if seconds <= 0.0:
            self.check()
            return
        if self._event.wait(timeout=seconds):
            self.check()

    def register_cancel_hook(self, callback: Callable[[], None]) -> int:
        """Register a callback to fire immediately upon cancellation."""
        fire_now = False
        with self._lock:
            handle = self._next_handle
            self._next_handle += 1
            if self._event.is_set():
                fire_now = True
            else:
                self._hooks[handle] = callback
        if fire_now:
            try:
                callback()
            except Exception:
                pass
        return handle

    def unregister_cancel_hook(self, handle: int) -> None:
        with self._lock:
            self._hooks.pop(handle, None)

    def cancel(self, reason: str = "cancelled") -> bool:
        """Cancel this token and invoke all registered abort hooks outside the lock."""
        with self._lock:
            if self._event.is_set():
                return False
            self._reason = reason
            self._event.set()
            callbacks = list(self._hooks.values())
            self._hooks.clear()

        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass
        return True


class TaskController:
    """Tracks and preempts active phone control tasks without blocking on device locks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_token: CancellationToken | None = None
        self._active_name: str = ""
        self._active_started: float = 0.0
        self._listeners: list[TaskListener] = []

    def add_listener(self, listener: TaskListener) -> None:
        with self._lock:
            if listener not in self._listeners:
                self._listeners.append(listener)

    def remove_listener(self, listener: TaskListener) -> None:
        with self._lock:
            if listener in self._listeners:
                self._listeners.remove(listener)

    def _emit(self, task_id: str, kind: str, name: str, detail: dict[str, Any] | None = None) -> None:
        ev = TaskEvent(
            task_id=task_id,
            kind=kind,
            name=name,
            timestamp=time.time(),
            detail=dict(detail or {}),
        )
        with self._lock:
            listeners = list(self._listeners)
        for fn in listeners:
            try:
                fn(ev)
            except Exception:
                pass

    @property
    def active_task(self) -> dict[str, Any] | None:
        with self._lock:
            if self._active_token is None:
                return None
            return {
                "task_id": self._active_token.task_id,
                "name": self._active_name,
                "cancelled": self._active_token.is_cancelled,
                "elapsed_sec": round(max(0.0, time.monotonic() - self._active_started), 3),
            }

    def _claim_terminal_emit(self, token: CancellationToken) -> tuple[bool, str]:
        """Atomically claim the single terminal event slot for `token` (caller must NOT hold lock)."""
        with self._lock:
            name = token.name or (self._active_name if self._active_token is token else "")
            if token._terminal_emitted:
                return False, name
            token._terminal_emitted = True
            return True, name

    def begin_task(self, name: str, *, preempt_current: bool = True) -> CancellationToken:
        """Start a new tracked task, optionally preempting any currently running task."""
        prev_token: CancellationToken | None = None
        token = CancellationToken(name=name)

        with self._lock:
            if preempt_current and self._active_token is not None and not self._active_token.is_cancelled:
                prev_token = self._active_token
            self._active_token = token
            self._active_name = name
            self._active_started = time.monotonic()

        if prev_token is not None:
            reason = f"preempted_by:{name}"
            if prev_token.cancel(reason=reason):
                should_emit, prev_name = self._claim_terminal_emit(prev_token)
                if should_emit:
                    self._emit(prev_token.task_id, "cancelled", prev_name, {"reason": reason})

        self._emit(token.task_id, "started", name)
        return token

    def interrupt(self, reason: str = "user_interrupt") -> bool:
        """Immediately interrupt the active task (lock-free w.r.t. PhoneController I/O)."""
        with self._lock:
            tok = self._active_token
        if tok is None:
            return False
        did_cancel = tok.cancel(reason=reason)
        if did_cancel:
            should_emit, tok_name = self._claim_terminal_emit(tok)
            if should_emit:
                self._emit(tok.task_id, "cancelled", tok_name, {"reason": reason})
        return did_cancel

    def emit_step(self, token: CancellationToken, step_name: str, detail: dict[str, Any] | None = None) -> None:
        self._emit(token.task_id, "step", step_name, detail)

    def finish_task(
        self,
        token: CancellationToken,
        *,
        status: str = "completed",
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            name = token.name or (self._active_name if self._active_token is token else "")
            if self._active_token is token:
                self._active_token = None
                self._active_name = ""
                self._active_started = 0.0
            if token._terminal_emitted:
                return
            token._terminal_emitted = True
        self._emit(token.task_id, status, name, detail)

    @contextmanager
    def run_task(self, name: str, *, preempt_current: bool = True) -> Iterator[CancellationToken]:
        """Context manager wrapping a cancellable task with automatic completion/failure events."""
        token = self.begin_task(name, preempt_current=preempt_current)
        try:
            yield token
            if token.is_cancelled:
                self.finish_task(token, status="cancelled", detail={"reason": token.reason})
            else:
                self.finish_task(token, status="completed")
        except TaskCancelledError as exc:
            self.finish_task(token, status="cancelled", detail={"reason": str(exc)})
            raise
        except Exception as exc:
            kind = "guard_blocked" if getattr(exc, "code", "") == "confirmation_required" else "failed"
            self.finish_task(token, status=kind, detail={"error": str(exc)})
            raise


def cancellable_sleep(cancel_token: Any | None, seconds: float) -> None:
    """Sleep up to `seconds`, waking immediately if `cancel_token` is cancelled."""
    if cancel_token is not None and hasattr(cancel_token, "sleep"):
        cancel_token.sleep(seconds)
    else:
        if cancel_token is not None and hasattr(cancel_token, "check"):
            cancel_token.check()
        if seconds > 0.0:
            time.sleep(seconds)
