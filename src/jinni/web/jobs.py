"""后台托管作业调度器（无 schema 变更，审计流水同步写入 events 表）。"""

from __future__ import annotations

import contextlib
import json
import secrets
import threading
from collections import OrderedDict
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal

from jinni.common.clock import SystemClock
from jinni.common.idgen import encode_ulid
from jinni.ledger.writer import Writer
from jinni.report.render import CredentialLeakError, assert_no_credentials

JobStatus = Literal[
    "QUEUED",
    "RUNNING",
    "COMPLETED",
    "DEGRADED",
    "BLOCKED",
    "FAILED",
    "CANCELLED",
]
_TERMINAL_STATES: frozenset[str] = frozenset(
    {"COMPLETED", "DEGRADED", "BLOCKED", "FAILED", "CANCELLED"}
)


def _classify_job_outcome(res: dict[str, Any]) -> tuple[JobStatus, str, str, str | None]:
    """根据 runner 返回摘要细分终态，防止降级或阻塞被误报为 COMPLETED。"""
    payload = res.get("summary") if isinstance(res.get("summary"), dict) else res
    if not isinstance(payload, dict):
        payload = res
    outcome = str(payload.get("outcome") or res.get("outcome") or "")
    outcome_source = str(payload.get("outcome_source") or res.get("outcome_source") or "")
    audit_mode = str(payload.get("audit_mode") or res.get("audit_mode") or "")
    used_fallback = bool(payload.get("used_fallback") or res.get("used_fallback"))
    degraded_flag = bool(payload.get("degraded") or res.get("degraded"))

    if (
        audit_mode == "offline_fallback"
        or used_fallback
        or degraded_flag
        or outcome in ("DEGRADED_LLM", "DEGRADED_EGRESS")
        or outcome_source in ("fallback", "degraded")
    ):
        reason = str(
            payload.get("degraded_reason")
            or payload.get("fallback_reason")
            or res.get("degraded_reason")
            or res.get("fallback_reason")
            or payload.get("summary")
            or res.get("summary")
            or "模型或网络降级，本次取证未完整完成"
        )[:200]
        return ("DEGRADED", "degraded", reason, reason)

    if outcome in ("BLOCKED_NEEDS_INPUT", "BLOCKED_NEED_APPROVAL"):
        blocker = payload.get("blocker") or res.get("blocker")
        detail = blocker.get("detail") if isinstance(blocker, dict) else None
        reason = str(
            detail
            or payload.get("summary")
            or res.get("summary")
            or "任务已阻塞，等待补充输入或人工审批"
        )[:200]
        return ("BLOCKED", "blocked", reason, reason)

    if outcome == "FAILED":
        reason = str(
            payload.get("summary")
            or res.get("summary")
            or payload.get("error")
            or res.get("error")
            or "托管执行失败"
        )[:200]
        return ("FAILED", "failed", reason, reason)

    return ("COMPLETED", "completed", "托管执行已完成", None)


class JobCancelledError(RuntimeError):
    """作业已被用户协同取消。"""


class JobHandle:
    """传递给后台运行器的进度与取消控制句柄。"""

    def __init__(
        self,
        manager: JobManager,
        job_id: str,
        cancel_event: threading.Event,
    ) -> None:
        self._manager = manager
        self.job_id = job_id
        self._cancel_event = cancel_event

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def check_cancelled(self) -> None:
        if self._cancel_event.is_set():
            raise JobCancelledError("Job cancelled by user")

    def update(self, stage: str, progress: int, message: str) -> None:
        self.check_cancelled()
        self._manager._update_progress(self.job_id, stage=stage, progress=progress, message=message)

    def drain_hints(self) -> list[str]:
        return self._manager.drain_hints(self.job_id)


class JobManager:
    """有界线程池后台作业管理器（最多保留最近 100 条作业状态）。"""

    def __init__(
        self,
        db_path: Path | str,
        *,
        canaries: Callable[[], Sequence[str]] | Sequence[str] = (),
        max_workers: int = 2,
        max_history: int = 100,
    ) -> None:
        self._db_path = Path(db_path)
        self._canaries_src = canaries
        self._max_history = max(10, max_history)
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._cancel_events: dict[str, threading.Event] = {}
        self._hints: dict[str, list[str]] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, max_workers),
            thread_name_prefix="jinni-job",
        )
        self._closed = False

    def _canaries(self) -> tuple[str, ...]:
        raw = self._canaries_src() if callable(self._canaries_src) else self._canaries_src
        return tuple(s for s in raw if s)

    def _scan_obj(self, value: Any) -> None:
        secrets = self._canaries()
        if isinstance(value, str):
            assert_no_credentials(value, canaries=secrets)
        elif isinstance(value, dict):
            for k, v in value.items():
                self._scan_obj(k)
                self._scan_obj(v)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._scan_obj(item)

    def _record_event(self, task_id: str, job_id: str, kind: str, payload: dict[str, Any]) -> None:
        self._scan_obj(payload)
        now = SystemClock().now_ms()
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with contextlib.suppress(Exception), Writer(self._db_path) as writer:
            writer.run(
                lambda conn: conn.execute(
                    "INSERT INTO events(task_id,ts,kind,ref_id,payload) VALUES (?,?,?,?,?)",
                    (task_id, now, kind, job_id, encoded),
                ),
                name=f"job.{kind.lower()}",
            )

    def _update_progress(self, job_id: str, *, stage: str, progress: int, message: str) -> None:
        self._scan_obj({"stage": stage, "message": message})
        now = SystemClock().now_ms()
        clamped = max(0, min(100, int(progress)))
        with self._lock:
            entry = self._jobs.get(job_id)
            if entry is None or entry["status"] in _TERMINAL_STATES:
                return
            entry["stage"] = stage
            entry["progress"] = clamped
            entry["message"] = message
            entry["updated_at"] = now

    def submit(
        self,
        task_id: str,
        kind: str,
        runner: Callable[[JobHandle], dict[str, Any]],
    ) -> dict[str, Any]:
        clock = SystemClock()
        now = clock.now_ms()
        job_id = f"job_{encode_ulid(now, secrets.randbits(80))}"
        cancel_ev = threading.Event()
        job: dict[str, Any] = {
            "job_id": job_id,
            "task_id": task_id,
            "kind": kind,
            "status": "QUEUED",
            "stage": "queued",
            "progress": 0,
            "message": "已入队等待执行",
            "result": None,
            "error": None,
            "created_at": now,
            "updated_at": now,
        }
        with self._lock:
            if self._closed:
                raise RuntimeError("JobManager is shut down")
            self._jobs[job_id] = job
            self._cancel_events[job_id] = cancel_ev
            self._hints[job_id] = []
            while len(self._jobs) > self._max_history:
                old_id, _ = self._jobs.popitem(last=False)
                self._cancel_events.pop(old_id, None)
                self._hints.pop(old_id, None)
            snapshot = dict(job)

        self._record_event(task_id, job_id, "JOB_QUEUED", {"job_id": job_id, "kind": kind})

        def _run() -> None:
            if cancel_ev.is_set():
                self._record_event(
                    task_id, job_id, "JOB_CANCELLED", {"job_id": job_id, "kind": kind}
                )
                ts_c = SystemClock().now_ms()
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["status"] = "CANCELLED"
                        cur["stage"] = "cancelled"
                        cur["message"] = "作业在启动前已取消"
                        cur["updated_at"] = ts_c
                return

            self._record_event(task_id, job_id, "JOB_STARTED", {"job_id": job_id, "kind": kind})
            ts_s = SystemClock().now_ms()
            with self._lock:
                cur = self._jobs.get(job_id)
                if cur is not None:
                    cur["status"] = "RUNNING"
                    cur["stage"] = "running"
                    cur["progress"] = 10
                    cur["message"] = "托管执行已启动"
                    cur["updated_at"] = ts_s

            handle = JobHandle(self, job_id, cancel_ev)
            try:
                res = runner(handle)
                self._scan_obj(res)
                if cancel_ev.is_set():
                    raise JobCancelledError("Job cancelled during execution")
                final_status, final_stage, final_msg, final_err = _classify_job_outcome(res)
                event_kind = {
                    "COMPLETED": "JOB_COMPLETED",
                    "DEGRADED": "JOB_DEGRADED",
                    "BLOCKED": "JOB_BLOCKED",
                    "FAILED": "JOB_FAILED",
                }[final_status]
                self._record_event(
                    task_id,
                    job_id,
                    event_kind,
                    {"job_id": job_id, "kind": kind, "summary": res},
                )
                ts_ok = SystemClock().now_ms()
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["status"] = final_status
                        cur["stage"] = final_stage
                        cur["progress"] = 100
                        cur["message"] = final_msg
                        cur["result"] = res
                        cur["error"] = final_err
                        cur["updated_at"] = ts_ok
            except JobCancelledError:
                self._record_event(
                    task_id, job_id, "JOB_CANCELLED", {"job_id": job_id, "kind": kind}
                )
                ts_c = SystemClock().now_ms()
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["status"] = "CANCELLED"
                        cur["stage"] = "cancelled"
                        cur["message"] = "作业已取消"
                        cur["updated_at"] = ts_c
            except CredentialLeakError:
                self._record_event(
                    task_id,
                    job_id,
                    "JOB_FAILED",
                    {"job_id": job_id, "kind": kind, "error": "credential_check_blocked"},
                )
                ts_err = SystemClock().now_ms()
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["status"] = "FAILED"
                        cur["stage"] = "failed"
                        cur["message"] = "输出触发凭据脱敏拦截"
                        cur["error"] = "Output blocked by credential check"
                        cur["updated_at"] = ts_err
            except Exception as exc:
                err_name = type(exc).__name__
                err_msg = f"{err_name}: {str(exc)[:180]}"
                with contextlib.suppress(CredentialLeakError):
                    self._scan_obj(err_msg)
                self._record_event(
                    task_id,
                    job_id,
                    "JOB_FAILED",
                    {"job_id": job_id, "kind": kind, "error": err_name},
                )
                ts_err = SystemClock().now_ms()
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["status"] = "FAILED"
                        cur["stage"] = "failed"
                        cur["message"] = "托管执行失败，请检查任务与配置"
                        cur["error"] = err_name
                        cur["updated_at"] = ts_err

        self._executor.submit(_run)
        return snapshot

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._jobs.get(job_id)
            return dict(item) if item is not None else None

    def list_jobs(self, task_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                dict(j)
                for j in reversed(self._jobs.values())
                if task_id is None or j["task_id"] == task_id
            ]
            return items

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            ev = self._cancel_events.get(job_id)
            if job is None or ev is None or job["status"] in _TERMINAL_STATES:
                return False
            ev.set()
            if job["status"] == "QUEUED":
                job["status"] = "CANCELLED"
                job["stage"] = "cancelled"
                job["message"] = "已请求取消"
                job["updated_at"] = SystemClock().now_ms()
            return True

    def push_hint(self, job_id: str, hint: str) -> bool:
        """为运行中的作业实时追加提示词，下一轮主循环消费。"""
        text = str(hint or "").strip()[:500]
        if not text:
            raise ValueError("hint cannot be empty")
        self._scan_obj(text)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] in _TERMINAL_STATES:
                return False
            self._hints.setdefault(job_id, []).append(text)
            task_id = str(job["task_id"])
        self._record_event(task_id, job_id, "JOB_HINT", {"job_id": job_id, "hint": text})
        return True

    def drain_hints(self, job_id: str) -> list[str]:
        with self._lock:
            items = list(self._hints.get(job_id, ()))
            if job_id in self._hints:
                self._hints[job_id] = []
            return items

    def shutdown(self, *, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for ev in self._cancel_events.values():
                ev.set()
        self._executor.shutdown(wait=wait)
