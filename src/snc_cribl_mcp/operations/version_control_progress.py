"""Durable fleet accounting for a single-Leader commit/deploy job."""

from typing import Any

from .validation_errors import sanitize_exception_message
from .version_control_jobs import JobContext


class FleetJobProgress:
    """Translate workflow events into bounded job and target snapshots."""

    def __init__(self, context: JobContext, server: str) -> None:
        """Start with an unknown fleet count until the execution plan is built."""
        self.context = context
        self.server = server
        self.progress: dict[str, Any] = {
            "unit": "fleets",
            "total": None,
            "completed": 0,
            "failed": 0,
            "skipped": 0,
            "noop": 0,
            "succeeded": 0,
            "running": 1,
            "leader_total": 1,
            "leaders_completed": 0,
            "leaders_failed": 0,
            "current_server": server,
            "phase": "planning",
        }
        self.targets: dict[str, dict[str, Any]] = {}
        self._persist()

    def _persist(
        self,
        *,
        status: str = "running",
        target_details: dict[str, dict[str, Any]] | None = None,
        **detail: object,
    ) -> None:
        progress_snapshot = dict(self.progress)
        combined_details: dict[str, dict[str, Any]] = dict(target_details) if target_details else {}
        combined_details[self.server] = {
            "server": self.server,
            "status": status,
            "progress": progress_snapshot,
            **detail,
        }
        self.context.record_snapshot(progress=progress_snapshot, target_details=combined_details)

    async def event(self, event: dict[str, Any]) -> None:
        """Persist plan, current operation, terminal fleet, or Leader result."""
        kind = event["event"]
        updated_targets: dict[str, dict[str, Any]] = {}
        if kind == "planned":
            self.progress.update(total=len(event["targets"]), phase="executing")
            for target in event["targets"]:
                key = f"{target['product']}:{target['id']}"
                detail = {"target": target, "status": "pending"}
                self.targets[key] = detail
                updated_targets[key] = detail
        elif kind in {"running", "target_complete"}:
            key = f"{event['product']}:{event['group']}"
            self.progress.update(current_product=event["product"], current_group=event["group"], current_phase=event["phase"])
            detail = {**self.targets[key], "status": event["status"], "phase": event["phase"]}
            self.targets[key] = detail
            updated_targets[key] = detail
            if kind == "target_complete":
                status = str(event["status"])
                self.progress["completed"] += 1
                if status == "failed":
                    self.progress["failed"] += 1
                elif status.startswith("skipped") or status == "not_started":
                    self.progress["skipped"] += 1
                elif status == "noop":
                    self.progress["noop"] += 1
                else:
                    self.progress["succeeded"] += 1
        elif kind == "phase":
            self.progress.update(current_phase=event["phase"], current_group=None, current_product=None)
        elif kind == "finished":
            self.progress.update(
                running=0, phase="completed", leaders_completed=1, leaders_failed=int(event["status"] != "completed")
            )
            self._persist(
                status=event["status"],
                summary=event["summary"],
                errors=event["errors"],
                leader_commit=event.get("leader_commit"),
                push=event["push"],
            )
            return
        self._persist(target_details=updated_targets or None)

    def fail(self, exc: Exception) -> None:
        """Record preflight or unexpected failures without claiming work succeeded."""
        updated_targets: dict[str, dict[str, Any]] = {}
        for key, detail in self.targets.items():
            if detail["status"] in {"pending", "running", "awaiting_deploy"}:
                updated = {**detail, "status": "not_started"}
                self.targets[key] = updated
                updated_targets[key] = updated
                self.progress["completed"] += 1
                self.progress["skipped"] += 1
        self.progress.update(running=0, phase="failed", leaders_completed=1, leaders_failed=1)
        self._persist(
            status="failed",
            target_details=updated_targets or None,
            error={"type": type(exc).__name__, "message": sanitize_exception_message(exc)},
        )
