"""The queue of high-risk requests waiting for a human.

A request is frozen when it is made: its action and inputs get a fingerprint,
and only that exact call can run after approval. A yes is good once, and only
until it expires.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .environment import write_atomic

PENDING, APPROVED, DENIED, EXECUTED, FAILED, EXPIRED = (
    "pending", "approved", "denied", "executed", "failed", "expired",
)


def fingerprint(agent: str, action: str, params: dict[str, Any]) -> str:
    canonical = json.dumps({"agent": agent, "action": action, "params": params},
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


@dataclass
class ApprovalRequest:
    id: str
    agent: str
    action: str
    params: dict[str, Any]
    risk: str
    reason: str
    fingerprint: str
    created_at: str
    expires_at: str
    status: str = PENDING
    decided_by: str | None = None
    decided_at: str | None = None
    note: str | None = None
    preview: dict[str, Any] | None = None


class ApprovalStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return json.loads(self.path.read_text())

    def _save(self, items: list[dict[str, Any]]) -> None:
        write_atomic(self.path, json.dumps(items, indent=2) + "\n")

    def all(self) -> list[ApprovalRequest]:
        return [ApprovalRequest(**item) for item in self._load()]

    def get(self, request_id: str) -> ApprovalRequest | None:
        return next((r for r in self.all() if r.id == request_id), None)

    def pending(self) -> list[ApprovalRequest]:
        return [r for r in self.all() if r.status == PENDING]

    def add(self, **fields: Any) -> ApprovalRequest:
        items = self._load()
        req = ApprovalRequest(id=f"REQ-{len(items) + 1:04d}", **fields)
        items.append(asdict(req))
        self._save(items)
        return req

    def update(self, req: ApprovalRequest) -> None:
        items = [asdict(req) if item["id"] == req.id else item for item in self._load()]
        self._save(items)
