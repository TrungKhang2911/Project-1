"""Thread-safe persistent catalog for user-defined architecture blueprints and controls."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

from app.schemas.agentic_schema import (
    CustomBlueprintCreate,
    CustomBlueprintRecord,
)


class CustomBlueprintStore:
    """JSON-backed repository for custom patterns, components, and security controls."""

    MAX_ITEMS = 200

    def __init__(self, file_path: Path | None = None) -> None:
        self.file_path = (
            file_path
            or Path(__file__).resolve().parents[1] / "data" / "custom_blueprints.json"
        )
        self._lock = RLock()

    def list_blueprints(self) -> list[CustomBlueprintRecord]:
        with self._lock:
            return self._load_all()

    def save(self, payload: CustomBlueprintCreate) -> CustomBlueprintRecord:
        record = CustomBlueprintRecord(
            blueprint_id=uuid4().hex[:10],
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **payload.model_dump(),
        )
        with self._lock:
            items = self._load_all()
            items.insert(0, record)
            self._write_all(items[: self.MAX_ITEMS])
        return record

    def delete(self, blueprint_id: str) -> bool:
        with self._lock:
            items = self._load_all()
            remaining = [b for b in items if b.blueprint_id != blueprint_id]
            if len(remaining) == len(items):
                return False
            self._write_all(remaining)
            return True

    def _load_all(self) -> list[CustomBlueprintRecord]:
        if not self.file_path.exists():
            return []
        try:
            raw = json.loads(self.file_path.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return []
            return [CustomBlueprintRecord.model_validate(item) for item in raw]
        except (OSError, ValueError):
            return []

    def _write_all(self, items: list[CustomBlueprintRecord]) -> None:
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = [item.model_dump(mode="json") for item in items]
        self.file_path.write_text(
            json.dumps(serialized, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
