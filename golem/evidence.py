"""Evidence store — captures, indexes, and retrieves proof artifacts.

Every action that might constitute evidence (screenshot, traffic capture,
Frida message, shell output) gets stored with metadata for report generation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from golem import config
from golem.locking import file_lock
from golem.names import validate_session_name

log = logging.getLogger(__name__)


@dataclass
class EvidenceItem:
    id: str
    type: str  # screenshot, traffic, frida, shell, observe, custom
    timestamp: float
    session: str
    description: str
    data_path: str | None = None
    metadata: dict = field(default_factory=dict)
    content_sha256: str | None = None
    metadata_sha256: str | None = None
    byte_size: int | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.type,
            "timestamp": self.timestamp,
            "session": self.session,
            "description": self.description,
            "data_path": self.data_path,
            "metadata": self.metadata,
            "content_sha256": self.content_sha256,
            "metadata_sha256": self.metadata_sha256,
            "byte_size": self.byte_size,
        }


class EvidenceStore:
    """Manages evidence collection for a session."""

    def __init__(self, session_name: str, *, base_dir: Path | None = None):
        self.session_name = validate_session_name(session_name)
        self._dir = (base_dir or config.ARTIFACTS_DIR) / session_name / "evidence"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._items: list[EvidenceItem] = []
        self._counter = 0
        self._lock = self._dir / "index.lock"
        self._load_existing()

    def _load_existing(self) -> None:
        index_path = self._dir / "index.json"
        if index_path.exists():
            try:
                data = json.loads(index_path.read_text())
                self._items = [EvidenceItem(**item) for item in data]
                self._counter = len(self._items)
            except (json.JSONDecodeError, OSError, TypeError):
                log.warning("corrupted evidence index, starting fresh")
                self._items = []
                self._counter = 0

    def _save_index(self) -> None:
        index_path = self._dir / "index.json"
        temporary = index_path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(
            [item.to_dict() for item in self._items], indent=2, allow_nan=False,
        ) + "\n")
        temporary.replace(index_path)

    @staticmethod
    def _integrity(path: Path, metadata: dict) -> tuple[str, str, int]:
        content = path.read_bytes()
        encoded_metadata = json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
        return (
            hashlib.sha256(content).hexdigest(),
            hashlib.sha256(encoded_metadata).hexdigest(),
            len(content),
        )

    def _seal(self, item: EvidenceItem, path: Path) -> EvidenceItem:
        content_hash, metadata_hash, byte_size = self._integrity(path, item.metadata)
        item.content_sha256 = content_hash
        item.metadata_sha256 = metadata_hash
        item.byte_size = byte_size
        return item

    def _next_id(self, evidence_type: str) -> str:
        self._counter += 1
        return f"{evidence_type}_{self._counter:04d}"

    def capture_screenshot(self, png_bytes: bytes, description: str = "",
                           **metadata) -> EvidenceItem:
        """Store a screenshot as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("screenshot")
            filename = f"{eid}.png"
            filepath = self._dir / filename
            filepath.write_bytes(png_bytes)

            item = self._seal(EvidenceItem(
                id=eid, type="screenshot", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath),
                metadata={
                    "size": len(png_bytes),
                    "sha256": hashlib.sha256(png_bytes).hexdigest()[:16],
                    **metadata,
                },
            ), filepath)
            self._items.append(item)
            self._save_index()
            log.debug("evidence: screenshot %s (%d bytes)", eid, len(png_bytes))
            return item

    def capture_traffic(self, flows: list[dict], description: str = "",
                        **metadata) -> EvidenceItem:
        """Store captured traffic flows as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("traffic")
            filename = f"{eid}.json"
            filepath = self._dir / filename
            filepath.write_text(json.dumps(flows, indent=2, default=str))

            item = self._seal(EvidenceItem(
                id=eid, type="traffic", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath),
                metadata={"flow_count": len(flows), **metadata},
            ), filepath)
            self._items.append(item)
            self._save_index()
            return item

    def capture_frida(self, messages: list[dict], script: str = "",
                      description: str = "", **metadata) -> EvidenceItem:
        """Store Frida instrumentation output as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("frida")
            filename = f"{eid}.json"
            filepath = self._dir / filename
            filepath.write_text(json.dumps(messages, indent=2, default=str))

            item = self._seal(EvidenceItem(
                id=eid, type="frida", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath),
                metadata={"script": script, "message_count": len(messages), **metadata},
            ), filepath)
            self._items.append(item)
            self._save_index()
            return item

    def capture_shell(self, command: str, output: str, description: str = "",
                      **metadata) -> EvidenceItem:
        """Store shell command output as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("shell")
            filename = f"{eid}.txt"
            filepath = self._dir / filename
            filepath.write_text(f"$ {command}\n{output}")

            item = self._seal(EvidenceItem(
                id=eid, type="shell", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath),
                metadata={"command": command, **metadata},
            ), filepath)
            self._items.append(item)
            self._save_index()
            return item

    def capture_observe(self, elements_text: str, description: str = "",
                        **metadata) -> EvidenceItem:
        """Store UI hierarchy observation as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("observe")
            filename = f"{eid}.txt"
            filepath = self._dir / filename
            filepath.write_text(elements_text)

            item = self._seal(EvidenceItem(
                id=eid, type="observe", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath), metadata=metadata,
            ), filepath)
            self._items.append(item)
            self._save_index()
            return item

    def capture_custom(self, data: bytes | str, ext: str = "txt",
                       description: str = "", **metadata) -> EvidenceItem:
        """Store arbitrary data as evidence."""
        with file_lock(self._lock):
            self._load_existing()
            eid = self._next_id("custom")
            filename = f"{eid}.{ext}"
            filepath = self._dir / filename
            if isinstance(data, bytes):
                filepath.write_bytes(data)
            else:
                filepath.write_text(data)

            item = self._seal(EvidenceItem(
                id=eid, type="custom", timestamp=time.time(),
                session=self.session_name, description=description,
                data_path=str(filepath), metadata=metadata,
            ), filepath)
            self._items.append(item)
            self._save_index()
            return item

    def list(self, *, type_filter: str | None = None) -> list[EvidenceItem]:
        self._load_existing()
        if type_filter:
            return [i for i in self._items if i.type == type_filter]
        return list(self._items)

    def get(self, evidence_id: str) -> EvidenceItem | None:
        self._load_existing()
        for item in self._items:
            if item.id == evidence_id:
                return item
        return None

    def read(self, evidence_id: str) -> bytes | str | None:
        """Read the data of an evidence item."""
        item = self.get(evidence_id)
        if not item or not item.data_path:
            return None
        path = Path(item.data_path)
        if not path.exists():
            return None
        if item.type == "screenshot":
            return path.read_bytes()
        return path.read_text()

    def verify(self, evidence_id: str) -> dict:
        """Recompute a sealed evidence item's content and metadata integrity."""
        from golem.errors import GolemError

        item = self.get(evidence_id)
        if item is None or item.data_path is None:
            raise GolemError(
                "evidence_not_found",
                f"evidence item does not exist: {evidence_id}",
            )
        if item.content_sha256 is None or item.metadata_sha256 is None or item.byte_size is None:
            raise GolemError(
                "evidence_integrity_unpinned",
                f"evidence item predates full integrity metadata: {evidence_id}",
            )
        path = Path(item.data_path)
        if path.is_symlink():
            raise GolemError("evidence_integrity_failed", "evidence path cannot be a symlink")
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(self._dir.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise GolemError(
                "evidence_integrity_failed",
                "evidence path is missing or outside its session store",
            ) from exc
        content_hash, metadata_hash, byte_size = self._integrity(resolved, item.metadata)
        if (
            content_hash != item.content_sha256
            or metadata_hash != item.metadata_sha256
            or byte_size != item.byte_size
        ):
            raise GolemError(
                "evidence_integrity_failed",
                f"evidence integrity check failed: {evidence_id}",
            )
        return {
            "session": item.session,
            "evidence_id": item.id,
            "content_sha256": content_hash,
            "metadata_sha256": metadata_hash,
            "byte_size": byte_size,
            "verified": True,
        }

    @property
    def count(self) -> int:
        self._load_existing()
        return len(self._items)

    @property
    def directory(self) -> Path:
        return self._dir
