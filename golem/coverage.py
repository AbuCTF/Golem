from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import tempfile
from typing import Any, Iterable
from urllib.parse import quote, urlsplit, urlunsplit
import zipfile

from golem.errors import GolemError


SCHEMA_VERSION = 1
MAX_QUERY_RESULTS = 100
MAX_SOURCE_LINES = 200
MAX_SOURCE_BYTES = 64 * 1024
MAX_HASH_FILE_BYTES = 64 * 1024 * 1024
MAX_DATABASE_BYTES = 1024 * 1024 * 1024
MAX_ITEMS = 2_000_000
ITEM_KINDS = frozenset(
    {"apk_entry", "source_file", "native_library", "component", "endpoint"}
)
ITEM_STATUSES = frozenset(
    {"inventoried", "decoded", "pattern_scanned", "parsed", "analyzed", "discovered"}
)
ORIGINS = frozenset({"first-party", "dependency", "target", "unknown"})


def _error(message: str, **context: object) -> GolemError:
    return GolemError("coverage_invalid", message, context=dict(context))


def _identifier(kind: str, locator: str) -> str:
    return hashlib.sha256(f"{kind}\0{locator}".encode()).hexdigest()


def _canonical(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise _error("coverage metadata must be canonical JSON") from exc


def _confined_locator(value: str) -> str:
    if type(value) is not str or not value or len(value.encode()) > 4096:
        raise _error("coverage locator must be bounded text")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or "\\" in value
        or ":" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise _error("coverage locator must be a confined portable path")
    return value


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class CoverageItem:
    kind: str
    locator: str
    origin: str
    status: str
    size_bytes: int | None = None
    sha256: str | None = None
    analyzers: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in ITEM_KINDS:
            raise _error("unsupported coverage item kind", kind=self.kind)
        if self.origin not in ORIGINS:
            raise _error("unsupported coverage item origin", origin=self.origin)
        if self.status not in ITEM_STATUSES:
            raise _error("unsupported coverage item status", status=self.status)
        _confined_locator(self.locator)
        if self.size_bytes is not None and (
            type(self.size_bytes) is not int or self.size_bytes < 0
        ):
            raise _error("coverage item size must be a non-negative integer")
        if self.sha256 is not None and (
            type(self.sha256) is not str
            or len(self.sha256) != 64
            or any(char not in "0123456789abcdef" for char in self.sha256)
        ):
            raise _error("coverage item digest must be lowercase SHA-256")
        if len(self.analyzers) != len(set(self.analyzers)) or any(
            type(item) is not str or not item for item in self.analyzers
        ):
            raise _error("coverage item analyzers must be unique non-empty strings")
        _canonical(self.details)

    @property
    def id(self) -> str:
        return _identifier(self.kind, self.locator)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "locator": self.locator,
            "origin": self.origin,
            "status": self.status,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "analyzers": list(self.analyzers),
            "details": self.details,
        }


class CoverageLedger:
    def __init__(self, path: str | Path) -> None:
        supplied = Path(path).expanduser()
        if supplied.is_symlink():
            raise _error("coverage database cannot be a symlink")
        self.path = supplied.resolve()
        if (
            not self.path.is_file()
            or self.path.stat().st_size <= 0
            or self.path.stat().st_size > MAX_DATABASE_BYTES
        ):
            raise _error("coverage database is missing or outside its size bound")
        uri = f"file:{quote(str(self.path))}?mode=ro&immutable=1"
        self._connection = sqlite3.connect(uri, uri=True)
        self._connection.row_factory = sqlite3.Row
        try:
            self._validate()
        except Exception:
            self._connection.close()
            raise

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "CoverageLedger":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _validate(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            raise _error("coverage database schema version is unsupported")
        tables = {
            row[0]
            for row in self._connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table'"
            )
        }
        if tables != {"metadata", "items", "gaps"}:
            raise _error("coverage database table set is invalid")
        metadata = self.metadata()
        if metadata.get("schema_version") != SCHEMA_VERSION:
            raise _error("coverage metadata schema version is invalid")
        root = Path(str(metadata.get("analysis_root", ""))).resolve()
        if root != self.path.parent:
            raise _error("coverage database is not bound to its analysis directory")

    def metadata(self) -> dict[str, object]:
        row = self._connection.execute(
            "SELECT value FROM metadata WHERE key = 'document'"
        ).fetchone()
        if row is None:
            raise _error("coverage metadata is missing")
        try:
            value = json.loads(row[0])
        except (json.JSONDecodeError, TypeError) as exc:
            raise _error("coverage metadata is malformed") from exc
        if type(value) is not dict:
            raise _error("coverage metadata must be an object")
        return value

    def summary(self) -> dict[str, object]:
        rows = self._connection.execute(
            "SELECT kind, status, origin, COUNT(*) AS count "
            "FROM items GROUP BY kind, status, origin ORDER BY kind, status, origin"
        ).fetchall()
        by_kind: Counter[str] = Counter()
        by_status: Counter[str] = Counter()
        by_origin: Counter[str] = Counter()
        for row in rows:
            by_kind[row["kind"]] += row["count"]
            by_status[row["status"]] += row["count"]
            by_origin[row["origin"]] += row["count"]
        gaps = self._connection.execute("SELECT COUNT(*) FROM gaps").fetchone()[0]
        return {
            "schema_version": SCHEMA_VERSION,
            "database": str(self.path),
            "items": sum(by_kind.values()),
            "by_kind": dict(sorted(by_kind.items())),
            "by_status": dict(sorted(by_status.items())),
            "by_origin": dict(sorted(by_origin.items())),
            "gaps": gaps,
            "semantic_review_complete": False,
            "verdict": None,
        }

    def query(
        self,
        *,
        kind: str | None = None,
        status: str | None = None,
        origin: str | None = None,
        text: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, object]:
        if kind is not None and kind not in ITEM_KINDS:
            raise _error("unsupported coverage query kind")
        if status is not None and status not in ITEM_STATUSES:
            raise _error("unsupported coverage query status")
        if origin is not None and origin not in ORIGINS:
            raise _error("unsupported coverage query origin")
        if type(limit) is not int or not 1 <= limit <= MAX_QUERY_RESULTS:
            raise _error("coverage query limit must be between 1 and 100")
        if type(offset) is not int or not 0 <= offset <= 10_000_000:
            raise _error("coverage query offset is invalid")
        clauses: list[str] = []
        values: list[object] = []
        for column, value in (("kind", kind), ("status", status), ("origin", origin)):
            if value is not None:
                clauses.append(f"{column} = ?")
                values.append(value)
        if text is not None:
            if type(text) is not str or not text or len(text.encode()) > 500:
                raise _error("coverage query text must contain 1 to 500 bytes")
            clauses.append("locator LIKE ? ESCAPE '\\'")
            escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            values.append(f"%{escaped}%")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        total = self._connection.execute(
            f"SELECT COUNT(*) FROM items{where}", values
        ).fetchone()[0]
        rows = self._connection.execute(
            "SELECT id, kind, locator, origin, status, size_bytes, sha256, "
            f"analyzers, details FROM items{where} ORDER BY kind, locator LIMIT ? OFFSET ?",
            [*values, limit, offset],
        ).fetchall()
        return {
            "total": total,
            "offset": offset,
            "returned": len(rows),
            "items": [self._row_to_dict(row) for row in rows],
            "verdict": None,
        }

    def gaps(self, *, limit: int = 100, offset: int = 0) -> dict[str, object]:
        if type(limit) is not int or not 1 <= limit <= MAX_QUERY_RESULTS:
            raise _error("coverage gap limit must be between 1 and 100")
        if type(offset) is not int or not 0 <= offset <= 10_000_000:
            raise _error("coverage gap offset is invalid")
        total = self._connection.execute("SELECT COUNT(*) FROM gaps").fetchone()[0]
        rows = self._connection.execute(
            "SELECT id, domain, locator, reason, recoverable, hint "
            "FROM gaps ORDER BY domain, locator LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return {
            "total": total,
            "offset": offset,
            "returned": len(rows),
            "gaps": [dict(row) | {"recoverable": bool(row["recoverable"])} for row in rows],
            "verdict": None,
        }

    def source_slice(
        self, item_id: str, *, start_line: int = 1, line_count: int = 120
    ) -> dict[str, object]:
        if type(item_id) is not str or len(item_id) != 64:
            raise _error("coverage source item ID is invalid")
        if type(start_line) is not int or not 1 <= start_line <= 10_000_000:
            raise _error("coverage source start line is invalid")
        if type(line_count) is not int or not 1 <= line_count <= MAX_SOURCE_LINES:
            raise _error("coverage source line count must be between 1 and 200")
        row = self._connection.execute(
            "SELECT id, kind, locator, origin, status, size_bytes, sha256, analyzers, details "
            "FROM items WHERE id = ?",
            (item_id,),
        ).fetchone()
        if row is None or row["kind"] != "source_file":
            raise GolemError(
                "coverage_item_not_found",
                "coverage source item does not exist",
                context={"item_id": item_id},
            )
        locator = _confined_locator(row["locator"])
        root = self.path.parent.resolve()
        candidate = root / locator
        current = candidate
        while current != root:
            if current.is_symlink():
                raise _error("coverage source path contains a symlink")
            current = current.parent
        source = candidate.resolve()
        if source.parent != root and root not in source.parents:
            raise _error("coverage source resolved outside the analysis directory")
        if source.is_symlink() or not source.is_file():
            raise _error("coverage source is no longer a regular file")
        selected: list[str] = []
        consumed = 0
        truncated = False
        with source.open("r", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                if number < start_line:
                    continue
                encoded = line.encode()
                if len(selected) >= line_count or consumed + len(encoded) > MAX_SOURCE_BYTES:
                    truncated = True
                    break
                selected.append(line.rstrip("\n"))
                consumed += len(encoded)
        return {
            "item": self._row_to_dict(row),
            "start_line": start_line,
            "line_count": len(selected),
            "text": "\n".join(selected),
            "truncated": truncated,
            "verdict": None,
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, object]:
        return {
            "id": row["id"],
            "kind": row["kind"],
            "locator": row["locator"],
            "origin": row["origin"],
            "status": row["status"],
            "size_bytes": row["size_bytes"],
            "sha256": row["sha256"],
            "analyzers": json.loads(row["analyzers"]),
            "details": json.loads(row["details"]),
        }


def build_static_coverage(
    apks: Iterable[Path], analysis_root: Path, analysis: Any
) -> tuple[Path, dict[str, object]]:
    apk_paths = tuple(apks)
    root = analysis_root.resolve()
    items: dict[str, CoverageItem] = {}
    gaps: list[dict[str, object]] = []

    def add(item: CoverageItem) -> None:
        if len(items) >= MAX_ITEMS:
            raise GolemError(
                "coverage_bounds_invalid",
                "coverage ledger exceeds two million items",
            )
        if item.id in items:
            raise _error("duplicate coverage item", locator=item.locator)
        items[item.id] = item

    stage_status = {
        str(stage.get("name")): str(stage.get("status"))
        for stage in analysis.stages
    }
    for stage in analysis.stages:
        if stage.get("status") != "ok":
            name = str(stage.get("name", "unknown"))
            gaps.append(
                {
                    "domain": "stage",
                    "locator": f"stages/{name}",
                    "reason": f"stage status is {stage.get('status', 'unknown')}",
                    "recoverable": stage.get("status") in {"missing", "warnings"},
                    "hint": str(stage.get("hint", "inspect the stage diagnostics")),
                }
            )

    for apk_index, apk in enumerate(apk_paths):
        try:
            with zipfile.ZipFile(apk) as archive:
                for entry in archive.infolist():
                    if entry.is_dir():
                        continue
                    archive_path = entry.filename.replace("\\", "/").lstrip("/")
                    if (
                        "\\" in entry.filename
                        or ":" in archive_path
                        or any(
                            part in {"", ".", ".."}
                            for part in archive_path.split("/")
                        )
                    ):
                        gaps.append(
                            {
                                "domain": "apk_inventory",
                                "locator": f"apk-{apk_index}/unsafe-entry",
                                "reason": "APK contains a non-portable archive entry",
                                "recoverable": False,
                                "hint": "inspect the original APK entry table",
                            }
                        )
                        continue
                    details = {
                        "apk": apk.name,
                        "archive_path": archive_path,
                        "compressed_bytes": entry.compress_size,
                        "crc32": f"{entry.CRC:08x}",
                    }
                    status = "inventoried"
                    analyzers = ("zip-inventory",)
                    if archive_path.startswith("classes") and archive_path.endswith(".dex"):
                        details["entry_type"] = "dex"
                        if stage_status.get("apktool") == "ok":
                            status = "decoded"
                            analyzers += ("apktool",)
                    elif archive_path.startswith("lib/") and archive_path.endswith(".so"):
                        details["entry_type"] = "native"
                    elif archive_path.startswith("assets/"):
                        details["entry_type"] = "asset"
                    elif archive_path.startswith("res/"):
                        details["entry_type"] = "resource"
                    else:
                        details["entry_type"] = "other"
                    add(
                        CoverageItem(
                            kind="apk_entry",
                            locator=f"apk-{apk_index}/{archive_path}",
                            origin="target",
                            status=status,
                            size_bytes=entry.file_size,
                            analyzers=analyzers,
                            details=details,
                        )
                    )
        except (OSError, zipfile.BadZipFile) as exc:
            gaps.append(
                {
                    "domain": "apk_inventory",
                    "locator": f"apk-{apk_index}/{apk.name}",
                    "reason": f"APK inventory failed: {type(exc).__name__}",
                    "recoverable": True,
                    "hint": "validate or reacquire the APK",
                }
            )

    suffixes = {".java", ".kt", ".smali", ".js", ".html", ".htm"}
    source_scan_ok = stage_status.get("source-scan") == "ok"
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in suffixes or not path.is_file() or path.is_symlink():
            continue
        locator = path.relative_to(root).as_posix()
        size = path.stat().st_size
        digest = None
        if size <= MAX_HASH_FILE_BYTES:
            try:
                digest = _sha256_file(path)
            except OSError:
                gaps.append(
                    {
                        "domain": "source_inventory",
                        "locator": locator,
                        "reason": "source file could not be hashed",
                        "recoverable": True,
                        "hint": "rerun decompilation in a writable analysis directory",
                    }
                )
        else:
            gaps.append(
                {
                    "domain": "source_inventory",
                    "locator": locator,
                    "reason": "source file exceeds the 64 MiB hashing bound",
                    "recoverable": False,
                    "hint": "review the oversized source manually",
                }
            )
        add(
            CoverageItem(
                kind="source_file",
                locator=locator,
                origin=_source_origin(locator, analysis.package_name),
                status="pattern_scanned" if source_scan_ok else "decoded",
                size_bytes=size,
                sha256=digest,
                analyzers=("source-scan",) if source_scan_ok else ("decompiler",),
                details={"language": path.suffix.lower().lstrip(".")},
            )
        )

    for library in analysis.native_analysis:
        identity = f"{library.get('abi', 'unknown')}/{library.get('name', 'unknown')}"
        locator = f"native/{hashlib.sha256(identity.encode()).hexdigest()[:16]}"
        add(
            CoverageItem(
                kind="native_library",
                locator=locator,
                origin="target",
                status="analyzed",
                sha256=library.get("sha256"),
                analyzers=("native-analysis",),
                details={
                    key: library.get(key)
                    for key in ("abi", "name", "hardening", "dangerous_imports", "jni_exports")
                    if key in library
                },
            )
        )

    for kind, values in (
        ("activity", analysis.activities),
        ("service", analysis.services),
        ("receiver", analysis.receivers),
        ("provider", analysis.providers),
    ):
        for value in sorted(set(values)):
            safe = hashlib.sha256(str(value).encode()).hexdigest()[:16]
            add(
                CoverageItem(
                    kind="component",
                    locator=f"components/{kind}/{safe}",
                    origin="target",
                    status="parsed",
                    analyzers=("manifest-parser",),
                    details={"component_type": kind, "name": value},
                )
            )

    endpoints: Counter[str] = Counter(
        _sanitize_endpoint(endpoint) for endpoint in set(analysis.endpoints)
    )
    for sanitized, observations in sorted(endpoints.items()):
        safe = hashlib.sha256(sanitized.encode()).hexdigest()[:16]
        add(
            CoverageItem(
                kind="endpoint",
                locator=f"endpoints/{safe}",
                origin="unknown",
                status="discovered",
                analyzers=("source-scan",),
                details={"endpoint": sanitized, "observations": observations},
            )
        )

    metadata = {
        "schema_version": SCHEMA_VERSION,
        "analysis_root": str(root),
        "package_name": analysis.package_name,
        "version": analysis.version,
        "apk_count": len(apk_paths),
        "stages": analysis.stages,
        "semantic_review_complete": False,
    }
    destination = root / "coverage.sqlite3"
    _write_database(destination, metadata, items.values(), gaps)
    with CoverageLedger(destination) as ledger:
        summary = ledger.summary()
    (root / "coverage-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return destination, summary


def _write_database(
    destination: Path,
    metadata: dict[str, object],
    items: Iterable[CoverageItem],
    gaps: Iterable[dict[str, object]],
) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".coverage-", suffix=".sqlite3", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        connection = sqlite3.connect(temporary)
        try:
            connection.executescript(
                """
                PRAGMA journal_mode = DELETE;
                PRAGMA user_version = 1;
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE items (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    locator TEXT NOT NULL UNIQUE,
                    origin TEXT NOT NULL,
                    status TEXT NOT NULL,
                    size_bytes INTEGER,
                    sha256 TEXT,
                    analyzers TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                CREATE INDEX items_kind_status ON items(kind, status);
                CREATE INDEX items_origin ON items(origin);
                CREATE TABLE gaps (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    locator TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recoverable INTEGER NOT NULL,
                    hint TEXT NOT NULL
                );
                """
            )
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES ('document', ?)",
                (_canonical(metadata),),
            )
            connection.executemany(
                "INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    (
                        item.id,
                        item.kind,
                        item.locator,
                        item.origin,
                        item.status,
                        item.size_bytes,
                        item.sha256,
                        _canonical(list(item.analyzers)),
                        _canonical(item.details),
                    )
                    for item in sorted(items, key=lambda value: (value.kind, value.locator))
                ),
            )
            for gap in gaps:
                locator = _confined_locator(str(gap["locator"]))
                domain = str(gap["domain"])
                reason = str(gap["reason"])
                identifier = hashlib.sha256(
                    f"{domain}\0{locator}\0{reason}".encode()
                ).hexdigest()
                connection.execute(
                    "INSERT OR IGNORE INTO gaps VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        identifier,
                        domain,
                        locator,
                        reason,
                        int(bool(gap["recoverable"])),
                        str(gap["hint"]),
                    ),
                )
            connection.commit()
        finally:
            connection.close()
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def _source_origin(locator: str, package_name: str | None) -> str:
    normalized = "/" + locator.replace("\\", "/").lstrip("/")
    if not package_name:
        return "unknown"
    package_path = package_name.replace(".", "/")
    if f"/sources/{package_path}/" in normalized or re_search_smali(
        normalized, package_path
    ):
        return "first-party"
    if "/assets/" in normalized or "/res/raw/" in normalized:
        return "first-party"
    return "dependency"


def re_search_smali(normalized: str, package_path: str) -> bool:
    parts = normalized.split("/")
    for index, part in enumerate(parts):
        if part == "smali" or part.startswith("smali_"):
            return "/".join(parts[index + 1 :]).startswith(package_path + "/")
    return False


def _sanitize_endpoint(endpoint: str) -> str:
    try:
        parsed = urlsplit(endpoint)
    except ValueError:
        return endpoint[:2048]
    if parsed.scheme and parsed.netloc:
        host = parsed.hostname or ""
        authority = f"[{host}]" if ":" in host else host
        try:
            if parsed.port is not None:
                authority += f":{parsed.port}"
        except ValueError:
            authority = host
        return urlunsplit((parsed.scheme, authority, parsed.path, "", ""))[:2048]
    return endpoint.split("?", 1)[0].split("#", 1)[0][:2048]
