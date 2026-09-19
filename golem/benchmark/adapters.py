"""Repository-owned, in-process adapters for offline Android benchmarks.

These adapters deliberately avoid subprocesses, extraction, network access,
environment variables, and host-dependent toolchains. They produce bounded
inventories and canonical observations, never vulnerability verdicts.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import PurePosixPath
import re
import struct
import unicodedata
from typing import Any, Mapping

from golem.benchmark.runner import (
    AdapterContext,
    AdapterDescriptor,
    AdapterRegistry,
    AdapterRequest,
)
from golem.benchmark.schema import _portable_path_segment

MAX_ARCHIVE_ENTRIES = 4096
MAX_CENTRAL_DIRECTORY_BYTES = 8 * 1024 * 1024
MAX_ENTRY_NAME_BYTES = 1024
MAX_OBSERVATION_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_OBSERVATION_RECORDS = 512
MAX_OBSERVATION_ATTRIBUTES = 32
ARCHIVE_TAIL_BYTES = MAX_CENTRAL_DIRECTORY_BYTES + 65_557

_EOCD = struct.Struct("<4s4H2IH")
_CENTRAL = struct.Struct("<4s6H3I5H2I")
_DRIVE = re.compile(r"^[A-Za-z]:")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DEX = re.compile(r"^classes(?:[2-9]|[1-9][0-9]+)?\.dex$")
_OBSERVATION_KINDS = frozenset({"manifest", "slice", "replay", "postcondition"})


class _InventoryError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _decode_name(raw: bytes, flags: int) -> str:
    if len(raw) > MAX_ENTRY_NAME_BYTES:
        raise _InventoryError("entry_name_too_long")
    try:
        return raw.decode("utf-8" if flags & 0x800 else "cp437")
    except UnicodeDecodeError as exc:
        raise _InventoryError("entry_name_encoding_invalid") from exc


def _entry_identity(name: str) -> str | None:
    candidate = name[:-1] if name.endswith("/") else name
    if (
        not candidate
        or "\x00" in candidate
        or "\\" in candidate
        or candidate.startswith("/")
        or _DRIVE.match(candidate)
    ):
        return None
    path = PurePosixPath(candidate)
    if str(path) != candidate or any(
        part in {"", ".", ".."} or not _portable_path_segment(part)
        for part in path.parts
    ):
        return None
    return "/".join(
        unicodedata.normalize("NFC", part).casefold() for part in path.parts
    )


def inspect_apk_tail(total_size: int, tail: bytes) -> dict[str, Any]:
    """Parse bounded ZIP central-directory metadata without extracting entries."""
    if type(total_size) is not int or total_size < 22 or not isinstance(tail, bytes):
        raise _InventoryError("archive_too_small")
    base_offset = total_size - len(tail)
    search_start = max(0, len(tail) - 65_557)
    eocd_offset = tail.rfind(b"PK\x05\x06", search_start)
    if eocd_offset < 0 or eocd_offset + _EOCD.size > len(tail):
        raise _InventoryError("eocd_missing")
    (
        signature,
        disk_number,
        central_disk,
        entries_on_disk,
        entry_count,
        central_size,
        central_offset,
        comment_size,
    ) = _EOCD.unpack_from(tail, eocd_offset)
    if signature != b"PK\x05\x06" or eocd_offset + _EOCD.size + comment_size != len(
        tail
    ):
        raise _InventoryError("eocd_invalid")
    if disk_number or central_disk or entries_on_disk != entry_count:
        raise _InventoryError("multi_disk_archive_unsupported")
    if (
        entry_count == 0xFFFF
        or central_size == 0xFFFFFFFF
        or central_offset == 0xFFFFFFFF
    ):
        raise _InventoryError("zip64_archive_unsupported")
    if entry_count > MAX_ARCHIVE_ENTRIES:
        raise _InventoryError("entry_count_exceeded")
    if central_size > MAX_CENTRAL_DIRECTORY_BYTES:
        raise _InventoryError("central_directory_too_large")
    if central_offset + central_size != base_offset + eocd_offset:
        raise _InventoryError("central_directory_bounds_invalid")
    local_central_offset = central_offset - base_offset
    if local_central_offset < 0 or local_central_offset + central_size > eocd_offset:
        raise _InventoryError("central_directory_not_in_tail")

    entries = []
    cursor = local_central_offset
    central_end = local_central_offset + central_size
    for index in range(entry_count):
        if cursor + _CENTRAL.size > central_end:
            raise _InventoryError("central_entry_truncated")
        fields = _CENTRAL.unpack_from(tail, cursor)
        if fields[0] != b"PK\x01\x02":
            raise _InventoryError("central_entry_signature_invalid")
        flags = fields[3]
        compression = fields[4]
        crc32 = fields[7]
        compressed_size = fields[8]
        uncompressed_size = fields[9]
        name_size = fields[10]
        extra_size = fields[11]
        entry_comment_size = fields[12]
        disk_start = fields[13]
        local_header_offset = fields[16]
        if (
            compressed_size == 0xFFFFFFFF
            or uncompressed_size == 0xFFFFFFFF
            or local_header_offset == 0xFFFFFFFF
        ):
            raise _InventoryError("zip64_entry_unsupported")
        if disk_start:
            raise _InventoryError("multi_disk_entry_unsupported")
        if local_header_offset + 30 > central_offset:
            raise _InventoryError("local_header_offset_invalid")
        variable_end = (
            cursor + _CENTRAL.size + name_size + extra_size + entry_comment_size
        )
        if variable_end > central_end:
            raise _InventoryError("central_entry_bounds_invalid")
        raw_name = tail[cursor + _CENTRAL.size : cursor + _CENTRAL.size + name_size]
        name = _decode_name(raw_name, flags)
        identity = _entry_identity(name)
        ratio = (
            uncompressed_size / compressed_size
            if compressed_size
            else (float("inf") if uncompressed_size else 1.0)
        )
        entries.append(
            {
                "index": index,
                "name": name,
                "compressed_size": compressed_size,
                "uncompressed_size": uncompressed_size,
                "compression_method": compression,
                "crc32": f"{crc32:08x}",
                "encrypted": bool(flags & 1),
                "portable": identity is not None,
                "suspicious_ratio": uncompressed_size >= 1024 * 1024 and ratio > 100,
            }
        )
        cursor = variable_end
    if cursor != central_end:
        raise _InventoryError("central_directory_trailing_data")

    names = [entry["name"] for entry in entries]
    raw_counts = Counter(names)
    identities: dict[str, list[str]] = defaultdict(list)
    for name in names:
        identity = _entry_identity(name)
        if identity is not None:
            identities[identity].append(name)
    collisions = [
        sorted(set(group)) for group in identities.values() if len(set(group)) > 1
    ]
    collisions.sort()
    native = sorted(
        name
        for name in names
        if len(PurePosixPath(name).parts) == 3
        and PurePosixPath(name).parts[0] == "lib"
        and name.endswith(".so")
    )
    dex = sorted(name for name in names if _DEX.fullmatch(name))
    signatures = sorted(
        name
        for name in names
        if name.upper().startswith("META-INF/")
        and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
    )
    return {
        "inventory_scope": "zip_central_directory",
        "archive_size": total_size,
        "entry_count": len(entries),
        "entries": entries,
        "manifest_present": "AndroidManifest.xml" in raw_counts,
        "dex_entries": dex,
        "native_entries": native,
        "signature_entries": signatures,
        "duplicate_names": sorted(
            name for name, count in raw_counts.items() if count > 1
        ),
        "portable_collisions": collisions,
        "unsafe_names": sorted(
            entry["name"] for entry in entries if not entry["portable"]
        ),
        "encrypted_entries": sorted(
            entry["name"] for entry in entries if entry["encrypted"]
        ),
        "suspicious_ratio_entries": sorted(
            entry["name"] for entry in entries if entry["suspicious_ratio"]
        ),
        "declared_uncompressed_bytes": sum(
            entry["uncompressed_size"] for entry in entries
        ),
    }


class ApkInventoryAdapter:
    async def run(
        self, request: AdapterRequest, context: AdapterContext
    ) -> Mapping[str, object]:
        reports = []
        facts = []
        apk_inputs = [item for item in request.fixture_artifacts if item.kind == "apk"]
        for artifact in apk_inputs:
            try:
                total_size, tail = await context.read_fixture_tail(
                    artifact.id, max_bytes=ARCHIVE_TAIL_BYTES
                )
                inventory = inspect_apk_tail(total_size, tail)
                reports.append(
                    {"artifact_id": artifact.id, "status": "covered", **inventory}
                )
                facts.extend(
                    [
                        f"apk_inventory:{artifact.id}:entries={inventory['entry_count']}",
                        f"apk_inventory:{artifact.id}:manifest={str(inventory['manifest_present']).lower()}",
                        f"apk_inventory:{artifact.id}:dex={len(inventory['dex_entries'])}",
                        f"apk_inventory:{artifact.id}:native={len(inventory['native_entries'])}",
                        f"apk_inventory:{artifact.id}:unsafe_names={len(inventory['unsafe_names'])}",
                        f"apk_inventory:{artifact.id}:portable_collisions={len(inventory['portable_collisions'])}",
                    ]
                )
            except _InventoryError as exc:
                reports.append(
                    {
                        "artifact_id": artifact.id,
                        "status": "blocked",
                        "reason": exc.code,
                    }
                )
                facts.append(f"apk_inventory:{artifact.id}:blocked={exc.code}")
        status = (
            "covered"
            if reports and all(item["status"] == "covered" for item in reports)
            else "blocked"
        )
        if not reports:
            reports.append(
                {
                    "artifact_id": None,
                    "status": "blocked",
                    "reason": "apk_input_missing",
                }
            )
            facts.append("apk_inventory:blocked=apk_input_missing")
        content = _canonical_json(
            {
                "schema_version": 1,
                "adapter": "golem-apk-inventory",
                "scenario_id": request.scenario_id,
                "fixture_id": request.fixture_id,
                "artifacts": reports,
            }
        )
        evidence_id = context.emit_artifact(
            "analysis",
            content,
            {
                "schema_version": 1,
                "adapter": "golem-apk-inventory",
                "capability": request.capability,
                "input_count": len(apk_inputs),
            },
        )
        return {"status": status, "facts": sorted(facts), "artifact_ids": [evidence_id]}


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate key")
        output[key] = value
    return output


def _parse_observations(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_OBSERVATION_DOCUMENT_BYTES:
        raise ValueError("document too large")
    try:
        value = json.loads(raw, object_pairs_hook=_reject_duplicate_pairs)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc
    if type(value) is not dict or set(value) != {
        "schema_version",
        "case_id",
        "records",
    }:
        raise ValueError("invalid observation envelope")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or not isinstance(value["case_id"], str)
        or not _IDENTIFIER.fullmatch(value["case_id"])
    ):
        raise ValueError("invalid observation identity")
    records = value["records"]
    if type(records) is not list or len(records) > MAX_OBSERVATION_RECORDS:
        raise ValueError("invalid observation records")
    parsed = []
    seen = set()
    for record in records:
        if type(record) is not dict or set(record) != {
            "id",
            "kind",
            "source",
            "attributes",
        }:
            raise ValueError("invalid observation record")
        identifier = record["id"]
        if (
            not isinstance(identifier, str)
            or not _IDENTIFIER.fullmatch(identifier)
            or identifier in seen
        ):
            raise ValueError("invalid observation record ID")
        seen.add(identifier)
        if record["kind"] not in _OBSERVATION_KINDS:
            raise ValueError("invalid observation kind")
        source = record["source"]
        if (
            not isinstance(source, str)
            or not source
            or len(source.encode("utf-8")) > 512
            or "\x00" in source
        ):
            raise ValueError("invalid observation source")
        attributes = record["attributes"]
        if type(attributes) is not dict or len(attributes) > MAX_OBSERVATION_ATTRIBUTES:
            raise ValueError("invalid observation attributes")
        canonical_attributes = {}
        for key, item in attributes.items():
            if not isinstance(key, str) or not _IDENTIFIER.fullmatch(key):
                raise ValueError("invalid observation attribute name")
            if item is not None and type(item) not in {str, int, bool}:
                raise ValueError("invalid observation attribute value")
            if type(item) is int and not -(2**63) <= item <= 2**63 - 1:
                raise ValueError("observation integer out of range")
            if isinstance(item, str) and (
                len(item.encode("utf-8")) > 1024 or "\x00" in item
            ):
                raise ValueError("observation string out of range")
            canonical_attributes[key] = item
        parsed.append(
            {
                "id": identifier,
                "kind": record["kind"],
                "source": source,
                "attributes": dict(sorted(canonical_attributes.items())),
            }
        )
    return {
        "schema_version": 1,
        "case_id": value["case_id"],
        "records": sorted(parsed, key=lambda item: item["id"]),
    }


class CorpusObservationAdapter:
    async def run(
        self, request: AdapterRequest, context: AdapterContext
    ) -> Mapping[str, object]:
        reports = []
        facts = []
        inputs = [item for item in request.fixture_artifacts if item.kind == "analysis"]
        for artifact in inputs:
            try:
                parsed = _parse_observations(
                    context.read_fixture(
                        artifact.id, max_bytes=MAX_OBSERVATION_DOCUMENT_BYTES
                    )
                )
            except ValueError:
                reports.append(
                    {
                        "artifact_id": artifact.id,
                        "status": "blocked",
                        "reason": "observation_schema_invalid",
                    }
                )
                facts.append(
                    f"corpus_observations:{artifact.id}:blocked=observation_schema_invalid"
                )
                continue
            if parsed["case_id"] != request.scenario_id:
                reports.append(
                    {
                        "artifact_id": artifact.id,
                        "status": "blocked",
                        "reason": "observation_case_mismatch",
                    }
                )
                facts.append(
                    f"corpus_observations:{artifact.id}:blocked=observation_case_mismatch"
                )
                continue
            counts = Counter(record["kind"] for record in parsed["records"])
            reports.append(
                {"artifact_id": artifact.id, "status": "covered", "document": parsed}
            )
            facts.append(
                f"corpus_observations:{artifact.id}:records={len(parsed['records'])}"
            )
            facts.extend(
                f"corpus_observations:{artifact.id}:{kind}={counts.get(kind, 0)}"
                for kind in sorted(_OBSERVATION_KINDS)
            )
        status = (
            "covered"
            if reports and all(item["status"] == "covered" for item in reports)
            else "blocked"
        )
        if not reports:
            reports.append(
                {
                    "artifact_id": None,
                    "status": "blocked",
                    "reason": "observation_input_missing",
                }
            )
            facts.append("corpus_observations:blocked=observation_input_missing")
        content = _canonical_json(
            {
                "schema_version": 1,
                "adapter": "golem-corpus-observations",
                "scenario_id": request.scenario_id,
                "fixture_id": request.fixture_id,
                "artifacts": reports,
            }
        )
        evidence_id = context.emit_artifact(
            "analysis",
            content,
            {
                "schema_version": 1,
                "adapter": "golem-corpus-observations",
                "capability": request.capability,
                "input_count": len(inputs),
            },
        )
        return {"status": status, "facts": sorted(facts), "artifact_ids": [evidence_id]}


def trusted_offline_registry() -> AdapterRegistry:
    """Return the closed set of repository-owned, no-subprocess adapters."""
    registry = AdapterRegistry()
    registry.register(
        AdapterDescriptor(
            "golem-apk-inventory",
            frozenset({"apk_inventory"}),
        ),
        ApkInventoryAdapter,
    )
    registry.register(
        AdapterDescriptor(
            "golem-corpus-observations",
            frozenset({"corpus_observations"}),
        ),
        CorpusObservationAdapter,
    )
    return registry
