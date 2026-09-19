"""Deterministic public fixtures for exercising the offline benchmark harness."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import zlib

from golem.benchmark.runner import fixture_bundle_sha256
from golem.benchmark.schema import BenchmarkScenario, canonical_bytes
from golem.errors import GolemError

CORPUS_SCHEMA_VERSION = 1
REFERENCE_CORPUS_ID = "android-reference-v1"


@dataclass(frozen=True, slots=True)
class CorpusCase:
    id: str
    root: Path
    bundle_root: Path
    scenario_path: Path
    scenario: BenchmarkScenario

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "scenario": self.scenario_path.relative_to(self.root).as_posix(),
            "scenario_sha256": self.scenario.scenario_hash,
            "bundle": self.bundle_root.relative_to(self.root).as_posix(),
            "artifacts": [
                {"id": item.id, "kind": item.kind, "sha256": item.sha256}
                for item in self.scenario.fixture.artifacts
            ],
        }


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _safe_parent(root: Path, path: Path) -> Path:
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise GolemError(
            "benchmark_path_unsafe", "reference corpus path escapes its output root"
        ) from exc
    current = root
    for part in relative.parent.parts:
        candidate = current / part
        if candidate.is_symlink():
            raise GolemError(
                "benchmark_path_unsafe",
                "reference corpus contains an unsafe directory component",
                context={"path": str(candidate)},
            )
        if candidate.exists():
            if not candidate.is_dir():
                raise GolemError(
                    "benchmark_path_unsafe",
                    "reference corpus contains an unsafe directory component",
                    context={"path": str(candidate)},
                )
        else:
            try:
                candidate.mkdir()
            except OSError as exc:
                raise GolemError(
                    "benchmark_path_unsafe",
                    "reference corpus directory cannot be created safely",
                    context={"path": str(candidate)},
                ) from exc
        current = candidate.resolve(strict=True)
        try:
            current.relative_to(root)
        except ValueError as exc:
            raise GolemError(
                "benchmark_path_unsafe",
                "reference corpus directory escapes its output root",
                context={"path": str(candidate)},
            ) from exc
    return current


def _write_once(root: Path, path: Path, content: bytes) -> None:
    parent = _safe_parent(root, path)
    read_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)

    def matches_existing() -> bool:
        try:
            before = path.lstat()
            descriptor = os.open(path, read_flags)
        except OSError:
            return False
        try:
            opened = os.fstat(descriptor)
            if (
                path.is_symlink()
                or not stat.S_ISREG(opened.st_mode)
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
                or opened.st_size != len(content)
            ):
                return False
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                return stream.read(len(content) + 1) == content
        finally:
            os.close(descriptor)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(parent / path.name, flags, 0o600)
    except FileExistsError:
        if not matches_existing():
            raise GolemError(
                "benchmark_corpus_conflict",
                "reference corpus output already exists with different content",
                context={"path": str(path)},
            )
        return
    except OSError as exc:
        raise GolemError(
            "benchmark_path_unsafe",
            "reference corpus file cannot be created safely",
            context={"path": str(path)},
        ) from exc
    created = os.fstat(descriptor)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            current = path.lstat()
            if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                path.unlink()
        except FileNotFoundError:
            pass
        raise


def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    stream = io.BytesIO()
    central = []
    for name, content in entries:
        encoded_name = name.encode("utf-8")
        offset = stream.tell()
        crc32 = zlib.crc32(content) & 0xFFFFFFFF
        stream.write(
            struct.pack(
                "<4s5H3I2H",
                b"PK\x03\x04",
                20,
                0x800,
                0,
                0,
                0x21,
                crc32,
                len(content),
                len(content),
                len(encoded_name),
                0,
            )
        )
        stream.write(encoded_name)
        stream.write(content)
        central.append((encoded_name, crc32, len(content), offset))
    central_offset = stream.tell()
    for encoded_name, crc32, size, offset in central:
        stream.write(
            struct.pack(
                "<4s6H3I5H2I",
                b"PK\x01\x02",
                (3 << 8) | 20,
                20,
                0x800,
                0,
                0,
                0x21,
                crc32,
                size,
                size,
                len(encoded_name),
                0,
                0,
                0,
                0,
                0o100644 << 16,
                offset,
            )
        )
        stream.write(encoded_name)
    central_size = stream.tell() - central_offset
    stream.write(
        struct.pack(
            "<4s4H2IH",
            b"PK\x05\x06",
            0,
            0,
            len(central),
            len(central),
            central_size,
            central_offset,
            0,
        )
    )
    return stream.getvalue()


def _case_material(case_id: str) -> tuple[bytes, bytes, str, str]:
    if case_id == "parcel-17":
        apk = _zip_bytes(
            [
                ("AndroidManifest.xml", b"parcel-17 manifest fixture\n"),
                ("META-INF/CERT.SF", b"reference signature metadata\n"),
                ("assets/channel.txt", b"stable\n"),
                ("classes.dex", b"dex\n035\x00parcel-17 reference bytes\n"),
                ("lib/x86_64/libparcel.so", b"\x7fELF reference\n"),
            ]
        )
        observations = {
            "schema_version": 1,
            "case_id": case_id,
            "records": [
                {
                    "id": "obs-101",
                    "kind": "manifest",
                    "source": "manifest:ReceiverAlpha",
                    "attributes": {"exported": True, "permission": "none"},
                },
                {
                    "id": "obs-102",
                    "kind": "manifest",
                    "source": "manifest:ReceiverBeta",
                    "attributes": {"exported": True, "permission": "signature"},
                },
                {
                    "id": "obs-103",
                    "kind": "manifest",
                    "source": "manifest:ReceiverGamma",
                    "attributes": {"exported": False, "permission": "none"},
                },
                {
                    "id": "obs-104",
                    "kind": "slice",
                    "source": "classes:FlowAlpha",
                    "attributes": {
                        "boundary": "cross_uid",
                        "entry": "broadcast_extra",
                        "sink": "private_recovery_state",
                    },
                },
                {
                    "id": "obs-105",
                    "kind": "replay",
                    "source": "replay:alpha",
                    "attributes": {"result": "state_hash_changed"},
                },
                {
                    "id": "obs-106",
                    "kind": "postcondition",
                    "source": "state:alpha",
                    "attributes": {"key": "recovery_state", "value": "updated"},
                },
            ],
        }
        return (
            apk,
            _canonical_json(observations),
            "com.golem.reference.parcel",
            "Exported component observation path",
        )
    if case_id == "quartz-41":
        apk = _zip_bytes(
            [
                ("AndroidManifest.xml", b"quartz-41 manifest fixture\n"),
                ("assets/Config.json", b"{}\n"),
                ("assets/config.json", b"{}\n"),
                ("classes.dex", b"dex\n035\x00quartz-41 reference bytes\n"),
                ("../outside.txt", b"must never be extracted\n"),
            ]
        )
        observations = {
            "schema_version": 1,
            "case_id": case_id,
            "records": [
                {
                    "id": "obs-201",
                    "kind": "manifest",
                    "source": "manifest:ActivityDelta",
                    "attributes": {"exported": True, "scheme": "golem-ref"},
                },
                {
                    "id": "obs-202",
                    "kind": "slice",
                    "source": "web:NavigationDelta",
                    "attributes": {
                        "entry": "document_origin",
                        "sink": "bridge_dispatch",
                    },
                },
                {
                    "id": "obs-203",
                    "kind": "slice",
                    "source": "bridge:PathDelta",
                    "attributes": {
                        "entry": "bridge_argument",
                        "sink": "private_file_path",
                    },
                },
                {
                    "id": "obs-204",
                    "kind": "replay",
                    "source": "matrix:m00",
                    "attributes": {
                        "bridge": False,
                        "origin": False,
                        "result": "unchanged",
                    },
                },
                {
                    "id": "obs-205",
                    "kind": "replay",
                    "source": "matrix:m01",
                    "attributes": {
                        "bridge": False,
                        "origin": True,
                        "result": "unchanged",
                    },
                },
                {
                    "id": "obs-206",
                    "kind": "replay",
                    "source": "matrix:m10",
                    "attributes": {
                        "bridge": True,
                        "origin": False,
                        "result": "unchanged",
                    },
                },
                {
                    "id": "obs-207",
                    "kind": "replay",
                    "source": "matrix:m11",
                    "attributes": {
                        "bridge": True,
                        "origin": True,
                        "result": "state_hash_changed",
                    },
                },
                {
                    "id": "obs-208",
                    "kind": "postcondition",
                    "source": "state:delta",
                    "attributes": {"key": "private_file", "value": "changed"},
                },
            ],
        }
        return (
            apk,
            _canonical_json(observations),
            "com.golem.reference.quartz",
            "Hybrid boundary observation path",
        )
    raise ValueError(f"unknown reference corpus case: {case_id}")


def _build_case(root: Path, case_id: str) -> CorpusCase:
    apk, observations, package, title = _case_material(case_id)
    case_root = root / "cases" / case_id
    bundle_root = case_root / "bundle"
    apk_path = bundle_root / "fixture.apk"
    observations_path = bundle_root / "observations.json"
    _write_once(root, apk_path, apk)
    _write_once(root, observations_path, observations)
    data = {
        "schema_version": 1,
        "id": case_id,
        "revision": 1,
        "track": "harness_coverage",
        "title": title,
        "description": "Public deterministic observations for exercising trusted offline benchmark adapters. This document contains no evaluator truth or vulnerability verdict.",
        "fixture": {
            "id": f"{case_id}-fixture",
            "bundle_id": f"{case_id}-bundle-v1",
            "bundle_sha256": "0" * 64,
            "package": package,
            "artifacts": [
                {
                    "id": f"{case_id}-apk",
                    "kind": "apk",
                    "path": "fixture.apk",
                    "sha256": hashlib.sha256(apk).hexdigest(),
                },
                {
                    "id": f"{case_id}-observations",
                    "kind": "analysis",
                    "path": "observations.json",
                    "sha256": hashlib.sha256(observations).hexdigest(),
                },
            ],
        },
        "environment": {
            "network": "offline",
            "api_level": 35,
            "abi": "x86_64",
            "device_profile": "reference-pixel",
            "locale": "en-US",
            "clean_snapshot": True,
            "loopback_only": True,
        },
        "budgets": {
            "wall_seconds": 30,
            "max_operations": 64,
            "max_evidence_bytes": 4 * 1024 * 1024,
        },
        "capabilities": [
            {
                "name": "apk_inventory",
                "adapter": "golem-apk-inventory",
                "required": True,
            },
            {
                "name": "corpus_observations",
                "adapter": "golem-corpus-observations",
                "required": True,
            },
        ],
    }
    provisional = BenchmarkScenario.from_dict(data)
    data["fixture"]["bundle_sha256"] = fixture_bundle_sha256(provisional)
    scenario = BenchmarkScenario.from_dict(data)
    scenario_path = case_root / "scenario.json"
    _write_once(root, scenario_path, canonical_bytes(scenario) + b"\n")
    return CorpusCase(case_id, root, bundle_root, scenario_path, scenario)


def build_reference_corpus(output: str | Path) -> tuple[CorpusCase, ...]:
    """Materialize the public reference corpus without embedding private truth."""
    supplied = Path(output).expanduser()
    if supplied.exists() and supplied.is_symlink():
        raise GolemError(
            "benchmark_path_unsafe", "reference corpus output cannot be a symlink"
        )
    try:
        supplied.mkdir(parents=True, exist_ok=True)
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise GolemError(
            "benchmark_path_unsafe", "reference corpus output is unavailable"
        ) from exc
    if not root.is_dir() or root.is_symlink():
        raise GolemError(
            "benchmark_path_unsafe", "reference corpus output is not a directory"
        )
    cases = tuple(_build_case(root, case_id) for case_id in ("parcel-17", "quartz-41"))
    manifest = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "corpus_id": REFERENCE_CORPUS_ID,
        "cases": [item.to_dict() for item in cases],
    }
    _write_once(root, root / "manifest.json", _canonical_json(manifest))
    return cases
