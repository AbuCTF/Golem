"""Cross-UID IPC probe app builder and bounded invocation protocol."""

from __future__ import annotations

import base64
import asyncio
import hashlib
import json
import math
import platform
import re
import shutil
import tempfile
import time
import uuid
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import unquote, urlparse

from golem import config
from golem.errors import GolemError
from golem.events import new_correlation_id, runtime_event
from golem.locking import file_lock
from golem.runner import run


PROBE_PACKAGE = "dev.golem.probe"
PROBE_RUNNER = f"{PROBE_PACKAGE}/.ProbeRunner"
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_BUILD_LOCK = asyncio.Lock()
_BUILD_TOOLS_VERSION = "35.0.0"
_PLATFORM_API = 35


@dataclass(frozen=True)
class IPCProbeRequest:
    operation: str
    target_package: str
    component: str | None = None
    uri: str | None = None
    action: str | None = None
    categories: list[str] = field(default_factory=list)
    extras: dict[str, Any] = field(default_factory=dict)
    projection: list[str] = field(default_factory=list)
    selection: str | None = None
    selection_args: list[str] = field(default_factory=list)
    sort_order: str | None = None
    flags: int = 0
    user_id: int = 0
    schema_version: int = 1

    OPERATIONS: ClassVar[set[str]] = {
        "activity",
        "service",
        "broadcast",
        "provider_query",
        "provider_open_file",
    }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IPCProbeRequest":
        if not isinstance(data, dict):
            raise GolemError("ipc_request_invalid", "IPC probe specification must be an object")
        allowed = {item.name for item in fields(cls)}
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise GolemError(
                "ipc_request_unknown_fields",
                "IPC probe specification contains unknown fields",
                context={"fields": unknown},
            )
        try:
            request = cls(**data)
        except TypeError as exc:
            raise GolemError("ipc_request_invalid", str(exc)) from exc
        request.validate()
        return request

    def validate(self) -> None:
        if self.schema_version != 1:
            raise GolemError(
                "ipc_schema_unsupported",
                f"unsupported IPC probe schema version: {self.schema_version}",
            )
        if self.operation not in self.OPERATIONS:
            raise GolemError(
                "ipc_operation_invalid",
                f"unsupported IPC probe operation: {self.operation}",
                hints=[f"Use one of: {', '.join(sorted(self.OPERATIONS))}."],
            )
        if not isinstance(self.target_package, str) or not _PACKAGE.fullmatch(self.target_package):
            raise GolemError("ipc_target_invalid", "target_package must be a valid Android package")
        if self.target_package == PROBE_PACKAGE:
            raise GolemError("ipc_target_invalid", "the IPC fixture packages cannot be selected as targets")
        if type(self.user_id) is not int or not 0 <= self.user_id <= 999:
            raise GolemError("ipc_user_invalid", "user_id must be an integer between 0 and 999")
        if self.operation in {"activity", "service", "broadcast"} and not self.component:
            raise GolemError(
                "ipc_component_required",
                f"{self.operation} probing requires an explicit component",
            )
        if self.component and not self.component.startswith(self.target_package + "/"):
            raise GolemError(
                "ipc_component_target_mismatch",
                "the explicit component must belong to target_package",
            )
        if self.component and not re.fullmatch(r"[A-Za-z0-9_.$]+/(?:\.[A-Za-z0-9_.$]+|[A-Za-z0-9_.$]+)", self.component):
            raise GolemError("ipc_component_invalid", "component is not a valid flattened Android component")
        if self.operation.startswith("provider_") and not self.uri:
            raise GolemError(
                "ipc_uri_required", f"{self.operation} probing requires a content URI"
            )
        if self.uri:
            if self.operation.startswith("provider_"):
                _normalize_content_uri(self.uri)
            elif any(ord(character) < 32 for character in self.uri) or len(self.uri) > 4096:
                raise GolemError("ipc_uri_invalid", "intent data URI is invalid or too long")
        if not isinstance(self.categories, list) or not all(isinstance(item, str) for item in self.categories):
            raise GolemError("ipc_categories_invalid", "categories must be an array of strings")
        if not isinstance(self.projection, list) or not all(isinstance(item, str) for item in self.projection):
            raise GolemError("ipc_projection_invalid", "projection must be an array of strings")
        if not isinstance(self.selection_args, list) or not all(isinstance(item, str) for item in self.selection_args):
            raise GolemError("ipc_selection_args_invalid", "selection_args must be an array of strings")
        if not isinstance(self.flags, int) or isinstance(self.flags, bool) or not 0 <= self.flags <= 0xFFFFFFFF:
            raise GolemError("ipc_flags_invalid", "flags must be an unsigned 32-bit integer")
        if self.flags != 0:
            raise GolemError(
                "ipc_flags_not_allowed",
                "the safe IPC probe profile does not accept Intent flags",
                hints=["Model URI grants and task flags as separately authorized operations."],
            )
        if not isinstance(self.extras, dict):
            raise GolemError("ipc_extras_invalid", "extras must be an object")
        for key, value in self.extras.items():
            if not isinstance(key, str) or not isinstance(value, (str, bool, int, float)):
                raise GolemError(
                    "ipc_extra_type_invalid",
                    "IPC extras support only string, boolean, integer, long, and double values",
                    context={"key": str(key), "type": type(value).__name__},
                )
            if len(key) > 256 or any(ord(character) < 32 for character in key):
                raise GolemError("ipc_extra_key_invalid", "IPC extra keys must be bounded text")
            if isinstance(value, str) and (
                len(value) > 4096
                or any(ord(character) < 32 and character not in "\t\n\r" for character in value)
            ):
                raise GolemError("ipc_extra_value_invalid", "IPC string extras must be bounded text")
            if isinstance(value, int) and not isinstance(value, bool) and not -(2**63) <= value < 2**63:
                raise GolemError("ipc_extra_range_invalid", "integer extras must fit a signed 64-bit value")
            if isinstance(value, float) and not math.isfinite(value):
                raise GolemError("ipc_extra_range_invalid", "floating-point extras must be finite")
        text_fields = [self.action, self.selection, self.sort_order, *self.categories, *self.projection, *self.selection_args]
        if any(value is not None and (len(value) > 4096 or any(ord(character) < 32 and character not in "\t\n\r" for character in value)) for value in text_fields):
            raise GolemError("ipc_text_invalid", "IPC string fields must be bounded and contain no control characters")
        if len(self.categories) > 16 or len(self.projection) > 32 or len(self.selection_args) > 32 or len(self.extras) > 32:
            raise GolemError("ipc_collection_too_large", "IPC request collections exceed safe bounds")
        if self.operation.startswith("provider_"):
            if self.component or self.action or self.categories or self.extras:
                raise GolemError("ipc_fields_irrelevant", "provider probes cannot include Intent fields")
            if self.operation == "provider_open_file" and (
                self.projection or self.selection or self.selection_args or self.sort_order
            ):
                raise GolemError("ipc_fields_irrelevant", "provider_open_file does not accept query fields")
        elif self.projection or self.selection or self.selection_args or self.sort_order:
            raise GolemError("ipc_fields_irrelevant", "component probes cannot include provider query fields")
        if len(json.dumps(self.to_dict(), separators=(",", ":")).encode()) > 32768:
            raise GolemError(
                "ipc_request_too_large", "the serialized IPC request exceeds 32 KiB"
            )

    def to_dict(self) -> dict:
        return asdict(self)

    def sanitized_dict(self) -> dict:
        """Keep routing metadata while hashing values that may contain app data."""
        payload = self.to_dict()
        payload["uri"] = _sanitize_uri(self.uri)
        payload["extras"] = {
            key: _value_metadata(value) for key, value in self.extras.items()
        }
        payload["selection_args"] = [_value_metadata(value) for value in self.selection_args]
        if self.selection is not None:
            payload["selection"] = _value_metadata(self.selection)
        return payload


@dataclass(frozen=True)
class IPCProbeBuild:
    apk_path: str
    sha256: str
    package: str
    build_tools: str
    platform_api: int
    certificate_sha256: str
    tool_sha256s: dict[str, str]
    cached: bool

    def to_dict(self) -> dict:
        return asdict(self)


class IPCProbeBuilder:
    """Build a small independently signed app that invokes IPC as its own UID."""

    SOURCE_VERSION = "5"

    def __init__(self, output_dir: str | Path | None = None):
        self.output_dir = Path(
            output_dir or (config.GOLEM_HOME / "cache" / "ipc-probe")
        ).expanduser().resolve()

    async def build(self) -> IPCProbeBuild:
        async with _BUILD_LOCK:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            lock = file_lock(self.output_dir / "build.lock")
            await asyncio.to_thread(lock.__enter__)
            try:
                return await self._build_locked()
            finally:
                await asyncio.to_thread(lock.__exit__, None, None, None)

    async def _build_locked(self) -> IPCProbeBuild:
        tools_dir, tools_version = _latest_build_tools()
        android_jar, api = _latest_android_jar()
        javac = shutil.which("javac")
        if not javac:
            raise GolemError(
                "ipc_probe_jdk_missing",
                "building the cross-UID probe requires javac",
                hints=["Install a JDK and rerun golem doctor."],
            )
        aapt2 = _tool(tools_dir, "aapt2")
        d8 = _tool(tools_dir, "d8")
        zipalign = _tool(tools_dir, "zipalign")
        apksigner = _tool(tools_dir, "apksigner")
        tool_sha256s = {
            name: _sha256(Path(path).resolve())
            for name, path in {
                "javac": javac,
                "aapt2": aapt2,
                "d8": d8,
                "zipalign": zipalign,
                "apksigner": apksigner,
            }.items()
        }

        source_hash = hashlib.sha256(
            (
                self.SOURCE_VERSION
                + _MANIFEST
                + _PROBE_SOURCE
                + _RUNNER_SOURCE
                + _FIXTURE_KEYSTORE_B64
            ).encode()
        ).hexdigest()
        final_apk = self.output_dir / "golem-ipc-probe.apk"
        metadata = self.output_dir / "build.json"
        if final_apk.is_file() and metadata.is_file():
            try:
                current = json.loads(metadata.read_text())
                if (
                    current.get("source_sha256") == source_hash
                    and current.get("build_tools") == tools_version
                    and current.get("platform_api") == api
                    and current.get("apk_sha256") == _sha256(final_apk)
                    and current.get("certificate_sha256")
                    and current.get("tool_sha256s") == tool_sha256s
                ):
                    actual_certificate = await _certificate_sha256(apksigner, final_apk)
                    if actual_certificate == current["certificate_sha256"]:
                        return IPCProbeBuild(
                            apk_path=str(final_apk),
                            sha256=current["apk_sha256"],
                            package=PROBE_PACKAGE,
                            build_tools=tools_version,
                            platform_api=api,
                            certificate_sha256=actual_certificate,
                            tool_sha256s=tool_sha256s,
                            cached=True,
                        )
            except (json.JSONDecodeError, OSError, KeyError):
                pass

        source_dir = self.output_dir / "src" / "dev" / "golem" / "probe"
        classes_dir = self.output_dir / "classes"
        dex_dir = self.output_dir / "dex"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(self.output_dir / "src", ignore_errors=True)
        shutil.rmtree(classes_dir, ignore_errors=True)
        shutil.rmtree(dex_dir, ignore_errors=True)
        source_dir.mkdir(parents=True, exist_ok=True)
        classes_dir.mkdir(parents=True, exist_ok=True)
        dex_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = self.output_dir / "AndroidManifest.xml"
        source_path = source_dir / "ProbeActivity.java"
        runner_path = source_dir / "ProbeRunner.java"
        manifest_path.write_text(_MANIFEST)
        source_path.write_text(_PROBE_SOURCE)
        runner_path.write_text(_RUNNER_SOURCE)

        await run(
            [
                javac,
                "-source", "8",
                "-target", "8",
                "-Xlint:-options",
                "-bootclasspath", str(android_jar),
                "-d", str(classes_dir),
                str(source_path), str(runner_path),
            ],
            timeout=120,
            error_code="ipc_probe_javac_failed",
        )
        class_files = sorted(str(path) for path in classes_dir.rglob("*.class"))
        await run(
            [str(d8), "--lib", str(android_jar), "--min-api", "23", "--output", str(dex_dir), *class_files],
            timeout=120,
            error_code="ipc_probe_d8_failed",
        )
        resources_apk = self.output_dir / "resources.apk"
        await run(
            [
                str(aapt2), "link", "-I", str(android_jar),
                "--manifest", str(manifest_path),
                "--min-sdk-version", "23", "--target-sdk-version", str(api),
                "-o", str(resources_apk),
            ],
            timeout=120,
            error_code="ipc_probe_aapt_failed",
        )
        unsigned = self.output_dir / "unsigned.apk"
        shutil.copyfile(resources_apk, unsigned)
        with zipfile.ZipFile(unsigned, "a", compression=zipfile.ZIP_DEFLATED) as archive:
            dex_info = zipfile.ZipInfo("classes.dex", date_time=(1980, 1, 1, 0, 0, 0))
            dex_info.compress_type = zipfile.ZIP_DEFLATED
            dex_info.external_attr = 0o100644 << 16
            archive.writestr(dex_info, (dex_dir / "classes.dex").read_bytes())
        aligned = self.output_dir / "aligned.apk"
        await run(
            [str(zipalign), "-f", "4", str(unsigned), str(aligned)],
            timeout=60,
            error_code="ipc_probe_zipalign_failed",
        )
        keystore = self.output_dir / "probe.jks"
        fixture_keystore = base64.b64decode(_FIXTURE_KEYSTORE_B64, validate=True)
        if not keystore.is_file() or keystore.read_bytes() != fixture_keystore:
            keystore.write_bytes(fixture_keystore)
        await run(
            [
                str(apksigner), "sign", "--ks", str(keystore),
                "--ks-pass", "pass:android", "--key-pass", "pass:android",
                "--out", str(final_apk), str(aligned),
            ],
            timeout=120,
            error_code="ipc_probe_sign_failed",
        )
        certificate_sha256 = await _certificate_sha256(apksigner, final_apk)
        apk_hash = _sha256(final_apk)
        metadata_payload = json.dumps({
            "source_sha256": source_hash,
            "apk_sha256": apk_hash,
            "build_tools": tools_version,
            "platform_api": api,
            "certificate_sha256": certificate_sha256,
            "tool_sha256s": tool_sha256s,
            "built_at": time.time(),
        }, indent=2) + "\n"
        temporary_metadata = metadata.with_suffix(".json.tmp")
        temporary_metadata.write_text(metadata_payload)
        temporary_metadata.replace(metadata)
        return IPCProbeBuild(
            apk_path=str(final_apk),
            sha256=apk_hash,
            package=PROBE_PACKAGE,
            build_tools=tools_version,
            platform_api=api,
            certificate_sha256=certificate_sha256,
            tool_sha256s=tool_sha256s,
            cached=False,
        )


async def invoke_ipc_probe(
    session,
    request: IPCProbeRequest,
    *,
    timeout: float = 15,
    capture_evidence: bool = True,
    experiment_id: str | None = None,
) -> dict:
    """Invoke one bounded operation from the probe UID and collect its result."""
    request.validate()
    if timeout <= 0 or timeout > 120:
        raise GolemError("ipc_timeout_invalid", "IPC probe timeout must be in (0, 120]")
    session._require_active()
    if experiment_id:
        experiment = session.experiments.get(experiment_id)
        if experiment.status != "open":
            raise GolemError(
                "experiment_closed",
                f"experiment {experiment_id} is not open",
            )
        if not capture_evidence:
            raise GolemError(
                "ipc_evidence_required",
                "an experiment-linked IPC probe must capture evidence",
            )
    if not session.policy.configured:
        raise GolemError(
            "ipc_scope_required",
            "cross-UID IPC probing requires a configured session scope policy",
            hints=["Have a human apply a short-lived policy with exact actor and target boundaries."],
        )
    provider_uri = (
        _normalize_content_uri(request.uri)
        if request.operation.startswith("provider_") and request.uri
        else None
    )
    authority = urlparse(provider_uri).netloc if provider_uri else None
    intent_uri = request.uri if provider_uri is None else None
    operation_names = {
        "activity": "ipc.activity.launch",
        "service": "ipc.service.start",
        "broadcast": "ipc.receiver.send",
        "provider_query": "ipc.provider.query",
        "provider_open_file": "ipc.provider.open_read",
    }
    session._authorize(
        operation_names[request.operation],
        "read" if request.operation.startswith("provider_") else "local_write",
        package=request.target_package,
        actor_package=PROBE_PACKAGE,
        component=request.component,
        authority=authority,
        content_uri=provider_uri,
        uri=intent_uri,
    )
    for lifecycle_action in ("ipc.fixture.install", "ipc.fixture.uninstall"):
        session._authorize(
            lifecycle_action,
            "local_write",
            actor_package=PROBE_PACKAGE,
        )
    current_user = await _current_user(session._serial)
    if current_user != request.user_id:
        raise GolemError(
            "ipc_user_not_active",
            "the first IPC probe slice requires the selected Android user to be active",
            context={"requested_user": request.user_id, "active_user": current_user},
        )
    target_snapshot = await _package_snapshot(
        session._serial, request.target_package, user_id=request.user_id
    )
    target_route = _resolve_target_route(target_snapshot, request)
    target_identity = target_snapshot["identity"]
    target_identity.update({
        "component": request.component,
        "authority": authority,
        "route": target_route,
    })
    build = await IPCProbeBuilder().build()
    try:
        await session.app_install(
            build.apk_path,
            _policy_action="ipc.fixture.install",
            _policy_actor=True,
        )
        return await _invoke_installed_probe(
            session,
            request,
            build,
            target_identity=target_identity,
            timeout=timeout,
            capture_evidence=capture_evidence,
            experiment_id=experiment_id,
        )
    finally:
        await _uninstall_fixture(session._serial, request.user_id)


async def _invoke_installed_probe(
    session,
    request: IPCProbeRequest,
    build: IPCProbeBuild,
    *,
    target_identity: dict,
    timeout: float,
    capture_evidence: bool,
    experiment_id: str | None,
) -> dict:
    actor_uid = await _package_uid(session._serial, PROBE_PACKAGE, user_id=request.user_id)
    target_uid = target_identity["uid"]
    if actor_uid == target_uid:
        raise GolemError(
            "ipc_identity_not_isolated",
            "probe and target unexpectedly share an Android UID",
            context={"uid": actor_uid},
            recoverable=False,
        )
    actor_snapshot = await _package_snapshot(
        session._serial, PROBE_PACKAGE, user_id=request.user_id
    )
    actor_identity = actor_snapshot["identity"]
    controller = next(
        (
            item
            for item in actor_snapshot["components"]
            if item["component"] == f"{PROBE_PACKAGE}/{PROBE_PACKAGE}.ProbeActivity"
            and item["type"] == "activity"
        ),
        None,
    )
    if controller is None or controller["exported"] is not False:
        raise GolemError(
            "ipc_fixture_identity_mismatch",
            "the installed fixture controller is missing or exported",
            recoverable=False,
        )
    if actor_identity["requested_permissions"]:
        raise GolemError(
            "ipc_fixture_identity_mismatch",
            "the installed fixture unexpectedly requests Android permissions",
            context={"permissions": actor_identity["requested_permissions"]},
            recoverable=False,
        )
    if not any(
        item["component"] == f"{PROBE_PACKAGE}/{PROBE_PACKAGE}.ProbeRunner"
        and item["target_package"] == PROBE_PACKAGE
        for item in actor_snapshot["instrumentations"]
    ):
        raise GolemError(
            "ipc_fixture_identity_mismatch",
            "the installed fixture does not declare the pinned instrumentation runner",
            recoverable=False,
        )
    if actor_identity["certificate_sha256"] != build.certificate_sha256:
        raise GolemError(
            "ipc_fixture_identity_mismatch",
            "the installed IPC probe signature does not match the fixture that was built",
            context={"expected": build.certificate_sha256, "actual": actor_identity["certificate_sha256"]},
            recoverable=False,
        )
    if set(actor_identity["certificate_sha256s"]) & set(target_identity["certificate_sha256s"]):
        raise GolemError(
            "ipc_identity_not_isolated",
            "probe and target use the same signing certificate",
            context={"certificate_sha256": actor_identity["certificate_sha256"]},
            recoverable=False,
        )

    request_id = f"ipc_{uuid.uuid4().hex}"
    correlation_id = new_correlation_id("ipc")
    body = request.to_dict()
    body["id"] = request_id
    encoded = base64.b64encode(json.dumps(body, separators=(",", ":")).encode()).decode()
    started_at = time.time()
    operation_name = {
        "activity": "activity.launch",
        "service": "service.start",
        "broadcast": "receiver.send",
        "provider_query": "provider.query",
        "provider_open_file": "provider.open_read",
    }[request.operation]
    dispatch_event = runtime_event(
        source="golem:ipc_probe",
        payload={
            "type": "android_ipc",
            "op": operation_name,
            "phase": "request_submitted",
            "request": request.sanitized_dict(),
            "actor": actor_identity,
            "target": target_identity,
        },
        session=session.name,
        device=session._serial,
        package=PROBE_PACKAGE,
        uid=actor_uid,
        component=request.component,
        correlation_id=correlation_id,
        redaction="hashed_values_and_categorized_errors",
    ).to_dict()
    try:
        completed = await run(
            [
                "adb", "-s", session._serial, "shell", "am", "instrument", "-w", "-r",
                "--user", str(request.user_id), "-e", "request", encoded, PROBE_RUNNER,
            ],
            check=False,
            timeout=timeout + 5,
        )
    except GolemError as exc:
        if exc.code == "command_timeout":
            raise GolemError(
                "ipc_probe_timeout",
                "the cross-UID instrumentation probe exceeded its timeout",
                context={"request_id": request_id},
            ) from exc
        raise
    result = _parse_instrumentation_result(completed.stdout, request_id)
    if result.get("caller_package") != PROBE_PACKAGE or result.get("caller_uid") != actor_uid:
        raise GolemError(
            "ipc_probe_identity_mismatch",
            "the instrumentation result did not match the installed actor identity",
            context={
                "expected_package": PROBE_PACKAGE,
                "expected_uid": actor_uid,
                "reported_package": result.get("caller_package"),
                "reported_uid": result.get("caller_uid"),
            },
            recoverable=False,
        )

    safe_result = _sanitize_result(result)
    outcome = _transport_outcome(result, request.operation)
    provider_completed = request.operation.startswith("provider_") and result.get("ok") is True
    result_event = runtime_event(
        source="golem:ipc_probe",
        payload={
            "type": "android_ipc",
            "op": operation_name,
            "phase": "result",
            "transport_outcome": outcome,
            "target_delivery_observed": provider_completed,
            "target_effect_observed": None,
            "target_observed_caller_uid": None,
            "actor": actor_identity,
            "target": target_identity,
            "result": safe_result,
        },
        session=session.name,
        device=session._serial,
        package=PROBE_PACKAGE,
        pid=result.get("caller_pid"),
        uid=actor_uid,
        component=request.component,
        correlation_id=correlation_id,
        redaction="hashed_values_and_categorized_errors",
    ).to_dict()
    payload = {
        "schema_version": 1,
        "ok": True,
        "tool_completed": True,
        "probe_id": request_id,
        "correlation_id": correlation_id,
        "operation": operation_name,
        "transport_outcome": outcome,
        "target_delivery_observed": provider_completed,
        "target_effect_observed": None,
        "target_observed_caller_uid": None,
        "verdict": None,
        "started_at": started_at,
        "finished_at": time.time(),
        "request": request.sanitized_dict(),
        "actor": actor_identity,
        "target": target_identity,
        "build": build.to_dict(),
        "result": safe_result,
        "events": [dispatch_event, result_event],
        "event_ids": [dispatch_event["id"], result_event["id"]],
        "limitation": "Framework acceptance alone does not prove target delivery or security impact. Confirm a target-side identity oracle or authoritative postcondition.",
    }
    payload["duration_ms"] = round((payload["finished_at"] - started_at) * 1000)
    if capture_evidence:
        evidence = session.evidence.capture_custom(
            json.dumps(payload, indent=2, default=str) + "\n",
            ext="json",
            description=f"cross-UID IPC probe: {request.operation}",
            correlation_id=correlation_id,
            event_id=result_event["id"],
        )
        payload["evidence_id"] = evidence.id
        if experiment_id:
            session.experiments.record(
                experiment_id,
                "action",
                f"Ran cross-UID {operation_name} through the unprivileged IPC fixture.",
                evidence_ids=[evidence.id],
                data={"probe_id": request_id, "event_id": dispatch_event["id"]},
            )
            session.experiments.record(
                experiment_id,
                "observation",
                f"Observed {outcome}; no target effect or vulnerability verdict was inferred.",
                evidence_ids=[evidence.id],
                data={
                    "probe_id": request_id,
                    "event_id": result_event["id"],
                    "transport_outcome": outcome,
                    "target_delivery_observed": provider_completed,
                },
            )
            payload["experiment_id"] = experiment_id
    return payload


async def _package_uid(serial: str, package: str, *, user_id: int = 0) -> int:
    result = await run(
        [
            "adb", "-s", serial, "shell", "pm", "list", "packages",
            "--user", str(user_id), "-U", package,
        ],
        check=False,
        timeout=15,
    )
    for line in result.stdout.splitlines():
        if line.startswith(f"package:{package} ") and "uid:" in line:
            value = line.rsplit("uid:", 1)[1].strip()
            if value.isdigit():
                uid = int(value)
                if uid // 100000 != user_id:
                    raise GolemError(
                        "ipc_user_identity_mismatch",
                        "resolved package UID belongs to a different Android user",
                        context={"package": package, "uid": uid, "user_id": user_id},
                    )
                return uid
    raise GolemError(
        "ipc_package_not_installed",
        f"cannot resolve an installed UID for {package}",
        context={"package": package},
    )


async def _package_identity(serial: str, package: str, *, user_id: int = 0) -> dict:
    return (await _package_snapshot(serial, package, user_id=user_id))["identity"]


async def _package_snapshot(serial: str, package: str, *, user_id: int = 0) -> dict:
    tools_dir, _ = _latest_build_tools()
    apksigner = _tool(tools_dir, "apksigner")
    apkanalyzer = _apkanalyzer()
    uid = await _package_uid(serial, package, user_id=user_id)
    package_path = await run(
        ["adb", "-s", serial, "shell", "pm", "path", "--user", str(user_id), package],
        check=False,
        timeout=15,
    )
    remotes = [
        line.removeprefix("package:").strip()
        for line in package_path.stdout.splitlines()
        if line.startswith("package:")
    ]
    if not remotes:
        raise GolemError("ipc_package_path_missing", f"cannot resolve the base APK for {package}")
    with tempfile.TemporaryDirectory(prefix="golem-ipc-identity-") as directory:
        locals_: list[Path] = []
        for index, remote in enumerate(remotes):
            local = Path(directory) / f"package-{index}.apk"
            pulled = await run(
                ["adb", "-s", serial, "pull", remote, str(local)],
                check=False,
                timeout=60,
            )
            if pulled.returncode != 0 or not local.is_file():
                raise GolemError(
                    "ipc_package_identity_failed",
                    f"cannot inspect the installed APK identity for {package}",
                )
            locals_.append(local)
        certificates = sorted({
            certificate
            for apk in locals_
            for certificate in await _certificate_sha256s(apksigner, apk)
        })
        components: list[dict] = []
        instrumentations: list[dict] = []
        requested_permissions: set[str] = set()
        version_name = None
        version_code = None
        for apk in locals_:
            manifest = await run(
                [str(apkanalyzer), "manifest", "print", str(apk)],
                timeout=60,
                error_code="ipc_package_manifest_failed",
            )
            parsed = _parse_manifest_metadata(manifest.stdout, package)
            components.extend(parsed["components"])
            instrumentations.extend(parsed["instrumentations"])
            requested_permissions.update(parsed["requested_permissions"])
            version_name = version_name or parsed["version_name"]
            version_code = version_code or parsed["version_code"]
        hashes = [_sha256(apk) for apk in locals_]
        identity = {
            "package": package,
            "uid": uid,
            "user_id": user_id,
            "version_name": version_name,
            "version_code": version_code,
            "apk_sha256": hashes[0],
            "apk_sha256s": hashes,
            "certificate_sha256": certificates[0],
            "certificate_sha256s": certificates,
            "requested_permissions": sorted(requested_permissions),
        }
        return {
            "identity": identity,
            "components": components,
            "instrumentations": instrumentations,
        }


async def _current_user(serial: str) -> int:
    result = await run(
        ["adb", "-s", serial, "shell", "am", "get-current-user"],
        timeout=15,
        error_code="ipc_user_query_failed",
    )
    value = result.stdout.strip()
    if not value.isdigit():
        raise GolemError("ipc_user_query_failed", "Android did not return a valid current user")
    return int(value)


async def _uninstall_fixture(serial: str, user_id: int) -> None:
    await run(
        [
            "adb", "-s", serial, "shell", "pm", "uninstall",
            "--user", str(user_id), PROBE_PACKAGE,
        ],
        check=False,
        timeout=30,
    )


def _parse_instrumentation_result(stdout: str, request_id: str) -> dict:
    matches = re.findall(r"^INSTRUMENTATION_RESULT: result=([A-Za-z0-9+/=]+)$", stdout, re.MULTILINE)
    if len(matches) != 1:
        runner_class = re.findall(r"^INSTRUMENTATION_RESULT: runner_error_class=(.*)$", stdout, re.MULTILINE)
        raise GolemError(
            "ipc_probe_result_invalid",
            "the instrumentation runner did not return exactly one result",
            context={"runner_error_class": runner_class[-1].strip() if runner_class else None},
        )
    try:
        decoded = base64.b64decode(matches[0], validate=True)
        if len(decoded) > 65536:
            raise ValueError("decoded result exceeds 64 KiB")
        result = json.loads(decoded.decode())
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise GolemError(
            "ipc_probe_result_invalid",
            "the instrumentation runner returned malformed result data",
            context={"exception": type(exc).__name__},
        ) from exc
    if not isinstance(result, dict) or result.get("request_id") != request_id:
        raise GolemError(
            "ipc_probe_result_mismatch",
            "the instrumentation result did not match the submitted request",
        )
    return result


async def _certificate_sha256(apksigner: Path, apk: Path) -> str:
    certificates = await _certificate_sha256s(apksigner, apk)
    return certificates[0]


async def _certificate_sha256s(apksigner: Path, apk: Path) -> list[str]:
    verified = await run(
        [str(apksigner), "verify", "--print-certs", str(apk)],
        timeout=60,
        error_code="ipc_probe_signature_invalid",
    )
    certificates: list[str] = []
    for line in verified.stdout.splitlines():
        if " certificate SHA-256 digest:" in line and line.startswith("Signer #"):
            digest = line.split(" certificate SHA-256 digest:", 1)[1].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                certificates.append(digest)
    if certificates:
        return sorted(set(certificates))
    raise GolemError(
        "ipc_probe_signature_missing",
        f"apksigner did not report a SHA-256 signing certificate for {apk}",
    )


def _apkanalyzer() -> Path:
    available = shutil.which("apkanalyzer")
    if available:
        return Path(available)
    candidate = config.ANDROID_HOME / "cmdline-tools" / "latest" / "bin" / (
        "apkanalyzer.bat" if platform.system() == "Windows" else "apkanalyzer"
    )
    if candidate.is_file():
        return candidate
    raise GolemError(
        "ipc_probe_apkanalyzer_missing",
        "apkanalyzer is required to verify installed component ownership",
        hints=["Install Android SDK command-line tools."],
    )


def _parse_manifest_metadata(xml: str, expected_package: str) -> dict:
    android = "{http://schemas.android.com/apk/res/android}"
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise GolemError(
            "ipc_package_manifest_invalid",
            "apkanalyzer returned an invalid installed manifest",
        ) from exc
    package = root.get("package")
    if package != expected_package:
        raise GolemError(
            "ipc_package_manifest_mismatch",
            "the installed manifest package does not match the requested package",
            context={"expected": expected_package, "actual": package},
        )
    application = root.find("application")
    application_permission = application.get(android + "permission") if application is not None else None
    components: list[dict] = []
    if application is not None:
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for element in application.findall(kind):
                raw_name = element.get(android + "name")
                if not raw_name:
                    continue
                component = _canonical_component(package, raw_name)
                explicit_exported = element.get(android + "exported")
                exported = None if explicit_exported is None else explicit_exported.lower() == "true"
                permission = element.get(android + "permission") or application_permission
                item = {
                    "package": package,
                    "type": kind,
                    "component": f"{package}/{component}",
                    "class_name": component,
                    "enabled": _optional_bool(element.get(android + "enabled")),
                    "exported": exported,
                    "permission": permission,
                }
                if kind == "provider":
                    raw_authorities = element.get(android + "authorities") or ""
                    item.update({
                        "authorities": [value for value in raw_authorities.split(";") if value],
                        "read_permission": element.get(android + "readPermission") or permission,
                        "write_permission": element.get(android + "writePermission") or permission,
                    })
                if kind == "activity-alias":
                    target = element.get(android + "targetActivity")
                    item["target_activity"] = _canonical_component(package, target) if target else None
                components.append(item)
    instrumentations = []
    for element in root.findall("instrumentation"):
        raw_name = element.get(android + "name")
        if raw_name:
            instrumentations.append({
                "component": f"{package}/{_canonical_component(package, raw_name)}",
                "target_package": element.get(android + "targetPackage"),
            })
    requested_permissions = sorted({
        name
        for element in root.findall("uses-permission")
        if (name := element.get(android + "name"))
    })
    return {
        "version_name": root.get(android + "versionName"),
        "version_code": root.get(android + "versionCode"),
        "components": components,
        "instrumentations": instrumentations,
        "requested_permissions": requested_permissions,
    }


def _canonical_component(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _optional_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.lower() == "true"


def _resolve_target_route(snapshot: dict, request: IPCProbeRequest) -> dict:
    if request.operation.startswith("provider_"):
        authority = urlparse(request.uri or "").netloc
        for component in snapshot["components"]:
            if component["type"] == "provider" and authority in component.get("authorities", []):
                return component
        raise GolemError(
            "ipc_authority_target_mismatch",
            "the content provider authority is not declared by target_package",
            context={"package": request.target_package, "authority": authority},
        )
    _, raw_class = (request.component or "").split("/", 1)
    expected_component = f"{request.target_package}/{_canonical_component(request.target_package, raw_class)}"
    accepted_types = {
        "activity": {"activity", "activity-alias"},
        "service": {"service"},
        "broadcast": {"receiver"},
    }[request.operation]
    for component in snapshot["components"]:
        if component["component"] == expected_component and component["type"] in accepted_types:
            return component
    raise GolemError(
        "ipc_component_not_declared",
        "the explicit component and operation type do not match target_package",
        context={"package": request.target_package, "component": request.component},
    )


def _sanitize_uri(value: str | None) -> str | None:
    if value is None:
        return None
    parsed = urlparse(value)
    path = parsed.path or ""
    path_marker = hashlib.sha256(path.encode()).hexdigest()[:16] if path else ""
    suffix = f"/<path-sha256:{path_marker}>" if path else ""
    return f"{parsed.scheme}://{parsed.netloc}{suffix}"


def _normalize_content_uri(value: str) -> str:
    if any(ord(character) < 32 for character in value) or len(value) > 4096:
        raise GolemError("ipc_uri_invalid", "content URI is invalid or too long")
    parsed = urlparse(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise GolemError("ipc_uri_invalid", "content URI contains an invalid port") from exc
    if (
        parsed.scheme != "content"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or "%" in parsed.netloc
        or parsed.fragment
    ):
        raise GolemError(
            "ipc_uri_invalid",
            "provider operations require an unambiguous content://authority/path URI",
        )
    lowered_path = parsed.path.lower()
    decoded_path = unquote(parsed.path)
    if (
        "%2f" in lowered_path
        or "%5c" in lowered_path
        or "\\" in decoded_path
        or any(segment in {".", ".."} for segment in decoded_path.split("/"))
        or any(ord(character) < 32 for character in decoded_path)
    ):
        raise GolemError(
            "ipc_uri_invalid",
            "content URI path contains ambiguous separators or traversal segments",
        )
    return value


def _value_metadata(value: Any) -> dict:
    encoded = str(value).encode()
    return {
        "type": type(value).__name__,
        "length": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _sanitize_result(result: dict) -> dict:
    safe = {key: value for key, value in result.items() if key not in {"error"}}
    if "error" in result:
        safe["error_metadata"] = _value_metadata(str(result["error"]))
    return safe


def _transport_outcome(result: dict, operation: str) -> str:
    if result.get("ok") is True:
        return "target_call_completed" if operation.startswith("provider_") else "framework_accepted"
    error_class = str(result.get("error_class", ""))
    error = str(result.get("error", "")).lower()
    if "SecurityException" in error_class or "permission denial" in error:
        return "permission_denied"
    if "ActivityNotFoundException" in error_class or "NameNotFoundException" in error_class:
        return "not_found"
    if "background" in error and "start" in error:
        return "background_restricted"
    return "target_error"


def _latest_build_tools() -> tuple[Path, str]:
    root = config.ANDROID_HOME / "build-tools"
    selected = root / _BUILD_TOOLS_VERSION
    if not selected.is_dir():
        raise GolemError(
            "ipc_probe_build_tools_missing",
            f"Android build-tools {_BUILD_TOOLS_VERSION} is required under {root}",
            hints=[f"Install SDK build-tools {_BUILD_TOOLS_VERSION}."],
        )
    return selected, selected.name


def _latest_android_jar() -> tuple[Path, int]:
    jar = config.ANDROID_HOME / "platforms" / f"android-{_PLATFORM_API}" / "android.jar"
    if not jar.is_file():
        raise GolemError(
            "ipc_probe_platform_missing",
            f"Android platform {_PLATFORM_API} is required at {jar}",
            hints=[f"Install SDK platform android-{_PLATFORM_API}."],
        )
    return jar, _PLATFORM_API


def _tool(directory: Path, name: str) -> Path:
    suffixes = (".bat", ".exe", "") if platform.system() == "Windows" else ("",)
    for suffix in suffixes:
        path = directory / f"{name}{suffix}"
        if path.is_file():
            return path
    raise GolemError(
        "ipc_probe_tool_missing", f"Android build tool {name!r} is missing from {directory}"
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


# Public, fixture-only signing material. It carries no production authority; a
# fixed key makes independent clean builds and installed-actor identity checks
# reproducible across operator machines.
_FIXTURE_KEYSTORE_B64 = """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"""


_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="dev.golem.probe">
  <uses-sdk android:minSdkVersion="23" />
  <instrumentation android:name=".ProbeRunner"
      android:targetPackage="dev.golem.probe" android:functionalTest="true" />
  <application android:allowBackup="false" android:debuggable="false"
      android:label="Golem IPC Probe" android:usesCleartextTraffic="false">
    <activity android:name=".ProbeActivity" android:exported="false"
        android:excludeFromRecents="true" android:noHistory="true" />
  </application>
</manifest>
"""


_PROBE_SOURCE = r'''package dev.golem.probe;

import android.app.Activity;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.Iterator;

public final class ProbeActivity extends Activity {
    private static final int MAX_ROWS = 20;
    private static final int MAX_COLUMNS = 32;
    private static final int MAX_BYTES = 1024 * 1024;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
    }

    public String runEncoded(String encoded) {
        String id = "unknown";
        JSONObject out = new JSONObject();
        try {
            JSONObject request = new JSONObject(new String(Base64.decode(encoded, Base64.DEFAULT), "UTF-8"));
            id = request.optString("id", id);
            out.put("request_id", id);
            out.put("caller_package", getPackageName());
            out.put("caller_uid", Process.myUid());
            out.put("caller_pid", Process.myPid());
            out.put("operation", request.getString("operation"));
            execute(request, out);
            out.put("ok", true);
        } catch (Throwable error) {
            try {
                out.put("ok", false);
                out.put("error_class", error.getClass().getName());
                out.put("error", String.valueOf(error.getMessage()));
            } catch (Throwable ignored) {}
        }
        return Base64.encodeToString(out.toString().getBytes(), Base64.NO_WRAP);
    }

    private void execute(JSONObject request, JSONObject out) throws Exception {
        String operation = request.getString("operation");
        if ("activity".equals(operation)) {
            Intent intent = makeIntent(request);
            startActivity(intent);
            out.put("dispatch", "startActivity");
        } else if ("service".equals(operation)) {
            ComponentName result = startService(makeIntent(request));
            out.put("dispatch", "startService");
            out.put("returned_component", result == null ? JSONObject.NULL : result.flattenToShortString());
        } else if ("broadcast".equals(operation)) {
            sendBroadcast(makeIntent(request));
            out.put("dispatch", "sendBroadcast");
        } else if ("provider_query".equals(operation)) {
            query(request, out);
        } else if ("provider_open_file".equals(operation)) {
            openFile(request, out);
        } else {
            throw new IllegalArgumentException("unsupported operation");
        }
    }

    private Intent makeIntent(JSONObject request) throws Exception {
        Intent intent = new Intent();
        String component = request.optString("component", "");
        ComponentName parsed = ComponentName.unflattenFromString(component);
        if (parsed == null) throw new IllegalArgumentException("invalid component");
        intent.setComponent(parsed);
        String action = request.optString("action", "");
        if (!action.isEmpty()) intent.setAction(action);
        String uri = request.optString("uri", "");
        if (!uri.isEmpty()) intent.setData(Uri.parse(uri));
        intent.setFlags(request.optInt("flags", 0));
        JSONArray categories = request.optJSONArray("categories");
        if (categories != null) for (int i = 0; i < categories.length(); i++) intent.addCategory(categories.getString(i));
        JSONObject extras = request.optJSONObject("extras");
        if (extras != null) {
            Iterator<String> keys = extras.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                Object value = extras.get(key);
                if (value instanceof Boolean) intent.putExtra(key, (Boolean) value);
                else if (value instanceof Integer) intent.putExtra(key, (Integer) value);
                else if (value instanceof Long) intent.putExtra(key, (Long) value);
                else if (value instanceof Double) intent.putExtra(key, (Double) value);
                else intent.putExtra(key, String.valueOf(value));
            }
        }
        return intent;
    }

    private void query(JSONObject request, JSONObject out) throws Exception {
        ContentResolver resolver = getContentResolver();
        String[] projection = jsonStrings(request.optJSONArray("projection"));
        String[] selectionArgs = jsonStrings(request.optJSONArray("selection_args"));
        String selection = nullable(request, "selection");
        String sort = nullable(request, "sort_order");
        Cursor cursor = resolver.query(Uri.parse(request.getString("uri")), projection, selection, selectionArgs, sort);
        if (cursor == null) {
            out.put("cursor", JSONObject.NULL);
            return;
        }
        try {
            out.put("columns", new JSONArray(cursor.getColumnNames()));
            JSONArray rows = new JSONArray();
            int seen = 0;
            while (cursor.moveToNext()) {
                if (seen++ >= MAX_ROWS) break;
                JSONObject row = new JSONObject();
                for (int i = 0; i < Math.min(cursor.getColumnCount(), MAX_COLUMNS); i++) {
                    JSONObject value = new JSONObject();
                    value.put("type", cursor.getType(i));
                    if (cursor.isNull(i)) {
                        value.put("null", true);
                    } else if (cursor.getType(i) == Cursor.FIELD_TYPE_BLOB) {
                        byte[] bytes = cursor.getBlob(i);
                        value.put("length", bytes.length);
                        value.put("sha256", hex(MessageDigest.getInstance("SHA-256").digest(bytes)));
                    } else {
                        String text = cursor.getString(i);
                        value.put("length", text.length());
                        value.put("sha256", hex(MessageDigest.getInstance("SHA-256").digest(text.getBytes("UTF-8"))));
                    }
                    row.put(cursor.getColumnName(i), value);
                }
                rows.put(row);
            }
            out.put("rows", rows);
            out.put("returned_rows", rows.length());
            out.put("total_rows", cursor.getCount());
            out.put("truncated", cursor.getCount() > rows.length());
        } finally {
            cursor.close();
        }
    }

    private void openFile(JSONObject request, JSONObject out) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        int count = 0;
        boolean truncated = false;
        ParcelFileDescriptor descriptor = getContentResolver().openFileDescriptor(Uri.parse(request.getString("uri")), "r");
        if (descriptor == null) throw new IllegalStateException("provider returned no file descriptor");
        try (FileInputStream input = new ParcelFileDescriptor.AutoCloseInputStream(descriptor)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) {
                int accepted = Math.min(read, MAX_BYTES - count);
                if (accepted > 0) digest.update(buffer, 0, accepted);
                count += accepted;
                if (count >= MAX_BYTES) { truncated = input.read() != -1; break; }
            }
        }
        out.put("bytes_hashed", count);
        out.put("sha256", hex(digest.digest()));
        out.put("truncated", truncated);
    }

    private static String[] jsonStrings(JSONArray values) throws Exception {
        if (values == null || values.length() == 0) return null;
        String[] result = new String[values.length()];
        for (int i = 0; i < values.length(); i++) result[i] = values.getString(i);
        return result;
    }

    private static String nullable(JSONObject object, String key) {
        return object.isNull(key) ? null : object.optString(key, null);
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }
}
'''


_RUNNER_SOURCE = r'''package dev.golem.probe;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;

public final class ProbeRunner extends Instrumentation {
    private Bundle arguments;

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        this.arguments = arguments;
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        ProbeActivity activity = null;
        try {
            String request = arguments == null ? null : arguments.getString("request");
            if (request == null || request.length() == 0) throw new IllegalArgumentException("missing request");
            Intent controller = new Intent();
            controller.setClassName("dev.golem.probe", "dev.golem.probe.ProbeActivity");
            controller.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity = (ProbeActivity) startActivitySync(controller);
            result.putString("result", activity.runEncoded(request));
            finish(Activity.RESULT_OK, result);
        } catch (Throwable error) {
            result.putString("runner_error_class", error.getClass().getName());
            result.putString("runner_error", String.valueOf(error.getMessage()));
            finish(Activity.RESULT_CANCELED, result);
        } finally {
            final ProbeActivity current = activity;
            if (current != null) runOnMainSync(new Runnable() {
                @Override public void run() { current.finish(); }
            });
        }
    }
}
'''
