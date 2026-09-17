"""Generate bounded, explicitly unvalidated IPC experiments from manifests."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from golem.errors import GolemError
from golem.ipc import IPCProbeRequest


PLAN_SCHEMA_VERSION = 1
MAX_CANDIDATES = 200
MAX_PER_COMPONENT = 4
MAX_ACTIONS_PER_COMPONENT = 2
MAX_DEEP_LINKS_PER_COMPONENT = 2
MAX_AUTHORITIES_PER_PROVIDER = 8


def build_static_ipc_probe_plan(analysis) -> dict:
    """Return deterministic candidates without treating exposure as a finding."""
    plan = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "status": "unvalidated_static_candidates",
        "generator": "manifest-v1",
        "limits": {
            "max_candidates": MAX_CANDIDATES,
            "max_per_component": MAX_PER_COMPONENT,
            "max_actions_per_component": MAX_ACTIONS_PER_COMPONENT,
            "max_deep_links_per_component": MAX_DEEP_LINKS_PER_COMPONENT,
            "max_authorities_per_provider": MAX_AUTHORITIES_PER_PROVIDER,
            "extras": "none",
            "provider_operations": ["provider_query"],
            "request_bytes": 32768,
            "timeout_seconds": 15,
        },
        "truncated": False,
        "dropped_candidates": 0,
        "candidates": [],
    }
    package = analysis.package_name
    if not package:
        plan["status"] = "package_unresolved"
        return plan

    candidates: list[dict] = []
    seen: dict[str, dict] = {}
    components = sorted(
        analysis.exported_components,
        key=lambda item: (
            str(item.get("manifest_path", "")),
            str(item.get("type", "")),
            str(item.get("canonical_component") or item.get("name", "")),
        ),
    )
    for component in components:
        try:
            per_component = _component_candidates(package, component)
        except GolemError:
            plan["dropped_candidates"] += 1
            continue
        for candidate in per_component[:MAX_PER_COMPONENT]:
            identity = {
                "target": candidate["target"],
                "request": candidate["request"],
                "intent_filter_index": candidate["source"]["intent_filter_index"],
            }
            canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
            identifier = f"ipc_{hashlib.sha256(canonical.encode()).hexdigest()[:16]}"
            if identifier in seen:
                existing = seen[identifier]
                source = candidate["source"]["manifest_path"]
                if source not in existing["source"]["manifest_paths"]:
                    existing["source"]["manifest_paths"].append(source)
                continue
            seen[identifier] = candidate
            candidate["id"] = identifier
            candidates.append(candidate)

    if len(candidates) > MAX_CANDIDATES:
        plan["truncated"] = True
        plan["dropped_candidates"] += len(candidates) - MAX_CANDIDATES
        candidates = candidates[:MAX_CANDIDATES]
    plan["candidates"] = candidates
    return plan


def _component_candidates(package: str, component: dict) -> list[dict]:
    kind = component.get("type")
    canonical = component.get("canonical_component") or _canonical_name(
        package, component.get("name", "")
    )
    flattened = f"{package}/{canonical}" if canonical else None
    if not flattened and kind != "provider":
        return []
    if kind in {"activity", "activity-alias"}:
        requests = [(IPCProbeRequest(
            operation="activity",
            target_package=package,
            component=flattened,
        ), None, None)]
        deep_links = 0
        for intent_filter in component.get("intent_filters", []):
            for data in intent_filter.get("data", []):
                uri = _concrete_uri(data)
                if uri is None or deep_links >= MAX_DEEP_LINKS_PER_COMPONENT:
                    continue
                requests.append((IPCProbeRequest(
                    operation="activity",
                    target_package=package,
                    component=flattened,
                    action=_first(intent_filter.get("actions", [])),
                    categories=list(intent_filter.get("categories", [])),
                    uri=uri,
                ), intent_filter.get("index"), uri))
                deep_links += 1
        return [
            _candidate(component, request, filter_index=index, deep_link=uri)
            for request, index, uri in requests
        ]

    if kind in {"service", "receiver"}:
        operation = "service" if kind == "service" else "broadcast"
        requests = [(IPCProbeRequest(
            operation=operation,
            target_package=package,
            component=flattened,
        ), None)]
        actions: list[tuple[str, int | None, list[str]]] = []
        for intent_filter in component.get("intent_filters", []):
            for action in intent_filter.get("actions", []):
                item = (action, intent_filter.get("index"), list(intent_filter.get("categories", [])))
                if item not in actions:
                    actions.append(item)
        for action, index, categories in actions[:MAX_ACTIONS_PER_COMPONENT]:
            requests.append((IPCProbeRequest(
                operation=operation,
                target_package=package,
                component=flattened,
                action=action,
                categories=categories,
            ), index))
        return [
            _candidate(component, request, filter_index=index)
            for request, index in requests
        ]

    if kind == "provider":
        raw = component.get("authorities") or ""
        authorities = [
            value.strip()
            for value in raw.split(";")
            if value.strip() and "$" not in value and "{" not in value
        ][:MAX_AUTHORITIES_PER_PROVIDER]
        return [
            _candidate(
                component,
                IPCProbeRequest(
                    operation="provider_query",
                    target_package=package,
                    uri=f"content://{authority}/",
                ),
                authority=authority,
            )
            for authority in authorities
        ]
    return []


def _candidate(
    component: dict,
    request: IPCProbeRequest,
    *,
    filter_index: int | None = None,
    deep_link: str | None = None,
    authority: str | None = None,
) -> dict:
    request.validate()
    kind = component.get("type")
    permission = (
        component.get("read_permission")
        if kind == "provider"
        else component.get("permission")
    )
    permission_source = (
        component.get("read_permission_source")
        if kind == "provider"
        else component.get("permission_source", "none")
    )
    return {
        "status": "unvalidated",
        "target": {
            "package": request.target_package,
            "kind": kind,
            "component": request.component,
            "authority": authority,
            "exported": component.get("exported"),
            "exported_basis": component.get("exported_basis"),
            "enabled": component.get("enabled"),
            "permission": permission,
            "permission_source": permission_source or "none",
        },
        "request": request.to_dict(),
        "source": {
            "manifest_path": component.get("manifest_path"),
            "manifest_paths": [component.get("manifest_path")],
            "intent_filter_index": filter_index,
        },
        "hints": {
            "actions": list(component.get("actions", [])),
            "categories": list(component.get("categories", [])),
            "deep_link": deep_link,
            "target_activity": component.get("target_activity"),
            "grant_uri_permissions": component.get("grant_uri_permissions"),
        },
        "safety": {
            "classification": "read" if kind == "provider" else "local_write",
            "cross_uid_required": True,
            "automatic_execution": False,
            "reason": (
                "Static exposure is only a reachability candidate; policy, a clean snapshot, "
                "runtime identity, and an authoritative postcondition are required."
            ),
        },
    }


def _concrete_uri(data: dict[str, Any]) -> str | None:
    scheme = data.get("scheme")
    if not scheme:
        return None
    if data.get("path_pattern") or data.get("path_advanced_pattern"):
        return None
    host = data.get("host") or ""
    port = f":{data['port']}" if data.get("port") else ""
    path = data.get("path") or data.get("path_prefix") or ""
    return f"{scheme}://{host}{port}{path}"


def _canonical_name(package: str, name: str) -> str | None:
    if not name:
        return None
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _first(values: list[str]) -> str | None:
    return values[0] if values else None
