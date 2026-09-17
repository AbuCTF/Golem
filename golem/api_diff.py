"""Scoped, identity-aware API differential testing for loopback fixtures.

The built-in transport is bounded and refuses non-loopback destinations and
redirect following. The low-level engine accepts injected transports for unit
tests; evidence-producing surfaces always use the built-in transport.
Results are observations only; they never claim that a target is vulnerable.
"""

from __future__ import annotations

import inspect
import ipaddress
import asyncio
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Protocol
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse, urlunparse

from golem.errors import GolemError


MAX_CASES = 20
MAX_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 1_048_576
MAX_PLAN_BYTES = 262_144
MAX_REQUEST_BODY_BYTES = 65_536
MAX_OUTPUT_BODY_BYTES = 2_048
MAX_STATE_OUTPUT_BYTES = 16_384
_PLACEHOLDER = re.compile(r"\$\{(secret|value)\.([A-Za-z][A-Za-z0-9_]*)\}")
_SENSITIVE_NAME = re.compile(
    r"(?:^|[-_])(access|api[-_]?key|auth|authorization|bearer|cookie|credential|jwt|passwd|password|private[-_]?key|refresh|secret|session|token)(?:$|[-_])",
    re.IGNORECASE,
)
_SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "set-cookie",
}
_VOLATILE_RESPONSE_HEADERS = {"date", "server", "set-cookie", "x-request-id", "traceparent"}
_MUTATION_DIMENSIONS = {"principal", "path", "query", "header", "json_pointer"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_FORBIDDEN_REQUEST_HEADERS = {
    "connection",
    "content-length",
    "host",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def _strict(data: Mapping[str, Any], allowed: set[str], required: set[str], label: str) -> None:
    if not isinstance(data, Mapping):
        raise GolemError("api_diff_schema_invalid", f"{label} must be an object")
    keys = set(data)
    unknown = sorted(
        (key if isinstance(key, str) else repr(key))
        for key in keys
        if key not in allowed
    )
    missing = sorted(key for key in required if key not in keys)
    if unknown or missing:
        raise GolemError(
            "api_diff_schema_invalid",
            f"invalid {label} fields",
            context={"unknown": unknown, "missing": missing},
        )


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise GolemError("api_diff_schema_invalid", f"{label} must be a non-empty string")
    return value


def _identifier(value: Any, label: str) -> str:
    value = _text(value, label)
    if not _IDENTIFIER.fullmatch(value):
        raise GolemError(
            "api_diff_schema_invalid",
            f"{label} must be a bounded identifier",
        )
    return value


def _string_list(value: Any, label: str, *, maximum: int) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise GolemError("api_diff_schema_invalid", f"{label} must be a bounded string array")
    if not all(isinstance(item, str) and item for item in value):
        raise GolemError("api_diff_schema_invalid", f"{label} must contain non-empty strings")
    return value


def _is_sensitive_name(name: str) -> bool:
    acronym_split = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "-", name)
    camel_split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", acronym_split)
    normalized = re.sub(r"[^a-z0-9]+", "-", camel_split.lower()).strip("-")
    return normalized in _SENSITIVE_HEADERS or bool(_SENSITIVE_NAME.search(normalized))


def _has_secret_ref(value: str) -> bool:
    return any(kind == "secret" for kind, _ in _PLACEHOLDER.findall(value))


def _ensure_local_url(url: str, *, validate_template_query: bool = False) -> None:
    if len(url) > 4096 or any(ord(character) < 32 for character in url):
        raise GolemError("api_diff_url_invalid", "request URL is invalid or too long")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.hostname is None:
        raise GolemError(
            "api_diff_url_invalid",
            "API differential URLs must be absolute HTTP(S) URLs",
        )
    if parsed.username is not None or parsed.password is not None:
        raise GolemError("api_diff_inline_secret", "URL userinfo is not permitted")
    if parsed.fragment:
        raise GolemError("api_diff_url_invalid", "request URL fragments are not permitted")
    if parsed.params:
        raise GolemError("api_diff_url_invalid", "semicolon URL parameters are not permitted")
    if "${" in parsed.netloc:
        raise GolemError("api_diff_scope_invalid", "the target host and port must be literal")
    if _has_secret_ref(parsed.path):
        raise GolemError(
            "api_diff_secret_ref_invalid",
            "secret references are not permitted in URL paths",
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise GolemError("api_diff_url_invalid", "request URL contains an invalid port") from exc
    if port == 0:
        raise GolemError("api_diff_url_invalid", "request URL port must be between 1 and 65535")
    if re.search(r"%(?:2e|5c|25)", parsed.path, re.IGNORECASE):
        raise GolemError(
            "api_diff_url_invalid",
            "encoded path dots, backslashes, and nested escapes are not permitted",
        )
    decoded_path = unquote(parsed.path)
    if "\\" in decoded_path or any(
        segment in {".", ".."} for segment in decoded_path.split("/")
    ):
        raise GolemError("api_diff_url_invalid", "ambiguous or dot-segment paths are not permitted")
    host = parsed.hostname.lower()
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if not local:
        raise GolemError(
            "api_diff_scope_invalid",
            "the offline API differential slice only accepts literal local hosts",
            context={"host": host},
        )
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if validate_template_query and _is_sensitive_name(key) and not _has_secret_ref(value):
            raise GolemError(
                "api_diff_inline_secret",
                f"sensitive query parameter {key!r} must use a secret reference",
            )


def _http_boundary(url: str, method: str) -> tuple[str, str, str]:
    _ensure_local_url(url)
    parsed = urlparse(url)
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    host = parsed.hostname or ""
    bracketed = f"[{host}]" if ":" in host else host
    origin = f"{parsed.scheme}://{bracketed}:{port}"
    return origin, parsed.path or "/", method.upper()


def _check_sensitive_json(value: Any, path: str = "$", depth: int = 0) -> None:
    if depth > 32:
        raise GolemError("api_diff_bounds_invalid", "request JSON nesting exceeds 32 levels")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise GolemError("api_diff_schema_invalid", f"JSON key at {path} must be a string")
            if "${" in key:
                raise GolemError("api_diff_placeholder_invalid", "JSON object keys cannot contain placeholders")
            if _is_sensitive_name(key):
                if not isinstance(item, str) or not _has_secret_ref(item):
                    raise GolemError(
                        "api_diff_inline_secret",
                        f"sensitive JSON field {path}.{key} must use a secret reference",
                    )
            _check_sensitive_json(item, f"{path}.{key}", depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _check_sensitive_json(item, f"{path}[{index}]", depth + 1)


@dataclass(frozen=True)
class SecretRef:
    provider: str
    key: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SecretRef":
        _strict(data, {"provider", "key"}, {"provider", "key"}, "secret reference")
        provider = _text(data["provider"], "secret provider")
        key = _text(data["key"], "secret key")
        if provider != "env":
            raise GolemError(
                "api_diff_secret_provider_invalid",
                "only environment-backed secret references are supported",
            )
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise GolemError("api_diff_secret_ref_invalid", "invalid environment variable name")
        return cls(provider=provider, key=key)

    def resolve(self, environ: Mapping[str, str] | None = None) -> str:
        source = os.environ if environ is None else environ
        value = source.get(self.key)
        if not value:
            raise GolemError(
                "api_diff_secret_missing",
                f"required environment secret is unavailable: {self.key}",
                context={"provider": self.provider, "key": self.key},
            )
        if len(value.encode()) > 16_384:
            raise GolemError(
                "api_diff_secret_too_large",
                f"environment secret exceeds 16 KiB: {self.key}",
            )
        return value


@dataclass(frozen=True)
class Principal:
    id: str
    secrets: tuple[tuple[str, SecretRef], ...]

    @classmethod
    def from_dict(cls, principal_id: str, data: Mapping[str, Any]) -> "Principal":
        _strict(data, {"secrets"}, {"secrets"}, f"principal {principal_id!r}")
        raw = data["secrets"]
        if not isinstance(raw, Mapping) or not raw or len(raw) > 16:
            raise GolemError("api_diff_schema_invalid", "principal secrets must be a non-empty object")
        bindings = []
        for slot, reference in raw.items():
            if not isinstance(slot, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", slot):
                raise GolemError("api_diff_schema_invalid", "invalid principal secret slot")
            bindings.append((slot, SecretRef.from_dict(reference)))
        return cls(id=_identifier(principal_id, "principal id"), secrets=tuple(sorted(bindings)))


@dataclass(frozen=True)
class RequestTemplate:
    id: str
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    json_body: str | None = None
    timeout_seconds: float = 10.0
    max_response_bytes: int = 262_144
    ignore_response_headers: tuple[str, ...] = ()
    ignore_json_pointers: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RequestTemplate":
        _strict(
            data,
            {
                "id", "method", "url", "headers", "json", "timeout_seconds",
                "max_response_bytes", "ignore_response_headers", "ignore_json_pointers",
            },
            {"id", "method", "url"},
            "request template",
        )
        method = _text(data["method"], "request method").upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise GolemError("api_diff_method_invalid", f"unsupported HTTP method: {method}")
        url = _text(data["url"], "request URL")
        _ensure_local_url(url, validate_template_query=True)
        raw_headers = data.get("headers", {})
        if not isinstance(raw_headers, Mapping) or len(raw_headers) > 64:
            raise GolemError("api_diff_schema_invalid", "request headers must be an object")
        headers: list[tuple[str, str]] = []
        seen: set[str] = set()
        for raw_name, raw_value in raw_headers.items():
            name = _text(raw_name, "header name")
            value = _text(raw_value, f"header {name}")
            if not _HEADER_NAME.fullmatch(name):
                raise GolemError("api_diff_schema_invalid", f"invalid header name: {name}")
            if len(value) > 8192 or "\r" in value or "\n" in value:
                raise GolemError("api_diff_schema_invalid", f"invalid or oversized header: {name}")
            lowered = name.lower()
            if lowered in _FORBIDDEN_REQUEST_HEADERS:
                raise GolemError(
                    "api_diff_header_forbidden",
                    f"request header is managed by the transport and cannot be overridden: {name}",
                )
            if lowered in seen:
                raise GolemError("api_diff_schema_invalid", f"duplicate header: {name}")
            if _is_sensitive_name(name) and not _has_secret_ref(value):
                raise GolemError(
                    "api_diff_inline_secret",
                    f"sensitive header {name!r} must use a secret reference",
                )
            seen.add(lowered)
            headers.append((name, value))
        body = data.get("json")
        if body is not None:
            if method in {"GET", "HEAD"}:
                raise GolemError("api_diff_schema_invalid", f"{method} requests cannot have a JSON body")
            _check_sensitive_json(body)
            try:
                json_body = json.dumps(
                    body,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
            except (TypeError, ValueError, RecursionError) as exc:
                raise GolemError("api_diff_schema_invalid", "request JSON body is not serializable") from exc
        else:
            json_body = None
        if json_body is not None and len(json_body.encode()) > MAX_REQUEST_BODY_BYTES:
            raise GolemError("api_diff_bounds_invalid", "request JSON body exceeds 64 KiB")
        header_bytes = sum(len(name.encode()) + len(value.encode()) for name, value in headers)
        if header_bytes > 32_768:
            raise GolemError("api_diff_bounds_invalid", "request headers exceed 32 KiB")
        try:
            timeout = float(data.get("timeout_seconds", 10.0))
            maximum = int(data.get("max_response_bytes", 262_144))
        except (TypeError, ValueError) as exc:
            raise GolemError("api_diff_schema_invalid", "invalid request bounds") from exc
        if isinstance(data.get("max_response_bytes", 0), bool) or not 0 < maximum <= MAX_RESPONSE_BYTES:
            raise GolemError("api_diff_bounds_invalid", "max_response_bytes is outside the allowed range")
        if isinstance(data.get("timeout_seconds", 0), bool) or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
            raise GolemError("api_diff_bounds_invalid", "timeout_seconds is outside the allowed range")
        ignored_headers = _string_list(
            data.get("ignore_response_headers", []),
            "ignore_response_headers",
            maximum=32,
        )
        normalized_ignored_headers: list[str] = []
        for name in ignored_headers:
            if not _HEADER_NAME.fullmatch(name):
                raise GolemError("api_diff_schema_invalid", f"invalid ignored header name: {name}")
            normalized_ignored_headers.append(name.lower())
        ignored_pointers = _string_list(
            data.get("ignore_json_pointers", []),
            "ignore_json_pointers",
            maximum=32,
        )
        for pointer in ignored_pointers:
            if len(pointer) > 1024 or not pointer.startswith("/"):
                raise GolemError("api_diff_schema_invalid", "ignored JSON pointers must start with /")
        return cls(
            id=_identifier(data["id"], "request id"),
            method=method,
            url=url,
            headers=tuple(sorted(headers, key=lambda item: item[0].lower())),
            json_body=json_body,
            timeout_seconds=timeout,
            max_response_bytes=maximum,
            ignore_response_headers=tuple(sorted(set(normalized_ignored_headers))),
            ignore_json_pointers=tuple(sorted(set(ignored_pointers))),
        )


@dataclass(frozen=True)
class Mutation:
    dimension: str
    value: str
    location: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Mutation":
        _strict(data, {"dimension", "location", "value"}, {"dimension", "value"}, "mutation")
        dimension = _text(data["dimension"], "mutation dimension")
        if dimension not in _MUTATION_DIMENSIONS:
            raise GolemError("api_diff_mutation_invalid", f"unsupported mutation dimension: {dimension}")
        value = _text(data["value"], "mutation value")
        if "${" in value:
            raise GolemError("api_diff_inline_secret", "mutation values cannot contain secret references")
        if len(value) > 4096 or "\r" in value or "\n" in value:
            raise GolemError("api_diff_mutation_invalid", "mutation values must be bounded text")
        location = data.get("location")
        if dimension == "principal":
            value = _identifier(value, "mutant principal")
            if location is not None:
                raise GolemError("api_diff_mutation_invalid", "principal mutation cannot have a location")
        else:
            location = _text(location, "mutation location")
            if len(location) > 1024 or "\r" in location or "\n" in location:
                raise GolemError("api_diff_mutation_invalid", "mutation location is invalid or too long")
            if dimension == "header" and not _HEADER_NAME.fullmatch(location):
                raise GolemError("api_diff_mutation_invalid", "mutation header name is invalid")
            if dimension == "header" and location.lower() in _FORBIDDEN_REQUEST_HEADERS:
                raise GolemError(
                    "api_diff_header_forbidden",
                    "transport-managed headers cannot be mutation targets",
                )
            sensitive_location = dimension == "header" and _is_sensitive_name(location)
            sensitive_location = sensitive_location or (
                dimension == "query" and _is_sensitive_name(location)
            )
            if dimension == "json_pointer":
                leaf = location.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
                sensitive_location = sensitive_location or _is_sensitive_name(leaf)
            if sensitive_location:
                raise GolemError(
                    "api_diff_inline_secret",
                    "change identity through a principal instead of mutating a sensitive field",
                )
        return cls(dimension=dimension, value=value, location=location)


@dataclass(frozen=True)
class DifferentialCase:
    id: str
    control_principal: str
    mutation: Mutation

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DifferentialCase":
        _strict(
            data,
            {"id", "control_principal", "mutation"},
            {"id", "control_principal", "mutation"},
            "differential case",
        )
        return cls(
            id=_identifier(data["id"], "case id"),
            control_principal=_identifier(data["control_principal"], "control principal"),
            mutation=Mutation.from_dict(data["mutation"]),
        )


@dataclass(frozen=True)
class DifferentialPlan:
    schema_version: int
    id: str
    request: RequestTemplate
    principals: tuple[Principal, ...]
    values: tuple[tuple[str, str], ...]
    cases: tuple[DifferentialCase, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DifferentialPlan":
        try:
            serialized_size = len(
                json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
            )
        except (TypeError, ValueError, RecursionError) as exc:
            raise GolemError("api_diff_schema_invalid", "plan is not JSON serializable") from exc
        if serialized_size > MAX_PLAN_BYTES:
            raise GolemError("api_diff_bounds_invalid", "plan exceeds 256 KiB")
        _strict(
            data,
            {"schema_version", "id", "request", "principals", "values", "cases"},
            {"schema_version", "id", "request", "principals", "cases"},
            "differential plan",
        )
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise GolemError("api_diff_schema_version", "API differential schema_version must be 1")
        raw_principals = data["principals"]
        if not isinstance(raw_principals, Mapping) or not raw_principals or len(raw_principals) > 16:
            raise GolemError("api_diff_schema_invalid", "principals must be a non-empty object")
        principals = tuple(sorted(
            (Principal.from_dict(name, item) for name, item in raw_principals.items()),
            key=lambda item: item.id,
        ))
        raw_values = data.get("values", {})
        if not isinstance(raw_values, Mapping) or len(raw_values) > 128:
            raise GolemError("api_diff_schema_invalid", "values must be an object")
        values: list[tuple[str, str]] = []
        for name, value in raw_values.items():
            if _is_sensitive_name(str(name)):
                raise GolemError("api_diff_inline_secret", "plan values cannot contain secrets")
            value_name = _identifier(name, "value name")
            values.append((value_name, _text(value, f"value {name}")))
        raw_cases = data["cases"]
        if not isinstance(raw_cases, list) or not 1 <= len(raw_cases) <= MAX_CASES:
            raise GolemError("api_diff_bounds_invalid", f"cases must contain between 1 and {MAX_CASES} items")
        cases = tuple(DifferentialCase.from_dict(item) for item in raw_cases)
        principal_ids = {item.id for item in principals}
        case_ids = [item.id for item in cases]
        if len(set(case_ids)) != len(case_ids):
            raise GolemError("api_diff_schema_invalid", "case IDs must be unique")
        for case in cases:
            if case.control_principal not in principal_ids:
                raise GolemError("api_diff_principal_missing", f"unknown principal: {case.control_principal}")
            if case.mutation.dimension == "principal" and case.mutation.value not in principal_ids:
                raise GolemError("api_diff_principal_missing", f"unknown principal: {case.mutation.value}")
        plan = cls(
            schema_version=1,
            id=_identifier(data["id"], "plan id"),
            request=RequestTemplate.from_dict(data["request"]),
            principals=principals,
            values=tuple(sorted(values)),
            cases=cases,
        )
        plan._validate_references()
        return plan

    def _validate_references(self) -> None:
        values = dict(self.values)
        texts = [self.request.url, *(value for _, value in self.request.headers)]
        if self.request.json_body is not None:
            texts.append(self.request.json_body)
        required_slots: set[str] = set()
        for text in texts:
            scrubbed = _PLACEHOLDER.sub("", text)
            if "${" in scrubbed:
                raise GolemError(
                    "api_diff_placeholder_invalid",
                    "request contains an invalid placeholder",
                )
            for kind, name in _PLACEHOLDER.findall(text):
                if kind == "secret":
                    required_slots.add(name)
                if kind == "value" and name not in values:
                    raise GolemError("api_diff_value_missing", f"unknown plan value: {name}")
        for principal in self.principals:
            available = {slot for slot, _ in principal.secrets}
            missing = sorted(required_slots - available)
            if missing:
                raise GolemError(
                    "api_diff_secret_ref_invalid",
                    f"principal {principal.id!r} is missing request secret slots",
                    context={"principal": principal.id, "missing": missing},
                )

    def required_secret_env_keys(self) -> set[str]:
        return {
            reference.key
            for principal in self.principals
            for _, reference in principal.secrets
        }


def differential_plan_summary(plan: DifferentialPlan) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "ok": True,
        "validated": True,
        "executed": False,
        "plan_id": plan.id,
        "method": plan.request.method,
        "case_count": len(plan.cases),
        "required_secret_env_keys": sorted(plan.required_secret_env_keys()),
    }


@dataclass(frozen=True)
class RenderedRequest:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: bytes | None
    timeout_seconds: float
    max_response_bytes: int
    ignore_response_headers: tuple[str, ...] = ()
    ignore_json_pointers: tuple[str, ...] = ()
    follow_redirects: bool = field(default=False, init=False)


@dataclass(frozen=True)
class TransportResponse:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""

    def __post_init__(self) -> None:
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise GolemError("api_diff_response_invalid", "invalid HTTP response status")
        if not isinstance(self.body, bytes):
            raise GolemError("api_diff_response_invalid", "HTTP response body must be bytes")
        _validate_response_headers(self.headers)


class ApiTransport(Protocol):
    async def send(self, request: RenderedRequest) -> TransportResponse: ...


class LocalHttpTransport:
    """Bounded host-side HTTP client for literal loopback fixtures."""

    async def send(self, request: RenderedRequest) -> TransportResponse:
        return await asyncio.to_thread(self._send_sync, request)

    @staticmethod
    def _send_sync(request: RenderedRequest) -> TransportResponse:
        _ensure_local_url(request.url)
        parsed = urlparse(request.url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if parsed.scheme == "https":
            connection = http.client.HTTPSConnection(
                host,
                port,
                timeout=request.timeout_seconds,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(
                host,
                port,
                timeout=request.timeout_seconds,
            )
        path = urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))
        try:
            connection.request(
                request.method,
                path,
                body=request.body,
                headers=dict(request.headers),
            )
            response = connection.getresponse()
            body = response.read(request.max_response_bytes + 1)
            return TransportResponse(
                status=response.status,
                headers=tuple(response.getheaders()),
                body=body,
            )
        finally:
            connection.close()


class AuthoritativeStateProbe(Protocol):
    def boundary(self, *, case_id: str, phase: str) -> "StateActionBoundary": ...

    async def capture(self, *, case_id: str, phase: str) -> Any: ...


class CaseStateController(Protocol):
    def boundary(
        self,
        *,
        case_id: str | None,
        branch: str | None,
        phase: str,
    ) -> "StateActionBoundary": ...

    async def prepare(self, *, case_id: str, branch: str) -> None: ...

    async def cleanup(self, *, case_id: str, branch: str, outcome: str) -> None: ...

    async def finalize(self, *, outcome: str) -> None: ...


@dataclass(frozen=True)
class StateActionBoundary:
    """Declared HTTP boundary for a trusted state hook or probe."""

    url: str
    method: str

    def __post_init__(self) -> None:
        _ensure_local_url(self.url)
        method = self.method.upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise GolemError(
                "api_diff_state_boundary_invalid",
                "state boundaries require a supported HTTP method",
            )
        object.__setattr__(self, "method", method)

    def request(self, *, timeout_seconds: float) -> RenderedRequest:
        return RenderedRequest(
            method=self.method,
            url=self.url,
            headers=(),
            body=None,
            timeout_seconds=timeout_seconds,
            max_response_bytes=1,
        )


class ApiActionAuthorizer(Protocol):
    async def authorize(
        self,
        *,
        action: str,
        classification: str,
        request: RenderedRequest,
        case_id: str | None,
        branch: str | None,
    ) -> None: ...


@dataclass(frozen=True)
class ResponseObservation:
    status: int
    headers: tuple[tuple[str, str], ...]
    body_text: str
    body_length: int
    body_sha256: str | None
    body_truncated: bool
    body_kind: str
    redirect_refused: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class CaseResult:
    id: str
    mutation_dimension: str
    control: ResponseObservation
    mutant: ResponseObservation
    response_equal: bool
    state_equal: bool | None
    byte_equal: bool
    semantic_equal: bool
    baseline_equal: bool | None = None
    control_changed: bool | None = None
    mutant_changed: bool | None = None
    effect_equal: bool | None = None
    control_state: Any = None
    mutant_state: Any = None
    classification: str = "observed"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class DifferentialRunResult:
    plan_id: str
    cases: tuple[CaseResult, ...]
    sequential: bool = True
    verdict: None = field(default=None, init=False)

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "plan_id": self.plan_id,
            "cases": [item.to_dict() for item in self.cases],
            "sequential": self.sequential,
            "verdict": self.verdict,
        }


class ExactSecretRedactor:
    def __init__(self, secrets: list[str] | tuple[str, ...]):
        variants: set[str] = set()
        for secret in secrets:
            if not secret:
                continue
            variants.add(secret)
            variants.add(quote(secret, safe=""))
            encoded = secret.encode()
            variants.add(base64.b64encode(encoded).decode())
            variants.add(base64.urlsafe_b64encode(encoded).decode())
        self._secrets = tuple(sorted(variants, key=len, reverse=True))

    def text(self, value: str) -> str:
        result = value
        for secret in self._secrets:
            result = result.replace(secret, "<redacted>")
        return result

    def bytes(self, value: bytes) -> bytes:
        result = value
        for secret in self._secrets:
            result = result.replace(secret.encode(), b"<redacted>")
        return result

    def value(self, value: Any) -> Any:
        return self._value(value, depth=0, seen=set())

    def _value(self, value: Any, *, depth: int, seen: set[int]) -> Any:
        if depth > 32:
            return "<omitted:nesting-limit>"
        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            return value if value == value and abs(value) != float("inf") else "<omitted:non-finite>"
        if isinstance(value, str):
            rendered = self.text(value)
            return rendered[:16_384] if len(rendered) > 16_384 else rendered
        if isinstance(value, bytes):
            return self.bytes(value[:16_384]).decode(errors="replace")
        if isinstance(value, (Mapping, list, tuple)):
            identity = id(value)
            if identity in seen:
                return "<omitted:cycle>"
            seen.add(identity)
            try:
                if isinstance(value, Mapping):
                    output = {}
                    for index, (key, item) in enumerate(value.items()):
                        if index >= 1024:
                            output["<omitted:entry-limit>"] = True
                            break
                        rendered_key = self.text(key) if isinstance(key, str) else "<unsupported-key>"
                        output[rendered_key] = self._value(item, depth=depth + 1, seen=seen)
                    return output
                output = [
                    self._value(item, depth=depth + 1, seen=seen)
                    for item in value[:1024]
                ]
                if len(value) > 1024:
                    output.append("<omitted:entry-limit>")
                return output
            finally:
                seen.remove(identity)
        return "<omitted:unsupported-type>"


class ApiDifferentialEngine:
    """Execute control/mutant pairs sequentially through an injected transport."""

    def __init__(
        self,
        transport: ApiTransport,
        *,
        state_probe: AuthoritativeStateProbe | None = None,
        state_controller: CaseStateController | None = None,
        authorizer: ApiActionAuthorizer | None = None,
    ):
        self.transport = transport
        self.state_probe = state_probe
        self.state_controller = state_controller
        self.authorizer = authorizer
        self.journal: list[dict[str, Any]] = []
        self._redactor = ExactSecretRedactor(())
        self._reserved_state_actions: dict[
            tuple[str, str | None, str | None], RenderedRequest
        ] = {}

    async def run(
        self,
        plan: DifferentialPlan,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> DifferentialRunResult:
        paired_state = (self.state_probe is None) == (self.state_controller is None)
        if not paired_state or (
            plan.request.method not in _SAFE_METHODS and self.state_probe is None
        ):
            raise GolemError(
                "api_diff_state_isolation_required",
                "state comparison and state-changing requests require both a state probe and baseline controller",
                hints=["Restore the same authorized local fixture state before each branch."],
            )
        if self.state_controller is not None:
            if not all(
                callable(getattr(self.state_controller, name, None))
                for name in ("boundary", "prepare", "cleanup", "finalize")
            ):
                raise GolemError(
                    "api_diff_state_controller_invalid",
                    "state controller must implement boundary, prepare, cleanup, and finalize",
                )
            if not callable(getattr(self.state_probe, "boundary", None)):
                raise GolemError(
                    "api_diff_state_probe_invalid",
                    "state probe must declare a boundary for every capture",
                )
        resolved: dict[str, dict[str, str]] = {}
        all_secrets: list[str] = []
        for principal in plan.principals:
            bindings: dict[str, str] = {}
            for slot, reference in principal.secrets:
                value = reference.resolve(environ)
                bindings[slot] = value
                all_secrets.append(value)
            resolved[principal.id] = bindings
        redactor = ExactSecretRedactor(all_secrets)
        self._redactor = redactor
        values = dict(plan.values)
        results: list[CaseResult] = []
        run_outcome = "failed"
        run_failure: BaseException | None = None
        finalize_reserved = False
        try:
            if self.state_controller is not None:
                finalize_request = self._controller_boundary(
                    case_id=None,
                    branch=None,
                    phase="finalize",
                    timeout_seconds=plan.request.timeout_seconds,
                    redactor=redactor,
                )
                await self._reserve_state_action(
                    "api.diff.state.finalize",
                    finalize_request,
                    None,
                    None,
                    redactor,
                )
                finalize_reserved = True
            for case in plan.cases:
                control = self._render(plan.request, resolved[case.control_principal], values)
                mutant_principal = case.control_principal
                if case.mutation.dimension == "principal":
                    mutant_principal = case.mutation.value
                mutant = self._render(plan.request, resolved[mutant_principal], values)
                if case.mutation.dimension != "principal":
                    mutant = self._mutate(mutant, case.mutation)

                control_result = await self._execute_branch(
                    control,
                    case_id=case.id,
                    branch="control",
                    redactor=redactor,
                )
                mutant_result = await self._execute_branch(
                    mutant,
                    case_id=case.id,
                    branch="mutant",
                    redactor=redactor,
                    expected_baseline=control_result[2],
                )
                (
                    control_before, control_after, raw_control_before,
                    raw_control_after, control_response, control_bytes,
                    control_semantic,
                ) = control_result
                (
                    mutant_before, mutant_after, raw_mutant_before,
                    raw_mutant_after, mutant_response, mutant_bytes,
                    mutant_semantic,
                ) = mutant_result
                byte_equal = control_bytes == mutant_bytes
                semantic_equal = control_semantic == mutant_semantic
                baseline_equal = None
                control_changed = None
                mutant_changed = None
                effect_equal = None
                state_equal = None
                if self.state_probe is not None:
                    baseline_equal = raw_control_before == raw_mutant_before
                    control_changed = raw_control_before != raw_control_after
                    mutant_changed = raw_mutant_before != raw_mutant_after
                    effect_equal = raw_control_after == raw_mutant_after
                    state_equal = effect_equal
                if control_response.redirect_refused or mutant_response.redirect_refused:
                    classification = "redirect_refused"
                elif semantic_equal and (effect_equal is None or effect_equal):
                    classification = "equivalent"
                else:
                    classification = "different"
                results.append(
                    CaseResult(
                        id=redactor.text(case.id),
                        mutation_dimension=case.mutation.dimension,
                        control=control_response,
                        mutant=mutant_response,
                        response_equal=semantic_equal,
                        state_equal=state_equal,
                        byte_equal=byte_equal,
                        semantic_equal=semantic_equal,
                        baseline_equal=baseline_equal,
                        control_changed=control_changed,
                        mutant_changed=mutant_changed,
                        effect_equal=effect_equal,
                        control_state={"before": control_before, "after": control_after},
                        mutant_state={"before": mutant_before, "after": mutant_after},
                        classification=classification,
                    )
                )
            run_outcome = "completed"
        except BaseException as exc:
            run_failure = exc
        if finalize_reserved:
            finalize_failure, finalize_cancel = await self._finalize(
                run_outcome,
                plan.request.timeout_seconds,
                redactor,
            )
        else:
            finalize_failure, finalize_cancel = None, None
        if isinstance(run_failure, asyncio.CancelledError):
            raise run_failure.with_traceback(None) from None
        if finalize_cancel is not None:
            raise finalize_cancel.with_traceback(None) from None
        if run_failure is not None and finalize_failure is not None:
            raise self._combined_failure(run_failure, finalize_failure, "finalize") from None
        if run_failure is not None:
            raise run_failure.with_traceback(None) from None
        if finalize_failure is not None:
            raise finalize_failure from None
        return DifferentialRunResult(plan_id=redactor.text(plan.id), cases=tuple(results))

    async def _execute_branch(
        self,
        request: RenderedRequest,
        *,
        case_id: str,
        branch: str,
        redactor: ExactSecretRedactor,
        expected_baseline: str | None = None,
    ) -> tuple[Any, Any, str | None, str | None, ResponseObservation, tuple[Any, ...], tuple[Any, ...]]:
        outcome = "failed"
        failure: BaseException | None = None
        result = None
        cleanup_required = False
        try:
            if self.state_controller is not None:
                cleanup_request = self._controller_boundary(
                    case_id=case_id,
                    branch=branch,
                    phase="cleanup",
                    timeout_seconds=request.timeout_seconds,
                    redactor=redactor,
                )
                await self._reserve_state_action(
                    "api.diff.state.cleanup",
                    cleanup_request,
                    case_id,
                    branch,
                    redactor,
                )
                state_request = self._controller_boundary(
                    case_id=case_id,
                    branch=branch,
                    phase="prepare",
                    timeout_seconds=request.timeout_seconds,
                    redactor=redactor,
                )
                await self._authorize(
                    "api.diff.state.prepare",
                    "remote_write",
                    state_request,
                    case_id,
                    branch,
                    redactor,
                )
                cleanup_required = True
                await self._prepare(case_id, branch, request.timeout_seconds, redactor)
            before, raw_before = await self._capture_state(
                request, case_id, f"{branch}_before", branch, redactor
            )
            if expected_baseline is not None and raw_before != expected_baseline:
                raise GolemError(
                    "api_diff_isolation_failed",
                    "state controller did not restore an equal clean baseline",
                    context={"case_id": redactor.text(case_id), "branch": branch},
                )
            classification = "read" if request.method in _SAFE_METHODS else "remote_write"
            await self._authorize(
                "api.diff.request", classification, request, case_id, branch, redactor
            )
            self._journal("request_started", case_id, branch, redactor)
            response, byte_comparable, semantic_comparable = await self._send(request, redactor)
            self._journal("request_completed", case_id, branch, redactor)
            after, raw_after = await self._capture_state(
                request, case_id, f"{branch}_after", branch, redactor
            )
            result = (
                before, after, raw_before, raw_after, response,
                byte_comparable, semantic_comparable,
            )
            outcome = "completed"
        except BaseException as exc:
            failure = exc
            self._journal("branch_failed", case_id, branch, redactor)
        if cleanup_required:
            cleanup_failure, cleanup_cancel = await self._cleanup(
                case_id,
                branch,
                outcome,
                request.timeout_seconds,
                redactor,
            )
        else:
            cleanup_failure, cleanup_cancel = None, None
        if isinstance(failure, asyncio.CancelledError):
            raise failure.with_traceback(None) from None
        if cleanup_cancel is not None:
            raise cleanup_cancel.with_traceback(None) from None
        if failure is not None and cleanup_failure is not None:
            raise self._combined_failure(failure, cleanup_failure, "cleanup") from None
        if failure is not None:
            raise failure.with_traceback(None) from None
        if cleanup_failure is not None:
            raise cleanup_failure from None
        return result

    async def _send(
        self, request: RenderedRequest, redactor: ExactSecretRedactor
    ) -> tuple[ResponseObservation, tuple[Any, ...], tuple[Any, ...]]:
        failure: GolemError | None = None
        response = None
        try:
            if not inspect.iscoroutinefunction(self.transport.send):
                raise GolemError(
                    "api_diff_transport_invalid",
                    "API differential transports must implement async send",
                )
            pending = self.transport.send(request)
            if not inspect.isawaitable(pending):
                raise GolemError(
                    "api_diff_transport_invalid",
                    "API differential transport send did not return an awaitable",
                )
            response = await asyncio.wait_for(pending, timeout=request.timeout_seconds)
            if not isinstance(response, TransportResponse):
                raise TypeError("transport did not return TransportResponse")
        except GolemError as exc:
            failure = GolemError(
                exc.code,
                "API differential transport rejected the request",
                context={"exception_type": type(exc).__name__},
                recoverable=exc.recoverable,
            )
        except asyncio.TimeoutError:
            failure = GolemError(
                "api_diff_transport_timeout",
                "API differential request exceeded its configured timeout",
                context={"timeout_seconds": request.timeout_seconds},
            )
        except Exception as exc:
            failure = GolemError(
                "api_diff_transport_error",
                "API differential transport failed; callback details were suppressed",
                context={"exception_type": type(exc).__name__},
            )
        if failure is not None:
            raise failure from None
        if len(response.body) > request.max_response_bytes:
            raise GolemError(
                "api_diff_response_too_large",
                "response exceeded the configured byte limit",
                context={"limit": request.max_response_bytes},
            )
        response_headers = _validate_response_headers(response.headers)
        ignored_headers = set(request.ignore_response_headers)
        headers = tuple(
            sorted(
                (
                    (name.lower(), redactor.text(value))
                    for name, value in response_headers
                    if name.lower() not in _VOLATILE_RESPONSE_HEADERS
                    and not _is_sensitive_name(name)
                    and name.lower() not in ignored_headers
                ),
                key=lambda item: item[0],
            )
        )
        body_text, body_hash, body_kind, output_truncated = _response_output(
            response.body,
            redactor,
        )
        observation = ResponseObservation(
            status=response.status,
            headers=headers,
            body_text=body_text,
            body_length=len(response.body),
            body_sha256=body_hash,
            body_truncated=len(response.body) > MAX_OUTPUT_BODY_BYTES or output_truncated,
            body_kind=body_kind,
            redirect_refused=300 <= response.status <= 399,
        )
        comparable_headers = tuple(
            sorted(
                (
                    (name.lower(), value)
                    for name, value in response_headers
                    if name.lower() not in _VOLATILE_RESPONSE_HEADERS
                    and name.lower() not in ignored_headers
                ),
                key=lambda item: item[0],
            )
        )
        semantic_body = _semantic_body(response.body, request.ignore_json_pointers)
        byte_comparable = (response.status, tuple(response_headers), response.body)
        semantic_comparable = (response.status, comparable_headers, semantic_body)
        return observation, byte_comparable, semantic_comparable

    async def _prepare(
        self,
        case_id: str,
        branch: str,
        timeout_seconds: float,
        redactor: ExactSecretRedactor,
    ) -> None:
        if self.state_controller is None:
            return
        failure: GolemError | None = None
        try:
            value = self.state_controller.prepare(case_id=case_id, branch=branch)
            if not inspect.isawaitable(value):
                raise TypeError("state prepare must be async")
            await asyncio.wait_for(value, timeout=timeout_seconds)
        except Exception as exc:
            failure = GolemError(
                "api_diff_state_prepare_error",
                "state preparation failed; callback details were suppressed",
                context={"exception_type": type(exc).__name__, "case_id": case_id, "branch": branch},
            )
        if failure is not None:
            raise failure from None

    async def _capture_state(
        self,
        request: RenderedRequest,
        case_id: str,
        phase: str,
        branch: str,
        redactor: ExactSecretRedactor,
    ) -> tuple[Any, Any]:
        if self.state_probe is None:
            return None, None
        probe_request = self._probe_boundary(
            case_id=case_id,
            phase=phase,
            timeout_seconds=request.timeout_seconds,
            redactor=redactor,
        )
        await self._authorize(
            "api.diff.state.probe", "read", probe_request, case_id, branch, redactor
        )
        failure: GolemError | None = None
        result = None
        try:
            value = self.state_probe.capture(case_id=case_id, phase=phase)
            if not inspect.isawaitable(value):
                raise TypeError("state probe must be async")
            value = await asyncio.wait_for(value, timeout=request.timeout_seconds)
            redacted_state, _ = _redact_response_json(redactor.value(value), redactor)
            result = (_bounded_state(redacted_state), _state_fingerprint(value))
        except Exception as exc:
            failure = GolemError(
                "api_diff_probe_error",
                "state probe failed; callback details were suppressed",
                context={"exception_type": type(exc).__name__, "case_id": case_id, "phase": phase},
            )
        if failure is not None:
            raise failure from None
        return result

    async def _cleanup(
        self,
        case_id: str,
        branch: str,
        outcome: str,
        timeout_seconds: float,
        redactor: ExactSecretRedactor,
    ) -> tuple[GolemError | None, asyncio.CancelledError | None]:
        if self.state_controller is None:
            return None, None

        async def perform() -> None:
            self._consume_state_action(
                "api.diff.state.cleanup",
                case_id,
                branch,
                redactor,
            )
            value = self.state_controller.cleanup(
                case_id=case_id,
                branch=branch,
                outcome=outcome,
            )
            if not inspect.isawaitable(value):
                raise TypeError("state cleanup must be async")
            await value

        _, pending_cancel, raw_failure = await self._await_shielded(
            perform(),
            timeout_seconds,
        )
        failure = None
        if raw_failure is None:
            self._journal("cleanup_completed", case_id, branch, redactor)
        elif isinstance(raw_failure, GolemError):
            failure = GolemError(
                raw_failure.code,
                "state cleanup was rejected; callback details were suppressed",
                context={"source_error_code": raw_failure.code, "case_id": case_id, "branch": branch},
                recoverable=raw_failure.recoverable,
            )
            self._journal("cleanup_failed", case_id, branch, redactor)
        else:
            failure = GolemError(
                "api_diff_state_cleanup_error",
                "state cleanup failed; callback details were suppressed",
                context={
                    "exception_type": type(raw_failure).__name__,
                    "case_id": case_id,
                    "branch": branch,
                },
            )
            self._journal("cleanup_failed", case_id, branch, redactor)
        return failure, pending_cancel

    async def _finalize(
        self,
        outcome: str,
        timeout_seconds: float,
        redactor: ExactSecretRedactor,
    ) -> tuple[GolemError | None, asyncio.CancelledError | None]:
        if self.state_controller is None:
            return None, None

        async def perform() -> None:
            self._consume_state_action(
                "api.diff.state.finalize",
                None,
                None,
                redactor,
            )
            value = self.state_controller.finalize(outcome=outcome)
            if not inspect.isawaitable(value):
                raise TypeError("state finalize must be async")
            await value

        _, pending_cancel, raw_failure = await self._await_shielded(
            perform(),
            timeout_seconds,
        )
        if raw_failure is None:
            self._journal("finalize_completed", None, None, redactor)
            return None, pending_cancel
        self._journal("finalize_failed", None, None, redactor)
        if isinstance(raw_failure, GolemError):
            return GolemError(
                raw_failure.code,
                "final state cleanup was rejected; callback details were suppressed",
                context={"source_error_code": raw_failure.code, "outcome": outcome},
                recoverable=raw_failure.recoverable,
            ), pending_cancel
        return GolemError(
                "api_diff_state_finalize_error",
                "final state cleanup failed; callback details were suppressed",
                context={"exception_type": type(raw_failure).__name__, "outcome": outcome},
            ), pending_cancel

    async def _reserve_state_action(
        self,
        action: str,
        request: RenderedRequest,
        case_id: str | None,
        branch: str | None,
        redactor: ExactSecretRedactor,
    ) -> None:
        key = (action, case_id, branch)
        if key in self._reserved_state_actions:
            raise GolemError(
                "api_diff_state_reservation_invalid",
                "duplicate compensating state capability reservation",
            )
        await self._authorize(
            action,
            "remote_write",
            request,
            case_id,
            branch,
            redactor,
        )
        self._reserved_state_actions[key] = request
        self._journal(f"reserved:{action}", case_id, branch, redactor)

    def _consume_state_action(
        self,
        action: str,
        case_id: str | None,
        branch: str | None,
        redactor: ExactSecretRedactor,
    ) -> RenderedRequest:
        key = (action, case_id, branch)
        try:
            request = self._reserved_state_actions.pop(key)
        except KeyError:
            raise GolemError(
                "api_diff_state_reservation_missing",
                "compensating state capability was not reserved before mutation",
            ) from None
        self._journal(f"reserved_used:{action}", case_id, branch, redactor)
        return request

    def _controller_boundary(
        self,
        *,
        case_id: str | None,
        branch: str | None,
        phase: str,
        timeout_seconds: float,
        redactor: ExactSecretRedactor,
    ) -> RenderedRequest:
        try:
            boundary = self.state_controller.boundary(
                case_id=case_id,
                branch=branch,
                phase=phase,
            )
            if not isinstance(boundary, StateActionBoundary):
                raise TypeError("invalid state controller boundary")
            return boundary.request(timeout_seconds=timeout_seconds)
        except Exception as exc:
            raise GolemError(
                "api_diff_state_boundary_invalid",
                "state controller boundary is invalid; callback details were suppressed",
                context={
                    "exception_type": type(exc).__name__,
                    "case_id": redactor.text(case_id) if case_id else None,
                    "branch": branch,
                    "phase": phase,
                },
            ) from None

    def _probe_boundary(
        self,
        *,
        case_id: str,
        phase: str,
        timeout_seconds: float,
        redactor: ExactSecretRedactor,
    ) -> RenderedRequest:
        try:
            boundary = self.state_probe.boundary(case_id=case_id, phase=phase)
            if not isinstance(boundary, StateActionBoundary):
                raise TypeError("invalid state probe boundary")
            return boundary.request(timeout_seconds=timeout_seconds)
        except Exception as exc:
            raise GolemError(
                "api_diff_state_boundary_invalid",
                "state probe boundary is invalid; callback details were suppressed",
                context={
                    "exception_type": type(exc).__name__,
                    "case_id": redactor.text(case_id),
                    "phase": phase,
                },
            ) from None

    @staticmethod
    async def _await_shielded(
        awaitable,
        timeout_seconds: float,
    ) -> tuple[Any, asyncio.CancelledError | None, BaseException | None]:
        task = asyncio.create_task(asyncio.wait_for(awaitable, timeout=timeout_seconds))
        pending_cancel = None
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                if task.done() and task.cancelled():
                    break
                if pending_cancel is None:
                    pending_cancel = exc
            except BaseException:
                break
        try:
            return task.result(), pending_cancel, None
        except BaseException as exc:
            return None, pending_cancel, exc

    @staticmethod
    def _combined_failure(
        primary: BaseException,
        lifecycle: BaseException,
        phase: str,
    ) -> GolemError:
        def summary(error: BaseException) -> dict[str, str]:
            if isinstance(error, GolemError):
                return {"type": type(error).__name__, "code": error.code}
            return {"type": type(error).__name__}

        return GolemError(
            "api_diff_lifecycle_failure",
            f"API differential execution and {phase} both failed",
            context={
                "primary": summary(primary),
                "lifecycle": summary(lifecycle),
                "phase": phase,
            },
            recoverable=False,
        )

    async def _authorize(
        self,
        action: str,
        classification: str,
        request: RenderedRequest,
        case_id: str | None,
        branch: str | None,
        redactor: ExactSecretRedactor,
    ) -> None:
        if self.authorizer is None:
            return
        failure: GolemError | None = None
        try:
            callback = getattr(self.authorizer, "authorize", self.authorizer)
            value = callback(
                action=action,
                classification=classification,
                request=request,
                case_id=case_id,
                branch=branch,
            )
            if inspect.isawaitable(value):
                await value
        except GolemError as exc:
            failure = GolemError(
                exc.code,
                redactor.text(exc.message),
                hints=[redactor.text(item) for item in exc.hints],
                context=redactor.value(exc.context),
                recoverable=exc.recoverable,
            )
        except Exception as exc:
            failure = GolemError(
                "api_diff_authorization_error",
                "API differential authorization failed; callback details were suppressed",
                context={"exception_type": type(exc).__name__},
            )
        if failure is not None:
            raise failure from None
        self._journal(f"authorized:{action}", case_id, branch, redactor)

    def _journal(
        self,
        stage: str,
        case_id: str | None,
        branch: str | None,
        redactor: ExactSecretRedactor,
    ) -> None:
        self.journal.append({
            "sequence": len(self.journal) + 1,
            "stage": stage,
            "case_id": redactor.text(case_id) if case_id else None,
            "branch": branch,
        })

    def redact_text(self, value: str) -> str:
        return self._redactor.text(value)

    @staticmethod
    def _render(
        template: RequestTemplate,
        secrets: Mapping[str, str],
        values: Mapping[str, str],
    ) -> RenderedRequest:
        def substitute(text: str, *, encode_url: bool = False) -> str:
            def replacement(match: re.Match[str]) -> str:
                kind, name = match.groups()
                source = secrets if kind == "secret" else values
                try:
                    value = source[name]
                    return quote(value, safe="") if encode_url else value
                except KeyError as exc:
                    raise GolemError(
                        "api_diff_placeholder_missing",
                        f"unresolved {kind} placeholder: {name}",
                    ) from exc

            rendered = _PLACEHOLDER.sub(replacement, text)
            if "${" in rendered:
                raise GolemError("api_diff_placeholder_invalid", "request contains an invalid placeholder")
            return rendered

        url = substitute(template.url, encode_url=True)
        _ensure_local_url(url)
        headers = tuple((name, substitute(value)) for name, value in template.headers)
        for name, value in headers:
            if len(value) > 8192 or "\r" in value or "\n" in value:
                raise GolemError(
                    "api_diff_render_invalid",
                    f"rendered header is invalid or oversized: {name}",
                )
        if template.json_body is None:
            body = None
        else:
            document = json.loads(template.json_body)

            def render_json(value: Any) -> Any:
                if isinstance(value, str):
                    return substitute(value)
                if isinstance(value, list):
                    return [render_json(item) for item in value]
                if isinstance(value, dict):
                    return {key: render_json(item) for key, item in value.items()}
                return value

            body = json.dumps(
                render_json(document),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
            if len(body) > MAX_REQUEST_BODY_BYTES:
                raise GolemError("api_diff_bounds_invalid", "rendered request body exceeds 64 KiB")
        return RenderedRequest(
            method=template.method,
            url=url,
            headers=headers,
            body=body,
            timeout_seconds=template.timeout_seconds,
            max_response_bytes=template.max_response_bytes,
            ignore_response_headers=template.ignore_response_headers,
            ignore_json_pointers=template.ignore_json_pointers,
        )

    @staticmethod
    def _mutate(request: RenderedRequest, mutation: Mutation) -> RenderedRequest:
        parsed = urlparse(request.url)
        url = request.url
        headers = list(request.headers)
        body = request.body
        if mutation.dimension == "query":
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            pairs = [(key, value) for key, value in pairs if key != mutation.location]
            pairs.append((mutation.location or "", mutation.value))
            url = urlunparse(parsed._replace(query=urlencode(pairs)))
        elif mutation.dimension == "header":
            headers = [(key, value) for key, value in headers if key.lower() != mutation.location.lower()]
            headers.append((mutation.location or "", mutation.value))
        elif mutation.dimension == "path":
            try:
                index = int(mutation.location or "")
                segments = parsed.path.split("/")
                if index <= 0:
                    raise IndexError(index)
                segments[index] = quote(mutation.value, safe="")
            except (ValueError, IndexError) as exc:
                raise GolemError("api_diff_mutation_invalid", "path location must identify an existing segment") from exc
            url = urlunparse(parsed._replace(path="/".join(segments)))
        elif mutation.dimension == "json_pointer":
            if body is None:
                raise GolemError("api_diff_mutation_invalid", "JSON mutation requires a request body")
            try:
                document = json.loads(body)
                _set_json_pointer(document, mutation.location or "", mutation.value)
                body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            except (json.JSONDecodeError, TypeError, ValueError, KeyError, IndexError) as exc:
                raise GolemError("api_diff_mutation_invalid", "invalid JSON pointer mutation") from exc
        _ensure_local_url(url)
        if body is not None and len(body) > MAX_REQUEST_BODY_BYTES:
            raise GolemError("api_diff_bounds_invalid", "mutated request body exceeds 64 KiB")
        if sum(len(name.encode()) + len(value.encode()) for name, value in headers) > 32_768:
            raise GolemError("api_diff_bounds_invalid", "mutated request headers exceed 32 KiB")
        return RenderedRequest(
            method=request.method,
            url=url,
            headers=tuple(sorted(headers, key=lambda item: item[0].lower())),
            body=body,
            timeout_seconds=request.timeout_seconds,
            max_response_bytes=request.max_response_bytes,
            ignore_response_headers=request.ignore_response_headers,
            ignore_json_pointers=request.ignore_json_pointers,
        )


def _set_json_pointer(document: Any, pointer: str, value: str) -> None:
    if not pointer.startswith("/"):
        raise ValueError("JSON pointer must start with /")
    parts = [part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")]
    target = document
    for part in parts[:-1]:
        target = target[int(part)] if isinstance(target, list) else target[part]
    leaf = parts[-1]
    if isinstance(target, list):
        target[int(leaf)] = value
    else:
        if leaf not in target:
            raise KeyError(leaf)
        target[leaf] = value


def _parse_json_bytes(body: bytes) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number: {value}")

    return json.loads(body.decode("utf-8"), parse_constant=reject_constant)


def _redact_response_json(
    value: Any,
    redactor: ExactSecretRedactor,
    *,
    depth: int = 0,
) -> tuple[Any, bool]:
    if depth > 32:
        return "<omitted: nesting limit>", True
    if isinstance(value, dict):
        output = {}
        truncated = False
        for raw_key, item in value.items():
            key = redactor.text(str(raw_key))
            if _is_sensitive_name(str(raw_key)):
                output[key] = "<redacted>"
                continue
            output[key], child_truncated = _redact_response_json(
                item,
                redactor,
                depth=depth + 1,
            )
            truncated = truncated or child_truncated
        return output, truncated
    if isinstance(value, list):
        output = []
        truncated = len(value) > 1024
        for item in value[:1024]:
            rendered, child_truncated = _redact_response_json(
                item,
                redactor,
                depth=depth + 1,
            )
            output.append(rendered)
            truncated = truncated or child_truncated
        return output, truncated
    if isinstance(value, str):
        return redactor.text(value), False
    return value, False


def _response_output(
    body: bytes,
    redactor: ExactSecretRedactor,
) -> tuple[str, str | None, str, bool]:
    if not body:
        return "", hashlib.sha256(b"").hexdigest(), "empty", False
    try:
        document = _parse_json_bytes(body)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return "<non-json body omitted>", None, "non_json_omitted", False
    if not isinstance(document, (dict, list)):
        return "<scalar JSON body omitted>", None, "scalar_json_omitted", False
    redacted, structurally_truncated = _redact_response_json(document, redactor)
    encoded = json.dumps(
        redacted,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    preview = encoded[:MAX_OUTPUT_BODY_BYTES].decode(errors="replace")
    return (
        preview,
        hashlib.sha256(encoded).hexdigest(),
        "json_redacted",
        structurally_truncated or len(encoded) > MAX_OUTPUT_BODY_BYTES,
    )


def _semantic_body(body: bytes, ignored_pointers: tuple[str, ...]) -> tuple[str, Any]:
    try:
        document = _parse_json_bytes(body)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return "bytes", body
    for pointer in ignored_pointers:
        _remove_json_pointer(document, pointer)
    try:
        canonical = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    except (TypeError, ValueError, RecursionError):
        return "bytes", body
    return "json", canonical


def _remove_json_pointer(document: Any, pointer: str) -> None:
    parts = [part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")]
    target = document
    try:
        for part in parts[:-1]:
            target = target[int(part)] if isinstance(target, list) else target[part]
        leaf = parts[-1]
        if isinstance(target, list):
            del target[int(leaf)]
        elif isinstance(target, dict):
            target.pop(leaf, None)
    except (KeyError, IndexError, ValueError, TypeError):
        return


def _bounded_state(value: Any) -> Any:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    if len(encoded) <= MAX_STATE_OUTPUT_BYTES:
        return value
    return {
        "truncated": True,
        "length": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _state_fingerprint(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _validate_response_headers(headers: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(headers, (tuple, list)) or len(headers) > 64:
        raise GolemError("api_diff_response_invalid", "HTTP response headers are invalid or excessive")
    normalized: list[tuple[str, str]] = []
    total = 0
    for item in headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise GolemError("api_diff_response_invalid", "HTTP response header entry is invalid")
        name, value = item
        if not isinstance(name, str) or not isinstance(value, str):
            raise GolemError("api_diff_response_invalid", "HTTP response headers must contain text")
        if not _HEADER_NAME.fullmatch(name) or "\r" in value or "\n" in value or len(value) > 8192:
            raise GolemError("api_diff_response_invalid", "HTTP response header is invalid or oversized")
        total += len(name.encode()) + len(value.encode())
        if total > 65_536:
            raise GolemError("api_diff_response_invalid", "HTTP response headers exceed 64 KiB")
        normalized.append((name, value))
    return tuple(normalized)


async def run_api_differential(
    plan: DifferentialPlan | Mapping[str, Any],
    *,
    session_name: str,
    policy_gate,
    evidence_store,
    experiment_store=None,
    state_probe: AuthoritativeStateProbe | None = None,
    state_controller: CaseStateController | None = None,
    capture_evidence: bool = True,
    experiment_id: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Run one local differential plan behind a human-installed scope policy."""
    if isinstance(plan, Mapping):
        plan = DifferentialPlan.from_dict(plan)
    if not isinstance(plan, DifferentialPlan):
        raise GolemError(
            "api_diff_plan_invalid",
            "plan must be a DifferentialPlan or a validated plan object",
        )
    if experiment_id and not capture_evidence:
        raise GolemError(
            "api_diff_evidence_required",
            "recording an experiment requires API differential evidence capture",
        )
    if plan.request.method not in _SAFE_METHODS and not capture_evidence:
        raise GolemError(
            "api_diff_evidence_required",
            "state-changing API differential runs require evidence capture",
        )
    if not policy_gate.configured:
        raise GolemError(
            "api_diff_policy_required",
            "API differential runs require a machine-enforced scope policy",
            hints=["Have a human apply a short-lived policy before an agent runs the plan."],
        )
    from golem.policy import ScopePolicy

    policy = ScopePolicy.read(policy_gate.path)
    requested_keys = plan.required_secret_env_keys()
    unauthorized_keys = sorted(requested_keys - set(policy.secret_env_keys))
    if unauthorized_keys:
        raise GolemError(
            "api_diff_secret_not_authorized",
            "the plan references environment secret names not authorized by policy",
            context={"environment_keys": unauthorized_keys},
            hints=["A human must authorize secret environment variable names in scope.json."],
        )
    classification = "read" if plan.request.method in _SAFE_METHODS else "remote_write"
    origin, http_path, http_method = _http_boundary(plan.request.url, plan.request.method)
    policy_gate.authorize(
        "api.diff.run",
        classification,
        uri=plan.request.url,
        http_origin=origin,
        http_path=http_path,
        http_method=http_method,
    )
    if experiment_id:
        if experiment_store is None:
            raise GolemError(
                "api_diff_experiment_store_missing",
                "an experiment ID requires an experiment store",
            )
        experiment = experiment_store.get(experiment_id)
        if experiment.status != "open":
            raise GolemError(
                "experiment_closed",
                f"experiment {experiment_id} is already {experiment.status}",
            )

    class PolicyAuthorizer:
        def authorize(
            self,
            *,
            action: str,
            classification: str,
            request: RenderedRequest,
            case_id: str,
            branch: str,
        ) -> None:
            request_origin, request_path, request_method = _http_boundary(
                request.url,
                request.method,
            )
            policy_gate.authorize(
                action,
                classification,
                uri=request.url,
                http_origin=request_origin,
                http_path=request_path,
                http_method=request_method,
            )

    from golem.events import new_correlation_id, runtime_event

    correlation_id = new_correlation_id("api")
    engine = ApiDifferentialEngine(
        LocalHttpTransport(),
        state_probe=state_probe,
        state_controller=state_controller,
        authorizer=PolicyAuthorizer(),
    )
    try:
        result = await engine.run(plan, environ=environ)
    except GolemError as exc:
        failure_payload = {
            "schema_version": 1,
            "ok": False,
            "tool_completed": False,
            "correlation_id": correlation_id,
            "plan_id": engine.redact_text(plan.id),
            "journal": engine.journal,
            "error": exc.to_dict()["error"],
            "verdict": None,
        }
        context = dict(exc.context)
        if capture_evidence:
            evidence = evidence_store.capture_custom(
                json.dumps(failure_payload, indent=2) + "\n",
                ext="json",
                description=f"failed local API differential: {engine.redact_text(plan.id)}",
                correlation_id=correlation_id,
            )
            context.update({"evidence_id": evidence.id, "correlation_id": correlation_id})
        raise GolemError(
            exc.code,
            exc.message,
            hints=exc.hints,
            context=context,
            recoverable=exc.recoverable,
        ) from None
    except Exception as exc:
        failure = GolemError(
            "api_diff_execution_error",
            "API differential execution failed unexpectedly; details were suppressed",
            context={"exception_type": type(exc).__name__},
            recoverable=False,
        )
        failure_payload = {
            "schema_version": 1,
            "ok": False,
            "tool_completed": False,
            "correlation_id": correlation_id,
            "plan_id": engine.redact_text(plan.id),
            "journal": engine.journal,
            "error": failure.to_dict()["error"],
            "verdict": None,
        }
        context = dict(failure.context)
        if capture_evidence:
            evidence = evidence_store.capture_custom(
                json.dumps(failure_payload, indent=2) + "\n",
                ext="json",
                description=f"failed local API differential: {engine.redact_text(plan.id)}",
                correlation_id=correlation_id,
            )
            context.update({"evidence_id": evidence.id, "correlation_id": correlation_id})
        raise GolemError(
            failure.code,
            failure.message,
            context=context,
            recoverable=False,
        ) from None
    events = [
        runtime_event(
            source="golem:api_diff",
            payload={
                "type": "api_differential",
                "op": case.mutation_dimension,
                "phase": "comparison_complete",
                "plan_id": result.plan_id,
                "case_id": case.id,
                "classification": case.classification,
                "response_equal": case.response_equal,
                "state_equal": case.state_equal,
                "verdict": None,
            },
            session=session_name,
            correlation_id=correlation_id,
            redaction="known_input_secrets_and_named_sensitive_response_fields_removed",
        ).to_dict()
        for case in result.cases
    ]
    payload = {
        "schema_version": 1,
        "ok": True,
        "tool_completed": True,
        "correlation_id": correlation_id,
        "result": result.to_dict(),
        "journal": engine.journal,
        "events": events,
        "event_ids": [event["id"] for event in events],
        "verdict": None,
        "limitation": (
            "A response or state difference is an observation, not a vulnerability verdict. "
            "Confirm authorization expectations, attacker control, and in-scope impact."
        ),
    }
    if capture_evidence:
        evidence = evidence_store.capture_custom(
            json.dumps(payload, indent=2) + "\n",
            ext="json",
            description=f"local API differential: {result.plan_id}",
            correlation_id=correlation_id,
            event_ids=payload["event_ids"],
        )
        payload["evidence_id"] = evidence.id
        if experiment_id:
            experiment_store.record(
                experiment_id,
                "action",
                f"Ran local API differential plan {result.plan_id}.",
                evidence_ids=[evidence.id],
                data={"plan_id": result.plan_id, "event_ids": payload["event_ids"]},
            )
            experiment_store.record(
                experiment_id,
                "observation",
                "Recorded differential observations without inferring a vulnerability verdict.",
                evidence_ids=[evidence.id],
                data={
                    "plan_id": result.plan_id,
                    "classifications": [case.classification for case in result.cases],
                },
            )
            payload["experiment_id"] = experiment_id
    return payload


async def run_api_differential_for_session(
    plan: DifferentialPlan | Mapping[str, Any],
    *,
    session_name: str,
    capture_evidence: bool = True,
    experiment_id: str | None = None,
) -> dict[str, Any]:
    """Host-only CLI/MCP entry point keyed by the shared session namespace."""
    from golem import config
    from golem.evidence import EvidenceStore
    from golem.experiments import ExperimentStore
    from golem.names import validate_session_name
    from golem.policy import PolicyGate

    name = validate_session_name(session_name)
    return await run_api_differential(
        plan,
        session_name=name,
        policy_gate=PolicyGate(config.PROFILES_DIR / name),
        evidence_store=EvidenceStore(name),
        experiment_store=ExperimentStore(name),
        capture_evidence=capture_evidence,
        experiment_id=experiment_id,
    )
