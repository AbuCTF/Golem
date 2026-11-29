"""Proxy layer — mitmproxy addon for transparent HTTPS interception.

Runs mitmproxy programmatically as an in-process addon. Captures requests/responses
with full bodies, supports filtering, and pipes traffic for analysis.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import logging
import re
import shlex
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

log = logging.getLogger(__name__)

# Google system services use cert pinning and will ANR if proxied through mitmproxy.
# Pass these through untouched.
PROXY_IGNORE_HOSTS = [
    r".*\.google\.com", r".*\.googleapis\.com", r".*\.gstatic\.com",
    r".*\.tenor\.com", r".*\.android\.com", r".*\.google\.[a-z]+",
    r".*\.googlevideo\.com", r".*\.gvt[0-9]+\.com", r".*\.1e100\.net",
]

_REDACTED = "[REDACTED]"
_SECRET_HEADERS = {
    "authorization", "cookie", "proxy-authorization", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-access-token",
}
_SECRET_KEYS = re.compile(
    r"(?:^|[_-])(access[_-]?token|api[_-]?key|attestation|authorization|auth[_-]?token|"
    r"client[_-]?secret|code|cookie|credential|jwt|nonce|pass(?:word)?|"
    r"refresh[_-]?token|secret|session(?:[_-]?id)?|token)(?:$|[_-])",
    re.IGNORECASE,
)


def _secret_key(value: str) -> bool:
    return bool(_SECRET_KEYS.search(value))


def _redact_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    if headers is None:
        return None
    return {
        key: _REDACTED
        if key.lower() in _SECRET_HEADERS or _secret_key(key)
        else value
        for key, value in headers.items()
    }


def _redact_url(value: str) -> str:
    parts = urlsplit(value)
    if not parts.query:
        return value
    query = urlencode([
        (key, _REDACTED if _secret_key(key) else item)
        for key, item in parse_qsl(parts.query, keep_blank_values=True)
    ])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _redact_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _REDACTED if _secret_key(str(key)) else _redact_json(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    return value


def _decode_body(body: bytes, headers: dict[str, str] | None) -> bytes | None:
    encoding = next(
        (value for key, value in (headers or {}).items() if key.lower() == "content-encoding"),
        "",
    ).lower().strip()
    if not encoding or encoding == "identity":
        return body
    try:
        if encoding == "gzip":
            return gzip.decompress(body)
        if encoding == "deflate":
            return zlib.decompress(body)
        if encoding == "br":
            import brotli
            return brotli.decompress(body)
        if encoding == "zstd":
            import zstandard
            return zstandard.ZstdDecompressor().decompress(body)
    except Exception:
        return None
    return None


def _redact_body(
    body: bytes | None,
    headers: dict[str, str] | None,
    content_type: str | None,
) -> bytes | None:
    if body is None:
        return None
    decoded = _decode_body(body, headers)
    if decoded is None:
        return _REDACTED.encode()
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    try:
        if media_type == "application/json" or decoded.lstrip().startswith((b"{", b"[")):
            value = json.loads(decoded)
            return json.dumps(_redact_json(value), separators=(",", ":")).encode()
        if media_type == "application/x-www-form-urlencoded":
            pairs = parse_qsl(decoded.decode(), keep_blank_values=True)
            return urlencode([
                (key, _REDACTED if _secret_key(key) else value)
                for key, value in pairs
            ]).encode()
        if media_type == "multipart/form-data":
            boundary = re.search(r"boundary=([^;]+)", content_type or "", re.IGNORECASE)
            if not boundary:
                return _REDACTED.encode()
            marker = b"--" + boundary.group(1).strip('"').encode()
            parts = []
            for part in decoded.split(marker):
                head, separator, payload = part.partition(b"\r\n\r\n")
                name = re.search(br'name="([^"]+)"', head, re.IGNORECASE)
                if separator and name and _secret_key(name.group(1).decode(errors="replace")):
                    payload = _REDACTED.encode() + (b"\r\n" if payload.endswith(b"\r\n") else b"")
                parts.append(head + separator + payload)
            return marker.join(parts)
        if media_type == "text/event-stream":
            lines = []
            for line in decoded.splitlines(keepends=True):
                prefix, separator, payload = line.partition(b":")
                if prefix == b"data" and separator and payload.strip() not in {b"", b"[DONE]"}:
                    try:
                        value = json.loads(payload.strip())
                        ending = b"\n" if line.endswith(b"\n") else b""
                        line = b"data: " + json.dumps(
                            _redact_json(value), separators=(",", ":"),
                        ).encode() + ending
                    except json.JSONDecodeError:
                        pass
                lines.append(line)
            return b"".join(lines)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _REDACTED.encode()
    return decoded


@dataclass
class CapturedFlow:
    id: str
    method: str
    url: str
    host: str
    path: str
    status_code: int | None
    request_headers: dict[str, str]
    request_body: bytes | None
    response_headers: dict[str, str] | None
    response_body: bytes | None
    timestamp: float
    duration: float | None
    content_type: str | None

    def to_dict(self, *, include_bodies: bool = False) -> dict:
        request_headers = _redact_headers(self.request_headers)
        response_headers = _redact_headers(self.response_headers)
        data = {
            "id": self.id,
            "method": self.method,
            "url": _redact_url(self.url),
            "host": self.host,
            "path": _redact_url(self.path),
            "status_code": self.status_code,
            "request_headers": request_headers,
            "request_body_len": len(self.request_body) if self.request_body else 0,
            "response_headers": response_headers,
            "response_body_len": len(self.response_body) if self.response_body else 0,
            "timestamp": self.timestamp,
            "duration": self.duration,
            "content_type": self.content_type,
        }
        if include_bodies:
            request_content_type = next(
                (value for key, value in self.request_headers.items()
                 if key.lower() == "content-type"),
                None,
            )
            request_body = _redact_body(
                self.request_body, self.request_headers, request_content_type,
            )
            response_body = _redact_body(
                self.response_body, self.response_headers, self.content_type,
            )
            data["request_body_base64"] = (
                base64.b64encode(request_body).decode() if request_body else None
            )
            data["response_body_base64"] = (
                base64.b64encode(response_body).decode() if response_body else None
            )
        return data


@dataclass
class CapturedWebSocketMessage:
    flow_id: str
    url: str
    from_client: bool
    content: bytes
    timestamp: float

    def to_dict(self, *, include_content: bool = False) -> dict:
        data = {
            "flow_id": self.flow_id,
            "url": _redact_url(self.url),
            "direction": "client_to_server" if self.from_client else "server_to_client",
            "content_len": len(self.content),
            "timestamp": self.timestamp,
        }
        if include_content:
            content = _redact_body(self.content, None, None)
            data["content_base64"] = base64.b64encode(content or b"").decode()
        return data


class GolemAddon:
    """mitmproxy addon that captures traffic and applies filters."""

    def __init__(self, *, on_flow: Callable | None = None,
                 filters: list[str] | None = None,
                 on_ready: Callable | None = None):
        self.flows: list[CapturedFlow] = []
        self._on_flow = on_flow
        self._filters = filters or []
        self._on_ready = on_ready
        self._max_flows = 10000
        self._max_websocket_messages = 20000
        self._paused = False
        self._flows_by_id: dict[str, CapturedFlow] = {}
        self.websocket_messages: list[CapturedWebSocketMessage] = []

    def running(self):
        if self._on_ready:
            self._on_ready()

    def _matches(self, flow) -> bool:
        if not self._filters:
            return True
        return any(
            pattern in flow.request.pretty_host or pattern in flow.request.path
            for pattern in self._filters
        )

    def request(self, flow):
        if self._paused:
            return
        if not self._matches(flow):
            return
        self._capture_request(flow)

    def response(self, flow):
        if self._paused or not self._matches(flow):
            return

        req = flow.request
        resp = flow.response
        captured = self._flows_by_id.get(flow.id) or self._capture_request(flow)
        captured.status_code = resp.status_code if resp else None
        captured.response_headers = dict(resp.headers) if resp else None
        captured.response_body = _bounded_content(resp, 5_000_000) if resp else None
        captured.duration = (
            resp.timestamp_end - req.timestamp_start
            if resp and resp.timestamp_end
            else None
        )
        captured.content_type = resp.headers.get("content-type") if resp else None

        if self._on_flow:
            self._on_flow(captured)

    def websocket_message(self, flow):
        if self._paused or not self._matches(flow) or not flow.websocket.messages:
            return
        message = flow.websocket.messages[-1]
        content = message.content
        if isinstance(content, str):
            content = content.encode()
        captured = CapturedWebSocketMessage(
            flow_id=flow.id,
            url=flow.request.pretty_url,
            from_client=message.from_client,
            content=bytes(content[:5_000_000]),
            timestamp=message.timestamp,
        )
        self.websocket_messages.append(captured)
        if len(self.websocket_messages) > self._max_websocket_messages:
            self.websocket_messages = self.websocket_messages[-self._max_websocket_messages:]

    def _capture_request(self, flow) -> CapturedFlow:
        existing = self._flows_by_id.get(flow.id)
        if existing:
            return existing
        req = flow.request
        captured = CapturedFlow(
            id=flow.id,
            method=req.method,
            url=req.pretty_url,
            host=req.pretty_host,
            path=req.path,
            status_code=None,
            request_headers=dict(req.headers),
            request_body=_bounded_content(req, 1_000_000),
            response_headers=None,
            response_body=None,
            timestamp=req.timestamp_start,
            duration=None,
            content_type=None,
        )
        self._flows_by_id[flow.id] = captured
        self.flows.append(captured)
        if len(self.flows) > self._max_flows:
            removed = self.flows[:-self._max_flows]
            self.flows = self.flows[-self._max_flows:]
            for item in removed:
                self._flows_by_id.pop(item.id, None)
        return captured

    def pause(self):
        self._paused = True

    def resume(self):
        self._paused = False

    def clear(self):
        self.flows.clear()
        self._flows_by_id.clear()
        self.websocket_messages.clear()

    def search(self, pattern: str) -> list[CapturedFlow]:
        """Search flows by URL, body, or header content."""
        results = []
        pattern_lower = pattern.lower()
        for f in self.flows:
            if pattern_lower in f.url.lower():
                results.append(f)
                continue
            if f.request_body and pattern_lower in f.request_body.decode(errors="replace").lower():
                results.append(f)
                continue
            if f.response_body and pattern_lower in f.response_body.decode(errors="replace").lower():
                results.append(f)
        return results


class ProxyServer:
    """Manages an in-process mitmproxy instance."""

    def __init__(self, *, port: int = 8082, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.addon = GolemAddon()
        self._master = None
        self._thread: threading.Thread | None = None
        self._running = False
        self._start_error: Exception | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    async def start(self, *, filters: list[str] | None = None,
                    on_flow: Callable | None = None,
                    ignore_hosts: list[str] | None = None) -> None:
        """Start the proxy server in a background thread."""
        if self._running:
            log.info("proxy already running on %s:%d", self.host, self.port)
            return

        def mark_ready():
            self._running = True

        self.addon = GolemAddon(
            on_flow=on_flow,
            filters=filters,
            on_ready=mark_ready,
        )
        _ignore = ignore_hosts if ignore_hosts is not None else PROXY_IGNORE_HOSTS
        self._start_error = None

        def _run():
            logging.getLogger("passlib.handlers.bcrypt").setLevel(logging.ERROR)
            from mitmproxy.options import Options
            from mitmproxy.tools.dump import DumpMaster

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                opts = Options(
                    listen_host=self.host,
                    listen_port=self.port,
                    ignore_hosts=_ignore,
                )
                self._master = DumpMaster(
                    opts,
                    loop=loop,
                    with_termlog=False,
                    with_dumper=False,
                )
                self._master.addons.add(self.addon)
                log.info("proxy starting on %s:%d (ignoring %d host patterns)", self.host, self.port, len(_ignore))
                loop.run_until_complete(self._master.run())
            except Exception as e:
                self._start_error = e
                log.error("proxy thread failed: %s", e)
            finally:
                self._running = False
                self._master = None
                self._loop = None
                loop.close()

        self._thread = threading.Thread(target=_run, daemon=True, name="golem-proxy")
        self._thread.start()

        for _ in range(30):
            if self._start_error:
                raise RuntimeError(f"proxy failed to start: {self._start_error}") from self._start_error
            if self._running:
                break
            await asyncio.sleep(0.5)
        else:
            raise RuntimeError("proxy failed to start within 15s")

        log.info("proxy ready on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._master:
            self._master.shutdown()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self._master = None
        self._running = False
        self._thread = None
        log.info("proxy stopped")

    @property
    def ca_cert_path(self) -> Path:
        """Path to mitmproxy's CA certificate (PEM)."""
        return Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

    @property
    def ca_cert_cer(self) -> Path:
        """Path to mitmproxy's CA certificate (CER/DER for Android)."""
        return Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.cer"

    @property
    def flows(self) -> list[CapturedFlow]:
        return self.addon.flows

    @property
    def websocket_messages(self) -> list[CapturedWebSocketMessage]:
        return self.addon.websocket_messages

    @property
    def is_running(self) -> bool:
        return self._running


def _bounded_content(message, limit: int) -> bytes | None:
    content = message.raw_content
    if content is None:
        return None
    return bytes(content[:limit])


async def install_ca_cert(serial: str, cert_path: Path | None = None) -> str:
    """Install a CA certificate into the Android system trust store.

    Handles both pre-14 and Android 14+ (APEX conscrypt) cert stores.
    Active immediately — no reboot required.

    Returns "apex", "remount", or "legacy" indicating which method was used.
    """
    if cert_path is None:
        cert_path = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

    if not cert_path.exists():
        raise FileNotFoundError(f"CA cert not found at {cert_path}")

    hash_proc = await asyncio.create_subprocess_exec(
        "openssl", "x509", "-inform", "PEM", "-subject_hash_old", "-in", str(cert_path), "-noout",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    hash_out, hash_err = await hash_proc.communicate()
    if hash_proc.returncode != 0:
        raise RuntimeError(f"openssl hash failed: {hash_err.decode()}")
    cert_hash = hash_out.decode().strip()
    dest_name = f"{cert_hash}.0"

    log.info("installing CA cert %s as %s on %s", cert_path.name, dest_name, serial)

    async def _adb(*args):
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", serial, *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=45)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return "", f"adb {' '.join(args)} timed out", 124
        return out.decode(), err.decode(), proc.returncode

    root_out, root_err, root_rc = await _adb("root")
    root_msg = (root_out + root_err).lower()
    if root_rc != 0 or "cannot run as root" in root_msg:
        raise RuntimeError(f"adb root failed (device must be rooted for cert installation): {(root_out + root_err).strip()}")
    for _ in range(10):
        await asyncio.sleep(1)
        try:
            probe_out, _, probe_rc = await _adb("shell", "echo", "ok")
            if probe_rc == 0 and "ok" in probe_out:
                break
        except Exception:
            pass

    api_out, _, _ = await _adb("shell", "getprop", "ro.build.version.sdk")
    api_level = int(api_out.strip()) if api_out.strip().isdigit() else 0

    staging = "/data/local/tmp/golem_cacerts"
    await _adb("push", str(cert_path), f"/data/local/tmp/{dest_name}")

    if api_level >= 34:
        apex_certs = "/apex/com.android.conscrypt/cacerts"
        out, _, rc = await _adb("shell", "ls", apex_certs)
        if rc == 0:
            installed, _, installed_rc = await _adb(
                "shell", "ls", f"{apex_certs}/{dest_name}",
            )
            label_out, _, _ = await _adb("shell", "ls", "-Zd", apex_certs)
            if (
                installed_rc == 0
                and dest_name in installed
                and ":object_r:" in label_out
            ):
                log.info("CA cert %s is already active", dest_name)
                return "apex"
            result = await _install_apex_cert(serial, dest_name, apex_certs, staging, _adb)
            if result:
                return result
            raise RuntimeError("CA cert install failed in the Android Conscrypt APEX")

    # Try remount for persistent install + immediate overlay
    _, remount_err, remount_rc = await _adb("remount")
    if remount_rc == 0 and "bootloader" not in remount_err.lower():
        await asyncio.sleep(1)
        await _adb("shell", "cp", f"/data/local/tmp/{dest_name}",
                    f"/system/etc/security/cacerts/{dest_name}")
        await _adb("shell", "chmod", "644", f"/system/etc/security/cacerts/{dest_name}")
        out, _, _ = await _adb("shell", "ls", f"/system/etc/security/cacerts/{dest_name}")
        if dest_name in out:
            log.info("CA cert installed via remount as %s", dest_name)
            return "remount"

    # Fallback: tmpfs overlay on /system/etc/security/cacerts (pre-14)
    log.info("using tmpfs overlay on system cacerts")
    await _adb("shell", "rm", "-rf", staging)
    await _adb("shell", "mkdir", "-p", staging)
    await _adb("shell", "cp", "/system/etc/security/cacerts/*", staging + "/")
    await _adb("shell", "cp", f"/data/local/tmp/{dest_name}", f"{staging}/{dest_name}")
    await _adb("shell", "chmod", "644", f"{staging}/{dest_name}")

    await _adb("shell", "mount", "-t", "tmpfs", "tmpfs", "/system/etc/security/cacerts")
    await _adb("shell", "cp", staging + "/*", "/system/etc/security/cacerts/")
    await _adb("shell", "chmod", "644", "/system/etc/security/cacerts/*")
    await _adb("shell", "chcon", "u:object_r:system_file:s0", "/system/etc/security/cacerts/*")

    out, _, _ = await _adb("shell", "ls", f"/system/etc/security/cacerts/{dest_name}")
    if dest_name in out:
        log.info("CA cert installed via legacy tmpfs overlay as %s", dest_name)
        return "legacy"

    raise RuntimeError("CA cert install failed — all methods exhausted")


async def _install_apex_cert(serial, dest_name, apex_certs, staging, _adb) -> str | None:
    """Install a certificate in the Android 14+ Conscrypt APEX."""
    log.info("Android 14+ detected — installing into APEX conscrypt")

    label_out, _, _ = await _adb("shell", "ls", "-Zd", apex_certs)
    directory_label = label_out.split(maxsplit=1)[0] if label_out else ""
    if ":object_r:" not in directory_label:
        raise RuntimeError(f"could not read the SELinux label for {apex_certs}")

    await _adb("shell", "rm", "-rf", staging)
    await _adb("shell", "mkdir", "-p", staging)
    await _adb("shell", "cp", f"{apex_certs}/*", staging + "/")
    await _adb("shell", "cp", f"/data/local/tmp/{dest_name}", f"{staging}/{dest_name}")
    await _adb("shell", "chmod", "644", f"{staging}/{dest_name}")

    mount_cmd = " && ".join([
        f"mount -t tmpfs tmpfs {apex_certs}",
        f"chown root:root {apex_certs}",
        f"chmod 755 {apex_certs}",
        f"chcon {directory_label} {apex_certs}",
        f"cp {staging}/* {apex_certs}/",
        f"chown root:root {apex_certs}/*",
        f"chmod 644 {apex_certs}/*",
        f"chcon u:object_r:system_file:s0 {apex_certs}/*",
    ])
    _, mount_err, mount_rc = await _adb(
        "shell", "nsenter", "--mount=/proc/1/ns/mnt", "--", "sh", "-c",
        shlex.quote(mount_cmd),
    )

    out, _, _ = await _adb("shell", "ls", f"{apex_certs}/{dest_name}")
    label_out, _, _ = await _adb("shell", "ls", "-Zd", apex_certs)
    if mount_rc != 0 or dest_name not in out or directory_label not in label_out:
        await _adb(
            "shell", "nsenter", "--mount=/proc/1/ns/mnt", "--", "umount", apex_certs,
        )
        log.info("nsenter failed, trying direct APEX mount")
        direct_cmd = mount_cmd
        _, direct_err, direct_rc = await _adb(
            "shell", "sh", "-c", shlex.quote(direct_cmd),
        )

        out, _, _ = await _adb("shell", "ls", f"{apex_certs}/{dest_name}")
        label_out, _, _ = await _adb("shell", "ls", "-Zd", apex_certs)
        if direct_rc != 0 or dest_name not in out or directory_label not in label_out:
            log.warning(
                "APEX overlay failed: %s%s",
                mount_err.strip(),
                direct_err.strip(),
            )
            await _adb("shell", "umount", apex_certs)
            return None

    log.info("APEX overlay mounted — restarting Zygote to apply")
    await _adb("shell", "setprop", "ctl.restart", "zygote")

    required_services = ("activity", "package", "accessibility", "window")
    stable_rounds = 0
    for _ in range(60):
        await asyncio.sleep(2)
        boot_out, _, _ = await _adb("shell", "getprop", "sys.boot_completed")
        checks = [
            await _adb("shell", "service", "check", service)
            for service in required_services
        ]
        services_ready = all(": found" in output for output, _, _ in checks)
        if boot_out.strip() == "1" and services_ready:
            stable_rounds += 1
            if stable_rounds == 3:
                log.info("framework recovered after Zygote restart")
                return "apex"
        else:
            stable_rounds = 0

    await _adb(
        "shell", "nsenter", "--mount=/proc/1/ns/mnt", "--", "umount", apex_certs,
    )
    await _adb("shell", "umount", apex_certs)
    await _adb("shell", "setprop", "ctl.restart", "zygote")

    raise RuntimeError(
        "Android framework did not stabilize after the APEX certificate install; "
        "the overlay was removed"
    )


async def inject_cert_into_apps(serial: str, cert_path: Path | None = None) -> int:
    """Inject CA cert into running app processes' mount namespaces.

    Alternative to Zygote restart — injects the cert overlay into each
    running app's view of the cert store so HTTPS interception works
    immediately without killing any apps. Returns the number of processes
    patched.
    """
    if cert_path is None:
        cert_path = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

    hash_proc = await asyncio.create_subprocess_exec(
        "openssl", "x509", "-inform", "PEM", "-subject_hash_old", "-in", str(cert_path), "-noout",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    hash_out, _ = await hash_proc.communicate()
    cert_hash = hash_out.decode().strip()
    dest_name = f"{cert_hash}.0"

    async def _adb(*args):
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", serial, *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        return out.decode(), err.decode(), proc.returncode

    api_out, _, _ = await _adb("shell", "getprop", "ro.build.version.sdk")
    api_level = int(api_out.strip()) if api_out.strip().isdigit() else 0
    cert_dir = "/apex/com.android.conscrypt/cacerts" if api_level >= 34 else "/system/etc/security/cacerts"
    staging = "/data/local/tmp/golem_cacerts"

    out, _, _ = await _adb("shell", f"ls {staging}/{dest_name}")
    if dest_name not in out:
        log.info("cert not staged yet, run install_ca_cert first")
        return 0

    ps_out, _, _ = await _adb("shell", "ps", "-A", "-o", "PID,USER,NAME")
    patched = 0
    for line in ps_out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid, user, name = parts
        if not user.startswith("u0_a"):
            continue
        try:
            int(pid)
        except ValueError:
            continue

        mount_script = (
            f"nsenter --mount=/proc/{pid}/ns/mnt -- sh -c '"
            f"mount -t tmpfs tmpfs {cert_dir} 2>/dev/null; "
            f"cp {staging}/* {cert_dir}/ 2>/dev/null; "
            f"chmod 644 {cert_dir}/* 2>/dev/null'"
        )
        _, _, rc = await _adb("shell", "su", "-c", mount_script)
        if rc == 0:
            patched += 1

    log.info("injected cert into %d app processes on %s", patched, serial)
    return patched


async def configure_proxy(serial: str, host: str = "10.0.2.2", port: int = 8082) -> None:
    """Configure the Android emulator to use our proxy.

    Also disables captive portal detection and background ANR dialogs to prevent
    Google system services from causing cascading failures through the proxy.
    10.0.2.2 is the emulator's alias for the host machine's loopback.
    """
    async def _adb(*args):
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", serial, *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        return out.decode(), err.decode(), proc.returncode

    # disable captive portal + background ANR before enabling proxy
    await _adb("shell", "settings", "put", "global", "captive_portal_detection_enabled", "0")
    await _adb("shell", "settings", "put", "global", "captive_portal_mode", "0")
    await _adb("shell", "settings", "put", "secure", "anr_show_background", "0")

    out, err, rc = await _adb("shell", "settings", "put", "global", "http_proxy", f"{host}:{port}")
    if rc != 0:
        raise RuntimeError(f"failed to set proxy on {serial}: {err.strip()}")
    log.info("proxy configured on %s → %s:%d", serial, host, port)


async def clear_proxy(serial: str) -> None:
    """Remove proxy configuration and restore captive portal + ANR settings."""
    async def _adb(*args):
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", serial, *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()

    await _adb("shell", "settings", "put", "global", "http_proxy", ":0")
    await _adb("shell", "settings", "delete", "global", "global_http_proxy_host")
    await _adb("shell", "settings", "delete", "global", "global_http_proxy_port")
    await _adb("shell", "settings", "delete", "global", "global_http_proxy_exclusion_list")
    # restore settings that configure_proxy disabled
    await _adb("shell", "settings", "put", "global", "captive_portal_detection_enabled", "1")
    await _adb("shell", "settings", "put", "global", "captive_portal_mode", "1")
    await _adb("shell", "settings", "put", "secure", "anr_show_background", "1")
    log.info("proxy cleared on %s", serial)
