"""MCP server exposing acquisition, analysis, and dynamic Android workflows.

Every long-lived artifact is returned as an absolute path. Actionable failures
use the same structured error envelope as the CLI and Python API so an agent
can recover without guessing or patching Golem during an engagement.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging

log = logging.getLogger(__name__)


def create_mcp_server():
    """Create an MCP server with Golem tools."""
    from mcp.server import Server
    from mcp.types import ImageContent, TextContent, Tool

    server = Server("golem")
    _pool = None
    from golem.jobs import JobManager

    jobs = JobManager()

    async def _get_pool():
        nonlocal _pool
        if _pool is None:
            from golem.pool import Pool
            _pool = Pool()
            await _pool.__aenter__()
        return _pool

    async def _get_session(name: str):
        pool = await _get_pool()
        return await pool.get(name, launch=True)

    @server.list_tools()
    async def list_tools():
        return [
            Tool(
                name="golem_doctor",
                description="Diagnose Golem prerequisites and return actionable fixes. Run this before acquisition or dynamic testing when the environment is uncertain.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "profile": {
                            "type": "string",
                            "enum": ["full", "acquire", "static", "install", "dynamic", "proxy"],
                            "default": "full",
                        },
                    },
                },
            ),
            Tool(
                name="golem_play_pull",
                description="Download the latest Google Play base APK and required splits through gplaydl, validate the set, hash every APK, and return install-ready absolute paths.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "package": {"type": "string", "description": "Android package ID"},
                        "output": {"type": "string", "description": "Optional output directory"},
                        "arch": {"type": "string", "default": "x86_64"},
                        "locales": {"type": "array", "items": {"type": "string"}, "default": []},
                        "version_code": {"type": "integer", "description": "Omit for latest"},
                        "include_extras": {"type": "boolean", "default": True},
                    },
                    "required": ["package"],
                },
            ),
            Tool(
                name="golem_static_analyze",
                description="Analyze a complete base/split APK set with apktool, JADX, APKiD, manifest mapping, endpoint/secret discovery, and source-linked security review signals. Stages run independently and each reports its own status, duration_seconds, and timeout_seconds in the returned 'stages'; a failed stage yields partial (not aborted) results. Pattern matches are explicitly not reported as vulnerabilities.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "apks": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                        "output": {"type": "string", "description": "Optional analysis directory"},
                        "full": {"type": "boolean", "default": False, "description": "Embed every finding instead of returning a bounded summary and full report path"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                        "stage_timeouts": {"type": "object", "description": "Per-stage timeout override in seconds, e.g. {\"apktool\": 1800, \"jadx\": 7200}; stages: apktool, jadx, apkid, hermes, scan", "additionalProperties": {"type": "number"}},
                        "timeout_scale": {"type": "number", "description": "Multiply every size-scaled stage timeout (use >1 on a loaded host)"},
                        "background": {"type": "boolean", "default": False, "description": "Return a job ID immediately for long analyses"},
                    },
                    "required": ["apks"],
                },
            ),
            Tool(
                name="golem_target_prepare",
                description="End-to-end target preparation: resolve the latest Play version, download a versioned split set, run static analysis, and return a prioritized dynamic test queue with artifact paths.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "package": {"type": "string"},
                        "workspace": {"type": "string"},
                        "arch": {"type": "string", "default": "x86_64"},
                        "locales": {"type": "array", "items": {"type": "string"}, "default": []},
                        "version_code": {"type": "integer", "description": "Omit for latest"},
                        "run_static": {"type": "boolean", "default": True},
                        "include_extras": {"type": "boolean", "default": True},
                        "stage_timeouts": {"type": "object", "description": "Per-stage static timeout override in seconds, e.g. {\"apktool\": 1800, \"jadx\": 7200}; stages: apktool, jadx, apkid, hermes, scan", "additionalProperties": {"type": "number"}},
                        "timeout_scale": {"type": "number", "description": "Multiply every size-scaled static-stage timeout (use >1 on a loaded host)"},
                        "session": {"type": "string", "description": "Optional session to create/reuse, install into, and launch"},
                        "device_spec": {"type": "string", "default": "avd"},
                        "headless": {"type": "boolean", "default": True},
                        "full": {"type": "boolean", "default": False, "description": "Embed the complete target manifest instead of a bounded handoff"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                        "background": {"type": "boolean", "default": False, "description": "Return a job ID immediately for long preparation"},
                    },
                    "required": ["package"],
                },
            ),
            Tool(
                name="golem_experiment",
                description="Persist a reproducible security experiment. Start with a falsifiable hypothesis, record preconditions/actions/observations with evidence IDs, then finish as proven, rejected, inconclusive, or blocked.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {"type": "string", "enum": ["list", "start", "record", "finish"]},
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "hypothesis": {"type": "string"},
                        "scope": {"type": "string"},
                        "kind": {"type": "string", "enum": ["precondition", "action", "observation", "reset", "note"]},
                        "text": {"type": "string"},
                        "evidence_ids": {"type": "array", "items": {"type": "string"}},
                        "outcome": {"type": "string", "enum": ["proven", "rejected", "inconclusive", "blocked"]},
                        "conclusion": {"type": "string"},
                        "status": {"type": "string"},
                    },
                    "required": ["session", "action"],
                },
            ),
            Tool(
                name="golem_research_graph",
                description="Build a persistent typed attack graph. Hypotheses cannot become primitives without proven experiments, evidence, and explicit reachability, attacker-control, boundary-crossing, and reproducibility assertions. Findings additionally require confirmed in-scope impact evidence.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": ["list", "summary", "add", "link", "validate", "finding"],
                        },
                        "kind": {"type": "string"},
                        "status": {"type": "string"},
                        "title": {"type": "string"},
                        "description": {"type": "string"},
                        "id": {"type": "string", "description": "Hypothesis ID for validate"},
                        "source": {"type": "string"},
                        "target": {"type": "string"},
                        "relation": {"type": "string"},
                        "evidence_ids": {"type": "array", "items": {"type": "string"}},
                        "experiment_ids": {"type": "array", "items": {"type": "string"}},
                        "primitive_ids": {"type": "array", "items": {"type": "string"}},
                        "assertions": {
                            "type": "object",
                            "properties": {
                                "reachable": {"type": "boolean"},
                                "attacker_controlled": {"type": "boolean"},
                                "boundary_crossing": {"type": "boolean"},
                                "reproducible": {"type": "boolean"},
                            },
                        },
                        "impact": {"type": "string"},
                        "scope": {
                            "type": "string",
                            "enum": ["unknown", "in_scope", "out_of_scope"],
                        },
                    },
                    "required": ["session", "action"],
                },
            ),
            Tool(
                name="golem_exploit_atlas",
                description="Retrieve bounded, source-attributed Android exploit patterns, inspect current Golem capability gaps, or validate strict data-only pattern and reproduction manifests. This tool neither executes a reproduction nor returns a vulnerability verdict.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "summary",
                                "search",
                                "show",
                                "gaps",
                                "validate_pattern",
                                "validate_reproduction",
                            ],
                        },
                        "query": {"type": "string", "maxLength": 500},
                        "surfaces": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 16,
                        },
                        "attacker_model": {"type": "string"},
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 20,
                            "default": 8,
                        },
                        "pattern_id": {"type": "string"},
                        "pattern_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 32,
                        },
                        "capabilities": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 32,
                        },
                        "document": {"type": "object"},
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_static_coverage",
                description="Inspect a Golem static-analysis coverage ledger, retrieve explicit gaps, or read a bounded registered source slice. Inventory and pattern-scan status never imply semantic review or a vulnerability verdict.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "database": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": ["summary", "query", "gaps", "slice"],
                        },
                        "kind": {"type": "string"},
                        "status": {"type": "string"},
                        "origin": {"type": "string"},
                        "text": {"type": "string", "maxLength": 500},
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 100,
                            "default": 25,
                        },
                        "offset": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 10000000,
                            "default": 0,
                        },
                        "item_id": {"type": "string"},
                        "start_line": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 10000000,
                            "default": 1,
                        },
                        "line_count": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                            "default": 120,
                        },
                    },
                    "required": ["database", "action"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_account_lab",
                description="Coordinate a human-created multi-account lab. Agents can inspect state, request an OTP/CAPTCHA/consent gate, record evidence-backed account readiness, and generate a neutral cross-account matrix. Agents cannot create labs, resolve operator gates, or store credential values.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": ["status", "account_state", "request_gate", "matrix"],
                        },
                        "alias": {"type": "string"},
                        "state": {"type": "string"},
                        "evidence_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 64,
                        },
                        "kind": {"type": "string"},
                        "prompt": {"type": "string", "maxLength": 1000},
                    },
                    "required": ["name", "action"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_ui_map",
                description="Persist a privacy-reduced UI state graph for one in-scope package. Observe current state, retrieve unvisited candidates and operator gates, or record outcomes. This tool does not execute candidate actions or claim complete coverage.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": ["status", "observe", "candidates", "record"],
                        },
                        "session": {"type": "string"},
                        "state_id": {"type": "string"},
                        "candidate_id": {"type": "string"},
                        "unvisited_only": {"type": "boolean", "default": False},
                        "outcome": {
                            "type": "string",
                            "enum": ["reached", "no_change", "blocked", "failed", "operator_required"],
                        },
                        "next_state_id": {"type": "string"},
                        "evidence_id": {"type": "string"},
                        "note": {"type": "string", "maxLength": 1000},
                    },
                    "required": ["name", "action"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_scope_policy",
                description="Inspect or preflight a machine-enforced scope policy. Policy installation is deliberately excluded from the agent-facing MCP surface. Once a human applies a policy, consequential Session operations share the same gate.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {"type": "string", "enum": ["status", "preflight"]},
                        "operation": {"type": "string"},
                        "classification": {"type": "string"},
                        "device": {"type": "string"},
                        "package": {"type": "string"},
                        "actor_package": {"type": "string"},
                        "component": {"type": "string"},
                        "authority": {"type": "string"},
                        "content_uri": {"type": "string"},
                        "uri": {"type": "string"},
                        "host": {"type": "string"},
                        "http_origin": {"type": "string"},
                        "http_path": {"type": "string"},
                        "http_method": {"type": "string"},
                    },
                    "required": ["session", "action"],
                },
            ),
            Tool(
                name="golem_ipc_probe",
                description="Run one typed, policy-gated IPC request from a separately signed unprivileged fixture. Returns transport observations and evidence, never an automatic vulnerability verdict.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "request": {
                            "type": "object",
                            "properties": {
                                "schema_version": {"type": "integer", "const": 1},
                                "operation": {
                                    "type": "string",
                                    "enum": ["activity", "service", "broadcast", "provider_query", "provider_open_file"],
                                },
                                "target_package": {"type": "string"},
                                "component": {"type": ["string", "null"]},
                                "uri": {"type": ["string", "null"]},
                                "action": {"type": ["string", "null"]},
                                "categories": {"type": "array", "items": {"type": "string"}, "maxItems": 16},
                                "extras": {"type": "object"},
                                "projection": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
                                "selection": {"type": ["string", "null"]},
                                "selection_args": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
                                "sort_order": {"type": ["string", "null"]},
                                "flags": {"type": "integer", "const": 0},
                                "user_id": {"type": "integer", "minimum": 0, "maximum": 999},
                            },
                            "required": ["operation", "target_package"],
                            "additionalProperties": False,
                        },
                        "timeout": {"type": "number", "minimum": 0.1, "maximum": 120, "default": 15},
                        "experiment_id": {"type": "string"},
                    },
                    "required": ["session", "request"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_api_diff",
                description="Validate or run a bounded local API differential plan. Runs require a human-installed scope policy and policy-approved environment secret names. Redirects are not followed and results are observations, never automatic vulnerability verdicts.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {"type": "string", "enum": ["validate", "run"]},
                        "plan": {"type": "object"},
                        "experiment_id": {"type": "string"},
                    },
                    "required": ["session", "action", "plan"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_benchmark",
                description="Validate public offline benchmark contracts or inspect, verify, and collect an existing trusted-adapter run. This tool cannot execute adapters, access private ground truth, score a run, or produce a vulnerability verdict.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "validate_scenario",
                                "validate_submission",
                                "status",
                                "verify",
                                "collect",
                            ],
                        },
                        "scenario": {"type": "object"},
                        "submission": {"type": "object"},
                        "run_id": {"type": "string"},
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
            ),
            Tool(
                name="golem_job_status",
                description="Read a long-running Golem job status, result, or structured failure without repeating the operation.",
                inputSchema={
                    "type": "object",
                    "properties": {"job_id": {"type": "string"}},
                    "required": ["job_id"],
                },
            ),
            Tool(
                name="golem_job_list",
                description="List recent asynchronous jobs owned by this MCP process. Finished jobs remain available until the bounded history is full.",
                inputSchema={
                    "type": "object",
                    "properties": {"include_finished": {"type": "boolean", "default": True}},
                },
            ),
            Tool(
                name="golem_job_cancel",
                description="Cancel a queued or running job and terminate its subprocess children when applicable.",
                inputSchema={
                    "type": "object",
                    "properties": {"job_id": {"type": "string"}},
                    "required": ["job_id"],
                },
            ),
            Tool(
                name="golem_sessions",
                description="List active Golem Android sessions",
                inputSchema={"type": "object", "properties": {}},
            ),
            Tool(
                name="golem_observe",
                description="Dump interactive UI elements on the Android screen. Returns indexed list for tap/fill targets.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Session name"},
                        "all": {"type": "boolean", "description": "Include non-interactive elements", "default": False},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_tap",
                description="Tap by observed index, text, resource ID (id:name), or bounded coordinates (xy:x,y). Returns new screen state.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "target": {"description": "Element index, text, id:resource_id, or xy:x,y"},
                    },
                    "required": ["session", "target"],
                },
            ),
            Tool(
                name="golem_type",
                description="Type text into the currently focused element.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "text": {"type": "string"},
                        "clear": {"type": "boolean", "default": False},
                    },
                    "required": ["session", "text"],
                },
            ),
            Tool(
                name="golem_fill",
                description="Tap a field then type text into it.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "target": {"description": "Element index or text"},
                        "text": {"type": "string"},
                    },
                    "required": ["session", "target", "text"],
                },
            ),
            Tool(
                name="golem_press",
                description="Press a key: back, home, enter, recent, volume_up, volume_down.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "key": {"type": "string"},
                    },
                    "required": ["session", "key"],
                },
            ),
            Tool(
                name="golem_swipe",
                description="Swipe in a direction on the screen.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "default": "up"},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_screenshot",
                description="Take a screenshot of the Android screen. Returns the image.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "path": {"type": "string", "description": "Optional save path"},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_screen_state",
                description="Get current screen state: activity, package, orientation, keyboard.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_shell",
                description="Run a shell command on the Android device.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "cmd": {"type": "string"},
                    },
                    "required": ["session", "cmd"],
                },
            ),
            Tool(
                name="golem_install",
                description="Install one base APK or a complete split set after validating package roles and device ABI compatibility.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "apk": {"description": "APK path or list of paths for split APKs"},
                        "bypass_low_target_sdk_block": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicitly allow a legacy APK on a disposable authorized test device.",
                        },
                    },
                    "required": ["session", "apk"],
                },
            ),
            Tool(
                name="golem_launch",
                description="Launch an app by package name.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "package": {"type": "string"},
                    },
                    "required": ["session", "package"],
                },
            ),
            Tool(
                name="golem_app_info",
                description="Return installed APK paths, version details, and current process IDs for a package.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}, "package": {"type": "string"}},
                    "required": ["session", "package"],
                },
            ),
            Tool(
                name="golem_app_clear",
                description="Clear one app's private data to restore a clean application-level baseline. This is destructive to that app's local state.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}, "package": {"type": "string"}},
                    "required": ["session", "package"],
                },
            ),
            Tool(
                name="golem_fixture",
                description="Stage one bounded synthetic test file in Android Downloads under a policy-gated path.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "local_path": {"type": "string"},
                        "name": {"type": "string"},
                    },
                    "required": ["session", "local_path"],
                },
            ),
            Tool(
                name="golem_deeplink",
                description="Open a URI through Android's VIEW intent and return Activity Manager plus resulting-screen diagnostics.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}, "uri": {"type": "string"}},
                    "required": ["session", "uri"],
                },
            ),
            Tool(
                name="golem_logcat",
                description="Clear or dump a bounded logcat window, optionally restricted to the target app's process.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "package": {"type": "string"},
                        "lines": {"type": "integer", "minimum": 1, "maximum": 5000, "default": 500},
                        "clear": {"type": "boolean", "default": False},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_frida_load",
                description="Atomically spawn or attach and load Frida scripts. Available scripts are returned by golem_frida_scripts; built-ins include network, TLS, root/emulator, crypto, WebView, intent, preferences, file-write, screen-capture, and React Native bundle tracing.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "package": {"type": "string", "description": "App package to attach to"},
                        "scripts": {"type": "array", "items": {"type": "string"}, "description": "Script names to load"},
                        "spawn": {"type": "boolean", "default": True, "description": "Spawn paused and load hooks before app code runs"},
                    },
                    "required": ["session", "package", "scripts"],
                },
            ),
            Tool(
                name="golem_frida_messages",
                description="Get messages from loaded Frida scripts (crypto keys, intents, WebView bridges, etc).",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "script": {"type": "string", "description": "Filter by script name"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50},
                        "clear": {"type": "boolean", "default": False, "description": "Clear returned messages after reading"},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_frida_processes",
                description="List processes visible to Frida. Use this to identify app-specific service processes before attaching.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_checkpoint",
                description="Save or restore a named whole-emulator checkpoint as a reproducible experiment boundary. Supported by AVD sessions only.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {"type": "string", "enum": ["save", "load"]},
                        "name": {"type": "string"},
                    },
                    "required": ["session", "action", "name"],
                },
            ),
            Tool(
                name="golem_health",
                description="Check device health: online status, battery, memory, disk, u2 responsiveness.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_diff",
                description="Observe the screen and report what changed since the last observation.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_evidence_capture",
                description="Capture a screenshot as evidence with a description. Returns evidence ID.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "description": {"type": "string", "default": ""},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_evidence_list",
                description="List all captured evidence items for a session.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "type": {"type": "string", "description": "Filter by type: screenshot, traffic, frida, shell, observe"},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_context",
                description="Get recent action history and current screen context for a session.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "n": {"type": "integer", "default": 10, "description": "Number of recent actions"},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_create",
                description="Create a new Android session.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "device_spec": {"type": "string", "default": "avd"},
                        "headless": {"type": "boolean", "default": True},
                    },
                    "required": ["name"],
                },
            ),
            Tool(
                name="golem_close",
                description="Hibernate a session (keep device running).",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_destroy",
                description="Shut down device and remove session.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_cert_install",
                description="Install mitmproxy CA certificate on the device.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_proxy_on",
                description="Configure device to route traffic through mitmproxy.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "host": {"type": "string", "default": "10.0.2.2"},
                        "port": {"type": "integer", "default": 8082},
                    },
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_proxy_off",
                description="Remove proxy configuration from device.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_app_stop",
                description="Stop a running app.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "package": {"type": "string"},
                    },
                    "required": ["session", "package"],
                },
            ),
            Tool(
                name="golem_app_list",
                description="List installed third-party apps.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_frida_detach",
                description="Detach Frida from the current process.",
                inputSchema={
                    "type": "object",
                    "properties": {"session": {"type": "string"}},
                    "required": ["session"],
                },
            ),
            Tool(
                name="golem_frida_scripts",
                description="List available Frida scripts.",
                inputSchema={"type": "object", "properties": {}},
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict):
        try:
            if name == "golem_doctor":
                from golem.doctor import diagnose
                report = await diagnose(profile=arguments.get("profile", "full"))
                return [TextContent(type="text", text=json.dumps(report.to_dict(), indent=2))]

            if name == "golem_play_pull":
                from golem.acquire import pull_from_play
                result = await pull_from_play(
                    arguments["package"],
                    output_dir=arguments.get("output"),
                    arch=arguments.get("arch", "x86_64"),
                    locales=arguments.get("locales", []),
                    version_code=arguments.get("version_code"),
                    include_extras=arguments.get("include_extras", True),
                )
                return [TextContent(type="text", text=json.dumps(result.to_dict(), indent=2))]

            if name == "golem_static_analyze":
                from golem.static import analyze_apks
                async def analyze_operation():
                    result = await analyze_apks(
                        arguments["apks"],
                        output_dir=arguments.get("output"),
                        stage_timeouts=arguments.get("stage_timeouts"),
                        timeout_scale=arguments.get("timeout_scale"),
                    )
                    return (
                        result.to_dict()
                        if arguments.get("full", False)
                        else result.agent_summary(limit=arguments.get("limit", 25))
                    )

                if arguments.get("background", False):
                    job = jobs.start("static_analyze", analyze_operation)
                    return [TextContent(type="text", text=json.dumps(job.to_dict(), indent=2, default=str))]
                payload = await analyze_operation()
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_target_prepare":
                from golem.target import prepare_target
                async def target_operation():
                    result = await prepare_target(
                        arguments["package"],
                        workspace=arguments.get("workspace"),
                        arch=arguments.get("arch", "x86_64"),
                        locales=arguments.get("locales", []),
                        version_code=arguments.get("version_code"),
                        run_static=arguments.get("run_static", True),
                        include_extras=arguments.get("include_extras", True),
                        stage_timeouts=arguments.get("stage_timeouts"),
                        timeout_scale=arguments.get("timeout_scale"),
                    )
                    payload = (
                        result.to_dict()
                        if arguments.get("full", False)
                        else result.agent_summary(limit=arguments.get("limit", 25))
                    )
                    session_name = arguments.get("session")
                    if session_name:
                        pool = await _get_pool()
                        known = {item["name"] for item in pool.list()}
                        if session_name in known:
                            session = await pool.get(session_name, launch=True)
                        else:
                            session = await pool.create(
                                session_name,
                                device_spec=arguments.get("device_spec", "avd"),
                                headless=arguments.get("headless", True),
                            )
                        install = await session.app_install(result.acquisition.install_set)
                        state = await session.app_start(result.package_name)
                        payload["dynamic"] = {
                            "session": session_name,
                            "install": install,
                            "screen_state": state,
                        }
                    return payload

                if arguments.get("background", False):
                    job = jobs.start("target_prepare", target_operation)
                    return [TextContent(type="text", text=json.dumps(job.to_dict(), indent=2, default=str))]
                payload = await target_operation()
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_job_status":
                job = jobs.get(arguments["job_id"])
                return [TextContent(type="text", text=json.dumps(job.to_dict(), indent=2, default=str))]

            if name == "golem_job_list":
                payload = [
                    job.to_dict()
                    for job in jobs.list(include_finished=arguments.get("include_finished", True))
                ]
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_job_cancel":
                job = await jobs.cancel(arguments["job_id"])
                return [TextContent(type="text", text=json.dumps(job.to_dict(), indent=2, default=str))]

            if name == "golem_experiment":
                from golem.experiments import ExperimentStore
                store = ExperimentStore(arguments["session"])
                action = arguments["action"]
                if action == "list":
                    payload = [item.to_dict() for item in store.list(status=arguments.get("status"))]
                elif action == "start":
                    payload = store.start(
                        arguments.get("title", ""),
                        arguments.get("hypothesis", ""),
                        scope=arguments.get("scope", ""),
                    ).to_dict()
                elif action == "record":
                    payload = store.record(
                        arguments.get("id", ""),
                        arguments.get("kind", ""),
                        arguments.get("text", ""),
                        evidence_ids=arguments.get("evidence_ids", []),
                    ).to_dict()
                elif action == "finish":
                    payload = store.finish(
                        arguments.get("id", ""),
                        arguments.get("outcome", ""),
                        arguments.get("conclusion", ""),
                    ).to_dict()
                else:
                    from golem.errors import GolemError
                    raise GolemError(
                        "experiment_action_invalid",
                        f"unknown experiment action: {action}",
                    )
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_research_graph":
                from golem.evidence import EvidenceStore
                from golem.experiments import ExperimentStore
                from golem.research import ResearchGraph

                session_name = arguments["session"]
                graph = ResearchGraph(
                    session_name,
                    evidence_store=EvidenceStore(session_name),
                    experiment_store=ExperimentStore(session_name),
                )
                action = arguments["action"]
                if action == "list":
                    payload = [
                        item.to_dict()
                        for item in graph.nodes(
                            kind=arguments.get("kind"), status=arguments.get("status")
                        )
                    ]
                elif action == "summary":
                    payload = graph.summary()
                elif action == "add":
                    payload = graph.add_node(
                        arguments.get("kind", ""),
                        arguments.get("title", ""),
                        description=arguments.get("description", ""),
                        evidence_ids=arguments.get("evidence_ids", []),
                    ).to_dict()
                elif action == "link":
                    payload = graph.link(
                        arguments.get("source", ""),
                        arguments.get("relation", ""),
                        arguments.get("target", ""),
                        evidence_ids=arguments.get("evidence_ids", []),
                    ).to_dict()
                elif action == "validate":
                    payload = graph.validate_primitive(
                        arguments.get("id", ""),
                        assertions=arguments.get("assertions", {}),
                        evidence_ids=arguments.get("evidence_ids", []),
                        experiment_ids=arguments.get("experiment_ids", []),
                        title=arguments.get("title"),
                    ).to_dict()
                elif action == "finding":
                    payload = graph.create_finding(
                        arguments.get("title", ""),
                        arguments.get("primitive_ids", []),
                        impact=arguments.get("impact", ""),
                        scope=arguments.get("scope", "unknown"),
                        evidence_ids=arguments.get("evidence_ids", []),
                    ).to_dict()
                else:
                    from golem.errors import GolemError
                    raise GolemError(
                        "research_action_invalid",
                        f"unknown research graph action: {action}",
                    )
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_exploit_atlas":
                from golem.atlas import (
                    GOLEM_SUPPORTED_CAPABILITIES,
                    ExploitPattern,
                    ReproductionManifest,
                )
                from golem.atlas_seed import builtin_atlas
                from golem.errors import GolemError

                action = arguments["action"]
                atlas = builtin_atlas()
                if action == "summary":
                    payload = atlas.summary()
                elif action == "search":
                    payload = atlas.search(
                        arguments.get("query", ""),
                        surfaces=arguments.get("surfaces", []),
                        attacker_model=arguments.get("attacker_model"),
                        limit=arguments.get("limit", 8),
                    )
                elif action == "show":
                    payload = atlas.get(arguments.get("pattern_id", "")).to_dict()
                elif action == "gaps":
                    payload = atlas.gaps(
                        arguments.get("capabilities", GOLEM_SUPPORTED_CAPABILITIES),
                        pattern_ids=arguments.get("pattern_ids", []),
                    )
                elif action == "validate_pattern":
                    pattern = ExploitPattern.from_dict(arguments.get("document"))
                    payload = {
                        "validated": True,
                        "executed": False,
                        "pattern": pattern.card(),
                        "verdict": None,
                    }
                elif action == "validate_reproduction":
                    manifest = ReproductionManifest.from_dict(arguments.get("document"))
                    payload = {
                        "validated": True,
                        "executed": False,
                        "reproduction_id": manifest.id,
                        "finding_id": manifest.finding_id,
                        "sha256": manifest.digest,
                        "patterns": list(manifest.pattern_ids),
                        "artifacts": len(manifest.artifacts),
                        "verdict": None,
                    }
                else:
                    raise GolemError(
                        "atlas_action_invalid", f"unknown atlas action: {action}"
                    )
                return [
                    TextContent(
                        type="text", text=json.dumps(payload, indent=2, default=str)
                    )
                ]

            if name == "golem_static_coverage":
                from golem.coverage import CoverageLedger
                from golem.errors import GolemError

                action = arguments["action"]
                with CoverageLedger(arguments["database"]) as ledger:
                    if action == "summary":
                        payload = ledger.summary()
                    elif action == "query":
                        payload = ledger.query(
                            kind=arguments.get("kind"),
                            status=arguments.get("status"),
                            origin=arguments.get("origin"),
                            text=arguments.get("text"),
                            limit=arguments.get("limit", 25),
                            offset=arguments.get("offset", 0),
                        )
                    elif action == "gaps":
                        payload = ledger.gaps(
                            limit=arguments.get("limit", 100),
                            offset=arguments.get("offset", 0),
                        )
                    elif action == "slice":
                        payload = ledger.source_slice(
                            arguments.get("item_id", ""),
                            start_line=arguments.get("start_line", 1),
                            line_count=arguments.get("line_count", 120),
                        )
                    else:
                        raise GolemError(
                            "coverage_action_invalid",
                            f"unknown coverage action: {action}",
                        )
                return [
                    TextContent(
                        type="text", text=json.dumps(payload, indent=2, default=str)
                    )
                ]

            if name == "golem_account_lab":
                from golem.account_lab import AccountLabStore
                from golem.errors import GolemError

                store = AccountLabStore(arguments["name"])
                action = arguments["action"]
                if action == "status":
                    payload = store.status()
                elif action == "account_state":
                    payload = store.set_account_state(
                        arguments.get("alias", ""),
                        arguments.get("state", ""),
                        evidence_ids=arguments.get("evidence_ids", []),
                    )
                elif action == "request_gate":
                    payload = store.request_gate(
                        arguments.get("alias", ""),
                        arguments.get("kind", ""),
                        arguments.get("prompt", ""),
                    )
                elif action == "matrix":
                    payload = store.matrix()
                else:
                    raise GolemError(
                        "account_lab_action_invalid",
                        f"unknown account lab action: {action}",
                    )
                return [
                    TextContent(
                        type="text", text=json.dumps(payload, indent=2, default=str)
                    )
                ]

            if name == "golem_ui_map":
                from golem.errors import GolemError
                from golem.ui_map import UIMapStore

                store = UIMapStore(arguments["name"])
                action = arguments["action"]
                if action == "status":
                    payload = store.status()
                elif action == "observe":
                    session_name = arguments.get("session")
                    if not session_name:
                        raise GolemError(
                            "ui_map_session_required",
                            "session is required for a UI map observation",
                        )
                    session = await _get_session(session_name)
                    elements = await session.observe()
                    state = await session.screen_state()
                    payload = store.observe(
                        state["package"],
                        state["activity"],
                        state["orientation"],
                        elements,
                    )
                elif action == "candidates":
                    payload = store.candidates(
                        arguments.get("state_id", ""),
                        unvisited_only=arguments.get("unvisited_only", False),
                    )
                elif action == "record":
                    payload = store.record_transition(
                        arguments.get("state_id", ""),
                        arguments.get("candidate_id", ""),
                        arguments.get("outcome", ""),
                        next_state_id=arguments.get("next_state_id"),
                        evidence_id=arguments.get("evidence_id"),
                        note=arguments.get("note", ""),
                    )
                else:
                    raise GolemError(
                        "ui_map_action_invalid", f"unknown UI map action: {action}"
                    )
                return [
                    TextContent(
                        type="text", text=json.dumps(payload, indent=2, default=str)
                    )
                ]

            if name == "golem_scope_policy":
                from golem import config
                from golem.policy import PolicyGate

                gate = PolicyGate(config.PROFILES_DIR / arguments["session"])
                action = arguments["action"]
                if action == "status":
                    payload = gate.status()
                elif action == "preflight":
                    payload = gate.authorize(
                        arguments.get("operation", ""),
                        arguments.get("classification", ""),
                        device=arguments.get("device"),
                        package=arguments.get("package"),
                        actor_package=arguments.get("actor_package"),
                        component=arguments.get("component"),
                        authority=arguments.get("authority"),
                        content_uri=arguments.get("content_uri"),
                        uri=arguments.get("uri"),
                        host=arguments.get("host"),
                        http_origin=arguments.get("http_origin"),
                        http_path=arguments.get("http_path"),
                        http_method=arguments.get("http_method"),
                    ).to_dict()
                else:
                    from golem.errors import GolemError
                    raise GolemError(
                        "policy_action_invalid", f"unknown scope policy action: {action}"
                    )
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_ipc_probe":
                pool = await _get_pool()
                session = await pool.get(arguments["session"], launch=True)
                payload = await session.ipc_probe(
                    arguments["request"],
                    timeout=float(arguments.get("timeout", 15)),
                    capture_evidence=True,
                    experiment_id=arguments.get("experiment_id"),
                )
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_api_diff":
                from golem.api_diff import (
                    DifferentialPlan,
                    differential_plan_summary,
                    run_api_differential_for_session,
                )

                plan = DifferentialPlan.from_dict(arguments["plan"])
                action = arguments["action"]
                if action == "validate":
                    payload = differential_plan_summary(plan)
                elif action == "run":
                    payload = await run_api_differential_for_session(
                        plan,
                        session_name=arguments["session"],
                        experiment_id=arguments.get("experiment_id"),
                    )
                else:
                    from golem.errors import GolemError
                    raise GolemError("api_diff_action_invalid", f"unknown API differential action: {action}")
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            if name == "golem_benchmark":
                from golem import config
                from golem.benchmark.runner import AdapterRegistry, BenchmarkRunner
                from golem.benchmark.schema import BenchmarkScenario, BenchmarkSubmission
                from golem.errors import GolemError

                allowed = {"action", "scenario", "submission", "run_id"}
                unknown = sorted(set(arguments) - allowed)
                if unknown:
                    raise GolemError(
                        "benchmark_action_invalid",
                        "benchmark MCP request contains unsupported fields",
                        context={"fields": unknown},
                    )
                action = arguments["action"]
                if action == "validate_scenario":
                    scenario = BenchmarkScenario.from_dict(arguments.get("scenario"))
                    payload = {
                        "validated": True,
                        "executed": False,
                        "scenario_id": scenario.id,
                        "scenario_sha256": scenario.scenario_hash,
                        "track": scenario.track,
                        "capabilities": [item.to_dict() for item in scenario.capabilities],
                        "verdict": None,
                    }
                elif action == "validate_submission":
                    submission = BenchmarkSubmission.from_dict(arguments.get("submission"))
                    payload = {
                        "validated": True,
                        "executed": False,
                        "scenario_id": submission.scenario_id,
                        "scenario_sha256": submission.scenario_hash,
                        "claims": len(submission.claims),
                        "chains": len(submission.chains),
                        "verdict": None,
                    }
                elif action in {"status", "verify", "collect"}:
                    root = config.ARTIFACTS_DIR / "benchmarks" / "runs"
                    runner = BenchmarkRunner(root, AdapterRegistry(), create_root=False)
                    run_id = arguments.get("run_id", "")
                    if action == "status":
                        payload = runner.status(run_id)
                    elif action == "verify":
                        payload = runner.verify(run_id)
                    else:
                        payload = runner.collect(run_id, arguments.get("submission"))
                else:
                    raise GolemError(
                        "benchmark_action_invalid", f"unknown benchmark action: {action}"
                    )
                return [TextContent(type="text", text=json.dumps(payload, indent=2))]

            if name == "golem_sessions":
                pool = await _get_pool()
                sessions = pool.list()
                return [TextContent(type="text", text=json.dumps(sessions, indent=2))]

            if name == "golem_frida_scripts":
                from golem.session import Session
                scripts = Session.frida_scripts_available()
                return [TextContent(type="text", text=json.dumps(scripts))]

            if name == "golem_create":
                pool = await _get_pool()
                session = await pool.create(
                    arguments["name"],
                    device_spec=arguments.get("device_spec", "avd"),
                    headless=arguments.get("headless", True),
                )
                info = await session.device.info()
                return [TextContent(type="text", text=json.dumps({
                    "name": session.name, "serial": info.serial,
                    "model": info.model, "api": info.api_level,
                }))]

            session_name = arguments.get("session")

            if name == "golem_close":
                pool = await _get_pool()
                await pool.close(session_name)
                return [TextContent(type="text", text=f"session '{session_name}' hibernated")]

            if name == "golem_destroy":
                pool = await _get_pool()
                await pool.destroy(session_name)
                return [TextContent(type="text", text=f"session '{session_name}' destroyed")]

            session = await _get_session(session_name)

            if name == "golem_observe":
                from golem.observe import format_elements
                elements = await session.observe(interactive_only=not arguments.get("all", False))
                return [TextContent(type="text", text=format_elements(elements))]

            elif name == "golem_tap":
                target = arguments["target"]
                try:
                    target = int(target)
                except (ValueError, TypeError):
                    pass
                state = await session.tap(target)
                return [TextContent(type="text", text=json.dumps(state))]

            elif name == "golem_type":
                await session.type_text(arguments["text"], clear=arguments.get("clear", False))
                state = await session.screen_state()
                return [TextContent(type="text", text=json.dumps({"action": "typed", **state}))]

            elif name == "golem_fill":
                target = arguments["target"]
                try:
                    target = int(target)
                except (ValueError, TypeError):
                    pass
                await session.fill(target, arguments["text"])
                state = await session.screen_state()
                return [TextContent(type="text", text=json.dumps({"action": "filled", **state}))]

            elif name == "golem_press":
                await session.press(arguments["key"])
                state = await session.screen_state()
                return [TextContent(type="text", text=json.dumps({"action": f"pressed {arguments['key']}", **state}))]

            elif name == "golem_swipe":
                await session.swipe(arguments.get("direction", "up"))
                state = await session.screen_state()
                return [TextContent(type="text", text=json.dumps({"action": f"swiped {arguments.get('direction', 'up')}", **state}))]

            elif name == "golem_screenshot":
                png = await session.screenshot(arguments.get("path"))
                return [ImageContent(type="image", data=base64.b64encode(png).decode(), mimeType="image/png")]

            elif name == "golem_screen_state":
                state = await session.screen_state()
                return [TextContent(type="text", text=json.dumps(state, indent=2))]

            elif name == "golem_shell":
                out = await session.shell(arguments["cmd"])
                return [TextContent(type="text", text=out)]

            elif name == "golem_install":
                result = await session.app_install(
                    arguments["apk"],
                    bypass_low_target_sdk_block=arguments.get(
                        "bypass_low_target_sdk_block", False
                    ),
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_launch":
                state = await session.app_start(arguments["package"])
                return [TextContent(type="text", text=json.dumps(state))]

            elif name == "golem_app_info":
                result = await session.app_runtime_info(arguments["package"])
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_app_clear":
                await session.app_clear(arguments["package"])
                return [TextContent(type="text", text=json.dumps({"ok": True, "package": arguments["package"], "cleared": True}))]

            elif name == "golem_fixture":
                result = await session.fixture_push(
                    arguments["local_path"], name=arguments.get("name"),
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_deeplink":
                result = await session.open_uri(arguments["uri"])
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_logcat":
                result = await session.logcat(
                    package=arguments.get("package"),
                    lines=arguments.get("lines", 500),
                    clear=arguments.get("clear", False),
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_frida_load":
                package = arguments["package"]
                scripts = arguments["scripts"]
                result = await session.frida_instrument(
                    package,
                    *scripts,
                    spawn=arguments.get("spawn", True),
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_frida_messages":
                msgs = await session.frida_messages(
                    arguments.get("script"), clear=arguments.get("clear", False)
                )
                limit = max(1, min(arguments.get("limit", 50), 1000))
                payload = msgs[-limit:]
                return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

            elif name == "golem_frida_processes":
                processes = await session.frida_processes()
                return [TextContent(type="text", text=json.dumps(processes, indent=2))]

            elif name == "golem_checkpoint":
                result = await session.checkpoint(arguments["action"], arguments["name"])
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "golem_health":
                status = await session.health_check()
                return [TextContent(type="text", text=json.dumps(status, indent=2))]

            elif name == "golem_diff":
                diff = await session.observe_diff()
                if diff is None:
                    return [TextContent(type="text", text="no previous observation to diff against")]
                return [TextContent(type="text", text=diff.summary())]

            elif name == "golem_evidence_capture":
                eid = await session.capture_screenshot_evidence(arguments.get("description", ""))
                return [TextContent(type="text", text=f"captured: {eid}")]

            elif name == "golem_evidence_list":
                items = session.evidence.list(type_filter=arguments.get("type"))
                out = [{"id": i.id, "type": i.type, "description": i.description, "timestamp": i.timestamp} for i in items]
                return [TextContent(type="text", text=json.dumps(out, indent=2))]

            elif name == "golem_context":
                n = arguments.get("n", 10)
                actions = session.context.recent_actions(n)
                current = session.context.current
                result = {
                    "recent_actions": actions,
                    "current_activity": current.activity if current else None,
                    "current_package": current.package if current else None,
                }
                return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]

            elif name == "golem_cert_install":
                method = await session.proxy_install_cert()
                return [TextContent(type="text", text=f"cert installed ({method})")]

            elif name == "golem_proxy_on":
                host = arguments.get("host", "10.0.2.2")
                port = arguments.get("port", 8082)
                await session.proxy_configure(host=host, port=port)
                return [TextContent(type="text", text=f"proxy configured → {host}:{port}")]

            elif name == "golem_proxy_off":
                await session.proxy_clear()
                return [TextContent(type="text", text="proxy cleared")]

            elif name == "golem_app_stop":
                await session.app_stop(arguments["package"])
                return [TextContent(type="text", text=f"stopped {arguments['package']}")]

            elif name == "golem_app_list":
                apps = await session.app_list()
                return [TextContent(type="text", text=json.dumps(sorted(apps)))]

            elif name == "golem_frida_detach":
                await session.frida_detach()
                return [TextContent(type="text", text="frida detached")]

            else:
                from golem.errors import GolemError
                raise GolemError(
                    "unknown_tool",
                    f"unknown Golem MCP tool: {name}",
                    recoverable=False,
                )

        except Exception as e:  # noqa: BLE001 - MCP boundary serializes all tool failures
            from golem.errors import GolemError
            if isinstance(e, GolemError):
                payload = e.to_dict()
            else:
                payload = {
                    "ok": False,
                    "error": {
                        "code": "unexpected_error",
                        "message": str(e),
                        "recoverable": False,
                        "hints": ["Run golem_doctor and retry with the smallest reproducible operation."],
                        "context": {"exception": type(e).__name__},
                    },
                }
            return [TextContent(type="text", text=json.dumps(payload, indent=2))]

    return server


def main():
    """Run the MCP server over stdio."""
    logging.basicConfig(level=logging.INFO)  # logs go to stderr; stdout is the MCP channel

    try:
        import importlib.metadata as _md

        _mcp_ver = _md.version("mcp")
        if int(_mcp_ver.split(".", 1)[0]) >= 2:
            log.error(
                "mcp %s is not supported: this server targets the mcp 1.x low-level "
                "Server API. Pin 'mcp>=1.0,<2'.",
                _mcp_ver,
            )
    except Exception as exc:  # noqa: BLE001 - version metadata must not block startup
        log.debug("could not inspect MCP package version: %s", exc)

    try:
        server = create_mcp_server()
        asyncio.run(_run_mcp(server))
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    except Exception:
        log.exception("MCP server failed to start")
        raise


async def _run_mcp(server):
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    main()
