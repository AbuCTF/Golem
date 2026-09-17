# Changelog

## Unreleased

- Added deduplicated native-library extraction and ELF hardening analysis.
- Added unsafe native-memory imports, JNI exports, and Java native-boundary signals.
- Grouped equivalent ABI variants into parent review candidates while retaining per-binary evidence.
- Added `readelf` readiness checks and cross-distribution setup support.
- Expanded redacted secret candidates to cover generic embedded key material.
- Added an explicit CLI, daemon, and MCP opt-in for legacy low-target-SDK APK installation.
- Added hybrid WebView origin, navigation, message-channel, native-dispatch, embedded-content, and cross-database SQLite signals.
- Added parent attack-chain hypotheses with explicit validation requirements instead of promoting global correlations as findings.
- Expanded `webview_dump` runtime coverage for origin policies, message ports, and redacted SQLite operation evidence.
- Added a persistent typed research graph shared by the CLI, Python sessions, and MCP.
- Guarded primitive and finding promotion with proven experiments, existing evidence, explicit exploitability assertions, concrete impact, and confirmed scope.
- Added a backward-compatible versioned runtime-event envelope to Frida output with stable IDs, target attribution, trace correlation, monotonic timing, and explicit redaction metadata.
- Added opt-in machine-enforced scope manifests with expiry and device, package, host, URI-scheme, operation, and action-class boundaries.
- Enforced configured scope policies inside consequential Session methods across CLI, Python, daemon, and MCP callers, with durable allow/deny audit events.
- Made configured session policies immutable in place and removed policy installation from the agent-facing MCP surface.
- Extended policy boundaries to actor packages, components, authorities, host/device paths, and explicit raw-shell and raw-Frida capabilities.
- Added strict session-name validation and cross-process locking for evidence, experiment, research-graph, and policy state.
- Bounded Frida message retention, exposed dropped-event counters and instrumentation errors, and stopped inferring redaction guarantees from payload field names.
- Expanded WebView message-port coverage to dynamically discovered concrete classes and limited static hybrid correlation to first-party signals.
- Added a policy-gated cross-UID IPC probe backed by a reproducibly built, separately signed, permissionless instrumentation fixture.
- Added strict component/provider ownership checks against installed manifests, complete actor/target identity records, content-URI path boundaries, bounded hashed provider output, neutral outcome semantics, and automatic fixture cleanup.
- Exposed IPC probes through Python sessions, CLI, daemon JSON-RPC, and one bounded MCP tool.
- Added deterministic `ipc_probe_plan` candidates to static reports, preserving per-filter intent data, effective permissions, export provenance, split-manifest sources, and an explicit unvalidated status.
- Added policy-gated local API differential plans with principal, path, query, header, and JSON-pointer mutations.
- Added fail-closed state isolation for write-method comparisons, policy-bound reset/probe endpoints, cancellation-shielded cleanup, redirect refusal, bounded and secret-redacted observations, neutral verdict semantics, evidence/experiment events, and Python, CLI, daemon, and MCP surfaces.

## v0.7.1

- Added bounded asynchronous jobs for long-running static analysis and target preparation.
- Added MCP job status, listing, and cancellation tools.
- Made cancelled subprocess work terminate and drain child processes cleanly.
- Added structured package validation and recovery errors across app and runtime commands.
- Hardened device health checks and periodic monitor shutdown.
- Added split-aware Java and Smali analysis provenance and expanded release validation.

## v0.7.0

- Added Play Store acquisition, split APK validation, static analysis, runtime diagnostics,
  Frida scripts, and MCP automation workflows.
