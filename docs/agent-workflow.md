# Agent workflow

Golem is designed to keep an agent focused on the target rather than repairing
its Android environment. Its machine-facing commands return JSON, absolute
artifact paths, stable error codes, and recovery hints.

Before consequential autonomous work, apply a short-lived machine-readable
[scope policy](scope-policy.md). A configured policy is enforced inside Session
methods, so CLI, Python, daemon, and MCP callers receive the same decision and
durable audit record.

## Prepare a target

```bash
golem doctor --profile acquire --json
golem target com.example.app --workspace ./targets/com.example.app --json
```

The target workspace is versioned by Play version code:

```text
targets/com.example.app/
├── apk/<version>/
│   ├── acquisition.json
│   ├── base APK
│   └── config and feature splits
├── static/<version>/
│   ├── inputs.json
│   ├── apktool/
│   ├── apktool-splits/
│   ├── jadx/
│   ├── analysis.json
│   └── review.md
└── target.json
```

`acquisition.json` records package/version metadata, split identities, native
ABIs, sizes, and SHA-256 digests. `analysis.json` contains the manifest plus
JADX Java and apktool Smali surfaces. Packaged ELF libraries are extracted once
per ABI and digest under `static/<version>/native/`. Their report entries include
stack executability, RELRO, canary and fortified-import evidence, unsafe memory
imports, and exported JNI symbols. `review.md` is a short queue of source
locations and native boundaries that need human or agent validation. Pattern
matches and missing mitigations are never vulnerability findings by themselves.

`chain_hypotheses` correlates related entry, bridge, and sink signals into a
parent review queue. Correlation may span unrelated call paths, so each item is
explicitly unvalidated until the listed runtime requirements are demonstrated.
Use `webview_dump` to observe document origins, origin rules, WebMessage ports,
navigation decisions, JavaScript injection, and redacted SQLite operations.

## Select the correct ABI

Golem's default AVD is x86_64, so Play acquisition defaults to x86_64. For an
arm64 physical device, request arm64 explicitly. Installation stops before ADB
when an APK set contains native libraries but has no ABI in common with the
device.

Modern Android versions may reject deliberately old lab APKs. For an authorized
disposable test device, opt in explicitly with `golem install SESSION APK
--bypass-low-target-sdk-block`. Golem never enables this compatibility bypass by
default, and the MCP tool exposes the same explicit boolean.

## Establish a reproducible experiment

```bash
id=$(golem experiment target-session start \
  "exported downloader" \
  "an untrusted app can write a marker inside the target UID" \
  --scope "disposable local emulator")

golem experiment target-session record "$id" precondition \
  "the marker does not exist"
golem experiment target-session record "$id" action \
  "invoked the exported service with a loopback URL"
golem experiment target-session record "$id" observation \
  "the marker exists and is owned by the target UID" \
  --evidence shell_0001
golem experiment target-session finish "$id" proven \
  "the private-path write was reproduced"
```

Use `rejected` when a candidate is safe or unreachable, `inconclusive` when the
available evidence cannot distinguish outcomes, and `blocked` when an external
condition prevents the experiment. This preserves negative results and stops
future agents from repeating the same work.

## Promote evidence, not scanner output

The persistent research graph gives humans, MCP clients, and Python harnesses
one vocabulary for artifacts, entry points, observations, hypotheses,
experiments, primitives, impacts, findings, and remediations. Add a static or
runtime lead as a hypothesis:

```bash
hypothesis=$(golem research target-session add hypothesis \
  "untrusted WebView content may reach native storage" \
  --description "static correlation; runtime reachability is not established")
```

After a Golem experiment has a `proven` outcome and its evidence IDs exist,
promote the hypothesis to a primitive by explicitly asserting all four gates:

```bash
primitive=$(golem research target-session validate "$hypothesis" \
  --experiment "$experiment" \
  --evidence frida_0001 \
  --reachable --attacker-controlled --boundary-crossing --reproducible)
```

A finding requires a concrete impact, impact evidence, validated parent
primitives, and `--scope in_scope`. `unknown` and `out_of_scope` are rejected:

```bash
golem research target-session finding \
  "untrusted content changes authenticated account state" "$primitive" \
  --impact "a remote attacker changes a harmless test preference" \
  --scope in_scope --evidence traffic_0002
```

This gate does not decide severity or replace program review. It prevents an
agent or human from silently turning correlation, a dangerous API, or an
out-of-scope postcondition into a validated finding. Use `golem research
target-session summary --json` for a bounded handoff between workers.

## Dynamic sequence

1. Install the complete split set and verify it with `pm path`.
2. Capture a clean screen/state baseline.
3. Exercise unpermissioned exported components using harmless, type-correct inputs.
4. Map each first-party request to its UI action and Java call stack.
5. Spawn under Frida for early initialization hooks; attach for stable interactive flows.
6. Test one variable at a time and record the before-state and after-state.
7. Reset app or emulator state before testing reproducibility.
8. Promote a candidate only when attacker control, reachability, boundary crossing, and impact are all demonstrated.

For native candidates, start from `native_analysis` in `analysis.json`. Follow
the exported JNI method back to its Java declaration and callers, disassemble
each flagged import call site, and prove that an attacker controls the relevant
buffer or length. A dangerous import or missing mitigation alone is not a
reportable issue.

The session bootstrap disables animation only. It deliberately keeps Google
Play Services, the Play Store, attestation, billing, push, and vendor services
enabled so the test environment does not silently change the app's behavior.

Useful runtime boundaries:

```bash
golem checkpoint target-session save clean-install
golem logcat target-session --package com.example.app --clear
golem instrument target-session com.example.app network_monitor intent_intercept
golem deeplink target-session 'example://open/item'
golem frida-messages target-session --limit 100 --json
golem logcat target-session --package com.example.app --lines 500 --json
golem checkpoint target-session load clean-install
```

`network_monitor` observes connection destinations and policy decisions. It
redacts URL queries and does not bypass TLS or alter application traffic.

Every Frida message keeps its original `script` and `payload` fields and also
contains a versioned `event` envelope. The envelope assigns a stable event ID,
wall and monotonic timestamps, source/channel/kind, session, device, target
package and PID, trace correlation ID, optional thread/UID/component fields,
and the collector's redaction classification. Unavailable attribution remains
`null`; Golem does not infer it from nearby events.

Frida message buffers are bounded. `golem instrument` reports retained and
dropped counts, and asynchronous script errors appear as degraded runtime
events instead of disappearing into debug logs. Preserve important runtime
events as evidence during long sessions rather than treating the in-memory
buffer as durable storage.

## MCP contract

Start the stdio server with `golem mcp`. The high-level tools are:

- `golem_doctor`
- `golem_play_pull`
- `golem_static_analyze`
- `golem_target_prepare`
- `golem_experiment`
- `golem_research_graph`
- `golem_exploit_atlas`
- `golem_static_coverage`
- `golem_ui_map`
- `golem_account_lab`
- `golem_scope_policy`
- `golem_ipc_probe`
- `golem_api_diff`
- `golem_benchmark`

Static and target tools return bounded summaries by default, including counts,
top candidates, and absolute paths to the complete JSON artifacts. Set `full`
only when the caller can ingest the complete report. Dynamic tools expose
sessions, split-aware installation, app/runtime state, deep links, bounded
logcat, emulator checkpoints, UI state, Frida processes/scripts, proxy
configuration, and evidence. Failures return:

```json
{
  "ok": false,
  "error": {
    "code": "abi_mismatch",
    "message": "the downloaded APK set has no native ABI supported by this device",
    "recoverable": true,
    "hints": ["Download a matching Play split."],
    "context": {}
  }
}
```

Agents should follow the hints and retry the failed operation. They should not
modify Golem during a target engagement unless the failure is itself a
reproducible Golem defect.

Long static and target operations may be started with `background: true`.
Poll the returned job ID with `golem_job_status`, use `golem_job_list` to find
recent work, and cancel with `golem_job_cancel` when the hypothesis changes.
Cancellation propagates to the analyzer subprocess, so it does not leave a
JADX or apktool process running after the job is stopped.

Use `golem_api_diff` for one-variable-at-a-time authorization comparisons
against a local fixture. Validate the plan first. A run requires a
human-installed policy that permits `api.diff.run` and `api.diff.request`, the
exact loopback origin/path/method, and every referenced secret
environment-variable name. The
tool does not follow redirects or infer a vulnerability from a difference. See
[Local API differential testing](api-differential.md).

Use `golem_benchmark` to validate public scenario/submission contracts and to
inspect, verify, or collect a previously prepared trusted offline benchmark
run. The MCP surface cannot execute adapters, accept ground truth, score a run,
or produce a vulnerability verdict. Private evaluation is an explicit offline
CLI step. See [Offline Android security benchmarks](benchmark.md).

Use `golem_exploit_atlas` for bounded pattern retrieval before forming a
hypothesis and for capability-gap analysis before starting an experiment. A
pattern match is context, not evidence, and the tool always returns a neutral
verdict. Once a real finding has proven and control experiments, validate its
hash-bound data-only reproduction manifest with `validate_reproduction`. See
[Android exploit atlas and reproduction contract](exploit-atlas.md).

Use `golem_static_coverage` to page through the complete static work queue and
retrieve registered source slices without placing the whole decompilation in
context. Check `gaps` before claiming coverage. `pattern_scanned` only records a
tool pass; it does not mean the file received semantic review. See
[Static coverage ledger](static-coverage.md).

Use `golem_ui_map` to persist privacy-reduced UI states, retrieve unvisited
candidate actions, identify operator-gated controls, and record transition
outcomes after normal policy-gated UI actions. It never executes a candidate or
claims complete application coverage. See [UI state map](ui-map.md).

Use `golem_account_lab` to coordinate signup and login across separate account
sessions. Agents may request an operator gate but cannot resolve one over MCP or
store credential values. Both accounts need evidence-backed readiness before a
neutral actor/owner matrix is generated. See [Multi-account lab](account-lab.md).
