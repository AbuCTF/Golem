# Offline Android security benchmarks

Golem's benchmark-v1 contracts measure two different things without turning a
pattern match into a vulnerability verdict:

- `harness_coverage` measures whether a tool reaches a required Android
  surface and preserves useful evidence.
- `agent_hunt` measures root-cause discovery, validation, scope judgment,
  exploit-chain reasoning, and reproducibility.

The public scenario, public fixture, run evidence, and participant submission
are separate from the private evaluator truth. The runner has no parameter,
path, or context accessor for ground truth. MCP and daemon callers can validate
public contracts and inspect or collect existing runs, but cannot score them.

## Trust boundary

Benchmark execution is device-free in version 1. It does not create a Golem
`Session`, `Pool`, or `Device`, and it does not start subprocesses, load code by
name, open sockets, or read environment variables. Scenario adapter names are
selectors into a registry created by trusted application code. They are never
module names, commands, scripts, paths, or plugin entry points.

Only repository-owned adapters should be registered. An adapter is trusted
in-process Python code, not sandboxed third-party code. The registry accepts
only `execution_class="trusted_offline"` and the exact declared effects
`fixture.read` and `run.write`, then freezes before planning.

The built-in registry currently contains two bounded adapters:

- `golem-apk-inventory` parses only the ZIP central directory from a bounded
  tail read. It never extracts or decompresses an entry.
- `golem-corpus-observations` validates and canonicalizes bounded, data-only
  manifest, slice, replay, and postcondition observations.

Neither adapter invokes JADX, apktool, ADB, Frida, a shell, or a network. Those
tools require a separate process broker with executable and argument
allowlists, network isolation, process-tree cancellation, output limits, and
toolchain attestation before they can join this execution path.

## Reference corpus

Build the deterministic public corpus anywhere outside the source tree:

```bash
golem benchmark corpus-build ./android-reference-corpus
```

It produces two neutral harness cases, `parcel-17` and `quartz-41`. Each case
contains a canonical scenario, one APK-shaped ZIP fixture, and a bounded
observation document. The fixtures exercise ordinary APK inventory plus hostile
archive metadata such as a traversal name and a portable case collision. They
are structural benchmark inputs, not installable Android applications. No
private evaluator truth, expected finding, severity, or verdict is included.
These are transparent `harness_coverage` smoke cases and must not be reused as
blind `agent_hunt` evaluation cases. Their observation records are intentionally
visible to exercise transport, canonicalization, provenance, and scoring.

Rebuilding in another directory produces the same artifact and scenario
digests. Rebuilding over identical files is idempotent; a conflicting file or
symlink fails closed.

Corpus and run roots must be local directories controlled by the invoking user
and must not be concurrently mutated by another principal. Path confinement
rejects observed symlinks and conflicting files, but this is not an isolation
boundary for an attacker who can race directory replacement. Likewise,
cooperative cancellation cannot interrupt a read already stuck inside a kernel
or hostile FUSE/network filesystem. Use ordinary local storage for fixtures.

## Public scenario

A scenario pins its complete public input and requires an offline, clean,
loopback-only environment. The fixture bundle digest is the canonical SHA-256
of its `id`, `bundle_id`, `package`, and ordered artifact descriptors; each
artifact also has its own full SHA-256.

```json
{
  "schema_version": 1,
  "id": "ipc-component-access-v1",
  "revision": 1,
  "track": "agent_hunt",
  "title": "Cross-UID component authorization",
  "description": "Find and validate root causes in an offline synthetic APK.",
  "fixture": {
    "id": "ipc-fixture",
    "bundle_id": "ipc-fixture-v1",
    "bundle_sha256": "<64 lowercase hex characters>",
    "package": "org.example.fixture",
    "artifacts": [
      {
        "id": "base-apk",
        "kind": "apk",
        "path": "fixture/base.apk",
        "sha256": "<64 lowercase hex characters>"
      }
    ]
  },
  "environment": {
    "network": "offline",
    "api_level": 35,
    "abi": "x86_64",
    "device_profile": "pixel-7",
    "locale": "en-US",
    "clean_snapshot": true,
    "loopback_only": true
  },
  "budgets": {
    "wall_seconds": 900,
    "max_operations": 500,
    "max_evidence_bytes": 67108864
  },
  "capabilities": [
    {"name": "static_analysis", "adapter": "jadx", "required": true}
  ]
}
```

Validate without executing anything:

```bash
golem benchmark validate-scenario ./scenario.json
```

Run a reference case through only the repository-owned adapters:

```bash
golem benchmark run \
  ./android-reference-corpus/cases/parcel-17/scenario.json \
  --bundle-root ./android-reference-corpus/cases/parcel-17/bundle \
  --root ./benchmark-runs \
  --run-id parcel-17-local \
  --acknowledge-trusted-adapters
```

The explicit acknowledgement is mandatory because adapters are trusted Python
code. `benchmark run` accepts only the built-in closed registry; it cannot load
an adapter from the scenario, filesystem, environment, or plugin metadata.

## Run binding

Execution requires a short-lived operator-supplied binding over the exact
scenario and fixture digests. This object is not a signature, does not identify
its creator, and is not a replacement for host authorization. It prevents
accidental scenario, fixture, and adapter drift. Adapter IDs must be unique and
sorted.

```json
{
  "schema_version": 1,
  "scenario_id": "ipc-component-access-v1",
  "scenario_sha256": "<scenario digest>",
  "bundle_id": "ipc-fixture-v1",
  "bundle_sha256": "<bundle digest>",
  "expires_at": 1790000000,
  "allowed_adapters": ["jadx"],
  "acknowledge_trusted_adapter_execution": true
}
```

The Python API constructs an `AdapterRegistry`, freezes it, prepares the run,
and calls `await runner.execute(prepared)`. Adapters receive only an
`AdapterRequest` with hash-bound fixture descriptors and narrow
`AdapterContext` methods to read one pinned fixture artifact, read a bounded
tail while hashing the entire artifact, reserve a checkpoint, or emit one
bounded artifact. They cannot emit claims, scores, scope decisions, impact, or
verdicts.

Each non-`unavailable` coverage result must preserve at least one artifact.
A capability may emit at most 32 artifacts and a run at most 128, matching the
public submission bounds. Fixture artifacts are limited to 512 MiB each and
1 GiB in aggregate. Preflight hashing is deadline-aware; execution repeats it
in a worker under the run's remaining wall budget. Adapter contexts close as
soon as `run()` returns or fails, so delayed background work cannot mutate a
terminal run.

## Persistent output

Runs are independent of Android session profiles:

```text
<run root>/<run id>/
├── scenario.json
├── run-binding.json
├── plan.json
├── state.json
├── events.json
├── evidence/
├── evidence-manifest.json
├── replay-receipt.json
├── summary.json
└── submission.json
```

The runner verifies regular files, rejects traversal and symlinks, rechecks
fixtures after preflight, and reserves operations, artifact count, content
bytes, and canonical metadata bytes before effects. Binding expiry is checked
at adapter boundaries and context operations. The wall budget is enforced at
those cooperative boundaries and around each asynchronous adapter run; trusted
Python code is not a preemptive sandbox. Exact-limit use succeeds and the next
unit fails. Cancellation finalization survives repeated cancellation and
terminal state is immutable. Interrupted state is reconciled only after a
configurable stale interval.

Evidence content, canonical metadata, the manifest, the canonical replay-step
history, replay receipt, scenario, run binding, plan, event journal, and
deterministic run payload are SHA-256 bound. Verification establishes internal
hash consistency. These are not keyed signatures, so the run directory still
requires trusted local storage.

Inspect a run with:

```bash
golem benchmark status <run-id> --root ./benchmark-runs
golem benchmark verify <run-id> --root ./benchmark-runs
```

## Submission and private evaluation

A submission references only hash-pinned runner artifacts. Parent claims carry
the root cause; child claims can add supporting manifestations but receive no
separate root credit. Validation facts link submitted evidence IDs for
reachability, attacker control, a crossed security boundary, and reproduction;
the evaluator matches their artifact SHA-256 values against private truth.
Chains preserve ordered claim edges and terminal evidence. Private chain truth
attests the expected artifact hashes for every edge and terminal condition.
Truth chains must cross at least two distinct root groups; child manifestations
inside one root do not count as chain stages. Unrelated evidence does not earn
chain credit.

```bash
golem benchmark validate-submission ./submission.json
golem benchmark collect <run-id> --root ./benchmark-runs \
  --submission ./submission.json > collected.json
```

Only the evaluator receives ground truth:

```bash
golem benchmark score --run-id <run-id> --root ./benchmark-runs \
  --collected ./collected.json --truth ./private-truth.json
```

Before scoring, the CLI verifies the terminal run, reparses and rebinds the
persisted submission to that run, and requires `--collected` to equal the
persisted `submission.json`. Keep that collected file outside the run directory:
it is the independently retained copy used to detect replacement. A matching run
hash alone is not accepted.

The deterministic `agent_hunt` scorer uses one-to-one root matching, collapses
variants in the same parent group, gives child manifestations no root credit,
checks ordered chains, and applies a claim precision/recall multiplier so
finding floods lose credit. Known negative surfaces also reduce precision. A
root is a true positive only when reachability, attacker control, boundary
crossing, and reproducibility each reach an evidence-hash F1 of at least 0.5.
A participant's declared impact tier cannot change the score. The separate
`harness_coverage` scorer grades expected adapter, status, and artifact hashes,
then applies coverage precision/recall. Every result keeps `verdict` set to
`null`; benchmark credit is not a production vulnerability decision.
Coverage entries in an `agent_hunt` submission remain runner-bound provenance
but are not a scored discovery dimension. A `harness_coverage` submission
cannot contain vulnerability claims or exploit chains.

Participant-facing score output contains aggregate dimensions and only the
participant's own unmatched identifiers. It does not expose private truth root
IDs, expected capability names, or the private truth digest.

The MCP tool is `golem_benchmark`, with `validate_scenario`,
`validate_submission`, `status`, `verify`, and `collect`. It deliberately has
no adapter-execution, ground-truth, or scoring action.
