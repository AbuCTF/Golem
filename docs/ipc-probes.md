# Cross-UID IPC probes

Golem can run a bounded Android IPC request from `dev.golem.probe`, a dedicated
app with a different UID and signing certificate from the target. The fixture
requests no Android permissions. Its controller Activity is not exported; ADB
starts a declared instrumentation runner, so another app cannot reuse the
fixture as an unaudited IPC proxy.

The fixture is built from embedded source with pinned Android platform 35 and
build-tools 35.0.0. A public fixture-only signing key makes clean builds
byte-identical across workspaces. Golem verifies the APK hash, complete signer
set, installed UID, Android user, requested permissions, non-exported
controller, and instrumentation declaration before every probe. It then
uninstalls the fixture in a `finally` cleanup path.

Run `golem doctor --profile ipc` first. A probe requires an active session and
a human-installed scope policy. Example provider policy fragment:

```json
{
  "packages": ["com.example.target"],
  "actor_packages": ["dev.golem.probe"],
  "components": [],
  "authorities": ["com.example.target.items"],
  "content_uri_patterns": ["content://com.example.target.items/public/*"],
  "allowed_actions": [
    "device.read",
    "ipc.fixture.install",
    "ipc.fixture.uninstall",
    "ipc.provider.query"
  ],
  "allowed_classes": ["read", "local_write"]
}
```

The request file uses schema version 1:

```json
{
  "schema_version": 1,
  "operation": "provider_query",
  "target_package": "com.example.target",
  "uri": "content://com.example.target.items/public/7",
  "projection": ["id", "owner"],
  "selection": null,
  "selection_args": [],
  "sort_order": null,
  "user_id": 0
}
```

Run it with:

```bash
golem ipc target-session probe --spec ./provider-query.json --experiment exp_123 --json
```

Supported operations are `activity`, `service`, `broadcast`,
`provider_query`, and `provider_open_file`. Component operations require an
explicit component. Provider operations require an exact content URI. Intent
flags, nested extras, provider mutation, arbitrary Binder transactions, and
oversized values are rejected by the schema.

Provider values and file content are never returned raw. The fixture records
types, lengths, bounded counts, and SHA-256 digests. URI paths, selection
arguments, extras, and error strings are hashed in persisted evidence.

Outcome labels are intentionally conservative:

- `target_call_completed` means a synchronous Provider call returned.
- `framework_accepted` means Android accepted an Activity, Service, or Receiver
  request; it does not prove target delivery.
- `permission_denied`, `not_found`, `background_restricted`, and
  `target_error` describe bounded negative observations.

Every result keeps `target_effect_observed` and `verdict` unset. A security
claim still requires a target-side identity oracle or an authoritative
before/after postcondition recorded as a separate experiment. Static exposure,
framework acceptance, and temporal proximity are not promoted automatically.
When `--experiment` is supplied, Golem appends action and observation events
with the captured evidence but deliberately leaves the experiment open.

## Static probe plans

Static analysis adds `ipc_probe_plan` to `analysis.json` and a bounded sample to
the agent summary. Candidates are deterministic and carry the exact runtime
request schema, manifest provenance, effective permission, export basis, and
the original intent-filter index. Actions, categories, and data URIs from
different filters are never combined.

The planner generates only explicit component baselines, bounded action or
concrete deep-link variants, and read-only provider queries. It does not infer
extras, issue provider writes, execute a candidate, or create a finding. Every
candidate remains `unvalidated` until a policy-gated cross-UID experiment and
an authoritative impact check are recorded.
