# Scope policy

Golem can bind a session to a machine-enforced authorization manifest. Existing
sessions remain in a clearly reported `legacy_unrestricted` mode until a policy
is applied, so enable a policy before autonomous work on an authorized target.

Example `scope.json`:

```json
{
  "version": 1,
  "name": "local Android research fixture",
  "mode": "enforce",
  "expires_at": 1893456000,
  "devices": ["emulator-*"],
  "packages": ["com.example.target", "com.example.attacker"],
  "hosts": ["127.0.0.1", "10.0.2.2"],
  "uri_schemes": ["https", "example"],
  "allowed_actions": [
    "app.*",
    "checkpoint.*",
    "device.read",
    "instrument.*",
    "proxy.*",
    "ui.*",
    "uri.open"
  ],
  "allowed_classes": ["read", "local_write", "destructive", "high_risk"]
}
```

Apply and inspect it without booting the session:

```bash
golem scope target-session apply ./scope.json --json
golem scope target-session status --json
```

Patterns use case-sensitive shell-style matching. Every supplied boundary must
match: operation, action class, device serial, package, host, and URI scheme.
An expired policy fails closed. Once configured, every allowed or denied
consequential action is appended to `policy-audit.jsonl` in the session profile.
Denied actions return the stable `policy_denied` error before the target action
runs.

The current gate covers installation, app lifecycle and clearing, URI launch,
UI mutation, arbitrary device shell, checkpoints, Frida instrumentation, CA
installation, and proxy changes. Internal read-only device queries are labeled
`device.read`; arbitrary shell commands are conservatively `high_risk`.

`allowed_classes` is an authorization ceiling, not a request to perform every
operation in that class. Keep the manifest as narrow as the engagement permits.
Do not add wildcard hosts, packages, or devices merely to silence a denial.
