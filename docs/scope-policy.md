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
  "packages": ["com.example.target"],
  "actor_packages": ["dev.golem.probe"],
  "components": ["com.example.target/*"],
  "authorities": ["com.example.target.provider"],
  "content_uri_patterns": ["content://com.example.target.provider/public/*"],
  "hosts": ["127.0.0.1", "10.0.2.2"],
  "uri_schemes": ["https", "example"],
  "local_paths": ["/absolute/path/to/engagement/**"],
  "device_paths": ["/data/local/tmp/golem/**"],
  "allow_raw_shell": false,
  "allow_raw_frida": false,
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
match: operation, action class, device serial, target or actor package,
component, provider authority, host, URI scheme, and any local or device path.
An expired policy fails closed. Once configured, every allowed or denied
consequential action is appended to `policy-audit.jsonl` in the session profile.
Denied actions return the stable `policy_denied` error before the target action
runs.

A configured policy cannot be replaced in place. An identical apply is
idempotent; a different scope requires a new session. The MCP server can inspect
and preflight a policy but deliberately cannot install one, so a human operator
establishes the authorization boundary before an agent starts work.

The current gate covers installation, app lifecycle and clearing, URI launch,
UI mutation, arbitrary device shell, checkpoints, Frida instrumentation, CA
installation, and proxy changes. Internal read-only device queries are labeled
`device.read`. Arbitrary shell and raw Frida snippets additionally require the
explicit `allow_raw_shell` or `allow_raw_frida` capability; merely allowing a
matching action pattern is insufficient. Push and pull operations require both
their exact host and device paths to match.

`allowed_classes` is an authorization ceiling, not a request to perform every
operation in that class. Keep the manifest as narrow as the engagement permits.
Do not add wildcard hosts, packages, or devices merely to silence a denial.

IPC probes additionally match the complete normalized content URI against
`content_uri_patterns`; allowing an authority alone never authorizes every path
under that provider. A typical provider policy also needs `device.read`,
`ipc.fixture.install`, `ipc.fixture.uninstall`, and the exact `ipc.provider.*`
operation. See [Cross-UID IPC probes](ipc-probes.md).
