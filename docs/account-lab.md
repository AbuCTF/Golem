# Multi-account lab

Create a lab manifest before automated signup or login work:

```json
{
  "version": 1,
  "name": "target-two-account",
  "package": "com.example.target",
  "accounts": [
    {
      "alias": "alice",
      "session": "target-alice",
      "role": "resource owner",
      "credential_env_keys": ["TARGET_ALICE_EMAIL", "TARGET_ALICE_PASSWORD"]
    },
    {
      "alias": "bob",
      "session": "target-bob",
      "role": "separate standard user",
      "credential_env_keys": ["TARGET_BOB_EMAIL", "TARGET_BOB_PASSWORD"]
    }
  ]
}
```

```bash
golem account-lab create lab.json
golem account-lab status target-two-account
```

The file stores environment-variable names, never credential values. Each
account uses a separate Golem session and device state. An agent can drive the
normal UI and move an account through `pending`, `automation`, `blocked`,
`ready`, or `failed`. `ready` requires at least one evidence ID.

When signup or login reaches CAPTCHA, OTP, email verification, phone
verification, device approval, consent, or payment, the agent requests an
operator gate through `golem_account_lab`. The account becomes blocked. Only
the human-facing CLI can resolve it:

```bash
golem account-lab gate-resolve target-two-account GATE_ID \
  --note "OTP completed in the alice emulator"
```

The note must not contain the OTP, password, session cookie, or other secret.
After the operator finishes, the account returns to `automation`; it is not
automatically marked ready.

Record login or signup evidence and mark both accounts ready:

```bash
golem account-lab account-state target-two-account alice ready --evidence EV_ALICE
golem account-lab account-state target-two-account bob ready --evidence EV_BOB
golem account-lab matrix target-two-account
```

The matrix returns every ordered actor/owner pair as `unassessed`. It does not
claim IDOR, authorization failure, or impact. Each row still needs an isolated
experiment: create a resource as the owner, reset the actor baseline, mutate
only the identity or object reference, verify authoritative state, and run the
same-account control.
