# UI state map

The UI map records which application states were observed, which actions were
available, and what happened when an action was attempted. It does not claim
that a screen or application has been fully reviewed.

Create a map for one package:

```bash
golem ui-map create venice com.ai.venice
```

Observe the current screen in an active session:

```bash
golem ui-map observe venice venice-main
```

The result contains a state ID and candidates for the visible controls. Labels
are normalized before storage. Email addresses, URLs, wallet addresses, long
tokens, changing numbers, and editable field contents are not retained as raw
UI text.

Inspect progress and retrieve work that has not been attempted:

```bash
golem ui-map status venice
golem ui-map candidates venice STATE_ID --unvisited
```

Record the result after using the normal policy-gated UI commands:

```bash
golem ui-map record venice STATE_ID CANDIDATE_ID reached \
  --next-state NEXT_STATE_ID --evidence EVIDENCE_ID
```

Candidates are classified as `read`, `local_write`, `remote_write`,
`destructive`, or `high_risk`. CAPTCHA, OTP, verification, device approval,
consent, and payment controls carry an operator gate. The map suggests and
records work; it does not execute a candidate.

The MCP tool is `golem_ui_map`. Map creation remains a human CLI operation.
Agents may observe, query candidates, record outcomes, and inspect status.

