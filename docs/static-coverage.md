# Static coverage ledger

Every static run now writes `coverage.sqlite3` and `coverage-summary.json` next
to `analysis.json`. The ledger makes the work queue queryable without loading a
large decompilation into model context.

```bash
golem coverage ./analysis/coverage.sqlite3 summary
golem coverage ./analysis/coverage.sqlite3 gaps
golem coverage ./analysis/coverage.sqlite3 query --kind source_file --origin first-party
golem coverage ./analysis/coverage.sqlite3 query --kind endpoint
golem coverage ./analysis/coverage.sqlite3 slice ITEM_ID --start-line 1 --lines 120
```

The inventory includes every regular APK archive entry, every Java, Kotlin,
Smali, JavaScript, and HTML file produced by the configured decompilers, parsed
components, discovered endpoints, and analyzed native libraries. Source files
are hashed up to 64 MiB. Endpoint queries and credentials are removed from the
coverage copy.

Statuses are literal:

- `inventoried` means the archive entry was enumerated.
- `decoded` means a decompiler produced an artifact.
- `pattern_scanned` means the complete file was included in Golem's static pattern pass.
- `parsed`, `analyzed`, and `discovered` identify the corresponding narrow tool action.

None means that a researcher or model understood every branch. The summary
therefore always reports `semantic_review_complete: false` and `verdict: null`.
Stage failures and bounded-file exceptions remain in `gaps` until resolved.

`golem_static_coverage` exposes the same summary, query, gap, and bounded source
slice operations over MCP. A source slice can only reference a file registered
in the ledger, stays inside the analysis directory, rejects symlink traversal,
and returns at most 200 lines or 64 KiB.

For large targets, an agent should alternate between first-party files,
security-sensitive pattern hits, components, endpoints, and gap queries. It
should record semantic hypotheses and experiments separately in the research
graph rather than changing ledger statuses.
