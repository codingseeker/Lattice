# Snapshot comparison (M10)

`lattice compare BEFORE AFTER --source ID --target ID [--target ID ...]` compares two already supplied schema 1.0 JSON files. It is offline and does not collect or synchronize directory data. The JSON output has `comparison_schema_version: "1.0"`; it does not alter analysis report schema 1.4.

## CLI output contract

Either `BEFORE` or `AFTER` may be `-` to read that snapshot from standard input; use `-` for at most one input because the stream is consumed once. On success without `--output`, `compare` writes exactly one JSON document to standard output. Input warnings and errors go to standard error, so they cannot corrupt that document. Malformed or invalid input exits with status `2`, writes diagnostics to standard error, and writes no partial JSON to standard output. Successful runs exit with status `0` even when warnings are reported.

With `--output PATH`, the JSON document is written to `PATH` using the atomic, non-overwriting write path described in [reporting.md](reporting.md), and standard output receives only a short confirmation line (or a JSON confirmation document under global `--json`). Warnings and errors still go to standard error. `--force` is required to replace an existing output file and is rejected with status `2` when used without `--output`. Serialization, output-size, and output-write failures exit with status `2` and report the error on standard error.

When both inputs are distinct registered workspace datasets or snapshots, `--investigation INV-... [--by ANALYST]` records an immutable `comparison` run (`runs/RUN-*.json`), attaches both snapshots to `INV-...`, and links a bounded comparison provenance reference to the investigation record. Unregistered file inputs and self-comparisons fail closed with exit status `2`.

## Compatibility and identity

The schema versions must match. Optional metadata `lattice_snapshot_source` and `lattice_snapshot_scope` must match exactly when present on both snapshots; a mismatch rejects comparison. Both values must be present on both sides before Lattice treats object and relationship IDs as stable identities or runs path/finding comparison. Without them, Lattice still reports ID-based record differences as `possibly_added`, `possibly_removed`, or `possibly_changed`, marks compatibility `qualified`, and skips path/finding impact. There is no fuzzy identity or rename inference.

`lattice_snapshot_id` is reported but does not participate in identity matching. `lattice_snapshot_time`, when supplied, must be timezone-aware ISO 8601; if both times exist, `after` must not precede `before`. Missing times are reported as unknown. `lattice_snapshot_complete` is a producer assertion for the declared scope. A record absent on one side is `added` only when the before snapshot is declared complete, and `removed` only when the after snapshot is declared complete. Missing or false completeness results in `possibly_added` or `possibly_removed`, respectively. Lattice cannot verify these assertions. Parsing and existing strict validation still reject malformed data, unsupported schema versions, duplicate IDs, and dangling references.

SharpHound imports set `lattice_snapshot_complete=false`, a single time only when all categories agree, and no source/scope identity. Imported snapshots therefore compare only as `qualified` unless the operator supplies verified identity metadata; the output repeats this limitation instead of implying verification.

Changes include before and after records. Object properties are compared by exact normalized JSON value; relationship comparison includes directed endpoints, type, and provenance. Schema 1.0 accepts the documented relationship allowlist (`member_of`, `primary_group`, `contains`, `gpo_link`, `domain_trust`, selected ACL rights, replication rights, computer/session relationships, and delegation observations); unknown types remain input errors rather than comparison events. A relationship ID that changes is represented as an add plus a removal when completeness and identity support those conclusions. Each snapshot also carries a canonical SHA-256 content `fingerprint` and `compatibility.content_identical`, so identical labels with different content are visible instead of being treated as the same snapshot.

## Analysis impact

Use `--mode`, `--max-path-length`, `--max-paths`, and `--max-expansions` to configure the same bounded Lattice analysis for both snapshots. Path impact runs only when source/scope identity is verified and all selected IDs exist in each input. Path signatures preserve ordered object IDs and relationship IDs. The report separates returned-path additions/removals from known omitted candidates. It records each search's completeness, truncation, and stop reason. A complete graph search over incomplete supplied inventories is labeled as complete only over those supplied records, not as a complete directory comparison.

Findings are built from each snapshot with existing report schema 1.4 behavior and compared by stable finding group ID. The report distinguishes added, removed, and changed findings and marks when either analysis was incomplete. These are candidate-path or review-finding differences in the supplied records. They are not verified access changes, privilege transitions, or exploitability.

The JSON output is deterministic for the same validated inputs and options and is subject to the existing 32 MiB report cap. Comparison is full recomputation; no cache or incremental state exists. Missing provenance stays missing and is disclosed for changed relationship records.

## Examples

Optional metadata for inputs from the same source and scope:

```json
{
  "metadata": {
    "lattice_snapshot_id": "export-2026-01-01",
    "lattice_snapshot_source": "example-forest",
    "lattice_snapshot_scope": "forest-root",
    "lattice_snapshot_time": "2026-01-01T12:00:00Z",
    "lattice_snapshot_complete": false
  }
}
```

```bash
lattice compare before.json after.json --source USER-1 --target GROUP-1
```

An incomplete snapshot is valid comparison input, but absence in it is not evidence of a removed or newly added directory record.
