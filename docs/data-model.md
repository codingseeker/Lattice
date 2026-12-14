# Input data model — schema version 1.0

Lattice accepts one UTF-8 JSON document per input. The current parser is `lattice.input.parse_text`, `parse_file`, `parse_stdin`, or `validate_value`; the CLI entry point is `lattice validate PATH`. Named input paths must resolve to a regular file; symlinks are followed, while directories, FIFOs, sockets, and devices are rejected. Passing `-` explicitly reads standard input instead of opening a path, and the same 10 MiB limit and diagnostics apply. Inputs larger than 10 MiB are rejected. The contract is deliberately small and is not a complete representation of Active Directory.

## Shape

The top-level object requires `schema_version`, `objects`, and `relationships`. `schema_version` must be the string `"1.0"`. `metadata` is optional and defaults to `{}`. It may contain string keys and scalar string, integer, number, boolean, or null values. Except for the optional `lattice_snapshot_*` comparison keys below, metadata is descriptive and does not affect validation conclusions.

Each object requires an `id` and `type`; `name` is an optional display label. IDs are case-sensitive strings of 1–256 characters with no control characters and no leading or trailing whitespace. Object IDs must be unique. Supported types are `user`, `group`, `computer`, `domain`, `ou`, and `gpo`: these cover the basic identities and structural policy/containment containers needed without claiming complete AD coverage (for example, arbitrary directory containers and ADCS objects remain outside normalized types). `unconstrained_delegation` is supported only on `user` and `computer` objects, and `blocks_inheritance` is supported only on `ou` objects.

Each relationship requires a unique `id`, `source_id`, `target_id`, and `type`. Both endpoints must refer to declared object IDs. Supported types are `member_of`; `primary_group`; structural scope and trust relationships (`contains`, `gpo_link`, `domain_trust`); observed permission names (`generic_all`, `generic_write`, `write_dacl`, `write_owner`, `force_change_password`, `all_extended_rights`, `dcsync_get_changes`, and `dcsync_get_changes_all`); computer relationships imported from SharpHound (`admin_to`, `can_rdp`, `can_dcom`, `can_ps_remote`, and `has_session`); and delegation observations (`allowed_to_delegate`, `allowed_to_act`). `member_of` records direct membership from a user, group, or computer (`source_id`) to a group (`target_id`). `primary_group` records primary-group assignment from a `user` or `computer` (`source_id`) to a `group` (`target_id`, imported from SharpHound `PrimaryGroupSID`) without conflating it with `member_of`; malformed or non-string `PrimaryGroupSID` values fail closed during import and increment `invalid_records`. `contains` records OU/domain containment from `domain` or `ou` to `ou`, `user`, `group`, or `computer`. `gpo_link` records an observed GPO link from `gpo` to `ou` or `domain` with optional `enforced` (`IsEnforced`). `domain_trust` records an observed trust from `domain` to `domain` with optional `trust_direction`, `trust_type`, and `sid_filtering_enabled`; malformed trust, OU, or GPO fields fail closed during SharpHound import and increment `invalid_records`. Computer and delegation relationships point from the reported principal (`source_id`) to a computer (`target_id`); constrained delegation sources are users or computers, while resource-based delegation sources may be users, groups, or computers. These records are review leads, not proof of effective delegation or a usable attack transition. Permission relationships point from the ACE trustee to the object with that ACE. Endpoint object types and optional relationship-attribute scopes are validated by `_semantic_diagnostics`. Optional `provenance` may include `source_record_id` and `source`, both strings. Provenance is retained as evidence context, not independently verified. Effective GPO/WMI/RSOP evaluation, ADCS, effective ACL evaluation, effective token construction, and live trust enforcement remain unmodeled.

Unknown fields are rejected at every level. Values are strictly typed; strings, numbers, and booleans are not coerced. Duplicate JSON object keys are rejected during decoding. Unsupported schema, object, and relationship types are errors, never silently downgraded to warnings.

## Complete valid example

```json
{
  "schema_version": "1.0",
  "metadata": {"dataset_name": "Example Lab snapshot", "is_synthetic": true},
  "objects": [
    {"id": "SYN-USER-001", "type": "user", "name": "Avery Example"},
    {"id": "SYN-GROUP-001", "type": "group", "name": "Research Readers"},
    {"id": "SYN-DOMAIN-001", "type": "domain", "name": "example.test"}
  ],
  "relationships": [
    {
      "id": "SYN-REL-001",
      "source_id": "SYN-USER-001",
      "target_id": "SYN-GROUP-001",
      "type": "member_of",
      "provenance": {"source_record_id": "SYN-ROW-17", "source": "synthetic fixture"}
    }
  ]
}
```

## Validation and diagnostics

Pydantic validates shape, required fields, strict types, enumerated values, identifier syntax, and extra fields. A second pass checks duplicate object IDs, duplicate relationship IDs, dangling references, and repeated source/target/type records. Errors make the dataset unavailable (`result.data is None`); warnings do not invalidate it. Diagnostics have stable `code`, `severity`, `location`, and `message` fields, and are emitted in input order.

Examples:

- Missing `schema_version`: error at `$.schema_version`.
- `{"schema_version": 1, ...}`: error because the version is a number, not a string.
- `{"id": " ", "type": "user"}`: error for a malformed identifier.
- `{"type": "unknown_relationship", ...}`: error at the relationship's `.type`; no relationship model is returned.
- A relationship targeting undeclared ID `G-9`: `dangling_reference` at that relationship's `.target_id`.
- A second record with the same object ID: `duplicate_object_id` at the later `.id`.
- A repeated source/target/type with a different record ID: warning; both records remain in the validated data.
- `unconstrained_delegation` on a group or domain object: error `invalid_property_scope`; the property is only supported on user and computer objects (similarly, `blocks_inheritance` is restricted to `ou` objects, `enforced` is restricted to `gpo_link`, and trust attributes are restricted to `domain_trust`).
- A nested object as a metadata value: `schema_validation` errors at that metadata entry, for example `$.metadata.x` (union-branch and validator-wrapping suffixes are removed so the location is stable across interpreter runs).
- An integer component longer than 4,096 digits (the digits before any fraction or exponent; fractional and exponent digits are not counted): `numeric_literal_too_long` before decoding. If CPython's integer-conversion guard (`PYTHONINTMAXSTRDIGITS`) is configured below 4,096 digits, an integer within the Lattice policy but above that lower guard is rejected by the interpreter, and the diagnostic identifies the configured interpreter limit rather than claiming the 4,096-digit policy was exceeded. A guard value of `0` disables the interpreter limit, leaving the 4,096-digit Lattice policy in effect.
- Repeated JSON keys, malformed JSON, invalid UTF-8, unreadable files, or inputs over 10 MiB: fatal input diagnostics.

Diagnostic echo text is bounded: each Pydantic location component and duplicate-JSON-field key echoed in a diagnostic is truncated to 64 characters, plus an ellipsis marker, so hostile keys cannot expand a diagnostic without limit. This bound covers echoed location/key text, not semantic diagnostic messages: diagnostics such as duplicate or dangling references can include schema-bounded object IDs up to 256 characters. All diagnostic locations and messages also escape C0/C1 terminal controls, Unicode bidi overrides, and lone surrogates as printable `\xNN`/`\uNNNN` text before the CLI prints them. The diagnostic is still untrusted data; escaping prevents terminal control injection, not misleading content.

`ValidationResult` separates fatal `errors` from nonfatal `warnings`; `valid` is true only when a dataset exists and there are no errors. Multiple shape errors are reported together. No invalid record is silently discarded.

Schema 1.0 has no required snapshot observation block. For local `lattice compare`, optional comparison metadata can be supplied without changing the input shape:

| Metadata key | Type | Meaning |
| --- | --- | --- |
| `lattice_snapshot_id` | non-empty string | Producer-assigned identity, reported but not used to match records. |
| `lattice_snapshot_source` | non-empty string | Stable exact identifier for the source directory/export identity. |
| `lattice_snapshot_scope` | non-empty string | Stable exact identifier for the intended collection scope. |
| `lattice_snapshot_time` | timezone-aware ISO 8601 string | Observation time, when known. |
| `lattice_snapshot_complete` | boolean | Producer assertion that the inventory is complete for the declared scope. `true` is required to treat absence on that side as a confirmed addition/removal. |

Only schema 1.0 JSON is currently comparable. Source and scope must both be present and match exactly before record IDs are treated as comparable identities or path/finding changes are analyzed. Missing source/scope produces a qualified record comparison: same-ID changes are possible changes, additions/removals are possible, and path impact is skipped. Mismatched source or scope is rejected. Missing completeness, or `false`, makes absence-based deltas indeterminate; it does not invalidate the snapshot. Lattice does not independently verify metadata assertions. IDs are case-sensitive; no fuzzy matching, rename inference, or cross-source ID reconciliation is performed. Input parsing rejects invalid schemas, duplicate identities, and dangling relationships.

An omitted optional provenance block is accepted but leaves source attribution unknown; it is not proof that a relationship is false. The current analyzer surfaces this distinction through path interpretation. Older strict readers may reject future schema versions; no schema migration is part of this feature.

## Normalized graph mapping

`lattice.graph.build_graph(dataset)` maps each object to a node keyed by its exact stable `id`, with `id` and `type` attributes and `name` only when supplied. Dataset `schema_version` and a copy of `metadata` are stored as graph attributes. Each relationship becomes a directed edge from `source_id` to `target_id` with key `id`; edge attributes preserve `relationship_id`, both endpoint IDs, type, and optional provenance. A directed multigraph is used so distinct records remain distinct even when endpoints and type repeat. Missing optional values are omitted instead of guessed or filled. The builder validates again and raises `GraphBuildError` for invalid or validation-bypassed models; it never returns a partial graph.

`lattice.analysis.analyze_paths(graph, source_id, target_ids, ...)` returns an `AnalysisResult`. Each `AnalysisPath` contains source and target IDs, ordered `object_ids`, ordered `relationships` (`relationship_id`, source, target, type, provenance), edge-count `length`, mode, and assumptions. The result also includes policy exclusions, unreachable or unresolved targets, expansion count, stop reason, and complete/truncated flags. An unreachable target means no path was found within the selected mode and maximum path length after a complete search; unresolved means a configured limit stopped enumeration before that conclusion.

`AnalysisPath.interpretation` is an additive derived view that labels structural connectivity, membership-context support, unknown conditions, security-transition status (`not_modeled`), and environment verification (`unverified`). It does not alter the versioned input or JSON report schemas.

`lattice.findings.build_report(dataset, result)` creates a typed `AnalysisReport` with report schema version `1.4`, SHA-256 input fingerprint, tool and analysis metadata, summary counts, warnings, limitations, and findings. Analysis metadata separates returned paths from known omitted candidates. A finding contains a stable group ID, category, source/target, object evidence, every supporting returned path and relationship record, analysis mode, assumptions, unverified conditions, separate severity/confidence/priority labels and rationales, recommendations, and limitations. Findings include membership path review, potential privileged membership, qualified ACL permission review, computer relationship review, and explicit unconstrained-delegation object review. Severity remains unassessed, confidence limited, and priority context-required where collection evidence cannot establish effective permissions or target impact.

Reports are serialized by `lattice.reporting.serialize_json_report` or rendered by `render_terminal_report`. The CLI `lattice report` supports both. The additive `lattice compare` output has its own `comparison_schema_version: "1.0"` and does not change report schema 1.4. The additive `lattice investigate` output has `investigation_schema_version: "1.0"` and embeds report schema 1.4. The additive `lattice export` converts a validated dataset into the BloodHound CE v9.8.0 OpenGraph payload; see [interoperability.md](interoperability.md) for the mapping and its boundaries. CLI report output contains no source file path or timestamp; its fingerprint is over canonicalized validated input. See [reporting.md](reporting.md) for the versioned report contract and synthetic examples.

Cycles are retained by graph construction; path analysis returns only simple paths that do not revisit a node. Lattice does not infer memberships, nested-group semantics, permissions, transitivity, or exploitability.
