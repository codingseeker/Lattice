# Findings and reporting — report schema 1.1

Lattice findings are review leads derived from explicit input records and bounded path analysis. They do not assert compromise, effective access, privilege escalation, or exploitability.

## Current category

The only category is `membership_path_review`. It corresponds to the version 1.0 `member_of` relationship and asks a defender to verify a represented membership chain and its actual entitlements. The input schema has no privileged-target designation, group sensitivity, effective permissions, or authorization context. For that reason, the tool does not produce privilege-risk categories.

Zero-edge source-equals-target paths do not create findings because they contain no relationship evidence.

## Finding model

Each finding contains a stable ID, category, title and explanation; source and target IDs; observed object attributes; one or more full supporting paths; relationship type signature; mode; assumptions and unverified conditions; separate severity, confidence and priority labels with rationale; evidence-linked recommendations; and limitations.

Every supporting path preserves ordered object IDs and ordered relationship records, including record ID, endpoints, type, and optional provenance. Finding generation checks that paths, modes, limits, and each evidence record agree with the validated dataset. Untraceable or malformed analysis results fail with `FindingGenerationError`.

The ID is `LAT-` plus the first 16 hexadecimal characters of SHA-256 over canonical JSON containing category, source ID, target ID, mode, and sorted distinct relationship types. It identifies the finding group; alternative path evidence can change without changing the group ID.

## Grouping and prioritization

Alternative paths are grouped only when category, source, target, analysis mode, and distinct relationship-type set match. Every unique ordered relationship-ID sequence remains attached as supporting evidence. Different source/target pairs, modes, or relationship-type sets remain separate findings. This conservative key avoids treating different relationship types as equivalent.

The current rule assigns:

- **Severity: `unassessed`** because target sensitivity and effective permissions are absent.
- **Confidence: `limited`** because the supplied records support the modeled connection, but freshness, completeness, and live applicability are unverified.
- **Priority: `context_required`** because a defender must establish target sensitivity and current membership before urgency can be justified.

These labels describe different things. Lattice does not use numeric scores, rank by path length, or claim urgency based on short paths. The semantics-aware mode does not increase confidence: `member_of` is still structural membership evidence only.

## Recommendations

For a membership path, the recommendation is to verify the represented chain and target entitlements, then remove a membership only if an authorized review confirms it is unnecessary. It asks the defender to inspect current membership, evidence provenance, effective group access, ownership, and dependent services; verify changes against the authoritative directory and a fresh export; and account for possible service or application interruption. Lattice does not execute changes or claim they are safe.

## JSON report and compatibility

Reports use `report_schema_version: "1.1"`. Version 1.1 adds explicit analysis `returned_paths` and `known_omitted_candidates`; consumers that validate the strict 1.0 shape must account for the version change. Reports contain no timestamps and are deterministic for identical validated input and analysis options. The input fingerprint is SHA-256 over canonical JSON with object and relationship records sorted by ID; the source file path is not included.

The report includes tool version, fingerprint, selected IDs, analysis mode and limits, completion/truncation state, examined relationship count, excluded relationships, returned paths, known omitted candidates, findings, warnings, limitations, and summary counts by category and severity. `analysis.returned_paths` contains only paths included in the result. `analysis.known_omitted_candidates` contains only a specific additional path assembled by traversal and not returned because `max_paths` was reached. Evidence in this list is not returned-path evidence and does not generate findings. A search stopped by `max_expansions` can be incomplete without identifying a candidate; its known-omitted-candidate list is empty while truncation and stop reason remain explicit. Input validator warnings can be passed to the report builder.

The CLI command is:

```text
lattice report INPUT --source ID --target ID [--target ID ...]
  [--mode structural|semantics-aware]
  [--max-path-length N] [--max-paths N] [--max-expansions N]
  [--format terminal|json] [--output PATH] [--force]
```

Without `--output`, the chosen report format is written to standard output. An output path is created atomically and is not replaced if it already exists. `--force` is explicit replacement intent. A write failure returns an error; temporary files are cleaned up.

## Synthetic finding example

Excerpt from reporting the synthetic user-to-group membership fixture:

```json
{
  "finding_id": "LAT-d01f17a4f414afd7",
  "category": "membership_path_review",
  "source_id": "SYN-USER-001",
  "target_id": "SYN-GROUP-001",
  "severity": "unassessed",
  "confidence": "limited",
  "priority": "context_required",
  "supporting_paths": [{
    "object_ids": ["SYN-USER-001", "SYN-GROUP-001"],
    "relationships": [{
      "relationship_id": "SYN-REL-001",
      "relationship_type": "member_of",
      "provenance": {
        "source_record_id": "SYN-ROW-17",
        "source": "synthetic training fixture"
      }
    }]
  }]
}
```

This excerpt reports only the supplied membership record and the limitations above; it does not mean the target is privileged.

## Synthetic no-findings example

A complete report with no paths/findings has this form (metadata values are illustrative):

```json
{
  "report_schema_version": "1.1",
  "tool_name": "Lattice",
  "tool_version": "0.1.0",
  "input_fingerprint_algorithm": "sha256",
  "input_fingerprint": "0000000000000000000000000000000000000000000000000000000000000000",
  "analysis": {
    "source_id": "SYN-USER-010",
    "target_ids": ["SYN-GROUP-010"],
    "mode": "structural",
    "max_path_length": 8,
    "max_paths": 100,
    "max_expansions": 100000,
    "expanded_relationships": 0,
    "complete": true,
    "truncated": false,
    "stop_reason": null,
    "excluded_relationships": [],
    "returned_paths": [],
    "known_omitted_candidates": []
  },
  "summary": {
    "finding_count": 0,
    "by_category": {"membership_path_review": 0},
    "by_severity": {"unassessed": 0}
  },
  "findings": [],
  "warnings": [],
  "limitations": [
    "No live Active Directory state or effective permissions were verified.",
    "No finding confirms compromise, privilege escalation, or exploitability.",
    "No findings means only that the selected analysis produced no review candidates; absence does not prove the environment is secure."
  ]
}
```

An empty report means no review findings were produced under those options and available evidence; it is not evidence that the environment is secure.
