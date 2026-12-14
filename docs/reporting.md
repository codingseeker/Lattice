# Findings and reporting — report schema 1.4

Lattice findings are review leads derived from explicit input records and bounded path analysis. They do not assert compromise, effective access, privilege escalation, or exploitability. Observed relationships that no implemented rule can evaluate are listed in the report's `warnings` and in `analyze`/`findings` output, so an absent finding is never presented as an exhaustive clean result.

## Current category

The `membership_path_review` category asks a defender to verify a represented membership chain and its actual entitlements. The `privileged_group_membership` category is produced when an observed direct or nested `member_of` path (via `LATTICE-AD-MEMBERSHIP-PRIV-001`) or `primary_group` assignment (via `LATTICE-AD-PRIMARY-GROUP-PRIV-001`, directly or followed by nested `member_of`) reaches a group with a domain SID ending in RID 512, 518, or 519. The `acl_permission_review` category currently covers imported GenericAll, GenericWrite, WriteDacl, WriteOwner, and AllExtendedRights ACEs on supported objects, ForceChangePassword ACEs targeting modeled user or computer accounts, and a paired replication-rights finding when GetChanges and GetChangesAll have the same principal and domain target. The `computer_relationship_review` category reports imported AdminTo, CanRDP, ExecuteDCOM, CanPSRemote, HasSession, AllowedToDelegate, and AllowedToAct observations with type-specific versioned review rules. HasSession findings require a user or computer source; a group source is reported as outside rule scope instead of as a session finding. The `delegation_review` category reports explicit `unconstrained_delegation: true` object properties on user or computer objects; its object evidence preserves that flag without manufacturing a relationship path. The `gpo_scope_review` category reports observed `gpo_link` relationships targeting domains or OUs structurally containing privileged objects without evaluating effective GPO/WMI/RSOP application, and `domain_trust_review` reports non-disabled cross-domain `domain_trust` relationships with explicit uncertainty when trust attributes are absent. Each finding preserves the available supporting evidence without asserting effective access or a validated attack path. Nested membership findings keep every ordered relationship record, and the `analyze` terminal summary prints the complete evidence chain. Effective token construction, effective ACL evaluation, effective GPO/WMI/RSOP precedence, ADCS, and live trust enforcement remain unmodeled.

Zero-edge source-equals-target paths do not create findings because they contain no relationship evidence.

## Finding model

Each finding contains a stable ID, category, title and explanation; source and target IDs; observed object attributes; one or more full supporting paths; relationship type signature; mode; assumptions and unverified conditions; separate severity, confidence and priority labels with rationale; evidence-linked recommendations; and limitations.

Every supporting path preserves ordered object IDs and ordered relationship records, including record ID, endpoints, type, and optional provenance. Finding generation checks that paths, modes, limits, and each evidence record agree with the validated dataset. Untraceable or malformed analysis results fail with `FindingGenerationError`.

The ID is `LAT-` plus the first 16 hexadecimal characters of SHA-256 over canonical JSON containing category, source ID, target ID, mode, and sorted distinct relationship types. It identifies the finding group; alternative path evidence can change without changing the group ID.

## Grouping and prioritization

Alternative paths are grouped only when category, source, target, analysis mode, and distinct relationship-type set match. Every unique ordered relationship-ID sequence remains attached as supporting evidence. Different source/target pairs, modes, or relationship-type sets remain separate findings. This conservative key avoids treating different relationship types as equivalent.

Membership path review assigns:

- **Severity: `unassessed`** because target sensitivity and effective permissions are absent.
- **Confidence: `limited`** because the supplied records support the modeled connection, but freshness, completeness, and live applicability are unverified.
- **Priority: `context_required`** because a defender must establish target sensitivity and current membership before urgency can be justified.

These labels describe different things. Lattice does not use numeric scores, rank by path length, or claim urgency based on short paths. The semantics-aware mode does not increase confidence: `member_of` is still structural membership evidence only.

The privileged-group rule also keeps severity unassessed, confidence limited, and priority context-required until current group membership, account state, and token applicability are checked.

## Recommendations

For a membership path, the recommendation is to verify the represented chain and target entitlements, then remove a membership only if an authorized review confirms it is unnecessary. It asks the defender to inspect current membership, evidence provenance, effective group access, ownership, and dependent services; verify changes against the authoritative directory and a fresh export; and account for possible service or application interruption. Lattice does not execute changes or claim they are safe.

## JSON report and compatibility

Reports use `report_schema_version: "1.4"`. Version 1.2 added `rule_id` and `rule_version` to every finding, including the context-only membership path review, and added ACL permission review findings. Version 1.3 added the `computer_relationship_review` category. Version 1.4 adds `delegation_review` findings and the explicit unconstrained-delegation object evidence field. Consumers that validate the strict 1.0 through 1.3 shapes must account for this version change. Reports contain no timestamps and are deterministic for identical validated input and analysis options. The input fingerprint is SHA-256 over canonical JSON with object and relationship records sorted by ID; the source file path is not included.

The report includes tool version, fingerprint, selected IDs, analysis mode and limits, completion/truncation state, examined relationship count, excluded relationships, returned paths, known omitted candidates, findings, warnings, limitations, and summary counts by category and severity. `analysis.returned_paths` contains only paths included in the result. `analysis.known_omitted_candidates` contains only a specific additional path assembled by traversal and not returned because `max_paths` was reached. Evidence in this list is not returned-path evidence and does not generate findings. A search stopped by `max_expansions` can be incomplete without identifying a candidate; its known-omitted-candidate list is empty while truncation and stop reason remain explicit. Input validator warnings can be passed to the report builder.

The CLI command is:

```text
lattice report INPUT --source ID --target ID [--target ID ...]
  [--mode structural|semantics-aware]
  [--max-path-length N] [--max-paths N] [--max-expansions N]
  [--format terminal|json|html|md|csv|pdf|svg|all] [--output PATH] [--force]
```

HTML is the default format. CLI reports pseudonymize identifiers consistently within each report set and omit object names by default; `--include-identifiers` is an explicit opt-in for exports that are authorized to contain them. The pseudonymization mapping is not included in the output. HTML, Markdown, CSV, JSON, and SVG render from the same structured analysis result. HTML is self-contained and escapes untrusted text; CSV protects formula-leading cells; SVG renders evidence paths with XML-escaped content and no scripts. The standalone `serialize_json_report` API serializes the structured report as supplied. PDF uses the optional local ReportLab package, installed with `python -m pip install 'lattice-ad-analysis[reports]'`. A comma-separated format list or `all` writes a set of files into a private mode-0700 directory; PDF rendering fails clearly if its optional dependency is not installed.

For a single text format, omitting `--output` writes to standard output. Binary PDF and all multi-format outputs require file or directory output. Multi-format output without an explicit `--output` uses the initialized workspace's `reports/` directory; a supplied multi-format output directory must be owner-owned and mode `0700`. Each report file is atomically published with mode `0600` inside a private staging directory created with mode `0700`. On Linux and other POSIX systems with the required primitives, the parent and staging directories are opened and creation, linking, and replacement are performed relative to those directory descriptors. The staging directory is opened without following symlinks and is verified from its descriptor to be owned by the effective UID with no group or other permission bits. The report is flushed and synced before publication.

Publication differs by intent:

- Without `--force`, a descriptor-relative hard link publishes the file. If any concurrent writer has already created the destination, the link fails and the existing entry is never replaced.
- With `--force`, a descriptor-relative rename may replace a regular-file or symlink destination that already existed when the writer inspected it, after the trust gate is re-checked against the entry present at publication. If the destination was absent at that initial inspection, `--force` still creates it only through descriptor-relative hard-link publication; if any entry appears before publication, the link fails and that entry is neither replaced nor deleted. A symlink is replaced as a link; its target is not written through. Replacing one hard-link directory entry does not alter other links to the original inode.

Replacement of an existing destination is additionally gated on the destination directory being trusted for replacement:

- A directory that is not writable by group or other is trusted, after ownership and filesystem checks.
- A sticky directory is trusted only when it is owned by root and used by a non-root process, and only when the existing destination is owned by the effective UID. This is the ordinary `/tmp` case: an account can replace its own report entry but not another account's entry. A sticky directory owned by another non-root UID is refused because that owner can remove any entry regardless of the sticky bit.
- A sticky directory owned by the process UID is refused because that owner can remove any entry regardless of the sticky bit.
- Replacement is refused in other group- or other-writable directories, and for root in any group- or other-writable directory.

If replacement is refused, Lattice reports that the output directory is writable by another user or group and recommends a dedicated output directory that only the account can modify. Creating a new file remains possible without `--force` through hard-link publication; the gate applies only when an existing destination would be replaced. A destination absent at initial inspection is never replaced, even with `--force`; it is created by hard link, so a concurrent creator wins. The writer still refuses to replace directories, devices, FIFOs, sockets, and other non-regular destinations, including with `--force`.

The final rename is not an atomic type-conditional operation: `rename()` replaces whatever eligible directory entry is present. The safety argument is that descriptor-relative operations pin the directory, that a destination absent at initial inspection is only ever created by hard link, and that replacement of an initially existing entry is permitted only where the documented trust predicate considers racing principals out of scope and the final entry passes the same gate. A descriptor-relative destination recheck narrows the window but does not make the sequence race-free. The trust predicate uses POSIX mode bits and ownership; it cannot fully represent ACLs, NFSv4 ACLs, or every network-filesystem authorization model, and ownership or ACL changes during the write remain outside Lattice's control. Filesystems must support the required directory-descriptor operations and hard links; the non-overwriting path fails rather than weakening the guarantee.

Linux is the documented supported environment for these guarantees. Windows and any other platform without descriptor-relative primitives use an isolated path-based fallback with a named temporary file and `os.replace`/`os.link`, retaining the POSIX mode-based trust gate only where mode bits are meaningful. That fallback does not provide the private-staging or descriptor-pinning guarantees and must not be presented as equivalent. Privileged or automated runs should write to a dedicated output directory, not a shared temporary or group-writable location. Atomic replacement applies within one filesystem and does not promise durability on every filesystem after the sync. Reports and OpenGraph exports share the same 32 MiB serialized-output cap.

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
  "report_schema_version": "1.4",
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

## Investigation-level summary reports

```bash
lattice investigation report INV-... --format markdown|json [--output PATH]
```

`lattice investigation report` synthesizes one `INV-*` investigation's linked
datasets/snapshots, recorded `RUN-*` runs, snapshot-to-snapshot comparisons,
derived findings (with `unmodeled_observations` and truncation notices), separate
analyst annotations and investigation notes, and explicit limitations into a
deterministic Markdown or JSON summary (`investigation_report_schema_version: "1.0"`).
It reuses `MAX_REPORT_BYTES` (32 MiB) and atomic `write_report_content` output
safeguards and never modifies workspace evidence or existing annotations.
