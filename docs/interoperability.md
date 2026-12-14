# BloodHound OpenGraph export (M8)

Lattice ships an export-only adapter that converts a validated schema 1.0 dataset into a generic BloodHound Community Edition (CE) OpenGraph JSON payload:

```bash
lattice export INPUT [--output PATH] [--force]
```

The adapter writes a local `.json` file for manual upload through the normal CE file-import path. It never ingests, queries, contacts, or modifies a BloodHound instance or an Active Directory environment, it registers no extension schema, and it adds no security-transition semantics. `lattice export` without `--output` writes only the JSON payload to standard output; with `--output` it uses the same atomic, non-overwriting (or explicit `--force`) write path as reports and the 32 MiB output cap.

## Verification gate and target version

The adapter targets **BloodHound CE v9.8.0 only**. The verification gate was closed on **2026-10-26** from sources pinned to the v9.8.0 tag (commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`; the release was published 2026-10-07):

- The tag exists and its release metadata was reviewed via the GitHub API.
- The tag-root [`LICENSE`](https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.8.0/LICENSE) is verbatim Apache-2.0 (11,357 bytes). No `NOTICE`/`NOTICES` file exists anywhere in the tag tree.
- The upload-time JSON schemas that CE uses for OpenGraph files were reviewed at the tag: `cmd/api/src/services/upload/jsonschema/node.json`, `edge.json`, and `metadata.json`, together with the ingest code under `cmd/api/src/services/graphify/` and the structs in `packages/go/ein/incoming_models.go`.
- A plain OpenGraph `.json` (or `.zip`) file is a valid upload through the normal file-ingest path; extension registration is only required for *structured* graph features and is deliberately not used here.

## Lattice → OpenGraph mapping

| Lattice schema 1.0 | OpenGraph CE v9.8.0 | Notes |
| --- | --- | --- |
| object `id` | node `id` | Exported verbatim; the adapter never rewrites identifiers. |
| object `type` | exactly one node kind `Lattice_User` / `Lattice_Group` / `Lattice_Computer` / `Lattice_Domain` | Optional single kind satisfies the 3-kind ceiling. |
| object `name` (optional) | node property `name` | Exported verbatim when present; absent properties are omitted, never invented. |
| dataset-level metadata / `lattice_snapshot_*` | *(not exported)* | The generic OpenGraph envelope has no field for them. Not exporting is a documented boundary; nothing is rewritten into node or edge properties. |
| relationship `member_of` | edge `kind: "Lattice_MemberOf"` | Kinds are labels for supplied records only; `member_of` is not interpreted as privilege or control. |
| relationship `source_id` / `target_id` | edge `start` / `end` with `{"match_by": "id", "value": ...}` | Direction follows the recorded member→group direction exactly. |
| relationship `id` | edge property `lattice_relationship_id` | OpenGraph edges have no core `id` field, so the record identity is preserved as a scalar property. |
| relationship `provenance` | edge property `lattice_provenance_json` | Deterministic canonical JSON text; absent provenance omits the property. |
| parallel records (distinct IDs, same endpoints/type) | distinct edge entries | Distinct `lattice_relationship_id` properties keep the records distinguishable. |

Node and edge entries are sorted (nodes by `id`; edges by `start`, `end`, `kind`, relationship ID) and the payload is serialized with stable key ordering, so identical input yields byte-identical output. Before writing, Lattice contract-checks the payload: nodes and edges must be arrays of objects; nodes must have non-empty string IDs and one to three kinds; edges must resolve endpoints by ID against the exported nodes; edge kinds must match `^[A-Za-z0-9_]+$`; property values must be finite primitive scalars; the reserved `objectid` property and the reserved `tag_` kind prefix are never emitted. Malformed container shapes are rejected with an `ExportError` rather than escaping as an internal exception or producing a partially valid payload.

## Compatibility boundaries and known uncertainty

- **No live ingest verification.** Lattice is offline; this adapter has *not* been validated against a running BloodHound CE instance. Contract fidelity is limited to the emitted payload matching the reviewed requirements; ingest-side behavior remains unverified and must be confirmed empirically before claiming compatibility.
- **Colon in node IDs is refused.** The pinned JSON schema would accept `:`, but the current documentation states colon node IDs are not fully supported (search/pathfinding). To avoid silently producing records the target documents as problematic, `lattice export` refuses such datasets with a clear error instead of rewriting identifiers.
- **Ingest-time normalization (documented, unverified pinned code path).** Current documentation states CE upper-cases node IDs and some string values (such as `name`) on ingest unless raw-ID settings are enabled. This transformation happens inside CE and cannot be prevented by an exporter; identifiers must be correlated case-insensitively and `name` values must not be treated as verbatim round-trips.
- **`tag_`/`objectid` handling nuance.** Pinned ingestion code may log and skip rather than hard-reject nodes with a mismatching `objectid` property; Lattice never emits either pattern.
- **PostgreSQL backend.** Generic OpenGraph support is documented (moving docs) as fully supported with the PostgreSQL graph backend.
- **Moving documentation.** `bloodhound.specterops.io` has no versioned snapshot; its pages were cross-validated field-for-field against the v9.8.0-pinned schema files, but the pinned tag is the authoritative record here.

## Licensing and redistribution

BloodHound CE v9.8.0 is licensed Apache-2.0 (verified at the tag) with no NOTICE file. Lattice copied no upstream schema, code, or documentation text; the adapter and this document re-derive the format requirements from the reviewed pinned sources. If upstream material is ever copied or redistributed, its Apache-2.0 conditions (license retention, source headers, change notices) must be reviewed and satisfied first. Apache-2.0 grants no trademark rights; "BloodHound" remains SpecterOps' mark.

## Scope and limitations

Export is one-way and evidence-preserving: the payload describes exactly the supplied objects and `member_of` records. OpenGraph kinds imported this way are labels for supplied records, never Lattice security-transition claims. The adapter does not support import, enrichment, path traversal in CE security semantics, extension registration, environment metadata, or automated upload. See [project-scope.md](project-scope.md) and [relationship-semantics.md](relationship-semantics.md) for the standing evidence and security-semantics boundaries.
