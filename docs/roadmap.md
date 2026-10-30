# Roadmap

Lattice is intended to be a lightweight, high-quality AD attack-path analysis engine. BloodHound is a benchmark and potential interoperability target, not a specification. Any comparative claim must be supported by reproducible evidence on named versions, datasets, and metrics. Lattice must distinguish a relationship record, a modeled transition, a candidate path, and a validated real-world security condition.

## Current milestones

### Milestone 1 — Repository foundation (complete)

Installable Python package, CLI, quality-tool configuration, design docs, and synthetic fixture structure.

### Milestone 2 — Input contract (complete)

Versioned JSON contract, typed strict models, structured diagnostics, duplicate/reference validation, and synthetic fixtures.

### Milestone 3 — Normalized graph (complete)

NetworkX `MultiDiGraph` builder preserving direction, parallel records, and provenance. The validator and builder reject unsupported relationship types and malformed graph input.

### Milestone 4 — Path analysis (complete, deliberately narrow)

Structural and `member_of` allowlist modes, deterministic simple-path enumeration, evidence per edge, and configurable path, count, and expansion bounds. Connectivity is not interpreted as control or exploitability.

### Milestone 5 — Findings and reporting (complete, limited scope)

Evidence-linked `membership_path_review` findings, stable group IDs, separate unassessed severity / limited confidence / context-required priority labels, and deterministic JSON and terminal reports. The input does not encode permissions, target sensitivity, or evidence age; the current labels are not calibrated predictive confidence scores.

### Milestone 6 — Hardening and release readiness (complete; verification limits documented)

Parser, graph, path, diagnostic, and output bounds; malformed-input tests; stdlib synthetic benchmark; threat-model and release-checklist documentation. The benchmark is a local baseline only, not a comparison with another engine. Python 3.11–3.13 and dependency advisory status were not verified in the recorded environment; see [release-checklist.md](release-checklist.md).

## Revised roadmap

### Milestone 7 — Independent Validation, Security Semantics, and Performance Engineering (complete with documented limits)

**Purpose:** establish a defensible, bounded level of confidence in Lattice's implemented analysis before remediation intelligence, without requiring exhaustive correctness proof or complete AD security semantics.

| Acceptance criterion | Status | Finite evidence / remaining work |
| --- | --- | --- |
| 1. Scenario consistency: all 13 authored cases state their intended behavior and expected results agree with the documented schema and current implementation. | **Complete** | The bounded audit corrected the four-path cycle description and the R1/R2 capped-path evidence description; duplicate-ID and dangling-reference wording is scoped to the supplied schema/input. Scenario tests assert paths and known omitted candidates. This is a contract-consistency review, not human or real-world validation. |
| 2. Core correctness: tests cover direction, supported relationship filtering, deterministic order, cycles, path length/result/expansion limits, truncation, and evidence association. | **Complete** | Current suite includes directed paths, `member_of` allowlisting, input-order determinism, cycles, cap stops, and candidate-vs-returned evidence cases. |
| 3. Evidence integrity: returned paths, known omitted candidates, findings, and completeness metadata have distinct consistent meanings. | **Complete** | Report schema 1.1 exposes `analysis.returned_paths` and `analysis.known_omitted_candidates`; only returned paths generate findings. Tests cover a specifically identified omitted path and expansion truncation without candidate evidence. The finite compatibility/size guard is schema-version assertion plus output-cap rejection tests; no external report-consumer matrix is required. |
| 4. Input robustness: schema, malformed-input, resource-limit, and boundary behavior are tested. | **Complete** | Exact-limit and one-over tests cover UTF-8 input bytes, JSON nesting depth, object count, and relationship count. The M7 gate passed on CPython 3.14.8; subsequent M9 matrix runs passed on CPython 3.11.17 through 3.15.1. |
| 5. Performance baseline: reproducible workload descriptions/results are documented; optimize only against a demonstrated target violation. | **Complete** | Six star/branching workloads rerun for report schema 1.1; raw output is [milestone-7-report-1.1-performance.json](../benchmarks/results/milestone-7-report-1.1-performance.json). All six reports were under 32 MiB. Workload construction/method are retained; old/new timings are descriptive, not a controlled performance comparison across code/schema revisions. No latency or RSS service-level target is defined, and no optimization was warranted by this run. |
| 6. Security semantics: documentation separates structural paths, membership-context paths, security transitions, and unverified environment claims. | **Complete** | `member_of` remains membership context only. No security-transition rules are implemented; paths do not establish transitive membership, effective rights, control, or exploitability. No rule is required to close this bounded milestone. |
| 7. Validation record: record checks, validation limits, assumptions, and unresolved status. | **Complete** | [release-checklist.md](release-checklist.md) records the current checks and remaining limitations. No comparative or real-world accuracy claim is made. |
| 8. Independent human/domain review of the synthetic labels and AD behavior. | **Deferred with rationale** | No separate reviewer has reviewed the catalog. The bounded implementation-consistency audit is sufficient for the scoped milestone; keep human/domain validation explicitly unclaimed and non-blocking. Reopen only with a concrete review question or before making a domain-correctness claim. |
| 9. Snapshot comparison and incremental analysis. | **Deferred at M7; snapshot comparison delivered in M10; incremental analysis remains deferred** | M7 closed without either feature. M10 now provides stateless, local full-recompute comparison with optional schema 1.0 snapshot metadata. Incremental invalidation remains absent and requires measured benefit, dependency boundaries, and differential correctness evidence. Neither was an M7 closure gate. |

**Close condition:** all mandatory finite criteria are complete and recorded. M7 is closed with the stated environment and scope limitations. Human/domain review, full security semantics, and incremental analysis remain deferred; snapshot comparison was subsequently delivered in M10. These are not hidden M7 gates. This milestone does not establish real-world AD correctness or comparative superiority.

The report-size/schema check is bounded to the report 1.1 contract and existing 32 MiB guard; it does not require exhaustive downstream-consumer compatibility testing. See [architecture.md](architecture.md), [relationship-semantics.md](relationship-semantics.md), [hardening.md](hardening.md), and [release-checklist.md](release-checklist.md) for implementation and verification details.

### Milestone 8 — Remediation Intelligence and Interoperability (complete with documented, unverified live-ingest boundary)

Milestone 7 is closed with documented limitations. Current M8 evidence:

| Deliverable | Status | Evidence / remaining work |
| --- | --- | --- |
| Evidence-grounded membership remediation review | **Complete for current schema scope** | Existing tested finding recommendation identifies represented membership evidence, explains its conditional relevance, requests current-state and entitlement checks, and discloses operational risks. It does not rank actionable remediations beyond `context_required`, infer effective access, or prove a change removes a path. No additional rules are justified by schema 1.0. |
| Select and review one interoperability format/version | **Complete (2026-10-26)** | Target confirmed as export-only generic BloodHound OpenGraph for CE v9.8.0. Exact tag-pinned verification on 2026-10-26: tag `v9.8.0` (commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`) exists; release published 2026-10-07; root license is Apache-2.0 with **no NOTICE file**; the upload-time node/edge/metadata JSON schemas (`cmd/api/src/services/upload/jsonschema/{node,edge,metadata}.json`), ingest structs, and graphify ingest code were reviewed at the tag. A plain `.json`/`.zip` payload is accepted through the normal file-ingest path; extension registration is only needed for structured-graph features and is not used. Details and per-claim sources are in [interoperability.md](interoperability.md). |
| Isolated adapter, representative fixtures, fidelity and limitation tests/docs | **Complete with documented, unverified boundaries** | `lattice.interop` implements the export-only adapter with the CLI command `lattice export`. Nodes map object IDs/types/names; `member_of` records map to `Lattice_MemberOf` edges with `match_by: "id"` endpoints, `lattice_relationship_id`, and deterministic `lattice_provenance_json` properties. Output construction is validated against the pinned node/edge contract, is deterministic (sorted, canonical JSON), uses the 32 MiB cap and atomic non-overwriting writes, and refuses lossy input (colon node IDs are refused, never rewritten; dataset metadata is not exported). 16 dedicated tests cover mapping, determinism, parallel records, missing provenance, empty names, colon rejection, and CLI behavior; [interoperability.md](interoperability.md) records the mapping, boundaries, and licensing position. **Live CE ingest behavior remains UNVERIFIED** because no running CE instance exists in the release environment; the adapter makes no ingest-compatibility claim until empirical validation occurs. |

#### Interoperability candidate review and recommendation

| Candidate | Interchange fit | Fidelity / semantics | Licensing and implementation notes | Assessment |
| --- | --- | --- | --- | --- |
| GraphML (general graph exchange) | The [GraphML specification](https://graphml.graphdrawing.org/specification.html) supports directed edges, IDs, and application data attributes; [NetworkX read/write APIs](https://networkx.org/documentation/stable/reference/readwrite/graphml.html) are already available through the existing dependency. | Can preserve node and edge identities, direction, parallel edges, type, and flattened provenance as attributes. It carries no AD or BloodHound semantics. NetworkX documents limits and an XML-parser trust caveat; an importer would need a deliberate untrusted-XML policy. | GraphML's [official site](https://graphml.sn.ethz.ch/) says it is free for commercial and scientific software and publishes the material under CC BY 3.0. No new dependency is needed. | Good generic graph export/import option, but it does not meet the current BloodHound-compatible target by itself. |
| BloodHound OpenGraph generic JSON, approved target CE v9.8.0 | Directly serves the stated BloodHound interoperability goal. Official [Graph Data](https://bloodhound.specterops.io/opengraph/developer/graph-data) documentation describes `graph.nodes` / `graph.edges`, JSON payloads, and CE OpenGraph support from v8.0.0+ with PostgreSQL. | [Nodes](https://bloodhound.specterops.io/opengraph/developer/nodes) use `id` and `kinds`; directed [edges](https://bloodhound.specterops.io/opengraph/developer/edges) use `start`, `end`, and `kind`. Edge IDs are not a core edge field, so Lattice relationship IDs and provenance need explicit scalar properties. Current docs state custom kinds must be safe identifiers and node IDs containing `:` are not fully supported. These details were verified against the exact tagged v9.8.0 schemas on 2026-10-26 (see [interoperability.md](interoperability.md)). OpenGraph kinds must remain labels for supplied records, never Lattice security-transition claims. | The exact [CE v9.8.0 LICENSE](https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.8.0/LICENSE) was retrieved and declares Apache-2.0; tag inspection confirmed **no NOTICE file** exists. No upstream schema or code was copied. If any upstream material is later copied or redistributed, review and satisfy its license/attribution and modification-notice conditions; Apache-2.0 does not grant trademark rights. | **Approved and implemented (2026-10-26):** exact target verification completed at tag `v9.8.0` (commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`) and the export-only adapter is implemented and tested. This remains the smallest direct BloodHound use case. |
| STIX 2.1 | A CTI exchange language, not a directory relationship export contract. | Its STIX domain/cyber-observable objects and typed threat-intelligence relationships do not map one-to-one to Lattice schema 1.0 directory objects and membership evidence without invented CTI semantics. | The [OASIS STIX 2.1 Standard](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html) states it is provided under OASIS Non-Assertion IPR mode; implementation/content reuse still requires the applicable OASIS terms review. A STIX dependency would not add a current user capability. | No concrete threat-intelligence exchange requirement exists; do not select for M8. |

**Recommendation:** implement only a local JSON export to the generic BloodHound OpenGraph payload for CE v9.8.0. Proposed mapping: input object ID → OpenGraph node `id`; object type → namespaced `Lattice_User` / `Lattice_Group` / `Lattice_Computer` / `Lattice_Domain` kind; relationship source/target → edge `start`/`end` with `match_by: "id"`; relationship type → `Lattice_MemberOf`; relationship ID → a `lattice_relationship_id` property; provenance → deterministic JSON text in a `lattice_provenance_json` property. Name can be a node property. Do not register an extension schema, import from BloodHound, infer privilege, or make paths traversable under security semantics in this first adapter. Reject IDs unsupported by the target rather than changing them. Validate duplicate behavior and target ingest against the pinned release before describing compatibility.

**Status (2026-10-26):** the recommendation was confirmed with the owner and implemented as proposed. The exact v9.8.0 node, edge, and metadata schemas were retrieved and reviewed at the tag (commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`); the tag contains no NOTICE file, and the tagged license text is Apache-2.0 with no upstream schema or code copied. The implementation gate is therefore closed and `lattice export` ships (see the deliverable table above and [interoperability.md](interoperability.md)). The one remaining open item, independent of the gate, is empirical live-CE ingest validation, which stays UNVERIFIED until a running CE instance is available.

### Milestone 9 — Investigation Experience, Security Hardening, and Release (in progress)

Continue security review, compatibility and dependency checks, usability of local reports, packaging, and release documentation without changing the evidence standard.

| Acceptance criterion | Status | Evidence / remaining work |
| --- | --- | --- |
| 1. Document workflows and verify CLI/report outputs and uncertainty wording. | **Complete for current CLI** | Help, validate, analyze, and JSON report smoke checks passed on the installed wheel; uncertainty and completeness wording is covered by tests and report documentation. No GUI is in scope. |
| 2. Review the threat model against shipped features and resolve or explicitly accept release-blocking risks. | **In progress** | The current threat model was reviewed against parser, graph, traversal, output, and dependency boundaries. It records false-path interpretation, sensitive local data, hostile input, resource bounds, and stale/incomplete-export limitations. No code-level blocker was found in this bounded review; organizational risk acceptance remains a release-owner decision. |
| 3. Run tests, lint, formatting, type, dependency-consistency, and advisory checks on declared supported Python versions. | **Complete for CPython 3.11–3.15** | Full suite (118), Ruff lint/format, strict mypy (9 source files), dependency consistency, and CLI checks passed on CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1. `pip-audit` 2.10.1 scanned each resolved environment against its default PyPI advisory service and reported no known vulnerabilities; the local Lattice package is not published on PyPI and was skipped by that service. |
| 4. Build/install a clean dependency-resolved wheel, smoke-test CLI, inspect contents. | **Complete for tested environment** | Wheel built and was installed with dependencies resolved into a fresh CPython 3.15.1 venv without host site packages. From outside the source tree, `--help`, `--version`, validate, analyze, and JSON report succeeded; report schema 1.1 was parsed. Wheel contents contain package code and dist metadata only. |
| 5. Complete release checklist with limitations and packaging metadata. | **Complete** | Verification, interpreter installation, resolved versions, advisory result, wheel details, and limitations are recorded in [release-checklist.md](release-checklist.md). Human risk acceptance remains under criterion 2. |

No release is certified by these partial checks.

#### Final engineering risk review (2026-10-25)

**Technical recommendation: ACCEPT WITH EXPLICIT LIMITATIONS for engineering validation only.** This is not owner risk acceptance, release approval, or an assertion of real-world Active Directory correctness. The five-version test, lint, formatting, strict typing, dependency-consistency, and CLI matrix passed. The documented benchmark command passed six synthetic workloads at 100, 1,000, and 5,000 relationships; the largest run reported 244.047 ms end-to-end median / 78,228 KiB process RSS for the star shape and 304.375 ms / 78,084 KiB for branching. All six completed within configured bounds and output cap. These synthetic results are not comparative performance evidence.

The normal isolated wheel build and dependency-resolved fresh install could not be repeated in this review because DNS resolution for PyPI failed. A wheel did build with `uv build --no-build-isolation` using the machine's existing setuptools 78.1.1, but dependency installation into a new venv then failed to resolve NetworkX offline. A prior clean CPython 3.15.1 wheel installation and CLI check is recorded above; it is historical evidence, not a successful rerun in this review. `python -m pip check` is unavailable in the matrix venvs because they do not contain pip; `uv pip check` passed in all five and in the prior clean wheel environment. A dependency advisory scan previously reported no known vulnerabilities from pip-audit 2.10.1 using its default PyPI advisory service; it skipped the unpublished local package.

Residual risks and closure conditions: (1) the exact OpenGraph v9.8.0 schemas and NOTICE status were unverified at the time of this review, so M8's adapter was not then implemented (resolved on 2026-10-26: the gate passed and the adapter is implemented; live CE ingest remains unverified); (2) release-owner risk acceptance remains pending; (3) the exact isolated build/install could not be reproduced under current network conditions; and (4) empty Git metadata prevents diff/history verification. Synthetic scenarios do not establish real-AD correctness; security transitions remain unmodeled; graph relationships do not prove effective access or exploitability; benchmarks are not a controlled comparison; and no external review occurred. Keep M9 open until the exact current release checks are reproducible and the authorized owner records acceptance of residual risks.

### Milestone 10 — Temporal Analysis & Snapshot Comparison (complete with documented limits)

**Purpose:** compare compatible, previously supplied local snapshots and report evidence-linked record and candidate-analysis differences without inferring live-state changes.

| Acceptance criterion | Status | Evidence / remaining work |
| --- | --- | --- |
| 1. Compatibility, format/schema, identity, metadata, and mismatch handling. | **Complete** | Only schema 1.0 is accepted. Source/scope mismatches fail, missing source/scope qualifies the result, completeness controls absence certainty, and IDs are never fuzzily reconciled. Covered by focused comparison tests. |
| 2. Added, removed, changed node and relationship records with before/after evidence. | **Complete** | Exact schema 1.0 object properties and relationship endpoint/type/provenance records are compared by stable IDs. Unsupported relationship types fail input validation. |
| 3. Candidate path/finding impact and incompleteness. | **Complete with limits** | Bounded searches run independently when compatible IDs exist. Returned paths, known omitted candidates, incomplete searches, and finding changes remain distinct. Comparison is full recomputation and cannot establish live-state or security changes. |
| 4. Deterministic bounded JSON output and CLI. | **Complete** | `lattice compare` emits deterministic schema 1.0 JSON under the existing 32 MiB cap. Installed-wheel smoke test passed from outside the source tree. |
| 5. Tests, docs, and report compatibility. | **Complete** | [snapshot-comparison.md](snapshot-comparison.md) describes the contract. The full source suite passed 142 tests on CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1. Ruff lint/format, strict mypy (11 source files), and dependency consistency passed on all five; input schema 1.0 and report schema 1.1 remain unchanged. |

### Milestone 11 — Investigation & Remediation Intelligence (complete with documented limits)

**Purpose:** organize existing evidence-linked findings for analyst review and show bounded hypothetical effects of reviewing represented membership records.

| Acceptance criterion | Status | Evidence / remaining work |
| --- | --- | --- |
| 1. Deterministic evidence-based case grouping. | **Complete with heuristic limits** | Connected components use shared relationship IDs or intermediate object IDs; cases explicitly disclaim common-root-cause proof. |
| 2. Explainable prioritization and stable tie-breaking. | **Complete with heuristic limits** | Score factors are provenance fraction, distinct returned evidence paths, and analysis completeness; missing attributes are not imputed. This is a review ordering, not a risk score. |
| 3. Evidence traceability and uncertainty. | **Complete** | Cases and candidates link findings, relationships, provenance where available, and returned paths; omitted paths stay separate. |
| 4. Bounded remediation candidates and hypothetical path/finding effects. | **Complete with limits** | Up to 20 returned-evidence `member_of` relationships are removed one at a time from copied graphs; each rerun is capped at 100 paths and 10,000 expansions. Effects are marked hypothetical, never verified. |
| 5. CLI, deterministic report, tests, and documentation. | **Complete** | `lattice investigate` emits schema 1.0 with embedded report 1.1 and uses the existing output cap. [investigation.md](investigation.md) documents the behavior. The full source suite passed 142 tests on CPython 3.11.17 through 3.15.1; CLI and report-schema smoke tests passed on the dependency-resolved wheel. |

M10 and M11 are complete for their documented input and analysis scope. Final packaging evidence: `uv build --no-build-isolation --wheel` succeeded using the available local setuptools 78.1.1; the resulting wheel installed with dependency resolution offline in the existing clean CPython 3.15.1 environment. `uv pip check`, CLI help/version, validate, analyze, report schema 1.1, compare schema 1.0, and investigate schema 1.0 (embedding report schema 1.1) passed. The wheel contains package code and distribution metadata only. No new dependency was added. This is engineering validation, not release approval or real-world domain validation. M10/M11 add neither security-transition semantics nor automatic remediation.

## Post-M11 security and capability assessment (2026-10-29)

This section separates evaluated future work from implemented behavior. No
provenance-schema, portable-archive, PWA, or enrichment feature was added in
this pass.

### Evidence provenance

The current schema already preserves `provenance.source_record_id`,
`provenance.source`, exact relationship IDs, endpoint IDs, analysis mode,
returned paths, assumptions, and a canonical input SHA-256 fingerprint. The
`investigate` output embeds report schema 1.1 and retains that evidence. This is
enough to distinguish supplied records from modeled paths for the current
single-file workflow.

It does **not** support acquisition timestamps, SHA-256 hashes of evidence
files, analyst observations, separate interpretation/confidence fields, related
resources, or verification history. Adding those fields directly to schema 1.0
would change the strict input contract and would be ambiguous without an
evidence-file ingestion model. Recommendation: if this is pursued, define an
additive schema 1.1 or a separate versioned evidence manifest with explicit
optional fields, validation, migration tests, and a clear observed-fact versus
analyst-conclusion separation. Do not silently reinterpret existing provenance
fields.

### Portable investigation exports

`lattice investigate` already emits deterministic, versioned JSON containing
the embedded report, findings, evidence paths, provenance, uncertainty, and
bounded hypothetical review actions. This is the smallest portable export that
fits the current architecture; it is local and exports exactly the supplied
dataset. A Markdown renderer would be a presentation change, not a new security
boundary.

An archive containing evidence files is **not** justified yet: the input model
has no evidence-file references, and adding ZIP handling would require filename
and path-traversal validation, size limits, manifest validation, hash
verification, and a rule that imported content is never executed or rendered as
HTML. Recommendation: defer an archive until evidence-file ingestion exists.
If implemented, use a versioned manifest, include only authorized resources,
hash every included file, reject absolute/`..` paths and duplicate entries, cap
archive and expansion sizes, and keep import read-only.

### Offline-first / PWA

There is no React frontend, web server, or browser application in this
repository, so PWA installation, service-worker caching, logout cleanup,
shared-device persistence, and conflict resolution are not applicable. If a UI
is added, cache only static application assets by default, never authenticated
research data, and document explicit local-storage, logout, and conflict
semantics.

### IOC enrichment

The application is offline and makes no network requests. An enrichment
interface for IP addresses, domains, and file hashes would be a new trust
boundary and data-sharing decision. If added, it must be optional, explicit
about what is sent to which source, attributable and timestamped, usable
without paid API keys, and non-essential to core analysis. Do not add
autonomous scanning, exploitation, or unrestricted command execution.

### Recommended next steps, ranked

1. Run the new CI workflow on the repository host and fix any environment-only
   failures; keep the Python 3.11–3.14 matrix and read-only permissions.
2. Add a reviewed dependency lock/constraints file and release SBOM/signing;
   keep `pip-audit` as a detection control.
3. Add an optional evidence manifest (versioned, additive) only when a concrete
   analyst workflow needs file-level hashes or acquisition timestamps.
4. Add a Markdown investigation renderer if analysts need human-readable
   portability; reuse the existing investigation report rather than creating a
   second evidence model.
5. Consider an archive export only after evidence-file references and
   authorization filtering exist.
6. Revisit PWA and IOC enrichment only with a frontend or an explicit,
   reviewed data-sharing requirement.

## Traceability to prior roadmap numbering

The former independent-evaluation, relationship-semantics, and performance baseline workstreams are consolidated into M7. Snapshot comparison is now M10. Export interoperability remains in M8 and release work remains in M9 with their prior statuses unchanged. Incremental analysis remains deferred pending measured need and differential correctness evidence. M11 covers evidence-based investigation grouping, review ordering, and bounded hypothetical membership review; it adds no security-transition semantics or automatic remediation.

Broader relationship semantics and calibrated confidence remain gated by authoritative evidence and independent evaluation; do not infer confidence from path length, graph topology, or comparator agreement.

## Cross-cutting constraints

- Keep Python and the modular local CLI/library architecture. Do not add a GUI, live collector, database, service, native extension, or dependency without a demonstrated requirement and benchmark.
- Preserve working behavior and stable report contracts unless a reviewed migration is needed.
- Maintain offline-first operation and local handling of potentially sensitive exports.
- Treat BloodHound as a named comparator and possible source format, not as ground truth or a specification.
- Keep Lattice distinct from LISA and Arsenal; see [project-scope.md](project-scope.md).
