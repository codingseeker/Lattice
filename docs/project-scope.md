# Project scope and boundaries

## Lattice

Lattice's long-term objective is a lightweight, high-quality, evidence-aware Active Directory attack-path analysis engine that demonstrates value in selected, measurable dimensions. BloodHound is a benchmark and possible interoperability target, not a specification or source of ground truth. Lattice must not claim comparative superiority without reproducible results on equivalent tasks, versions, datasets, and resource conditions.

The current implementation validates local schema 1.0 JSON, normalizes supported objects and `member_of` records into a directed multigraph, enumerates bounded structural or allowlist-filtered paths, emits evidence-linked membership review findings and deterministic reports, and exports a generic BloodHound OpenGraph JSON payload (`lattice export`, CE v9.8.0 target). M10 adds local snapshot comparison with explicit identity and completeness uncertainty. M11 groups existing findings, orders analyst review with a disclosed heuristic, and estimates hypothetical membership-record removal effects on bounded candidate paths. Membership connectivity remains not a modeled privilege transition or proof of exploitability. Incremental analysis and broader transition rules remain unimplemented. The export-only CE v9.8.0 adapter is implemented after exact tag-pinned schema/NOTICE verification; live CE ingest and any import/synchronization remain out of scope until separately decided and verified. See [roadmap.md](roadmap.md), [architecture.md](architecture.md), [interoperability.md](interoperability.md), [snapshot-comparison.md](snapshot-comparison.md), and [investigation.md](investigation.md).

## Neighboring projects

| Project | Verified responsibilities from local source | Potential overlap with Lattice | Boundary / possible reuse |
| --- | --- | --- | --- |
| LISA (`../lisa`) | Go Linux host security auditing and forensic triage; filesystem/configuration detectors, findings, risk prioritization, correlation and reports. Its README explicitly says it is not an AD tool. | Explainable findings, prioritization, offline CLI/reporting conventions. | Keep Lattice's AD relationship model and graph analysis separate. Reuse general design lessons only; no code dependency is justified. |
| Arsenal (`../arsenal`) | Python security toolkit spanning scoped recon, CTF, filesystem/forensics, secrets, HTTP/TLS, surface inventory, and combined assessment. | Python packaging, CLI, structured findings, and some read-only security analysis. | Keep Lattice focused on offline AD graph reasoning; avoid generic scanners and network recon. Packaging conventions may inform choices, but no runtime coupling is needed. |

These descriptions are based on source and documentation present in sibling directories. Neither neighboring project is modified by Lattice work. Keep Lattice focused on offline AD relationship evidence and graph reasoning; it should not grow into LISA's Linux host auditing or Arsenal's general-purpose security toolkit. Git metadata is available in this workspace (branch `main`; commit `1b7599a8a13d` at the 2026-10-26 audit), so branch, commit history, and working-tree status are established with `git status`/`git diff` rather than assumed unavailable.

## Explicit exclusions

Live domain enumeration or controller interaction; exploitation or execution of a path; credential collection or theft; persistence; automated lateral movement; payloads or evasion; unrestricted network scanning; cloud processing; ungrounded AI-generated paths; and claims that a modeled path proves exploitability.

BloodHound-compatible export is implemented for the export-only generic OpenGraph JSON target CE v9.8.0 (verified at tag `v9.8.0`, commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`, Apache-2.0, no NOTICE file; see [interoperability.md](interoperability.md)). Export writes only a local file; a running CE instance was not available, so live CE ingest remains UNVERIFIED and no ingest-compatibility claim is made. BloodHound import/synchronization is not in scope.

## Reuse candidates

General CLI, packaging, documentation, and finding-reporting patterns can be learned from neighboring projects. No shared library or cross-project dependency is warranted for the MVP.
