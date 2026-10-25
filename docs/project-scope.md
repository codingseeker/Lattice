# Project scope and boundaries

## Lattice

Lattice's long-term objective is a lightweight, high-quality, evidence-aware Active Directory attack-path analysis engine that demonstrates value in selected, measurable dimensions. BloodHound is a benchmark and possible interoperability target, not a specification or source of ground truth. Lattice must not claim comparative superiority without reproducible results on equivalent tasks, versions, datasets, and resource conditions.

The current implementation validates local schema 1.0 JSON, normalizes supported objects and `member_of` records into a directed multigraph, enumerates bounded structural or allowlist-filtered paths, and emits evidence-linked membership review findings and deterministic reports. M10 adds local snapshot comparison with explicit identity and completeness uncertainty. M11 groups existing findings, orders analyst review with a disclosed heuristic, and estimates hypothetical membership-record removal effects on bounded candidate paths. Membership connectivity remains not a modeled privilege transition or proof of exploitability. Incremental analysis, broader transition rules, and BloodHound-compatible export remain unimplemented; the export-only CE v9.8.0 proposal is approved in principle but blocked on exact target schema and notice verification. See [roadmap.md](roadmap.md), [architecture.md](architecture.md), [snapshot-comparison.md](snapshot-comparison.md), and [investigation.md](investigation.md).

## Neighboring projects

| Project | Verified responsibilities from local source | Potential overlap with Lattice | Boundary / possible reuse |
| --- | --- | --- | --- |
| LISA (`../lisa`) | Go Linux host security auditing and forensic triage; filesystem/configuration detectors, findings, risk prioritization, correlation and reports. Its README explicitly says it is not an AD tool. | Explainable findings, prioritization, offline CLI/reporting conventions. | Keep Lattice's AD relationship model and graph analysis separate. Reuse general design lessons only; no code dependency is justified. |
| Arsenal (`../arsenal`) | Python security toolkit spanning scoped recon, CTF, filesystem/forensics, secrets, HTTP/TLS, surface inventory, and combined assessment. | Python packaging, CLI, structured findings, and some read-only security analysis. | Keep Lattice focused on offline AD graph reasoning; avoid generic scanners and network recon. Packaging conventions may inform choices, but no runtime coupling is needed. |

These descriptions are based on source and documentation present in sibling directories. Neither neighboring project is modified by Lattice work. Keep Lattice focused on offline AD relationship evidence and graph reasoning; it should not grow into LISA's Linux host auditing or Arsenal's general-purpose security toolkit. This workspace has no usable Git repository metadata, so branch, commit history, and working-tree status are unavailable.

## Explicit exclusions

Live domain enumeration or controller interaction; exploitation or execution of a path; credential collection or theft; persistence; automated lateral movement; payloads or evasion; unrestricted network scanning; cloud processing; ungrounded AI-generated paths; and claims that a modeled path proves exploitability.

BloodHound-compatible export is future work only. The export-only OpenGraph target is CE v9.8.0, approved in principle; exact versioned schema and applicable licensing/attribution review must pass before implementation. No import or synchronization is in scope.

## Reuse candidates

General CLI, packaging, documentation, and finding-reporting patterns can be learned from neighboring projects. No shared library or cross-project dependency is warranted for the MVP.
