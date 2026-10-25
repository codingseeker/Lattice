# Relationship semantics — schema version 1.0

Relationships are typed evidence records, not generic privilege edges. Version 1.0 accepts `member_of` only. It records direct membership from a user, group, or computer identified by `source_id` to a group identified by `target_id`. Validation requires both endpoint objects and checks these endpoint types. Optional provenance points to a source record or describes its origin; Lattice does not verify that provenance.

Keep these interpretation levels distinct:

1. **Observed relationship:** a record accepted by validation, identified by its relationship ID and optional provenance. Acceptance verifies structure and references, not truth or freshness.
2. **Structural path:** a directed chain of records found in a normalized graph. Structural mode may traverse any edge type present in that graph.
3. **Membership-context path:** a non-empty chain whose every edge is the allowlisted `member_of` type, in its recorded direction. This is supported as membership context only.
4. **Unknown relationship semantics:** a structural edge whose type has no reviewed membership-context policy, or an otherwise optional evidence property such as source provenance that is absent. It must not be upgraded into a supported security transition.
5. **Security-relevant transition:** none are implemented in schema 1.0. The current `member_of` policy does not model effective permissions, privileges, prerequisites, or access changes.
6. **Real-environment attack path:** always unverified. Lattice does not check live directory state or environmental conditions.

`AnalysisPath.interpretation` exposes these distinctions without changing the input or report schema. It reports structural connectivity, membership-context status (`supported`, `unknown`, or `not_applicable`), `security_transition="not_modeled"`, environment status `unverified`, and unknown conditions. Missing optional provenance does not invalidate the structural record, but is surfaced as an unknown. Zero-length source-to-self results are not relationship paths and have no membership-context support.

Schema 1.0 has no dataset completeness or observation-time fields. This milestone does not change the schema because current traversal does not require those fields and adding them would risk rejecting older strict consumers. A future version can add an optional snapshot observation block with source/format, observation time, and completeness state. A newer Lattice reader can continue accepting 1.0; older readers are not guaranteed to accept the newer schema version. Per-record timestamps should be added only if an identified source format supplies them.

The initial object types are `user`, `group`, `computer`, and `domain`. They are basic identity categories for the first contract, not an exhaustive AD taxonomy. The contract does not encode group nesting rules or all directory principals.

`member_of` is structural evidence and is not, by itself, an exploitable privilege. The graph builder represents it as a directed edge from member to group. It does not determine path eligibility or interpret membership as control. No type in version 1.0 establishes delegation, ACL rights, or environmental preconditions. Unknown types are fatal validation errors and cannot enter the accepted dataset.

A record in the input means only that the dataset represented that relationship. Validation establishes that the record is structurally supported and references declared objects; it does not establish that the relationship is current or true in a live domain. Any future path or finding must identify its supporting relationship record IDs and state its assumptions. Even a future modeled path will not prove that exploitation is possible.

Repeated source/target/type records with distinct relationship IDs are retained as separate keyed edges with a nonfatal warning and can produce distinct paths. Duplicate relationship IDs are fatal because they cannot provide unique edge keys. Cycles are retained without interpretation; simple path results never revisit a node. Future relationship types require a separate documented decision describing meaning, required evidence, direction, path contribution, assumptions, contextual dependencies, and remediation relevance before support is added.

## Path-analysis modes

- **Structural:** considers every edge in the supplied normalized graph, respecting edge direction. A result means only that a sequence of records connects the selected IDs.
- **Semantics-aware:** traverses the explicit allowlist, currently `member_of` only. It follows the recorded member-to-group direction and labels the result as membership context. It does not interpret membership as a privilege transition. Other graph edge types are excluded and returned with their relationship IDs and an exclusion reason.

The initial schema cannot represent permission details, effective rights, current state, or environmental preconditions. The policy therefore supports no conclusion about access, privilege escalation, or exploitability. “Semantics-aware” means policy-filtered traversal of documented relationship meaning, not security validation.

Graph construction represents input data; it does not establish that a relationship is current, accurate, or exploitable. The current bounded path analyzer enumerates structural or allowlist-filtered paths, but this connectivity does not establish privilege transitions or exploitability.

## Finding interpretation

The only current finding category is `membership_path_review`. It is generated for a non-empty path of `member_of` records and asks a defender to verify current membership and actual target entitlements. Since the schema does not designate privileged groups or encode effective permissions, severity remains unassessed and priority remains context-required. Confidence in a security interpretation is limited even when the path is directly traceable to records. The finding is not a privilege-escalation verdict.

Alternative paths with the same source, target, mode, and relationship-type set are grouped into one finding; every distinct ordered relationship sequence is retained as evidence. Different modes, source/target pairs, or relationship-type sets remain separate. Recommendations are conditional: inspect current membership, target access, provenance, ownership, and dependencies before changing anything, then verify through the authoritative directory and a fresh export.
