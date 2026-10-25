# Threat model

## Assets and trust boundaries

Inputs and generated reports may contain sensitive identity names, object identifiers, and organizational structure. Files are untrusted at the parser boundary. Lattice runs locally and offline; it does not authenticate to or contact a directory service.

## Risks and mitigations

- **Misuse as an attack guide:** output could be repurposed operationally. Keep the product analytical and defensive; do not implement execution, credential access, or movement functions.
- **Misleading conclusions:** users may read a graph path as a confirmed exploit. Label input evidence, modeled inference, assumptions, and risk separately; state that exploitability is unconfirmed.
- **Malformed or malicious input:** malformed JSON, invalid references, deeply nested documents, and hostile strings could cause crashes or confusing output. Lattice bounds input size and JSON depth, rejects invalid Unicode scalar values, uses strict schemas, and caps diagnostics. Terminal output includes data originating in input; review it as untrusted text when piping it to other tools.
- **Resource exhaustion:** oversized files, dense graphs, cycles, or combinatorial path counts may consume excessive CPU or memory. Lattice limits input to 10 MiB, datasets to 100,000 objects and relationships each, analyzed graphs to 100,000 nodes and edges each, and path enumeration by length, count, and expansions. Reports are capped at 32 MiB. Full values are listed in [hardening.md](hardening.md).
- **Sensitive data exposure:** exports and reports may reveal identities and permissions. Process local files only, avoid unnecessary fields in output, and do not include real data in fixtures.
- **Offline-analysis blind spots:** exports can be stale, incomplete, or semantically ambiguous; environmental controls and runtime state are absent. Report these limitations and require human validation.

## Residual limitations

No live environment verification, authorization context, or exploit validation is part of the MVP. Prioritization is a documented triage aid, not a universal risk score. The tool does not encrypt input or output files; filesystem permissions and handling remain the operator's responsibility.
