# Investigation and remediation review (M11)

`lattice investigate INPUT --source ID --target ID [--target ID ...]` runs the existing bounded analysis and emits `investigation_schema_version: "1.0"`. The document embeds the unchanged report schema 1.1, then adds deterministic investigation cases, review-queue ordering, and bounded hypothetical relationship-removal estimates.

## CLI output contract

`INPUT` may be `-` to read the dataset from standard input. On success without `--output`, `investigate` writes exactly one investigation JSON document to standard output. Input warnings and errors go to standard error, so they cannot corrupt that document. Malformed or invalid input exits with status `2`, writes diagnostics to standard error, and writes no partial JSON to standard output. Successful runs exit with status `0` even when warnings are reported.

With `--output PATH`, the JSON document is written to `PATH` using the atomic, non-overwriting write path described in [reporting.md](reporting.md), and standard output receives only a short confirmation line. Warnings and errors still go to standard error. `--force` is required to replace an existing output file and is rejected with status `2` when used without `--output`. Serialization, output-size, and output-write failures exit with status `2` and report the error on standard error.

## Investigation grouping

Findings are connected into cases when returned-path evidence shares an exact relationship ID or an intermediate object ID. Source and target endpoints alone do not join cases. Groups are connected components, so overlap can join several findings transitively. Case IDs are SHA-256-derived from sorted finding IDs. This is an evidence-overlap heuristic; it does not establish one root cause.

## Review-queue ordering

Each case receives an integer attention score:

```text
min(30, 5 × distinct returned evidence paths)
+ round(20 × distinct supporting relationships with provenance / distinct supporting relationships)
+ 20 when the path analysis completed, otherwise 0
```

Scores of 45 or higher receive `higher_review_queue`; other cases receive `standard_review_queue`. Cases sort by score descending and case ID ascending. The report exposes every factor. Missing provenance contributes no provenance points; missing asset sensitivity, business impact, permissions, and exploitability are not imputed. This score orders review work only. It is not a risk score, probability, severity, or privilege assessment.

## Remediation review candidates

For each `member_of` relationship in returned finding evidence, Lattice proposes that an authorized reviewer verify whether the represented record is current and necessary. A candidate links the relationship, provenance if present, and each supporting returned path. Known omitted candidates never become returned-path finding or remediation evidence.

At most 20 relationship hypotheses are evaluated, in sorted relationship-ID order. For each, Lattice removes only that edge from a copied in-memory graph and reruns the same query with at most 100 paths and 10,000 expansions. The original dataset and `AnalysisResult` are unchanged. A hypothetical difference is called comparable only if both analyses completed. Results include affected returned path signatures, hypothetical finding IDs no longer present, new finding count, any known omitted hypotheses, and an explicit `verified_effect: false`. Incomplete analysis produces an indeterminate impact result and no claimed affected-path list. This is not a simulation of directory permissions, change feasibility, business impact, or real remediation effectiveness.

Potential service or application disruption and missing authority/current-state context are reported for each candidate. Lattice does not modify directory objects, configurations, or permissions. Reports use the existing 32 MiB output limit.

## Limitations

Only evidence represented in the current schema and returned paths is used. Security transitions, effective permissions, exploitability, asset criticality, business impact, and calibrated confidence are not modeled. Synthetic tests verify implementation behavior only, not correctness in a live Active Directory environment. See [reporting.md](reporting.md), [relationship-semantics.md](relationship-semantics.md), and [threat-model.md](threat-model.md).
