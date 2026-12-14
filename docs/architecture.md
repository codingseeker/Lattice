# Architecture and design reassessment

## Current implementation

Lattice is an offline Python package and CLI for local JSON datasets and supported SharpHound collection files. Its current flow is:

`local collection JSON/ZIP → bounded SharpHound normalization or strict Lattice JSON validation → NetworkX MultiDiGraph → bounded path enumeration and reviewed direct membership rule → evidence-checked findings → optional snapshot comparison / investigation transforms → independent local report rendering`

The modules also include `workspace`, `sharphound`, `rules`, `lifecycle`, and `casework`. There is no service, database, live collector, GUI, or network integration (`interop` performs local-file export only). Runtime dependencies are NetworkX, Pydantic, and Typer; pytest, Ruff, mypy, and NetworkX stubs are development dependencies. ReportLab is optional for local PDF rendering. Declared support is Python 3.11+; the historical matrix results and current Git baseline remain as recorded at their verification dates.

| Capability | Status in this checkout |
| --- | --- |
| Versioned local input contract and validation diagnostics | Implemented: schema 1.0 JSON; `user`, `group`, `computer`, `domain`; `member_of` plus typed ACL, replication, computer, session, and delegation records |
| Private local workspace and collection ingestion | Partial: private XDG application directories; SharpHound format-version-5/6 category JSON/ZIP import; IDs, names, types, direct membership, selected ACEs, computer relationships, and delegation are retained; a SHA-256 source manifest preserves input identity but raw source records are not persisted |
| Persistent JSON lifecycle | Partial: stable dataset and snapshot identities in an additive registry; multiple snapshots per dataset; investigation status/notes/history; dataset and run associations; analyst finding annotations; recorded report/investigation provenance with explicit reproducibility status; `doctor` integrity checks. SQLite, deletion/retention workflows, multi-writer coordination, and multi-user authorization are absent. See [lifecycle.md](lifecycle.md). |
| Normalized graph and provenance | Implemented: keyed directed multigraph; repeated records with unique IDs retained and warned; per-edge provenance preserved when supplied |
| Relationship semantics | Partial: structural traversal and typed path interpretation; nested membership, selected ACL rights, DCSync pairs, computer relationships, and delegation observations have versioned review rules; effective permissions, token construction, ADCS, Group Policy, trusts, and unmodeled ACE rights remain unmodeled |
| Path analysis | Implemented, bounded: deterministic DFS of simple paths; parallel relationship records remain distinct; limits and truncation are reported |
| Findings and confidence | Partial: membership review, privileged-group membership, ACL, computer-relationship, delegation, and unconstrained-delegation property findings; evidence is linked; severity is unassessed, confidence is limited, and priority requires context; labels are not empirically calibrated scores |
| Report output | Partial: JSON, terminal, self-contained HTML, Markdown, formula-protected CSV, and optional local PDF; size-limited, atomic file writes |
| Resource hardening | Implemented: input, nesting, collection, graph, traversal, diagnostics, and output bounds; see [hardening.md](hardening.md) |
| Local security controls | Implemented: escaped terminal diagnostics, owner-only atomic output writes, non-regular destination refusal, symlink non-following, focused security regression tests, and CI dependency/secret checks; see [threat-model.md](threat-model.md) and [hardening.md](hardening.md) |
| Synthetic performance measurement | Refreshed local baseline: six report-schema-1.1 star/branching workloads with stage timing, Python allocations, fresh-process RSS, report bytes, returned/omitted path counts, and output-cap status; no comparative claims |
| Independent scenario evaluation | Implemented against a hand-authored synthetic catalog; bounded implementation-consistency audit and corrections are recorded; no separate human/domain review or real-world accuracy is claimed |
| Snapshot identity and comparison | Implemented, qualified: stateless schema 1.0 comparison; stable IDs only; source/scope metadata is required for identity/path comparison; completeness assertions qualify additions/removals; canonical content fingerprints expose same-label content differences |
| Investigation grouping and prioritization | Implemented, limited: evidence-overlap cases and deterministic review-queue heuristic; no risk score |
| Remediation impact | Implemented, hypothetical and bounded: one-at-a-time `member_of` removal on copied graphs for returned-path evidence only; max 20 candidates, 100 paths, 10,000 expansions per hypothesis; never verified |
| Incremental analysis | Absent; full analysis is the only current behavior |
| BloodHound-compatible export | Complete for export-only generic OpenGraph JSON, CE v9.8.0 (2026-10-26); `lattice.interop` + CLI `lattice export`; live CE ingest remains UNVERIFIED |
| Independent ground-truth evaluation / comparative metrics | Absent; current tests verify implementation cases but are not a representative quality benchmark |

M7 is closed with documented environment and scope limits. M10 provides schema 1.0 snapshot comparison without changing the input contract; M11 provides evidence-overlap investigation groups, an explainable review-queue heuristic, and bounded hypothetical membership review. Both passed their supported-version regressions and documented acceptance checks. M8's export-only OpenGraph adapter for CE v9.8.0 is implemented, tested, and documented after exact tag-pinned schema/NOTICE verification (see [interoperability.md](interoperability.md)); live CE ingest remains explicitly UNVERIFIED. The current suite contains 346 collected tests (345 passed, one privileged device-node test skipped) in the repository environment on CPython 3.14.8; see [release-checklist.md](release-checklist.md) for the exact command output and date. Earlier records of 118/142/161/211 tests describe superseded suite states at their verification dates. A wheel built previously and its CLI commands were smoke-tested outside the source tree; a fresh re-verification is recorded in [release-checklist.md](release-checklist.md). M9 remains in progress pending release-owner residual-risk acceptance and other release-specific review. No comparative superiority or real-world AD correctness claim is supported.

## Design direction

### Evidence and relationship semantics

Keep source observations distinct from derived transitions. The canonical record should retain source system and format/version, source record identity, source timestamp or snapshot identity when available, original relationship type and direction, and any transformation applied by an adapter. Missing provenance must remain missing; import must not invent it. Staleness is unknown unless a source timestamp or comparison can support a conclusion.

Represent each supported path contribution as a reviewed semantic rule with explicit input relationship types, direction, endpoint constraints, prerequisites, evidence requirements, exclusions, assumptions, and rationale. A rule may produce a candidate transition only when its prerequisites are supported. Unsupported or incomplete evidence must lead to an exclusion, unresolved state, or clearly qualified result rather than an inferred edge. `member_of` currently supports structural connectivity only; it is not a privilege transition.

Findings should carry the exact ordered relationship evidence and rule identifiers used, source snapshot context, assumptions, exclusions, and unresolved conditions. Keep observed evidence, modeled path, security impact, severity, and confidence as separate concepts. Do not present confidence as a probability until it is calibrated against independently labeled outcomes. Preserve the present unassessed/limited/context-required semantics until there is defensible evidence to revise them.

The additive `AnalysisPath.interpretation` property classifies a returned path as structurally connected, reports whether it is supported as membership context only, marks security transitions `not_modeled`, marks environment verification `unverified`, and lists unknown conditions such as absent provenance. It does not add fields to input schema 1.0. Report schema 1.1 separates `analysis.returned_paths` from `analysis.known_omitted_candidates`; the latter is populated only when traversal assembled a specific candidate and then hit the path-result cap. A generic expansion-cap stop remains incomplete without fabricated candidate evidence. Findings are generated only from returned paths. The exact labels and boundary cases are defined in [relationship-semantics.md](relationship-semantics.md) and [reporting.md](reporting.md).

### Deterministic, bounded analysis

Preserve the current stable identifiers, sorted traversal, simple-path behavior, explicit truncation, and per-edge evidence as compatibility invariants. Define canonical ordering and serialization for any new rule or finding fields. Bound input bytes and shape before expensive model construction; bound graph size, path length, returned path count, relationship expansions, and report bytes. Ensure hitting a cap is distinguishable from a complete negative result. Avoid retaining duplicate full-size intermediate representations when measurements show they dominate memory.

The current limits are safety ceilings rather than throughput promises. The current parser accepts at most 10 MiB and 100,000 objects and relationships each; analysis limits graphs to 100,000 nodes and edges, path length to 32, returned paths to 10,000, and relationship expansions to 1,000,000. Defaults are lower. Report output is limited to 32 MiB. These limits may need adjustment only from measured workloads and explicit compatibility review.

### Snapshot comparison and incremental analysis

First model immutable local snapshots with stable snapshot IDs, source metadata, and canonical record digests. Compare records by stable source/object/relationship identity and report added, removed, changed, and indeterminate records. A record missing from an incomplete snapshot is indeterminate, not removed. Keep comparison stateless and file-based initially; persistence is not justified yet.

Incremental analysis is a later optimization. Start from deterministic full recomputation and treat it as the oracle. If profiling justifies incremental work, define dependency/invalidation boundaries from changed objects, relationships, and semantic rules; compare incremental output with a complete recompute after every benchmark case. Do not add caches or persistent graph state before there is a measured workload, an invalidation proof strategy, and a demonstrated resource benefit.

### Resource and dependency strategy

- Keep processing offline and local by default. Do not contact a directory, upload input, or add telemetry.
- Stream or preflight file size and structural counts where practical, then avoid repeated whole-dataset copies. Bound diagnostic accumulation and reject excessive nesting before recursive parsing.
- Use explicit CPU work budgets and deterministic early-stop reporting. Path enumeration remains potentially exponential even with simple paths, so document its scope and limits.
- Measure peak memory, ingestion time, analysis time, and output size on multiple sparse and branching shapes; a star graph alone cannot characterize worst cases.
- Retain NetworkX, Pydantic, and Typer only while each serves a clear current role. Evaluate replacement/removal by measured end-to-end cost and maintenance burden; do not introduce dependencies for hypothetical future formats or optimization.
- Treat datasets and reports as sensitive. Local execution is not encryption; filesystem access controls remain the operator's responsibility.

## Synthetic scenario evaluation and benchmark

`fixtures/scenarios/catalog.json` records literal expected diagnostics, ordered node and relationship-ID paths, provenance references, unknown conditions, and the reason for each synthetic case. Tests compare the implementation against those labels; the evaluator does not generate expected labels from Lattice. Cases cover accepted membership, unsupported input and graph-only edge types, disconnection, alternatives, cycles, repeated and conflicting identities, dangling references, absent provenance, malformed/deep/oversized input, and path truncation. The catalog is independently specified relative to the code, but a separate human review has not been performed. It is not representative AD ground truth.

For each dataset and named revision, report:

- **Correctness:** exact edge-evidence/path assertions and invariant failures, including false paths caused by unsupported transitions.
- **Precision and recall:** `python benchmarks/evaluate_scenarios.py` scores exact ordered relationship-ID paths per scenario and target separately for structural and membership-context modes. Invalid inputs and truncated searches are excluded from path denominators; unknown conditions are neither positive nor negative; duplicate edge IDs invalidate a case, while repeated records with distinct IDs remain distinct paths. Findings are grouped separately from paths: duplicates are not scored as repeated findings, and every grouped path must retain its evidence. Security-transition precision/recall is not evaluable because no security transition rules exist.
- **Peak memory:** process peak RSS in a fresh process for comparable runs; keep `tracemalloc` as an additional Python-allocation measure, not as total memory.
- **Ingestion time:** read, parse, validate, and normalize each dataset; state whether file I/O is included.
- **Analysis time:** separately measure graph construction and query analysis; report medians and dispersion over repeated isolated runs.
- **Incremental performance:** only after snapshot/incremental work exists, compare full and incremental recompute on the same ordered snapshot changes, including correctness equality, time, and peak memory at several change fractions.

`python benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --shapes star,branching --repeats 3` generates deterministic workloads. It reports stage and end-to-end median times without tracing, separate `tracemalloc` peaks, and per-workload high-water RSS from an uninstrumented fresh process. It records Python/platform/dependency versions, limits, counts, path completeness, and report sizes. The workload is small and synthetic; it does not cover dense graphs, adversarial branching at scale, or real exports. Record raw output when establishing future baselines. Publish no superiority statement unless the same disclosed inputs, correctness criteria, and resource conditions are used for both tools. BloodHound is not the ground-truth oracle.

## Revised Milestone 7 status and close condition

The authoritative finite acceptance criteria and status are in [roadmap.md](roadmap.md). Exact-at-limit/one-over tests for input bytes, JSON nesting, object count, and relationship count and one rerun of the documented six star/branching workloads against report schema 1.1 are complete; details are in [release-checklist.md](release-checklist.md) and [hardening.md](hardening.md). No latency or RSS target is set; optimization is not a gate unless the benchmark violates an explicit bound or a target is agreed.

Report schema 1.1 separates returned paths and known omitted candidates; tests check schema version, candidate evidence, finding exclusion, deterministic results, and output-size rejection. The benchmark also records the number of returned and known omitted candidates and verifies generated report sizes against the 32 MiB cap. This is the bounded compatibility/size check for M7; an exhaustive external-consumer matrix is not required. Milestone 7 does not require complete security-transition semantics, separate human/domain review, snapshot comparison, or incremental analysis. These are recorded limitations, not open-ended review gates.

## Architectural risks

- **False attack paths:** graph connectivity can be mistaken for a sequence of viable privilege transitions. Require explicit rules and evidence prerequisites; label structural paths accurately.
- **Unsupported relationship semantics:** unknown or ambiguous edges must not be silently traversed as control. Keep an allowlist with reviewable exclusions and test negative cases.
- **Stale evidence:** current records do not establish current directory state. Carry source/snapshot time and expose unknown age; never imply freshness without evidence.
- **Incomplete datasets:** missing records in partial exports can produce false negatives and false removals. Model coverage and indeterminate states explicitly.
- **Misleading confidence:** current `limited` is a qualitative caution, not calibrated probability. Do not turn it into a numeric score without independent labels and calibration.
- **Combinatorial resource growth:** simple-path counts can grow exponentially; enforce CPU, output, and memory-aware bounds and report incompleteness.
- **Interoperability drift and licensing:** upstream formats and terms may change. Pin adapter scope to reviewed versions, preserve raw identifiers and lineage, and review legal/attribution conditions before implementation.
- **Incremental invalidation errors:** stale derived findings can persist after local changes. Full recomputation remains the oracle, and incremental output must be checked against it.
- **Comparator bias:** parity with a well-known tool is not correctness. Build Lattice labels independently and explain differing semantics before interpreting comparative metrics.

## Existing module responsibilities

- `lattice.cli`: Typer arguments and user-facing errors.
- `lattice.input` / `lattice.models`: bounded parsing, strict version 1.0 models, cross-record validation, and diagnostics.
- `lattice.graph`: public boundary validation and normalized keyed directed multigraph construction.
- `lattice.analysis`: bounded deterministic path queries over the current graph representation.
- `lattice.findings`: analysis-result validation, evidence-linked membership review findings, and report model construction.
- `lattice.reporting`: deterministic serialization, terminal rendering, size checks, and atomic local writes.

Keep these as ordinary Python modules unless a measured change warrants a new boundary. The BloodHound export adapter (`lattice.interop`; see also the module list at the top) is isolated from core analysis and maps only validated input/evidence records; it must not make imported/exported relationships imply security transitions.
