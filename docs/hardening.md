# Hardening and benchmark notes

## Enforced limits

| Area | Limit |
| --- | ---: |
| Input file or text | 10 MiB |
| JSON nesting | 128 levels |
| Integer component digits | 4,096 Lattice policy (fractional and exponent digits excluded); CPython's configured integer-conversion guard can be lower, and `0` disables that interpreter guard |
| Objects / relationships | 100,000 each |
| Metadata per object | 64 entries |
| Object identifier | 256 characters |
| Object name | 1,024 characters |
| Metadata key / string value | 128 / 2,048 characters |
| Provenance source | 2,048 characters |
| Validation diagnostics | 100, followed by an omission notice |
| Diagnostic location component or duplicate-key echo | 64 characters per component/key, plus an ellipsis marker |
| Escaped diagnostic text | 4,096 characters per location/message, plus an ellipsis marker |
| Analyzed graph | 100,000 nodes and 100,000 edges |
| Path length | default 8, maximum 32 |
| Returned paths | default 100, maximum 10,000 |
| Relationship expansions | default 100,000, maximum 1,000,000 |
| Serialized report, bundle, investigation report, or OpenGraph export | 32 MiB |
| SharpHound ZIP / JSON category limits | 256 MiB archive, 64 MiB per JSON file, 256 MiB total uncompressed, 2,048 ZIP entries, 200× ratio, 100,000 records/category |
| Workspace lifecycle entity / run JSON | 4 MiB per entity/registry/investigation; 40 MiB per recorded run |
| Investigation bundle caps | 100 snapshots, 500 runs/comparisons, 5,000 findings, 1,000 annotations |
| Workspace backup / manifest limits | 16 MiB manifest, 50,000 files, 512 MiB total backed-up bytes |

These are implementation safety bounds, not promises that every dataset at the maximum will fit available system memory. Analysis is bounded, and a result can report that its path or expansion cap was reached. The 64-character echo bound applies to Pydantic location components and duplicate-JSON-key text; semantic diagnostic messages can include object IDs up to the schema's 256-character limit.

## Input file policy

`lattice.input.parse_file` accepts only regular files. Directories, FIFOs, Unix
sockets, block devices, character devices, and other special files are rejected
with the `unsupported_input_type` diagnostic before their contents are read.

- Symlinks are followed, preserving the previous behavior. A symlink that
  resolves to a regular file is accepted; a symlink that resolves to a special
  file or directory is rejected like its target. A dangling symlink is an
  `input_read_error`.
- The path is inspected with `stat()` for an early diagnostic, then opened
  read-only with `O_NONBLOCK`, `O_CLOEXEC`, `O_NOCTTY`, and `O_BINARY` where the
  platform provides them. The opened descriptor is validated with `fstat()`
  before any bytes are read. Because the descriptor check is authoritative, a
  path replaced between the preflight check and the open cannot bypass the type
  check.
- `O_NONBLOCK` prevents a FIFO open from waiting for a writer. No read is issued
  until the descriptor is confirmed to be a regular file.
- The existing 10 MiB cap still applies. The descriptor's reported size is
  checked first, then a bounded read loop reads at most 10 MiB + 1 bytes, so a
  file that grows during the read cannot exceed the limit.
- Input paths remain caller-selected. The policy does not protect against a
  writable parent directory, a malicious symlink placed by another local user,
  or a regular file that changes contents during analysis.
- Portability: on a platform without `O_NONBLOCK`, `fstat()` still rejects
  special files after the open, but a path replaced with a FIFO between
  `stat()` and `open()` could wait during the open. The supported Linux
  environment provides `O_NONBLOCK`.
- Shell process substitution such as `<(command)` is a pipe rather than a
  regular file and is rejected. Materialize generated JSON into a regular file
  before passing it to Lattice. The explicit `-` input argument is the supported
  way to read a pipe or redirect: it reads bounded bytes from standard input
  rather than opening an arbitrary special file by path.
- SharpHound import executes nothing from the source and never persists raw
  source records, which can contain secret-bearing attributes. It stores the
  normalized dataset plus a SHA-256 source manifest (source file digest, byte
  count, and per-category digests) so the input identity remains verifiable.
  A normalized dataset that fails semantic validation is rejected before it is
  written, rather than imported and failing at analysis time.
- SharpHound normalization fails closed on malformed modeled data. A non-string
  `meta.type` is rejected instead of raising an uncaught type error; a
  non-string record `ObjectType` or a contradictory duplicate object type is
  counted and skipped instead of being coerced to the filename category; and a
  record whose type conflicts with an established object type contributes no
  memberships, ACEs, computer relationships, or delegation edges. Malformed
  optional `Properties`, `Members`, `PrimaryGroupSID`, ACE, computer-relationship,
  delegation, or display-name values (including whitespace-only or control-char
  identifiers) are counted in `invalid_records` and their evidence is omitted;
  they are never truncated, guessed, or silently converted.
- Verified real-world SharpHound export quirks handled cleanly under synthetic
  multi-file corpus testing (`tests/test_sharphound_corpus.py`):
  - UTF-8 BOM-prefixed JSON category files (`utf-8-sig`)
  - Empty category arrays (`"data": []`) and partial category archives
  - Mixed-case SIDs, UPNs, `ObjectType` / `RightName` strings, and missing optional fields
  - Explicit JSON `null` values in optional lists (`Members`, `Results`, `AllowedToDelegate`, `AllowedToAct`, `Aces`) treated as empty rather than counted as invalid records
  - Dangling or unresolved SID references materialized deterministically with placeholder object types and explicit provenance
  The `inspect` command labels `invalid_records` as records/entries skipped so the
  distinction is visible to the operator. These checks establish bounded
  handling against realistic synthetic SharpHound v5/v6 corpus fixtures, not
  live AD lab captures.

## Diagnostic and local-output safety

- Every diagnostic location and message is escaped when the diagnostic is constructed. C0/C1 terminal controls, Unicode bidi overrides, zero-width formatting characters, line/paragraph separators, and lone surrogates become printable `\xNN`/`\uNNNN` text, and the escaped result is capped at 4,096 characters with an ellipsis marker, so a hostile metadata key, duplicate field, or adversarial filesystem path cannot inject ANSI sequences, hide identifiers, forge or break report lines, flood a terminal/log, or break terminal encoding. Machine-readable JSON is not passed through this terminal escaper, so JSON data remains unchanged. This is defense in depth: terminal output is still untrusted text and should not be interpreted as a control channel.
- Report, comparison, investigation, and OpenGraph output files are written through an owner-only `0600` file inside a private staging directory (`0700`) and published relative to pinned parent and staging directory descriptors where the platform provides them. The staging directory is opened without following symlinks and verified from its descriptor to be owned by the effective UID with no group or other permissions. Without `--force`, descriptor-relative hard-link publication cannot replace an existing destination. With `--force`, an existing destination may be replaced only after the trust check, re-applied to the entry present at publication; an absent destination is created only with hard-link publication, so a concurrent creator wins rather than being replaced, even with `--force`.
- `--force` replacement of an existing destination is permitted only when the directory is not writable by group or other, or when it is a root-owned sticky directory, Lattice is not root, and the existing destination is owned by the effective UID. Replacement is refused in a group- or other-writable non-sticky directory, in a sticky directory owned by another non-root UID, in a sticky directory owned by the process UID, and for root in any group- or other-writable directory. A destination absent at initial inspection is never replaced, even with `--force`, and is created by hard link instead. The diagnostic recommends a dedicated output directory. The final rename is not type-conditional; the protection comes from pinned directories, hard-link creation for initially absent destinations, and the replacement trust gate, not from an atomic type check.
- The writer refuses to replace directories, devices, FIFOs, sockets, and other non-regular destinations, including with `--force`. A symlink destination is replaced as a link; its target is never written through. Replacing one hard-link entry leaves other links to the original inode unchanged.
- The trust gate uses POSIX mode bits and ownership. It cannot fully describe ACLs, NFSv4 ACLs, or every network-filesystem authorization model, and changes to ownership or ACLs during a write remain outside Lattice's control. Linux is the supported environment for these guarantees. Platforms without descriptor-relative primitives use an isolated path-based fallback that does not provide the same race protection; privileged or automated runs should use a dedicated output directory.
- Reports contain a canonical input SHA-256 fingerprint, not the input filesystem path. The fingerprint is an integrity aid, not a signature and not proof that the input was authentic.
- Diagnostic text can still contain schema-bounded object IDs, names, and provenance values. Treat generated files and terminal output as sensitive and review them before sharing.

## CI security gates

The repository CI workflow (`.github/workflows/ci.yml`) runs the test suite on Python 3.11–3.14, Ruff lint (including the `S` security rules), formatting, strict `mypy src tests`, `pip check`, `pip-audit` against the resolved environment, and checksum-verified `gitleaks` scans of Git history and the working tree. GitHub Actions are pinned to reviewed tag commits and the workflow has read-only `contents` permission. These checks reduce known classes of supply-chain and secret-exposure risk; passing them does not prove the application is secure, and CI does not replace the release checklist or human review.

## Synthetic pipeline benchmark

Run `python benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --shapes star,branching --repeats 3`. It reports uninstrumented median `perf_counter` time for parsing/validation, graph construction, path analysis, findings, report assembly, JSON serialization, and end-to-end processing. Python allocation peaks are measured in a separate `tracemalloc` run. Process high-water RSS is measured in a fresh, uninstrumented worker per workload and includes interpreter/import cost. End-to-end timing starts from an already generated in-memory JSON string and ends after JSON report serialization; generator and subprocess startup time are excluded. The script reports input/object/edge/report counts, paths/findings, limits, completeness, and truncation. It includes environment/dependency metadata, input hashes, and source-file fingerprints. Both scripts record the repository `HEAD` revision when Git metadata is available (`null` otherwise) and SHA-256 hashes of the source files listed in the fingerprint. The revision does not capture uncommitted or untracked working-tree state, and the hash covers only those listed files. No runtime dependency was added.

Reference run: CPython 3.14.8, Linux x86_64, NetworkX 3.7, Pydantic 2.13.5, Typer 0.27.2; three timing repeats. Times are milliseconds; memory is KiB. All six cases returned 10 paths and 10 findings, complete and not truncated.

| Shape | Groups / input objects | Input bytes | Parse ms | Graph ms | Analysis ms | Pipeline ms | RSS KiB | Pipeline Python allocation KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Star | 100 / 101 | 19,524 | 1.851 | 1.384 | 0.495 | 5.535 | 47,512 | 566 |
| Star | 1,000 / 1,001 | 194,124 | 18.337 | 12.324 | 4.010 | 49.760 | 51,820 | 4,575 |
| Star | 5,000 / 5,001 | 970,124 | 97.074 | 71.042 | 22.424 | 270.967 | 71,888 | 22,852 |
| Branching | 100 / 101 | 19,821 | 3.333 | 1.438 | 0.522 | 5.720 | 47,640 | 644 |
| Branching | 1,000 / 1,001 | 197,121 | 18.159 | 13.291 | 4.414 | 54.076 | 52,160 | 4,408 |
| Branching | 5,000 / 5,001 | 985,121 | 101.395 | 74.817 | 24.619 | 285.938 | 71,776 | 22,791 |

These are reproducible synthetic baselines, not optimization targets or real-world throughput/accuracy claims. Graphs are sparse; the branching case is a deterministic four-way membership tree and is not a dense or adversarial graph. RSS includes Python and imports. No BloodHound comparison was performed.

The post-report-1.1 rerun is stored at [milestone-7-report-1.1-performance.json](../benchmarks/results/milestone-7-report-1.1-performance.json). It used the same six generated input dimensions and three timing repetitions. Environment: CPython 3.14.8, Linux x86_64, NetworkX 3.7, Pydantic 2.13.5, Typer 0.27.2. The raw artifact includes source and input hashes, environment details, stage timings, Python allocation peaks, process high-water RSS, report bytes, returned paths, known omitted candidates, and the 32 MiB output-limit check.

| Shape | Groups / objects | Input bytes | Parse ms | Graph ms | Analysis ms | Pipeline ms | RSS KiB | Pipeline Python allocation KiB | Report bytes | Returned / known omitted | Under 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Star | 100 / 101 | 19,524 | 2.271 | 1.409 | 0.588 | 5.701 | 47,640 | 607 | 53,920 | 10 / 0 | Yes |
| Star | 1,000 / 1,001 | 194,124 | 18.186 | 12.643 | 5.137 | 49.959 | 51,844 | 4,575 | 53,921 | 10 / 0 | Yes |
| Star | 5,000 / 5,001 | 970,124 | 92.898 | 67.167 | 21.775 | 267.459 | 72,260 | 22,852 | 53,921 | 10 / 0 | Yes |
| Branching | 100 / 101 | 19,821 | 2.253 | 1.412 | 0.546 | 5.926 | 47,472 | 740 | 78,131 | 10 / 0 | Yes |
| Branching | 1,000 / 1,001 | 197,121 | 19.078 | 13.224 | 4.361 | 51.995 | 52,108 | 4,408 | 86,202 | 10 / 0 | Yes |
| Branching | 5,000 / 5,001 | 985,121 | 94.513 | 68.697 | 23.010 | 267.008 | 72,120 | 22,791 | 94,272 | 10 / 0 | Yes |

All six searches completed without truncation and produced ten findings. The old and new runs have the same synthetic workload dimensions and broad measurement method, but they were taken on different source/report revisions; timing differences must not be presented as a controlled regression or improvement. The refreshed reports stayed below the existing cap. No latency/RSS target is defined and no optimization was warranted by these measurements.

## Labeled scenario evaluation

Run `python benchmarks/evaluate_scenarios.py`. It compares exact ordered relationship-ID paths with `fixtures/scenarios/catalog.json`, scoring structural and membership-context modes separately. In the recorded run, structural paths had TP=9, FP=0, FN=0; membership-context paths had TP=8, FP=0, FN=0. Precision and recall are each 1.0 for both labeled sets. Six accepted, complete cases contribute; six rejected/not-evaluated cases and one truncated case are excluded. Security-transition metrics are not evaluable because the application implements no such transition rules. Unknown evidence labels are not counted as either positive or negative.

The catalog is authored independently of analyzer output but has not received separate human review. Scores show agreement with a small set of explicit synthetic cases only; they do not estimate performance on real AD exports or establish attack-path accuracy. Raw outputs are preserved at [milestone-7-scenarios.json](../benchmarks/results/milestone-7-scenarios.json) and [milestone-7-performance.json](../benchmarks/results/milestone-7-performance.json).

## Dependency and privacy review

Runtime dependencies are NetworkX, Pydantic, and Typer, declared with bounded compatible major versions in `pyproject.toml`. The application reads local input, performs in-process validation and graph analysis, and writes local output; no telemetry or external service integration is implemented. Keep exported data and generated reports protected because they may expose organizational structure.

The release check for this milestone did not include an advisory database scan: `pip-audit` is not installed and no network advisory lookup was performed. Re-run dependency auditing in an environment with the approved scanner and current advisory data before a public release.
