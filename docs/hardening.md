# Hardening and benchmark notes

## Enforced limits

| Area | Limit |
| --- | ---: |
| Input file or text | 10 MiB |
| JSON nesting | 128 levels |
| Objects / relationships | 100,000 each |
| Metadata per object | 64 entries |
| Object identifier | 256 characters |
| Object name | 1,024 characters |
| Metadata key / string value | 128 / 2,048 characters |
| Provenance source | 2,048 characters |
| Validation diagnostics | 100, followed by an omission notice |
| Analyzed graph | 100,000 nodes and 100,000 edges |
| Path length | default 8, maximum 32 |
| Returned paths | default 100, maximum 10,000 |
| Relationship expansions | default 100,000, maximum 1,000,000 |
| Serialized report | 32 MiB |

These are implementation safety bounds, not promises that every dataset at the maximum will fit available system memory. Analysis is bounded, and a result can report that its path or expansion cap was reached.

## Synthetic pipeline benchmark

Run `python benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --shapes star,branching --repeats 3`. It reports uninstrumented median `perf_counter` time for parsing/validation, graph construction, path analysis, findings, report assembly, JSON serialization, and end-to-end processing. Python allocation peaks are measured in a separate `tracemalloc` run. Process high-water RSS is measured in a fresh, uninstrumented worker per workload and includes interpreter/import cost. End-to-end timing starts from an already generated in-memory JSON string and ends after JSON report serialization; generator and subprocess startup time are excluded. The script reports input/object/edge/report counts, paths/findings, limits, completeness, and truncation. It includes environment/dependency metadata, input hashes, and source-file fingerprints; the revision is null because this workspace has no usable Git metadata. No runtime dependency was added.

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
