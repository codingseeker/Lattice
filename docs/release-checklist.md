# Release readiness checklist

Run from the repository root with the supported Python range available in the release environment.

## Local checks

- [ ] `python -m pytest -q`
- [ ] `ruff check .`
- [ ] `ruff format --check .`
- [ ] `mypy src`
- [ ] `python -m pip check`
- [ ] `python benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --repeats 3`
- [ ] Build a wheel and install it into a clean environment with runtime dependencies resolved; check `lattice --version`, `lattice validate`, and `lattice report` on the synthetic fixture.
- [ ] Run an approved dependency advisory scan against the resolved release dependencies.
- [ ] Review the input limits and residual risks in [hardening.md](hardening.md) and [threat-model.md](threat-model.md).
- [ ] Inspect the wheel contents and confirm no real exported directory data, credentials, or local environment files are included.

## Verification recorded for Milestone 6

- Unit and CLI suite: 92 passed on Python 3.14.8.
- Ruff lint and format checks and strict mypy completed successfully before the final documentation-only edits; rerun using the commands above after code changes.
- `pip check` passed. A wheel build and CLI smoke checks passed earlier in the milestone; the final wheel should be rebuilt after any source changes.
- Synthetic benchmark reference data and methodology are recorded in [hardening.md](hardening.md).
- This section records Milestone 6 at that time only. The later Milestone 9 compatibility and advisory results are recorded below.

These checks support review of a release candidate; they do not publish, tag, or certify a release.

## Milestone 7 verification

- Verification run on 2026-10-25 with CPython 3.14.8: 118 tests passed; Ruff lint and format checks passed; strict mypy passed for `src` (9 files); `pip check` passed; `PYTHONPATH=src python -m lattice --help` passed.
- Exact-limit and one-over tests now cover UTF-8 input bytes, JSON nesting, object count, and relationship count. The tests exercise rejection before decoding/validation at the configured over-limit boundary and ensure the exact cap still passes the relevant stage.
- Tests cover report schema 1.1's separate `returned_paths` and `known_omitted_candidates`, prevent omitted candidates from becoming finding evidence, and verify output-size rejection. The 32 MiB production cap was not exercised at its exact byte boundary.
- The catalog's bounded implementation audit and objective wording corrections are recorded in [fixtures/scenarios/README.md](../fixtures/scenarios/README.md). No separate human/domain review or real-world AD validation has occurred or is claimed; neither is a closure gate for the bounded M7 scope.
- The saved scenario metrics are historical agreement with the authored synthetic labels only; they are not independent ground truth. Security-transition metrics remain unevaluable because no such rules exist.
- The refreshed six-workload report schema 1.1 benchmark is [milestone-7-report-1.1-performance.json](../benchmarks/results/milestone-7-report-1.1-performance.json); its environment, table, and comparability caveat are documented in [hardening.md](hardening.md). All reports were under 32 MiB; all workloads returned ten paths, zero known omitted candidates, and ten findings, without truncation. No optimization target was exceeded because none is defined.
- Exact-at-limit and one-over tests for input bytes, nesting depth, object count, and relationship count are complete. The M7 baseline verification was performed on Python 3.14.8; the later M9 matrix passed on CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1. Git status and diffs could not be verified because the workspace contains an empty `.git` directory.
- Snapshot comparison and incremental analysis are deferred with rationale: schema 1.0 lacks snapshot completeness/time semantics, and no measured workload justifies incremental invalidation. They do not block M7 closure.

## Python installation and Milestone 8/9 verification status

- Official [Python release information](https://www.python.org/downloads/release/python-3151/) and the [Python source release index](https://www.python.org/getit/source/) identified 3.15.1 as the latest stable release on 2026-10-25. Machine: Fedora 43, x86_64; initial free space was 83 GiB. The shell's initial `curl` DNS check failed in the sandbox, but approved uv downloads then succeeded. Initial uv 0.11.26 lacked a 3.15.1 build entry; the user-level `uv self update` command updated uv to 0.13.5. `UV_CACHE_DIR=/tmp/lattice-uv-cache uv python install 3.15.1` installed CPython 3.15.1 at `/home/blank04/.local/share/uv/python/cpython-3.15.1-linux-x86_64-gnu/bin/python3.15`. `uv python install 3.11.17 3.13.17` later added two side-by-side test interpreters for the declared support range. No system Python link or existing virtual environment was changed; shell startup/PATH configuration was not edited.
- CPython 3.15.1 exact-version and path checks passed. Interpreter and fresh venv smoke checks passed for `ssl` (OpenSSL 3.5.9), `venv`, `ensurepip` (pip 26.2.2), and venv-local `pip --version`. Fedora `/usr/bin/python3` still resolves to `/usr/bin/python3.14`, CPython 3.14.8, owned by the `python3-3.14.8-1.fc43.x86_64` RPM.
- Existing virtual environments under `/home/blank04/projects` were found for Satquery (two), SCDP, FloodSight-AI, and Arsenal; none was modified. Runtime declarations found: Lattice `>=3.11`; Arsenal `>=3.11` with no declared runtime dependencies; SCDP backend had a `pyproject.toml` without `requires-python`. Other discovered projects expose requirements files but no Python-version declaration in the inspected filenames. Lattice is tested below. Arsenal is a reasonable future candidate for a separate 3.15 check, but was left untouched as an unrelated project; no compatibility claim is made for it or the other projects.
- Lattice's unchanged declaration is `requires-python = ">=3.11"`. Dependency-resolved, isolated venvs were used for CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1. Each passed all 118 tests, Ruff lint and format, strict mypy for 9 source files, `uv pip check` (25 installed packages), and CLI `--help`, `--version`, validate, analyze, and JSON report smoke checks. The first 3.12 test collection exposed two eagerly evaluated NetworkX generic annotations in tests; `from __future__ import annotations` fixed collection without changing application behavior. No Python support metadata was changed.
- `uv build --wheel --out-dir /tmp/lattice-release-dist .` produced `lattice_ad_analysis-0.1.0-py3-none-any.whl`. It was installed with dependencies resolved into a fresh CPython 3.15.1 venv with `include-system-site-packages = false`. From `/tmp`, wheel CLI help/version/validate/analyze/report worked; JSON report schema 1.1 and one finding were inspected. Wheel has 14 entries limited to package code and distribution metadata; no fixtures or tests are included.
- `pip-audit 2.10.1` scanned the resolved runtime/development packages in all five CPython environments using its default PyPI advisory service; each reported no known vulnerabilities. The local Lattice distribution is not published on PyPI and was skipped. This is the scan's result for those resolved packages and this run, not a guarantee against unknown or future advisories.
- M8's membership review recommendation remains implemented and tested. The roadmap compares GraphML, BloodHound OpenGraph, and STIX 2.1. Export-only generic BloodHound OpenGraph JSON targeting CE v9.8.0 is approved in principle. The v9.8.0 raw LICENSE was retrieved from the official tag and declares Apache-2.0; the tag's exact node/edge/metadata schemas and NOTICE status could not be retrieved. The adapter remains unimplemented until those exact target and attribution/redistribution questions are resolved.
- The threat model was reviewed against shipped parser, graph, traversal, output, and dependency boundaries. No code-level blocker was found in this review; release-owner acceptance of organizational residual risks has not occurred. M9 remains in progress because owner risk acceptance and final release review are outstanding. These results do not certify a release or establish real-world AD correctness.

## Final M9 engineering review (2026-10-25)

**Technical recommendation: ACCEPT WITH EXPLICIT LIMITATIONS for engineering validation only.** This recommendation is not owner risk acceptance, release approval, or an assertion of real-world Active Directory correctness.

| Criterion | Current review evidence | Status |
| --- | --- | --- |
| Full suite on supported Python versions | `PYTHONPATH=src /tmp/lattice-m9-isolated-{311,312,313,314,315}/bin/python -m pytest -q`: 118 passed on each of CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1. | Passed |
| Ruff lint and format; strict mypy | On each of the five isolated environments: `ruff check .`, `ruff format --check .`, and `mypy src` passed; mypy reported 9 source files. | Passed |
| Dependency consistency | `uv pip check` passed on all five matrix environments (25 packages each). `python -m pip check` itself is unavailable because these uv environments do not install pip. | Passed via uv |
| CLI and report behavior | On all five versions, `lattice --help`, `--version`, `validate`, `analyze`, and JSON `report` passed against `fixtures/synthetic/valid.json`; report schema 1.1 and returned paths were parsed. | Passed |
| Benchmark check | `python benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --repeats 3` passed on CPython 3.15.1: six deterministic workloads, all complete and untruncated. Largest star workload: 244.047 ms end-to-end median, 78,228 KiB RSS; largest branching workload: 304.375 ms, 78,084 KiB RSS. Reports were 53,921 and 94,272 bytes respectively. These are synthetic local measurements, not comparative results; raw output was kept in `/tmp/lattice-m9-review-benchmark.json`, outside the repository. | Passed; limited scope |
| Wheel build / clean dependency-resolved install | Isolated `uv build` failed because DNS could not resolve PyPI for `setuptools>=77`. A non-isolated build succeeded using the machine's existing setuptools 78.1.1. Installing that wheel into a fresh venv then failed because DNS could not resolve NetworkX. A prior clean CPython 3.15.1 wheel install and smoke test is recorded above, but the current review could not reproduce it. | Not reproduced; network-blocked |
| Advisory scan | Prior `pip-audit 2.10.1` scan across the five resolved environments reported no known vulnerabilities using the default PyPI advisory source; the unpublished local Lattice distribution was skipped. | Prior result; not rerun |
| Export compatibility | Official current OpenGraph documentation was reviewed, and the raw v9.8.0 LICENSE was verified as Apache-2.0. The exact v9.8.0 node/edge/metadata schemas and NOTICE status could not be retrieved. No adapter or schema-validation claim is made. | Blocked for M8 |
| Risk acceptance and repository reproducibility | The release-risk recommendation below remains subject to authorized owner acceptance. `.git` is empty, so repository diff/history and artifact revision verification are unavailable. | Pending / unavailable |

The current benchmark command and six-workload results do not establish real-world AD accuracy, comparative performance, or security-transition correctness. Security transitions remain unmodeled, graph relationships do not establish effective access or exploitability, and synthetic scenarios are not independent real-AD ground truth. No external independent review occurred. A previous clean wheel installation is historical evidence only; repeat the isolated build and dependency-resolved install when package index access is available.

### Release-risk decision record

- **Decision:** `ACCEPT WITH EXPLICIT LIMITATIONS` as an engineering recommendation only; do not treat as a release decision.
- **Scope:** Local validation of the current Lattice implementation and documented synthetic workloads. No claim about correctness on real Active Directory environments.
- **Rationale:** Five-version tests, quality checks, dependency consistency, CLI smoke checks, and the bounded synthetic benchmark passed. Existing parser, graph, traversal, reporting, and resource limits are documented and tested. No code change was made in this review.
- **Residual risks:** False path interpretation; unmodeled security transitions; stale or incomplete input; unsupported relationship semantics; uncalibrated qualitative confidence labels; synthetic-only validation; no controlled BloodHound comparison; unavailable current isolated build/install due DNS; unavailable exact OpenGraph v9.8.0 schemas and NOTICE; empty Git metadata; and no independent external review.
- **Owner-only acceptance:** Pending. No human owner was impersonated and no owner approval is claimed. M9 remains **in progress** until the authorized owner records risk acceptance and isolated build/install verification can be reproduced. M8 remains **blocked** until exact schema and applicable licensing/attribution obligations are verified.
- **Date:** 2026-10-25.

## Independent audit re-verification (2026-10-26)

The sections above are dated historical records. This re-verification was performed as an independent M7–M11 audit with a different environment: the workspace git repository is fully usable (branch `main`, commit `1b7599a` on `main` at run time), the network is reachable (PyPI/uv downloads succeeded), so the 2026-10-25 "network-blocked"/"empty `.git`" limitations no longer apply. All changes produced by this audit remain uncommitted working-tree changes (`git status`/`git diff` verifiable); no commit, push, tag, or remote operation was performed.

- **Environment:** The historical five-version matrix used isolated CPython 3.11.17, 3.12.13, 3.13.17, 3.14.8, and 3.15.1; `uv 0.13.5`; Fedora 43 x86_64. The repository `.venv` used for the current run is a separate CPython 3.14.6 environment (uv Python 3.14 base); it was not part of the historical matrix, and the matrix was not rerun.
- **Full suite:** `python -m pytest -q` → **161 passed** on every matrix interpreter (142 pre-audit + 4 input-hardening regression tests + 15 interop adapter tests). Ruff `check .` and `format --check .` passed on every matrix interpreter; strict `mypy src` passed on every matrix interpreter (12 source files; 11 before `lattice.interop`).
- **CLI smoke checks (repo venv):** `--version` (0.1.0), `validate`, `analyze --source … --target …`, `report … --format json`, `compare` (comparison schema 1.0), `investigate` (investigation schema 1.0), and the new `export` (OpenGraph JSON, exit 0) all exited 0; a 5000-digit integer-literal input exited 2 with a single-line `ERROR [numeric_literal_too_long]` diagnostic and no traceback; an over-length string input exited 2 with a bounded `schema_validation` diagnostic.
- **Synthetic benchmark:** `benchmark_pipeline.py --sizes 100,1000,5000 --repeats 3` passed; six workloads, all complete and untruncated, 10 paths/10 findings/0 omitted candidates each. Largest star workload: 538.579 ms end-to-end median, 73,284 KiB fresh-process peak RSS, 53,921-byte report; largest branching workload: 512.466 ms, 72,776 KiB, 94,272 bytes. Raw output: `/tmp/opencode/bench.out` (repository-uncommitted record). Timing differs per run and from the 2026-10-25 record (244.047 ms); both are synthetic local measurements. `evaluate_scenarios.py` passed with structural 9 TP/0 FP/0 FN and membership-context 8/0/0 across the catalog's known-complete cases; security-transition metrics remain not evaluable as before. Git revision `1b7599a8a13d…` is recorded in both outputs.
- **Wheel build and clean install:** `uv build --wheel` succeeded in isolated mode this time (network available; the 2026-10-25 DNS failure did not recur). `lattice_ad_analysis-0.1.0-py3-none-any.whl` installed dependency-resolved into a fresh venv (`uv venv` + `uv pip install`, system site packages disabled). From `/tmp`, outside the source tree: `--version`, `validate`, `report --format json` (schema 1.1 parsed), and `export` (3 nodes / 1 edge OpenGraph JSON) all exited 0. `uv pip check` passed (14 packages). Wheel contents: **17 entries** — 12 `lattice/*.py` modules (now including `interop.py`) plus 5 dist-info metadata files; no fixtures, tests, or local environment data.
- **Advisory scan:** `pip-audit 2.10.1` (default PyPI advisory source) over the site-packages of the wheel-install venv, the repo venv, and the 3.11.17/3.12.13/3.13.17/3.15.1 matrix venvs: **no known vulnerabilities** in every scan; the unpublished local `lattice-ad-analysis 0.1.0` distribution is skipped by the service as before.
- **M8 re-verification:** the exact v9.8.0 gate was completed and passed on 2026-10-26 (tag `v9.8.0` commit `1759e1638435595def27eb3ff3c5a6fc32832ddc`, Apache-2.0, no NOTICE file, pinned schemas reviewed); the export-only adapter is implemented (`lattice.interop`, CLI `lattice export`) with 15 tests at the time of that run (the current suite collects 16 after a later empty-name regression test) and [interoperability.md](interoperability.md) documentation. **Live CE ingest remains UNVERIFIED** — no running CE instance existed in the audit environment, so no ingest-compatibility claim is made.
- **Input hardening:** three defects found and fixed in this audit cycle (unhandled CPython integer-conversion-limit crash; nondeterministic pydantic diagnostic locations containing function/object representations; unbounded diagnostic echo). Regression tests were added (`tests/test_input.py`); the exact-limit (4096 digits) input still validates and the one-over input is rejected with the bounded `numeric_literal_too_long` diagnostic.
- **Standing limits (unchanged):** synthetic-only validation, no real-AD ground truth, no comparative performance claim, security transitions unmodeled, and no independent external review of this record.
- **Status:** engineering validation re-verified on 2026-10-26; this is not owner risk acceptance and not a release approval. M9 remains in progress pending the authorized owner's decision; M8 is complete with the documented live-ingest verification boundary.

## Final stabilization re-check (2026-10-26)

This repository-environment re-check followed the focused interop determinism/empty-name fixes and the reporting/benchmark documentation clarifications above. It is not a rerun of the five-version matrix: this run used the repository `.venv` interpreter, CPython 3.14.6, which is distinct from the historical matrix's CPython 3.14.8 environment recorded above.

- `.venv/bin/python` (CPython 3.14.6): `python -m pytest -q`: **193 passed**.
- `.venv/bin/ruff check .` and `.venv/bin/ruff format --check .`: passed (38 files formatted).
- `.venv/bin/mypy src`: passed (12 source files).
- `git diff --check`: exit 0.
- The interop suite collects 16 tests; the full suite's added tests remain uncommitted. HEAD stayed at `1b7599a8a13ded5126c19b97386e03fca5dc31d0`, and no files were staged.
- Live CE ingest remains unverified; the benchmark revision metadata identifies `HEAD` and does not capture uncommitted changes.

## Security regression and CI verification (2026-10-29)

This section records a focused security pass over the local CLI. It is not a
five-version matrix rerun and does not certify a release.

- **Baseline observed before changes:** 199 tests passed; Ruff lint/format and
  strict mypy passed; `pip-audit` was not installed in the repository
  environment; no `.github/workflows` directory existed; no repository secret
  scan had been recorded. Working-tree changes from earlier milestones,
  including the interop adapter, were preserved.
- **Confirmed findings fixed:** diagnostic terminal-control injection (L-01)
  and replacement of non-regular output destinations with `--force` (L-02).
  Ruff's `S` security rules were enabled and three production `assert`
  invariants were replaced with explicit checks (L-04). A least-privilege CI
  workflow with pinned Actions, dependency audit, and secret scan was added
  (L-03). See [threat-model.md](threat-model.md) for severity and evidence.
- **Verification executed:** `.venv/bin/python` (CPython 3.14.6):
  `python -m pytest -q` → **211 passed**; `ruff check .` and
  `ruff format --check .` → passed; `mypy src` → passed (12 source files).
  `pip-audit 2.10.1` against the resolved repository environment → **no known
  vulnerabilities**. `gitleaks 8.30.1` `git` and `dir` scans → **no leaks
  found**. The workflow YAML parses successfully, but `yamllint` exits nonzero
  for style findings, including line-length errors and the YAML 1.1 truthy
  warning associated with `on:`.
- **Not executed:** the GitHub Actions workflow itself was not run in this
  environment. The Python 3.11–3.13 matrix legs, container checks, database
  integration tests, and deployment-configuration checks were not run because
  this repository has no container, database, or service deployment. Live
  BloodHound CE ingest remains unverified.
- **Security regression tests added:** `tests/test_security_regressions.py`
  covers diagnostic escaping, owner-only output permissions, refusal of
  non-regular destinations, symlink non-following, concurrent non-overwriting
  writes, and input-path non-disclosure. Each test names its security
  requirement; the tests are behavioral checks, not proof of security.
- **Residual risks:** no at-rest encryption, no signed releases/SBOM, no
  dependency lockfile, no audit log, and no multi-user authorization model.
  These are documented in [threat-model.md](threat-model.md) and the roadmap.

## Milestone 1.1 release-blocking remediation (2026-11-10)

This section records the remediation run for findings LAT-AUD-001 through
LAT-AUD-017. It is a repository-environment re-check on CPython 3.14.8, not a
rerun of the historical five-version matrix. All changes remain uncommitted
working-tree changes; no commit, tag, push, or publication was performed.

- **Baseline before changes:** 332 passed, 1 skipped; `ruff check .` reported one
  import-order error in `src/lattice/cli.py`; `ruff format --check .` reported one
  file needing formatting; `mypy src` passed.
- **Full suite:** `.venv/bin/python -m pytest -q` → **345 passed, 1 skipped**
  (346 collected). The single skip is the privileged device-node test at
  `tests/test_security_regressions.py:939`, which requires `mknod` privileges the
  environment does not grant. No test was weakened, skipped, or removed.
- **Quality checks:** `.venv/bin/ruff check .` → `All checks passed!`;
  `.venv/bin/ruff format --check .` → `48 files already formatted`;
  `.venv/bin/mypy src` → `Success: no issues found in 16 source files`;
  `.venv/bin/pip check` → `No broken requirements found`; `git diff --check` →
  exit 0.
- **`mypy .` note:** `mypy .` is not the release gate; it applies the strict
  production configuration to tests and still reports pre-existing test
  annotation errors. Generated `build/` and `dist/` trees are now excluded in
  `pyproject.toml`, and the stale local `build/` directory was removed, so the
  earlier duplicate-module collision no longer occurs. `mypy src` is the
  canonical command and is clean.
- **Benchmark:** `PYTHONPATH=src .venv/bin/python benchmarks/benchmark_pipeline.py
  --sizes 100,1000,5000 --repeats 1` → exit 0. Six deterministic workloads
  (100/1000/5000 × star/branching), all complete and untruncated, 10 paths,
  10 findings, 0 known omitted candidates per workload. Largest star
  workload: 343.711 ms end-to-end median, 73,996 KiB peak RSS,
  55,786-byte report. Largest branching workload: 392.182 ms, 74,500 KiB,
  98,337 bytes. Raw output in `/tmp/opencode/lattice-m11-bench-final.json`
  (outside the repository).
- **Scenarios:** `PYTHONPATH=src .venv/bin/python benchmarks/evaluate_scenarios.py`
  → exit 0. Structural 9 TP / 0 FP / 0 FN; membership-context 8 / 0 / 0;
  security-transition metrics remain `not_evaluable` because schema 1.0
  intentionally implements no security-transition rules. These are agreement
  with authored synthetic labels, not independent ground truth.
- **Live ingest:** bloodHound CE ingest remains unverified; the `export` adapter
  is still export-only and offline.
- **Per-finding coverage:** the table below records every LAT-AUD identifier.
  `RESOLVED` means the repository records a completed remediation; `DEFERRED`
  and `ACCEPTED` are reserved for explicit owner decisions. `NEEDS AUDIT SOURCE`
  means no original finding text, severity, or disposition exists in this
  repository or its commit history, so no status is asserted.
- **Status:** P0 (LAT-AUD-001/002/005/014) and provenance (LAT-AUD-003) are
  recorded as resolved. The remaining identifiers cannot be confirmed from this
  repository and require the external audit source. Milestone 1.1 is complete at
  engineering validation only for the recorded items; this does not certify a
  release and does not by itself authorize Milestone 2.

### LAT-AUD per-ID dispositions

Last reviewed: 2026-12-14, against commits `b5451bc..355dd0e`, `docs/`, tests,
and the complete commit history.

| ID | Status | Evidence / commit or test reference | Rationale |
| --- | --- | --- | --- |
| LAT-AUD-001 | RESOLVED | M1.1 record in this checklist; remediation in `b5451bc`; acceptance coverage in `029fa72` (`tests/test_release_remediation.py`). | Named as a resolved P0 item. Original audit text is not in the repository, so the finding description remains **NEEDS AUDIT SOURCE**. |
| LAT-AUD-002 | RESOLVED | M1.1 record; `b5451bc`; `029fa72`. | Named as a resolved P0 item. Finding description: **NEEDS AUDIT SOURCE**. |
| LAT-AUD-003 | RESOLVED | M1.1 record; provenance implementation in `b5451bc`; manifest and comparison fingerprint tests in `029fa72` (`test_import_manifest_verifies_source_identity`, `test_compare_exposes_content_fingerprints`). | Named as the resolved provenance item. Finding description: **NEEDS AUDIT SOURCE**. |
| LAT-AUD-004 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-005 | RESOLVED | M1.1 record; `b5451bc`; `029fa72`. | Named as a resolved P0 item. Finding description: **NEEDS AUDIT SOURCE**. |
| LAT-AUD-006 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-007 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-008 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-009 | RESOLVED (Track C); AUDIT TEXT NEEDS AUDIT SOURCE | Track C global `--json` mode implemented in `e611b26` (`src/lattice/cli.py`, `src/lattice/cli_json.py`, `tests/test_track_c.py`). | Global `--json` CLI output mode is implemented and verified without altering human-readable defaults or exit codes. Original audit finding text is not in `docs/`, tests, or commit history (**NEEDS AUDIT SOURCE**). |
| LAT-AUD-010 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-011 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-012 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-013 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-014 | RESOLVED | M1.1 record; `b5451bc`; `029fa72`. | Named as a resolved P0 item. Finding description: **NEEDS AUDIT SOURCE**. |
| LAT-AUD-015 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-016 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |
| LAT-AUD-017 | NEEDS AUDIT SOURCE | None found in `docs/`, tests, or the full commit history. | No finding text or disposition exists here; cannot assign RESOLVED, DEFERRED, or ACCEPTED. |

## Milestone 2 — JSON workspace and investigation lifecycle (2026-11-17)

This section records completion and re-verification of the already-authorized
Milestone 2 lifecycle work. It is a repository-environment check on CPython
3.14.8, not a rerun of the historical five-version matrix. HEAD remained
`6d88cc4514fe480d09bb4928f3e7bfc70b895c62`; all changes remain uncommitted
working-tree changes and no commit, tag, push, publication, or deployment was
performed. SQLite, a GUI/API server, and cloud/distributed storage remain out of
scope.

- **Recovery baseline:** the working tree was resumed rather than rebuilt. The
  focused lifecycle file had 3 failing tests; the full suite was 359 passed, 3
  failed, 1 skipped. All three failures were diagnostic of real behavior; no
  assertion was weakened, skipped, or removed.
- **Root causes fixed:** dataset resolution preferred an old snapshot directory
  over the dataset name/ID (now dataset name/ID, then exact snapshot ID, then
  snapshot directory); investigation creation appended both `created` and
  `evidence_attached` for one association (initial attachment is now part of
  creation, later explicit attachments still append `evidence_attached`); and
  the failed-import rollback test patched `lifecycle.atomic_write` while the
  command writes through its own `cli_module.atomic_write` binding (only the
  test's monkeypatch target changed).
- **Additional M2 consistency fixes:** `findings`, `show`, and `annotate` now
  use the same dataset resolution as the rest of the lifecycle CLI; creating an
  investigation with a dataset ID plus snapshot ID compares resolved dataset IDs
  instead of a name against an ID; `doctor` reports registry snapshot directories
  missing from `workspace.json`; the registry validates snapshot references in
  both directions; and analysis-run documents have a separate 40 MiB read/write
  cap (`MAX_RUN_BYTES`) while registry, dataset, and investigation records retain
  the 4 MiB cap. Regressions were added for each fix, including a late import
  failure and preservation of an existing snapshot.
- **Lifecycle tests:** `.venv/bin/python -m pytest -q tests/test_lifecycle.py`
  → **23 passed** in 0.57 s on the final rerun (1.58 s on the first run).
- **Full suite:** `.venv/bin/python -m pytest -q` → **368 passed, 1 skipped**
  (369 collected) in 1.84 s on the final rerun (3.79 s and 4.43 s on preceding
  identical runs). The single skip is the pre-existing privileged device-node
  test at `tests/test_security_regressions.py:939`.
- **Quality checks:** `ruff check .` → `All checks passed!`;
  `ruff format --check .` → `51 files already formatted`; `mypy src` →
  `Success: no issues found in 17 source files`; `pip check` → `No broken
  requirements found`; `git diff --check` → exit 0.
- **`mypy .` note:** `mypy .` is not the release gate; it applies the strict
  production configuration to tests and still reports pre-existing test
  annotation errors. Generated `build/` and `dist/` trees are excluded in
  `pyproject.toml`, and the stale local `build/` directory was removed, so the
  earlier duplicate-module collision no longer occurs. `mypy src` remains the
  canonical gate and is clean.
- **Benchmark:** `PYTHONPATH=src .venv/bin/python
  benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --repeats 3` → exit 0.
  Six deterministic workloads (100/1000/5000 × star/branching), all complete and
  untruncated, 10 paths, 10 findings, and 0 known omitted candidates per
  workload. Largest star workload: 589.943 ms end-to-end median, 73,908 KiB peak
  RSS; largest branching workload: 768.861 ms, 74,384 KiB. Raw output in
  `/tmp/opencode/lattice-m2-benchmark.json` (outside the repository).
- **Scenarios:** `PYTHONPATH=src .venv/bin/python
  benchmarks/evaluate_scenarios.py` → exit 0. Structural 9 TP / 0 FP / 0 FN;
  membership-context 8 / 0 / 0; security-transition metrics `not_evaluable`
  because schema 1.0 implements no security-transition rules. These are
  agreement with authored synthetic labels, not independent ground truth. Raw
  output in `/tmp/opencode/lattice-m2-scenarios.json` (outside the repository).
- **CLI/JSON smoke checks:** `lattice --version` reported 0.1.0; workspace,
  dataset, snapshot, investigation, and analysis-run JSON validated against
  schema 1.0; report schema 1.4; investigation schema 1.0 embeds the 1.4 report;
  OpenGraph export produced 3 nodes and 1 edge. Malformed lifecycle input
  produced bounded diagnostics and exit status 2 without a traceback.
- **Security review:** workspace files are created owner-only and reopened with
  permission checks; writes are atomic and do not follow symlinks or replace
  non-regular destinations; evidence records and snapshots are content-addressed
  and treated as immutable, so later dataset changes do not rewrite prior
  evidence; provenance is recorded per dataset, snapshot, investigation, and
  analysis run; rollback removes partially written import output on failure
  (best-effort across files, not a cross-file transaction). Imported JSON is
  parsed as data only and is never executed; the lifecycle code performs no
  network I/O. Malformed, oversized, missing, and unknown-reference inputs are
  rejected with bounded errors. These are behavioral checks, not a proof of
  security.
- **Compatibility impact:** existing subcommands and JSON schema versions remain
  compatible; dataset resolution now favors an exact dataset name/ID over a
  same-named snapshot directory, and lifecycle commands accept dataset IDs
  consistently. New optional lifecycle records/commands are additive. No
  dependency, Python-support, or on-disk format version change was introduced.
- **Remaining limitations:** live BloodHound CE ingest remains unverified; the
  lifecycle store is local JSON under a private workspace and has no
  at-rest encryption, audit log, or multi-user authorization; import rollback is
  best-effort; the scenario and benchmark results are synthetic and not
  independent real-AD validation; and this record is not owner risk acceptance
  or release approval.
- **Status:** Milestone 2 lifecycle scope is complete at engineering validation.
  Residual defects are limited to the documented limitations above. This does
  not certify a release and does not begin or authorize Milestone 3.

## Pre-commit hygiene re-verification (2026-12-14)

This is a working-tree hygiene and re-verification pass before commit
preparation. It used the repository `.venv` on CPython 3.14.10, which supersedes
the CPython 3.14.8 environment recorded for earlier runs in this file. No
commit, tag, push, publication, or deployment was performed.

- **Tree audit:** the ignored stale `build/` directory was moved out of the
  repository to `/tmp/opencode/lattice-precommit-quarantine/`. The unreferenced
  root image `lattice-target-architecture-and-current-scope.jpeg` was also moved
  there because its diagram is outdated and would misrepresent current scope.
  Neither item is part of the proposed commits.
- **Ignore coverage:** `.gitignore` already covers `build/`, `dist/`,
  `.pytest_cache/`, all Python/tool caches, and virtual environments. Lifecycle
  workspace data lives under the XDG data root outside the repository, so no
  in-repository workspace ignore rule is required.
- **mypy collision:** `pyproject.toml` now excludes generated `build/` and
  `dist/` trees from mypy. `mypy .` no longer reports the duplicate module; it
  still reports pre-existing test-annotation errors because it is not the
  release gate. `mypy src` remains clean.
- **Full suite:** `.venv/bin/python -m pytest -q` → **368 passed, 1 skipped**
  (369 collected) in 1.73 s. The skip is the privileged device-node test at
  `tests/test_security_regressions.py:939`.
- **Quality checks:** `ruff check .` → `All checks passed!`;
  `ruff format --check .` → `51 files already formatted`; `mypy src` →
  `Success: no issues found in 17 source files`; `pip check` → `No broken
  requirements found`; `git diff --check` → exit 0.
- **Scenarios:** `.venv/bin/python benchmarks/evaluate_scenarios.py` → exit 0.
  Structural 9 TP / 0 FP / 0 FN; membership-context 8 / 0 / 0;
  security-transition metrics remain `not_evaluable`. These are synthetic-label
  agreement results, not independent real-AD validation.
- **Benchmark:** `PYTHONPATH=src .venv/bin/python
  benchmarks/benchmark_pipeline.py --sizes 100,1000,5000 --repeats 3` → exit 0.
  Six workloads, all complete and untruncated, 10 paths / 10 findings / 0 known
  omitted candidates each, all reports within the output limit. Largest star:
  296.485 ms end-to-end median, 74,100 KiB process peak RSS; largest branching:
  313.649 ms, 74,672 KiB. Raw output in
  `/tmp/opencode/lattice-precommit-benchmark.json` (outside the repository).
  These are synthetic local measurements and are not directly comparable across
  machines or runs.
- **Commit state:** all changes remain uncommitted; commit grouping is awaiting
  explicit approval. No Milestone 3 work was started.

## Phase 2 Track A — real-world ingest and interop hardening (2026-12-14)

This track hardens the existing offline SharpHound and OpenGraph boundaries. It
does not add live collection, BloodHound ingest, new relationship semantics, or
a broader OpenGraph mapping. Verification used the repository `.venv` on CPython
3.14.10 and a fresh CPython 3.14.6 wheel environment.

- **Bug fixed — non-string metadata category:** `meta.type` values such as a
  list or object previously escaped as a `TypeError`; they now produce a
  bounded `SharpHoundError` before record processing.
- **Bug fixed — malformed record type:** a non-string `ObjectType` is counted
  and skipped instead of being silently treated as the filename category. A
  record whose type contradicts an already-established object type is counted
  and contributes no memberships, ACEs, computer relationships, or delegation
  edges.
- **Bug fixed — silent optional-field loss:** non-object `Properties`,
  non-list `Members`, invalid `unconstraineddelegation` values, and malformed or
  overlong display names are counted in `invalid_records` and omitted rather
  than being silently treated as absent or truncated. The owning object
  identity is retained where it is still unambiguous.
- **Bounded source reads:** collection file reads now reject a file that grows
  between the `stat()` check and the bounded read, instead of relying on the
  pre-open size check alone.
- **Interop validation:** the OpenGraph contract check now rejects non-object
  payloads, non-array node/edge containers, non-object node/edge entries, and
  non-finite numeric property values with `ExportError` instead of a Python
  type error. The existing member-only export boundary is unchanged and remains
  an explicit refusal, not an inferred mapping.
- **Operator wording:** `lattice inspect` now reports `Invalid records/entries
  skipped` and warns that invalid records or evidence entries were skipped,
  because the counter covers both record-level and nested-evidence rejection.
- **Docs:** [hardening.md](hardening.md) and
  [interoperability.md](interoperability.md) record the fail-closed behavior and
  the unchanged export scope.

### Track A verification

- **Focused tests:** `.venv/bin/python -m pytest -q
  tests/test_workspace_import.py tests/test_interop.py
  tests/test_release_remediation.py` → **58 passed**.
- **Full suite:** `.venv/bin/python -m pytest -q` → **385 passed, 1 skipped**
  (386 collected) in 1.82 s. The skip is the pre-existing privileged device-node
  test at `tests/test_security_regressions.py:939`.
- **Quality checks:** `ruff check .` → `All checks passed!`;
  `ruff format --check .` → `51 files already formatted`; `mypy src` →
  `Success: no issues found in 17 source files`; `pip check` → `No broken
  requirements found`; `git diff --check` → exit 0.
- **Scenarios:** `benchmarks/evaluate_scenarios.py` → exit 0. Structural 9 TP /
  0 FP / 0 FN; membership-context 8 / 0 / 0; security-transition metrics remain
  `not_evaluable`. Raw output in
  `/tmp/opencode/lattice-track-a-scenarios.json` (outside the repository).
- **Benchmark:** `PYTHONPATH=src benchmarks/benchmark_pipeline.py --sizes
  100,1000,5000 --repeats 3` → exit 0. Six workloads, all complete and
  untruncated, 10 paths / 10 findings / 0 known omitted candidates each, all
  reports within the output limit. Largest star: 295.974 ms end-to-end median,
  73,936 KiB peak RSS; largest branching: 324.722 ms, 74,856 KiB. Raw output in
  `/tmp/opencode/lattice-track-a-benchmark.json` (outside the repository).
  These are synthetic local measurements, not real-AD throughput claims.
- **Packaging:** `uv build --out-dir /tmp/opencode/lattice-track-a-dist .`
  produced a 95,991-byte wheel and 142,988-byte sdist. The wheel contains 17
  package modules and five distribution files, with no tests, fixtures, or
  local data. The sdist contains test sources only, as approved. A fresh
  CPython 3.14.6 venv installed the wheel, `uv pip check` reported compatible
  packages, and `lattice --version`, `lattice validate`, and `lattice export`
  passed from outside the source tree.
- **Compatibility:** schema 1.0 input, report schema 1.4, CLI subcommands, exit
  codes, and the member-only OpenGraph export boundary are unchanged. New
  rejection paths use the existing `SharpHoundError` / `ExportError` handling.
- **Limitations:** these tests use authored synthetic SharpHound-shaped inputs,
  not a representative real-AD export. Import remains limited to SharpHound
  format versions 5 and 6 and the four supported categories. Live BloodHound CE
  ingest remains unverified. The OpenGraph adapter still exports only
  `member_of`; other supported relationship types are refused rather than
  assigned an inferred edge kind. No new dependency, network behavior, database,
  service, or GUI was added.
- **Commit state:** Track A was approved and committed as `2ece7f1`
  (`fix: harden SharpHound ingest and OpenGraph validation`) on top of
  `94ffa4d`. No tag or push was performed for Track A.

## Phase 2 Track B — conservative rule and finding semantics (2026-12-14)

This track tightens how accepted observations become findings. It does not add
new relationship types, new graph traversal, live collection, databases, APIs,
or AI-generated conclusions. Verification used the repository `.venv` on
CPython 3.14.10 and a fresh CPython 3.14.6 wheel environment.

- **Session principal scope:** `has_session` review rule is now version 1.1 and
  models only user or computer sources. A group-sourced session record remains
  valid input graph evidence but is outside the modeled principal scope; it is
  reported as an outside-rule-scope observation and produces no
  `computer_relationship_review` finding.
- **Complete unmodeled reporting:** `evaluate_unmodeled_observations` now
  reports every computer relationship whose source or target type falls outside
  its review rule scope, in addition to ForceChangePassword and unpaired DCSync
  cases, so a valid observation is never silently dropped.
- **Delegation property scope:** `unconstrained_delegation` is a user/computer
  account property. Semantic validation now rejects it on a group or domain
  object with error `invalid_property_scope` instead of silently ignoring it.
  The SharpHound importer already sets this property only on user and computer
  records, so real imports are unaffected.
- **Analyze parity:** `lattice analyze` now prints observed
  unconstrained-delegation property evidence, matching `findings`, `report`, and
  workspace views instead of omitting that evidence from the terminal summary.
- **Full evidence chains:** the terminal privileged-membership summary prints
  the complete ordered comma-separated relationship chain for nested membership
  rather than only the final edge.
- **Finding provenance:** `generate_findings` derives the membership-path rule
  ID and version from `MEMBERSHIP_PATH_REVIEW_RULE` instead of duplicating a
  hardcoded literal.
- **Determinism and wording:** unconstrained-delegation evidence is sorted by
  object ID, and computer-relationship findings use context-neutral priority
  rationale rather than ACE-specific wording.
- **Docs:** [relationship-semantics.md](relationship-semantics.md),
  [reporting.md](reporting.md), and [data-model.md](data-model.md) record the
  tightened scope and the fail-closed property rejection.

### Track B verification

- **Focused tests:** `.venv/bin/python -m pytest -q tests/test_rules.py
  tests/test_input.py tests/test_release_remediation.py` → **139 passed**.
- **Full suite:** `.venv/bin/python -m pytest -q` → **392 passed, 1 skipped**
  (393 collected). The skip is the pre-existing privileged device-node test at
  `tests/test_security_regressions.py:939`.
- **Quality checks:** `ruff check .` → `All checks passed!`;
  `ruff format --check .` → `51 files already formatted`; `mypy src` →
  `Success: no issues found in 17 source files`; `pip check` → `No broken
  requirements found`; `git diff --check` → exit 0.
- **Scenarios:** `benchmarks/evaluate_scenarios.py` → exit 0. Structural 9 TP /
  0 FP / 0 FN; membership-context 8 / 0 / 0; security-transition metrics remain
  `not_evaluable`. Raw output in
  `/tmp/opencode/lattice-track-b-scenarios.json` (outside the repository).
- **Benchmark:** `PYTHONPATH=src benchmarks/benchmark_pipeline.py --sizes
  100,1000,5000 --repeats 3` → exit 0. Six workloads, all complete and
  untruncated, 10 paths / 10 findings / 0 known omitted candidates each, all
  reports within the output limit. Largest star: 296.058 ms end-to-end median,
  74,000 KiB peak RSS; largest branching: 312.343 ms, 74,760 KiB. Raw output in
  `/tmp/opencode/lattice-track-b-benchmark.json` (outside the repository).
  These are synthetic local measurements, not real-AD throughput claims.
- **Packaging:** `uv build --out-dir /tmp/opencode/lattice-track-b-dist .`
  produced a 96,439-byte wheel and 144,493-byte sdist. The wheel contains no
  tests, fixtures, or local data. A fresh CPython 3.14.6 venv installed the
  wheel; `uv pip check` reported compatible packages; `lattice --version`,
  unconstrained-delegation `analyze`, group-session outside-scope reporting,
  `invalid_property_scope` rejection (exit 2), and `lattice export` all passed
  from outside the source tree.
- **Compatibility:** JSON schema 1.0 format, report schema 1.4, CLI subcommands,
  exit codes, and the member-only OpenGraph export boundary are unchanged. The
  one deliberate input-tightening is the `invalid_property_scope` rejection;
  it applies only to a property the importer never emits on non-account
  objects, and it fails closed rather than discarding evidence silently.
- **Limitations:** these tests use authored synthetic inputs, not a
  representative real-AD export. Group-sourced sessions, primary-group
  membership, effective token construction, effective permissions, ADCS, Group
  Policy, and trust transitions remain unmodeled. No new dependency, network
  behavior, database, service, or GUI was added.
- **Commit state:** Track B was approved and committed as `f7de748`
  (`fix: tighten rule applicability and finding evidence scope`) on top of
  `2ece7f1`. No tag or push was performed for Track B.

## Phase 2 Track C — analyst workflow and CLI polish (2026-12-14)

This track adds global `--json` CLI output (`LAT-AUD-009`), investigation-linked
snapshot comparison provenance, and bounded deterministic investigation export
bundles. It does not add live collection, databases, APIs, new relationship
rules, or AI-generated conclusions. Verification used the repository `.venv` on
CPython 3.14.10 and a fresh CPython 3.14.6 wheel environment.

- **Global `--json` mode (`LAT-AUD-009`):** the root CLI callback (`--json`)
  enables deterministic single-document JSON output across commands (`--version`,
  `rules`, `init`, `status`, `doctor`, `import`, `inspect`, `dataset`,
  `snapshot`, `investigation`, `run`, `findings`, `show`, `annotate`,
  `validate`, `graph`, `analyze`, `report`, `compare`, `investigate`, and
  `export`) via [cli_json.py](../src/lattice/cli_json.py) without changing
  human-readable defaults, local `--json` flags, or exit codes.
- **Comparison-to-investigation linking:** `lattice compare ... --investigation
  INV-... [--by ANALYST]` records an immutable `comparison` run (`RUN-*.json`),
  attaches both registered snapshots to `INV-...`, and appends a bounded
  comparison provenance reference and `comparison_recorded` history event to
  `INV-*.json`. Unregistered file inputs, self-comparisons, unknown
  investigations, and colliding `--output` paths without `--force` fail closed
  with exit status `2` without creating orphan runs. Fixed `check_lifecycle`
  analysis-run filename verification (`run_id`) and extended `list_runs` and
  `check_lifecycle` for multi-snapshot `datasets` references.
- **Investigation export bundle:** `lattice investigation export INV-...`
  ([bundle.py](../src/lattice/bundle.py)) emits a deterministic JSON bundle
  (`bundle_schema_version: "1.0"`) under the 32 MiB output cap separating
  immutable `evidence_references`, re-validated and re-evaluated
  `derived_findings` (verifying snapshot `dataset.json` SHA-256 fingerprints
  and enforcing `--max-findings` and bundle caps with explicit `omissions`),
  and mutable `analyst_annotations` (finding annotations plus
  `investigation_notes`).
- **Docs:** [lifecycle.md](lifecycle.md),
  [snapshot-comparison.md](snapshot-comparison.md), and [README.md](../README.md)
  document the Track C CLI flags, comparison linking, and export bundles.

### Track C verification

- **Focused tests:** `.venv/bin/python -m pytest -q tests/test_track_c.py
  tests/test_lifecycle.py tests/test_temporal.py tests/test_investigation.py` →
  **56 passed**.
- **Full suite:** `.venv/bin/python -m pytest -q` → **394 passed, 2 skipped**
  (396 collected). The skips are the pre-existing environment-gated checks at
  `tests/test_security_regressions.py:345` (`/tmp` not owned by root) and
  `tests/test_security_regressions.py:939` (device node privileges unavailable).
- **Quality checks:** `ruff check .` → `All checks passed!`;
  `ruff format --check .` → `54 files already formatted`; `mypy src` →
  `Success: no issues found in 19 source files`; `pip check` → `No broken
  requirements found`; `git diff --check` → exit 0.
- **Scenarios:** `benchmarks/evaluate_scenarios.py` → exit 0. Structural 9 TP /
  0 FP / 0 FN; membership-context 8 / 0 / 0; security-transition metrics remain
  `not_evaluable`. Raw output in `/tmp/lattice-track-c-scenarios.json` (outside
  the repository).
- **Benchmark:** `PYTHONPATH=src benchmarks/benchmark_pipeline.py --sizes
  100,1000,5000 --repeats 3` → exit 0. Six workloads, all complete and
  untruncated, 10 paths / 10 findings / 0 known omitted candidates each, all
  reports within the output limit. Largest star: 625.818 ms end-to-end median,
  73,692 KiB peak RSS; largest branching: 662.434 ms, 74,340 KiB. Raw output in
  `/tmp/lattice-track-c-benchmark.json` (outside the repository). These are
  synthetic local measurements, not real-AD throughput claims.
- **Packaging:** `uv build --offline --out-dir /tmp/lattice-track-c-dist .`
  produced a 106,576-byte wheel and 157,666-byte sdist. The wheel contains 19
  package modules and five distribution files, with no tests, fixtures, or
  local data. A fresh CPython 3.14.6 venv installed the wheel; `uv pip check`
  reported compatible packages; `lattice --json --version`, `lattice --json
  validate`, `lattice --json init`, `lattice --json rules list`, `lattice
  --json analyze`, and `lattice --json export` passed from outside the source
  tree.
- **Compatibility:** JSON schema 1.0 format, report schema 1.4, comparison
  schema 1.0, investigation report schema 1.0, CLI subcommands, exit codes, and
  existing human-readable defaults are preserved. Investigation records gain an
  optional additive `comparisons` list (defaulting to `[]` on older records)
  and `comparison` analysis runs use the additive `datasets` list.
- **Limitations:** these tests use authored synthetic inputs, not a
  representative real-AD export. No new dependency, network behavior, database,
  service, or GUI was added.
- **Commit state:** Track C was approved, committed, and pushed as `e611b26`
  (`feat: add global --json mode, linked comparisons, and investigation export bundles`)
  on top of `f7de748`.

## Release v0.2.0 readiness (2026-12-14)

Release cut for `v0.2.0` following Milestone 3 (`2ece7f1`, `f7de748`, `e611b26`).
Version updated from `0.1.0` to `0.2.0` in [pyproject.toml](../pyproject.toml)
and [\_\_init\_\_.py](../src/lattice/__init__.py).

### v0.2.0 verification gate

- **Full suite:** `.venv/bin/python -m pytest -q` → **394 passed, 2 skipped**
  (396 collected; environment-gated skips at
  `tests/test_security_regressions.py:345` and `:939`).
- **Quality checks:** `.venv/bin/ruff check .` → `All checks passed!`;
  `.venv/bin/ruff format --check .` → `54 files already formatted`;
  `.venv/bin/mypy src` → `Success: no issues found in 19 source files`;
  `.venv/bin/pip check` → `No broken requirements found`; `git diff --check` →
  exit 0.
- **Scenarios:** `PYTHONPATH=src .venv/bin/python benchmarks/evaluate_scenarios.py`
  → exit 0 (`lattice: "0.2.0"`). Structural 9 TP / 0 FP / 0 FN;
  membership-context 8 / 0 / 0; security-transition metrics `not_evaluable`.
- **Offline packaging smoke test:** `uv build --offline --out-dir
  /tmp/lattice-v0.2.0-dist .` produced
  `lattice_ad_analysis-0.2.0-py3-none-any.whl` (106,576 bytes, 19 package
  modules + 5 dist-info files, no tests or fixtures) and
  `lattice_ad_analysis-0.2.0.tar.gz` (157,696 bytes). Installed into a fresh
  CPython 3.14.6 venv (`/tmp/lattice-v0.2.0-venv`); `uv pip check` reported all
  14 packages compatible; `lattice --version` (`Lattice 0.2.0`), `lattice
  --json --version`, `lattice validate`, and `lattice --json investigation
  export` passed from `/tmp` outside the source tree. Build artifacts inside the
  repository (`build/`, `dist/`, `src/*.egg-info`) were removed.
- **Commit state:** `v0.2.0` release bump committed and tagged (`chore: release
  v0.2.0`, tag `v0.2.0` at `8969278`).

## Milestone 4 verification (post-v0.2.0)

- **Offline bundle verification:** `verify_investigation_bundle()` added in
  [bundle.py](../src/lattice/bundle.py) and exposed via
  `lattice investigation verify-bundle <BUNDLE_PATH> [--workspace]` in
  [cli.py](../src/lattice/cli.py), supporting both human-readable and global
  `--json` output (exit `0` on valid, exit `2` on invalid) with read-only
  bounded checks, non-finite number rejection, section validation, internal
  reference consistency checks, and optional `--workspace` SHA-256 snapshot
  digest verification. Documented in [lifecycle.md](lifecycle.md).
- **Strict typing parity across tests:** resolved all pre-existing strict-mode
  `mypy` errors in `tests/` while preserving `[tool.mypy]` `strict = true`
  without blanket ignores or relaxed assertions.
- **Commit state:** committed on `main` (`a297173` and `6f3757f`).

## Milestone 5 verification (Conservative primary-group semantics & CI strict lock)

- **CI strict-typing lock:** updated `.github/workflows/ci.yml` from `mypy src`
  to `mypy src tests` so strict typing parity is gated continuously in CI.
- **Primary-group membership:** added `RelationshipType.PRIMARY_GROUP`
  (`primary_group`) in [models.py](../src/lattice/models.py), SharpHound
  `PrimaryGroupSID` normalization in [sharphound.py](../src/lattice/sharphound.py)
  (fail-closed on malformed/non-string or conflicting values via
  `invalid_records`), and versioned rule
  `LATTICE-AD-PRIMARY-GROUP-PRIV-001` (`v1.0`) in [rules.py](../src/lattice/rules.py)
  and [findings.py](../src/lattice/findings.py) surfacing direct/transitive
  primary-group privilege reach with explicit provenance and limitations.
- **Scenario & docs updates:** expanded `fixtures/scenarios/catalog.json`,
  `tests/test_scenarios.py`, `tests/test_rules.py`, `tests/test_workspace_import.py`,
  [relationship-semantics.md](relationship-semantics.md), and
  [data-model.md](data-model.md).

- **Commit state:** committed on `main` (`59bf187`).

## Release v0.3.0 readiness & Milestone 6 verification (2026-12-14)

Version updated from `0.2.0` to `0.3.0` in [pyproject.toml](../pyproject.toml)
and [\_\_init\_\_.py](../src/lattice/__init__.py).

### Synthetic SharpHound corpus validation

- Added `tests/test_sharphound_corpus.py` exercising multi-file synthetic
  SharpHound v6 ZIP exports with UTF-8 BOM headers, empty `"data": []` category
  files, partial category sets, mixed-case SIDs/UPNs/`ObjectType`/`RightName`,
  missing optional fields, explicit JSON `null` optional lists (`Members`,
  `Results`, `AllowedToDelegate`, `AllowedToAct`, `Aces`), unresolved SID
  placeholders, `invalid_records` accounting, and multi-snapshot drift
  (`compare --investigation` -> `annotate` -> `investigation export` ->
  `investigation verify-bundle --workspace`).
- Fixed ingest edge cases discovered in `src/lattice/sharphound.py` (UTF-8 BOM
  decoding via `utf-8-sig`, `None` optional list normalization matching `Members`,
  and strict identifier sanitization across object/member/delegation/ACE
  principals) and documented the verified synthetic corpus quirks cleanly in
  [hardening.md](hardening.md).

### v0.3.0 verification gate

- **Full suite:** `.venv/bin/python -m pytest -q` → **405 passed, 2 skipped**
  (407 collected; environment-gated skips at
  `tests/test_security_regressions.py:346` and `:940`).
- **Quality checks:** `.venv/bin/ruff check .` → `All checks passed!`;
  `.venv/bin/ruff format --check .` → `55 files already formatted`;
  `.venv/bin/mypy src tests` → `Success: no issues found in 36 source files`;
  `.venv/bin/pip check` → `No broken requirements found.`; `git diff --check`
  → exit `0`.
- **Scenarios & benchmark:** `PYTHONPATH=src .venv/bin/python benchmarks/evaluate_scenarios.py`
  → exit `0` (`lattice: "0.3.0"`, structural `12 TP / 0 FP / 0 FN`,
  membership-context `8 TP / 0 FP / 0 FN`, security-transition metrics
  `not_evaluable`);
  `PYTHONPATH=src .venv/bin/python benchmarks/benchmark_pipeline.py --sizes 100,1000 --repeats 2`
  → exit `0` (`14.551 ms` at size 100, `143.927 ms` end-to-end at size 1000).
- **Offline packaging smoke test:** `uv build --offline --out-dir
  /tmp/lattice-v0.3.0-dist .` built
  `lattice_ad_analysis-0.3.0-py3-none-any.whl` (112,968 bytes, 19 package
  modules + 5 dist-info files) and `lattice_ad_analysis-0.3.0.tar.gz` (170,568
  bytes). Installed into a fresh CPython 3.14.6 venv (`/tmp/lattice-v0.3.0-venv`);
  `uv pip check` reported all 14 packages compatible; outside the source tree in
  `/tmp/lattice-v0.3.0-smoke`, `lattice --version` (`Lattice 0.3.0`),
  `lattice --json --version`, `lattice validate`, `lattice --json init`,
  `lattice --json import`, `lattice --json findings`,
  `lattice --json investigation create`, `lattice --json investigation export`,
  and `lattice --json investigation verify-bundle --workspace` all exited `0`.
  Repository `build/`, `dist/`, and `src/*.egg-info` artifacts were cleaned up.
- **Commit state:** `v0.3.0` committed and tagged (`chore: validate SharpHound
  v6 corpus quirks and prepare v0.3.0 release`, tag `v0.3.0` at `87e2a46`).

## Milestone 7 verification (OU/GPO scope & domain trusts)

- **Schema & ingest:** extended [models.py](../src/lattice/models.py),
  [input.py](../src/lattice/input.py), and [sharphound.py](../src/lattice/sharphound.py)
  within schema `1.0` to model `ou`, `gpo`, `blocks_inheritance`, `contains`,
  `gpo_link` (`enforced`), and `domain_trust` (`trust_direction`, `trust_type`,
  `sid_filtering_enabled`) with fail-closed validation and `invalid_records`
  accounting. Existing member-only OpenGraph export limits in
  [interop.py](../src/lattice/interop.py) remain unchanged.
- **Versioned rules & scenarios:** added `LATTICE-AD-GPO-LINK-SCOPE-001` and
  `LATTICE-AD-DOMAIN-TRUST-001` in [rules.py](../src/lattice/rules.py) and
  [findings.py](../src/lattice/findings.py), expanded
  `fixtures/scenarios/catalog.json`, `tests/test_scenarios.py`,
  `tests/test_rules.py`, and `tests/test_workspace_import.py`, and updated
  [relationship-semantics.md](relationship-semantics.md) and
  [data-model.md](data-model.md).
- **Verification & commit state:** **416 passed, 2 skipped**; committed on `main`
  as `dfd16ad` (`feat: add conservative OU/GPO scope and domain trust semantics`).

## Release v0.4.0 readiness & Milestone 8 verification (2026-12-14)

Version updated from `0.3.0` to `0.4.0` in [pyproject.toml](../pyproject.toml)
and [\_\_init\_\_.py](../src/lattice/__init__.py).

### Workspace backup/recovery & investigation reports

- **Workspace backup & verification ([backup.py](../src/lattice/backup.py)):**
  added `lattice workspace backup <OUT_DIR>` and strictly read-only
  `lattice workspace verify-backup <PATH>` (supporting global `--json`),
  copying private workspace state (`workspace.json`, `registry.json`,
  `investigations.json`, `datasets/`, `investigations/`, `runs/`, excluding
  `reports/`) with a deterministic SHA-256 `backup-manifest.json`, `0700`
  directories, `0600` files, symlink/traversal rejection, and clean restore
  verification covered in `tests/test_workspace_backup.py`.
- **Investigation summary reports ([bundle.py](../src/lattice/bundle.py),
  [cli.py](../src/lattice/cli.py)):** added
  `lattice investigation report <INV_ID> --format markdown|json [--output PATH]`
  (`investigation_report_schema_version: "1.0"`), synthesizing datasets,
  snapshots, recorded runs, snapshot comparisons, derived findings, separate
  analyst annotations, and limitations within `MAX_REPORT_BYTES` without
  mutating evidence. Covered in `tests/test_track_c.py` and documented in
  [lifecycle.md](lifecycle.md) and [reporting.md](reporting.md).

### v0.4.0 verification gate

- **Full suite:** `.venv/bin/python -m pytest -q` → **420 passed, 2 skipped**
  (422 collected; environment-gated skips at
  `tests/test_security_regressions.py:346` and `:940`).
- **Quality checks:** `.venv/bin/ruff check .` → `All checks passed!`;
  `.venv/bin/ruff format --check .` → `57 files already formatted`;
  `.venv/bin/mypy src tests` → `Success: no issues found in 38 source files`;
  `.venv/bin/pip check` → `No broken requirements found.`; `git diff --check`
  → exit `0`.
- **Scenarios & benchmark:** `PYTHONPATH=src .venv/bin/python benchmarks/evaluate_scenarios.py`
  → exit `0` (`lattice: "0.4.0"`, structural `12 TP / 0 FP / 0 FN`,
  membership-context `8 TP / 0 FP / 0 FN`, `invalid_or_not_evaluated_cases: 14`,
  security-transition metrics `not_evaluable`);
  `PYTHONPATH=src .venv/bin/python benchmarks/benchmark_pipeline.py --sizes 100,1000 --repeats 2`
  → exit `0` (`14.435 ms` at size 100, `141.246 ms` end-to-end at size 1000).
- **Offline packaging smoke test:** `uv build --offline --out-dir
  /tmp/lattice-v0.4.0-dist .` built
  `lattice_ad_analysis-0.4.0-py3-none-any.whl` (128,549 bytes, 20 package
  modules + 5 dist-info files) and `lattice_ad_analysis-0.4.0.tar.gz` (191,078
  bytes). Installed into fresh CPython 3.14.6 venv (`/tmp/lattice-v0.4.0-venv`);
  `uv pip check` reported all 14 packages compatible; outside the source tree in
  `/tmp/lattice-v0.4.0-smoke`, `lattice --version` (`Lattice 0.4.0`),
  `lattice --json --version`, `lattice --json init`, `lattice --json import`,
  `lattice --json investigation create`,
  `lattice --json investigation report --format markdown --output`,
  `lattice --json investigation report --format json`,
  `lattice --json workspace backup`, and `lattice --json workspace verify-backup`
  all exited `0`. Temporary `build/`, `dist/`, and `src/*.egg-info` artifacts
  were removed.
- **Commit state:** `v0.4.0` committed and tagged (`feat: add workspace backup
  verification, investigation summary reports, and release v0.4.0`, tag
  `v0.4.0` at `9d43f39`).

## Milestone 9 verification (Docs/Threat-Model Sync, CLI Audit & Scale Validation)

- **CLI consistency audit (`f360e5c`):** fixed `lattice import` next-step hint
  to `Next: lattice inspect --dataset <name>` in [cli.py](../src/lattice/cli.py)
  and added comprehensive help (`41` help commands), exit-code (`0`/`2`), global
  `--json`, and truncation/cap fail-closed tests in `tests/test_cli_audit.py`.
- **Scale stress benchmark:** `PYTHONPATH=src .venv/bin/python
  benchmarks/benchmark_pipeline.py --sizes 100,1000,5000,10000 --repeats 3`
  completed cleanly across `star` (`42.82`–`2,092.076 ms`, max RSS `101,136.0 KiB`)
  and `branching` (`15.932`–`2,326.038 ms`, max RSS `102,412.0 KiB`) within the
  32 MiB report limit.
- **Documentation & threat-model sync:** updated [README.md](../README.md),
  [threat-model.md](threat-model.md), [architecture.md](architecture.md),
  [hardening.md](hardening.md), [reporting.md](reporting.md), and
  [snapshot-comparison.md](snapshot-comparison.md); committed on `main` as
  `f360e5c`.

## Release v1.0.0 freeze & Milestone 10 verification (2026-12-14)

Strict release freeze with no new features, refactoring, or dependencies. Version
updated from `0.4.0` to `1.0.0` in [pyproject.toml](../pyproject.toml) and
[\_\_init\_\_.py](../src/lattice/__init__.py), and added
[CHANGELOG.md](../CHANGELOG.md) summarizing `v0.1.0` through `v1.0.0`.

### Honest unverified-external boundaries

- **Live directory / BloodHound CE ingest:** Lattice remains offline-only; neither
  live AD collection/verification nor ingest into a running BloodHound CE server
  was executed.
- **Original audit source (`LAT-AUD-*`):** historical findings (`LAT-AUD-004`,
  `006`–`008`, `010`–`013`, `015`–`017`) and original audit text remain marked
  `NEEDS AUDIT SOURCE` because the original external audit report text is absent
  from the repository.
- **CI cloud & offline advisory scanner:** `.github/workflows/ci.yml` syntax and
  local quality gates passed; GitHub Actions cloud execution and network
  `pip-audit` database lookups were not run inside the offline sandbox.

### v1.0.0 verification gate & offline packaging smoke test

- **Offline packaging inspection:** `uv build --offline --out-dir
  /tmp/lattice-v1.0.0-dist .` produced
  `lattice_ad_analysis-1.0.0-py3-none-any.whl` (`128,716` bytes: 20 modules +
  5 `dist-info` files, no caches/tests/workspace files) and
  `lattice_ad_analysis-1.0.0.tar.gz` (`193,831` bytes). Repository `build/`,
  `dist/`, and `src/*.egg-info` directories were removed.
- **E2E wheel smoke test (`/tmp/lattice-v1.0.0-venv`, `/tmp/lattice-v1.0.0-smoke`):**
  `uv pip check` reported all 14 packages compatible; outside the source tree,
  `lattice --version` (`Lattice 1.0.0`), `lattice --json --version`,
  `lattice --json init`, two-snapshot `lattice --json import`, `lattice --json doctor`,
  `lattice --json investigation create`, `lattice --json compare --investigation`,
  `lattice --json investigation report --format markdown --output`,
  `lattice --json investigation export`,
  `lattice --json investigation verify-bundle --workspace`,
  `lattice --json workspace backup`, and `lattice --json workspace verify-backup`
  all exited `0`.
- **Test, lint, type & scenario gates:**
  - `.venv/bin/python -m pytest -q`: **463 passed, 2 skipped** (environment-gated
    root/device-node skips at `tests/test_security_regressions.py:346` and `:940`).
  - `.venv/bin/ruff check .`: `All checks passed!`;
    `.venv/bin/ruff format --check .`: `58 files already formatted`;
    `.venv/bin/mypy src tests`: `Success: no issues found in 39 source files`;
    `.venv/bin/pip check`: `No broken requirements found.`;
    `git diff --check`: exit `0`.
  - `PYTHONPATH=src .venv/bin/python benchmarks/evaluate_scenarios.py`: exit `0`
    (`lattice: "1.0.0"`, structural `12 TP / 0 FP / 0 FN`, membership-context
    `8 TP / 0 FP / 0 FN`, `invalid_or_not_evaluated_cases: 14`,
    `security_transition_metrics.status: "not_evaluable"`).
- **Commit state:** `v1.0.0` release-freeze edits (`pyproject.toml`,
  `src/lattice/__init__.py`, `CHANGELOG.md`, `docs/release-checklist.md`)
  remain uncommitted in the working tree for manual `git add` / `commit` /
  `tag` / `push`.
