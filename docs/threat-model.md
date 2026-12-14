# Threat model

## Scope and system type

Lattice is an offline Python package and command-line tool. It reads a local
UTF-8 JSON dataset, validates it against a strict schema, builds an in-memory
graph, enumerates bounded paths, and writes local reports or exports. It makes
no network requests and has no server, database, authentication system,
session store, WebSocket endpoint, multi-user workspace, reverse proxy, or
container deployment.

The security-relevant boundaries are therefore local: untrusted dataset or
SharpHound JSON/ZIP inputs cross into bounded parsers/importers, private state
persists in a single-user `0700`/`0600` JSON workspace with atomic writes and
deterministic `workspace backup`/`verify-backup` directories, derived analysis and
investigation syntheses (`investigate`, `compare`, `investigation export`,
`investigation verify-bundle`, `investigation report`, `export`) cross into
bounded serializers and atomic file writers, and the operator's filesystem and
terminal receive potentially sensitive or hostile text. Controls for web
authentication, session lifecycle, multi-user workspace isolation, SQL roles
and transactions, WebSocket subscriptions, CSRF, cookies, and container
hardening are **non-goals and not applicable to the current single-user CLI**
because no network server, database, or multi-tenant runtime exists.

This document reflects the `v0.4.0` implementation as verified on 2026-12-14. It
does not certify the application or establish real-world Active Directory
correctness.

## Assets

| Asset | Why it matters | Current handling |
| --- | --- | --- |
| Input datasets & SharpHound archives | May contain identity names, SIDs, permissions, OU/GPO/trust metadata, and secret-bearing source fields | Regular-file 10 MiB JSON / 256 MiB ZIP (200× ratio, 2,048 entries, 64 MiB JSON) caps; UTF-8 BOM handled; raw SharpHound source records discarded after SHA-256 manifest; not uploaded or encrypted by Lattice |
| Private JSON workspace (`workspace.json`, `registry.json`, `datasets/`, `investigations/`, `runs/`, `investigations.json`) | Stores normalized evidence, immutable run provenance, investigation history, and separate analyst annotations | Owner-only `0700` dirs / `0600` atomic writes under XDG paths; symlink refusal; `doctor` verifies structure, permissions, and SHA-256 fingerprints; offline `workspace backup` and read-only `verify-backup` |
| Generated reports, bundles, and exports | Repeat input evidence and findings and may be shared outside the analysis host | Deterministic local files with owner-only temporary permissions; 32 MiB cap (`MAX_REPORT_BYTES`); `verify-bundle` checks schema, non-finite numbers, cross-references, and optional `--workspace` SHA-256 match |
| Analysis conclusions | A path, GPO link, or trust record may be misread as exploitability or live effective policy | Typed interpretation labels; `unassessed`/`limited`/`context_required`; explicit unmodeled observations and limitations |
| Local output paths | `--force` can replace files on the operator's host | Private staging; descriptor-relative publication; non-regular destinations refused; symlinks replaced rather than followed; replacement restricted by the documented directory trust predicate |
| Developer and CI supply chain | A compromised dependency or workflow could alter released code or expose credentials | Bounded dependency ranges; CI dependency audit, secret scan, pinned Actions, read-only permissions, `mypy src tests` |
| Repository secrets | CI or local credentials must not enter commits or logs | `.env*` ignored; CI uses no repository secrets; gitleaks scans history and working tree |

## Trust boundaries

1. **Untrusted JSON file → parser.** File size, encoding, nesting, numeric
   literals, duplicate keys, schema shape, identifiers, and cross-record
   references are validated before graph construction.
2. **Validated model → graph/analysis.** Public graph, analysis, and findings
   boundaries revalidate models or reject inconsistent analysis evidence.
3. **Analysis result → report/export serializers.** Report schemas are strict;
   evidence is cross-checked against the input; output size is bounded.
4. **Report text → terminal or downstream consumer.** Input-derived diagnostic
   text is escaped; JSON is serialized with `allow_nan=False`; terminal output
   is still untrusted content.
5. **Lattice process → local filesystem.** Output paths are caller-selected.
   Report writes use private staging and descriptor-relative publication where
   available. Non-overwrite publication is a hard link, and `--force` on an
   initially absent destination is also hard-link creation; replacement of an
   initially existing destination is restricted by the documented directory
   trust predicate. ACLs, network filesystems, filesystem support for
   directory-descriptor operations, and path choice remain operator
   responsibilities.
6. **Repository/CI → release artifact.** Tests, lint, type checks, dependency
   audit, and secret scan run in CI with read-only repository permission.

## Threat actors and scenarios

| ID | Actor / scenario | Existing mitigation | Residual risk / verification |
| --- | --- | --- | --- |
| S-01 | A malicious or corrupted export attempts parser crashes, recursion, huge integers, duplicate keys, or oversized collections | Size, nesting, integer, collection, and diagnostic bounds; strict Pydantic models; duplicate-key rejection; exact-limit and one-over tests | Bounds are safety ceilings, not memory guarantees. Covered by `tests/test_input.py`. |
| S-02 | A hostile metadata key or field name injects ANSI escapes, newlines, bidi overrides, zero-width formatting characters, line/paragraph separators, or surrogates into terminal diagnostics | `Diagnostic` escapes C0/C1 controls, bidi controls, zero-width/separator characters, and lone surrogates; echoed text is bounded | Fixed as L-01. Covered by `tests/test_security_regressions.py` and `tests/test_terminal_identifier_escaping.py`. |
| S-03 | An operator or privileged automation uses `--force` on a device, FIFO, socket, or directory | Writer refuses non-regular destinations and revalidates the destination through the pinned parent descriptor. Replacement of an initially existing entry is refused unless the directory is trusted for replacement and the entry present at publication passes the same gate | Fixed as L-02 and L-06. The final rename is not type-conditional; an initially absent destination is created only by hard link. Unprotected races remain possible on the documented weaker platform fallback. Covered by `tests/test_security_regressions.py`. |
| S-04 | A symlink or hardlink causes a report write to modify an unintended target, or another directory writer substitutes the temporary source | Report data is written inside a private `0700` staging directory with exclusive, no-follow creation; publication uses descriptor-relative link/replace; symlinks are replaced, not followed; replacement of an initially existing entry is refused unless the directory is trusted for replacement; an initially absent destination is created by hard link, so a concurrent creator wins | The final rename remains type-agnostic, and ACL/network-filesystem semantics may not match POSIX mode bits. Covered by regression tests. |
| S-05 | Reports leak the analyst's local filesystem path or unrelated local files | Reports contain a canonical input fingerprint, not the source path; writer writes one explicit destination | JSON and terminal output still contain sensitive dataset content by design. Covered by `test_report_does_not_disclose_input_filesystem_path`. |
| S-06 | A compromised or vulnerable dependency alters behavior or executes code | Bounded direct dependency ranges; `pip-audit` in CI; `pip check`; no runtime network or telemetry | No lockfile or hash-pinned install; advisory scans cover known, not unknown, vulnerabilities. |
| S-07 | A pull request or contributor exposes a secret in code, tests, or history | `.env*` ignored; gitleaks scans Git history and working tree; workflow uses read-only permissions and no secrets | Secret scanning can miss novel formats; repository settings and human review remain necessary. |
| S-08 | Another user on a shared host reads reports or the analysis process | Output files use owner-only temporary permissions; no service or shared daemon | Parent directory permissions, backups, swap, and shell history are outside Lattice's control. |
| S-09 | An analyst treats a modeled membership path as proof of privilege escalation or current state | Findings use `unassessed` severity, `limited` confidence, `context_required` priority, explicit assumptions, and `not_modeled` transitions | Wording cannot prevent misuse. Human validation is required. |
| S-10 | An export includes records the recipient should not see | CLI is single-user and exports only the explicitly supplied local dataset | There is no per-user authorization. A future service must filter by authorization before export. |
| S-11 | Stale or incomplete evidence is treated as current fact | Fingerprint, provenance preservation, truncation flags, and snapshot identity/completeness metadata | No live verification; freshness is unknown unless the source provides it. |
| S-12 | Dense graphs or adversarial branching exhaust CPU or memory | Graph, path length, returned path, expansion, and output caps; truncation is explicit | Simple-path enumeration can still be exponential within the caps. Benchmarks are synthetic. |
| S-13 | An operator or automation supplies a FIFO, socket, device, or directory instead of a dataset, causing a blocking open or unintended local reads | Named paths accept regular files only; the path is opened with `O_NONBLOCK` where available and the descriptor is validated with `fstat()` before any read. The explicit `-` argument reads bounded bytes from standard input instead of opening a path. | Fixed as L-05. On a platform without `O_NONBLOCK`, a narrow path-replacement race could still wait during open. Covered by `tests/test_input.py`. |
| S-14 | A hostile SharpHound ZIP archive attempts decompression bombs, path traversal (`..` / drive letters), symlink extraction, BOM/null/surrogate crashes, or secret exfiltration via raw attribute retention | `sharphound.py` never extracts ZIP entries to disk; enforces regular-file checks, compression-ratio/size/entry caps, traversal/symlink rejection, strict `utf-8-sig` + non-finite/int bounds, fail-closed `invalid_records` accounting, and stores only normalized schema 1.0 + SHA-256 manifest | Bounded corpus & ZIP checks in `tests/test_workspace_import.py`, `tests/test_release_remediation.py`, and `tests/test_sharphound_corpus.py`. |
| S-15 | An attacker or misconfigured backup/bundle tampers with persisted workspace files, substitutes symlinks/traversal entries, injects `NaN`/untracked files, or corrupts snapshot provenance | `workspace backup` copies only allowlisted private state with atomic `0700`/`0600` staging; `workspace verify-backup` and `investigation verify-bundle [--workspace]` operate strictly read-only, reject symlinks/traversal/broad permissions/non-finite numbers/untracked files, and check SHA-256 digests and internal references | Covered by `tests/test_workspace_backup.py` and `tests/test_track_c.py`. At-rest encryption and live-workspace OS-level user isolation depend on host filesystem controls. |

## Confirmed findings

These were verified in this repository. Severity reflects the local CLI threat
model, not a remote-service model.

| ID | Severity | Finding | Evidence and status |
| --- | --- | --- | --- |
| L-01 | Low | Diagnostic locations and messages could contain raw terminal control characters copied from untrusted JSON keys, allowing ANSI escape injection or line spoofing in `lattice validate` output. | Before the fix, `parse_text` returned a location containing `\x1b[31m`. Fixed in `src/lattice/input.py` by escaping controls, bidi overrides, zero-width/separator characters, and surrogates on `Diagnostic` construction. Regression: `test_diagnostic_location_escapes_terminal_controls`, `test_cli_validate_does_not_emit_raw_terminal_escapes`, `test_zero_width_and_separator_characters_are_escaped`. |
| L-02 | Low | `write_report_content(..., overwrite=True)` could call `os.replace` on any destination, including a device, FIFO, socket, or directory. A privileged operator could replace a system entry such as `/dev/null` by mistake. | Confirmed from the previous implementation. Fixed in `src/lattice/reporting.py` with non-following destination checks before and immediately before publication through the pinned parent descriptor. Regression: `test_report_writer_refuses_non_regular_destinations`, `test_report_writer_refuses_socket_destination`, `test_report_writer_refuses_character_device_destination`, and `test_destination_swapped_to_fifo_after_initial_validation_is_refused`. |
| L-03 | Medium (process) | The repository had no CI workflow, so dependency advisories, secret leaks, lint security rules, and the test matrix were not enforced on changes. | Confirmed by the absence of `.github/workflows`. Added `.github/workflows/ci.yml` with pinned Actions, read-only permissions, Python 3.11–3.14 tests, Ruff `S` rules, mypy, `pip check`, `pip-audit`, and gitleaks. CI has not been executed in this local environment. |
| L-04 | Low | Ruff selected correctness and bugbear rules but not the bandit-derived `S` security rules; production code also relied on `assert` for invariants that disappear under `python -O`. | Confirmed with `ruff check --select S`. Added `S` to the lint selection, replaced three production assertions with explicit checks, and scoped test/benchmark ignores. |
| L-05 | Low | `parse_file` opened any caller-selected path, so a FIFO with no writer could block the CLI indefinitely, and directories, sockets, and devices were handled as generic read errors rather than rejected explicitly. | Confirmed from the previous `Path.open("rb")` implementation. Fixed in `src/lattice/input.py` with a regular-file policy, `O_NONBLOCK` open, and authoritative `fstat()` validation before reading. Regressions: `test_fifo_input_is_rejected_without_waiting_for_writer`, `test_fifo_replaced_after_preflight_is_rejected_by_fstat`, `test_cli_rejects_unsupported_input_type_without_traceback`, and the symlink/device tests in `tests/test_input.py`. |
| L-06 | Low; Medium for privileged or shared-directory automation | The report writer validated the destination with `lstat()` and later called `os.replace()` by path. A principal with write access to the destination directory could substitute a FIFO, socket, or device after validation, or unlink the named temporary file and substitute attacker-controlled content before publication. | Confirmed deterministically in the previous implementation. Fixed in `src/lattice/reporting.py` with a private `0700` staging directory, exclusive/no-follow temporary creation, descriptor-relative link/replace, descriptor-relative destination rechecks, and a replacement trust gate. An initially absent destination is always created by hard link, even with `--force`, so a concurrent creator wins instead of being replaced. Replacement of an initially existing entry is refused in group- or other-writable non-sticky directories, in sticky directories owned by another non-root UID, in sticky directories owned by the process UID, and in any group- or other-writable directory when running as root; only a root-owned sticky directory used by a non-root process may qualify, and only for an entry owned by the effective UID. Residual: the final rename is not type-conditional; POSIX mode bits cannot fully describe ACLs or network-filesystem authorization; the path-based fallback lacks the descriptor and staging guarantees. Regressions are in `tests/test_security_regressions.py`. |

## Potential risks and recommendations

These are not confirmed exploitable defects in the current local CLI.

- **P-01 — No encryption at rest.** Datasets and reports may contain sensitive
  organizational data; Lattice does not encrypt them. Recommendation: use
  encrypted storage and access-controlled directories; consider optional
  output encryption only with a reviewed key-management design.
- **P-02 — No signed releases or SBOM.** CI audits known advisories but does not
  produce a signed artifact or software bill of materials. Recommendation: add
  a CycloneDX/SPDX SBOM and release signing in the release process, not in the
  analysis runtime.
- **P-03 — No lockfile or hash-pinned installation.** `pyproject.toml` uses
  compatible ranges, so CI resolves current versions. Recommendation: add a
  reviewed constraints/lock file for releases and enable dependency update
  automation; keep `pip-audit` as a detection control, not a guarantee.
- **P-04 — FIFO/device input can block or consume local resources.** The
  previous `parse_file` bounded bytes read but opened any path, so a FIFO with
  no writer could block before the bound applied. `parse_file` now accepts only
  regular files, opens with `O_NONBLOCK` where available, and validates the
  descriptor with `fstat()` before reading. Residual: a platform without
  `O_NONBLOCK` retains a narrow open-time race, and shell process substitution
  is intentionally rejected. Recommendation: for unattended automation, keep
  an outer process timeout and materialize generated JSON as a regular file.
- **P-05 — Parent-directory and shared-host risks.** Report publication pins the
  parent directory, always creates an initially absent destination by hard link,
  and restricts `--force` replacement of an initially existing entry to
  directories where an untrusted principal cannot race the entry. A symlinked
  parent selected by the operator is still followed, and ACLs or
  network-filesystem authorization may differ from POSIX mode bits. The final
  rename is not type-conditional.
  Recommendation: run with least privilege, use a dedicated output directory
  owned by the account, and do not run privileged or automated writes in a
  shared temporary or group-writable directory. Platforms without
  descriptor-relative primitives retain the weaker path-based fallback.
- **P-06 — No audit log.** The local CLI does not record who ran which analysis.
  Recommendation: if deployed as a service, add an audit event for actor,
  action, target resource, timestamp, and outcome, excluding raw dataset
  content and secrets.
- **P-07 — No authorization or tenant isolation.** There is no service or
  multi-user store. Recommendation: do not add portable export or shared
  workspaces without an authorization model and tests for cross-user access.
- **P-08 — OpenGraph export includes the whole supplied dataset.** This is
  correct for a local single-user export, but a future service must filter
  records by the requester's authorization and record the export manifest.

## OWASP ASVS reference mapping

ASVS 5.0 chapter references are indicative; no formal ASVS certification is
claimed.

| ASVS area | Applicability | Current position |
| --- | --- | --- |
| V1 Encoding and Sanitization | Applicable | Diagnostics escape terminal controls, bidi, zero-width/separator, and surrogate characters; JSON serialization disables NaN/Infinity and is not altered by terminal escaping; terminal output remains untrusted text. |
| V2 Validation and Business Logic | Applicable | Strict schema, duplicate/reference checks, bounded analysis, explicit truncation, and evidence cross-checks. |
| V5 File Handling | Applicable | Bounded reads from regular files and in-memory ZIPs; nonblocking open and `fstat()` validation; `0700`/`0600` private XDG workspace and backups; symlink/traversal refusal in workspace, backups, and bundles; private staging and descriptor-relative publication on Linux/POSIX; replacement trust gate. Input and output paths remain caller-selected. |
| V6 Authentication / V7 Session Management / V8 Authorization | Not applicable | No authentication, sessions, or authorization components exist. A service deployment requires a new review. |
| V9 Self-contained Tokens / V10 OAuth and OIDC | Not applicable | No tokens or external identity providers. |
| V11 Cryptography | Partial | SHA-256 is used for input/report fingerprints; no encryption or signing. |
| V12 Secure Communication | Not applicable | No network communication. |
| V13 Configuration | Partial | `.env*` ignored; CI uses pinned Actions and read-only permissions; no deployment configuration or secret manager. |
| V14 Data Protection | Partial | Sensitive-data handling and owner-only output permissions are documented; no at-rest encryption. |
| V15 Secure Coding and Architecture | Applicable | Typed models, revalidation at public boundaries, strict lint/type checks, regression tests, and explicit evidence limitations. |
| V16 Logging and Monitoring | Not applicable / future | No audit log in the local CLI; diagnostics are bounded and escaped. A service needs structured audit events. |

## Explicit non-goals

The following are intentionally outside Lattice's local CLI threat model and are
absent by design:

- **No network collection or telemetry:** no LDAP/AD queries, Kerberos/SMB traffic, update checks, or external HTTP calls.
- **No database server or multi-user service:** JSON workspace files only; no SQLite, API server, GUI, sessions, RBAC, or multi-writer locking.
- **No at-rest encryption or artifact signing:** filesystem permissions (`0700`/`0600`) and SHA-256 integrity manifests protect against accidental exposure and undetected modification, not a host-root compromise or storage theft.

## Verification methods

Executed locally in this repository on 2026-12-14 (see [release-checklist.md](release-checklist.md) for current gate counts and packaging checks):

- `.venv/bin/python -m pytest -q` — full suite including security, bundle-verification, backup/tamper, SharpHound corpus, and scale-limit tests (`tests/test_security_regressions.py` has 2 environment-gated root/device-node skips under unprivileged user namespaces).
- Deterministic report-writer injection tests for late FIFO swaps, staging-name substitution, descriptor-relative publication arguments, cleanup, and the replacement trust matrix; no timing-based race tests are used.
- `.venv/bin/ruff check .` (including `S` security rules), `.venv/bin/ruff format --check .`, `.venv/bin/mypy src tests` (strict parity), and `.venv/bin/pip check`.
- Scale stress runs via `benchmarks/benchmark_pipeline.py --sizes 100,1000,5000,10000 --repeats 3 --shapes star,branching` and `benchmarks/evaluate_scenarios.py`.
- CI additionally configures pinned Actions, read-only permissions, Python 3.11–3.14 test matrix, `pip-audit`, and `gitleaks` (note: external advisory DB and GitHub Actions cloud execution are not run inside the offline sandbox).

## Residual limitations

Lattice is not a live security scanner, does not authenticate to a directory,
does not verify current permissions or exploitability, and cannot prove that a
dataset is complete or authentic. Its reports can contain sensitive identity
and organizational data. Local execution is not encryption. The security
controls above reduce specific local risks; they do not establish that the
application or any analyzed environment is secure.
