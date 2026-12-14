# Changelog

All notable releases of Lattice are summarized below. Every release maintains
the offline-first, bounded JSON workspace architecture and schema version `1.0`
input interchange compatibility without implicating exploitability or live AD state.

## [1.0.0] — 2026-12-14

### Changed and Verified

- Release freeze for Lattice `1.0.0` with no new runtime dependencies or schema breaking changes.
- CLI help/consistency polish (`lattice import` next-step hint fixed to `lattice inspect --dataset ...`), exit-code (`0`/`2`) and global `--json` audit (`tests/test_cli_audit.py`).
- Pipeline scale stress validation across `100`, `1,000`, `5,000`, and `10,000` objects/edges (`star` and `branching` shapes) and fail-closed truncation/cap regression coverage.
- Synchronized documentation (`README.md`, `docs/threat-model.md`, `docs/architecture.md`, `docs/hardening.md`, `docs/reporting.md`, `docs/snapshot-comparison.md`, `docs/release-checklist.md`) with current rules, bounds, and explicit non-goals.

## [0.4.0] — 2026-12-14

### Added

- **Conservative OU/GPO & domain trust semantics (`dfd16ad`):** schema `1.0`-compatible `ou` and `gpo` objects (`blocks_inheritance`), `contains`, `gpo_link` (`enforced`), and `domain_trust` (`trust_direction`, `trust_type`, `sid_filtering_enabled`) with fail-closed validation, `invalid_records` accounting, and versioned rules `LATTICE-AD-GPO-LINK-SCOPE-001` and `LATTICE-AD-DOMAIN-TRUST-001`.
- **Workspace backup & verification (`9d43f39`):** `lattice workspace backup <OUT_DIR>` and strictly read-only `lattice workspace verify-backup <PATH>` copying only private state (`workspace.json`, `registry.json`, `investigations.json`, `datasets/`, `investigations/`, `runs/`) with a deterministic SHA-256 manifest, `0700`/`0600` permissions, and symlink/traversal rejection.
- **Investigation summary reports (`9d43f39`):** `lattice investigation report <INV_ID> --format markdown|json [--output PATH]` synthesizing linked datasets/snapshots, runs, comparisons, derived findings, separate analyst annotations, and explicit limitations under `MAX_REPORT_BYTES`.

## [0.3.0] — 2026-12-14

### Added and Fixed

- **Offline bundle verification (`a297173`):** `lattice investigation verify-bundle <BUNDLE_PATH> [--workspace]` for read-only, bounded validation of schema, sections, non-finite numbers, cross-references, and workspace SHA-256 fingerprints.
- **CI strict typing parity (`6f3757f`, `59bf187`):** resolved all strict-mode `mypy` issues across `tests/` and enforced `mypy src tests` in CI.
- **Conservative primary-group semantics (`59bf187`):** normalized `PrimaryGroupSID` (`primary_group`) without conflating explicit `member_of` edges and added `LATTICE-AD-PRIMARY-GROUP-PRIV-001`.
- **Realistic SharpHound v6 corpus validation (`87e2a46`):** multi-file BOM (`utf-8-sig`), empty `"data": []`, partial categories, explicit `null` optional lists, unresolved SID placeholders, and strict identifier checks documented in `docs/hardening.md`.

## [0.2.0] — 2026-12-14

### Added and Fixed

- **SharpHound & OpenGraph hardening (`2ece7f1`):** fail-closed normalization on malformed records, non-string metadata/object types, and OpenGraph export checks.
- **Conservative rule & property scoping (`f7de748`):** restricted `unconstrained_delegation` to `user`/`computer`, aligned rule applicability, and tightened `invalid_property_scope`.
- **Analyst workflow polish (`e611b26`):** global `--json` output mode across CLI commands, snapshot comparisons linked to `INV-*` records (`compare --investigation`), and bounded deterministic `investigation export` bundles separating evidence, findings, and annotations.

## [0.1.0] — 2026-12-14

### Initial Release (`94ffa4d`)

- Schema `1.0` strict Pydantic validation (`objects`, `relationships`, bounded reads, diagnostic escaping), deterministic NetworkX graph construction, bounded DFS path enumeration (`structural` and `member_of`-only `semantics-aware`), and report schema `1.4` (`json`, `terminal`, `html`, `md`, `csv`, `svg`, optional PDF).
- Private JSON workspace (`init`, `status`, `doctor`, `inspect`), additive dataset/snapshot/investigation/run lifecycle (`dataset`, `snapshot`, `investigation`, `run`), separate analyst annotations (`findings`, `show`, `annotate`), snapshot comparison (`compare`), investigation/remediation review (`investigate`), and export-only BloodHound CE v9.8.0 OpenGraph output (`export`).
