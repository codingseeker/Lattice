# Lattice

Lattice is an offline-first research tool for analyzing exported Active Directory (AD) object and relationship data. It validates a documented input contract, builds a graph only from explicitly supported relationships, and explains potential paths between selected principals and targets.

A modeled path is an analytical result, not evidence that a path is exploitable in a live environment. Lattice does not enumerate a domain, contact domain controllers, execute paths, collect credentials, or perform lateral movement.

## Quickstart

Install Lattice cleanly as a local CLI tool and run zero-ceremony scans directly against a SharpHound export directory, `.zip` archive, category `.json`, or schema 1.0 `.json` file with zero workspace disk side effects:

```bash
uv tool install -e .

lattice ./sharphound_export
lattice ./collection.zip
lattice ./sharphound_export --from alice --to "Domain Admins"
lattice ./sharphound_export --json
lattice diff ./snap_before ./snap_after
```

Use `--from` and `--to` with object names (case-insensitive exact or unique substring match) or exact identifiers (`ObjectIdentifier` / SID) to filter findings and print structural path trees. Omit both flags to evaluate all modeled rules across the input, or use `lattice diff` to compare any two snapshots directly without creating a workspace.

## Validate a dataset

Lattice accepts schema version 1.0 JSON with `user`, `group`, `computer`, `domain`, `ou`, and `gpo` objects and the documented relationship allowlist (`member_of`, `primary_group`, `contains`, `gpo_link`, `domain_trust`, selected ACL rights, replication rights, computer/session relationships, and delegation observations). See [`docs/data-model.md`](docs/data-model.md) and the synthetic example at [`fixtures/synthetic/valid.json`](fixtures/synthetic/valid.json).

```bash
lattice validate fixtures/synthetic/valid.json
lattice graph fixtures/synthetic/valid.json
lattice analyze fixtures/synthetic/valid.json --source SYN-USER-001 --target SYN-GROUP-001
lattice report fixtures/synthetic/valid.json --source SYN-USER-001 --target SYN-GROUP-001 --format json
lattice compare before.json after.json --source SYN-USER-001 --target SYN-GROUP-001
lattice investigate fixtures/synthetic/valid.json --source SYN-USER-001 --target SYN-GROUP-001
lattice export fixtures/synthetic/valid.json --output opengraph.json
lattice validate - < fixtures/synthetic/valid.json
```

Named input paths must resolve to regular files. Use `-` as the input argument to read one UTF-8 JSON document from standard input; standard input is subject to the same 10 MiB limit, and malformed or invalid input is reported with the normal exit codes. Pass global `--json` before a subcommand (for example `lattice --json validate ...` or `lattice --json findings`) to emit one deterministic machine-readable JSON document on standard output without changing exit codes or human-readable defaults. Errors and warnings are written to standard error; data and confirmations are written to standard output. Successful commands exit `0`; invalid input or an unsafe/incomplete operation exits `2`.

Validation is offline and checks the schema, identifiers, duplicate IDs, and relationship references. Unsupported relationship types are rejected. Repeated relationship records are retained with a warning. The graph command builds a normalized directed multigraph; analyze reports bounded paths, membership/ACL/computer/delegation review findings, and any observed relationships outside implemented rule scope; report creates evidence-linked findings and terminal, JSON, HTML, Markdown, CSV, or SVG output. CLI exports pseudonymize identifiers and omit object names by default; use `--include-identifiers` only for authorized reports. PDF output uses the optional local ReportLab renderer (`python -m pip install 'lattice-ad-analysis[reports]'`). Renderers consume the same structured analysis result and do not access original collection files. The current schema cannot determine group sensitivity or effective permissions, so it does not assign severity or claim exploitability. See [docs/reporting.md](docs/reporting.md).

## Private workspace and SharpHound import

Lattice can create a user-owned workspace under `$XDG_DATA_HOME/lattice/workspaces/default` (or `~/.local/share/lattice/workspaces/default`) and private application directories under the XDG config, data, cache, and state roots. Set `LATTICE_WORKSPACE` to select a workspace name. Current ingestion accepts SharpHound collection format versions 5 and 6 directories, category JSON files (`*_users.json`, `*_groups.json`, `*_computers.json`, `*_domains.json`, `*_ous.json`, `*_gpos.json`), or ZIP archives containing category files. The importer stores IDs, names, object types, `PrimaryGroupSID` assignments, OU/GPO structural scope (`Links`, `ChildObjects`, `blocksinheritance`), domain `Trusts`, direct group membership, typed computer `AdminTo`, `CanRDP`, `ExecuteDCOM`, `CanPSRemote`, and `HasSession` evidence, constrained and resource-based delegation observations (`AllowedToDelegate` and `AllowedToAct`), and selected typed ACL evidence (`GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `ForceChangePassword`, `AllExtendedRights`, `GetChanges`, and `GetChangesAll`); other attributes, including secret-bearing values, are discarded. All supported review rules produce qualified leads without claiming effective access or a validated attack path; `LATTICE-AD-PRIMARY-GROUP-PRIV-001` surfaces privileged primary-group assignments, `LATTICE-AD-GPO-LINK-SCOPE-001` surfaces GPO links targeting domains or privileged OUs, and `LATTICE-AD-DOMAIN-TRUST-001` surfaces cross-domain trust metadata with explicit uncertainty when fields are omitted. Import records a SHA-256 source identity and per-category manifest in `collection.json`; raw source records are not persisted because they can contain secrets. Use `lattice inspect` to see imported categories, missing core coverage, source identity, and snapshot limitations. Effective GPO/WMI/RSOP evaluation, ADCS, effective token construction, live trust enforcement, and effective ACL analysis remain unsupported; observed records outside implemented rule scope are reported explicitly rather than silently ignored.

```bash
lattice init
lattice import ./collection.zip
lattice dataset list
lattice snapshot list
lattice investigation create --title "Exposure review" --dataset collection
lattice investigation status INV-... --status active --note "Triage started"
lattice compare SNP-... SNP-... --source S-1-... --target S-1-... --investigation INV-...
lattice investigation export INV-... --output bundle.json
lattice investigation verify-bundle bundle.json --workspace
lattice investigation report INV-... --format markdown --output inv-report.md
lattice workspace backup ./ws-backup
lattice workspace verify-backup ./ws-backup
lattice report collection --source S-1-... --target S-1-... --format json --record-run
lattice run list
lattice inspect --dataset collection
lattice status
lattice doctor
```

Registered datasets keep stable identities; importing again with `--dataset NAME` adds a snapshot instead of replacing evidence. Investigations track explicit `open`, `active`, and `closed` transitions, analyst notes, attached datasets/snapshots, and linked analysis runs. Analyst finding annotations remain separate from evidence. `--record-run` stores the report or investigation result, analysis configuration, rule versions, and reproducibility status under the private workspace. `lattice doctor` checks permissions, fingerprints, malformed records, orphan directories, and registry/index consistency. Lifecycle state is bounded JSON with owner-only atomic writes; SQLite and multi-user synchronization are not used. See [docs/lifecycle.md](docs/lifecycle.md).

`compare` compares two previously supplied snapshots and qualifies absent records unless source/scope identity and completeness metadata support stronger conclusions. `investigate` groups returned-path findings and generates a bounded hypothetical review of selected membership records. Neither operation validates live directory state or exploitability. See [docs/snapshot-comparison.md](docs/snapshot-comparison.md) and [docs/investigation.md](docs/investigation.md).

`export` writes an export-only BloodHound Community Edition v9.8.0 OpenGraph JSON payload for an already validated dataset. It performs no network or server operation and claims no verified ingest behavior; compatibility boundaries and the version-pinned verification record are in [docs/interoperability.md](docs/interoperability.md).

## Security and limits

Lattice processes local files without making network requests. Input datasets and reports can contain sensitive identity and organization data; store and share them accordingly. The parser and analyzers enforce size and work limits to keep malformed or unexpectedly large exports bounded. See [docs/hardening.md](docs/hardening.md) for the current limits and benchmark method, and [docs/threat-model.md](docs/threat-model.md) for known risks.

## Development

Requires Python 3.11 or newer. Install the package and development tools with `python -m pip install -e '.[dev]'`. The `lattice` command and `python -m lattice` entry point are provided. Project design and limitations are in `docs/`.

Install development dependencies with `python -m pip install -e '.[dev]'`; run checks with `pytest`, `ruff check .`, `ruff format --check .`, and `mypy src tests`. CI also runs a Python 3.11–3.14 test matrix, dependency auditing, and secret scanning with read-only permissions; see [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Release validation steps and current verification gaps are in [docs/release-checklist.md](docs/release-checklist.md).
