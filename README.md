# Lattice

Lattice is an offline-first research tool for analyzing exported Active Directory (AD) object and relationship data. It validates a documented input contract, builds a graph only from explicitly supported relationships, and explains potential paths between selected principals and targets.

A modeled path is an analytical result, not evidence that a path is exploitable in a live environment. Lattice does not enumerate a domain, contact domain controllers, execute paths, collect credentials, or perform lateral movement.

## Validate a dataset

Lattice 0.1 accepts schema version 1.0 JSON with `user`, `group`, `computer`, and `domain` objects and explicit `member_of` relationships. See [`docs/data-model.md`](docs/data-model.md) and the synthetic example at [`fixtures/synthetic/valid.json`](fixtures/synthetic/valid.json).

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

Named input paths must resolve to regular files. Use `-` as the input argument to read one UTF-8 JSON document from standard input; standard input is subject to the same 10 MiB limit, and malformed or invalid input is reported with the normal exit codes.

Validation is offline and checks the schema, identifiers, duplicate IDs, and relationship references. Unsupported relationship types are rejected. Repeated relationship records are retained with a warning. The graph command builds a normalized directed multigraph; analyze reports bounded paths; report creates evidence-linked membership review findings and JSON or terminal output. The current schema cannot determine group sensitivity or effective permissions, so it does not assign severity or claim exploitability. See [docs/reporting.md](docs/reporting.md).

`compare` compares two previously supplied snapshots and qualifies absent records unless source/scope identity and completeness metadata support stronger conclusions. `investigate` groups returned-path findings and generates a bounded hypothetical review of selected membership records. Neither operation validates live directory state or exploitability. See [docs/snapshot-comparison.md](docs/snapshot-comparison.md) and [docs/investigation.md](docs/investigation.md).

`export` writes an export-only BloodHound Community Edition v9.8.0 OpenGraph JSON payload for an already validated dataset. It performs no network or server operation and claims no verified ingest behavior; compatibility boundaries and the version-pinned verification record are in [docs/interoperability.md](docs/interoperability.md).

## Security and limits

Lattice processes local files without making network requests. Input datasets and reports can contain sensitive identity and organization data; store and share them accordingly. The parser and analyzers enforce size and work limits to keep malformed or unexpectedly large exports bounded. See [docs/hardening.md](docs/hardening.md) for the current limits and benchmark method, and [docs/threat-model.md](docs/threat-model.md) for known risks.

## Development

Requires Python 3.11 or newer. Install the package and development tools with `python -m pip install -e '.[dev]'`. The `lattice` command and `python -m lattice` entry point are provided. Project design and limitations are in `docs/`.

Install development dependencies with `python -m pip install -e '.[dev]'`; run checks with `pytest`, `ruff check .`, `ruff format --check .`, and `mypy src`. CI also runs a Python 3.11–3.14 test matrix, dependency auditing, and secret scanning with read-only permissions; see [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Release validation steps and current verification gaps are in [docs/release-checklist.md](docs/release-checklist.md).
