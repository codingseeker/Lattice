# JSON workspace and investigation lifecycle

Lattice stores persistent lifecycle state as bounded JSON documents in the private
workspace created by `lattice init`. The lifecycle layer is local and file based.
SQLite, a service, a GUI, and network synchronization are not used.

## Storage layout

```text
registry.json                  dataset and snapshot index (format 1)
datasets/<directory>/          normalized dataset.json and collection.json
investigations/<INV-ID>.json   persistent investigation records
runs/<RUN-ID>.json             recorded analysis-run provenance
investigations.json            analyst finding annotations (existing state)
workspace.json                 legacy dataset directory index
```

`registry.json` is additive. When it is absent, Lattice derives it from the
existing `workspace.json` dataset index so a workspace created before this layer
keeps working without a migration step. Dataset (`DS-`), snapshot (`SNP-`),
investigation (`INV-`), and analysis-run (`RUN-`) identifiers are allocated once
and are not derived from mutable labels afterwards.

## Datasets and snapshots

The first import of a logical dataset creates its stable dataset identity. A later
import with `--dataset NAME` adds a new snapshot rather than replacing earlier
evidence; without `--dataset`, a new logical dataset is created and a numeric
suffix is used when the directory name already exists.

A logical dataset name or dataset identifier resolves to its latest registered
snapshot. An exact snapshot identifier or snapshot directory selects that
snapshot. Dataset names and identifiers take precedence when a name is ambiguous,
so naming a dataset never silently selects an older snapshot directory.

Each snapshot records its directory, acquisition time when supplied, canonical
SHA-256 fingerprint of the normalized dataset, object and relationship counts,
declared completeness when supplied, source manifest metadata, and limitations.
The source identity is a SHA-256 digest; raw collection records are not persisted
because they can contain secret-bearing attributes.

## Investigations

```bash
lattice investigation create --title "Review" --dataset sample --by "Analyst"
lattice investigation attach INV-... --snapshot SNP-...
lattice investigation status INV-... --status active --note "Triage started"
lattice investigation show INV-...
lattice investigation add-run INV-... RUN-...
lattice compare SNP-... SNP-... --source S-1-... --target S-1-... --investigation INV-...
lattice investigation export INV-... --output bundle.json
lattice investigation verify-bundle bundle.json [--workspace]
lattice investigation report INV-... --format markdown|json [--output PATH]
lattice workspace backup <OUT_DIR>
lattice workspace verify-backup <PATH>
```

Supported statuses are `open`, `active`, and `closed`. Explicit transitions are
`open -> active|closed`, `active -> open|closed`, and `closed -> open`. A
transition that is not listed is rejected with exit status `2`. Setting the
current status with a note records the note without adding a status transition.

Creating an investigation with evidence records one `created` event; the initial
dataset and snapshot associations are part of that event. A later explicit attach
adds an `evidence_attached` event. Attaching the same dataset or snapshot again is
idempotent. Notes and history are bounded, and status changes are appended rather
than rewriting earlier entries.

`lattice compare ... --investigation INV-...` records an immutable `comparison`
analysis run referencing both registered snapshots, attaches both snapshots to
the investigation, and appends a bounded comparison provenance reference and
`comparison_recorded` history event to `INV-...`.

`lattice investigation export INV-...` emits a bounded, deterministic JSON
bundle (`bundle_schema_version: "1.0"`) under the 32 MiB output cap with three
separate sections: immutable `evidence_references` (dataset, snapshot, run, and
comparison metadata without copying raw snapshot contents), `derived_findings`
(re-validated against each snapshot's SHA-256 fingerprint and re-evaluated with
explicit truncation and omissions), and `analyst_annotations` (finding
annotations and investigation notes, never altering evidence or derived
findings).

`lattice investigation verify-bundle BUNDLE_PATH [--workspace]` performs
strictly read-only, bounded verification of an exported bundle against the 32 MiB
limit, schema version, required sections, non-finite number rejection, and
internal cross-reference integrity; `--workspace` additionally verifies that
referenced snapshot SHA-256 fingerprints still match `registry.json` without
modifying workspace state.

`lattice investigation report INV-... --format markdown|json [--output PATH]`
renders a bounded, deterministic summary report (`investigation_report_schema_version: "1.0"`)
synthesizing an investigation's linked datasets and snapshots, recorded analysis
runs, snapshot comparisons, derived findings, separate analyst annotations, and
explicit limitations under the `MAX_REPORT_BYTES` limit without mutating source
evidence.

## Workspace backup and verification

```bash
lattice workspace backup <OUT_DIR>
lattice workspace verify-backup <PATH>
```

- `lattice workspace backup` creates a new directory at `<OUT_DIR>` outside the
  live workspace and copies only private workspace state (`workspace.json`,
  `registry.json`, `investigations.json`, `datasets/`, `investigations/`,
  `runs/`, excluding scratch `reports/`), accompanied by a deterministic
  SHA-256 `backup-manifest.json` (`backup_schema_version: "1.0"`). All copied
  directories use mode `0700`, all copied files use mode `0600`, symlinks and
  non-regular files are refused, and the live workspace is never modified.
- `lattice workspace verify-backup` verifies a backup directory strictly
  read-only: it rejects symlinks, path traversal, non-`0700` directories,
  non-`0600` files, unexpected or missing files, non-finite numbers, SHA-256 or
  byte-count mismatches against `backup-manifest.json`, and invalid workspace or
  snapshot fingerprint state. Restoring a verified backup tree (excluding
  `backup-manifest.json`) into a private workspace directory can then be checked
  with `lattice doctor`.

## Findings and analyst annotations

Finding annotations remain in `investigations.json` and are keyed by the current
evidence-derived finding identifier. Status transitions are `open`,
`accepted-risk`, and `false-positive`; a suppressed finding must be reopened
before it can be accepted as risk in a later decision. Annotation writes never
modify the normalized dataset or collection evidence. Reports continue to include
evidence regardless of analyst disposition.

## Analysis-run provenance

`lattice report --record-run`, `lattice investigate --record-run`, and
`lattice compare ... --investigation INV-...` persist a
`runs/RUN-*.json` document containing the tool and report schema versions, the
canonical input fingerprint, dataset and snapshot references when the input is a
registered workspace dataset, the analysis configuration, rule versions, result
summary, and the rendered result document. `lattice run list` and
`lattice run show` read these records.

Reproducibility is reported explicitly. It is claimed only when registered input
metadata exists and the recorded fingerprint matches the stored snapshot. File
inputs and fingerprint mismatches use the
`not_claimed_inputs_or_versions_unavailable` status. Recording a run is immutable;
there is no run editing command. An analysis-run document is bounded at 40 MiB so
that the surrounding provenance metadata can accompany the existing 32 MiB report
cap. Registry and investigation documents are bounded at 4 MiB each.

## Integrity, recovery, and safety

`lattice doctor` checks workspace directory and file permissions, workspace
metadata, lifecycle JSON validity, dataset fingerprints, missing or unsafe data
files, duplicate snapshot directories, orphan dataset directories, and dataset
directories missing from either the lifecycle registry or the workspace index.
Malformed lifecycle state is reported with exit status `2`; commands do not
rewrite evidence to recover from it.

New files are written atomically with mode `0600`; workspace directories use mode
`0700`. Symlinked lifecycle files and unsafe directories are refused. Failed
imports remove the new dataset directory and discard only the snapshot registered
by that operation, restoring the prior registry and workspace index. This is
best-effort multi-file rollback, not a cross-file transaction: a persistent write
failure during rollback can leave a diagnostic state that `doctor` reports.

Imported JSON and ZIP content is parsed and normalized only. Lattice does not
execute imported data, follow archive paths outside the archive, or contact a
directory, BloodHound instance, or other network service. The input contract and
report schemas are unchanged by the lifecycle layer; existing JSON documents
remain compatible.
