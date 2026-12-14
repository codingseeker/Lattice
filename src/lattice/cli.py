"""Command-line entry point for Lattice."""

import contextlib
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Any

import typer
import typer.core

from lattice import __version__
from lattice.analysis import AnalysisError, AnalysisMode, AnalysisPath, analyze_paths
from lattice.backup import WorkspaceBackupError, backup_workspace, verify_workspace_backup
from lattice.bundle import (
    BundleError,
    build_investigation_bundle,
    build_investigation_summary_report,
    render_investigation_summary_markdown,
    serialize_bundle,
    serialize_investigation_summary_json,
    verify_investigation_bundle,
)
from lattice.casework import CaseworkError, annotate_finding, read_casework
from lattice.cli_json import (
    analysis_document,
    finding_detail_document,
    finding_summary_document,
    findings_document,
    path_document,
    rules_list_document,
    rules_show_document,
    unmodeled_document,
    validation_document,
)
from lattice.console import (
    collection_categories,
    render_diff_output,
    render_scan_output,
    stderr_status,
)
from lattice.findings import (
    AnalysisReport,
    Finding,
    FindingGenerationError,
    build_report,
    generate_all_rule_findings,
)
from lattice.graph import GraphBuildError, build_graph
from lattice.input import ValidationResult, parse_file
from lattice.input import _escape_diagnostic_text as _escape_terminal_text
from lattice.interop import ExportError, serialize_opengraph_export
from lattice.investigation import (
    InvestigationError,
    build_investigation_report,
    serialize_investigation,
)
from lattice.lifecycle import (
    INVESTIGATION_STATUSES,
    LifecycleError,
    add_run_to_investigation,
    attach_to_investigation,
    create_investigation,
    dataset_reference,
    discard_snapshot,
    get_dataset,
    get_snapshot,
    link_comparison_to_investigation,
    list_datasets,
    list_investigations,
    list_runs,
    list_snapshots,
    read_investigation,
    read_registry,
    read_run,
    record_analysis_run,
    register_snapshot,
    resolve_dataset,
    set_investigation_status,
)
from lattice.models import DirectoryDataset, DirectoryObject
from lattice.reporting import (
    MAX_REPORT_BYTES,
    PDFReportError,
    ReportSizeError,
    ReportWriteError,
    pseudonymize_report,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_pdf_report,
    render_svg_report,
    render_terminal_report,
    serialize_json_report,
    write_report_content,
)
from lattice.rules import (
    RuleEvaluationError,
    UnmodeledObservation,
    evaluate_all_extended_rights_permissions,
    evaluate_computer_relationships,
    evaluate_dcsync_permissions,
    evaluate_domain_trusts,
    evaluate_force_change_password_permissions,
    evaluate_generic_all_permissions,
    evaluate_generic_write_permissions,
    evaluate_gpo_link_scope,
    evaluate_membership_transitions,
    evaluate_primary_group_transitions,
    evaluate_unconstrained_delegation,
    evaluate_unmodeled_observations,
    evaluate_write_dacl_permissions,
    evaluate_write_owner_permissions,
    get_rule,
    list_rules,
)
from lattice.sharphound import SharpHoundError, _category_for_name, import_collection
from lattice.temporal import (
    COMPARISON_SCHEMA_VERSION,
    SnapshotComparisonError,
    compare_snapshots,
    serialize_comparison,
)
from lattice.workspace import (
    WorkspaceError,
    atomic_write,
    check_workspace,
    dataset_file,
    initialize,
    read_metadata,
    workspace_path,
    workspace_status,
)


class LatticeGroup(typer.core.TyperGroup):
    """Route nmap-style positional targets directly to the scan command."""

    def resolve_command(self, ctx: Any, args: list[str]) -> tuple[str | None, Any, list[str]]:
        if args and not args[0].startswith("-") and self.get_command(ctx, args[0]) is None:
            scan_cmd = self.get_command(ctx, "scan")
            if scan_cmd is not None:
                return "scan", scan_cmd, args
        return super().resolve_command(ctx, args)


app = typer.Typer(
    name="lattice",
    help="Offline analysis of modeled Active Directory relationships.",
    cls=LatticeGroup,
    invoke_without_command=True,
)
rules_app = typer.Typer(name="rules", help="List implemented, versioned analysis rules.")
app.add_typer(rules_app, name="rules")
dataset_app = typer.Typer(name="dataset", help="Inspect registered datasets and snapshots.")
app.add_typer(dataset_app, name="dataset")
snapshot_app = typer.Typer(name="snapshot", help="Inspect stored evidence snapshots.")
app.add_typer(snapshot_app, name="snapshot")
investigation_app = typer.Typer(
    name="investigation", help="Create and track persistent investigations."
)
app.add_typer(investigation_app, name="investigation")
workspace_app = typer.Typer(
    name="workspace", help="Back up and verify private local workspace state."
)
app.add_typer(workspace_app, name="workspace")
run_app = typer.Typer(name="run", help="Inspect recorded analysis-run provenance.")
app.add_typer(run_app, name="run")


def _emit_json(value: object) -> None:
    """Write deterministic, ASCII-safe machine-readable JSON to standard output."""
    typer.echo(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False))


# Set by the root callback on every invocation. A CLI process handles one
# command, and each CliRunner invocation re-enters the callback, so this cannot
# leak the previous invocation's mode into the next result.
_JSON_OUTPUT = False


def _json_requested(local: bool = False) -> bool:
    """Return whether JSON output was requested globally or for this command."""
    return local or _JSON_OUTPUT


def _lifecycle_error(exc: BaseException) -> None:
    typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
    raise typer.Exit(code=2) from exc


@rules_app.command("list")
def rules_list() -> None:
    """List the versioned rules currently implemented by Lattice."""
    rules = tuple(list_rules())
    if _json_requested():
        _emit_json(rules_list_document(rules))
        return
    for rule in rules:
        typer.echo(f"{rule.rule_id} v{rule.version} — {rule.title}")


@rules_app.command("show")
def rules_show(rule_id: str) -> None:
    """Show evidence, prerequisites, and limitations for one rule."""
    rule = get_rule(rule_id)
    if rule is None:
        typer.echo("ERROR: unknown rule ID; use lattice rules list", err=True)
        raise typer.Exit(code=2)
    if _json_requested():
        _emit_json(rules_show_document(rule))
        return
    typer.echo(f"{rule.rule_id} v{rule.version}: {rule.title}")
    typer.echo(f"Relationship: {rule.direction} via {rule.relationship_type}")
    typer.echo(f"Object types: {', '.join(rule.source_types)} -> {rule.target_type}")
    if rule.target_rids:
        typer.echo(f"Recognized domain SID RIDs: {', '.join(map(str, rule.target_rids))}")
    typer.echo("Required evidence:")
    for item in rule.required_evidence:
        typer.echo(f"  - {item}")
    typer.echo(f"Security implication: {rule.security_implication}")
    typer.echo("Prerequisites:")
    for item in rule.prerequisites:
        typer.echo(f"  - {item}")
    typer.echo("Limitations:")
    for item in rule.limitations:
        typer.echo(f"  - {item}")
    typer.echo(f"Reference: {rule.reference}")


def _parse_cli_input(input_file: str) -> ValidationResult:
    """Parse a direct input path or a registered workspace dataset name."""
    if input_file == "-" or Path(input_file).exists():
        return parse_file(input_file)
    try:
        root = workspace_path()
        reference = resolve_dataset(root, input_file)
        return parse_file(str(dataset_file(reference.directory)))
    except (WorkspaceError, LifecycleError):
        pass
    try:
        return parse_file(str(dataset_file(input_file)))
    except WorkspaceError:
        return parse_file(input_file)


def _emit_validation_diagnostics(result: ValidationResult, *, label: str | None = None) -> None:
    """Write every validation diagnostic to stderr with one stable stream policy."""
    prefix = f"{label}:" if label else ""
    for diagnostic in result.errors:
        typer.echo(
            f"ERROR [{prefix}{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )
    for diagnostic in result.warnings:
        typer.echo(
            f"WARNING [{prefix}{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )


def _record_run(
    input_file: str,
    *,
    kind: str,
    document: dict[str, object],
    report_schema_version: str,
    input_fingerprint: str,
    analysis_configuration: dict[str, object],
    result_summary: dict[str, object],
    findings: list[dict[str, object]],
) -> str:
    """Persist an analysis-run record and return its identifier."""
    root = workspace_path()
    reference = dataset_reference(root, input_file)
    rule_versions = {
        str(item["rule_id"]): str(item["rule_version"])
        for item in findings
        if isinstance(item.get("rule_id"), str) and isinstance(item.get("rule_version"), str)
    }
    record = record_analysis_run(
        root,
        kind=kind,
        document=document,
        report_schema_version=report_schema_version,
        input_fingerprint=input_fingerprint,
        dataset=reference,
        analysis_configuration=analysis_configuration,
        result_summary=result_summary,
        rule_versions=rule_versions,
    )
    return str(record["run_id"])


@app.command()
def init(name: str = typer.Option("default", "--name")) -> None:
    """Create a private local workspace."""
    try:
        path = initialize(name)
    except WorkspaceError as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "init", "initialized": True, "path": str(path)})
        return
    typer.echo(_escape_terminal_text(f"Initialized private workspace at {path}"))


@app.command()
def status() -> None:
    """Show current workspace and imported dataset names."""
    try:
        info = workspace_status(workspace_path())
    except WorkspaceError as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "status", **info})
        return
    typer.echo(f"Workspace: {info['path']}")
    typer.echo(f"Initialized: {'yes' if info['initialized'] else 'no'}")
    datasets = info["datasets"]
    typer.echo(f"Datasets: {len(datasets)}")
    for dataset in datasets:
        typer.echo(f"  {dataset}")
    if not info["initialized"]:
        typer.echo("Next: lattice init")


@app.command()
def doctor() -> None:
    """Check local workspace permissions and metadata."""
    try:
        issues = check_workspace(workspace_path())
    except WorkspaceError as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "doctor", "ok": not issues, "issues": list(issues)})
        if issues:
            raise typer.Exit(code=2)
        return
    if issues:
        for issue in issues:
            typer.echo(f"ISSUE: {_escape_terminal_text(issue)}")
        raise typer.Exit(code=2)
    typer.echo("Workspace checks passed.")


@app.command("import")
def import_data(
    collection: str,
    dataset: str | None = typer.Option(
        None,
        "--dataset",
        help="Attach this import as a new snapshot of an existing logical dataset.",
    ),
) -> None:
    """Import a SharpHound directory, category JSON file, or ZIP collection."""
    try:
        root = workspace_path()
        if not root.exists():
            raise WorkspaceError("workspace is not initialized; run lattice init")
        info = read_metadata(root)
        # Materialize the registry from the pre-import index so the new
        # directory is not mistaken for an independently derived dataset.
        read_registry(root)
        imported = import_collection(collection)
        source_path = Path(collection)
        source_name = source_path.stem or source_path.resolve().name
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", source_name).strip("-._")[:48] or "collection"
        used = set(info.get("datasets", []))
        dataset_name = safe_name
        suffix = 2
        while dataset_name in used:
            dataset_name = f"{safe_name}-{suffix}"
            suffix += 1
        logical_name = dataset if dataset is not None else dataset_name
        destination = root / "datasets" / dataset_name
        destination.mkdir(mode=0o700)
        try:
            atomic_write(destination / "dataset.json", imported.dataset.model_dump(mode="json"))
            atomic_write(destination / "collection.json", imported.metadata)
            dataset_id, snapshot_id = register_snapshot(
                root,
                dataset_name=logical_name,
                directory=dataset_name,
                collection=imported.metadata,
                dataset=imported.dataset,
            )
            info["datasets"] = [*sorted(used), dataset_name]
            atomic_write(root / "workspace.json", info)
        except BaseException:
            for filename in ("dataset.json", "collection.json"):
                (destination / filename).unlink(missing_ok=True)
            try:
                destination.rmdir()
            except OSError:
                pass
            with contextlib.suppress(WorkspaceError, LifecycleError, OSError):
                discard_snapshot(root, dataset_name)
            raise
    except (SharpHoundError, WorkspaceError, LifecycleError, OSError) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "import",
                "dataset": dataset_name,
                "dataset_id": dataset_id,
                "snapshot_id": snapshot_id,
                "objects": len(imported.dataset.objects),
                "relationships": len(imported.dataset.relationships),
            }
        )
        return
    typer.echo(
        f"Imported {len(imported.dataset.objects)} objects and "
        f"{len(imported.dataset.relationships)} relationships as {dataset_name}."
    )
    typer.echo(f"Next: lattice inspect --dataset {dataset_name}")


@app.command()
def inspect(dataset: str | None = None) -> None:
    """Inspect imported collection counts and category coverage."""
    try:
        root = workspace_path()
        info = read_metadata(root)
        datasets = info.get("datasets", [])
        selected = dataset or (datasets[-1] if datasets else None)
        if not isinstance(selected, str) or selected not in datasets:
            raise WorkspaceError("no such imported dataset; run lattice status")
        directory = root / "datasets" / selected
        if directory.is_symlink() or not directory.is_dir():
            raise WorkspaceError("dataset path must be a real directory")
        for filename in ("dataset.json", "collection.json"):
            candidate = directory / filename
            if candidate.is_symlink() or not candidate.is_file():
                raise WorkspaceError("dataset files must be regular files, not symbolic links")
            if stat.S_IMODE(candidate.stat().st_mode) != 0o600:
                raise WorkspaceError("dataset file permissions must be 0600")
        dataset_value = json.loads((directory / "dataset.json").read_text(encoding="utf-8"))
        collection = json.loads((directory / "collection.json").read_text(encoding="utf-8"))
        if not isinstance(dataset_value, dict) or not isinstance(collection, dict):
            raise WorkspaceError("stored dataset metadata is invalid")
        if not isinstance(dataset_value.get("objects"), list) or not isinstance(
            dataset_value.get("relationships"), list
        ):
            raise WorkspaceError("stored dataset records are invalid")
    except (WorkspaceError, OSError, json.JSONDecodeError) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc

    def metadata_text(key: str, default: str = "not provided") -> str:
        value = collection.get(key)
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            return default
        return _escape_terminal_text(str(value))

    def metadata_count(key: str) -> str:
        value = collection.get(key)
        return str(value) if isinstance(value, int) and not isinstance(value, bool) else "unknown"

    categories_value = collection.get("categories")
    categories = (
        {item for item in categories_value.split(",") if item}
        if isinstance(categories_value, str)
        else set()
    )
    categories_list = sorted(categories)
    missing_list = sorted({"users", "groups", "computers", "domains"} - categories)
    available = ", ".join(categories_list) or "none"
    missing = ", ".join(missing_list) or "none"
    collection_time = collection.get("collected") or "not provided"
    coverage_value = collection.get("computer_relationship_coverage")
    try:
        computer_coverage = json.loads(coverage_value) if isinstance(coverage_value, str) else {}
    except json.JSONDecodeError:
        computer_coverage = {}
    invalid_records = collection.get("invalid_records")
    unsupported_fields = collection.get("unsupported_fields")
    if _json_requested():
        _emit_json(
            {
                "command": "inspect",
                "dataset": selected,
                "source_format": collection.get("source_format"),
                "source_version": collection.get("source_version"),
                "collection_time": collection.get("collected"),
                "objects": len(dataset_value["objects"]),
                "relationships": len(dataset_value["relationships"]),
                "available_categories": categories_list,
                "missing_categories": missing_list,
                "snapshot_identity_note": collection.get("snapshot_identity_note"),
                "snapshot_declared_complete": (
                    collection.get("lattice_snapshot_complete")
                    if isinstance(collection.get("lattice_snapshot_complete"), bool)
                    else None
                ),
                "source_sha256": collection.get("source_sha256"),
                "source_manifest": collection.get("source_manifest"),
                "source_entries_skipped": collection.get("source_entries_skipped"),
                "computer_relationship_coverage": (
                    computer_coverage if isinstance(computer_coverage, dict) else {}
                ),
                "invalid_records": (
                    invalid_records
                    if isinstance(invalid_records, int) and not isinstance(invalid_records, bool)
                    else None
                ),
                "unsupported_fields": (
                    unsupported_fields
                    if isinstance(unsupported_fields, int)
                    and not isinstance(unsupported_fields, bool)
                    else None
                ),
            }
        )
        return
    typer.echo(f"Dataset: {selected}")
    typer.echo(f"Format: {metadata_text('source_format')} v{metadata_text('source_version')}")
    typer.echo(f"Collection time: {_escape_terminal_text(str(collection_time))}")
    typer.echo(f"Objects: {len(dataset_value['objects'])}")
    typer.echo(f"Relationships: {len(dataset_value['relationships'])}")
    typer.echo(f"Available categories: {available}")
    typer.echo(f"Missing categories: {missing}")
    if "snapshot_identity_note" in collection or "lattice_snapshot_complete" in collection:
        typer.echo(f"Snapshot identity: {metadata_text('snapshot_identity_note', 'not provided')}")
        complete = collection.get("lattice_snapshot_complete")
        if isinstance(complete, bool):
            typer.echo(f"Snapshot declared complete: {'yes' if complete else 'no'}")
    if "source_sha256" in collection:
        typer.echo(f"Source SHA-256: {metadata_text('source_sha256', 'unknown')}")
    if "source_manifest" in collection:
        typer.echo(f"Source manifest: {metadata_text('source_manifest', 'unknown')}")
    if "source_entries_skipped" in collection:
        typer.echo(f"Unsupported ZIP entries skipped: {metadata_count('source_entries_skipped')}")
    if isinstance(computer_coverage, dict) and computer_coverage:
        typer.echo("Computer relationship collection coverage:")
        for field, counts in sorted(computer_coverage.items()):
            if not isinstance(counts, dict):
                continue
            computer_count = counts.get("computer_records", 0)
            collected_count = counts.get("collected_records", 0)
            not_collected_count = counts.get("not_collected_records", 0)
            unknown_count = counts.get("unknown_status_records", 0)
            relationship_count = counts.get("reported_relationships", 0)
            failure_count = counts.get("failure_records", 0)
            numeric_counts = (
                computer_count,
                collected_count,
                not_collected_count,
                unknown_count,
                relationship_count,
                failure_count,
            )
            if not all(
                isinstance(value, int) and not isinstance(value, bool) for value in numeric_counts
            ):
                continue
            typer.echo(
                f"  {_escape_terminal_text(str(field))}: {collected_count}/{computer_count} "
                f"collected, {not_collected_count} not collected, {unknown_count} unknown, "
                f"{relationship_count} reported relationships, {failure_count} failures"
            )
    typer.echo(f"Invalid records/entries skipped: {metadata_count('invalid_records')}")
    typer.echo(f"Unsupported source fields discarded: {metadata_count('unsupported_fields')}")
    if (
        isinstance(invalid_records, int)
        and not isinstance(invalid_records, bool)
        and invalid_records
    ):
        typer.echo(
            "Data quality warning: invalid records or evidence entries were skipped.",
            err=True,
        )
    if (
        isinstance(unsupported_fields, int)
        and not isinstance(unsupported_fields, bool)
        and unsupported_fields
    ):
        typer.echo(
            "Coverage warning: unmodeled source fields were discarded during normalization.",
            err=True,
        )


@dataset_app.command("list")
def dataset_list(json_output: bool = typer.Option(False, "--json")) -> None:
    """List registered datasets with snapshot counts."""
    try:
        items = list_datasets(workspace_path())
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json({"datasets": items})
        return
    if not items:
        typer.echo("No datasets are registered. Next: lattice import COLLECTION")
        return
    for item in items:
        typer.echo(
            _escape_terminal_text(
                f"{item['dataset_id']}  {item['name']}  "
                f"snapshots={item['snapshot_count']}  latest={item['latest_snapshot_id']}"
            )
        )


@dataset_app.command("show")
def dataset_show(
    identifier: str,
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Show one dataset and its snapshot history."""
    try:
        record = get_dataset(workspace_path(), identifier)
        resolved = resolve_dataset(workspace_path(), identifier)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json({**record, "resolved_snapshot_id": resolved.snapshot_id})
        return
    typer.echo(f"Dataset: {_escape_terminal_text(str(record['name']))}")
    typer.echo(f"ID: {record['dataset_id']}")
    typer.echo(f"Created: {record['created_at']}")
    typer.echo(f"Snapshots: {len(record['snapshots'])}")
    for snapshot in record["snapshots"]:
        marker = " (resolved)" if snapshot["snapshot_id"] == resolved.snapshot_id else ""
        typer.echo(
            _escape_terminal_text(
                f"  {snapshot['snapshot_id']} directory={snapshot['directory']} "
                f"objects={snapshot['object_count']} "
                f"relationships={snapshot['relationship_count']}{marker}"
            )
        )
        if snapshot["acquired_at"]:
            typer.echo(_escape_terminal_text(f"    acquired: {snapshot['acquired_at']}"))
        typer.echo(f"    input fingerprint: {snapshot['input_fingerprint']}")
        for limitation in snapshot["limitations"]:
            typer.echo(_escape_terminal_text(f"    limitation: {limitation}"))


@snapshot_app.command("list")
def snapshot_list(
    dataset: str | None = typer.Option(None, "--dataset"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List stored snapshots, optionally for one dataset."""
    try:
        items = list_snapshots(workspace_path(), dataset=dataset)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json({"snapshots": items})
        return
    if not items:
        typer.echo("No snapshots are registered.")
        return
    for item in items:
        typer.echo(
            _escape_terminal_text(
                f"{item['snapshot_id']}  dataset={item['dataset_name']}  "
                f"directory={item['directory']}  objects={item['object_count']}  "
                f"relationships={item['relationship_count']}"
            )
        )


@snapshot_app.command("show")
def snapshot_show(
    identifier: str,
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Show one snapshot's immutable source and integrity metadata."""
    try:
        record = get_snapshot(workspace_path(), identifier)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(f"Snapshot: {record['snapshot_id']}")
    typer.echo(f"Dataset: {_escape_terminal_text(str(record['dataset_name']))}")
    typer.echo(f"Directory: {record['directory']}")
    typer.echo(f"Created: {record['created_at']}")
    typer.echo(f"Acquired: {record['acquired_at'] or 'not provided'}")
    typer.echo(f"Objects: {record['object_count']}")
    typer.echo(f"Relationships: {record['relationship_count']}")
    typer.echo(f"Input fingerprint: {record['input_fingerprint']}")
    complete = record["complete"]
    complete_text = "yes" if complete is True else "no" if complete is False else "unknown"
    typer.echo(f"Declared complete: {complete_text}")
    source = record["source"]
    for key in ("source_file", "source_format", "source_version", "source_sha256"):
        if isinstance(source.get(key), (str, int, float)) and not isinstance(source.get(key), bool):
            typer.echo(_escape_terminal_text(f"{key}: {source[key]}"))
    for limitation in record["limitations"]:
        typer.echo(_escape_terminal_text(f"Limitation: {limitation}"))


@investigation_app.command("create")
def investigation_create(
    title: str = typer.Option(..., "--title"),
    dataset: str | None = typer.Option(None, "--dataset"),
    snapshot: str | None = typer.Option(None, "--snapshot"),
    by: str | None = typer.Option(None, "--by"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Create a persistent investigation, optionally attaching evidence."""
    try:
        record = create_investigation(
            workspace_path(),
            title=title,
            dataset=dataset,
            snapshot=snapshot,
            created_by=by,
        )
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(f"Created investigation {record['investigation_id']} ({record['status']}).")
    typer.echo(f"Next: lattice investigation show {record['investigation_id']}")


@investigation_app.command("list")
def investigation_list(
    status: str | None = typer.Option(None, "--status"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List persistent investigations."""
    if status is not None and status not in INVESTIGATION_STATUSES:
        typer.echo("ERROR: status must be open, active, or closed", err=True)
        raise typer.Exit(code=2)
    try:
        items = list_investigations(workspace_path(), status=status)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json({"investigations": items})
        return
    if not items:
        typer.echo("No investigations are recorded.")
        return
    for item in items:
        typer.echo(
            _escape_terminal_text(
                f"{item['investigation_id']}  [{item['status']}]  {item['title']}  "
                f"datasets={item['dataset_count']}  runs={item['run_count']}"
            )
        )


@investigation_app.command("show")
def investigation_show(
    investigation_id: str,
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Show one investigation's evidence associations, notes, and history."""
    try:
        record = read_investigation(workspace_path(), investigation_id)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(f"Investigation: {record['investigation_id']}")
    typer.echo(f"Title: {_escape_terminal_text(str(record['title']))}")
    typer.echo(f"Status: {record['status']}")
    typer.echo(f"Created: {record['created_at']}")
    typer.echo(f"Updated: {record['updated_at']}")
    if record["created_by"]:
        typer.echo(f"Created by: {_escape_terminal_text(str(record['created_by']))}")
    typer.echo(f"Datasets: {len(record['datasets'])}")
    for reference in record["datasets"]:
        typer.echo(_escape_terminal_text(f"  {reference['dataset_id']} {reference['name']}"))
    typer.echo(f"Snapshots: {len(record['snapshots'])}")
    for reference in record["snapshots"]:
        typer.echo(
            _escape_terminal_text(
                f"  {reference['snapshot_id']} directory={reference['directory']}"
            )
        )
    typer.echo(f"Analysis runs: {len(record['run_ids'])}")
    for run_id in record["run_ids"]:
        typer.echo(f"  {run_id}")
    comparisons = record.get("comparisons", [])
    typer.echo(f"Comparisons: {len(comparisons)}")
    for comparison in comparisons:
        typer.echo(
            _escape_terminal_text(
                f"  {comparison['run_id']}: "
                f"{comparison['before_snapshot_id']} -> {comparison['after_snapshot_id']}"
            )
        )
    for note in record["notes"]:
        suffix = f" by {note['by']}" if note.get("by") else ""
        typer.echo(_escape_terminal_text(f"Note ({note['at']}{suffix}): {note['text']}"))
    for event in record["history"]:
        suffix = f" by {event['by']}" if event.get("by") else ""
        detail = f"History: {event['at']} {event['from']} -> {event['to']}{suffix}"
        if event.get("event"):
            detail += f" ({event['event']})"
        if event.get("note"):
            detail += f": {event['note']}"
        typer.echo(_escape_terminal_text(detail))


@investigation_app.command("attach")
def investigation_attach(
    investigation_id: str,
    dataset: str | None = typer.Option(None, "--dataset"),
    snapshot: str | None = typer.Option(None, "--snapshot"),
    by: str | None = typer.Option(None, "--by"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Associate an existing dataset and/or snapshot with an investigation."""
    try:
        record = attach_to_investigation(
            workspace_path(),
            investigation_id,
            dataset=dataset,
            snapshot=snapshot,
            by=by,
        )
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(
        f"Attached evidence to {record['investigation_id']}; "
        f"{len(record['datasets'])} dataset(s), {len(record['snapshots'])} snapshot(s)."
    )


@investigation_app.command("status")
def investigation_status(
    investigation_id: str,
    status: str = typer.Option(..., "--status"),
    note: str | None = typer.Option(None, "--note"),
    by: str | None = typer.Option(None, "--by"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Apply an explicit investigation status transition and record history."""
    try:
        record = set_investigation_status(
            workspace_path(),
            investigation_id,
            status=status,
            note=note,
            by=by,
        )
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(f"{record['investigation_id']} is now {record['status']}.")


@investigation_app.command("add-run")
def investigation_add_run(
    investigation_id: str,
    run_id: str,
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Associate a recorded analysis run with an investigation."""
    try:
        record = add_run_to_investigation(workspace_path(), investigation_id, run_id)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json(record)
        return
    typer.echo(f"{record['investigation_id']} now references {len(record['run_ids'])} run(s).")


@investigation_app.command("export")
def investigation_export(
    investigation_id: str,
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
    max_findings: int = typer.Option(5_000, "--max-findings", min=1, max=5_000),
) -> None:
    """Write a bounded bundle that keeps evidence, findings, and annotations separate."""
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    try:
        bundle = build_investigation_bundle(
            workspace_path(), investigation_id, max_findings=max_findings
        )
        content = serialize_bundle(bundle)
        if output is None:
            typer.echo(content, nl=False)
            return
        written = write_report_content(content, output, overwrite=force)
    except (
        BundleError,
        LifecycleError,
        ReportSizeError,
        ReportWriteError,
        WorkspaceError,
        OSError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "investigation_export",
                "investigation_id": investigation_id,
                "path": str(written),
                "finding_count": bundle["derived_findings"]["finding_count"],
                "truncated": bundle["derived_findings"]["truncated"],
            }
        )
        return
    typer.echo(_escape_terminal_text(f"Wrote investigation bundle to {written}"))


@investigation_app.command("verify-bundle")
def investigation_verify_bundle(
    bundle_path: str,
    workspace: bool = typer.Option(
        False,
        "--workspace",
        help="Verify referenced snapshot fingerprints against the active workspace registry.json.",
    ),
) -> None:
    """Verify an exported investigation bundle offline without modifying workspace state."""
    try:
        root = workspace_path() if workspace else None
        summary = verify_investigation_bundle(bundle_path, workspace_root=root)
    except (BundleError, LifecycleError, WorkspaceError, OSError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "investigation_verify_bundle", **summary})
        return
    suffix = "; workspace fingerprints verified." if summary["workspace_verified"] else "."
    typer.echo(
        _escape_terminal_text(
            f"Verified investigation bundle {summary['investigation_id']} "
            f"(schema {summary['bundle_schema_version']}, "
            f"{summary['snapshot_count']} snapshot(s), "
            f"{summary['finding_count']} derived finding(s), "
            f"{summary['annotation_count']} annotation(s)){suffix}"
        )
    )


@investigation_app.command("report")
def investigation_report(
    investigation_id: str,
    report_format: str | None = typer.Option(
        None,
        "--format",
        help="Output format: markdown or json (defaults to json under --json, else markdown).",
    ),
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
    max_findings: int = typer.Option(5_000, "--max-findings", min=1, max=5_000),
) -> None:
    """Render a deterministic investigation summary report without mutating evidence."""
    selected_format = (
        ("json" if _JSON_OUTPUT else "markdown") if report_format is None else report_format
    )
    if selected_format not in {"markdown", "json"}:
        typer.echo("ERROR: --format must be markdown or json", err=True)
        raise typer.Exit(code=2)
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    try:
        report_doc = build_investigation_summary_report(
            workspace_path(), investigation_id, max_findings=max_findings
        )
        content = (
            serialize_investigation_summary_json(report_doc)
            if selected_format == "json"
            else render_investigation_summary_markdown(report_doc)
        )
        if output is None:
            if _json_requested() and selected_format == "markdown":
                _emit_json(
                    {
                        "command": "investigation_report",
                        "investigation_id": investigation_id,
                        "format": "markdown",
                        "finding_count": report_doc["summary"]["finding_count"],
                        "truncated": report_doc["summary"]["truncated"],
                        "content": content,
                    }
                )
                return
            typer.echo(content, nl=False)
            return
        written = write_report_content(content, output, overwrite=force)
    except (
        BundleError,
        LifecycleError,
        ReportSizeError,
        ReportWriteError,
        WorkspaceError,
        OSError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "investigation_report",
                "investigation_id": investigation_id,
                "format": selected_format,
                "path": str(written),
                "finding_count": report_doc["summary"]["finding_count"],
                "truncated": report_doc["summary"]["truncated"],
            }
        )
        return
    typer.echo(
        _escape_terminal_text(f"Wrote investigation report ({selected_format}) to {written}")
    )


@workspace_app.command("backup")
def workspace_backup(destination: str) -> None:
    """Copy private workspace state to a new directory with a SHA-256 manifest."""
    try:
        summary = backup_workspace(workspace_path(), destination)
    except (WorkspaceBackupError, WorkspaceError, OSError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "workspace_backup", **summary})
        return
    typer.echo(
        _escape_terminal_text(
            f"Backed up workspace ({summary['entry_count']} files, "
            f"{summary['total_bytes']} bytes) to {summary['path']}"
        )
    )


@workspace_app.command("verify-backup")
def workspace_verify_backup(backup_path: str) -> None:
    """Verify workspace backup permissions, symlinks, SHA-256 digests, and metadata."""
    try:
        summary = verify_workspace_backup(backup_path)
    except (WorkspaceBackupError, WorkspaceError, OSError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json({"command": "workspace_verify_backup", **summary})
        return
    typer.echo(
        _escape_terminal_text(
            f"Verified workspace backup at {summary['path']} "
            f"({summary['entry_count']} files, {summary['total_bytes']} bytes)."
        )
    )


@run_app.command("list")
def run_list(
    dataset: str | None = typer.Option(None, "--dataset"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List recorded analysis runs and their reproducibility status."""
    try:
        items = list_runs(workspace_path(), dataset=dataset)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    if _json_requested(json_output):
        _emit_json({"runs": items})
        return
    if not items:
        typer.echo("No analysis runs are recorded.")
        return
    for item in items:
        source_label = (
            f"dataset={item['dataset_name']}"
            if item["dataset_name"]
            else (
                f"snapshots={','.join(item['snapshot_ids'])}"
                if item.get("snapshot_ids")
                else "dataset=file"
            )
        )
        typer.echo(
            _escape_terminal_text(
                f"{item['run_id']}  {item['kind']}  {source_label}  "
                f"reproducibility={item['reproducibility']}"
            )
        )


@run_app.command("show")
def run_show(run_id: str) -> None:
    """Show one recorded analysis run including its full result document."""
    try:
        record = read_run(workspace_path(), run_id)
    except (WorkspaceError, LifecycleError) as exc:
        _lifecycle_error(exc)
    _emit_json(record)


def _workspace_rule_findings(
    dataset_name: str | None,
) -> tuple[Path, str, list[Finding], tuple[UnmodeledObservation, ...]]:
    root = workspace_path()
    metadata = read_metadata(root)
    datasets = metadata["datasets"]
    if dataset_name is None:
        selected = datasets[-1] if datasets else None
        if not isinstance(selected, str) or selected not in datasets:
            raise WorkspaceError("no imported dataset is available; run lattice import first")
    else:
        # Reuse lifecycle resolution so a logical dataset name or ID selects its
        # latest registered snapshot consistently with analyze, report, and run.
        selected = resolve_dataset(root, dataset_name).directory
    parsed = parse_file(str(dataset_file(selected)))
    if not parsed.valid or parsed.data is None:
        raise WorkspaceError("stored dataset failed validation")
    items = generate_all_rule_findings(parsed.data)
    return root, selected, items, evaluate_unmodeled_observations(parsed.data)


def _annotation_status(annotation: object) -> tuple[str, bool]:
    if not isinstance(annotation, dict):
        return "open", False
    status = annotation.get("status", "open")
    if not isinstance(status, str) or status not in {"open", "accepted-risk", "false-positive"}:
        return "open", False
    expires = annotation.get("expires")
    if status == "false-positive" and isinstance(expires, str):
        try:
            expiration = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        except ValueError:
            return "open", True
        if expiration <= datetime.now(UTC):
            return "open", True
    return str(status), False


@app.command("findings")
def findings(
    dataset: str | None = None,
    severity: str | None = typer.Option(None, "--severity"),
    confidence: str | None = typer.Option(None, "--confidence"),
    object_id: str | None = typer.Option(None, "--object"),
    rule_id: str | None = typer.Option(None, "--rule"),
    finding_status: str | None = typer.Option(None, "--status"),
) -> None:
    """List supported rule findings from a workspace dataset with analyst status."""
    try:
        root, selected, items, unmodeled = _workspace_rule_findings(dataset)
        annotations = read_casework(root)["annotations"]
    except (WorkspaceError, LifecycleError, CaseworkError, FindingGenerationError) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if severity not in {None, "unassessed"}:
        typer.echo("ERROR: supported rule findings currently use severity 'unassessed'", err=True)
        raise typer.Exit(code=2)
    if confidence not in {None, "limited"}:
        typer.echo("ERROR: supported rule findings currently use confidence 'limited'", err=True)
        raise typer.Exit(code=2)
    if finding_status not in {None, "open", "accepted-risk", "false-positive"}:
        typer.echo("ERROR: status must be open, accepted-risk, or false-positive", err=True)
        raise typer.Exit(code=2)
    matches: list[tuple[Finding, str, bool]] = []
    for finding in items:
        annotation = annotations.get(finding.finding_id, {})
        current_status, expired = _annotation_status(annotation)
        if object_id is not None and object_id not in {finding.source_id, finding.target_id}:
            continue
        if rule_id is not None and finding.rule_id != rule_id:
            continue
        if finding_status is not None and current_status != finding_status:
            continue
        matches.append((finding, current_status, expired))
    if _json_requested():
        _emit_json(
            findings_document(
                dataset=selected,
                findings=[
                    finding_summary_document(
                        finding, status=current_status, suppression_expired=expired
                    )
                    for finding, current_status, expired in matches
                ],
                total=len(items),
                unmodeled=unmodeled,
                filters={
                    "severity": severity,
                    "confidence": confidence,
                    "object": object_id,
                    "rule": rule_id,
                    "status": finding_status,
                },
            )
        )
        return
    typer.echo(f"Findings for {selected} ({len(items)} total; annotations never hide evidence):")
    for finding, current_status, expired in matches:
        suffix = " (suppression expired)" if expired else ""
        typer.echo(
            _escape_terminal_text(
                f"[{finding.severity.value.upper()}] [{current_status}{suffix}] "
                f"{finding.title} — {finding.finding_id}"
            )
        )
        typer.echo(
            _escape_terminal_text(
                f"  Rule: {finding.rule_id} v{finding.rule_version}; object: "
                f"{finding.source_id} -> {finding.target_id}"
            )
        )
    if not matches:
        typer.echo("No findings match the selected filters.")
    if unmodeled:
        typer.echo(
            f"Observed relationships outside implemented rule scope: {len(unmodeled)} "
            "(retained, but no finding is generated)"
        )
        for observation in unmodeled:
            typer.echo(
                _escape_terminal_text(
                    f"  {observation.relationship_id}: {observation.source_id} "
                    f"-{observation.relationship_type}-> {observation.target_id}; "
                    f"{observation.reason}"
                )
            )
    typer.echo("Next: lattice show FINDING-ID")


@app.command("show")
def show(
    finding_id: str,
    dataset: str | None = typer.Option(None, "--dataset"),
) -> None:
    """Show one evidence-linked finding and its analyst annotations."""
    try:
        root, selected, items, _ = _workspace_rule_findings(dataset)
        state = read_casework(root)
    except (WorkspaceError, LifecycleError, CaseworkError, FindingGenerationError) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    finding = next((item for item in items if item.finding_id == finding_id), None)
    if finding is None:
        typer.echo(
            "ERROR: finding ID was not found in the current supported rule results", err=True
        )
        raise typer.Exit(code=2)
    annotation = state["annotations"].get(finding_id, {})
    current_status, expired = _annotation_status(annotation)
    if _json_requested():
        _emit_json(
            finding_detail_document(
                finding,
                dataset=selected,
                annotation=annotation,
                status=current_status,
                suppression_expired=expired,
            )
        )
        return
    typer.echo(f"Finding: {finding.finding_id}")
    typer.echo(f"Dataset: {selected}")
    typer.echo(f"Title: {_escape_terminal_text(finding.title)}")
    typer.echo(f"Severity: {finding.severity.value}; confidence: {finding.confidence.value}")
    typer.echo(f"Status: {current_status}{' (suppression expired)' if expired else ''}")
    typer.echo(
        "Object: "
        f"{_escape_terminal_text(finding.source_id)} -> "
        f"{_escape_terminal_text(finding.target_id)}"
    )
    typer.echo(f"Explanation: {_escape_terminal_text(finding.explanation)}")
    typer.echo("Evidence:")
    if finding.supporting_paths:
        for path_index, path in enumerate(finding.supporting_paths, start=1):
            if len(finding.supporting_paths) > 1:
                typer.echo(f"  Path {path_index}:")
            for edge in path.relationships:
                typer.echo(
                    f"  {_escape_terminal_text(edge.relationship_id)}: "
                    f"{_escape_terminal_text(edge.source_id)} -{edge.relationship_type}-> "
                    f"{_escape_terminal_text(edge.target_id)}"
                )
    else:
        for observed in finding.observed_objects:
            typer.echo(
                f"  observed {_escape_terminal_text(observed.object_type)} "
                f"{_escape_terminal_text(observed.object_id)}"
            )
        typer.echo(
            "  property evidence: "
            + _escape_terminal_text(", ".join(finding.relationship_type_signature))
            + " (imported object property; no relationship edge exists)"
        )
    typer.echo("Unverified conditions:")
    for item in finding.unverified_conditions:
        typer.echo(f"  - {_escape_terminal_text(item)}")
    if isinstance(annotation, dict):
        justification = annotation.get("justification")
        if isinstance(justification, str):
            typer.echo(f"Justification: {_escape_terminal_text(justification)}")
        for note in annotation.get("notes", []):
            if isinstance(note, str):
                typer.echo(f"Note: {_escape_terminal_text(note)}")
        for event in annotation.get("history", []):
            if isinstance(event, dict):
                detail = (
                    f"History: {event.get('at', 'unknown time')} "
                    f"status={event.get('status', 'unknown')} "
                    f"note_added={event.get('note_added', False)}"
                )
                if isinstance(event.get("by"), str):
                    detail += f" by={event['by']}"
                typer.echo(_escape_terminal_text(detail))
    typer.echo("Evidence remains in reports regardless of analyst status.")


@app.command("annotate")
def annotate(
    finding_id: str,
    dataset: str | None = typer.Option(None, "--dataset"),
    status: str | None = typer.Option(None, "--status"),
    note: str | None = typer.Option(None, "--note"),
    justification: str | None = typer.Option(None, "--justification"),
    expires: str | None = typer.Option(None, "--expires"),
    by: str | None = typer.Option(None, "--by", help="Optional analyst identity."),
) -> None:
    """Record a private note or status for a current rule finding."""
    try:
        root, _, items, _ = _workspace_rule_findings(dataset)
        if finding_id not in {item.finding_id for item in items}:
            raise WorkspaceError("finding ID is not present in current workspace rule results")
        result = annotate_finding(
            root,
            finding_id,
            status=status,
            note=note,
            justification=justification,
            expires=expires,
            by=by,
        )
    except (WorkspaceError, LifecycleError, CaseworkError, FindingGenerationError) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "annotate",
                "finding_id": finding_id,
                "status": result.get("status", "open"),
                "annotation": result,
            }
        )
        return
    typer.echo(f"Updated {finding_id}: {result['status']}. Evidence and reports remain unchanged.")


@app.command()
def validate(input_file: str) -> None:
    """Validate a local JSON dataset, or standard input when PATH is ``-``."""
    result = _parse_cli_input(input_file)
    if _json_requested():
        _emit_json(validation_document(result))
        if not result.valid or result.data is None:
            raise typer.Exit(code=2)
        return
    _emit_validation_diagnostics(result)
    if not result.valid or result.data is None:
        raise typer.Exit(code=2)
    typer.echo(
        f"Valid schema {result.data.schema_version}: "
        f"{len(result.data.objects)} objects, "
        f"{len(result.data.relationships)} relationships, "
        f"{len(result.warnings)} warning(s)."
    )


@app.command("graph")
def graph_summary(input_file: str) -> None:
    """Validate an input file, build its graph, and report node/edge counts."""
    result = _parse_cli_input(input_file)
    _emit_validation_diagnostics(result)
    if not result.valid or result.data is None:
        raise typer.Exit(code=2)
    try:
        graph = build_graph(result.data)
    except GraphBuildError as exc:
        typer.echo(f"ERROR [graph_build_error]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "graph",
                "nodes": graph.number_of_nodes(),
                "relationships": graph.number_of_edges(),
            }
        )
        return
    typer.echo(
        f"Normalized graph built: {graph.number_of_nodes()} nodes, "
        f"{graph.number_of_edges()} relationships."
    )


@app.command("analyze")
def analyze(
    input_file: str,
    source_id: str = typer.Option(..., "--source"),
    target_ids: list[str] = typer.Option(..., "--target", "-t"),  # noqa: B008
    mode: str = typer.Option("structural", "--mode"),
    max_path_length: int = typer.Option(8, "--max-path-length", min=0, max=32),
    max_paths: int = typer.Option(100, "--max-paths", min=1, max=10_000),
    max_expansions: int = typer.Option(100_000, "--max-expansions", min=1, max=1_000_000),
) -> None:
    """Find bounded paths from one source to one or more targets."""
    validation = _parse_cli_input(input_file)
    _emit_validation_diagnostics(validation)
    if not validation.valid or validation.data is None:
        raise typer.Exit(code=2)
    try:
        graph = build_graph(validation.data)
        result = analyze_paths(
            graph,
            source_id,
            target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        transitions = evaluate_membership_transitions(validation.data)
        primary_group_transitions = evaluate_primary_group_transitions(validation.data)
        permissions = (
            *evaluate_generic_all_permissions(validation.data),
            *evaluate_generic_write_permissions(validation.data),
            *evaluate_force_change_password_permissions(validation.data),
            *evaluate_write_dacl_permissions(validation.data),
            *evaluate_write_owner_permissions(validation.data),
            *evaluate_all_extended_rights_permissions(validation.data),
            *evaluate_dcsync_permissions(validation.data),
        )
        computer_relationships = evaluate_computer_relationships(validation.data)
        unconstrained_delegation = evaluate_unconstrained_delegation(validation.data)
        gpo_links = evaluate_gpo_link_scope(validation.data)
        domain_trusts = evaluate_domain_trusts(validation.data)
        unmodeled = evaluate_unmodeled_observations(validation.data)
    except (AnalysisError, GraphBuildError, RuleEvaluationError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc

    if _json_requested():
        _emit_json(
            analysis_document(
                result,
                transitions=transitions,
                primary_group_transitions=primary_group_transitions,
                permissions=permissions,
                computer_relationships=computer_relationships,
                unconstrained_delegation=unconstrained_delegation,
                gpo_links=gpo_links,
                domain_trusts=domain_trusts,
                unmodeled=unmodeled,
            )
        )
        return
    typer.echo(
        _escape_terminal_text(
            f"Mode: {AnalysisMode(result.mode).value}; source: {result.source_id}"
        )
    )
    typer.echo(f"Recognized direct or nested privileged-group memberships: {len(transitions)}")
    for transition in transitions:
        typer.echo(
            _escape_terminal_text(
                f"  {transition.rule.rule_id} v{transition.rule.version}: "
                f"{transition.source_id} -> {transition.privilege_group} ({transition.target_id}); "
                f"evidence={','.join(transition.relationship_ids)}. Current account state and "
                "token are unverified."
            )
        )
    typer.echo(f"Recognized primary-group privileged memberships: {len(primary_group_transitions)}")
    for transition in primary_group_transitions:
        typer.echo(
            _escape_terminal_text(
                f"  {transition.rule.rule_id} v{transition.rule.version}: "
                f"{transition.source_id} -> {transition.privilege_group} ({transition.target_id}); "
                f"evidence={','.join(transition.relationship_ids)}. Effective token construction "
                "and account state are unverified."
            )
        )
    typer.echo(f"Observed supported ACL ACEs requiring review: {len(permissions)}")
    for permission in permissions:
        typer.echo(
            _escape_terminal_text(
                f"  {permission.rule.rule_id} v{permission.rule.version}: "
                f"{permission.source_id} -{permission.rule.relationship_type}-> "
                f"{permission.target_id}; "
                f"evidence={','.join(permission.relationship_ids)}. Effective access is unverified."
            )
        )
    typer.echo(
        f"Observed computer access/session relationships requiring review: "
        f"{len(computer_relationships)}"
    )
    for relationship in computer_relationships:
        typer.echo(
            _escape_terminal_text(
                f"  {relationship.rule.rule_id} v{relationship.rule.version}: "
                f"{relationship.source_id} -{relationship.rule.relationship_type}-> "
                f"{relationship.target_id}; evidence={relationship.relationship_id}. "
                "Current applicability is unverified."
            )
        )
    typer.echo(
        "Observed unconstrained-delegation properties requiring review: "
        f"{len(unconstrained_delegation)}"
    )
    for property_evidence in unconstrained_delegation:
        typer.echo(
            _escape_terminal_text(
                f"  {property_evidence.rule.rule_id} v{property_evidence.rule.version}: "
                f"{property_evidence.object_id}; property={property_evidence.property_name}=true. "
                "Account use and ticket exposure are unverified."
            )
        )
    typer.echo(f"Observed GPO links targeting domains or privileged OUs: {len(gpo_links)}")
    for link_evidence in gpo_links:
        enforced_label = (
            "unknown" if link_evidence.enforced is None else str(link_evidence.enforced).lower()
        )
        typer.echo(
            _escape_terminal_text(
                f"  {link_evidence.rule.rule_id} v{link_evidence.rule.version}: "
                f"{link_evidence.source_id} -gpo_link-> {link_evidence.target_id} "
                f"(enforced={enforced_label}); evidence={link_evidence.relationship_id}. "
                "Effective GPO application and WMI filtering are unverified."
            )
        )
    typer.echo(f"Observed cross-domain trust relationships requiring review: {len(domain_trusts)}")
    for trust_evidence in domain_trusts:
        direction_label = trust_evidence.trust_direction or "unknown"
        sid_filter_label = (
            "unknown"
            if trust_evidence.sid_filtering_enabled is None
            else str(trust_evidence.sid_filtering_enabled).lower()
        )
        typer.echo(
            _escape_terminal_text(
                f"  {trust_evidence.rule.rule_id} v{trust_evidence.rule.version}: "
                f"{trust_evidence.source_id} -domain_trust-> {trust_evidence.target_id} "
                f"(direction={direction_label}, sid_filtering={sid_filter_label}); "
                f"evidence={trust_evidence.relationship_id}. Live trust boundaries are unverified."
            )
        )
    typer.echo(
        f"Observed relationships outside implemented rule scope: {len(unmodeled)} "
        "(retained, but no finding is generated)"
    )
    for observation in unmodeled:
        typer.echo(
            _escape_terminal_text(
                f"  {observation.relationship_id}: {observation.source_id} "
                f"-{observation.relationship_type}-> {observation.target_id}; "
                f"{observation.reason}"
            )
        )
    for index, path in enumerate(result.paths, start=1):
        typer.echo(
            _escape_terminal_text(
                f"Path {index} to {path.target_id} ({path.length} relationship(s)): "
                + " -> ".join(path.object_ids)
            )
        )
        for evidence in path.relationships:
            detail = (
                f"  {evidence.relationship_id}: {evidence.source_id} "
                f"-{evidence.relationship_type}-> {evidence.target_id}"
            )
            if evidence.provenance:
                detail += f" provenance={evidence.provenance}"
            typer.echo(_escape_terminal_text(detail))
        for assumption in path.assumptions:
            typer.echo(_escape_terminal_text(f"  Note: {assumption}"))
    for index, path in enumerate(result.known_omitted_candidates, start=1):
        typer.echo(
            _escape_terminal_text(
                f"Known omitted candidate {index} (not returned): " + " -> ".join(path.object_ids)
            )
        )
        for evidence in path.relationships:
            detail = (
                f"  Candidate evidence {evidence.relationship_id}: {evidence.source_id} "
                f"-{evidence.relationship_type}-> {evidence.target_id}"
            )
            if evidence.provenance:
                detail += f" provenance={evidence.provenance}"
            typer.echo(_escape_terminal_text(detail))
    if result.unreachable_targets:
        typer.echo(
            _escape_terminal_text(
                "No path found within the selected policy and maximum path length for: "
                + ", ".join(result.unreachable_targets)
            )
        )
    if result.unresolved_targets:
        typer.echo(
            _escape_terminal_text(
                "Target status unresolved because search was truncated: "
                + ", ".join(result.unresolved_targets)
            )
        )
    if result.excluded_relationships:
        typer.echo(
            f"Excluded {len(result.excluded_relationships)} relationship(s) under the "
            "semantics-aware policy."
        )
    if result.complete:
        typer.echo(
            f"Search complete within configured bounds; {len(result.paths)} path(s), "
            f"{result.expanded_relationships} relationship(s) examined."
        )
    else:
        typer.echo(
            f"Search truncated at {result.stop_reason}; returned {len(result.paths)} path(s) "
            f"after examining {result.expanded_relationships} relationship(s)."
        )


@app.command("report")
def report(
    input_file: str,
    source_id: str = typer.Option(..., "--source"),
    target_ids: list[str] = typer.Option(..., "--target", "-t"),  # noqa: B008
    mode: str = typer.Option("structural", "--mode"),
    max_path_length: int = typer.Option(8, "--max-path-length", min=0, max=32),
    max_paths: int = typer.Option(100, "--max-paths", min=1, max=10_000),
    max_expansions: int = typer.Option(100_000, "--max-expansions", min=1, max=1_000_000),
    report_format: str | None = typer.Option(None, "--format"),
    include_identifiers: bool = typer.Option(False, "--include-identifiers"),
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
    record_run: bool = typer.Option(
        False, "--record-run", help="Persist this run's provenance in the local workspace."
    ),
) -> None:
    """Create an evidence-linked report in one or more local formats."""
    all_formats = ["html", "pdf", "md", "json", "csv", "svg"]
    if report_format is None:
        # Global --json selects the existing JSON renderer unless the operator
        # explicitly chooses another format.
        report_format = "json" if _JSON_OUTPUT else "html"
    formats = all_formats if report_format == "all" else report_format.split(",")
    allowed_formats = {"terminal", *all_formats}
    if (
        not formats
        or any(kind not in allowed_formats for kind in formats)
        or len(set(formats)) != len(formats)
    ):
        typer.echo(
            "ERROR: --format must be terminal, json, html, md, csv, pdf, all, "
            "or a comma-separated list",
            err=True,
        )
        raise typer.Exit(code=2)
    multiple = len(formats) > 1
    if force and output is None and not multiple:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    validation = _parse_cli_input(input_file)
    _emit_validation_diagnostics(validation)
    if not validation.valid or validation.data is None:
        raise typer.Exit(code=2)
    warnings = tuple(
        f"{item.code} at {item.location}: {item.message}" for item in validation.warnings
    )
    try:
        graph = build_graph(validation.data)
        path_result = analyze_paths(
            graph,
            source_id,
            target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        analysis_report = build_report(validation.data, path_result, input_warnings=warnings)
    except (AnalysisError, GraphBuildError, FindingGenerationError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc

    if record_run:
        try:
            run_id = _record_run(
                input_file,
                kind="report",
                document=analysis_report.model_dump(mode="json"),
                report_schema_version=analysis_report.report_schema_version,
                input_fingerprint=analysis_report.input_fingerprint,
                analysis_configuration={
                    "source_id": analysis_report.analysis.source_id,
                    "target_ids": analysis_report.analysis.target_ids,
                    "mode": analysis_report.analysis.mode.value,
                    "max_path_length": analysis_report.analysis.max_path_length,
                    "max_paths": analysis_report.analysis.max_paths,
                    "max_expansions": analysis_report.analysis.max_expansions,
                },
                result_summary={
                    "finding_count": analysis_report.summary.finding_count,
                    "returned_paths": len(analysis_report.analysis.returned_paths),
                    "known_omitted_candidates": len(
                        analysis_report.analysis.known_omitted_candidates
                    ),
                    "complete": analysis_report.analysis.complete,
                    "truncated": analysis_report.analysis.truncated,
                    "stop_reason": analysis_report.analysis.stop_reason,
                },
                findings=[item.model_dump(mode="json") for item in analysis_report.findings],
            )
        except (WorkspaceError, LifecycleError, OSError) as exc:
            typer.echo(f"ERROR [RunRecordError]: {_escape_terminal_text(str(exc))}", err=True)
            raise typer.Exit(code=2) from exc
        typer.echo(f"Recorded analysis run {run_id}", err=True)

    try:
        output_report = (
            analysis_report if include_identifiers else pseudonymize_report(analysis_report)
        )
        renderers: dict[str, Callable[[AnalysisReport], str | bytes]] = {
            "json": serialize_json_report,
            "html": render_html_report,
            "md": render_markdown_report,
            "csv": render_csv_report,
            "pdf": render_pdf_report,
            "svg": render_svg_report,
            "terminal": render_terminal_report,
        }
        rendered = {kind: renderers[kind](output_report) for kind in formats}
    except (ReportSizeError, PDFReportError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if not multiple:
        content = rendered[formats[0]]
        if output is None:
            if isinstance(content, bytes):
                typer.echo("ERROR: binary reports require --output", err=True)
                raise typer.Exit(code=2)
            typer.echo(content, nl=False)
            return
        try:
            written = write_report_content(content, output, overwrite=force)
        except ReportWriteError as exc:
            typer.echo(f"ERROR [ReportWriteError]: {_escape_terminal_text(str(exc))}", err=True)
            raise typer.Exit(code=2) from exc
        if _json_requested():
            _emit_json(
                {
                    "command": "report",
                    "format": formats[0],
                    "path": str(written),
                    "finding_count": output_report.summary.finding_count,
                }
            )
            return
        typer.echo(_escape_terminal_text(f"Wrote {formats[0]} report to {written}"))
        return

    try:
        directory = Path(output) if output is not None else workspace_path() / "reports"
        if output is not None and not directory.exists():
            directory.mkdir(mode=0o700, parents=False)
        directory_info = directory.stat()
        if (
            directory.is_symlink()
            or not directory.is_dir()
            or directory_info.st_uid != os.geteuid()
            or stat.S_IMODE(directory_info.st_mode) != 0o700
        ):
            raise WorkspaceError("multi-format output must be a private directory with mode 0700")
        output_paths = [(kind, directory / f"report.{kind}") for kind in rendered]
        if not force and any(path.exists() for _, path in output_paths):
            raise ReportWriteError(
                "one or more report files already exist; use --force to replace them"
            )
        written_paths = []
        for kind, path in output_paths:
            written_paths.append(write_report_content(rendered[kind], path, overwrite=force))
    except (ReportWriteError, WorkspaceError, OSError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if _json_requested():
        _emit_json(
            {
                "command": "report",
                "formats": [kind for kind, _ in output_paths],
                "paths": [str(path) for _, path in output_paths],
                "finding_count": output_report.summary.finding_count,
            }
        )
        return
    for written in written_paths:
        typer.echo(_escape_terminal_text(f"Wrote report to {written}"))


@app.command()
def compare(
    before_file: str,
    after_file: str,
    source_id: str = typer.Option(..., "--source"),
    target_ids: list[str] = typer.Option(..., "--target", "-t"),  # noqa: B008
    mode: str = typer.Option("structural", "--mode"),
    max_path_length: int = typer.Option(8, "--max-path-length", min=0, max=32),
    max_paths: int = typer.Option(100, "--max-paths", min=1, max=10_000),
    max_expansions: int = typer.Option(100_000, "--max-expansions", min=1, max=1_000_000),
    investigation_id: str | None = typer.Option(
        None,
        "--investigation",
        help="Link this comparison to an existing INV-* investigation with provenance.",
    ),
    by: str | None = typer.Option(None, "--by", help="Optional analyst identity."),
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Compare two compatible local snapshots and their bounded analysis results."""
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    before_validation, after_validation = (
        _parse_cli_input(before_file),
        _parse_cli_input(after_file),
    )
    for label, validation in (("before", before_validation), ("after", after_validation)):
        _emit_validation_diagnostics(validation, label=label)
    if (
        not before_validation.valid
        or not after_validation.valid
        or before_validation.data is None
        or after_validation.data is None
    ):
        raise typer.Exit(code=2)
    try:
        comparison = compare_snapshots(
            before_validation.data,
            after_validation.data,
            source_id=source_id,
            target_ids=target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        if investigation_id is not None:
            if output is not None and not force and Path(output).exists():
                raise ReportWriteError("refusing to overwrite existing output file without --force")
            comparison = _link_comparison(
                comparison,
                investigation_id=investigation_id,
                before_file=before_file,
                after_file=after_file,
                source_id=source_id,
                target_ids=target_ids,
                mode=mode,
                max_path_length=max_path_length,
                max_paths=max_paths,
                max_expansions=max_expansions,
                by=by,
            )
        content = serialize_comparison(comparison)
        if output is None:
            typer.echo(content, nl=False)
        else:
            written = write_report_content(content, output, overwrite=force)
            if _json_requested():
                linked = comparison.get("investigation")
                _emit_json(
                    {
                        "command": "compare",
                        "path": str(written),
                        "investigation_id": (
                            linked.get("investigation_id") if isinstance(linked, dict) else None
                        ),
                        "run_id": linked.get("run_id") if isinstance(linked, dict) else None,
                    }
                )
                return
            typer.echo(_escape_terminal_text(f"Wrote comparison report to {written}"))
    except (
        SnapshotComparisonError,
        AnalysisError,
        GraphBuildError,
        FindingGenerationError,
        ReportSizeError,
        LifecycleError,
        WorkspaceError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc


def _link_comparison(
    comparison: dict[str, Any],
    *,
    investigation_id: str,
    before_file: str,
    after_file: str,
    source_id: str,
    target_ids: list[str],
    mode: str,
    max_path_length: int,
    max_paths: int,
    max_expansions: int,
    by: str | None,
) -> dict[str, Any]:
    """Record a comparison run and link both snapshots to an investigation."""
    root = workspace_path()
    # Fail before writing a run when the investigation itself is unavailable.
    read_investigation(root, investigation_id)
    before_ref = dataset_reference(root, before_file)
    after_ref = dataset_reference(root, after_file)
    if before_ref is None or after_ref is None:
        raise SnapshotComparisonError(
            "--investigation requires registered dataset or snapshot inputs on both sides"
        )
    if before_ref.snapshot_id == after_ref.snapshot_id:
        raise SnapshotComparisonError(
            "--investigation requires two distinct snapshots; use snapshot IDs (SNP-...) "
            "when comparing snapshots of the same dataset"
        )
    compatibility = comparison.get("compatibility")
    if not isinstance(compatibility, dict):
        raise SnapshotComparisonError("comparison output has no compatibility block")
    before_snapshot = compatibility.get("before_snapshot")
    after_snapshot = compatibility.get("after_snapshot")
    if not isinstance(before_snapshot, dict) or not isinstance(after_snapshot, dict):
        raise SnapshotComparisonError("comparison output has no snapshot provenance")
    before_fingerprint = str(before_snapshot.get("fingerprint"))
    after_fingerprint = str(after_snapshot.get("fingerprint"))
    reproducible = (
        before_ref.input_fingerprint == before_fingerprint
        and after_ref.input_fingerprint == after_fingerprint
    )
    combined = hashlib.sha256(
        (
            f"{before_ref.snapshot_id}:{before_fingerprint}:"
            f"{after_ref.snapshot_id}:{after_fingerprint}"
        ).encode()
    ).hexdigest()
    configuration = {
        "source_id": source_id,
        "target_ids": list(target_ids),
        "mode": mode,
        "max_path_length": max_path_length,
        "max_paths": max_paths,
        "max_expansions": max_expansions,
    }
    node_changes = comparison.get("nodes")
    relationship_changes = comparison.get("relationships")
    finding_changes = comparison.get("finding_changes")
    run = record_analysis_run(
        root,
        kind="comparison",
        document=comparison,
        report_schema_version=COMPARISON_SCHEMA_VERSION,
        input_fingerprint=combined,
        dataset=None,
        datasets=[before_ref, after_ref],
        analysis_configuration=configuration,
        result_summary={
            "compatibility": compatibility.get("status"),
            "node_changes": (
                len(node_changes.get("changes", []))
                if isinstance(node_changes, dict) and isinstance(node_changes.get("changes"), list)
                else 0
            ),
            "relationship_changes": (
                len(relationship_changes.get("changes", []))
                if isinstance(relationship_changes, dict)
                and isinstance(relationship_changes.get("changes"), list)
                else 0
            ),
            "finding_changes_added": (
                len(finding_changes.get("added", []))
                if isinstance(finding_changes, dict)
                and isinstance(finding_changes.get("added"), list)
                else 0
            ),
            "finding_changes_removed": (
                len(finding_changes.get("removed", []))
                if isinstance(finding_changes, dict)
                and isinstance(finding_changes.get("removed"), list)
                else 0
            ),
        },
        rule_versions={},
        reproducible=reproducible,
        tool_version=__version__,
    )
    attach_to_investigation(root, investigation_id, snapshot=before_ref.snapshot_id, by=by)
    attach_to_investigation(root, investigation_id, snapshot=after_ref.snapshot_id, by=by)
    reference = {
        "run_id": run["run_id"],
        "before_snapshot_id": before_ref.snapshot_id,
        "after_snapshot_id": after_ref.snapshot_id,
        "before_fingerprint": before_fingerprint,
        "after_fingerprint": after_fingerprint,
        "comparison_schema_version": COMPARISON_SCHEMA_VERSION,
        "created_at": run["created_at"],
        "analysis_configuration": configuration,
    }
    link_comparison_to_investigation(root, investigation_id, reference=reference, by=by)
    return {
        **comparison,
        "investigation": {
            "investigation_id": investigation_id,
            "run_id": run["run_id"],
            "before_snapshot_id": before_ref.snapshot_id,
            "after_snapshot_id": after_ref.snapshot_id,
            "before_fingerprint": before_fingerprint,
            "after_fingerprint": after_fingerprint,
            "reproducibility_status": run["reproducibility"]["status"],
        },
    }


@app.command()
def investigate(
    input_file: str,
    source_id: str = typer.Option(..., "--source"),
    target_ids: list[str] = typer.Option(..., "--target", "-t"),  # noqa: B008
    mode: str = typer.Option("structural", "--mode"),
    max_path_length: int = typer.Option(8, "--max-path-length", min=0, max=32),
    max_paths: int = typer.Option(100, "--max-paths", min=1, max=10_000),
    max_expansions: int = typer.Option(100_000, "--max-expansions", min=1, max=1_000_000),
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
    record_run: bool = typer.Option(
        False, "--record-run", help="Persist this run's provenance in the local workspace."
    ),
) -> None:
    """Create an evidence-linked investigation and hypothetical review report."""
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    validation = _parse_cli_input(input_file)
    _emit_validation_diagnostics(validation)
    if not validation.valid or validation.data is None:
        raise typer.Exit(code=2)
    try:
        graph = build_graph(validation.data)
        result = analyze_paths(
            graph,
            source_id,
            target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        investigation_report = build_investigation_report(validation.data, result)
        content = serialize_investigation(investigation_report)
        if record_run:
            embedded = investigation_report["analysis_report"]
            analysis = embedded["analysis"]
            run_id = _record_run(
                input_file,
                kind="investigation",
                document=investigation_report,
                report_schema_version=embedded["report_schema_version"],
                input_fingerprint=embedded["input_fingerprint"],
                analysis_configuration={
                    "source_id": analysis["source_id"],
                    "target_ids": analysis["target_ids"],
                    "mode": analysis["mode"],
                    "max_path_length": analysis["max_path_length"],
                    "max_paths": analysis["max_paths"],
                    "max_expansions": analysis["max_expansions"],
                },
                result_summary={
                    "finding_count": embedded["summary"]["finding_count"],
                    "case_count": len(investigation_report["cases"]),
                    "remediation_candidate_count": len(
                        investigation_report["remediation_candidates"]
                    ),
                    "returned_paths": len(analysis["returned_paths"]),
                    "known_omitted_candidates": len(analysis["known_omitted_candidates"]),
                    "complete": analysis["complete"],
                    "truncated": analysis["truncated"],
                    "stop_reason": analysis["stop_reason"],
                },
                findings=list(embedded["findings"]),
            )
            typer.echo(f"Recorded analysis run {run_id}", err=True)
        if output is None:
            typer.echo(content, nl=False)
        else:
            written = write_report_content(content, output, overwrite=force)
            if _json_requested():
                _emit_json(
                    {
                        "command": "investigate",
                        "path": str(written),
                        "finding_count": investigation_report["analysis_report"]["summary"][
                            "finding_count"
                        ],
                        "case_count": len(investigation_report["cases"]),
                    }
                )
                return
            typer.echo(_escape_terminal_text(f"Wrote investigation report to {written}"))
    except (
        AnalysisError,
        GraphBuildError,
        FindingGenerationError,
        InvestigationError,
        LifecycleError,
        ReportSizeError,
        WorkspaceError,
        OSError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc


@app.command()
def export(
    input_file: str,
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Export a schema 1.0 dataset as a BloodHound CE v9.8.0 OpenGraph JSON payload.

    Export only: the adapter writes a local file for manual upload; it never
    contacts a BloodHound instance or directory, and dataset-level metadata is
    not exported. See docs/interoperability.md for the mapping and limits.
    """
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    validation = _parse_cli_input(input_file)
    _emit_validation_diagnostics(validation)
    if not validation.valid or validation.data is None:
        raise typer.Exit(code=2)
    try:
        content = serialize_opengraph_export(validation.data)
    except (ExportError, ReportSizeError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if output is None:
        typer.echo(content, nl=False)
        return
    try:
        written = write_report_content(content, output, overwrite=force)
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    dataset = validation.data
    if _json_requested():
        _emit_json(
            {
                "command": "export",
                "format": "opengraph",
                "path": str(written),
                "nodes": len(dataset.objects),
                "edges": len(dataset.relationships),
            }
        )
        return
    typer.echo(
        _escape_terminal_text(
            f"OpenGraph export ({len(dataset.objects)} nodes, "
            f"{len(dataset.relationships)} edges) written to {written}"
        )
    )


_MAX_SCAN_PATHS_TOTAL = 100


def _load_scan_target(
    target: str,
) -> tuple[DirectoryDataset, str, dict[str, Any] | None]:
    """Load a directory, ZIP archive, SharpHound JSON, or schema 1.0 JSON without workspace I/O."""
    path = Path(target)
    if path.is_symlink():
        raise SharpHoundError("scan target must not be a symbolic link")
    if not path.exists():
        raise SharpHoundError(f"scan target not found: {target}")
    if path.is_dir():
        imported = import_collection(path)
        return imported.dataset, "sharphound_directory", imported.metadata
    if not path.is_file():
        raise SharpHoundError(f"scan target must be a regular file or directory: {target}")
    if path.suffix.lower() == ".zip":
        imported = import_collection(path)
        return imported.dataset, "sharphound_zip", imported.metadata
    if _category_for_name(path.name.lower()) is not None:
        imported = import_collection(path)
        return imported.dataset, "sharphound_json", imported.metadata
    validation = parse_file(str(path))
    if not validation.valid or validation.data is None:
        _emit_validation_diagnostics(validation)
        raise typer.Exit(code=2)
    return validation.data, "lattice_json", None


def _resolve_scan_object(
    dataset: DirectoryDataset, query: str, *, flag_name: str
) -> DirectoryObject:
    """Resolve one object cleanly by exact ID, case-insensitive name, or unique substring."""
    stripped = query.strip()
    if not stripped or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
        raise ValueError(f"{flag_name} query must be non-empty printable text")
    needle = stripped.casefold()
    tiers: list[list[DirectoryObject]] = [
        [obj for obj in dataset.objects if obj.id == stripped],
        [obj for obj in dataset.objects if obj.id.casefold() == needle],
        [obj for obj in dataset.objects if obj.name is not None and obj.name.casefold() == needle],
        [
            obj
            for obj in dataset.objects
            if (obj.name is not None and needle in obj.name.casefold())
            or needle in obj.id.casefold()
        ],
    ]
    for tier in tiers:
        if len(tier) == 1:
            return tier[0]
        if len(tier) > 1:
            sorted_candidates = sorted(tier, key=lambda item: item.id)
            preview = ", ".join(
                f"{item.name} ({item.id})" if item.name else item.id
                for item in sorted_candidates[:8]
            )
            extra = (
                f", ... (+{len(sorted_candidates) - 8} more)" if len(sorted_candidates) > 8 else ""
            )
            raise ValueError(
                f"ambiguous {flag_name}={query!r} matched {len(sorted_candidates)} objects: "
                f"{preview}{extra}; pass a more specific name or exact ObjectIdentifier"
            )
    raise ValueError(f"no objects matched {flag_name}={query!r}")


def _build_scan_json(
    *,
    target: str,
    target_kind: str,
    dataset: DirectoryDataset,
    collection_meta: dict[str, Any] | None,
    all_findings: list[Finding],
    findings: list[Finding],
    unmodeled: tuple[UnmodeledObservation, ...],
    from_query: str | None,
    to_query: str | None,
    matched_from: DirectoryObject | None,
    matched_to: DirectoryObject | None,
    discovered_paths: list[AnalysisPath],
    paths_truncated: bool,
) -> dict[str, Any]:
    object_names = {obj.id: obj.name for obj in dataset.objects}
    doc: dict[str, Any] = {
        "command": "scan",
        "target": target,
        "target_kind": target_kind,
        "objects": len(dataset.objects),
        "relationships": len(dataset.relationships),
        "filters": {
            "from": from_query,
            "to": to_query,
            "matched_from_ids": [matched_from.id] if matched_from is not None else [],
            "matched_to_ids": [matched_to.id] if matched_to is not None else [],
        },
        "finding_count": len(findings),
        "total_findings": len(all_findings),
        "findings": [
            {
                "finding_id": item.finding_id,
                "rule_id": item.rule_id,
                "rule_version": item.rule_version,
                "category": item.category.value,
                "title": item.title,
                "source_id": item.source_id,
                "source_name": object_names.get(item.source_id),
                "target_id": item.target_id,
                "target_name": object_names.get(item.target_id),
                "relationship_type_signature": list(item.relationship_type_signature),
                "severity": item.severity.value,
                "confidence": item.confidence.value,
                "limitations": list(item.limitations),
            }
            for item in findings
        ],
        "paths": [path_document(item) for item in discovered_paths],
        "paths_truncated": paths_truncated,
        "unmodeled_count": len(unmodeled),
        "unmodeled_observations": [unmodeled_document(item) for item in unmodeled],
        "notes": [
            "Structural or permission evidence only; "
            "graph connectivity does not prove exploitability."
        ],
    }
    if collection_meta is not None:
        doc["ingest"] = {
            "categories": collection_categories(collection_meta),
            "invalid_records": int(collection_meta.get("invalid_records", 0)),
        }
    return doc


def _diff_collection_records(
    before_items: list[Any], after_items: list[Any], *, id_attr: str
) -> dict[str, list[dict[str, Any]]]:
    before_map = {str(getattr(item, id_attr)): item for item in before_items}
    after_map = {str(getattr(item, id_attr)): item for item in after_items}
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for identifier in sorted(before_map.keys() | after_map.keys()):
        left = before_map.get(identifier)
        right = after_map.get(identifier)
        if left is None and right is not None:
            added.append(
                {
                    "id": identifier,
                    "after": right.model_dump(mode="json", exclude_none=True),
                }
            )
            continue
        if right is None and left is not None:
            removed.append(
                {
                    "id": identifier,
                    "before": left.model_dump(mode="json", exclude_none=True),
                }
            )
            continue
        if left is None or right is None:
            raise ValueError(f"internal comparison mismatch for record {identifier!r}")
        left_dict = left.model_dump(mode="json", exclude_none=True)
        right_dict = right.model_dump(mode="json", exclude_none=True)
        if left_dict != right_dict:
            changed_fields = sorted(
                key
                for key in left_dict.keys() | right_dict.keys()
                if left_dict.get(key) != right_dict.get(key)
            )
            changed.append(
                {
                    "id": identifier,
                    "changed_fields": changed_fields,
                    "before": left_dict,
                    "after": right_dict,
                }
            )
    return {"added": added, "removed": removed, "changed": changed}


def _emit_rendered_or_write(
    *,
    rendered: str,
    output: str | None,
    force: bool,
    json_requested: bool,
    json_written_summary: dict[str, Any],
    human_written_message: str,
) -> None:
    if output is None:
        typer.echo(rendered, nl=False)
        return
    try:
        written = write_report_content(rendered, output, overwrite=force)
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if json_requested:
        _emit_json({**json_written_summary, "written_to": str(written)})
        return
    typer.echo(_escape_terminal_text(f"{human_written_message} written to {written}"))


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="SharpHound directory, .zip archive, category .json, or schema 1.0 .json file.",
    ),
    from_query: str | None = typer.Option(
        None,
        "--from",
        help="Filter findings and start paths from one unique object name or ID.",
    ),
    to_query: str | None = typer.Option(
        None,
        "--to",
        help="Filter findings and end paths at one unique object name or ID.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Expand full evidence IDs, assumptions, and unmodeled observations.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Suppress spinners, colors, header banners, and summary tables.",
    ),
    no_color: bool = typer.Option(
        False,
        "--no-color",
        help="Disable ANSI color sequences in terminal output.",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional file path to write output instead of printing only to stdout.",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite --output if it exists."),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit one deterministic machine-readable JSON document on success.",
    ),
) -> None:
    """Scan a SharpHound export or Lattice JSON directly without touching workspace state."""
    started = perf_counter()
    use_json = _json_requested(json_output)
    target_label = Path(target).name or target
    try:
        with stderr_status(json_mode=use_json, quiet=quiet, no_color=no_color) as status:
            if status is not None:
                status.update(f"[*] Loading & validating target ({target_label})...")
            dataset, target_kind, collection_meta = _load_scan_target(target)

            if status is not None:
                status.update(
                    f"[*] Building bounded directory graph ({len(dataset.objects)} objects, "
                    f"{len(dataset.relationships)} edges)..."
                )
            graph = build_graph(dataset)
            matched_from = (
                _resolve_scan_object(dataset, from_query, flag_name="--from")
                if from_query is not None
                else None
            )
            matched_to = (
                _resolve_scan_object(dataset, to_query, flag_name="--to")
                if to_query is not None
                else None
            )

            if status is not None:
                status.update("[*] Evaluating conservative AD rules...")
            all_findings = sorted(
                generate_all_rule_findings(dataset),
                key=lambda item: (
                    item.rule_id,
                    item.category.value,
                    item.source_id,
                    item.target_id,
                    item.finding_id,
                ),
            )
            unmodeled = evaluate_unmodeled_observations(dataset)
            findings = [
                item
                for item in all_findings
                if (matched_from is None or item.source_id == matched_from.id)
                and (matched_to is None or item.target_id == matched_to.id)
            ]
            discovered_paths: list[AnalysisPath] = []
            paths_truncated = False
            if matched_from is not None and matched_to is not None:
                result = analyze_paths(
                    graph,
                    matched_from.id,
                    [matched_to.id],
                    mode=AnalysisMode.STRUCTURAL,
                    max_paths=_MAX_SCAN_PATHS_TOTAL,
                )
                discovered_paths.extend(result.paths)
                paths_truncated = result.truncated

        elapsed = perf_counter() - started
        if use_json:
            payload = _build_scan_json(
                target=target,
                target_kind=target_kind,
                dataset=dataset,
                collection_meta=collection_meta,
                all_findings=all_findings,
                findings=findings,
                unmodeled=unmodeled,
                from_query=from_query,
                to_query=to_query,
                matched_from=matched_from,
                matched_to=matched_to,
                discovered_paths=discovered_paths,
                paths_truncated=paths_truncated,
            )
            rendered = (
                json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False)
                + "\n"
            )
            if len(rendered.encode("utf-8")) > MAX_REPORT_BYTES:
                raise ReportSizeError("scan JSON output exceeds maximum bounded report size")
        else:
            rendered = render_scan_output(
                target=target,
                target_kind=target_kind,
                dataset=dataset,
                collection_meta=collection_meta,
                all_findings=all_findings,
                findings=findings,
                unmodeled=unmodeled,
                from_query=from_query,
                to_query=to_query,
                matched_from=matched_from,
                matched_to=matched_to,
                discovered_paths=discovered_paths,
                paths_truncated=paths_truncated,
                elapsed_seconds=elapsed,
                quiet=quiet,
                verbose=verbose,
                no_color=no_color,
            )
    except (
        SharpHoundError,
        FindingGenerationError,
        RuleEvaluationError,
        GraphBuildError,
        AnalysisError,
        ReportSizeError,
        ValueError,
    ) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc

    _emit_rendered_or_write(
        rendered=rendered,
        output=output,
        force=force,
        json_requested=use_json,
        json_written_summary={
            "command": "scan",
            "target": target,
            "target_kind": target_kind,
            "finding_count": len(findings),
        },
        human_written_message=f"Scan output ({len(findings)} findings)",
    )


@app.command()
def diff(
    before: str = typer.Argument(
        ...,
        help="Baseline SharpHound directory, .zip archive, category .json, or schema 1.0 .json.",
    ),
    after: str = typer.Argument(
        ...,
        help="Target SharpHound directory, .zip archive, category .json, or schema 1.0 .json.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Expand up to 200 diff entries per section instead of 50.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Suppress spinners, colors, header banners, and summary tables.",
    ),
    no_color: bool = typer.Option(
        False,
        "--no-color",
        help="Disable ANSI color sequences in terminal output.",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional file path to write diff output instead of printing only to stdout.",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite --output if it exists."),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit one deterministic machine-readable JSON diff document on success.",
    ),
) -> None:
    """Compare two directories, ZIP archives, or JSON exports without touching workspace state."""
    started = perf_counter()
    use_json = _json_requested(json_output)
    before_label = Path(before).name or before
    after_label = Path(after).name or after
    try:
        with stderr_status(json_mode=use_json, quiet=quiet, no_color=no_color) as status:
            if status is not None:
                status.update(
                    f"[*] Loading & validating targets ({before_label}, {after_label})..."
                )
            before_dataset, before_kind, before_meta = _load_scan_target(before)
            after_dataset, after_kind, after_meta = _load_scan_target(after)

            if status is not None:
                status.update("[*] Diffing normalized objects and relationships...")
            obj_diff = _diff_collection_records(
                before_dataset.objects, after_dataset.objects, id_attr="id"
            )
            rel_diff = _diff_collection_records(
                before_dataset.relationships, after_dataset.relationships, id_attr="id"
            )

            if status is not None:
                status.update("[*] Evaluating and diffing conservative AD findings...")
            before_findings = generate_all_rule_findings(before_dataset)
            after_findings = generate_all_rule_findings(after_dataset)
            finding_diff = _diff_collection_records(
                before_findings, after_findings, id_attr="finding_id"
            )

            notes: list[str] = [
                "Comparison covers supplied offline snapshots only; "
                "absent records are unverified in live AD."
            ]
            before_cats = set(collection_categories(before_meta))
            after_cats = set(collection_categories(after_meta))
            if before_cats != after_cats and (before_cats or after_cats):
                notes.append(
                    "Imported category coverage differs between snapshots "
                    f"(before={sorted(before_cats)}, after={sorted(after_cats)})."
                )
            diff_doc: dict[str, Any] = {
                "command": "diff",
                "before": {
                    "target": before,
                    "target_kind": before_kind,
                    "objects": len(before_dataset.objects),
                    "relationships": len(before_dataset.relationships),
                    "findings": len(before_findings),
                },
                "after": {
                    "target": after,
                    "target_kind": after_kind,
                    "objects": len(after_dataset.objects),
                    "relationships": len(after_dataset.relationships),
                    "findings": len(after_findings),
                },
                "summary": {
                    "objects": {k: len(v) for k, v in obj_diff.items()},
                    "relationships": {k: len(v) for k, v in rel_diff.items()},
                    "findings": {k: len(v) for k, v in finding_diff.items()},
                },
                "objects": obj_diff,
                "relationships": rel_diff,
                "findings": finding_diff,
                "notes": notes,
            }

        elapsed = perf_counter() - started
        if use_json:
            rendered = (
                json.dumps(diff_doc, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False)
                + "\n"
            )
            if len(rendered.encode("utf-8")) > MAX_REPORT_BYTES:
                raise ReportSizeError("diff JSON output exceeds maximum bounded report size")
        else:
            rendered = render_diff_output(
                before_target=before,
                before_kind=before_kind,
                after_target=after,
                after_kind=after_kind,
                before_dataset=before_dataset,
                after_dataset=after_dataset,
                before_finding_count=len(before_findings),
                after_finding_count=len(after_findings),
                diff_doc=diff_doc,
                elapsed_seconds=elapsed,
                quiet=quiet,
                verbose=verbose,
                no_color=no_color,
            )
    except (
        SharpHoundError,
        FindingGenerationError,
        ReportSizeError,
        ValueError,
    ) as exc:
        typer.echo(f"ERROR: {_escape_terminal_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc

    _emit_rendered_or_write(
        rendered=rendered,
        output=output,
        force=force,
        json_requested=use_json,
        json_written_summary={
            "command": "diff",
            "before": before,
            "after": after,
            "summary": diff_doc["summary"],
        },
        human_written_message="Diff output",
    )


@app.callback()
def _main(
    context: typer.Context,
    version: bool = False,
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit one deterministic machine-readable JSON document on success.",
    ),
) -> None:
    """Show help when no command is selected or print the package version."""
    global _JSON_OUTPUT
    _JSON_OUTPUT = json_output
    if version:
        if json_output:
            _emit_json({"command": "version", "version": __version__})
        else:
            typer.echo(f"Lattice {__version__}")
        raise typer.Exit()
    if context.invoked_subcommand is None:
        typer.echo(context.get_help())


def main() -> None:
    """Run the Lattice command line interface."""
    app()


if __name__ == "__main__":
    main()
