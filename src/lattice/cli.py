"""Command-line entry point for Lattice."""

import typer

from lattice import __version__
from lattice.analysis import AnalysisError, AnalysisMode, analyze_paths
from lattice.findings import FindingGenerationError, build_report
from lattice.graph import GraphBuildError, build_graph
from lattice.input import parse_file
from lattice.investigation import (
    InvestigationError,
    build_investigation_report,
    serialize_investigation,
)
from lattice.reporting import (
    ReportSizeError,
    ReportWriteError,
    render_terminal_report,
    serialize_json_report,
    write_report_content,
)
from lattice.temporal import SnapshotComparisonError, compare_snapshots, serialize_comparison

app = typer.Typer(
    name="lattice",
    help="Offline analysis of modeled Active Directory relationships.",
    invoke_without_command=True,
)


@app.command()
def validate(input_file: str) -> None:
    """Validate a local JSON dataset against the Lattice input contract."""
    result = parse_file(input_file)
    for diagnostic in result.errors:
        typer.echo(
            f"ERROR [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )
    for diagnostic in result.warnings:
        typer.echo(f"WARNING [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}")
    if not result.valid:
        raise typer.Exit(code=2)
    assert result.data is not None
    typer.echo(
        f"Valid schema {result.data.schema_version}: "
        f"{len(result.data.objects)} objects, "
        f"{len(result.data.relationships)} relationships, "
        f"{len(result.warnings)} warning(s)."
    )


@app.command("graph")
def graph_summary(input_file: str) -> None:
    """Validate an input file, build its graph, and report node/edge counts."""
    result = parse_file(input_file)
    for diagnostic in result.errors:
        typer.echo(
            f"ERROR [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )
    for diagnostic in result.warnings:
        typer.echo(f"WARNING [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}")
    if not result.valid or result.data is None:
        raise typer.Exit(code=2)
    try:
        graph = build_graph(result.data)
    except GraphBuildError as exc:
        typer.echo(f"ERROR [graph_build_error]: {exc}", err=True)
        raise typer.Exit(code=2) from exc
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
    validation = parse_file(input_file)
    for diagnostic in validation.errors:
        typer.echo(
            f"ERROR [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )
    for diagnostic in validation.warnings:
        typer.echo(f"WARNING [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}")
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
    except (AnalysisError, GraphBuildError) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(f"Mode: {AnalysisMode(result.mode).value}; source: {result.source_id}")
    for index, path in enumerate(result.paths, start=1):
        typer.echo(
            f"Path {index} to {path.target_id} ({path.length} relationship(s)): "
            + " -> ".join(path.object_ids)
        )
        for evidence in path.relationships:
            detail = (
                f"  {evidence.relationship_id}: {evidence.source_id} "
                f"-{evidence.relationship_type}-> {evidence.target_id}"
            )
            if evidence.provenance:
                detail += f" provenance={evidence.provenance}"
            typer.echo(detail)
        for assumption in path.assumptions:
            typer.echo(f"  Note: {assumption}")
    for index, path in enumerate(result.known_omitted_candidates, start=1):
        typer.echo(
            f"Known omitted candidate {index} (not returned): " + " -> ".join(path.object_ids)
        )
        for evidence in path.relationships:
            detail = (
                f"  Candidate evidence {evidence.relationship_id}: {evidence.source_id} "
                f"-{evidence.relationship_type}-> {evidence.target_id}"
            )
            if evidence.provenance:
                detail += f" provenance={evidence.provenance}"
            typer.echo(detail)
    if result.unreachable_targets:
        typer.echo(
            "No path found within the selected policy and maximum path length for: "
            + ", ".join(result.unreachable_targets)
        )
    if result.unresolved_targets:
        typer.echo(
            "Target status unresolved because search was truncated: "
            + ", ".join(result.unresolved_targets)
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
    report_format: str = typer.Option("terminal", "--format"),
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Create an evidence-linked terminal or JSON report."""
    if report_format not in {"terminal", "json"}:
        typer.echo("ERROR: --format must be 'terminal' or 'json'", err=True)
        raise typer.Exit(code=2)
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    validation = parse_file(input_file)
    for diagnostic in validation.errors:
        typer.echo(
            f"ERROR [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
            err=True,
        )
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
        typer.echo(f"ERROR [{type(exc).__name__}]: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    try:
        content = (
            serialize_json_report(analysis_report)
            if report_format == "json"
            else render_terminal_report(analysis_report)
        )
    except ReportSizeError as exc:
        typer.echo(f"ERROR [ReportSizeError]: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if output is None:
        typer.echo(content, nl=False)
        return
    try:
        written = write_report_content(content, output, overwrite=force)
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"Wrote {report_format} report to {written}")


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
    output: str | None = typer.Option(None, "--output", "-o"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Compare two compatible local snapshots and their bounded analysis results."""
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    before_validation, after_validation = parse_file(before_file), parse_file(after_file)
    for label, validation in (("before", before_validation), ("after", after_validation)):
        for diagnostic in validation.errors:
            typer.echo(
                f"ERROR [{label}:{diagnostic.code}] {diagnostic.location}: {diagnostic.message}",
                err=True,
            )
        for diagnostic in validation.warnings:
            typer.echo(
                f"WARNING [{label}:{diagnostic.code}] {diagnostic.location}: {diagnostic.message}"
            )
    if not before_validation.valid or not after_validation.valid:
        raise typer.Exit(code=2)
    assert before_validation.data is not None and after_validation.data is not None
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
        content = serialize_comparison(comparison)
        if output is None:
            typer.echo(content, nl=False)
        else:
            written = write_report_content(content, output, overwrite=force)
            typer.echo(f"Wrote comparison report to {written}")
    except (
        SnapshotComparisonError,
        AnalysisError,
        GraphBuildError,
        FindingGenerationError,
        ReportSizeError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {exc}", err=True)
        raise typer.Exit(code=2) from exc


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
) -> None:
    """Create an evidence-linked investigation and hypothetical review report."""
    if force and output is None:
        typer.echo("ERROR: --force requires --output", err=True)
        raise typer.Exit(code=2)
    validation = parse_file(input_file)
    for diagnostic in validation.errors:
        typer.echo(
            f"ERROR [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}", err=True
        )
    for diagnostic in validation.warnings:
        typer.echo(f"WARNING [{diagnostic.code}] {diagnostic.location}: {diagnostic.message}")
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
        content = serialize_investigation(build_investigation_report(validation.data, result))
        if output is None:
            typer.echo(content, nl=False)
        else:
            written = write_report_content(content, output, overwrite=force)
            typer.echo(f"Wrote investigation report to {written}")
    except (
        AnalysisError,
        GraphBuildError,
        FindingGenerationError,
        InvestigationError,
        ReportSizeError,
    ) as exc:
        typer.echo(f"ERROR [{type(exc).__name__}]: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except ReportWriteError as exc:
        typer.echo(f"ERROR [ReportWriteError]: {exc}", err=True)
        raise typer.Exit(code=2) from exc


@app.callback()
def _main(context: typer.Context, version: bool = False) -> None:
    """Show help when no command is selected or print the package version."""
    if version:
        typer.echo(f"Lattice {__version__}")
        raise typer.Exit()
    if context.invoked_subcommand is None:
        typer.echo(context.get_help())


def main() -> None:
    """Run the Lattice command line interface."""
    app()


if __name__ == "__main__":
    main()
