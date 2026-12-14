"""TTY-aware Rich console helpers and scannable terminal renderers for Lattice."""

from __future__ import annotations

import io
import os
import shutil
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.status import Status
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from lattice import __version__
from lattice.analysis import AnalysisPath
from lattice.findings import Finding, FindingCategory
from lattice.input import _escape_diagnostic_text as _escape_terminal_text
from lattice.models import DirectoryDataset, DirectoryObject, Relationship
from lattice.reporting import MAX_REPORT_BYTES, ReportSizeError
from lattice.rules import UnmodeledObservation

_MAX_SCAN_TERMINAL_FINDINGS = 200
_MAX_DIFF_ITEMS_COMPACT = 50
_MAX_DIFF_ITEMS_VERBOSE = 200

_ACL_TYPES = frozenset(
    {
        "generic_all",
        "generic_write",
        "write_dacl",
        "write_owner",
        "force_change_password",
        "all_extended_rights",
        "dcsync_get_changes",
        "dcsync_get_changes_all",
    }
)
_SESSION_COMPUTER_TYPES = frozenset(
    {"admin_to", "can_rdp", "can_dcom", "can_ps_remote", "has_session"}
)
_DELEGATION_TYPES = frozenset({"allowed_to_delegate", "allowed_to_act"})

_BADGES: dict[FindingCategory, tuple[str, str]] = {
    FindingCategory.PRIVILEGED_GROUP_MEMBERSHIP: ("[PRIV-GROUP]", "bold red"),
    FindingCategory.ACL_PERMISSION_REVIEW: ("[ACL]", "bold yellow"),
    FindingCategory.DELEGATION_REVIEW: ("[DELEGATION]", "bold magenta"),
    FindingCategory.GPO_SCOPE_REVIEW: ("[GPO]", "bold cyan"),
    FindingCategory.DOMAIN_TRUST_REVIEW: ("[TRUST]", "bold blue"),
    FindingCategory.COMPUTER_RELATIONSHIP_REVIEW: ("[COMPUTER]", "bold green"),
    FindingCategory.MEMBERSHIP_PATH_REVIEW: ("[PATH]", "bold white"),
}


def is_interactive_stdout() -> bool:
    """Return True when standard output is connected to an interactive TTY."""
    isatty = getattr(sys.stdout, "isatty", None)
    return bool(isatty()) if callable(isatty) else False


def should_show_status(*, json_mode: bool, quiet: bool) -> bool:
    """Return True only when live stderr progress spinners are safe and desired."""
    return is_interactive_stdout() and not json_mode and not quiet


def should_use_color(*, no_color: bool, json_mode: bool, quiet: bool = False) -> bool:
    """Return True only on TTY stdout when color has not been disabled."""
    if no_color or json_mode or quiet or os.environ.get("NO_COLOR"):
        return False
    return is_interactive_stdout()


@contextmanager
def stderr_status(*, json_mode: bool, quiet: bool, no_color: bool) -> Iterator[Status | None]:
    """Yield a Rich stderr Status spinner on interactive TTYs, or None otherwise."""
    if not should_show_status(json_mode=json_mode, quiet=quiet):
        yield None
        return
    use_color = should_use_color(no_color=no_color, json_mode=json_mode, quiet=quiet)
    console = Console(
        stderr=True,
        force_terminal=True,
        no_color=not use_color,
        color_system="auto" if use_color else None,
        highlight=False,
    )
    with console.status("[*] Initializing scan...") as status:
        yield status


def _make_render_console(buffer: io.StringIO, *, enable_color: bool) -> Console:
    width = shutil.get_terminal_size((100, 24)).columns if enable_color else 108
    return Console(
        file=buffer,
        force_terminal=enable_color,
        no_color=not enable_color,
        color_system="auto" if enable_color else None,
        width=max(width, 80),
        highlight=False,
        legacy_windows=False,
    )


def format_object_label(object_map: dict[str, DirectoryObject], object_id: str) -> str:
    """Render readable `Name (ID)` when available without raw control characters."""
    obj = object_map.get(object_id)
    if obj is not None and obj.name:
        return _escape_terminal_text(f"{obj.name} ({object_id})")
    return _escape_terminal_text(object_id)


def _format_node_short(object_map: dict[str, DirectoryObject], object_id: str) -> str:
    obj = object_map.get(object_id)
    if obj is not None and obj.name:
        return _escape_terminal_text(obj.name)
    return _escape_terminal_text(object_id)


def collection_categories(collection_meta: dict[str, Any] | None) -> list[str]:
    """Normalize SharpHound collection categories into a sorted string list."""
    if not collection_meta:
        return []
    raw = collection_meta.get("categories", "")
    if isinstance(raw, str):
        return sorted(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, list):
        return sorted(str(item).strip() for item in raw if str(item).strip())
    return []


def _finding_metadata_summary(
    finding: Finding,
    *,
    object_map: dict[str, DirectoryObject],
    relationship_map: dict[str, Relationship],
) -> str:
    parts: list[str] = []
    if finding.relationship_type_signature:
        parts.append("relation=" + ", ".join(finding.relationship_type_signature))
    else:
        src = object_map.get(finding.source_id)
        if src is not None and src.unconstrained_delegation:
            parts.append("property=unconstrained_delegation")
    for path in finding.supporting_paths[:1]:
        for edge_ref in path.relationships[:1]:
            rel = relationship_map.get(edge_ref.relationship_id)
            if rel is None:
                continue
            if rel.trust_direction is not None:
                parts.append(f"direction={rel.trust_direction.value}")
            if rel.trust_type is not None:
                parts.append(f"trust_type={rel.trust_type.value}")
            if rel.sid_filtering_enabled is not None:
                parts.append(
                    f"sid_filtering={'enabled' if rel.sid_filtering_enabled else 'disabled'}"
                )
            elif finding.category is FindingCategory.DOMAIN_TRUST_REVIEW:
                parts.append("sid_filtering=unknown")
            if rel.enforced is not None:
                parts.append(f"enforced={'yes' if rel.enforced else 'no'}")
    tgt = object_map.get(finding.target_id)
    if finding.category is FindingCategory.GPO_SCOPE_REVIEW and tgt is not None:
        if tgt.blocks_inheritance is not None:
            parts.append(f"blocks_inheritance={'yes' if tgt.blocks_inheritance else 'no'}")
    if not parts:
        parts.append(f"rule={finding.rule_id}")
    return _escape_terminal_text(" | ".join(parts))


def _finding_hop_chain(
    finding: Finding,
    *,
    object_map: dict[str, DirectoryObject],
) -> str:
    if finding.supporting_paths:
        first_path = finding.supporting_paths[0]
        if first_path.relationships and len(first_path.object_ids) >= 2:
            segments = [_format_node_short(object_map, first_path.object_ids[0])]
            for idx, edge in enumerate(first_path.relationships):
                next_id = first_path.object_ids[idx + 1]
                segments.append(
                    f"──[{_escape_terminal_text(edge.relationship_type)}]──▶ "
                    f"{_format_node_short(object_map, next_id)}"
                )
            return " ".join(segments)
    src = _format_node_short(object_map, finding.source_id)
    tgt = _format_node_short(object_map, finding.target_id)
    if src == tgt:
        return f"{src} ──[unconstrained_delegation]──▶ (host)"
    sig = ", ".join(finding.relationship_type_signature) or finding.category.value
    return f"{src} ──[{_escape_terminal_text(sig)}]──▶ {tgt}"


def _build_scan_summary_table(
    dataset: DirectoryDataset,
    *,
    matched_count: int,
    total_count: int,
    unmodeled_count: int,
) -> Table:
    obj_counts = Counter(obj.type.value for obj in dataset.objects)
    rel_counts = Counter(rel.type.value for rel in dataset.relationships)
    acl_total = sum(rel_counts[name] for name in _ACL_TYPES)
    session_total = sum(rel_counts[name] for name in _SESSION_COMPUTER_TYPES)
    delegation_total = sum(rel_counts[name] for name in _DELEGATION_TYPES)
    gpo_ou_total = rel_counts["gpo_link"] + rel_counts["contains"]

    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("Objects", style="cyan", no_wrap=True)
    table.add_column("Breakdown")
    table.add_column("Relationships", style="magenta", no_wrap=True)
    table.add_column("Breakdown")

    obj_summary = (
        f"Users={obj_counts['user']}  Groups={obj_counts['group']}  "
        f"Computers={obj_counts['computer']}  Domains={obj_counts['domain']}  "
        f"OUs={obj_counts['ou']}  GPOs={obj_counts['gpo']}"
    )
    rel_summary = (
        f"member_of={rel_counts['member_of']}  primary_group={rel_counts['primary_group']}  "
        f"ACLs={acl_total}  Sessions={session_total}  Delegation={delegation_total}  "
        f"OU/GPO={gpo_ou_total}  Trusts={rel_counts['domain_trust']}"
    )
    table.add_row(
        str(len(dataset.objects)),
        obj_summary,
        str(len(dataset.relationships)),
        rel_summary,
    )
    table.add_row(
        "Findings",
        f"{matched_count} matched (of {total_count} evaluated)",
        "Unmodeled",
        str(unmodeled_count),
    )
    return table


def _render_finding_block(
    finding: Finding,
    *,
    object_map: dict[str, DirectoryObject],
    relationship_map: dict[str, Relationship],
    verbose: bool,
    enable_color: bool,
) -> Text | Panel:
    badge, badge_style = _BADGES.get(finding.category, ("[FINDING]", "bold white"))
    src_label = format_object_label(object_map, finding.source_id)
    tgt_label = format_object_label(object_map, finding.target_id)
    meta = _finding_metadata_summary(
        finding, object_map=object_map, relationship_map=relationship_map
    )
    chain = _finding_hop_chain(finding, object_map=object_map)
    verify_hint = (
        _escape_terminal_text(finding.recommendations[0].inspect_before_change)
        if finding.recommendations
        else "Verify current directory object attributes and ACLs directly."
    )

    body = Text()
    body.append(f"{badge} ", style=badge_style if enable_color else "")
    body.append(_escape_terminal_text(finding.title), style="bold" if enable_color else "")
    if verbose:
        body.append(f" [{finding.finding_id} | {finding.rule_id} v{finding.rule_version}]")
    body.append("\n")
    if finding.source_id == finding.target_id:
        body.append(f"  Principal: {src_label}\n")
    else:
        body.append(f"  Subject:   {src_label} -> {tgt_label}\n")
    body.append(f"  Chain:     {chain}\n")
    body.append(f"  Detail:    {meta}\n")
    body.append(f"  Verify:    {verify_hint}")
    if verbose:
        rel_ids = sorted(
            {
                edge.relationship_id
                for path in finding.supporting_paths
                for edge in path.relationships
            }
        )
        if rel_ids:
            body.append(f"\n  Evidence:  relationships={', '.join(rel_ids)}")
        if finding.assumptions:
            body.append(
                "\n  Scope:     " + _escape_terminal_text("; ".join(finding.assumptions[:2]))
            )
    if enable_color:
        return Panel.fit(body, border_style=badge_style.replace("bold ", ""))
    return body


def render_scan_output(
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
    elapsed_seconds: float,
    quiet: bool,
    verbose: bool,
    no_color: bool,
) -> str:
    """Render bounded, TTY-aware Rich scan output as text."""
    enable_color = should_use_color(no_color=no_color, json_mode=False, quiet=quiet)
    buffer = io.StringIO()
    console = _make_render_console(buffer, enable_color=enable_color)
    object_map = {obj.id: obj for obj in dataset.objects}
    relationship_map = {rel.id: rel for rel in dataset.relationships}

    if not quiet:
        console.print(
            f"Lattice v{__version__} | Target: {_escape_terminal_text(target)} ({target_kind}) "
            "| Mode: offline-read-only",
            style="bold cyan" if enable_color else None,
            soft_wrap=True,
        )
        if collection_meta is not None:
            cats = ", ".join(collection_categories(collection_meta))
            invalid = int(collection_meta.get("invalid_records", 0))
            console.print(
                f"Ingest: categories=[{cats}] | invalid_records={invalid}", soft_wrap=True
            )
        if from_query is not None or to_query is not None:
            scope_bits: list[str] = []
            if matched_from is not None:
                scope_bits.append(f"from={format_object_label(object_map, matched_from.id)}")
            if matched_to is not None:
                scope_bits.append(f"to={format_object_label(object_map, matched_to.id)}")
            console.print(f"Scope: {' | '.join(scope_bits)}", soft_wrap=True)
        console.print(
            _build_scan_summary_table(
                dataset,
                matched_count=len(findings),
                total_count=len(all_findings),
                unmodeled_count=len(unmodeled),
            )
        )

    if not findings:
        console.print("Findings: none matched.")
    else:
        if not quiet:
            console.print("Findings:", style="bold" if enable_color else None)
        shown = findings[:_MAX_SCAN_TERMINAL_FINDINGS]
        for item in shown:
            console.print(
                _render_finding_block(
                    item,
                    object_map=object_map,
                    relationship_map=relationship_map,
                    verbose=verbose,
                    enable_color=enable_color,
                )
            )
        if len(findings) > len(shown):
            console.print(
                f"... {len(findings) - len(shown)} additional findings omitted; "
                "use --from/--to or --json to inspect all."
            )

    if matched_from is not None and matched_to is not None:
        if not discovered_paths:
            console.print("Paths: none found within structural traversal bounds.")
        else:
            root_label = (
                f"Paths ({len(discovered_paths)}): "
                f"{_format_node_short(object_map, matched_from.id)} -> "
                f"{_format_node_short(object_map, matched_to.id)}"
            )
            tree = Tree(root_label)
            for path in discovered_paths[:_MAX_SCAN_TERMINAL_FINDINGS]:
                segments = [_format_node_short(object_map, path.object_ids[0])]
                for idx, rel in enumerate(path.relationships):
                    next_label = _format_node_short(object_map, path.object_ids[idx + 1])
                    segments.append(
                        f"──[{_escape_terminal_text(rel.relationship_type)}]──▶ {next_label}"
                    )
                branch = tree.add(" ".join(segments))
                if verbose and path.relationships:
                    rel_ids = ", ".join(edge.relationship_id for edge in path.relationships)
                    branch.add(f"relationship_ids: {rel_ids}")
            console.print(tree)
            if paths_truncated:
                console.print("Note: structural path discovery reached scan bounds (truncated).")

    if unmodeled and not quiet:
        counts = Counter(obs.relationship_type for obs in unmodeled)
        summary = ", ".join(f"{name}={count}" for name, count in sorted(counts.items()))
        console.print(f"Unmodeled observations: {len(unmodeled)} ({summary})")
        if verbose:
            for obs in unmodeled[:50]:
                src = format_object_label(object_map, obs.source_id)
                tgt = format_object_label(object_map, obs.target_id)
                console.print(f"  - [{obs.relationship_type}] {src} -> {tgt} ({obs.reason})")

    if not quiet:
        console.print(
            "Note: Findings reflect observed structural or permission evidence only; "
            "live state and effective access are unverified.\n"
            "Graph connectivity or privilege/GPO/trust scope does not establish exploitability.",
            soft_wrap=True,
        )
        console.print(
            f"Lattice done: 1 target scanned ({len(dataset.objects)} objects, "
            f"{len(dataset.relationships)} relationships, {len(findings)} finding(s)) "
            f"in {elapsed_seconds:.2f}s",
            style="bold green" if enable_color else None,
            soft_wrap=True,
        )

    rendered = buffer.getvalue()
    if len(rendered.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ReportSizeError("scan output exceeds maximum bounded report size")
    return rendered


def render_diff_output(
    *,
    before_target: str,
    before_kind: str,
    after_target: str,
    after_kind: str,
    before_dataset: DirectoryDataset,
    after_dataset: DirectoryDataset,
    before_finding_count: int,
    after_finding_count: int,
    diff_doc: dict[str, Any],
    elapsed_seconds: float,
    quiet: bool,
    verbose: bool,
    no_color: bool,
) -> str:
    """Render a deterministic, bounded Rich terminal diff across two snapshots."""
    enable_color = should_use_color(no_color=no_color, json_mode=False, quiet=quiet)
    buffer = io.StringIO()
    console = _make_render_console(buffer, enable_color=enable_color)
    before_objs = {obj.id: obj for obj in before_dataset.objects}
    after_objs = {obj.id: obj for obj in after_dataset.objects}
    all_objs = {**before_objs, **after_objs}
    limit = _MAX_DIFF_ITEMS_VERBOSE if verbose else _MAX_DIFF_ITEMS_COMPACT
    summary = diff_doc["summary"]

    if not quiet:
        console.print(
            f"Lattice v{__version__} Diff | Before: {_escape_terminal_text(before_target)} "
            f"({before_kind}) | After: {_escape_terminal_text(after_target)} ({after_kind}) "
            "| Mode: offline-read-only",
            style="bold cyan" if enable_color else None,
            soft_wrap=True,
        )
        table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        table.add_column("Category", style="bold")
        table.add_column("Before", justify="right")
        table.add_column("After", justify="right")
        table.add_column("+ Added", justify="right", style="green" if enable_color else "")
        table.add_column("- Removed", justify="right", style="red" if enable_color else "")
        table.add_column("~ Changed", justify="right", style="yellow" if enable_color else "")
        table.add_row(
            "Objects",
            str(len(before_dataset.objects)),
            str(len(after_dataset.objects)),
            str(summary["objects"]["added"]),
            str(summary["objects"]["removed"]),
            str(summary["objects"]["changed"]),
        )
        table.add_row(
            "Relationships",
            str(len(before_dataset.relationships)),
            str(len(after_dataset.relationships)),
            str(summary["relationships"]["added"]),
            str(summary["relationships"]["removed"]),
            str(summary["relationships"]["changed"]),
        )
        table.add_row(
            "Findings",
            str(before_finding_count),
            str(after_finding_count),
            str(summary["findings"]["added"]),
            str(summary["findings"]["removed"]),
            str(summary["findings"]["changed"]),
        )
        console.print(table)
        for note in diff_doc.get("notes", []):
            console.print(f"Note: {_escape_terminal_text(str(note))}")

    def _emit_section(title: str, items: list[dict[str, Any]], formatter: Any, style: str) -> None:
        if not items:
            return
        console.print(
            f"{title} ({len(items)}):",
            style=style if enable_color else None,
        )
        for entry in items[:limit]:
            console.print(f"  {formatter(entry)}")
        if len(items) > limit:
            console.print(f"  ... {len(items) - limit} more omitted (pass --verbose or --json)")

    def _fmt_obj(entry: dict[str, Any], sign: str) -> str:
        obj_id = str(entry["id"])
        rec = entry.get("after") or entry.get("before") or {}
        name = rec.get("name")
        label = f"{name} ({obj_id})" if name else obj_id
        extra = f" fields={','.join(entry['changed_fields'])}" if "changed_fields" in entry else ""
        return _escape_terminal_text(f"{sign} [{rec.get('type', '?')}] {label}{extra}")

    def _fmt_rel(entry: dict[str, Any], sign: str) -> str:
        rec = entry.get("after") or entry.get("before") or {}
        src = _format_node_short(all_objs, str(rec.get("source_id", "")))
        tgt = _format_node_short(all_objs, str(rec.get("target_id", "")))
        rel_type = str(rec.get("type", "?"))
        fields = f" fields={','.join(entry['changed_fields'])}" if "changed_fields" in entry else ""
        return f"{sign} {src} ──[{_escape_terminal_text(rel_type)}]──▶ {tgt}{fields}"

    def _fmt_finding(entry: dict[str, Any], sign: str) -> str:
        rec = entry.get("after") or entry.get("before") or {}
        rule_id = str(rec.get("rule_id", ""))
        src = format_object_label(all_objs, str(rec.get("source_id", "")))
        tgt = format_object_label(all_objs, str(rec.get("target_id", "")))
        title = _escape_terminal_text(str(rec.get("title", "")))
        return f"{sign} [{rule_id}] {title}: {src} -> {tgt}"

    obj_diff = diff_doc["objects"]
    rel_diff = diff_doc["relationships"]
    finding_diff = diff_doc["findings"]

    _emit_section("+ ADDED OBJECTS", obj_diff["added"], lambda e: _fmt_obj(e, "+"), "green")
    _emit_section("- REMOVED OBJECTS", obj_diff["removed"], lambda e: _fmt_obj(e, "-"), "red")
    _emit_section("~ CHANGED OBJECTS", obj_diff["changed"], lambda e: _fmt_obj(e, "~"), "yellow")

    _emit_section("+ ADDED RELATIONSHIPS", rel_diff["added"], lambda e: _fmt_rel(e, "+"), "green")
    _emit_section("- REMOVED RELATIONSHIPS", rel_diff["removed"], lambda e: _fmt_rel(e, "-"), "red")
    _emit_section(
        "~ CHANGED RELATIONSHIPS", rel_diff["changed"], lambda e: _fmt_rel(e, "~"), "yellow"
    )

    _emit_section(
        "+ ADDED FINDINGS", finding_diff["added"], lambda e: _fmt_finding(e, "+"), "green"
    )
    _emit_section(
        "- REMOVED FINDINGS", finding_diff["removed"], lambda e: _fmt_finding(e, "-"), "red"
    )
    _emit_section(
        "~ CHANGED FINDINGS", finding_diff["changed"], lambda e: _fmt_finding(e, "~"), "yellow"
    )

    if not quiet:
        if (
            sum(summary["objects"].values())
            + sum(summary["relationships"].values())
            + sum(summary["findings"].values())
            == 0
        ):
            console.print("No differences detected across objects, relationships, or findings.")
        console.print(
            f"Lattice diff done in {elapsed_seconds:.2f}s",
            style="bold green" if enable_color else None,
        )

    rendered = buffer.getvalue()
    if len(rendered.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ReportSizeError("diff output exceeds maximum bounded report size")
    return rendered
