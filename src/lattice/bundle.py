"""Bounded, deterministic investigation export bundles.

A bundle keeps three concerns visibly separate:

* immutable workspace evidence *references* (datasets, snapshots, runs, and
  recorded comparisons);
* findings *derived* by re-evaluating the referenced snapshot datasets; and
* analyst-supplied *annotations*, which are mutable casework and never evidence.

The bundle does not copy snapshot contents, does not add live-state checks, and
does not invent confidence, severity, or exploitability.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any, cast

from lattice import __version__
from lattice.casework import read_casework
from lattice.findings import (
    generate_acl_permission_findings,
    generate_computer_relationship_findings,
    generate_privileged_findings,
    generate_unconstrained_delegation_findings,
)
from lattice.input import parse_file
from lattice.lifecycle import (
    _dataset_fingerprint,
    dataset_directory,
    get_dataset,
    get_snapshot,
    read_investigation,
    read_run,
)
from lattice.reporting import MAX_REPORT_BYTES, ReportSizeError
from lattice.rules import evaluate_unmodeled_observations, list_rules
from lattice.workspace import WorkspaceError, read_metadata

BUNDLE_SCHEMA_VERSION = "1.0"
MAX_BUNDLE_SNAPSHOTS = 100
MAX_BUNDLE_RUNS = 500
MAX_BUNDLE_FINDINGS = 5_000
MAX_BUNDLE_ANNOTATIONS = 5_000


class BundleError(ValueError):
    """Raised when a referenced record cannot be safely included in a bundle."""


def _investigation_summary(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "investigation_id": record["investigation_id"],
        "title": record["title"],
        "status": record["status"],
        "created_at": record["created_at"],
        "updated_at": record["updated_at"],
        "created_by": record.get("created_by"),
        "dataset_ids": sorted(
            str(item["dataset_id"]) for item in record["datasets"] if isinstance(item, dict)
        ),
        "snapshot_ids": sorted(
            str(item["snapshot_id"]) for item in record["snapshots"] if isinstance(item, dict)
        ),
        "run_ids": sorted(str(item) for item in record["run_ids"]),
        "comparison_run_ids": sorted(
            str(item["run_id"])
            for item in record.get("comparisons", [])
            if isinstance(item, dict) and isinstance(item.get("run_id"), str)
        ),
    }


def _run_reference(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": record["run_id"],
        "kind": record["kind"],
        "created_at": record["created_at"],
        "tool_version": record["tool_version"],
        "report_schema_version": record["report_schema_version"],
        "input_fingerprint_algorithm": record["input_fingerprint_algorithm"],
        "input_fingerprint": record["input_fingerprint"],
        "dataset": record.get("dataset"),
        "datasets": record.get("datasets", []),
        "rule_versions": record["rule_versions"],
        "analysis_configuration": record["analysis_configuration"],
        "result_summary": record["result_summary"],
        "reproducibility": record["reproducibility"],
    }


def _snapshot_dataset_path(root: Path, directory: str) -> Path:
    metadata = read_metadata(root)
    if directory not in metadata["datasets"]:
        raise BundleError(f"snapshot {directory!r} is not registered in the workspace")
    folder = dataset_directory(root, directory)
    candidate = folder / "dataset.json"
    if (
        folder.is_symlink()
        or not folder.is_dir()
        or candidate.is_symlink()
        or not candidate.is_file()
    ):
        raise BundleError(f"snapshot {directory!r} dataset file is missing or unsafe")
    if stat.S_IMODE(candidate.stat().st_mode) & 0o077:
        raise BundleError(f"snapshot {directory!r} dataset permissions are broader than 0600")
    return candidate


def _snapshot_findings(
    root: Path,
    directory: str,
    *,
    expected_fingerprint: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        path = _snapshot_dataset_path(root, directory)
    except WorkspaceError as exc:
        raise BundleError(str(exc)) from exc
    parsed = parse_file(str(path))
    if not parsed.valid or parsed.data is None:
        raise BundleError(f"snapshot {directory!r} failed validation and cannot be exported")
    dataset = parsed.data
    if _dataset_fingerprint(dataset) != expected_fingerprint:
        raise BundleError(
            f"snapshot {directory!r} fingerprint does not match registered snapshot; "
            "run lattice doctor"
        )
    findings = (
        generate_privileged_findings(dataset)
        + generate_acl_permission_findings(dataset)
        + generate_computer_relationship_findings(dataset)
        + generate_unconstrained_delegation_findings(dataset)
    )
    serialized = [item.model_dump(mode="json") for item in findings]
    serialized.sort(key=lambda item: str(item["finding_id"]))
    unmodeled = [
        {
            "relationship_id": item.relationship_id,
            "relationship_type": item.relationship_type,
            "source_id": item.source_id,
            "target_id": item.target_id,
            "reason": item.reason,
        }
        for item in evaluate_unmodeled_observations(dataset)
    ]
    return serialized, unmodeled


def build_investigation_bundle(
    root: Path,
    investigation_id: str,
    *,
    max_findings: int = MAX_BUNDLE_FINDINGS,
) -> dict[str, Any]:
    """Build one investigation bundle from persisted, already-validated records."""
    if isinstance(max_findings, bool) or not 1 <= max_findings <= MAX_BUNDLE_FINDINGS:
        raise BundleError(f"max_findings must be from 1 through {MAX_BUNDLE_FINDINGS}")
    investigation = read_investigation(root, investigation_id)
    annotations = read_casework(root)["annotations"]
    evidence_omissions: list[str] = []

    datasets: list[dict[str, Any]] = []
    dataset_ids = sorted(
        {
            str(item["dataset_id"])
            for item in investigation["datasets"]
            if isinstance(item, dict) and isinstance(item.get("dataset_id"), str)
        }
    )
    for dataset_id in dataset_ids:
        record = get_dataset(root, dataset_id)
        datasets.append(
            {
                "dataset_id": record["dataset_id"],
                "name": record["name"],
                "created_at": record["created_at"],
                "snapshot_ids": sorted(str(item["snapshot_id"]) for item in record["snapshots"]),
            }
        )
    if len(datasets) > MAX_BUNDLE_SNAPSHOTS:
        evidence_omissions.append(
            f"{len(datasets) - MAX_BUNDLE_SNAPSHOTS} dataset references were omitted at the "
            f"{MAX_BUNDLE_SNAPSHOTS}-dataset bundle limit."
        )
        datasets = datasets[:MAX_BUNDLE_SNAPSHOTS]

    snapshot_references: list[dict[str, Any]] = []
    snapshot_ids = sorted(
        {
            str(item["snapshot_id"])
            for item in investigation["snapshots"]
            if isinstance(item, dict) and isinstance(item.get("snapshot_id"), str)
        }
    )
    for snapshot_id in snapshot_ids[:MAX_BUNDLE_SNAPSHOTS]:
        record = get_snapshot(root, snapshot_id)
        source = record.get("source")
        snapshot_references.append(
            {
                "snapshot_id": record["snapshot_id"],
                "dataset_id": record["dataset_id"],
                "directory": record["directory"],
                "created_at": record["created_at"],
                "acquired_at": record["acquired_at"],
                "object_count": record["object_count"],
                "relationship_count": record["relationship_count"],
                "input_fingerprint": record["input_fingerprint"],
                "complete": record["complete"],
                "source": source if isinstance(source, dict) else {},
                "limitations": list(record["limitations"]),
            }
        )
    if len(snapshot_ids) > MAX_BUNDLE_SNAPSHOTS:
        evidence_omissions.append(
            f"{len(snapshot_ids) - MAX_BUNDLE_SNAPSHOTS} snapshot references were omitted at the "
            f"{MAX_BUNDLE_SNAPSHOTS}-snapshot bundle limit."
        )

    run_references: list[dict[str, Any]] = []
    run_ids = sorted({str(item) for item in investigation["run_ids"]})
    for run_id in run_ids[:MAX_BUNDLE_RUNS]:
        run_references.append(_run_reference(read_run(root, run_id)))
    if len(run_ids) > MAX_BUNDLE_RUNS:
        evidence_omissions.append(
            f"{len(run_ids) - MAX_BUNDLE_RUNS} analysis-run references were omitted at the "
            f"{MAX_BUNDLE_RUNS}-run bundle limit."
        )

    comparisons = [
        dict(item)
        for item in sorted(
            (item for item in investigation.get("comparisons", []) if isinstance(item, dict)),
            key=lambda item: (str(item.get("created_at")), str(item.get("run_id"))),
        )
    ]
    if len(comparisons) > MAX_BUNDLE_RUNS:
        evidence_omissions.append(
            f"{len(comparisons) - MAX_BUNDLE_RUNS} comparison references were omitted at the "
            f"{MAX_BUNDLE_RUNS}-comparison bundle limit."
        )
        comparisons = comparisons[:MAX_BUNDLE_RUNS]

    derived: list[dict[str, Any]] = []
    snapshot_findings: list[dict[str, Any]] = []
    derived_omissions: list[str] = []
    truncated = False
    for snapshot in snapshot_references:
        findings, unmodeled = _snapshot_findings(
            root,
            snapshot["directory"],
            expected_fingerprint=snapshot["input_fingerprint"],
        )
        remaining = max_findings - len(derived)
        if remaining <= 0:
            truncated = True
            derived_omissions.append(
                f"Findings for snapshot {snapshot['snapshot_id']} were omitted at the "
                f"{max_findings}-finding bundle limit."
            )
            snapshot_findings.append(
                {
                    "snapshot_id": snapshot["snapshot_id"],
                    "finding_count": len(findings),
                    "included_finding_count": 0,
                    "unmodeled_observations": unmodeled,
                }
            )
            continue
        included = findings[:remaining]
        if len(included) < len(findings):
            truncated = True
            derived_omissions.append(
                f"{len(findings) - len(included)} findings for snapshot "
                f"{snapshot['snapshot_id']} were omitted at the {max_findings}-finding "
                "bundle limit."
            )
        for item in included:
            item = dict(item)
            item["derived_from_snapshot_id"] = snapshot["snapshot_id"]
            derived.append(item)
        snapshot_findings.append(
            {
                "snapshot_id": snapshot["snapshot_id"],
                "finding_count": len(findings),
                "included_finding_count": len(included),
                "unmodeled_observations": unmodeled,
            }
        )

    derived.sort(key=lambda item: (str(item["derived_from_snapshot_id"]), str(item["finding_id"])))
    finding_ids = {str(item["finding_id"]) for item in derived}
    annotation_subset = {
        finding_id: cast(dict[str, Any], annotations[finding_id])
        for finding_id in sorted(annotations)
        if finding_id in finding_ids and isinstance(annotations.get(finding_id), dict)
    }
    annotation_omissions: list[str] = []
    if len(annotation_subset) > MAX_BUNDLE_ANNOTATIONS:
        annotation_omissions.append(
            f"{len(annotation_subset) - MAX_BUNDLE_ANNOTATIONS} annotations were omitted at the "
            f"{MAX_BUNDLE_ANNOTATIONS}-annotation bundle limit."
        )
        annotation_subset = dict(list(annotation_subset.items())[:MAX_BUNDLE_ANNOTATIONS])

    return {
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "investigation": _investigation_summary(investigation),
        "evidence_references": {
            "description": (
                "Immutable workspace records referenced by this investigation. These are "
                "references, not copied evidence."
            ),
            "datasets": datasets,
            "snapshots": snapshot_references,
            "runs": run_references,
            "comparisons": comparisons,
            "omissions": evidence_omissions,
        },
        "derived_findings": {
            "description": (
                "Findings produced by re-validating and evaluating the referenced snapshot "
                "datasets with the current rule catalogue. Distinct from immutable evidence."
            ),
            "tool_version": __version__,
            "rule_versions": dict(sorted((rule.rule_id, rule.version) for rule in list_rules())),
            "snapshots": snapshot_findings,
            "findings": derived,
            "finding_count": len(derived),
            "truncated": truncated,
            "omissions": derived_omissions,
        },
        "analyst_annotations": {
            "description": (
                "Analyst-supplied mutable annotations for included finding IDs and investigation "
                "notes. They never alter evidence or derived findings."
            ),
            "annotations": annotation_subset,
            "investigation_notes": list(investigation["notes"]),
            "count": len(annotation_subset),
            "omissions": annotation_omissions,
        },
        "limitations": [
            "Evidence references point to local immutable records; the bundle does not embed "
            "raw snapshot file contents.",
            "Derived findings are review leads from re-validated registered datasets, not verified "
            "access, privilege, or exploitability.",
            "Analyst annotations are mutable interpretation and are kept separate from evidence.",
            "Only the first bounded set of references and findings is included; omissions are "
            "reported explicitly.",
        ],
    }


def serialize_bundle(bundle: dict[str, Any]) -> str:
    """Serialize a bundle deterministically under the existing report-size cap."""
    content = (
        json.dumps(
            bundle,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    )
    if len(content.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ReportSizeError(f"investigation bundle exceeds the {MAX_REPORT_BYTES}-byte limit")
    return content
