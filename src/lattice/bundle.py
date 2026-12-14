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
import re
import stat
from pathlib import Path
from typing import Any, cast

from lattice import __version__
from lattice.casework import read_casework
from lattice.findings import (
    generate_acl_permission_findings,
    generate_computer_relationship_findings,
    generate_domain_trust_findings,
    generate_gpo_link_findings,
    generate_primary_group_findings,
    generate_privileged_findings,
    generate_unconstrained_delegation_findings,
)
from lattice.input import parse_file
from lattice.lifecycle import (
    ENTITY_ID_PATTERN,
    INVESTIGATION_STATUSES,
    _dataset_fingerprint,
    dataset_directory,
    get_dataset,
    get_snapshot,
    read_investigation,
    read_registry,
    read_run,
)
from lattice.reporting import (
    MAX_REPORT_BYTES,
    ReportSizeError,
    _check_report_size,
    _markdown_code,
    _markdown_text,
)
from lattice.rules import evaluate_unmodeled_observations, list_rules
from lattice.workspace import WorkspaceError, read_metadata

BUNDLE_SCHEMA_VERSION = "1.0"
INVESTIGATION_REPORT_SCHEMA_VERSION = "1.0"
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
        + generate_primary_group_findings(dataset)
        + generate_acl_permission_findings(dataset)
        + generate_computer_relationship_findings(dataset)
        + generate_unconstrained_delegation_findings(dataset)
        + generate_gpo_link_findings(dataset)
        + generate_domain_trust_findings(dataset)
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


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _reject_nonfinite(constant: str) -> Any:
    raise BundleError(f"bundle contains non-finite JSON constant: {constant}")


def _require_dict(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{label} must be a JSON object")
    return cast(dict[str, Any], value)


def _require_str(value: object, label: str, *, non_empty: bool = True) -> str:
    if not isinstance(value, str) or (non_empty and not value.strip()):
        raise BundleError(f"{label} must be a non-empty string")
    return value


def _require_entity_id(value: object, prefix: str, label: str) -> str:
    text = _require_str(value, label)
    if not ENTITY_ID_PATTERN.fullmatch(text) or not text.startswith(f"{prefix}-"):
        raise BundleError(f"{label} is not a valid {prefix}-* identifier")
    return text


def _require_hex64(value: object, label: str) -> str:
    text = _require_str(value, label)
    if not _HEX64.fullmatch(text):
        raise BundleError(f"{label} must be a 64-character lowercase SHA-256 hex digest")
    return text


def _require_int(value: object, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise BundleError(f"{label} must be an integer >= {minimum}")
    return value


def _require_str_list(value: object, label: str, *, non_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise BundleError(f"{label} must be a list of strings")
    if non_empty and not value:
        raise BundleError(f"{label} must not be empty")
    return cast(list[str], value)


def _load_bounded_bundle_json(bundle_path: Path) -> dict[str, Any]:
    try:
        info = bundle_path.lstat()
    except OSError as exc:
        raise BundleError(f"bundle path cannot be accessed: {bundle_path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise BundleError("bundle path must be a regular file, not a symbolic link or directory")
    if info.st_size <= 0:
        raise BundleError("bundle file is empty")
    if info.st_size > MAX_REPORT_BYTES:
        raise BundleError(f"bundle exceeds the {MAX_REPORT_BYTES}-byte limit")
    try:
        with bundle_path.open("rb") as stream:
            raw = stream.read(MAX_REPORT_BYTES + 1)
    except OSError as exc:
        raise BundleError(f"bundle file cannot be read: {exc}") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise BundleError(f"bundle exceeds the {MAX_REPORT_BYTES}-byte limit")
    try:
        text = raw.decode("utf-8")
        parsed = json.loads(text, parse_constant=_reject_nonfinite)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"bundle is not valid UTF-8 JSON: {exc}") from exc
    return _require_dict(parsed, "bundle root")


def _validate_bundle_investigation(value: object) -> dict[str, Any]:
    record = _require_dict(value, "investigation")
    _require_entity_id(record.get("investigation_id"), "INV", "investigation.investigation_id")
    _require_str(record.get("title"), "investigation.title")
    status = _require_str(record.get("status"), "investigation.status")
    if status not in INVESTIGATION_STATUSES:
        raise BundleError("investigation.status is invalid")
    _require_str(record.get("created_at"), "investigation.created_at")
    _require_str(record.get("updated_at"), "investigation.updated_at")
    created_by = record.get("created_by")
    if created_by is not None and not isinstance(created_by, str):
        raise BundleError("investigation.created_by must be a string or null")
    for key, prefix in (
        ("dataset_ids", "DS"),
        ("snapshot_ids", "SNP"),
        ("run_ids", "RUN"),
        ("comparison_run_ids", "RUN"),
    ):
        for item in _require_str_list(record.get(key), f"investigation.{key}"):
            _require_entity_id(item, prefix, f"investigation.{key} entry")
    return record


def _validate_bundle_evidence(
    value: object,
    investigation: dict[str, Any],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, str],
]:
    evidence = _require_dict(value, "evidence_references")
    _require_str(evidence.get("description"), "evidence_references.description")
    omissions = _require_str_list(evidence.get("omissions"), "evidence_references.omissions")

    raw_datasets = evidence.get("datasets")
    raw_snapshots = evidence.get("snapshots")
    raw_runs = evidence.get("runs")
    raw_comparisons = evidence.get("comparisons")
    for field_name, raw_list, maximum in (
        ("datasets", raw_datasets, MAX_BUNDLE_SNAPSHOTS),
        ("snapshots", raw_snapshots, MAX_BUNDLE_SNAPSHOTS),
        ("runs", raw_runs, MAX_BUNDLE_RUNS),
        ("comparisons", raw_comparisons, MAX_BUNDLE_RUNS),
    ):
        if not isinstance(raw_list, list):
            raise BundleError(f"evidence_references.{field_name} must be a list")
        if len(raw_list) > maximum:
            raise BundleError(
                f"evidence_references.{field_name} exceeds the {maximum}-entry bundle limit"
            )

    datasets: list[dict[str, Any]] = []
    dataset_ids: set[str] = set()
    for item in cast(list[object], raw_datasets):
        entry = _require_dict(item, "evidence_references.datasets[]")
        dataset_id = _require_entity_id(entry.get("dataset_id"), "DS", "dataset.dataset_id")
        if dataset_id in dataset_ids:
            raise BundleError(f"duplicate dataset reference {dataset_id}")
        dataset_ids.add(dataset_id)
        _require_str(entry.get("name"), "dataset.name")
        _require_str(entry.get("created_at"), "dataset.created_at")
        for snap_id in _require_str_list(entry.get("snapshot_ids"), "dataset.snapshot_ids"):
            _require_entity_id(snap_id, "SNP", "dataset.snapshot_ids[]")
        datasets.append(entry)

    snapshots: list[dict[str, Any]] = []
    snapshot_fingerprints: dict[str, str] = {}
    for item in cast(list[object], raw_snapshots):
        entry = _require_dict(item, "evidence_references.snapshots[]")
        snapshot_id = _require_entity_id(entry.get("snapshot_id"), "SNP", "snapshot.snapshot_id")
        if snapshot_id in snapshot_fingerprints:
            raise BundleError(f"duplicate snapshot reference {snapshot_id}")
        dataset_id = _require_entity_id(entry.get("dataset_id"), "DS", "snapshot.dataset_id")
        if not omissions and dataset_id not in dataset_ids:
            raise BundleError(f"snapshot {snapshot_id} references unknown dataset {dataset_id}")
        _require_str(entry.get("directory"), "snapshot.directory")
        _require_str(entry.get("created_at"), "snapshot.created_at")
        acquired_at = entry.get("acquired_at")
        if acquired_at is not None and not isinstance(acquired_at, str):
            raise BundleError("snapshot.acquired_at must be a string or null")
        _require_int(entry.get("object_count"), "snapshot.object_count")
        _require_int(entry.get("relationship_count"), "snapshot.relationship_count")
        fingerprint = _require_hex64(entry.get("input_fingerprint"), "snapshot.input_fingerprint")
        complete = entry.get("complete")
        if complete is not None and not isinstance(complete, bool):
            raise BundleError("snapshot.complete must be a boolean or null")
        _require_dict(entry.get("source"), "snapshot.source")
        _require_str_list(entry.get("limitations"), "snapshot.limitations")
        snapshot_fingerprints[snapshot_id] = fingerprint
        snapshots.append(entry)

    snapshot_omitted = any("snapshot references were omitted" in item for item in omissions)
    runs: list[dict[str, Any]] = []
    run_ids: set[str] = set()
    for item in cast(list[object], raw_runs):
        entry = _require_dict(item, "evidence_references.runs[]")
        run_id = _require_entity_id(entry.get("run_id"), "RUN", "run.run_id")
        if run_id in run_ids:
            raise BundleError(f"duplicate run reference {run_id}")
        run_ids.add(run_id)
        kind = _require_str(entry.get("kind"), "run.kind")
        if kind not in {"report", "investigation", "comparison"}:
            raise BundleError(f"run {run_id} has invalid kind {kind!r}")
        _require_str(entry.get("created_at"), "run.created_at")
        _require_str(entry.get("tool_version"), "run.tool_version")
        _require_str(entry.get("report_schema_version"), "run.report_schema_version")
        _require_str(entry.get("input_fingerprint_algorithm"), "run.input_fingerprint_algorithm")
        _require_hex64(entry.get("input_fingerprint"), "run.input_fingerprint")
        _require_dict(entry.get("rule_versions"), "run.rule_versions")
        _require_dict(entry.get("analysis_configuration"), "run.analysis_configuration")
        _require_dict(entry.get("result_summary"), "run.result_summary")
        _require_dict(entry.get("reproducibility"), "run.reproducibility")

        single_ref = entry.get("dataset")
        if single_ref is not None:
            ref_dict = _require_dict(single_ref, "run.dataset")
            ref_ds = _require_entity_id(ref_dict.get("dataset_id"), "DS", "run.dataset.dataset_id")
            ref_snp = _require_entity_id(
                ref_dict.get("snapshot_id"), "SNP", "run.dataset.snapshot_id"
            )
            if not omissions and ref_ds not in dataset_ids:
                raise BundleError(f"run {run_id} references unknown dataset {ref_ds}")
            if not snapshot_omitted and ref_snp not in snapshot_fingerprints:
                raise BundleError(f"run {run_id} references unknown snapshot {ref_snp}")

        raw_related = entry.get("datasets", [])
        if not isinstance(raw_related, list):
            raise BundleError("run.datasets must be a list")
        if kind == "comparison" and len(raw_related) != 2:
            raise BundleError(f"comparison run {run_id} must reference exactly two snapshots")
        for related in raw_related:
            rel_dict = _require_dict(related, "run.datasets[]")
            rel_ds = _require_entity_id(
                rel_dict.get("dataset_id"), "DS", "run.datasets[].dataset_id"
            )
            rel_snp = _require_entity_id(
                rel_dict.get("snapshot_id"), "SNP", "run.datasets[].snapshot_id"
            )
            if not omissions and rel_ds not in dataset_ids:
                raise BundleError(f"run {run_id} references unknown dataset {rel_ds}")
            if not snapshot_omitted and rel_snp not in snapshot_fingerprints:
                raise BundleError(f"run {run_id} references unknown snapshot {rel_snp}")
        runs.append(entry)

    comparisons: list[dict[str, Any]] = []
    comparison_run_ids: set[str] = set()
    for item in cast(list[object], raw_comparisons):
        entry = _require_dict(item, "evidence_references.comparisons[]")
        run_id = _require_entity_id(entry.get("run_id"), "RUN", "comparison.run_id")
        if run_id in comparison_run_ids:
            raise BundleError(f"duplicate comparison run reference {run_id}")
        comparison_run_ids.add(run_id)
        before_snp = _require_entity_id(
            entry.get("before_snapshot_id"), "SNP", "comparison.before_snapshot_id"
        )
        after_snp = _require_entity_id(
            entry.get("after_snapshot_id"), "SNP", "comparison.after_snapshot_id"
        )
        before_fp = _require_hex64(entry.get("before_fingerprint"), "comparison.before_fingerprint")
        after_fp = _require_hex64(entry.get("after_fingerprint"), "comparison.after_fingerprint")
        _require_str(entry.get("comparison_schema_version"), "comparison.comparison_schema_version")
        _require_str(entry.get("created_at"), "comparison.created_at")
        _require_dict(entry.get("analysis_configuration"), "comparison.analysis_configuration")
        if not snapshot_omitted:
            for side, snp_id, fp in (
                ("before", before_snp, before_fp),
                ("after", after_snp, after_fp),
            ):
                if snp_id not in snapshot_fingerprints:
                    raise BundleError(
                        f"comparison {run_id} references unknown {side} snapshot {snp_id}"
                    )
                if snapshot_fingerprints[snp_id] != fp:
                    raise BundleError(
                        f"comparison {run_id} {side} fingerprint does not match snapshot {snp_id}"
                    )
        comparisons.append(entry)

    inv_datasets = set(cast(list[str], investigation["dataset_ids"]))
    inv_snapshots = set(cast(list[str], investigation["snapshot_ids"]))
    inv_runs = set(cast(list[str], investigation["run_ids"]))
    inv_comparisons = set(cast(list[str], investigation["comparison_run_ids"]))
    if not omissions:
        if dataset_ids != inv_datasets:
            raise BundleError(
                "investigation.dataset_ids does not match evidence_references.datasets"
            )
        if set(snapshot_fingerprints) != inv_snapshots:
            raise BundleError(
                "investigation.snapshot_ids does not match evidence_references.snapshots"
            )
        if run_ids != inv_runs:
            raise BundleError("investigation.run_ids does not match evidence_references.runs")
        if comparison_run_ids != inv_comparisons:
            raise BundleError(
                "investigation.comparison_run_ids does not match evidence_references.comparisons"
            )
    else:
        if not (
            dataset_ids <= inv_datasets
            and set(snapshot_fingerprints) <= inv_snapshots
            and run_ids <= inv_runs
            and comparison_run_ids <= inv_comparisons
        ):
            raise BundleError("evidence_references contains IDs absent from investigation summary")

    return datasets, snapshots, runs, comparisons, snapshot_fingerprints


def _validate_bundle_derived(
    value: object,
    snapshot_ids: set[str],
) -> tuple[list[dict[str, Any]], set[str], bool]:
    derived = _require_dict(value, "derived_findings")
    _require_str(derived.get("description"), "derived_findings.description")
    if "tool_version" in derived:
        _require_str(derived.get("tool_version"), "derived_findings.tool_version")
    if "rule_versions" in derived:
        rules = _require_dict(derived.get("rule_versions"), "derived_findings.rule_versions")
        for key, version in rules.items():
            _require_str(key, "derived_findings.rule_versions key")
            _require_str(version, "derived_findings.rule_versions value")

    truncated = derived.get("truncated")
    if not isinstance(truncated, bool):
        raise BundleError("derived_findings.truncated must be a boolean")
    omissions = _require_str_list(derived.get("omissions"), "derived_findings.omissions")
    if truncated and not omissions:
        raise BundleError("truncated derived_findings must list explicit omissions")

    raw_snapshots = derived.get("snapshots")
    if not isinstance(raw_snapshots, list):
        raise BundleError("derived_findings.snapshots must be a list")
    expected_counts: dict[str, int] = {}
    for item in raw_snapshots:
        entry = _require_dict(item, "derived_findings.snapshots[]")
        snp_id = _require_entity_id(
            entry.get("snapshot_id"), "SNP", "derived_findings.snapshots[].snapshot_id"
        )
        if snp_id in expected_counts:
            raise BundleError(f"duplicate derived_findings snapshot summary for {snp_id}")
        if snp_id not in snapshot_ids:
            raise BundleError(f"derived_findings references unknown snapshot {snp_id}")
        total = _require_int(
            entry.get("finding_count"), "derived_findings.snapshots[].finding_count"
        )
        included = _require_int(
            entry.get("included_finding_count"),
            "derived_findings.snapshots[].included_finding_count",
        )
        if included > total:
            raise BundleError(f"snapshot {snp_id} included_finding_count exceeds finding_count")
        unmodeled = entry.get("unmodeled_observations")
        if not isinstance(unmodeled, list) or any(not isinstance(obs, dict) for obs in unmodeled):
            raise BundleError(
                "derived_findings.snapshots[].unmodeled_observations must be a list of objects"
            )
        expected_counts[snp_id] = included

    if set(expected_counts) != snapshot_ids:
        raise BundleError("derived_findings.snapshots does not match evidence_references.snapshots")

    raw_findings = derived.get("findings")
    if not isinstance(raw_findings, list):
        raise BundleError("derived_findings.findings must be a list")
    if len(raw_findings) > MAX_BUNDLE_FINDINGS:
        raise BundleError(
            f"derived_findings.findings exceeds the {MAX_BUNDLE_FINDINGS}-finding bundle limit"
        )
    finding_count = _require_int(derived.get("finding_count"), "derived_findings.finding_count")
    if finding_count != len(raw_findings):
        raise BundleError("derived_findings.finding_count does not match findings length")

    actual_counts = {snp_id: 0 for snp_id in snapshot_ids}
    finding_ids: set[str] = set()
    findings: list[dict[str, Any]] = []
    for item in raw_findings:
        entry = _require_dict(item, "derived_findings.findings[]")
        finding_id = _require_str(entry.get("finding_id"), "derived_findings.findings[].finding_id")
        snp_id = _require_entity_id(
            entry.get("derived_from_snapshot_id"),
            "SNP",
            "derived_findings.findings[].derived_from_snapshot_id",
        )
        if snp_id not in snapshot_ids:
            raise BundleError(f"finding {finding_id} references unknown snapshot {snp_id}")
        actual_counts[snp_id] += 1
        finding_ids.add(finding_id)
        findings.append(entry)

    if actual_counts != expected_counts:
        raise BundleError(
            "derived_findings per-snapshot counts do not match snapshot summary counts"
        )
    return findings, finding_ids, truncated


def _validate_bundle_annotations(value: object, finding_ids: set[str]) -> dict[str, dict[str, Any]]:
    section = _require_dict(value, "analyst_annotations")
    _require_str(section.get("description"), "analyst_annotations.description")
    _require_str_list(section.get("omissions"), "analyst_annotations.omissions")
    raw_annotations = _require_dict(section.get("annotations"), "analyst_annotations.annotations")
    if len(raw_annotations) > MAX_BUNDLE_ANNOTATIONS:
        raise BundleError(
            f"analyst_annotations exceeds the {MAX_BUNDLE_ANNOTATIONS}-annotation bundle limit"
        )
    count = _require_int(section.get("count"), "analyst_annotations.count")
    if count != len(raw_annotations):
        raise BundleError("analyst_annotations.count does not match annotations length")
    if "investigation_notes" in section:
        notes = section.get("investigation_notes")
        if not isinstance(notes, list) or any(not isinstance(item, dict) for item in notes):
            raise BundleError("analyst_annotations.investigation_notes must be a list of objects")

    validated: dict[str, dict[str, Any]] = {}
    for finding_id, annotation in raw_annotations.items():
        if not isinstance(finding_id, str) or finding_id not in finding_ids:
            raise BundleError(
                f"annotation references finding {finding_id!r} not present in derived_findings"
            )
        validated[finding_id] = _require_dict(annotation, f"analyst_annotations[{finding_id!r}]")
    return validated


def _verify_workspace_fingerprints(
    workspace_root: Path,
    snapshots: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
) -> None:
    registry = read_registry(workspace_root, create_missing=False)
    registered_snapshots = _require_dict(registry.get("snapshots"), "registry.snapshots")
    for snapshot in snapshots:
        snapshot_id = cast(str, snapshot["snapshot_id"])
        stored = registered_snapshots.get(snapshot_id)
        if not isinstance(stored, dict):
            raise BundleError(
                f"snapshot {snapshot_id} is not registered in workspace registry.json"
            )
        if stored.get("input_fingerprint") != snapshot["input_fingerprint"]:
            raise BundleError(
                f"snapshot {snapshot_id} SHA-256 fingerprint does not match workspace registry.json"
            )
        if stored.get("dataset_id") != snapshot["dataset_id"]:
            raise BundleError(
                f"snapshot {snapshot_id} dataset_id does not match workspace registry.json"
            )
        if stored.get("directory") != snapshot["directory"]:
            raise BundleError(
                f"snapshot {snapshot_id} directory does not match workspace registry.json"
            )
    for comparison in comparisons:
        run_id = cast(str, comparison["run_id"])
        for side in ("before", "after"):
            snapshot_id = cast(str, comparison[f"{side}_snapshot_id"])
            stored = registered_snapshots.get(snapshot_id)
            if not isinstance(stored, dict):
                raise BundleError(
                    f"comparison {run_id} snapshot {snapshot_id} is not in workspace registry.json"
                )
            if stored.get("input_fingerprint") != comparison[f"{side}_fingerprint"]:
                raise BundleError(
                    f"comparison {run_id} {side} fingerprint does not match workspace registry.json"
                )


def verify_investigation_bundle(
    path: Path | str,
    *,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only, bounded validation of an exported investigation bundle."""
    bundle_path = Path(path)
    bundle = _load_bounded_bundle_json(bundle_path)
    required_sections = {
        "bundle_schema_version",
        "investigation",
        "evidence_references",
        "derived_findings",
        "analyst_annotations",
        "limitations",
    }
    missing = sorted(required_sections - set(bundle))
    if missing:
        raise BundleError(f"bundle is missing required section(s): {', '.join(missing)}")
    version = _require_str(bundle.get("bundle_schema_version"), "bundle_schema_version")
    if version != BUNDLE_SCHEMA_VERSION:
        raise BundleError(f"unsupported bundle_schema_version: {version!r}")

    investigation = _validate_bundle_investigation(bundle["investigation"])
    datasets, snapshots, runs, comparisons, snapshot_fingerprints = _validate_bundle_evidence(
        bundle["evidence_references"],
        investigation,
    )
    findings, finding_ids, truncated = _validate_bundle_derived(
        bundle["derived_findings"],
        set(snapshot_fingerprints),
    )
    annotations = _validate_bundle_annotations(bundle["analyst_annotations"], finding_ids)
    _require_str_list(bundle["limitations"], "limitations", non_empty=True)

    if workspace_root is not None:
        _verify_workspace_fingerprints(workspace_root, snapshots, comparisons)

    return {
        "valid": True,
        "bundle_schema_version": version,
        "investigation_id": investigation["investigation_id"],
        "dataset_count": len(datasets),
        "snapshot_count": len(snapshots),
        "run_count": len(runs),
        "comparison_count": len(comparisons),
        "finding_count": len(findings),
        "annotation_count": len(annotations),
        "truncated": truncated,
        "workspace_verified": workspace_root is not None,
        "path": str(bundle_path),
    }


def build_investigation_summary_report(
    root: Path,
    investigation_id: str,
    *,
    max_findings: int = MAX_BUNDLE_FINDINGS,
) -> dict[str, Any]:
    """Synthesize a deterministic, read-only investigation report without mutating evidence."""
    bundle = build_investigation_bundle(root, investigation_id, max_findings=max_findings)
    evidence = cast(dict[str, Any], bundle["evidence_references"])
    derived = cast(dict[str, Any], bundle["derived_findings"])
    annotations_block = cast(dict[str, Any], bundle["analyst_annotations"])
    datasets = cast(list[dict[str, Any]], evidence["datasets"])
    snapshots = cast(list[dict[str, Any]], evidence["snapshots"])
    runs = cast(list[dict[str, Any]], evidence["runs"])
    comparisons = cast(list[dict[str, Any]], evidence["comparisons"])
    snap_summaries = cast(list[dict[str, Any]], derived["snapshots"])
    findings = cast(list[dict[str, Any]], derived["findings"])
    annotations = cast(dict[str, dict[str, Any]], annotations_block["annotations"])

    annotation_status_counts = {
        status: sum(1 for entry in annotations.values() if entry.get("status") == status)
        for status in ("open", "accepted-risk", "false-positive")
    }
    by_category = {
        category: sum(1 for finding in findings if finding.get("category") == category)
        for category in sorted({str(finding.get("category", "unknown")) for finding in findings})
    }
    unmodeled_count = sum(
        len(cast(list[object], entry.get("unmodeled_observations", []))) for entry in snap_summaries
    )
    return {
        "investigation_report_schema_version": INVESTIGATION_REPORT_SCHEMA_VERSION,
        "tool_name": "Lattice",
        "tool_version": __version__,
        "investigation": bundle["investigation"],
        "summary": {
            "dataset_count": len(datasets),
            "snapshot_count": len(snapshots),
            "run_count": len(runs),
            "comparison_count": len(comparisons),
            "finding_count": len(findings),
            "unmodeled_observation_count": unmodeled_count,
            "annotated_finding_count": len(annotations),
            "annotation_status_counts": annotation_status_counts,
            "by_category": by_category,
            "truncated": bool(derived["truncated"]),
        },
        "evidence_references": evidence,
        "derived_findings": derived,
        "analyst_annotations": annotations_block,
        "limitations": list(
            dict.fromkeys(
                [
                    *cast(list[str], bundle["limitations"]),
                    "Investigation summary counts reflect persisted workspace evidence and derived "
                    "findings within configured bounds; no live directory state or exploitability "
                    "is verified.",
                ]
            )
        ),
    }


def serialize_investigation_summary_json(report: dict[str, Any]) -> str:
    """Serialize an investigation summary report deterministically within MAX_REPORT_BYTES."""
    content = (
        json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    )
    _check_report_size(content)
    return content


def _render_findings_markdown_section(
    findings: list[dict[str, Any]],
    snap_summaries: list[dict[str, Any]],
    omissions: list[str],
    annotations: dict[str, dict[str, Any]],
) -> list[str]:
    lines = ["", "## Derived Findings"]
    for omission in omissions:
        lines.append(f"- Omission notice: {_markdown_text(omission)}")
    for snap in snap_summaries:
        lines.append(
            f"- Snapshot {_markdown_code(str(snap['snapshot_id']))}: "
            f"{snap['included_finding_count']}/{snap['finding_count']} finding(s) included; "
            f"{len(cast(list[object], snap.get('unmodeled_observations', [])))} unmodeled "
            "observation(s)"
        )
    if not findings:
        lines.extend(
            [
                "",
                "No derived findings were generated for linked snapshots. "
                "Absence of findings does not prove the environment is secure.",
            ]
        )
    for finding in findings:
        fid = str(finding["finding_id"])
        snap_origin = str(finding.get("derived_from_snapshot_id", "unknown"))
        ann = annotations.get(fid)
        ann_status = str(ann.get("status", "open")) if isinstance(ann, dict) else "open"
        lines.extend(
            [
                "",
                f"### {_markdown_text(str(finding['title']))}",
                "",
                f"- Finding ID: {_markdown_code(fid)}",
                f"- Derived from snapshot: {_markdown_code(snap_origin)}",
                f"- Rule: `{finding['rule_id']}` v{finding['rule_version']}",
                f"- Category: `{finding['category']}`",
                f"- Source -> Target: {_markdown_code(str(finding['source_id']))} -> "
                f"{_markdown_code(str(finding['target_id']))}",
                f"- Severity / Confidence: `{finding['severity']}` / `{finding['confidence']}`",
                f"- Analyst status (separate annotation): `{ann_status}`",
                "",
                _markdown_text(str(finding["explanation"])),
            ]
        )
        for path in cast(list[dict[str, Any]], finding.get("supporting_paths", [])):
            lines.append(
                "- Path: "
                + " -> ".join(
                    _markdown_code(str(obj_id)) for obj_id in cast(list[str], path["object_ids"])
                )
            )
            for edge in cast(list[dict[str, Any]], path.get("relationships", [])):
                lines.append(
                    f"  - {_markdown_code(str(edge['relationship_id']))}: "
                    f"{_markdown_code(str(edge['source_id']))} -{edge['relationship_type']}-> "
                    f"{_markdown_code(str(edge['target_id']))}"
                )
    return lines


def render_investigation_summary_markdown(report: dict[str, Any]) -> str:
    """Render a deterministic, terminal- and Markdown-escaped investigation summary report."""
    investigation = cast(dict[str, Any], report["investigation"])
    summary = cast(dict[str, Any], report["summary"])
    evidence = cast(dict[str, Any], report["evidence_references"])
    derived = cast(dict[str, Any], report["derived_findings"])
    annotations_block = cast(dict[str, Any], report["analyst_annotations"])

    datasets = cast(list[dict[str, Any]], evidence["datasets"])
    snapshots = cast(list[dict[str, Any]], evidence["snapshots"])
    runs = cast(list[dict[str, Any]], evidence["runs"])
    comparisons = cast(list[dict[str, Any]], evidence["comparisons"])
    findings = cast(list[dict[str, Any]], derived["findings"])
    snap_summaries = cast(list[dict[str, Any]], derived["snapshots"])
    annotations = cast(dict[str, dict[str, Any]], annotations_block["annotations"])
    inv_notes = cast(list[dict[str, Any]], annotations_block["investigation_notes"])

    lines: list[str] = [
        "# Lattice Investigation Summary Report",
        "",
        f"- Report schema: {report['investigation_report_schema_version']}",
        f"- Tool: {report['tool_name']} {report['tool_version']}",
        f"- Investigation: {_markdown_code(str(investigation['investigation_id']))} "
        f"({_markdown_text(str(investigation['title']))})",
        f"- Status: `{investigation['status']}`",
        f"- Created: `{investigation['created_at']}`"
        + (
            f" by {_markdown_text(str(investigation['created_by']))}"
            if investigation.get("created_by")
            else ""
        ),
        f"- Last updated: `{investigation['updated_at']}`",
        "",
        "> Evidence records, derived findings, and analyst annotations remain strictly separate. "
        "No graph or rule result confirms live directory permissions or exploitability.",
        "",
        "## Summary",
        "",
        f"- Linked datasets: {summary['dataset_count']}",
        f"- Linked snapshots: {summary['snapshot_count']}",
        f"- Recorded runs: {summary['run_count']}",
        f"- Snapshot comparisons: {summary['comparison_count']}",
        f"- Derived findings included: {summary['finding_count']}"
        + (" (truncated)" if summary["truncated"] else ""),
        f"- Unmodeled observations: {summary['unmodeled_observation_count']}",
        f"- Annotated findings: {summary['annotated_finding_count']}",
        "",
        "## Datasets and Snapshots",
    ]
    if not datasets and not snapshots:
        lines.extend(["", "No datasets or snapshots are attached to this investigation."])
    for dataset in datasets:
        lines.append(
            f"- Dataset {_markdown_code(str(dataset['dataset_id']))}: "
            f"{_markdown_text(str(dataset['name']))} "
            f"(snapshots: {len(cast(list[object], dataset.get('snapshot_ids', [])))})"
        )
    for snap in snapshots:
        lines.append(
            f"- Snapshot {_markdown_code(str(snap['snapshot_id']))} "
            f"(dataset {_markdown_code(str(snap['dataset_id']))}, "
            f"dir {_markdown_code(str(snap['directory']))}): "
            f"objects={snap['object_count']}, relationships={snap['relationship_count']}, "
            f"complete={snap['complete']}, sha256=`{snap['input_fingerprint']}`"
        )

    lines.extend(["", "## Recorded Analysis Runs"])
    if not runs:
        lines.extend(["", "No analysis runs are linked to this investigation."])
    for run in runs:
        repro = cast(dict[str, Any], run.get("reproducibility", {}))
        lines.append(
            f"- Run {_markdown_code(str(run['run_id']))}: kind=`{run['kind']}`, "
            f"created=`{run['created_at']}`, reproducibility=`{repro.get('status', 'unknown')}`, "
            f"sha256=`{run['input_fingerprint']}`"
        )

    lines.extend(["", "## Snapshot Comparisons"])
    if not comparisons:
        lines.extend(["", "No snapshot-to-snapshot comparisons are linked to this investigation."])
    for comp in comparisons:
        lines.append(
            f"- Comparison run {_markdown_code(str(comp['run_id']))}: "
            f"{_markdown_code(str(comp['before_snapshot_id']))} -> "
            f"{_markdown_code(str(comp['after_snapshot_id']))} "
            f"(schema `{comp['comparison_schema_version']}`, created `{comp['created_at']}`)"
        )

    lines.extend(
        _render_findings_markdown_section(
            findings,
            snap_summaries,
            cast(list[str], derived.get("omissions", [])),
            annotations,
        )
    )

    lines.extend(["", "## Analyst Annotations and Notes"])
    if not annotations and not inv_notes:
        lines.extend(["", "No analyst annotations or investigation notes are recorded."])
    for finding_id in sorted(annotations):
        entry = annotations[finding_id]
        justification = entry.get("justification")
        detail = f"- {_markdown_code(finding_id)}: status=`{entry.get('status', 'open')}`"
        if isinstance(justification, str) and justification:
            detail += f", justification={_markdown_text(justification)}"
        lines.append(detail)
        for note_item in cast(list[object], entry.get("notes", [])):
            lines.append(f"  - Note: {_markdown_text(str(note_item))}")
    for note in inv_notes:
        author = f" ({_markdown_text(str(note['by']))})" if note.get("by") else ""
        lines.append(
            f"- Note `{note.get('at', 'unknown')}`{author}: "
            f"{_markdown_text(str(note.get('text', '')))}"
        )

    lines.extend(["", "## Limitations"])
    for limitation in cast(list[str], report["limitations"]):
        lines.append(f"- {_markdown_text(limitation)}")

    content = "\n".join(lines) + "\n"
    _check_report_size(content)
    return content
