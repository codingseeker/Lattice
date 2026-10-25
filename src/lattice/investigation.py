"""Deterministic investigation grouping and bounded hypothetical review actions."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from typing import Any

from lattice.analysis import AnalysisResult, analyze_paths
from lattice.findings import AnalysisReport, Finding, build_report
from lattice.graph import build_graph
from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.reporting import MAX_REPORT_BYTES, ReportSizeError

MAX_REMEDIATION_HYPOTHESES = 20
HYPOTHESIS_MAX_PATHS = 100
HYPOTHESIS_MAX_EXPANSIONS = 10_000


class InvestigationError(ValueError):
    """Raised when evidence cannot be safely transformed into an investigation report."""


def _path_signature(path: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return (tuple(path.object_ids), tuple(edge.relationship_id for edge in path.relationships))


def _path_json(path: Any) -> dict[str, Any]:
    return {
        "object_ids": list(path.object_ids),
        "relationship_ids": [edge.relationship_id for edge in path.relationships],
    }


def _group_findings(findings: list[Finding]) -> list[list[Finding]]:
    parent = list(range(len(findings)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = root(left), root(right)
        if left_root != right_root:
            parent[max(left_root, right_root)] = min(left_root, right_root)

    signals: list[set[str]] = []
    for finding in findings:
        signal_set: set[str] = set()
        for path in finding.supporting_paths:
            signal_set.update(f"r:{edge.relationship_id}" for edge in path.relationships)
            signal_set.update(f"o:{object_id}" for object_id in path.object_ids[1:-1])
        signals.append(signal_set)
    owner: dict[str, int] = {}
    for index, signal_set in enumerate(signals):
        for signal in signal_set:
            if signal in owner:
                union(index, owner[signal])
            else:
                owner[signal] = index
    grouped: dict[int, list[Finding]] = defaultdict(list)
    for index, finding in enumerate(findings):
        grouped[root(index)].append(finding)
    return [sorted(group, key=lambda item: item.finding_id) for _, group in sorted(grouped.items())]


def _case_priority(findings: list[Finding], analysis: Any) -> dict[str, Any]:
    path_ids = {
        tuple(edge.relationship_id for edge in path.relationships)
        for finding in findings
        for path in finding.supporting_paths
    }
    evidence: dict[str, dict[str, str] | None] = {}
    for finding in findings:
        for path in finding.supporting_paths:
            for edge in path.relationships:
                evidence[edge.relationship_id] = edge.provenance
    provenance_ratio = (
        sum(bool(item) for item in evidence.values()) / len(evidence) if evidence else 0.0
    )
    path_points = min(30, len(path_ids) * 5)
    provenance_points = round(provenance_ratio * 20)
    completeness_points = 20 if analysis.complete else 0
    score = path_points + provenance_points + completeness_points
    return {
        "score": score,
        "rank": "higher_review_queue" if score >= 45 else "standard_review_queue",
        "factors": {
            "distinct_returned_evidence_paths": len(path_ids),
            "path_points": path_points,
            "relationships_with_provenance": sum(bool(value) for value in evidence.values()),
            "distinct_relationships": len(evidence),
            "provenance_ratio": round(provenance_ratio, 4),
            "provenance_points": provenance_points,
            "analysis_complete": analysis.complete,
            "completeness_points": completeness_points,
        },
        "explanation": (
            "Heuristic attention ordering only. It uses distinct returned path count, the fraction "
            "of distinct supporting relationships with provenance, and analysis completeness. "
            "It does not estimate risk, exploitability, asset value, or business impact."
        ),
    }


def _make_cases(findings: list[Finding], analysis: Any) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for group in _group_findings(findings):
        ids = sorted(item.finding_id for item in group)
        canonical = json.dumps(ids, separators=(",", ":"), ensure_ascii=False)
        case_id = "CASE-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        evidence_relationships = sorted(
            {
                edge.relationship_id
                for finding in group
                for path in finding.supporting_paths
                for edge in path.relationships
            }
        )
        cases.append(
            {
                "case_id": case_id,
                "finding_ids": ids,
                "grouping_rule": (
                    "connected components sharing a relationship ID or an intermediate object ID"
                ),
                "shared_root_cause_verified": False,
                "relationship_ids": evidence_relationships,
                "prioritization": _case_priority(group, analysis),
                "uncertainty": [
                    "Grouping is a deterministic evidence-overlap heuristic, not proof of common "
                    "cause.",
                    "Only returned-path evidence contributes; known omitted candidates are "
                    "listed separately.",
                ]
                + ([] if analysis.complete else ["The underlying path analysis was incomplete."]),
            }
        )
    cases.sort(key=lambda case: (-case["prioritization"]["score"], case["case_id"]))
    return cases


def _remediation_candidates(
    dataset: DirectoryDataset,
    result: AnalysisResult,
    base_report: AnalysisReport,
) -> tuple[list[dict[str, Any]], list[str]]:
    evidence_by_id: dict[str, dict[str, Any]] = {}
    path_refs: dict[str, set[tuple[tuple[str, ...], tuple[str, ...]]]] = defaultdict(set)
    for finding in base_report.findings:
        for path in finding.supporting_paths:
            ref = (
                tuple(path.object_ids),
                tuple(edge.relationship_id for edge in path.relationships),
            )
            for edge in path.relationships:
                evidence_by_id[edge.relationship_id] = {
                    "relationship_id": edge.relationship_id,
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "relationship_type": edge.relationship_type,
                    "provenance": edge.provenance,
                }
                path_refs[edge.relationship_id].add(ref)
    eligible = [
        key
        for key in sorted(evidence_by_id)
        if evidence_by_id[key]["relationship_type"] == "member_of"
    ]
    selected = eligible[:MAX_REMEDIATION_HYPOTHESES]
    omitted = eligible[MAX_REMEDIATION_HYPOTHESES:]
    original_graph = build_graph(dataset)
    base_paths = {_path_signature(item) for item in result.paths}
    candidates: list[dict[str, Any]] = []
    for relationship_id in selected:
        source_id = evidence_by_id[relationship_id]["source_id"]
        target_id = evidence_by_id[relationship_id]["target_id"]
        hypothetical_graph = original_graph.copy()
        if not hypothetical_graph.has_edge(source_id, target_id, key=relationship_id):
            raise InvestigationError("supporting relationship is missing from the validated graph")
        hypothetical_graph.remove_edge(source_id, target_id, key=relationship_id)
        hypothetical = analyze_paths(
            hypothetical_graph,
            result.source_id,
            result.requested_targets,
            mode=result.mode,
            max_path_length=result.max_path_length,
            max_paths=min(result.max_paths, HYPOTHESIS_MAX_PATHS),
            max_expansions=min(result.max_expansions, HYPOTHESIS_MAX_EXPANSIONS),
        )
        hypothetical_paths = {_path_signature(item) for item in hypothetical.paths}
        is_comparable = result.complete and hypothetical.complete
        affected = sorted(base_paths - hypothetical_paths) if is_comparable else []
        projected_value = dataset.model_dump(mode="json")
        projected_value["relationships"] = [
            item for item in projected_value["relationships"] if item["id"] != relationship_id
        ]
        projected_validation = validate_value(projected_value)
        if not projected_validation.valid or projected_validation.data is None:
            raise InvestigationError("hypothetical relationship removal produced invalid input")
        projected_report = build_report(projected_validation.data, hypothetical)
        base_finding_ids = {item.finding_id for item in base_report.findings}
        projected_finding_ids = {item.finding_id for item in projected_report.findings}
        candidate = {
            **evidence_by_id[relationship_id],
            "proposed_review": (
                f"Review whether the represented membership record {relationship_id} is current "
                "and necessary; "
                "make changes only through the organization's authorized process."
            ),
            "supporting_returned_paths": [
                {"object_ids": list(object_ids), "relationship_ids": list(edge_ids)}
                for object_ids, edge_ids in sorted(path_refs[relationship_id])
            ],
            "candidate_paths_affected": [
                {"object_ids": list(object_ids), "relationship_ids": list(edge_ids)}
                for object_ids, edge_ids in affected
            ],
            "finding_impact": {
                "status": "comparable_hypothetical_estimate"
                if is_comparable
                else "indeterminate_due_to_incomplete_analysis",
                "findings_absent_after_hypothetical_change": sorted(
                    base_finding_ids - projected_finding_ids
                )
                if is_comparable
                else [],
                "hypothetical_finding_count": len(projected_report.findings),
                "verified_effect": False,
            },
            "hypothetical_impact": {
                "method": (
                    "remove this one relationship from a copied in-memory graph and rerun the "
                    "same bounded query"
                ),
                "status": "comparable_hypothetical_estimate"
                if is_comparable
                else "indeterminate_due_to_incomplete_analysis",
                "hypothetical_returned_path_count": len(hypothetical.paths),
                "hypothetical_known_omitted_candidates": [
                    _path_json(path) for path in hypothetical.known_omitted_candidates
                ],
                "hypothetical_analysis_complete": hypothetical.complete,
                "verified_effect": False,
            },
            "assumptions": [
                "Only the selected relationship record is hypothetically removed.",
                "All other supplied records and analysis options are held constant.",
                "The estimate is about returned paths in this dataset, not permissions or "
                "real-world access.",
            ],
            "tradeoffs_and_missing_context": [
                "Removing a real membership can disrupt authorized users, services, or "
                "applications.",
                "The input does not establish current directory state, business need, "
                "ownership, or effective permissions.",
            ],
        }
        candidates.append(candidate)
    notes: list[str] = []
    if omitted:
        notes.append(
            f"{len(omitted)} additional eligible relationships were not hypothesized due to "
            f"the {MAX_REMEDIATION_HYPOTHESES}-candidate limit."
        )
    if result.known_omitted_candidates:
        notes.append(
            "Known omitted candidates are not treated as returned-path finding evidence or "
            "remediation support."
        )
    if not result.complete:
        notes.append(
            "Baseline path analysis is incomplete; path-impact estimates are indeterminate."
        )
    return candidates, notes


def build_investigation_report(dataset: DirectoryDataset, result: AnalysisResult) -> dict[str, Any]:
    """Build grouped investigations, explainable queue scores, and hypothetical reviews."""
    analysis_report = build_report(dataset, result)
    analysis = analysis_report.analysis
    cases = _make_cases(analysis_report.findings, analysis)
    remediation, notes = _remediation_candidates(dataset, result, analysis_report)
    return {
        "investigation_schema_version": "1.0",
        "analysis_report": analysis_report.model_dump(mode="json"),
        "cases": cases,
        "remediation_candidates": remediation,
        "remediation_notes": notes,
        "known_omitted_candidates": [
            path.model_dump(mode="json") for path in analysis.known_omitted_candidates
        ],
        "prioritization_model": {
            "version": "1",
            "formula": (
                "min(30, 5 * distinct returned evidence paths) + round(20 * provenance "
                "ratio) + 20 if path analysis is complete, otherwise 0"
            ),
            "tie_breaking": (
                "case ID ascending after score descending; ID is SHA-256-derived from sorted "
                "finding IDs"
            ),
            "meaning": "review-queue attention heuristic, not security risk or exploit probability",
            "missing_evidence": (
                "missing provenance contributes zero to the provenance fraction; missing "
                "asset, business, and permission attributes are not imputed"
            ),
        },
        "limitations": [
            "Grouping indicates evidence overlap only and does not establish a shared root cause.",
            "Recommendations are review candidates, not instructions to make a change.",
            "Hypothetical removal does not verify that a real change is possible, safe, or "
            "effective.",
            "Security transitions, effective permissions, exploitability, asset criticality, "
            "and business impact are not modeled.",
            "Incomplete analysis and known omitted candidates remain explicit and separate.",
        ],
    }


def serialize_investigation(report: dict[str, Any]) -> str:
    """Serialize the investigation output deterministically under the report cap."""
    content = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    if len(content.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ReportSizeError(
            f"investigation report exceeds the {MAX_REPORT_BYTES}-byte output limit"
        )
    return content
