"""Evidence-linked review findings derived from path-analysis results."""

import hashlib
import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

from lattice import __version__
from lattice.analysis import AnalysisMode, AnalysisPath, AnalysisResult
from lattice.input import validate_value
from lattice.models import DirectoryDataset

REPORT_SCHEMA_VERSION = "1.1"


class FindingGenerationError(ValueError):
    """Raised when analysis output cannot be traced back to its input dataset."""


class FindingCategory(StrEnum):
    MEMBERSHIP_PATH_REVIEW = "membership_path_review"


class Severity(StrEnum):
    UNASSESSED = "unassessed"


class Confidence(StrEnum):
    LIMITED = "limited"


class Priority(StrEnum):
    CONTEXT_REQUIRED = "context_required"


class ReportModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class ObjectEvidence(ReportModel):
    object_id: str
    object_type: str
    name: str | None = None


class RelationshipEvidence(ReportModel):
    relationship_id: str
    source_id: str
    target_id: str
    relationship_type: str
    provenance: dict[str, str] | None = None


class PathEvidence(ReportModel):
    source_id: str
    target_id: str
    object_ids: list[str]
    relationships: list[RelationshipEvidence]
    length: int
    mode: AnalysisMode
    assumptions: list[str]


class RemediationRecommendation(ReportModel):
    action: str
    why: str
    inspect_before_change: str
    verification: str
    operational_risks: str


class Finding(ReportModel):
    finding_id: str
    category: FindingCategory
    title: str
    explanation: str
    source_id: str
    target_id: str
    observed_objects: list[ObjectEvidence]
    supporting_paths: list[PathEvidence]
    relationship_type_signature: list[str]
    analysis_mode: AnalysisMode
    assumptions: list[str]
    unverified_conditions: list[str]
    severity: Severity
    severity_rationale: str
    confidence: Confidence
    confidence_rationale: str
    priority: Priority
    priority_rationale: str
    recommendations: list[RemediationRecommendation]
    limitations: list[str]


class AnalysisMetadata(ReportModel):
    source_id: str
    target_ids: list[str]
    mode: AnalysisMode
    max_path_length: int
    max_paths: int
    max_expansions: int
    expanded_relationships: int
    complete: bool
    truncated: bool
    stop_reason: str | None
    excluded_relationships: list[dict[str, str]]
    returned_paths: list[PathEvidence]
    known_omitted_candidates: list[PathEvidence]


class ReportSummary(ReportModel):
    finding_count: int
    by_category: dict[str, int]
    by_severity: dict[str, int]


class AnalysisReport(ReportModel):
    report_schema_version: str
    tool_name: str
    tool_version: str
    input_fingerprint_algorithm: str
    input_fingerprint: str
    analysis: AnalysisMetadata
    summary: ReportSummary
    findings: list[Finding]
    warnings: list[str]
    limitations: list[str]


def _canonical_input(dataset: DirectoryDataset) -> dict[str, Any]:
    return {
        "schema_version": dataset.schema_version,
        "metadata": dataset.metadata,
        "objects": [
            item.model_dump(mode="json", exclude_none=True)
            for item in sorted(dataset.objects, key=lambda item: item.id)
        ],
        "relationships": [
            item.model_dump(mode="json", exclude_none=True)
            for item in sorted(dataset.relationships, key=lambda item: item.id)
        ],
    }


def _validate_analysis(dataset: DirectoryDataset, result: AnalysisResult) -> None:
    object_ids = {item.id for item in dataset.objects}
    relationship_by_id = {item.id: item for item in dataset.relationships}
    if result.source_id not in object_ids:
        raise FindingGenerationError(f"analysis source {result.source_id!r} is absent from input")
    if not isinstance(result.mode, AnalysisMode):
        raise FindingGenerationError("analysis mode is invalid")
    if not result.requested_targets or any(
        item not in object_ids for item in result.requested_targets
    ):
        raise FindingGenerationError("analysis targets are empty or absent from input")
    if len(set(result.requested_targets)) != len(result.requested_targets):
        raise FindingGenerationError("analysis targets contain duplicates")
    if result.complete == result.truncated or (result.complete and result.stop_reason is not None):
        raise FindingGenerationError("analysis completeness and truncation fields are inconsistent")
    if result.truncated and result.stop_reason is None:
        raise FindingGenerationError("truncated analysis is missing its stop reason")
    if result.stop_reason == "max_paths" and (
        len(result.paths) != result.max_paths or len(result.known_omitted_candidates) != 1
    ):
        raise FindingGenerationError(
            "max_paths truncation requires a full result set and one identified omitted candidate"
        )
    if result.known_omitted_candidates and (
        not result.truncated
        or result.stop_reason != "max_paths"
        or len(result.paths) != result.max_paths
        or len(result.known_omitted_candidates) != 1
    ):
        raise FindingGenerationError(
            "known omitted candidates require a full result set stopped at max_paths"
        )
    if result.stop_reason not in {None, "max_paths", "max_expansions"}:
        raise FindingGenerationError("analysis has an unsupported stop reason")
    if (
        not 0 <= result.max_path_length <= 32
        or not 1 <= result.max_paths <= 10_000
        or not 1 <= result.max_expansions <= 1_000_000
        or result.expanded_relationships < 0
        or result.expanded_relationships > result.max_expansions
    ):
        raise FindingGenerationError("analysis contains invalid configured limits")
    if (result.complete and result.unresolved_targets) or (
        result.truncated and result.unreachable_targets
    ):
        raise FindingGenerationError("analysis target status conflicts with completeness")
    target_set = set(result.requested_targets)
    if not set(result.unreachable_targets).issubset(target_set) or not set(
        result.unresolved_targets
    ).issubset(target_set):
        raise FindingGenerationError("analysis contains a status for an unrequested target")
    found_targets = {path.target_id for path in result.paths}
    expected_unresolved = target_set - found_targets
    if result.complete and set(result.unreachable_targets) != expected_unresolved:
        raise FindingGenerationError("complete analysis has inconsistent unreachable targets")
    if result.truncated and set(result.unresolved_targets) != expected_unresolved:
        raise FindingGenerationError("truncated analysis has inconsistent unresolved targets")
    if result.mode is AnalysisMode.STRUCTURAL and result.excluded_relationships:
        raise FindingGenerationError("structural analysis cannot contain policy exclusions")

    excluded_ids: set[str] = set()
    for item in result.excluded_relationships:
        record = relationship_by_id.get(item.relationship_id)
        if (
            record is None
            or record.source_id != item.source_id
            or record.target_id != item.target_id
            or record.type.value != item.relationship_type
        ):
            raise FindingGenerationError(
                f"excluded relationship {item.relationship_id!r} does not match input data"
            )
        excluded_ids.add(item.relationship_id)

    returned_path_keys = {
        tuple(item.relationship_id for item in path.relationships) for path in result.paths
    }
    omitted_path_keys = {
        tuple(item.relationship_id for item in path.relationships)
        for path in result.known_omitted_candidates
    }
    if returned_path_keys & omitted_path_keys:
        raise FindingGenerationError("a known omitted candidate duplicates a returned path")

    for path in (*result.paths, *result.known_omitted_candidates):
        if (
            path.mode is not result.mode
            or path.source_id != result.source_id
            or path.target_id not in result.requested_targets
            or not path.object_ids
            or path.object_ids[0] != path.source_id
            or path.object_ids[-1] != path.target_id
            or len(path.object_ids) != len(path.relationships) + 1
            or path.length != len(path.relationships)
            or any(object_id not in object_ids for object_id in path.object_ids)
            or path.length > result.max_path_length
            or len(path.object_ids) != len(set(path.object_ids))
        ):
            raise FindingGenerationError(
                "analysis path has inconsistent source, target, or sequence"
            )
        for index, evidence in enumerate(path.relationships):
            if (
                evidence.source_id != path.object_ids[index]
                or evidence.target_id != path.object_ids[index + 1]
            ):
                raise FindingGenerationError(
                    f"relationship {evidence.relationship_id!r} does not match its path endpoints"
                )
            record = relationship_by_id.get(evidence.relationship_id)
            if (
                evidence.relationship_id in excluded_ids
                or (
                    result.mode is AnalysisMode.SEMANTICS_AWARE
                    and evidence.relationship_type != "member_of"
                )
                or record is None
                or record.source_id != evidence.source_id
                or record.target_id != evidence.target_id
                or record.type.value != evidence.relationship_type
                or record.provenance is None
                and evidence.provenance is not None
                or record.provenance is not None
                and record.provenance.model_dump(exclude_none=True) != evidence.provenance
            ):
                raise FindingGenerationError(
                    f"relationship evidence {evidence.relationship_id!r} does not match input data"
                )


def _path_evidence(path: AnalysisPath) -> PathEvidence:
    return PathEvidence(
        source_id=path.source_id,
        target_id=path.target_id,
        object_ids=list(path.object_ids),
        relationships=[
            RelationshipEvidence(
                relationship_id=item.relationship_id,
                source_id=item.source_id,
                target_id=item.target_id,
                relationship_type=item.relationship_type,
                provenance=dict(item.provenance) if item.provenance is not None else None,
            )
            for item in path.relationships
        ],
        length=path.length,
        mode=path.mode,
        assumptions=list(path.assumptions),
    )


def generate_findings(dataset: DirectoryDataset, result: AnalysisResult) -> list[Finding]:
    """Group alternative evidence paths into deterministic membership review findings."""
    if not isinstance(dataset, DirectoryDataset) or not isinstance(result, AnalysisResult):
        raise FindingGenerationError("expected a DirectoryDataset and AnalysisResult")
    checked = validate_value(dataset)
    if not checked.valid or checked.data is None:
        details = "; ".join(
            f"{item.code} at {item.location}: {item.message}" for item in checked.errors
        )
        raise FindingGenerationError(f"cannot generate findings from invalid dataset: {details}")
    dataset = checked.data
    _validate_analysis(dataset, result)
    objects = {item.id: item for item in dataset.objects}

    # Group alternatives with the same source, target, mode, and relationship-type set.
    # Each complete path and its ordered edge evidence remains attached to the finding.
    grouped: dict[tuple[str, str, str, tuple[str, ...]], dict[tuple[str, ...], AnalysisPath]] = {}
    for path in result.paths:
        if not path.relationships:
            continue
        signature = tuple(sorted({item.relationship_type for item in path.relationships}))
        group_key = (path.source_id, path.target_id, path.mode.value, signature)
        evidence_key = tuple(item.relationship_id for item in path.relationships)
        grouped.setdefault(group_key, {})[evidence_key] = path

    findings: list[Finding] = []
    for group_key in sorted(grouped):
        source_id, target_id, mode_value, signature = group_key
        paths = [grouped[group_key][key] for key in sorted(grouped[group_key])]
        canonical_id = json.dumps(
            {
                "category": FindingCategory.MEMBERSHIP_PATH_REVIEW.value,
                "source_id": source_id,
                "target_id": target_id,
                "mode": mode_value,
                "relationship_types": signature,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        finding_id = "LAT-" + hashlib.sha256(canonical_id).hexdigest()[:16]
        object_ids = sorted({item for path in paths for item in path.object_ids})
        object_evidence = [
            ObjectEvidence(
                object_id=object_id,
                object_type=objects[object_id].type.value,
                name=objects[object_id].name,
            )
            for object_id in object_ids
        ]
        assumptions = sorted({item for path in paths for item in path.assumptions})
        assumptions.append(
            "If these records are current and the target confers sensitive access, the membership "
            "may warrant review; neither condition is established here."
        )
        findings.append(
            Finding(
                finding_id=finding_id,
                category=FindingCategory.MEMBERSHIP_PATH_REVIEW,
                title="Membership relationship path requires context review",
                explanation=(
                    "The supplied relationship records connect the selected source to the target "
                    "through membership edges. This may warrant investigation if the target group "
                    "grants sensitive access, but this input does not establish group sensitivity, "
                    "effective permissions, or current directory state. This is a review lead, "
                    "not a confirmed privilege escalation."
                ),
                source_id=source_id,
                target_id=target_id,
                observed_objects=object_evidence,
                supporting_paths=[_path_evidence(path) for path in paths],
                relationship_type_signature=list(signature),
                analysis_mode=AnalysisMode(mode_value),
                assumptions=assumptions,
                unverified_conditions=[
                    "The exported relationships match current directory state.",
                    "The target has sensitive effective access relevant to the source.",
                    "Any intervening membership and access semantics are complete and applicable.",
                ],
                severity=Severity.UNASSESSED,
                severity_rationale=(
                    "Impact cannot be assessed because the input contains no sensitivity or "
                    "effective-permission designation for the target."
                ),
                confidence=Confidence.LIMITED,
                confidence_rationale=(
                    "The path is supported by explicit input records, but their freshness, "
                    "completeness, and live applicability are unverified."
                ),
                priority=Priority.CONTEXT_REQUIRED,
                priority_rationale=(
                    "Review target sensitivity and current membership before assigning urgency; "
                    "the input does not support severity-based ranking."
                ),
                recommendations=[
                    RemediationRecommendation(
                        action=(
                            "Verify the represented membership chain and target entitlements; "
                            "remove a membership only if an authorized review confirms it is "
                            "unnecessary."
                        ),
                        why=(
                            "Unnecessary membership can expose whatever access the target group "
                            "actually grants; the supplied data does not describe that access."
                        ),
                        inspect_before_change=(
                            "Check the current directory membership, each relationship record's "
                            "provenance, the target group's effective access, business owner, and "
                            "dependent services."
                        ),
                        verification=(
                            "After an approved change, verify membership in the authoritative "
                            "directory and obtain a fresh export; rerun analysis to confirm "
                            "whether "
                            "the represented path remains."
                        ),
                        operational_risks=(
                            "Removing membership may interrupt application or service access; "
                            "confirm ownership, dependencies, and change controls first."
                        ),
                    )
                ],
                limitations=[
                    "Lattice analyzes an offline export and does not verify live directory state.",
                    "The schema does not encode group sensitivity, effective permissions, or "
                    "authorization context.",
                    "A graph path does not prove that access can be obtained or that "
                    "exploitation is possible.",
                ],
            )
        )
    return findings


def build_report(
    dataset: DirectoryDataset,
    result: AnalysisResult,
    *,
    input_warnings: tuple[str, ...] = (),
) -> AnalysisReport:
    """Create a deterministic versioned report from validated input and analysis."""
    findings = generate_findings(dataset, result)
    canonical = json.dumps(
        _canonical_input(dataset), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    warnings = list(input_warnings)
    if result.truncated:
        warnings.append(
            f"Analysis is incomplete: stopped at {result.stop_reason}; "
            "findings cover only returned paths."
        )
    if result.known_omitted_candidates:
        warnings.append(
            f"{len(result.known_omitted_candidates)} known path candidate(s) were omitted "
            "from returned paths because the result cap was reached."
        )
    for exclusion in result.excluded_relationships:
        warnings.append(
            f"Excluded relationship {exclusion.relationship_id} "
            f"({exclusion.relationship_type}): {exclusion.reason}."
        )
    warnings = sorted(set(warnings))
    categories = {item.value: sum(f.category is item for f in findings) for item in FindingCategory}
    severities = {item.value: sum(f.severity is item for f in findings) for item in Severity}
    return AnalysisReport(
        report_schema_version=REPORT_SCHEMA_VERSION,
        tool_name="Lattice",
        tool_version=__version__,
        input_fingerprint_algorithm="sha256",
        input_fingerprint=hashlib.sha256(canonical).hexdigest(),
        analysis=AnalysisMetadata(
            source_id=result.source_id,
            target_ids=list(result.requested_targets),
            mode=result.mode,
            max_path_length=result.max_path_length,
            max_paths=result.max_paths,
            max_expansions=result.max_expansions,
            expanded_relationships=result.expanded_relationships,
            complete=result.complete,
            truncated=result.truncated,
            stop_reason=result.stop_reason,
            returned_paths=[_path_evidence(path) for path in result.paths],
            known_omitted_candidates=[
                _path_evidence(path) for path in result.known_omitted_candidates
            ],
            excluded_relationships=[
                {
                    "relationship_id": item.relationship_id,
                    "source_id": item.source_id,
                    "target_id": item.target_id,
                    "relationship_type": item.relationship_type,
                    "reason": item.reason,
                }
                for item in result.excluded_relationships
            ],
        ),
        summary=ReportSummary(
            finding_count=len(findings), by_category=categories, by_severity=severities
        ),
        findings=findings,
        warnings=warnings,
        limitations=[
            "No live Active Directory state or effective permissions were verified.",
            "No finding confirms compromise, privilege escalation, or exploitability.",
        ]
        + (
            [
                "No findings means only that the selected analysis produced no review candidates; "
                "absence does not prove the environment is secure."
            ]
            if not findings
            else []
        ),
    )
