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
from lattice.rules import (
    MEMBERSHIP_PATH_REVIEW_RULE,
    PRIMARY_GROUP_PRIVILEGED_RULE,
    PermissionEvidence,
    RuleEvaluationError,
    RuleEvidence,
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
)

REPORT_SCHEMA_VERSION = "1.4"


class FindingGenerationError(ValueError):
    """Raised when analysis output cannot be traced back to its input dataset."""


class FindingCategory(StrEnum):
    MEMBERSHIP_PATH_REVIEW = "membership_path_review"
    PRIVILEGED_GROUP_MEMBERSHIP = "privileged_group_membership"
    ACL_PERMISSION_REVIEW = "acl_permission_review"
    COMPUTER_RELATIONSHIP_REVIEW = "computer_relationship_review"
    DELEGATION_REVIEW = "delegation_review"
    GPO_SCOPE_REVIEW = "gpo_scope_review"
    DOMAIN_TRUST_REVIEW = "domain_trust_review"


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
    unconstrained_delegation: bool | None = None
    blocks_inheritance: bool | None = None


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
    rule_id: str
    rule_version: str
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
        if any(item.relationship_type != "member_of" for item in path.relationships):
            # Observed ACL evidence is not a membership finding or an approved
            # security transition until a corresponding versioned rule exists.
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
                rule_id=MEMBERSHIP_PATH_REVIEW_RULE.rule_id,
                rule_version=MEMBERSHIP_PATH_REVIEW_RULE.version,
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
    findings.extend(generate_all_rule_findings(dataset))
    return sorted(findings, key=lambda item: item.finding_id)


def generate_all_rule_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate deterministic dataset-wide findings across all implemented rules."""
    items = (
        generate_privileged_findings(dataset)
        + generate_primary_group_findings(dataset)
        + generate_acl_permission_findings(dataset)
        + generate_computer_relationship_findings(dataset)
        + generate_unconstrained_delegation_findings(dataset)
        + generate_gpo_link_findings(dataset)
        + generate_domain_trust_findings(dataset)
    )
    return sorted(items, key=lambda item: item.finding_id)


def generate_generic_all_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate qualified review findings for explicitly imported GenericAll ACE records."""
    return _generate_acl_permission_findings(dataset, evaluate_generic_all_permissions(dataset))


def generate_acl_permission_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate findings for ACL permissions with an implemented versioned rule."""
    evidence = (
        *evaluate_generic_all_permissions(dataset),
        *evaluate_generic_write_permissions(dataset),
        *evaluate_force_change_password_permissions(dataset),
        *evaluate_write_dacl_permissions(dataset),
        *evaluate_write_owner_permissions(dataset),
        *evaluate_all_extended_rights_permissions(dataset),
        *evaluate_dcsync_permissions(dataset),
    )
    return _generate_acl_permission_findings(dataset, evidence)


def generate_computer_relationship_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate qualified review findings for directly observed computer relationships."""
    return _generate_acl_permission_findings(
        dataset,
        evaluate_computer_relationships(dataset),
        category=FindingCategory.COMPUTER_RELATIONSHIP_REVIEW,
    )


def generate_unconstrained_delegation_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Create findings from explicit object-property evidence without inventing graph edges."""
    objects = {item.id: item for item in dataset.objects}
    findings: list[Finding] = []
    for evidence in evaluate_unconstrained_delegation(dataset):
        item = objects[evidence.object_id]
        canonical = json.dumps(
            {
                "rule_id": evidence.rule.rule_id,
                "rule_version": evidence.rule.version,
                "object_id": item.id,
                "property": evidence.property_name,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        findings.append(
            Finding(
                finding_id="LAT-" + hashlib.sha256(canonical).hexdigest()[:16],
                rule_id=evidence.rule.rule_id,
                rule_version=evidence.rule.version,
                category=FindingCategory.DELEGATION_REVIEW,
                title=evidence.rule.title,
                explanation=evidence.rule.security_implication,
                source_id=item.id,
                target_id=item.id,
                observed_objects=[
                    ObjectEvidence(
                        object_id=item.id,
                        object_type=item.type.value,
                        name=item.name,
                        unconstrained_delegation=item.unconstrained_delegation,
                    )
                ],
                supporting_paths=[],
                relationship_type_signature=[evidence.property_name],
                analysis_mode=AnalysisMode.SEMANTICS_AWARE,
                assumptions=[
                    "The imported object property explicitly reports unconstrained delegation=true."
                ],
                unverified_conditions=list(evidence.rule.prerequisites),
                severity=Severity.UNASSESSED,
                severity_rationale=(
                    "Impact depends on account use, service activity, and current protections, "
                    "which the collection does not establish."
                ),
                confidence=Confidence.LIMITED,
                confidence_rationale=(
                    "A typed true property is present in the collection; its freshness and "
                    "directory interpretation remain unverified."
                ),
                priority=Priority.CONTEXT_REQUIRED,
                priority_rationale=(
                    "Confirm the setting, account use, and operational requirement before "
                    "prioritizing remediation."
                ),
                recommendations=[
                    RemediationRecommendation(
                        action=(
                            "Validate whether unconstrained delegation is required; if not, "
                            "remove the delegation setting through an approved change."
                        ),
                        why=(
                            "Unconstrained delegation can expose delegated authentication "
                            "material under relevant logon conditions."
                        ),
                        inspect_before_change=(
                            "Check current account flags, service dependencies, account scope, "
                            "and compensating protections with the service owner."
                        ),
                        verification=(
                            "Verify the approved directory change and collect a fresh export "
                            "to confirm the property value."
                        ),
                        operational_risks=(
                            "Changing delegation can disrupt services that depend on Kerberos "
                            "delegation; confirm dependencies first."
                        ),
                    )
                ],
                limitations=list(evidence.rule.limitations),
            )
        )
    return sorted(findings, key=lambda item: item.finding_id)


def _object_evidence(item: Any) -> ObjectEvidence:
    return ObjectEvidence(
        object_id=item.id,
        object_type=item.type.value,
        name=item.name,
        unconstrained_delegation=item.unconstrained_delegation,
        blocks_inheritance=item.blocks_inheritance,
    )


def _relationship_evidence(edge: Any) -> RelationshipEvidence:
    return RelationshipEvidence(
        relationship_id=edge.id,
        source_id=edge.source_id,
        target_id=edge.target_id,
        relationship_type=edge.type.value,
        provenance=(
            edge.provenance.model_dump(mode="json", exclude_none=True) if edge.provenance else None
        ),
    )


def generate_gpo_link_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate qualified structural scope findings for GPO links to domains/privileged OUs."""
    objects = {item.id: item for item in dataset.objects}
    relationships = {item.id: item for item in dataset.relationships}
    try:
        evidence_items = evaluate_gpo_link_scope(dataset)
    except RuleEvaluationError as exc:
        raise FindingGenerationError("GPO link scope analysis was truncated") from exc
    findings: list[Finding] = []
    for evidence in evidence_items:
        edge = relationships[evidence.relationship_id]
        source, target = objects[evidence.source_id], objects[evidence.target_id]
        enforced_text = (
            "unknown (absent in export)"
            if evidence.enforced is None
            else str(evidence.enforced).lower()
        )
        blocks_text = (
            "unknown (absent in export)"
            if evidence.blocks_inheritance is None
            else str(evidence.blocks_inheritance).lower()
        )
        canonical = json.dumps(
            {
                "rule_id": evidence.rule.rule_id,
                "rule_version": evidence.rule.version,
                "relationship_id": evidence.relationship_id,
                "enforced": evidence.enforced,
                "blocks_inheritance": evidence.blocks_inheritance,
                "containment_relationship_ids": evidence.containment_relationship_ids,
                "privileged_object_ids": evidence.privileged_object_ids,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        observed: list[ObjectEvidence] = [_object_evidence(source), _object_evidence(target)]
        seen_observed = {source.id, target.id}
        for object_id in evidence.privileged_object_ids[:32]:
            if object_id not in seen_observed and object_id in objects:
                observed.append(_object_evidence(objects[object_id]))
                seen_observed.add(object_id)
        assumptions = [
            (
                f"Observed gpo_link {edge.id} has enforced={enforced_text}; "
                "effective GPO precedence has not been evaluated."
            )
        ]
        unverified = list(evidence.rule.prerequisites)
        if evidence.enforced is None:
            unverified.append(
                "The gpo_link enforced flag is absent in the import; link enforcement is unknown."
            )
        if evidence.target_type == "ou":
            assumptions.append(
                f"Target OU {target.id} blocks_inheritance={blocks_text}; "
                "GPO inheritance blocking and RSOP precedence remain unverified."
            )
            if evidence.blocks_inheritance is None:
                unverified.append(
                    "Target OU blocks_inheritance is absent in the import; inheritance blocking is "
                    "unknown."
                )
        if evidence.containment_relationship_ids:
            listed_priv = ", ".join(evidence.privileged_object_ids[:10])
            if len(evidence.privileged_object_ids) > 10:
                listed_priv += f" (+{len(evidence.privileged_object_ids) - 10} more)"
            listed_contains = ", ".join(evidence.containment_relationship_ids[:10])
            if len(evidence.containment_relationship_ids) > 10:
                listed_contains += f" (+{len(evidence.containment_relationship_ids) - 10} more)"
            assumptions.append(
                f"OU containment records ({listed_contains}) link {target.id} to recognized "
                f"privileged object(s): {listed_priv}."
            )
        inheritance_note = (
            f", target blocks_inheritance={blocks_text}" if evidence.target_type == "ou" else ""
        )
        priv_summary = (
            f"domain {target.id}"
            if evidence.target_type == "domain" and evidence.privileged_object_ids == (target.id,)
            else f"{len(evidence.privileged_object_ids)} contained privileged object(s)"
        )
        findings.append(
            Finding(
                finding_id="LAT-" + hashlib.sha256(canonical).hexdigest()[:16],
                rule_id=evidence.rule.rule_id,
                rule_version=evidence.rule.version,
                category=FindingCategory.GPO_SCOPE_REVIEW,
                title=(
                    "GPO link targeting privileged "
                    f"{'domain' if evidence.target_type == 'domain' else 'OU'}"
                ),
                explanation=(
                    f"Observed gpo_link {edge.id} links GPO {source.id} to {target.type.value} "
                    f"{target.id} (enforced={enforced_text}{inheritance_note}) covering "
                    f"{priv_summary}. GPO link presence does not prove effective GPO "
                    "application, WMI filter match, security filtering scope, or exploitability."
                ),
                source_id=source.id,
                target_id=target.id,
                observed_objects=observed,
                supporting_paths=[
                    PathEvidence(
                        source_id=source.id,
                        target_id=target.id,
                        object_ids=[source.id, target.id],
                        relationships=[_relationship_evidence(edge)],
                        length=1,
                        mode=AnalysisMode.STRUCTURAL,
                        assumptions=list(assumptions),
                    )
                ],
                relationship_type_signature=(
                    ["contains", "gpo_link"]
                    if evidence.containment_relationship_ids
                    else ["gpo_link"]
                ),
                analysis_mode=AnalysisMode.STRUCTURAL,
                assumptions=assumptions,
                unverified_conditions=unverified,
                severity=Severity.UNASSESSED,
                severity_rationale=(
                    "Impact depends on GPO settings, GPO ACLs, link state, security filtering, "
                    "and WMI filters, none of which are evaluated from link records."
                ),
                confidence=Confidence.LIMITED,
                confidence_rationale=(
                    "A gpo_link record (and OU containment where applicable) is present, but "
                    "effective policy application remains unverified."
                ),
                priority=Priority.CONTEXT_REQUIRED,
                priority_rationale=(
                    "Review authoritative GPO permissions, link state, security filtering, and "
                    "RSOP before prioritizing changes."
                ),
                recommendations=[
                    RemediationRecommendation(
                        action=(
                            "Verify the GPO's ACLs, link enabled state, WMI/security filters, and "
                            "settings before modifying the GPO link."
                        ),
                        why=(
                            "A GPO linked over a domain or privileged OU can affect privileged "
                            "identities or machines only when effectively applied and writable."
                        ),
                        inspect_before_change=(
                            "Check authoritative GPO DACL ownership, gpLink options, enforced "
                            "status, blocksInheritance flags, security filtering, and WMI filters."
                        ),
                        verification=(
                            "Collect a fresh export and verify Resultant Set of Policy (RSoP) "
                            "through an authorized directory review after any approved change."
                        ),
                        operational_risks=(
                            "Unlinking or modifying domain/OU GPOs can remove security baselines "
                            "or disrupt tier-0 systems; confirm policy intent first."
                        ),
                    )
                ],
                limitations=list(evidence.rule.limitations),
            )
        )
    return sorted(findings, key=lambda item: item.finding_id)


def generate_domain_trust_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate qualified review findings for observed cross-domain trust records."""
    objects = {item.id: item for item in dataset.objects}
    relationships = {item.id: item for item in dataset.relationships}
    findings: list[Finding] = []
    for evidence in evaluate_domain_trusts(dataset):
        edge = relationships[evidence.relationship_id]
        source, target = objects[evidence.source_id], objects[evidence.target_id]
        direction_text = evidence.trust_direction or "unknown (absent in export)"
        trust_type_text = evidence.trust_type or "unknown (absent in export)"
        sid_filtering_text = (
            "unknown (absent in export)"
            if evidence.sid_filtering_enabled is None
            else ("enabled" if evidence.sid_filtering_enabled else "disabled")
        )
        canonical = json.dumps(
            {
                "rule_id": evidence.rule.rule_id,
                "rule_version": evidence.rule.version,
                "relationship_id": evidence.relationship_id,
                "trust_direction": evidence.trust_direction,
                "trust_type": evidence.trust_type,
                "sid_filtering_enabled": evidence.sid_filtering_enabled,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        assumptions = [
            f"Reported trust direction is {direction_text}.",
            f"Reported trust type is {trust_type_text}.",
            f"Reported SID filtering status is {sid_filtering_text}.",
        ]
        unverified = list(evidence.rule.prerequisites)
        if evidence.trust_direction is None:
            unverified.append(
                "Trust direction is absent in the import; authentication flow direction is unknown."
            )
        if evidence.trust_type is None:
            unverified.append(
                "Trust type is absent in the import; intra-forest versus external boundary "
                "semantics are unknown."
            )
        if evidence.sid_filtering_enabled is None:
            unverified.append(
                "SID filtering status (sid_filtering_enabled) is absent in the import; SID "
                "quarantine posture is unknown."
            )
        findings.append(
            Finding(
                finding_id="LAT-" + hashlib.sha256(canonical).hexdigest()[:16],
                rule_id=evidence.rule.rule_id,
                rule_version=evidence.rule.version,
                category=FindingCategory.DOMAIN_TRUST_REVIEW,
                title=evidence.rule.title,
                explanation=(
                    f"Observed domain_trust {edge.id} from {source.id} to {target.id} "
                    f"(direction={direction_text}, trust_type={trust_type_text}, "
                    f"sid_filtering={sid_filtering_text}). Domain trust metadata does not prove "
                    "cross-domain authentication reach, SID history abuse, selective-"
                    "authentication bypass, or exploitability."
                ),
                source_id=source.id,
                target_id=target.id,
                observed_objects=[_object_evidence(source), _object_evidence(target)],
                supporting_paths=[
                    PathEvidence(
                        source_id=source.id,
                        target_id=target.id,
                        object_ids=[source.id, target.id],
                        relationships=[_relationship_evidence(edge)],
                        length=1,
                        mode=AnalysisMode.STRUCTURAL,
                        assumptions=list(assumptions),
                    )
                ],
                relationship_type_signature=["domain_trust"],
                analysis_mode=AnalysisMode.STRUCTURAL,
                assumptions=assumptions,
                unverified_conditions=unverified,
                severity=Severity.UNASSESSED,
                severity_rationale=(
                    "Cross-domain exposure depends on trust configuration, SID filtering, "
                    "selective authentication, and foreign group grants not verified offline."
                ),
                confidence=Confidence.LIMITED,
                confidence_rationale=(
                    "A domain_trust record is present, while omitted metadata or live directory "
                    "enforcement state leaves effective trust boundaries unverified."
                ),
                priority=Priority.CONTEXT_REQUIRED,
                priority_rationale=(
                    "Validate trust direction, SID filtering/quarantine flags, and foreign "
                    "principal memberships before assigning urgency."
                ),
                recommendations=[
                    RemediationRecommendation(
                        action=(
                            "Review the cross-domain trust configuration, SID filtering posture, "
                            "and selective authentication settings with domain administrators."
                        ),
                        why=(
                            "Trusts define cross-domain authentication boundaries; missing SID "
                            "filtering or broad forest trusts require explicit operational review."
                        ),
                        inspect_before_change=(
                            "Verify netdom/AD trust attributes (TrustDirection, TrustType, "
                            "TrustAttributes, SID filtering, TGT delegation, selective auth)."
                        ),
                        verification=(
                            "Collect a fresh directory export and re-verify trust attributes "
                            "after any approved trust modification."
                        ),
                        operational_risks=(
                            "Modifying or deleting domain trusts can break cross-domain sign-in "
                            "and application access; confirm dependencies before changes."
                        ),
                    )
                ],
                limitations=list(evidence.rule.limitations),
            )
        )
    return sorted(findings, key=lambda item: item.finding_id)


def _generate_acl_permission_findings(
    dataset: DirectoryDataset,
    evidence_items: tuple[PermissionEvidence, ...],
    *,
    category: FindingCategory = FindingCategory.ACL_PERMISSION_REVIEW,
) -> list[Finding]:
    """Create qualified review findings from typed permission evidence."""
    objects = {item.id: item for item in dataset.objects}
    relationships = {item.id: item for item in dataset.relationships}
    findings: list[Finding] = []
    for evidence in evidence_items:
        edges = [relationships[relationship_id] for relationship_id in evidence.relationship_ids]
        source, target = objects[evidence.source_id], objects[evidence.target_id]
        canonical = json.dumps(
            {
                "rule_id": evidence.rule.rule_id,
                "rule_version": evidence.rule.version,
                "relationship_ids": evidence.relationship_ids,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        paths = [
            PathEvidence(
                source_id=source.id,
                target_id=target.id,
                object_ids=[source.id, target.id],
                relationships=[
                    RelationshipEvidence(
                        relationship_id=edge.id,
                        source_id=edge.source_id,
                        target_id=edge.target_id,
                        relationship_type=edge.type.value,
                        provenance=(
                            edge.provenance.model_dump(mode="json", exclude_none=True)
                            if edge.provenance
                            else None
                        ),
                    )
                ],
                length=1,
                mode=AnalysisMode.STRUCTURAL,
                assumptions=[
                    (
                        f"The edge records an imported SharpHound {edge.type.value} ACE; "
                        "effective access has not been evaluated."
                        if category is FindingCategory.ACL_PERMISSION_REVIEW
                        else f"The edge records an imported SharpHound {edge.type.value} "
                        "observation; current applicability has not been verified."
                    )
                ],
            )
            for edge in edges
        ]
        assumptions = [
            f"Observed relationship {item.relationship_id} records {item.relationship_type}; "
            "effective access has not been evaluated."
            for path in paths
            for item in path.relationships
        ]
        findings.append(
            Finding(
                finding_id="LAT-" + hashlib.sha256(canonical).hexdigest()[:16],
                rule_id=evidence.rule.rule_id,
                rule_version=evidence.rule.version,
                category=category,
                title=evidence.rule.title,
                explanation=evidence.rule.security_implication,
                source_id=source.id,
                target_id=target.id,
                observed_objects=[
                    ObjectEvidence(
                        object_id=source.id, object_type=source.type.value, name=source.name
                    ),
                    ObjectEvidence(
                        object_id=target.id, object_type=target.type.value, name=target.name
                    ),
                ],
                supporting_paths=paths,
                relationship_type_signature=sorted({edge.type.value for edge in edges}),
                analysis_mode=AnalysisMode.STRUCTURAL,
                assumptions=assumptions,
                unverified_conditions=list(evidence.rule.prerequisites),
                severity=Severity.UNASSESSED,
                severity_rationale=(
                    "The impact depends on current access or session context, which the imported "
                    "relationship does not establish."
                    if category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW
                    else "The impact depends on the target object and effective access-check "
                    "result, which are not established by the imported ACE record."
                ),
                confidence=Confidence.LIMITED,
                confidence_rationale=(
                    f"A typed {evidence.rule.relationship_type} relationship is present, but "
                    "its current applicability and effective result are unverified."
                ),
                priority=Priority.CONTEXT_REQUIRED,
                priority_rationale=(
                    "Confirm the reported access or session context, account state, and "
                    "business requirement before assigning urgency."
                    if category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW
                    else "Validate the ACE and affected object's business context before "
                    "assigning urgency."
                ),
                recommendations=[
                    _computer_relationship_recommendation(evidence.rule.relationship_type)
                    if category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW
                    else _acl_recommendation(evidence.rule.relationship_type)
                ],
                limitations=list(evidence.rule.limitations),
            )
        )
    return sorted(findings, key=lambda item: item.finding_id)


def _computer_relationship_recommendation(relationship_type: str) -> RemediationRecommendation:
    if relationship_type == "has_session":
        return RemediationRecommendation(
            action=(
                "Verify whether the reported session is current and review the computer's "
                "protections."
            ),
            why=(
                "A reported session can help prioritize exposure review, but the collection does "
                "not show that credentials or processes are accessible."
            ),
            inspect_before_change=(
                "Verify observation time, logon type, session state, endpoint protections, and "
                "whether the account is privileged."
            ),
            verification=(
                "Confirm session status through an authorized endpoint or directory review and "
                "collect a fresh dataset."
            ),
            operational_risks=(
                "Do not terminate sessions or disable accounts solely from a stale offline record."
            ),
        )
    if relationship_type == "allowed_to_delegate":
        return RemediationRecommendation(
            action=(
                "Verify the constrained-delegation target and narrow the configuration only "
                "through an approved process."
            ),
            why=(
                "The observed edge may describe delegation to a service on the target; it does "
                "not prove ticket issuance or the exact service scope."
            ),
            inspect_before_change=(
                "Verify msDS-AllowedToDelegateTo, the resolved SPN, protocol transition, account "
                "state, and service ownership."
            ),
            verification=(
                "After an approved change, collect a fresh export and review the delegation "
                "configuration with the service owner."
            ),
            operational_risks=(
                "Changing delegation can interrupt applications that depend on Kerberos SSO; "
                "confirm service dependencies first."
            ),
        )
    if relationship_type == "allowed_to_act":
        return RemediationRecommendation(
            action=(
                "Verify the target's resource-based delegation descriptor and remove entries "
                "only through an approved process."
            ),
            why=(
                "A current effective descriptor may allow the principal to act on behalf of "
                "users to the target service."
            ),
            inspect_before_change=(
                "Verify msDS-AllowedToActOnBehalfOfOtherIdentity, the exact principal SID, ACE "
                "type, and descriptor inheritance or protection."
            ),
            verification=(
                "After an approved change, collect a fresh export and review the target "
                "delegation descriptor with its owner."
            ),
            operational_risks=(
                "Changing resource-based delegation may disrupt services that rely on delegated "
                "authentication; confirm dependencies first."
            ),
        )
    names = {
        "admin_to": "local Administrators",
        "can_rdp": "Remote Desktop Users",
        "can_dcom": "Distributed COM Users",
        "can_ps_remote": "remote management",
        "allowed_to_delegate": "constrained delegation",
        "allowed_to_act": "resource-based delegation",
    }
    group = names.get(relationship_type, "computer access")
    return RemediationRecommendation(
        action=(
            f"Verify reported {group} membership and adjust it only through an approved process."
        ),
        why=(
            "The relationship may permit local or remote operations when current and applicable; "
            "it does not prove a usable access path."
        ),
        inspect_before_change=(
            "Verify current local group membership, nested membership resolution, local policy, "
            "service configuration, and the principal's effective token."
        ),
        verification=(
            "After an approved change, collect fresh computer relationship data and verify the "
            "intended access through an authorized review."
        ),
        operational_risks=(
            "Changing local group membership can disrupt administration or support workflows; "
            "confirm the owner and dependencies first."
        ),
    )


def _acl_recommendation(relationship_type: str) -> RemediationRecommendation:
    if relationship_type == "force_change_password":
        return RemediationRecommendation(
            action="Review this password-reset ACE and change it only through an approved process.",
            why=(
                "If applicable, the right permits a reset of the target account's password; the "
                "collection alone does not prove that the ACE is effective."
            ),
            inspect_before_change=(
                "Verify the current DACL, control-access-right GUID, ACE type, inheritance, deny "
                "entries, and principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and validate access using an "
                "authorized directory review."
            ),
            operational_risks=(
                "Password resets can interrupt user access or dependent services; coordinate with "
                "the account owner and service teams."
            ),
        )
    if relationship_type == "write_dacl":
        return RemediationRecommendation(
            action=(
                "Review this DACL modification ACE and change it only through an approved process."
            ),
            why=(
                "If effective, this right permits changing the target DACL and may allow further "
                "delegation; no subsequent change is established by this record."
            ),
            inspect_before_change=(
                "Verify the current DACL, ACE type, object-specific scope, inheritance, deny "
                "entries, and principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and review the target DACL and "
                "delegated access."
            ),
            operational_risks=(
                "Changing DACL entries can remove required administration or interrupt dependent "
                "services; confirm ownership and dependencies first."
            ),
        )
    if relationship_type == "write_owner":
        return RemediationRecommendation(
            action=(
                "Review this ownership-change ACE and change it only through an approved process."
            ),
            why=(
                "If effective, this right permits changing the target owner; the collection does "
                "not establish the permitted owner change or resulting access."
            ),
            inspect_before_change=(
                "Verify the current security descriptor, ACE type, inheritance, deny entries, "
                "and principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and review the owner and "
                "resulting access using an authorized directory review."
            ),
            operational_risks=(
                "Changing ownership can affect delegated control and administration; confirm "
                "the object's owner and dependencies first."
            ),
        )
    if relationship_type == "all_extended_rights":
        return RemediationRecommendation(
            action=(
                "Review this control-access ACE and narrow it only through an approved process."
            ),
            why=(
                "AllExtendedRights may include consequential control-access rights, but this "
                "record does not identify which are effective."
            ),
            inspect_before_change=(
                "Verify the specific object and extended-right GUIDs, ACE type, inheritance, deny "
                "entries, and principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and validate each intended "
                "control-access right through an authorized directory review."
            ),
            operational_risks=(
                "Narrowing control-access rights can disrupt delegated workflows; confirm the "
                "owner and required operations first."
            ),
        )
    if relationship_type == "dcsync_replication_rights":
        return RemediationRecommendation(
            action=(
                "Review the paired directory replication ACEs and narrow them only through an "
                "approved process."
            ),
            why=(
                "If both rights are effective on the domain naming context, they may permit "
                "replication operations; the imported records do not prove effective access."
            ),
            inspect_before_change=(
                "Verify both control-access GUIDs, the domain naming context, ACE type, "
                "inheritance, deny entries, and the principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and validate both rights through "
                "an authorized directory review."
            ),
            operational_risks=(
                "Removing replication rights from service principals can disrupt directory "
                "synchronization; verify ownership and dependencies first."
            ),
        )
    if relationship_type == "generic_write":
        return RemediationRecommendation(
            action="Review this property-write ACE and change it only through an approved process.",
            why=(
                "If applicable, GenericWrite can permit property or validated writes; this record "
                "does not identify the effective writable attributes."
            ),
            inspect_before_change=(
                "Verify the current DACL, object-specific and property-set scope, validated-write "
                "semantics, inheritance, deny entries, and principal's effective token."
            ),
            verification=(
                "After an approved change, collect a fresh export and verify the intended property "
                "writes through an authorized directory review."
            ),
            operational_risks=(
                "Removing property-write access can interrupt delegated administration or "
                "dependent workflows; confirm ownership first."
            ),
        )
    return RemediationRecommendation(
        action="Review the current ACE and remove it only through an approved change.",
        why=(
            "An applicable allow ACE can grant broad rights over the target object; this import "
            "alone does not establish that it does."
        ),
        inspect_before_change=(
            "Check the authoritative DACL, ACE type, object-specific restrictions, inheritance, "
            "deny entries, principal token, and object owner."
        ),
        verification=(
            "After an approved change, collect a fresh directory export and verify the ACE and "
            "intended access using an authorized access review."
        ),
        operational_risks=(
            "Removing broad rights can break delegated administration or dependent services; "
            "confirm ownership and dependencies first."
        ),
    )


def generate_privileged_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate findings for observed direct or nested privileged-group membership paths."""
    relationship_by_id = {item.id: item for item in dataset.relationships}
    findings: list[Finding] = []
    try:
        transitions = evaluate_membership_transitions(dataset)
    except RuleEvaluationError as exc:
        raise FindingGenerationError("privileged membership analysis was truncated") from exc
    for evidence in transitions:
        relationships = [relationship_by_id[item] for item in evidence.relationship_ids]
        finding = _privileged_group_finding(dataset, evidence, relationships)
        findings.append(finding)
    return sorted(findings, key=lambda item: item.finding_id)


def generate_primary_group_findings(dataset: DirectoryDataset) -> list[Finding]:
    """Generate findings for observed primary-group paths to recognized privileged groups."""
    relationship_by_id = {item.id: item for item in dataset.relationships}
    findings: list[Finding] = []
    try:
        transitions = evaluate_primary_group_transitions(dataset)
    except RuleEvaluationError as exc:
        raise FindingGenerationError("primary-group membership analysis was truncated") from exc
    for evidence in transitions:
        relationships = [relationship_by_id[item] for item in evidence.relationship_ids]
        finding = _privileged_group_finding(dataset, evidence, relationships)
        findings.append(finding)
    return sorted(findings, key=lambda item: item.finding_id)


def _privileged_group_finding(
    dataset: DirectoryDataset,
    evidence: RuleEvidence,
    relationships: list[Any],
) -> Finding:
    """Create a deterministic, explicitly qualified finding for one observed transition."""
    objects = {item.id: item for item in dataset.objects}
    member, group = objects[evidence.source_id], objects[evidence.target_id]
    is_primary_group = evidence.rule.rule_id == PRIMARY_GROUP_PRIVILEGED_RULE.rule_id
    canonical = json.dumps(
        {
            "rule_id": evidence.rule.rule_id,
            "rule_version": evidence.rule.version,
            "relationship_ids": evidence.relationship_ids,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if is_primary_group:
        lead_assumption = (
            "This chain begins with an observed primary_group record (for example SharpHound "
            "PrimaryGroupSID) and does not verify effective token construction."
        )
        title = (
            f"{'Direct' if len(relationships) == 1 else 'Nested'} "
            f"primary-group membership in {evidence.privilege_group}"
        )
        edge_desc = (
            "a direct primary_group record"
            if len(relationships) == 1
            else "a primary_group record with nested member_of edge(s)"
        )
        explanation = (
            f"The input contains {edge_desc} "
            f"to a group whose SID matches the well-known {evidence.privilege_group} group. "
            "Primary-group membership alone does not prove effective token construction, "
            "account enablement, or exploitability."
        )
        mode = AnalysisMode.STRUCTURAL
    else:
        lead_assumption = (
            "Every edge in this path is an observed direct membership record; nested membership "
            "is potential effective membership only."
            if len(relationships) > 1
            else "This edge is an observed direct membership record."
        )
        title = (
            f"{'Direct' if len(relationships) == 1 else 'Nested'} "
            f"membership in {evidence.privilege_group}"
        )
        explanation = (
            f"The input contains {'a direct' if len(relationships) == 1 else 'a nested'} member_of "
            f"membership path to a group whose SID matches the well-known "
            f"{evidence.privilege_group} group. This is evidence of potential "
            "administrative group membership, not proof that the account can obtain an active "
            "token or that the relationship is current."
        )
        mode = AnalysisMode.SEMANTICS_AWARE
    path_assumptions = [lead_assumption, *evidence.rule.prerequisites]
    edges = [
        RelationshipEvidence(
            relationship_id=relationship.id,
            source_id=relationship.source_id,
            target_id=relationship.target_id,
            relationship_type=relationship.type.value,
            provenance=(
                relationship.provenance.model_dump(mode="json", exclude_none=True)
                if relationship.provenance
                else None
            ),
        )
        for relationship in relationships
    ]
    path = PathEvidence(
        source_id=member.id,
        target_id=group.id,
        object_ids=[member.id, *(edge.target_id for edge in edges)],
        relationships=edges,
        length=len(edges),
        mode=mode,
        assumptions=path_assumptions,
    )
    return Finding(
        finding_id="LAT-" + hashlib.sha256(canonical).hexdigest()[:16],
        rule_id=evidence.rule.rule_id,
        rule_version=evidence.rule.version,
        category=FindingCategory.PRIVILEGED_GROUP_MEMBERSHIP,
        title=title,
        explanation=explanation,
        source_id=member.id,
        target_id=group.id,
        observed_objects=[
            ObjectEvidence(object_id=member.id, object_type=member.type.value, name=member.name),
            ObjectEvidence(object_id=group.id, object_type=group.type.value, name=group.name),
        ],
        supporting_paths=[path],
        relationship_type_signature=sorted({edge.relationship_type for edge in edges}),
        analysis_mode=mode,
        assumptions=path_assumptions,
        unverified_conditions=list(evidence.rule.prerequisites),
        severity=Severity.UNASSESSED,
        severity_rationale=(
            "The group is a well-known administrative group, but current membership and account "
            "state are not verified from the offline collection."
        ),
        confidence=Confidence.LIMITED,
        confidence_rationale=(
            "The input contains an exact relationship and recognized group SID; collection "
            "freshness and effective token state remain unknown."
        ),
        priority=Priority.CONTEXT_REQUIRED,
        priority_rationale=(
            "Validate the observed membership and its operational context before remediation."
        ),
        recommendations=[
            RemediationRecommendation(
                action=(
                    "Validate every current membership edge in the path and its owner; change it "
                    "only through "
                    "an approved change."
                ),
                why=(
                    "Membership in this well-known group can confer administrative authority "
                    "when active."
                ),
                inspect_before_change=(
                    "Check the authoritative group membership, account state, provenance, and "
                    "business owner."
                ),
                verification=(
                    "Obtain a fresh collection after any approved change and rerun the rule."
                ),
                operational_risks=(
                    "Removing membership can disrupt administration or dependent services."
                ),
            )
        ],
        limitations=list(evidence.rule.limitations),
    )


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
    for observation in evaluate_unmodeled_observations(dataset):
        warnings.append(
            f"Observed relationship {observation.relationship_id} "
            f"({observation.relationship_type}) is outside implemented rule scope: "
            f"{observation.reason}."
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
