"""Deterministic machine-readable documents for the global ``--json`` mode.

These helpers only serialize values that another layer already computed. They
do not add findings, infer confidence, or alter evidence. Every document is a
plain dictionary so the CLI can emit it with the existing stable JSON writer.
"""

from __future__ import annotations

from typing import Any

from lattice.analysis import AnalysisPath, AnalysisResult
from lattice.findings import Finding
from lattice.input import Diagnostic, ValidationResult
from lattice.rules import (
    DomainTrustEvidence,
    GpoLinkEvidence,
    PermissionEvidence,
    PropertyEvidence,
    RuleEvidence,
    SecurityRule,
    UnmodeledObservation,
)


def rule_document(rule: SecurityRule) -> dict[str, Any]:
    """Serialize one versioned rule without omitting its qualification metadata."""
    return {
        "rule_id": rule.rule_id,
        "version": rule.version,
        "title": rule.title,
        "source_types": list(rule.source_types),
        "target_type": rule.target_type,
        "relationship_type": rule.relationship_type,
        "direction": rule.direction,
        "required_evidence": list(rule.required_evidence),
        "target_rids": list(rule.target_rids),
        "prerequisites": list(rule.prerequisites),
        "limitations": list(rule.limitations),
        "security_implication": rule.security_implication,
        "reference": rule.reference,
    }


def rules_list_document(rules: tuple[SecurityRule, ...]) -> dict[str, Any]:
    return {"command": "rules_list", "rules": [rule_document(rule) for rule in rules]}


def rules_show_document(rule: SecurityRule) -> dict[str, Any]:
    return {"command": "rules_show", "rule": rule_document(rule)}


def diagnostic_document(diagnostic: Diagnostic) -> dict[str, str]:
    return {
        "code": diagnostic.code,
        "severity": diagnostic.severity,
        "location": diagnostic.location,
        "message": diagnostic.message,
    }


def validation_document(result: ValidationResult) -> dict[str, Any]:
    data = result.data
    return {
        "command": "validate",
        "valid": result.valid,
        "schema_version": data.schema_version if data is not None else None,
        "objects": len(data.objects) if data is not None else 0,
        "relationships": len(data.relationships) if data is not None else 0,
        "errors": [diagnostic_document(item) for item in result.errors],
        "warnings": [diagnostic_document(item) for item in result.warnings],
    }


def transition_document(evidence: RuleEvidence) -> dict[str, Any]:
    return {
        "rule_id": evidence.rule.rule_id,
        "rule_version": evidence.rule.version,
        "relationship_type": evidence.rule.relationship_type,
        "source_id": evidence.source_id,
        "target_id": evidence.target_id,
        "privilege_group": evidence.privilege_group,
        "relationship_ids": list(evidence.relationship_ids),
    }


def permission_document(evidence: PermissionEvidence) -> dict[str, Any]:
    return {
        "rule_id": evidence.rule.rule_id,
        "rule_version": evidence.rule.version,
        "relationship_type": evidence.rule.relationship_type,
        "source_id": evidence.source_id,
        "target_id": evidence.target_id,
        "relationship_id": evidence.relationship_id,
        "additional_relationship_ids": list(evidence.additional_relationship_ids),
        "relationship_ids": list(evidence.relationship_ids),
    }


def property_document(evidence: PropertyEvidence) -> dict[str, Any]:
    return {
        "rule_id": evidence.rule.rule_id,
        "rule_version": evidence.rule.version,
        "object_id": evidence.object_id,
        "property_name": evidence.property_name,
    }


def gpo_link_document(evidence: GpoLinkEvidence) -> dict[str, Any]:
    return {
        "rule_id": evidence.rule.rule_id,
        "rule_version": evidence.rule.version,
        "relationship_id": evidence.relationship_id,
        "source_id": evidence.source_id,
        "target_id": evidence.target_id,
        "target_type": evidence.target_type,
        "enforced": evidence.enforced,
        "blocks_inheritance": evidence.blocks_inheritance,
        "privileged_object_ids": list(evidence.privileged_object_ids),
        "containment_relationship_ids": list(evidence.containment_relationship_ids),
    }


def domain_trust_document(evidence: DomainTrustEvidence) -> dict[str, Any]:
    return {
        "rule_id": evidence.rule.rule_id,
        "rule_version": evidence.rule.version,
        "relationship_id": evidence.relationship_id,
        "source_id": evidence.source_id,
        "target_id": evidence.target_id,
        "trust_direction": evidence.trust_direction,
        "trust_type": evidence.trust_type,
        "sid_filtering_enabled": evidence.sid_filtering_enabled,
    }


def unmodeled_document(observation: UnmodeledObservation) -> dict[str, Any]:
    return {
        "relationship_id": observation.relationship_id,
        "relationship_type": observation.relationship_type,
        "source_id": observation.source_id,
        "target_id": observation.target_id,
        "reason": observation.reason,
    }


def path_document(path: AnalysisPath) -> dict[str, Any]:
    interpretation = path.interpretation
    return {
        "source_id": path.source_id,
        "target_id": path.target_id,
        "object_ids": list(path.object_ids),
        "relationship_ids": [edge.relationship_id for edge in path.relationships],
        "length": path.length,
        "mode": path.mode.value,
        "assumptions": list(path.assumptions),
        "relationships": [
            {
                "relationship_id": edge.relationship_id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "relationship_type": edge.relationship_type,
                "provenance": edge.provenance,
            }
            for edge in path.relationships
        ],
        "interpretation": {
            "structurally_connected": interpretation.structurally_connected,
            "membership_context": interpretation.membership_context.value,
            "security_transition": interpretation.security_transition.value,
            "environment": interpretation.environment.value,
            "unknown_conditions": list(interpretation.unknown_conditions),
        },
    }


def analysis_document(
    result: AnalysisResult,
    *,
    transitions: tuple[RuleEvidence, ...],
    primary_group_transitions: tuple[RuleEvidence, ...] = (),
    permissions: tuple[PermissionEvidence, ...],
    computer_relationships: tuple[PermissionEvidence, ...],
    unconstrained_delegation: tuple[PropertyEvidence, ...],
    gpo_links: tuple[GpoLinkEvidence, ...] = (),
    domain_trusts: tuple[DomainTrustEvidence, ...] = (),
    unmodeled: tuple[UnmodeledObservation, ...],
) -> dict[str, Any]:
    """Serialize the same evidence the human-readable analyze summary prints."""
    return {
        "command": "analyze",
        "mode": result.mode.value,
        "source_id": result.source_id,
        "requested_targets": list(result.requested_targets),
        "membership_transitions": [transition_document(item) for item in transitions],
        "primary_group_transitions": [
            transition_document(item) for item in primary_group_transitions
        ],
        "acl_permissions": [permission_document(item) for item in permissions],
        "computer_relationships": [permission_document(item) for item in computer_relationships],
        "unconstrained_delegation": [property_document(item) for item in unconstrained_delegation],
        "gpo_links": [gpo_link_document(item) for item in gpo_links],
        "domain_trusts": [domain_trust_document(item) for item in domain_trusts],
        "unmodeled_observations": [unmodeled_document(item) for item in unmodeled],
        "paths": [path_document(item) for item in result.paths],
        "known_omitted_candidates": [
            path_document(item) for item in result.known_omitted_candidates
        ],
        "unreachable_targets": list(result.unreachable_targets),
        "unresolved_targets": list(result.unresolved_targets),
        "excluded_relationships": [
            {
                "relationship_id": item.relationship_id,
                "source_id": item.source_id,
                "target_id": item.target_id,
                "relationship_type": item.relationship_type,
                "reason": item.reason,
            }
            for item in result.excluded_relationships
        ],
        "complete": result.complete,
        "truncated": result.truncated,
        "stop_reason": result.stop_reason,
        "expanded_relationships": result.expanded_relationships,
        "max_path_length": result.max_path_length,
        "max_paths": result.max_paths,
        "max_expansions": result.max_expansions,
    }


def finding_summary_document(
    finding: Finding, *, status: str, suppression_expired: bool
) -> dict[str, Any]:
    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "source_id": finding.source_id,
        "target_id": finding.target_id,
        "status": status,
        "suppression_expired": suppression_expired,
    }


def findings_document(
    *,
    dataset: str,
    findings: list[dict[str, Any]],
    total: int,
    unmodeled: tuple[UnmodeledObservation, ...],
    filters: dict[str, str | None],
) -> dict[str, Any]:
    return {
        "command": "findings",
        "dataset": dataset,
        "finding_count": total,
        "match_count": len(findings),
        "filters": filters,
        "findings": findings,
        "unmodeled_observations": [unmodeled_document(item) for item in unmodeled],
    }


def finding_detail_document(
    finding: Finding,
    *,
    dataset: str,
    annotation: object,
    status: str,
    suppression_expired: bool,
) -> dict[str, Any]:
    document = finding.model_dump(mode="json")
    document.update(
        {
            "command": "show",
            "dataset": dataset,
            "annotation": annotation if isinstance(annotation, dict) else {},
            "status": status,
            "suppression_expired": suppression_expired,
        }
    )
    return document
