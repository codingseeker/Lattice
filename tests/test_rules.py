"""Synthetic tests for the small, versioned AD membership rule catalogue."""

import json
from pathlib import Path

from typer.testing import CliRunner

from lattice.analysis import analyze_paths
from lattice.cli import app
from lattice.findings import (
    FindingCategory,
    build_report,
    generate_privileged_findings,
)
from lattice.graph import build_graph
from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.rules import (
    evaluate_all_extended_rights_permissions,
    evaluate_computer_relationships,
    evaluate_dcsync_permissions,
    evaluate_force_change_password_permissions,
    evaluate_generic_write_permissions,
    evaluate_membership_transitions,
    evaluate_unconstrained_delegation,
    evaluate_unmodeled_observations,
    evaluate_write_dacl_permissions,
    evaluate_write_owner_permissions,
    list_rules,
)

DOMAIN_ADMINS = "S-1-5-21-100-200-300-512"


def _dataset(target_id: str = DOMAIN_ADMINS) -> DirectoryDataset:
    result = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "S-1-5-21-100-200-300-1001", "type": "user", "name": "Synthetic User"},
                {"id": target_id, "type": "group", "name": "Synthetic Group"},
            ],
            "relationships": [
                {
                    "id": "SYN-DIRECT-MEMBERSHIP",
                    "source_id": "S-1-5-21-100-200-300-1001",
                    "target_id": target_id,
                    "type": "member_of",
                    "provenance": {"source": "synthetic SharpHound record"},
                }
            ],
        }
    )
    assert result.valid and result.data is not None
    return result.data


def test_rule_matches_exact_direct_membership_to_well_known_sid() -> None:
    dataset = _dataset()
    evidence = evaluate_membership_transitions(dataset)
    assert len(evidence) == 1
    assert evidence[0].rule.rule_id == "LATTICE-AD-MEMBERSHIP-PRIV-001"
    assert evidence[0].privilege_group == "Domain Admins"
    assert evidence[0].relationship_id == "SYN-DIRECT-MEMBERSHIP"


def test_rule_does_not_guess_privilege_from_untrusted_group_name() -> None:
    dataset = _dataset("not-a-domain-sid")
    assert evaluate_membership_transitions(dataset) == ()


def test_acl_edges_are_preserved_but_not_mislabeled_as_membership_findings() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["relationships"][0]["type"] = "generic_all"
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    result = analyze_paths(
        build_graph(dataset),
        "S-1-5-21-100-200-300-1001",
        [DOMAIN_ADMINS],
        mode="structural",
    )
    report = build_report(dataset, result)
    assert len(report.findings) == 1
    assert report.findings[0].category.value == "acl_permission_review"
    assert report.findings[0].rule_id == "LATTICE-AD-ACL-GENERIC-ALL-001"
    assert report.findings[0].rule_version == "1.0"
    assert "effective access" in report.findings[0].explanation
    filtered = analyze_paths(
        build_graph(dataset),
        "S-1-5-21-100-200-300-1001",
        [DOMAIN_ADMINS],
        mode="semantics-aware",
    )
    assert filtered.paths == ()
    assert [item.relationship_id for item in filtered.excluded_relationships] == [
        dataset.relationships[0].id
    ]


def test_force_change_password_rule_requires_a_user_target_and_cites_evidence() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["objects"].append({"id": "SYN-TARGET-USER", "type": "user"})
    raw["relationships"] = [
        {
            "id": "SYN-FORCE-CHANGE-PASSWORD",
            "source_id": "S-1-5-21-100-200-300-1001",
            "target_id": "SYN-TARGET-USER",
            "type": "force_change_password",
        }
    ]
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_force_change_password_permissions(dataset)
    assert len(evidence) == 1
    assert evidence[0].relationship_id == "SYN-FORCE-CHANGE-PASSWORD"
    result = analyze_paths(
        build_graph(dataset), evidence[0].source_id, [evidence[0].target_id], mode="structural"
    )
    report = build_report(dataset, result)
    finding = report.findings[0]
    assert finding.category.value == "acl_permission_review"
    assert finding.rule_id == "LATTICE-AD-ACL-FORCE-CHANGE-PASSWORD-001"
    assert (
        finding.supporting_paths[0].relationships[0].relationship_id == evidence[0].relationship_id
    )
    assert any("grants rather than denies" in item for item in finding.unverified_conditions)
    assert "does not establish effective access" in finding.explanation

    raw["objects"][-1]["type"] = "computer"
    computer_target = validate_value(raw)
    assert computer_target.valid and computer_target.data is not None
    assert len(evaluate_force_change_password_permissions(computer_target.data)) == 1

    raw["relationships"][0]["target_id"] = DOMAIN_ADMINS
    wrong_target = validate_value(raw)
    assert wrong_target.valid and wrong_target.data is not None
    assert evaluate_force_change_password_permissions(wrong_target.data) == ()


def test_write_dacl_rule_reports_potential_dacl_modification_with_evidence() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["relationships"][0]["type"] = "write_dacl"
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_write_dacl_permissions(dataset)
    assert len(evidence) == 1
    assert evidence[0].relationship_id == "SYN-DIRECT-MEMBERSHIP"
    result = analyze_paths(
        build_graph(dataset), evidence[0].source_id, [evidence[0].target_id], mode="structural"
    )
    finding = build_report(dataset, result).findings[0]
    assert finding.rule_id == "LATTICE-AD-ACL-WRITE-DACL-001"
    assert finding.relationship_type_signature == ["write_dacl"]
    assert (
        finding.supporting_paths[0].relationships[0].relationship_id == evidence[0].relationship_id
    )
    assert "may enable further" in finding.explanation
    assert any("grants rather than denies" in item for item in finding.unverified_conditions)


def test_write_owner_rule_reports_owner_change_without_claiming_resulting_access() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["relationships"][0]["type"] = "write_owner"
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_write_owner_permissions(dataset)
    assert len(evidence) == 1
    assert evidence[0].relationship_id == "SYN-DIRECT-MEMBERSHIP"
    finding = build_report(
        dataset,
        analyze_paths(
            build_graph(dataset), evidence[0].source_id, [evidence[0].target_id], mode="structural"
        ),
    ).findings[0]
    assert finding.rule_id == "LATTICE-AD-ACL-WRITE-OWNER-001"
    assert finding.relationship_type_signature == ["write_owner"]
    path_relationship = finding.supporting_paths[0].relationships[0].relationship_id
    assert path_relationship == evidence[0].relationship_id
    assert "changing the target object's owner" in finding.explanation
    assert "resulting DACL change" in finding.explanation
    assert any("grants rather than denies" in item for item in finding.unverified_conditions)

    raw["relationships"][0]["type"] = "write_dacl"
    other_right = validate_value(raw)
    assert other_right.valid and other_right.data is not None
    assert evaluate_write_owner_permissions(other_right.data) == ()


def test_all_extended_rights_rule_does_not_infer_specific_effective_right() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["relationships"][0]["type"] = "all_extended_rights"
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_all_extended_rights_permissions(dataset)
    assert len(evidence) == 1
    assert evidence[0].relationship_id == "SYN-DIRECT-MEMBERSHIP"
    finding = build_report(
        dataset,
        analyze_paths(
            build_graph(dataset), evidence[0].source_id, [evidence[0].target_id], mode="structural"
        ),
    ).findings[0]
    assert finding.rule_id == "LATTICE-AD-ACL-ALL-EXTENDED-RIGHTS-001"
    assert finding.relationship_type_signature == ["all_extended_rights"]
    assert "does not identify which rights are effective" in finding.explanation
    assert any("grants rather than denies" in item for item in finding.unverified_conditions)

    raw["relationships"][0]["type"] = "write_owner"
    other_right = validate_value(raw)
    assert other_right.valid and other_right.data is not None
    assert evaluate_all_extended_rights_permissions(other_right.data) == ()


def test_dcsync_requires_both_typed_rights_for_same_principal_and_domain() -> None:
    principal = "S-1-5-21-100-200-300-1001"
    domain = "S-1-5-21-100-200-300"
    relationships: list[dict[str, object]] = [
        {
            "id": "SYN-GET-CHANGES",
            "source_id": principal,
            "target_id": domain,
            "type": "dcsync_get_changes",
            "provenance": {"source_record_id": "ACE-1", "source": "synthetic"},
        },
        {
            "id": "SYN-GET-CHANGES-ALL",
            "source_id": principal,
            "target_id": domain,
            "type": "dcsync_get_changes_all",
            "provenance": {"source_record_id": "ACE-2", "source": "synthetic"},
        },
    ]
    raw: dict[str, object] = {
        "schema_version": "1.0",
        "objects": [
            {"id": principal, "type": "user", "name": "Synthetic Replication Principal"},
            {"id": domain, "type": "domain", "name": "example.test"},
            {"id": "SYN-OTHER-PRINCIPAL", "type": "group"},
        ],
        "relationships": relationships,
    }
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_dcsync_permissions(dataset)
    assert len(evidence) == 1
    assert set(evidence[0].relationship_ids) == {"SYN-GET-CHANGES", "SYN-GET-CHANGES-ALL"}

    finding = build_report(
        dataset,
        analyze_paths(build_graph(dataset), principal, [domain], mode="structural"),
    ).findings[0]
    assert finding.rule_id == "LATTICE-AD-ACL-DCSYNC-RIGHTS-001"
    assert finding.relationship_type_signature == [
        "dcsync_get_changes",
        "dcsync_get_changes_all",
    ]
    assert {path.relationships[0].relationship_id for path in finding.supporting_paths} == set(
        evidence[0].relationship_ids
    )
    assert "do not establish effective replication" in finding.explanation
    assert any("both rights pass" in item for item in finding.unverified_conditions)

    relationships.pop()
    one_right = validate_value(raw)
    assert one_right.valid and one_right.data is not None
    assert evaluate_dcsync_permissions(one_right.data) == ()

    relationships.append(
        {
            "id": "SYN-OTHER-PRINCIPAL-GET-CHANGES-ALL",
            "source_id": "SYN-OTHER-PRINCIPAL",
            "target_id": domain,
            "type": "dcsync_get_changes_all",
        }
    )
    split_principals = validate_value(raw)
    assert split_principals.valid and split_principals.data is not None
    assert evaluate_dcsync_permissions(split_principals.data) == ()


def test_computer_access_and_session_rules_create_qualified_review_findings() -> None:
    principal = "SYN-USER-1100"
    computer = "SYN-COMPUTER-2200"
    relationship_types = (
        "admin_to",
        "can_rdp",
        "can_dcom",
        "can_ps_remote",
        "has_session",
        "allowed_to_delegate",
        "allowed_to_act",
    )
    raw = {
        "schema_version": "1.0",
        "objects": [
            {"id": principal, "type": "user", "name": "Synthetic User"},
            {"id": computer, "type": "computer", "name": "SYN-PC"},
        ],
        "relationships": [
            {
                "id": f"SYN-{relationship_type.upper()}",
                "source_id": principal,
                "target_id": computer,
                "type": relationship_type,
                "provenance": {"source": "synthetic SharpHound relationship"},
            }
            for relationship_type in relationship_types
        ],
    }
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_computer_relationships(dataset)
    assert {item.rule.relationship_type for item in evidence} == set(relationship_types)
    report = build_report(
        dataset,
        analyze_paths(build_graph(dataset), principal, [computer], mode="structural"),
    )
    findings = [
        item
        for item in report.findings
        if item.category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW
    ]
    assert len(findings) == len(relationship_types)
    assert {item.rule_id for item in findings} == {item.rule.rule_id for item in evidence}
    assert {
        item.supporting_paths[0].relationships[0].relationship_type for item in findings
    } == set(relationship_types)
    assert all(item.severity.value == "unassessed" for item in findings)
    assert all(
        "does not validate an attack transition" in " ".join(item.limitations) for item in findings
    )


def test_generic_write_rule_preserves_property_scope_uncertainty() -> None:
    raw = _dataset().model_dump(mode="json")
    raw["relationships"][0]["type"] = "generic_write"
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_generic_write_permissions(dataset)
    assert len(evidence) == 1
    result = analyze_paths(
        build_graph(dataset), evidence[0].source_id, [evidence[0].target_id], mode="structural"
    )
    finding = build_report(dataset, result).findings[0]
    assert finding.rule_id == "LATTICE-AD-ACL-GENERIC-WRITE-001"
    assert finding.supporting_paths[0].relationships[0].relationship_type == "generic_write"
    assert "attributes" in finding.explanation
    assert any(
        "property-write or validated-write" in item for item in finding.unverified_conditions
    )


def test_rule_follows_nested_membership_with_ordered_evidence_and_cycles() -> None:
    direct = _dataset()
    member_id = direct.objects[0].id
    nested_group = "SYN-NESTED-GROUP"
    raw = direct.model_dump(mode="json")
    raw["objects"].append({"id": nested_group, "type": "group"})
    raw["relationships"] = [
        {
            "id": "SYN-USER-IN-NESTED",
            "source_id": member_id,
            "target_id": nested_group,
            "type": "member_of",
        },
        {
            "id": "SYN-NESTED-IN-ADMIN",
            "source_id": nested_group,
            "target_id": DOMAIN_ADMINS,
            "type": "member_of",
        },
        {
            "id": "SYN-CYCLE",
            "source_id": nested_group,
            "target_id": nested_group,
            "type": "member_of",
        },
    ]
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data
    evidence = evaluate_membership_transitions(dataset)
    user_evidence = next(item for item in evidence if item.source_id == member_id)
    assert user_evidence.relationship_ids == ("SYN-USER-IN-NESTED", "SYN-NESTED-IN-ADMIN")
    finding = generate_privileged_findings(dataset)[0]
    assert finding.rule_id == "LATTICE-AD-MEMBERSHIP-PRIV-001"
    assert finding.rule_version == "1.0"
    assert finding.supporting_paths[0].object_ids == [member_id, nested_group, DOMAIN_ADMINS]
    assert finding.supporting_paths[0].length == 2
    assert "Nested membership" in " ".join(finding.limitations)


def test_report_explains_privileged_membership_with_prerequisites_and_limits() -> None:
    dataset = _dataset()
    result = analyze_paths(
        build_graph(dataset),
        "S-1-5-21-100-200-300-1001",
        [DOMAIN_ADMINS],
        mode="semantics-aware",
    )
    report = build_report(dataset, result)
    finding = next(
        item
        for item in report.findings
        if item.category is FindingCategory.PRIVILEGED_GROUP_MEMBERSHIP
    )
    assert finding.severity.value == "unassessed"
    assert finding.supporting_paths[0].relationships[0].relationship_id == "SYN-DIRECT-MEMBERSHIP"
    assert any("current, direct membership" in item for item in finding.unverified_conditions)
    assert any("Nested membership" in item for item in finding.limitations)


def test_rules_cli_lists_and_explains_implemented_rule() -> None:
    runner = CliRunner()
    rule = list_rules()[0]
    listed = runner.invoke(app, ["rules", "list"])
    shown = runner.invoke(app, ["rules", "show", rule.rule_id])
    assert listed.exit_code == 0 and rule.rule_id in listed.output
    assert shown.exit_code == 0 and "Prerequisites:" in shown.output
    assert runner.invoke(app, ["rules", "show", "UNKNOWN"]).exit_code == 2


def test_rule_catalogue_has_unique_ids_and_complete_qualification_metadata() -> None:
    rules = list_rules()
    assert len({rule.rule_id for rule in rules}) == len(rules)
    for rule in rules:
        assert rule.rule_id.startswith("LATTICE-")
        assert rule.version
        assert rule.required_evidence
        assert rule.prerequisites
        assert rule.limitations
        assert rule.security_implication
        assert rule.reference.startswith("https://")


def test_group_session_is_retained_but_outside_session_rule_scope(tmp_path: Path) -> None:
    group, computer = "SYN-GROUP-SESSION", "SYN-COMPUTER-SESSION"
    raw = {
        "schema_version": "1.0",
        "objects": [
            {"id": group, "type": "group"},
            {"id": computer, "type": "computer"},
        ],
        "relationships": [
            {
                "id": "SYN-GROUP-SESSION-EDGE",
                "source_id": group,
                "target_id": computer,
                "type": "has_session",
            }
        ],
    }
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data

    assert evaluate_computer_relationships(dataset) == ()
    unmodeled = evaluate_unmodeled_observations(dataset)
    assert len(unmodeled) == 1
    assert unmodeled[0].relationship_type == "has_session"
    assert "source scope" in unmodeled[0].reason
    assert "no computer-relationship finding" in unmodeled[0].reason

    report = build_report(
        dataset,
        analyze_paths(build_graph(dataset), group, [computer], mode="structural"),
    )
    assert not any(
        item.category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW for item in report.findings
    )
    assert any("outside implemented rule scope" in item for item in report.warnings)

    session_rule = next(rule for rule in list_rules() if rule.relationship_type == "has_session")
    assert session_rule.version == "1.1"
    assert "group" not in session_rule.source_types

    source = tmp_path / "group_session.json"
    source.write_text(json.dumps(raw), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["analyze", str(source), "--source", group, "--target", computer],
    )
    assert result.exit_code == 0, result.output
    assert "outside implemented rule scope: 1" in result.output
    assert "no computer-relationship finding was generated" in result.output


def test_nested_privileged_membership_reports_the_full_evidence_chain(tmp_path: Path) -> None:
    raw = _dataset().model_dump(mode="json")
    member_id = raw["objects"][0]["id"]
    nested_group = "SYN-NESTED-EVIDENCE-GROUP"
    raw["objects"].append({"id": nested_group, "type": "group"})
    raw["relationships"] = [
        {
            "id": "SYN-USER-IN-NESTED-EVIDENCE",
            "source_id": member_id,
            "target_id": nested_group,
            "type": "member_of",
        },
        {
            "id": "SYN-NESTED-EVIDENCE-IN-ADMIN",
            "source_id": nested_group,
            "target_id": DOMAIN_ADMINS,
            "type": "member_of",
        },
    ]
    source = tmp_path / "nested_evidence.json"
    source.write_text(json.dumps(raw), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["analyze", str(source), "--source", member_id, "--target", DOMAIN_ADMINS],
    )
    assert result.exit_code == 0, result.output
    assert "evidence=SYN-USER-IN-NESTED-EVIDENCE,SYN-NESTED-EVIDENCE-IN-ADMIN" in result.output


def test_analyze_reports_unconstrained_delegation_property_findings(tmp_path: Path) -> None:
    user, group = "SYN-DELEGATED-USER", "SYN-DELEGATED-GROUP"
    raw = {
        "schema_version": "1.0",
        "objects": [
            {"id": user, "type": "user", "unconstrained_delegation": True},
            {"id": group, "type": "group"},
        ],
        "relationships": [
            {
                "id": "SYN-DELEGATED-MEMBERSHIP",
                "source_id": user,
                "target_id": group,
                "type": "member_of",
            }
        ],
    }
    source = tmp_path / "unconstrained.json"
    source.write_text(json.dumps(raw), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["analyze", str(source), "--source", user, "--target", group],
    )
    assert result.exit_code == 0, result.output
    assert "Observed unconstrained-delegation properties requiring review: 1" in result.output
    assert "LATTICE-AD-DELEGATION-UNCONSTRAINED-001" in result.output
    assert "property=unconstrained_delegation=true" in result.output


def test_computer_relationship_priority_wording_is_not_ace_specific() -> None:
    user, computer = "SYN-COMPUTER-CONTEXT-USER", "SYN-COMPUTER-CONTEXT-TARGET"
    validation = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": user, "type": "user"},
                {"id": computer, "type": "computer"},
            ],
            "relationships": [
                {
                    "id": "SYN-ADMIN-TO-CONTEXT",
                    "source_id": user,
                    "target_id": computer,
                    "type": "admin_to",
                }
            ],
        }
    )
    assert validation.valid and validation.data is not None
    dataset = validation.data
    report = build_report(
        dataset,
        analyze_paths(build_graph(dataset), user, [computer], mode="structural"),
    )
    finding = next(
        item
        for item in report.findings
        if item.category is FindingCategory.COMPUTER_RELATIONSHIP_REVIEW
    )
    assert "ACE" not in finding.priority_rationale
    assert "session context" in finding.priority_rationale


def test_unconstrained_delegation_evidence_is_sorted_by_object_id() -> None:
    validation = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "SYN-DELEGATED-Z", "type": "user", "unconstrained_delegation": True},
                {"id": "SYN-DELEGATED-A", "type": "computer", "unconstrained_delegation": True},
            ],
            "relationships": [],
        }
    )
    assert validation.valid and validation.data is not None
    evidence = evaluate_unconstrained_delegation(validation.data)
    assert [item.object_id for item in evidence] == ["SYN-DELEGATED-A", "SYN-DELEGATED-Z"]
