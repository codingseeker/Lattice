"""Synthetic tests for the small, versioned AD membership rule catalogue."""

import json
from pathlib import Path

from typer.testing import CliRunner

from lattice.analysis import analyze_paths
from lattice.cli import app
from lattice.findings import (
    FindingCategory,
    build_report,
    generate_domain_trust_findings,
    generate_gpo_link_findings,
    generate_primary_group_findings,
    generate_privileged_findings,
)
from lattice.graph import build_graph
from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.rules import (
    DOMAIN_TRUST_RULE,
    GPO_LINK_SCOPE_RULE,
    PRIMARY_GROUP_PRIVILEGED_RULE,
    evaluate_all_extended_rights_permissions,
    evaluate_computer_relationships,
    evaluate_dcsync_permissions,
    evaluate_domain_trusts,
    evaluate_force_change_password_permissions,
    evaluate_generic_write_permissions,
    evaluate_gpo_link_scope,
    evaluate_membership_transitions,
    evaluate_primary_group_transitions,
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


def test_primary_group_privileged_rule_direct_and_nested_without_member_of_conflation(
    tmp_path: Path,
) -> None:
    user = "S-1-5-21-100-200-300-1001"
    computer = "S-1-5-21-100-200-300-2001"
    primary_nested = "SYN-PRIMARY-NESTED"
    domain_users = "S-1-5-21-100-200-300-513"
    schema_admins = "S-1-5-21-100-200-300-518"
    raw = {
        "schema_version": "1.0",
        "objects": [
            {"id": user, "type": "user", "name": "alice@example.test"},
            {"id": computer, "type": "computer", "name": "SRV01$"},
            {"id": primary_nested, "type": "group"},
            {"id": domain_users, "type": "group", "name": "Domain Users"},
            {"id": DOMAIN_ADMINS, "type": "group", "name": "Domain Admins"},
            {"id": schema_admins, "type": "group", "name": "Schema Admins"},
        ],
        "relationships": [
            {
                "id": "SYN-PG-DIRECT",
                "source_id": user,
                "target_id": DOMAIN_ADMINS,
                "type": "primary_group",
                "provenance": {"source_record_id": "PG-1", "source": "SharpHound users"},
            },
            {
                "id": "SYN-PG-COMP-NESTED",
                "source_id": computer,
                "target_id": primary_nested,
                "type": "primary_group",
            },
            {
                "id": "SYN-NESTED-MEMBER",
                "source_id": primary_nested,
                "target_id": schema_admins,
                "type": "member_of",
            },
            {
                "id": "SYN-PG-NONPRIV",
                "source_id": user,
                "target_id": domain_users,
                "type": "primary_group",
            },
        ],
    }
    validation = validate_value(raw)
    assert validation.valid and validation.data is not None
    dataset = validation.data

    # member_of privileged evaluation must not treat primary_group as member_of:
    # only the explicit group-to-Schema-Admins member_of edge appears here.
    assert [item.source_id for item in evaluate_membership_transitions(dataset)] == [primary_nested]
    assert [item.source_id for item in generate_privileged_findings(dataset)] == [primary_nested]

    pg_evidence = evaluate_primary_group_transitions(dataset)
    assert len(pg_evidence) == 2
    assert pg_evidence[0].rule == PRIMARY_GROUP_PRIVILEGED_RULE
    assert pg_evidence[0].source_id == user
    assert pg_evidence[0].relationship_ids == ("SYN-PG-DIRECT",)
    assert pg_evidence[1].source_id == computer
    assert pg_evidence[1].relationship_ids == ("SYN-PG-COMP-NESTED", "SYN-NESTED-MEMBER")
    assert evaluate_unmodeled_observations(dataset) == ()

    findings = generate_primary_group_findings(dataset)
    assert len(findings) == 2
    direct_finding = next(item for item in findings if item.source_id == user)
    nested_finding = next(item for item in findings if item.source_id == computer)
    assert direct_finding.relationship_type_signature == ["primary_group"]
    assert nested_finding.relationship_type_signature == ["member_of", "primary_group"]
    assert any("token" in item.lower() for item in direct_finding.limitations)

    source = tmp_path / "primary_group.json"
    source.write_text(json.dumps(raw), encoding="utf-8")
    analyze_res = CliRunner().invoke(
        app,
        ["analyze", str(source), "--source", computer, "--target", schema_admins],
    )
    assert analyze_res.exit_code == 0, analyze_res.output
    assert "Recognized primary-group privileged memberships: 2" in analyze_res.output
    assert "evidence=SYN-PG-COMP-NESTED,SYN-NESTED-MEMBER" in analyze_res.output

    # Semantics-aware mode excludes primary_group edges rather than conflating them with member_of.
    sem = analyze_paths(build_graph(dataset), user, [DOMAIN_ADMINS], mode="semantics-aware")
    assert sem.paths == ()
    assert any(item.relationship_id == "SYN-PG-DIRECT" for item in sem.excluded_relationships)


def test_primary_group_out_of_scope_endpoints_fail_closed_and_surface_unmodeled() -> None:
    bad_source = validate_value(
        {
            "schema_version": "1.0",
            "objects": [{"id": "G1", "type": "group"}, {"id": "G2", "type": "group"}],
            "relationships": [
                {"id": "PG-1", "source_id": "G1", "target_id": "G2", "type": "primary_group"}
            ],
        }
    )
    assert not bad_source.valid
    assert bad_source.errors[0].code == "invalid_relationship_endpoint_type"

    bad_target = validate_value(
        {
            "schema_version": "1.0",
            "objects": [{"id": "U1", "type": "user"}, {"id": "C1", "type": "computer"}],
            "relationships": [
                {"id": "PG-2", "source_id": "U1", "target_id": "C1", "type": "primary_group"}
            ],
        }
    )
    assert not bad_target.valid
    assert bad_target.errors[0].code == "invalid_relationship_endpoint_type"

    # Even if validation is bypassed via direct model construction, rule evaluation skips it
    # and unmodeled reporting surfaces it explicitly.
    bypassed = DirectoryDataset.model_validate(
        {
            "schema_version": "1.0",
            "objects": [{"id": "G1", "type": "group"}, {"id": DOMAIN_ADMINS, "type": "group"}],
            "relationships": [
                {
                    "id": "PG-BYPASS",
                    "source_id": "G1",
                    "target_id": DOMAIN_ADMINS,
                    "type": "primary_group",
                }
            ],
        }
    )
    assert evaluate_primary_group_transitions(bypassed) == ()
    unmodeled = evaluate_unmodeled_observations(bypassed)
    assert len(unmodeled) == 1
    assert unmodeled[0].relationship_id == "PG-BYPASS"
    assert "LATTICE-AD-PRIMARY-GROUP-PRIV-001" in unmodeled[0].reason


def test_gpo_link_scope_and_domain_trust_rules_and_analyze_cli(tmp_path: Path) -> None:
    raw = {
        "schema_version": "1.0",
        "objects": [
            {"id": "GPO-DOMAIN", "type": "gpo", "name": "Default Domain Policy"},
            {"id": "GPO-OU", "type": "gpo", "name": "Admin Workstation Policy"},
            {"id": "GPO-LOW", "type": "gpo", "name": "Unprivileged Policy"},
            {"id": "DOM-1", "type": "domain", "name": "CORP.TEST"},
            {"id": "DOM-2", "type": "domain", "name": "PARTNER.TEST"},
            {"id": "OU-PRIV", "type": "ou", "name": "Admin Hosts", "blocks_inheritance": False},
            {"id": "OU-LOW", "type": "ou", "name": "Regular Hosts"},
            {"id": "COMP-ADMIN", "type": "computer", "unconstrained_delegation": True},
            {"id": "USER-LOW", "type": "user"},
        ],
        "relationships": [
            {
                "id": "GPL-DOM",
                "source_id": "GPO-DOMAIN",
                "target_id": "DOM-1",
                "type": "gpo_link",
                "enforced": False,
            },
            {
                "id": "GPL-OU",
                "source_id": "GPO-OU",
                "target_id": "OU-PRIV",
                "type": "gpo_link",
                "enforced": True,
            },
            {
                "id": "CON-PRIV",
                "source_id": "OU-PRIV",
                "target_id": "COMP-ADMIN",
                "type": "contains",
            },
            {
                "id": "GPL-LOW",
                "source_id": "GPO-LOW",
                "target_id": "OU-LOW",
                "type": "gpo_link",
            },
            {
                "id": "CON-LOW",
                "source_id": "OU-LOW",
                "target_id": "USER-LOW",
                "type": "contains",
            },
            {
                "id": "TRUST-BIDIR",
                "source_id": "DOM-1",
                "target_id": "DOM-2",
                "type": "domain_trust",
                "trust_direction": "bidirectional",
                "trust_type": "forest",
                "sid_filtering_enabled": False,
            },
        ],
    }
    validated = validate_value(raw)
    assert validated.valid and validated.data is not None
    dataset = validated.data

    assert GPO_LINK_SCOPE_RULE in list_rules()
    assert DOMAIN_TRUST_RULE in list_rules()

    gpo_evidence = evaluate_gpo_link_scope(dataset)
    assert [(item.source_id, item.target_id) for item in gpo_evidence] == [
        ("GPO-DOMAIN", "DOM-1"),
        ("GPO-OU", "OU-PRIV"),
    ]
    assert gpo_evidence[1].privileged_object_ids == ("COMP-ADMIN",)
    assert gpo_evidence[1].containment_relationship_ids == ("CON-PRIV",)

    trust_evidence = evaluate_domain_trusts(dataset)
    assert len(trust_evidence) == 1
    assert trust_evidence[0].trust_direction == "bidirectional"
    assert trust_evidence[0].trust_type == "forest"
    assert trust_evidence[0].sid_filtering_enabled is False

    gpo_findings = generate_gpo_link_findings(dataset)
    assert len(gpo_findings) == 2
    assert all(item.category is FindingCategory.GPO_SCOPE_REVIEW for item in gpo_findings)
    assert all("WMI filter match" in item.explanation for item in gpo_findings)

    trust_findings = generate_domain_trust_findings(dataset)
    assert len(trust_findings) == 1
    assert trust_findings[0].category is FindingCategory.DOMAIN_TRUST_REVIEW
    assert "sid_filtering=disabled" in trust_findings[0].explanation

    dataset_file = tmp_path / "ou_gpo_trust.json"
    dataset_file.write_text(json.dumps(raw), encoding="utf-8")
    runner = CliRunner()
    human = runner.invoke(
        app, ["analyze", str(dataset_file), "--source", "GPO-OU", "--target", "COMP-ADMIN"]
    )
    assert human.exit_code == 0, human.output
    assert "Observed GPO links targeting domains or privileged OUs: 2" in human.output
    assert "Observed cross-domain trust relationships requiring review: 1" in human.output

    as_json = runner.invoke(
        app,
        ["--json", "analyze", str(dataset_file), "--source", "GPO-OU", "--target", "COMP-ADMIN"],
    )
    assert as_json.exit_code == 0, as_json.output
    payload = json.loads(as_json.stdout)
    assert len(payload["gpo_links"]) == 2
    assert len(payload["domain_trusts"]) == 1


def test_gpo_link_and_domain_trust_scope_validation_and_unmodeled_fail_closed() -> None:
    bad_blocks_inheritance = validate_value(
        {
            "schema_version": "1.0",
            "objects": [{"id": "DOM-1", "type": "domain", "blocks_inheritance": True}],
            "relationships": [],
        }
    )
    assert not bad_blocks_inheritance.valid
    assert bad_blocks_inheritance.errors[0].code == "invalid_property_scope"

    bad_enforced = validate_value(
        {
            "schema_version": "1.0",
            "objects": [{"id": "OU-1", "type": "ou"}, {"id": "U-1", "type": "user"}],
            "relationships": [
                {
                    "id": "CON-1",
                    "source_id": "OU-1",
                    "target_id": "U-1",
                    "type": "contains",
                    "enforced": True,
                }
            ],
        }
    )
    assert not bad_enforced.valid
    assert bad_enforced.errors[0].code == "invalid_property_scope"

    bypassed = DirectoryDataset.model_validate(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "U-1", "type": "user"},
                {"id": "OU-1", "type": "ou"},
                {"id": "DOM-1", "type": "domain"},
            ],
            "relationships": [
                {"id": "GPL-BYPASS", "source_id": "U-1", "target_id": "OU-1", "type": "gpo_link"},
                {
                    "id": "TRUST-SELF",
                    "source_id": "DOM-1",
                    "target_id": "DOM-1",
                    "type": "domain_trust",
                },
            ],
        }
    )
    assert evaluate_gpo_link_scope(bypassed) == ()
    assert evaluate_domain_trusts(bypassed) == ()
    unmodeled = evaluate_unmodeled_observations(bypassed)
    assert {item.relationship_id for item in unmodeled} == {"GPL-BYPASS", "TRUST-SELF"}
