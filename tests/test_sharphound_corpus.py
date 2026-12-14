"""Realistic synthetic SharpHound v6 multi-file corpus and end-to-end workflow tests."""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.cli import app
from lattice.sharphound import import_collection

UTF8_BOM = b"\xef\xbb\xbf"

USER_MIXED_CASE = "s-1-5-21-100-200-300-1001"
USER_TWO = "S-1-5-21-100-200-300-1002"
COMPUTER_ONE = "S-1-5-21-100-200-300-2001"
DOMAIN_ADMINS = "S-1-5-21-100-200-300-512"
DOMAIN_USERS = "S-1-5-21-100-200-300-513"
DOMAIN_COMPUTERS = "S-1-5-21-100-200-300-515"
NESTED_GROUP = "S-1-5-21-100-200-300-3001"
UNRESOLVED_GROUP = "S-1-5-21-999-888-777-512"
UNRESOLVED_USER = "S-1-5-21-999-888-777-1105"


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _bom_json(payload: Mapping[str, object]) -> bytes:
    return UTF8_BOM + json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _build_corpus_snapshot_one(archive_path: Path) -> Path:
    users_payload: dict[str, object] = {
        "meta": {"type": "users", "version": 6, "collected": "2026-12-01T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": USER_MIXED_CASE,
                "ObjectType": "USER",
                "PrimaryGroupSID": DOMAIN_USERS,
                "Properties": {"name": "Alice@Example.TEST", "unconstraineddelegation": False},
                "AllowedToDelegate": None,
                "Aces": None,
            },
            {
                "ObjectIdentifier": USER_TWO,
                "ObjectType": "user",
                # Missing Properties and PrimaryGroupSID=null are normal SharpHound omissions.
                "PrimaryGroupSID": None,
                "Aces": [
                    {
                        "PrincipalSID": UNRESOLVED_USER,
                        "PrincipalType": "User",
                        "RightName": "genericall",
                        "IsInherited": False,
                    },
                    None,  # Counted cleanly in invalid_records without crashing import.
                ],
            },
        ],
    }
    groups_payload: dict[str, object] = {
        "meta": {"type": "groups", "version": 6, "collected": "2026-12-01T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": NESTED_GROUP,
                "ObjectType": "Group",
                "Properties": {"name": "Ops-Nested@Example.TEST"},
                "Members": [
                    {"MemberId": USER_MIXED_CASE, "MemberType": "USER"},
                    {
                        "MemberId": "   ",
                        "MemberType": "User",
                    },  # Whitespace-only -> invalid_records.
                ],
                "Aces": [],
            },
            {
                "ObjectIdentifier": DOMAIN_ADMINS,
                "ObjectType": "group",
                "Properties": {"name": "Domain Admins@Example.TEST"},
                "Members": [
                    {"MemberId": NESTED_GROUP, "MemberType": "Group"},
                ],
            },
            {
                "ObjectIdentifier": DOMAIN_USERS,
                "ObjectType": "group",
                "Members": None,
            },
        ],
    }
    computers_payload: dict[str, object] = {
        "meta": {"type": "computers", "version": 6, "collected": "2026-12-01T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": COMPUTER_ONE,
                "ObjectType": "Computer",
                "PrimaryGroupSID": DOMAIN_COMPUTERS,
                "AllowedToAct": None,
                "LocalAdmins": {"Collected": True, "Results": None, "FailureReason": None},
                "Sessions": {"Collected": True, "Results": []},
            }
        ],
    }
    # Empty category array is valid in SharpHound exports.
    domains_payload: dict[str, object] = {
        "meta": {"type": "domains", "version": 6, "collected": "2026-12-01T10:00:00Z"},
        "data": [],
    }
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("20261201_users.json", _bom_json(users_payload))
        archive.writestr("20261201_groups.json", _bom_json(groups_payload))
        archive.writestr("20261201_computers.json", _bom_json(computers_payload))
        archive.writestr("20261201_domains.json", _bom_json(domains_payload))
    return archive_path


def _build_corpus_snapshot_two(archive_path: Path) -> Path:
    """Second snapshot with membership drift, primary-group escalation, and new session."""
    users_payload: dict[str, object] = {
        "meta": {"type": "users", "version": 6, "collected": "2026-12-02T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": USER_MIXED_CASE,
                "ObjectType": "User",
                # Primary group drifted from Domain Users to Domain Admins.
                "PrimaryGroupSID": DOMAIN_ADMINS,
                "Properties": {"name": "Alice@Example.TEST", "unconstraineddelegation": False},
            },
            {
                "ObjectIdentifier": USER_TWO,
                "ObjectType": "user",
                "PrimaryGroupSID": UNRESOLVED_GROUP,
            },
        ],
    }
    groups_payload: dict[str, object] = {
        "meta": {"type": "groups", "version": 6, "collected": "2026-12-02T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": NESTED_GROUP,
                "ObjectType": "group",
                "Properties": {"name": "Ops-Nested@Example.TEST"},
                # Added USER_TWO, removed USER_MIXED_CASE explicit member_of.
                "Members": [
                    {"MemberId": USER_TWO, "MemberType": "User"},
                ],
            },
            {
                "ObjectIdentifier": DOMAIN_ADMINS,
                "ObjectType": "group",
                "Properties": {"name": "Domain Admins@Example.TEST"},
                "Members": [
                    {"MemberId": NESTED_GROUP, "MemberType": "Group"},
                ],
            },
        ],
    }
    computers_payload: dict[str, object] = {
        "meta": {"type": "computers", "version": 6, "collected": "2026-12-02T10:00:00Z"},
        "data": [
            {
                "ObjectIdentifier": COMPUTER_ONE,
                "ObjectType": "computer",
                "PrimaryGroupSID": DOMAIN_COMPUTERS,
                "Sessions": {
                    "Collected": True,
                    "Results": [{"UserSID": USER_MIXED_CASE, "ComputerSID": COMPUTER_ONE}],
                },
            }
        ],
    }
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("20261202_users.json", _bom_json(users_payload))
        archive.writestr("20261202_groups.json", _bom_json(groups_payload))
        archive.writestr("20261202_computers.json", _bom_json(computers_payload))
    return archive_path


def test_partial_bom_export_handles_null_optional_lists_and_unresolved_sids(
    tmp_path: Path,
) -> None:
    partial_zip = tmp_path / "partial_bom.zip"
    users = {
        "meta": {"type": "users", "version": 6},
        "data": [
            {
                "ObjectIdentifier": USER_MIXED_CASE,
                "ObjectType": "USER",
                "PrimaryGroupSID": UNRESOLVED_GROUP,
                "Aces": None,
                "AllowedToDelegate": None,
            }
        ],
    }
    groups = {
        "meta": {"type": "groups", "version": 6},
        "data": [],
    }
    with zipfile.ZipFile(partial_zip, "w") as archive:
        archive.writestr("partial_users.json", _bom_json(users))
        archive.writestr("partial_groups.json", _bom_json(groups))

    imported = import_collection(partial_zip)
    assert imported.metadata["invalid_records"] == 0
    assert imported.metadata["categories"] == "groups,users"
    assert {obj.id: obj.type.value for obj in imported.dataset.objects} == {
        USER_MIXED_CASE: "user",
        UNRESOLVED_GROUP: "group",
    }
    assert len(imported.dataset.relationships) == 1
    assert imported.dataset.relationships[0].type.value == "primary_group"


def test_realistic_corpus_multi_snapshot_drift_compare_export_and_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0

    snap1_zip = _build_corpus_snapshot_one(tmp_path / "corp_v1.zip")
    snap2_zip = _build_corpus_snapshot_two(tmp_path / "corp_v2.zip")

    imp1 = json.loads(
        runner.invoke(app, ["--json", "import", str(snap1_zip), "--dataset", "corp"]).stdout
    )
    imp2 = json.loads(
        runner.invoke(app, ["--json", "import", str(snap2_zip), "--dataset", "corp"]).stdout
    )
    snp1 = imp1["snapshot_id"]
    snp2 = imp2["snapshot_id"]

    inspected_one = json.loads(
        runner.invoke(app, ["--json", "inspect", "--dataset", imp1["dataset"]]).stdout
    )
    assert inspected_one["missing_categories"] == []
    assert inspected_one["available_categories"] == ["computers", "domains", "groups", "users"]
    assert inspected_one["invalid_records"] == 2

    inspected = json.loads(
        runner.invoke(app, ["--json", "inspect", "--dataset", imp2["dataset"]]).stdout
    )
    assert inspected["missing_categories"] == ["domains"]
    assert inspected["invalid_records"] == 0

    inv_id = json.loads(
        runner.invoke(
            app,
            [
                "--json",
                "investigation",
                "create",
                "--title",
                "Corp drift review",
                "--by",
                "analyst",
            ],
        ).stdout
    )["investigation_id"]

    cmp_out = tmp_path / "corp-compare.json"
    cmp_res = runner.invoke(
        app,
        [
            "--json",
            "compare",
            snp1,
            snp2,
            "--source",
            USER_MIXED_CASE,
            "--target",
            DOMAIN_ADMINS,
            "--investigation",
            inv_id,
            "--by",
            "analyst",
            "--output",
            str(cmp_out),
        ],
    )
    assert cmp_res.exit_code == 0, cmp_res.output
    cmp_doc = json.loads(cmp_out.read_text(encoding="utf-8"))
    assert cmp_doc["compatibility"]["status"] == "qualified"
    assert cmp_doc["relationships"]["changes"]

    findings_doc = json.loads(runner.invoke(app, ["--json", "findings", "--dataset", snp2]).stdout)
    pg_findings = [
        item
        for item in findings_doc["findings"]
        if item["rule_id"] == "LATTICE-AD-PRIMARY-GROUP-PRIV-001"
    ]
    assert len(pg_findings) == 2
    target_finding_id = pg_findings[0]["finding_id"]
    assert (
        runner.invoke(
            app,
            [
                "annotate",
                target_finding_id,
                "--dataset",
                snp2,
                "--status",
                "accepted-risk",
                "--justification",
                "Verified synthetic corpus review",
                "--by",
                "analyst",
            ],
        ).exit_code
        == 0
    )

    bundle_path = tmp_path / "corp-bundle.json"
    exp_res = runner.invoke(
        app,
        ["--json", "investigation", "export", inv_id, "--output", str(bundle_path)],
    )
    assert exp_res.exit_code == 0, exp_res.output

    verified = runner.invoke(
        app,
        ["--json", "investigation", "verify-bundle", str(bundle_path), "--workspace"],
    )
    assert verified.exit_code == 0, verified.output
    verified_doc = json.loads(verified.stdout)
    assert verified_doc["valid"] is True
    assert verified_doc["workspace_verified"] is True
    assert verified_doc["comparison_count"] == 1
    assert verified_doc["snapshot_count"] == 2
    assert verified_doc["annotation_count"] == 1

    assert runner.invoke(app, ["doctor"]).exit_code == 0
