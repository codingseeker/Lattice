"""Workspace and synthetic SharpHound import regression coverage."""

import json
import os
import stat
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

import lattice.cli as cli_module
from lattice.cli import app
from lattice.interop import ExportError, build_opengraph_export
from lattice.sharphound import SharpHoundError, import_collection
from lattice.workspace import WorkspaceError, atomic_write, initialize, workspace_path


def _category(
    path: Path, kind: str, records: Sequence[Mapping[str, object]], *, version: int = 5
) -> Path:
    path.write_text(
        json.dumps(
            {
                "meta": {
                    "type": kind,
                    "version": version,
                    "collected": "2026-10-30T00:00:00Z",
                },
                "data": records,
            }
        ),
        encoding="utf-8",
    )
    return path


def _synthetic_records() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    users: list[dict[str, object]] = [
        {
            "ObjectIdentifier": "S-1-5-21-100-200-300-1001",
            "ObjectType": "user",
            "Properties": {
                "name": "analyst@example.test",
                "domain": "example.test",
                "enabled": True,
                "ms-mcs-admpwd": "secret-value",
                "msds-managedpassword": "gmsa-secret",
            },
        }
    ]
    groups: list[dict[str, object]] = [
        {
            "ObjectIdentifier": "S-1-5-21-100-200-300-512",
            "ObjectType": "group",
            "Properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST", "domain": "example.test"},
            "Members": [
                {
                    "MemberId": users[0]["ObjectIdentifier"],
                    "MemberType": "User",
                }
            ],
            "Aces": [
                {
                    "PrincipalSID": "S-1-5-21-100-200-300-1001",
                    "PrincipalType": "User",
                    "RightName": "GenericAll",
                    "IsInherited": False,
                },
                {
                    "PrincipalSID": "S-1-5-21-100-200-300-1001",
                    "PrincipalType": "User",
                    "RightName": "ReadProperty",
                },
                {
                    "PrincipalSID": "S-1-5-21-100-200-300-1001",
                    "PrincipalType": "User",
                    "RightName": "GenericWrite",
                    "IsInherited": False,
                },
                {
                    "PrincipalSID": "S-1-5-21-100-200-300-1001",
                    "PrincipalType": "User",
                    "RightName": "WriteDacl",
                    "IsInherited": True,
                },
            ],
        }
    ]
    return users, groups


def test_xdg_workspace_private_permissions_and_restrictive_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("LATTICE_WORKSPACE", "audit")
    prior = os.umask(0o022)
    try:
        path = initialize()
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(prior)
    assert path == tmp_path / "xdg-data/lattice/workspaces/audit"
    for directory in (path, path / "datasets", path / "reports"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE((path / "workspace.json").stat().st_mode) == 0o600
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        assert stat.S_IMODE((Path(os.environ[key]) / "lattice").stat().st_mode) == 0o700


def test_import_normalizes_membership_and_never_persists_secret_attributes(tmp_path: Path) -> None:
    users, groups = _synthetic_records()
    user_file = _category(tmp_path / "20261030_users.json", "users", users)
    imported = import_collection(user_file)
    # One category is a valid, partial collection; membership is exercised in a ZIP below.
    assert len(imported.dataset.objects) == 1
    assert imported.dataset.objects[0].name == "analyst@example.test"
    assert "secret-value" not in imported.dataset.model_dump_json()
    assert "gmsa-secret" not in imported.dataset.model_dump_json()

    archive_path = tmp_path / "synthetic.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("20261030_users.json", user_file.read_bytes())
        archive.writestr(
            "20261030_groups.json",
            json.dumps({"meta": {"type": "groups", "version": 5}, "data": groups}),
        )
    result = import_collection(archive_path)
    assert len(result.dataset.objects) == 2
    assert len(result.dataset.relationships) == 4
    membership, permission, write_permission, dacl_permission = result.dataset.relationships
    assert membership.type.value == "member_of"
    assert membership.source_id == users[0]["ObjectIdentifier"]
    assert membership.target_id == groups[0]["ObjectIdentifier"]
    assert permission.type.value == "generic_all"
    assert permission.source_id == users[0]["ObjectIdentifier"]
    assert permission.target_id == groups[0]["ObjectIdentifier"]
    assert permission.provenance is not None
    assert "inherited=false" in (permission.provenance.source or "")
    assert write_permission.type.value == "generic_write"
    assert dacl_permission.type.value == "write_dacl"
    assert dacl_permission.provenance is not None
    assert "inherited=true" in (dacl_permission.provenance.source or "")
    assert result.metadata["categories"] == "groups,users"
    assert result.metadata["unsupported_fields"] >= 3
    assert "secret-value" not in result.dataset.model_dump_json()
    assert "gmsa-secret" not in result.dataset.model_dump_json()


def test_zip_traversal_is_rejected_without_extracting(tmp_path: Path) -> None:
    archive_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../users.json", "{}")
    with pytest.raises(SharpHoundError, match="unsafe path"):
        import_collection(archive_path)
    assert not (tmp_path.parent / "users.json").exists()


def test_zip_duplicate_categories_and_unsupported_schema_fail_safely(tmp_path: Path) -> None:
    archive_path = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        payload = json.dumps({"meta": {"version": 5}, "data": []})
        archive.writestr("first_users.json", payload)
        archive.writestr("second_users.json", payload)
    with pytest.raises(SharpHoundError, match="multiple files"):
        import_collection(archive_path)

    unsupported = _category(tmp_path / "users.json", "users", [])
    unsupported.write_text('{"meta":{"type":"users","version":99},"data":[]}', encoding="utf-8")
    with pytest.raises(SharpHoundError, match="unsupported SharpHound"):
        import_collection(unsupported)


def test_latest_supported_format_version_six_is_detected(tmp_path: Path) -> None:
    source = _category(
        tmp_path / "20261030_users.json", "users", _synthetic_records()[0], version=6
    )
    imported = import_collection(source)
    assert imported.metadata["source_version"] == "6"


@pytest.mark.parametrize(
    "declared_category",
    [["users"], {"kind": "users"}, 5, True],
    ids=["list", "object", "integer", "boolean"],
)
def test_import_rejects_non_string_metadata_category_without_crashing(
    tmp_path: Path, declared_category: object
) -> None:
    source = tmp_path / "users.json"
    source.write_text(
        json.dumps({"meta": {"type": declared_category, "version": 5}, "data": []}),
        encoding="utf-8",
    )
    with pytest.raises(SharpHoundError, match="metadata category"):
        import_collection(source)


def test_import_counts_non_string_object_type_instead_of_coercing_it(
    tmp_path: Path,
) -> None:
    source = _category(
        tmp_path / "typed_users.json",
        "users",
        [
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1001",
                "ObjectType": 7,
                "Properties": {"name": "must not become a user"},
            }
        ],
    )
    imported = import_collection(source)
    assert imported.dataset.objects == []
    assert imported.metadata["invalid_records"] == 1


def test_import_counts_malformed_optional_fields_without_silent_coercion(
    tmp_path: Path,
) -> None:
    source = _category(
        tmp_path / "optional_users.json",
        "users",
        [
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1001",
                "ObjectType": "user",
                "Properties": "not-an-object",
            },
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1002",
                "ObjectType": "user",
                "Properties": {"name": "n" * 1025},
            },
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1003",
                "ObjectType": "user",
                "Properties": {"unconstraineddelegation": "true"},
            },
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1004",
                "ObjectType": "user",
                "Name": 42,
            },
        ],
    )
    imported = import_collection(source)
    assert [item.id for item in imported.dataset.objects] == [
        "S-1-5-21-100-200-300-1001",
        "S-1-5-21-100-200-300-1002",
        "S-1-5-21-100-200-300-1003",
        "S-1-5-21-100-200-300-1004",
    ]
    assert all(item.name is None for item in imported.dataset.objects)
    assert all(item.unconstrained_delegation is None for item in imported.dataset.objects)
    assert imported.metadata["invalid_records"] == 4


def test_import_counts_malformed_members_and_keeps_group_identity(tmp_path: Path) -> None:
    first_group = "S-1-5-21-100-200-300-512"
    second_group = "S-1-5-21-100-200-300-513"
    member = "S-1-5-21-100-200-300-1001"
    source = _category(
        tmp_path / "members_groups.json",
        "groups",
        [
            {
                "ObjectIdentifier": first_group,
                "ObjectType": "group",
                "Members": "not-a-list",
            },
            {
                "ObjectIdentifier": second_group,
                "ObjectType": "group",
                "Members": [
                    {"MemberId": member, "MemberType": "User"},
                    {"MemberId": [], "MemberType": "User"},
                ],
            },
        ],
    )
    imported = import_collection(source)
    assert {item.id for item in imported.dataset.objects} == {first_group, second_group, member}
    assert [(item.source_id, item.target_id) for item in imported.dataset.relationships] == [
        (member, second_group)
    ]
    assert imported.metadata["invalid_records"] == 2


def test_import_does_not_derive_evidence_from_a_conflicting_duplicate_type(
    tmp_path: Path,
) -> None:
    shared_id = "S-1-5-21-100-200-300-900"
    member = "S-1-5-21-100-200-300-1001"
    archive_path = tmp_path / "conflicting.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "conflicting_domains.json",
            json.dumps(
                {
                    "meta": {"type": "domains", "version": 5},
                    "data": [{"ObjectIdentifier": shared_id, "ObjectType": "domain"}],
                }
            ),
        )
        archive.writestr(
            "conflicting_groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups", "version": 5},
                    "data": [
                        {
                            "ObjectIdentifier": shared_id,
                            "ObjectType": "group",
                            "Members": [{"MemberId": member, "MemberType": "User"}],
                        }
                    ],
                }
            ),
        )
    imported = import_collection(archive_path)
    assert [(item.id, item.type.value) for item in imported.dataset.objects] == [
        (shared_id, "domain")
    ]
    assert imported.dataset.relationships == []
    assert imported.metadata["invalid_records"] == 1


def test_import_preserves_each_supported_acl_right_as_typed_evidence(tmp_path: Path) -> None:
    rights = {
        "GenericAll": "generic_all",
        "GenericWrite": "generic_write",
        "WriteDacl": "write_dacl",
        "WriteOwner": "write_owner",
        "ForceChangePassword": "force_change_password",
        "AllExtendedRights": "all_extended_rights",
        "GetChanges": "dcsync_get_changes",
        "GetChangesAll": "dcsync_get_changes_all",
    }
    principal = {
        "PrincipalSID": "S-1-5-21-100-200-300-1001",
        "PrincipalType": "User",
    }
    # DCSync rights are only semantically valid on a domain object; the other
    # rights stay on a group so every supported right is still exercised.
    group_record = {
        "ObjectIdentifier": "S-1-5-21-100-200-300-512",
        "ObjectType": "group",
        "Aces": [
            {**principal, "RightName": right}
            for right in rights
            if right not in {"GetChanges", "GetChangesAll"}
        ],
    }
    domain_record = {
        "ObjectIdentifier": "S-1-5-21-100-200-300",
        "ObjectType": "domain",
        "Aces": [{**principal, "RightName": right} for right in ("GetChanges", "GetChangesAll")],
    }
    archive_path = tmp_path / "acls.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "acls_groups.json",
            json.dumps({"meta": {"type": "groups", "version": 5}, "data": [group_record]}),
        )
        archive.writestr(
            "acls_domains.json",
            json.dumps({"meta": {"type": "domains", "version": 5}, "data": [domain_record]}),
        )
    imported = import_collection(archive_path)
    actual = {item.type.value for item in imported.dataset.relationships}
    assert actual == set(rights.values())
    assert len({item.id for item in imported.dataset.relationships}) == len(rights)


def test_import_preserves_computer_control_and_session_relationships(tmp_path: Path) -> None:
    principal_id = "S-1-5-21-100-200-300-1100"
    computer_id = "S-1-5-21-100-200-300-2200"
    record = {
        "ObjectIdentifier": computer_id,
        "ObjectType": "computer",
        "LocalAdmins": {
            "Results": [{"ObjectIdentifier": principal_id, "ObjectType": "User"}],
            "Collected": True,
            "FailureReason": None,
        },
        "RemoteDesktopUsers": {
            "Results": [{"ObjectIdentifier": principal_id, "ObjectType": "User"}]
        },
        "DcomUsers": {"Results": [{"ObjectIdentifier": principal_id, "ObjectType": "User"}]},
        "PSRemoteUsers": {"Results": [{"ObjectIdentifier": principal_id, "ObjectType": "User"}]},
        "Sessions": {
            "Results": [{"UserSID": principal_id, "ComputerSID": computer_id}],
            "Collected": True,
            "FailureReason": None,
        },
        "PrivilegedSessions": {
            "Results": [{"UserSID": principal_id, "ComputerSID": computer_id}],
        },
        "RegistrySessions": {"Results": [{"UserSID": principal_id, "ComputerSID": computer_id}]},
    }
    imported = import_collection(
        _category(tmp_path / "synthetic_computers.json", "computers", [record])
    )
    relationships = {item.type.value: item for item in imported.dataset.relationships}
    assert set(relationships) == {
        "admin_to",
        "can_rdp",
        "can_dcom",
        "can_ps_remote",
        "has_session",
    }
    assert all(item.source_id == principal_id for item in relationships.values())
    assert all(item.target_id == computer_id for item in relationships.values())
    assert all(item.provenance is not None for item in relationships.values())
    assert {item.type.value for item in imported.dataset.objects} == {"user", "computer"}


def test_import_preserves_constrained_and_resource_based_delegation_edges(
    tmp_path: Path,
) -> None:
    principal_id = "S-1-5-21-100-200-300-1100"
    computer_id = "S-1-5-21-100-200-300-2200"
    user_record = {
        "ObjectIdentifier": principal_id,
        "ObjectType": "user",
        "AllowedToDelegate": [{"ObjectIdentifier": computer_id, "ObjectType": "Computer"}],
    }
    computer_record = {
        "ObjectIdentifier": computer_id,
        "ObjectType": "computer",
        "AllowedToAct": [{"ObjectIdentifier": principal_id, "ObjectType": "User"}],
    }
    archive_path = tmp_path / "delegation.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "delegation_users.json",
            json.dumps({"meta": {"type": "users", "version": 5}, "data": [user_record]}),
        )
        archive.writestr(
            "delegation_computers.json",
            json.dumps({"meta": {"type": "computers", "version": 5}, "data": [computer_record]}),
        )
    imported = import_collection(archive_path)
    relationships = {item.type.value: item for item in imported.dataset.relationships}
    assert set(relationships) == {"allowed_to_delegate", "allowed_to_act"}
    for relationship in relationships.values():
        assert relationship.source_id == principal_id
        assert relationship.target_id == computer_id
        assert relationship.provenance is not None


def test_zip_symlink_and_compression_bomb_are_rejected(tmp_path: Path) -> None:
    symlink_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(symlink_zip, "w") as archive:
        info = zipfile.ZipInfo("users.json")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "target")
    with pytest.raises(SharpHoundError, match="symbolic link"):
        import_collection(symlink_zip)

    bomb_zip = tmp_path / "bomb.zip"
    payload = json.dumps({"meta": {"type": "users", "version": 5}, "data": []})
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("users.json", payload + (" " * 100_000))
    with pytest.raises(SharpHoundError, match="compression ratio"):
        import_collection(bomb_zip)


def test_workspace_cli_init_import_inspect_and_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    users, groups = _synthetic_records()
    source = tmp_path / "synthetic.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(
            "synthetic_users.json",
            json.dumps({"meta": {"type": "users", "version": 5}, "data": users}),
        )
        archive.writestr(
            "synthetic_groups.json",
            json.dumps({"meta": {"type": "groups", "version": 5}, "data": groups}),
        )
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    imported = runner.invoke(app, ["import", str(source)])
    assert imported.exit_code == 0, imported.output
    inspected = runner.invoke(app, ["inspect"])
    assert inspected.exit_code == 0, inspected.output
    assert "Format: SharpHound JSON v5" in inspected.output
    assert "Missing categories: computers, domains" in inspected.output
    assert "unmodeled source fields were discarded" in inspected.output
    assert "secret-value" not in inspected.output
    assert runner.invoke(app, ["status"]).exit_code == 0
    assert runner.invoke(app, ["doctor"]).exit_code == 0
    analysis = runner.invoke(
        app,
        [
            "analyze",
            "synthetic",
            "--source",
            str(users[0]["ObjectIdentifier"]),
            "--target",
            str(groups[0]["ObjectIdentifier"]),
        ],
    )
    assert analysis.exit_code == 0, analysis.output
    assert "Path 1 to" in analysis.output
    assert "Recognized direct or nested privileged-group memberships: 1" in analysis.output
    assert "Observed supported ACL ACEs requiring review: 3" in analysis.output
    reported = runner.invoke(
        app,
        [
            "report",
            "synthetic",
            "--source",
            str(users[0]["ObjectIdentifier"]),
            "--target",
            str(groups[0]["ObjectIdentifier"]),
            "--format",
            "json",
        ],
    )
    assert reported.exit_code == 0, reported.output
    assert '"category": "privileged_group_membership"' in reported.output
    assert '"category": "acl_permission_review"' in reported.output
    acl_rule = "LATTICE-AD-ACL-GENERIC-ALL-001"
    listed = runner.invoke(app, ["findings", "--rule", acl_rule])
    assert listed.exit_code == 0, listed.output
    assert acl_rule in listed.output
    listed_lines = listed.output.splitlines()
    rule_line = next(index for index, line in enumerate(listed_lines) if acl_rule in line)
    finding_id = listed_lines[rule_line - 1].rsplit(" — ", maxsplit=1)[-1]
    shown = runner.invoke(app, ["show", finding_id])
    assert shown.exit_code == 0, shown.output
    assert "Observed GenericAll" in shown.output
    annotated = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "accepted-risk",
            "--justification",
            "Synthetic regression test only",
        ],
    )
    assert annotated.exit_code == 0, annotated.output
    stored = workspace_path() / "datasets" / "synthetic" / "dataset.json"
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert "secret-value" not in stored.read_text(encoding="utf-8")


def test_inspect_reports_computer_collection_coverage_without_failure_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))
    initialize()
    computer = {
        "ObjectIdentifier": "S-1-5-21-100-200-300-2200",
        "ObjectType": "computer",
        "LocalAdmins": {
            "Results": [{"ObjectIdentifier": "S-1-5-21-100-200-300-1100", "ObjectType": "User"}],
            "Collected": True,
            "FailureReason": None,
        },
        "PSRemoteUsers": {
            "Results": [],
            "Collected": False,
            "FailureReason": "synthetic failure detail must not be persisted",
        },
    }
    source = _category(tmp_path / "computer_coverage_computers.json", "computers", [computer])
    imported = CliRunner().invoke(app, ["import", str(source)])
    assert imported.exit_code == 0, imported.output
    inspected = CliRunner().invoke(app, ["inspect"])
    assert inspected.exit_code == 0, inspected.output
    assert "LocalAdmins: 1/1 collected" in inspected.output
    assert "1 reported relationships, 0 failures" in inspected.output
    assert "PSRemoteUsers: 0/1 collected" in inspected.output
    assert "1 not collected, 0 unknown, 0 reported relationships, 1 failures" in inspected.output
    assert "synthetic failure detail" not in inspected.output
    source_id = "S-1-5-21-100-200-300-1100"
    computer_id = "S-1-5-21-100-200-300-2200"
    analysis = CliRunner().invoke(
        app,
        [
            "analyze",
            "computer_coverage_computers",
            "--source",
            source_id,
            "--target",
            computer_id,
        ],
    )
    assert analysis.exit_code == 0, analysis.output
    assert "Observed computer access/session relationships requiring review: 1" in analysis.output
    assert "LATTICE-AD-COMPUTER-ADMIN-TO-001" in analysis.output
    report = CliRunner().invoke(
        app,
        [
            "report",
            "computer_coverage_computers",
            "--source",
            source_id,
            "--target",
            computer_id,
            "--format",
            "json",
        ],
    )
    assert report.exit_code == 0, report.output
    assert '"report_schema_version": "1.4"' in report.output
    assert '"category": "computer_relationship_review"' in report.output
    collection_file = (
        workspace_path() / "datasets" / "computer_coverage_computers" / "collection.json"
    )
    assert "synthetic failure detail" not in collection_file.read_text(encoding="utf-8")


def test_workspace_refuses_symlinked_root_and_unsafe_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(linked))
    with pytest.raises(WorkspaceError, match="symbolic link"):
        workspace_path()
    with pytest.raises(WorkspaceError, match="workspace name"):
        workspace_path("../escape")


def test_failed_import_removes_partial_dataset_and_keeps_index_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))
    initialize()
    source = _category(tmp_path / "partial_users.json", "users", _synthetic_records()[0])
    original = atomic_write

    def fail_collection_metadata(path: Path, value: object) -> None:
        if path.name == "collection.json":
            raise OSError("synthetic failure")
        original(path, value)

    monkeypatch.setattr(cli_module, "atomic_write", fail_collection_metadata)
    failed = CliRunner().invoke(app, ["import", str(source)])
    assert failed.exit_code == 2
    destination = workspace_path() / "datasets" / "partial_users"
    assert not destination.exists()
    assert json.loads((workspace_path() / "workspace.json").read_text())["datasets"] == []


def test_import_primary_group_sid_preserves_provenance_and_rejects_malformed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_id = "S-1-5-21-100-200-300-1001"
    computer_id = "S-1-5-21-100-200-300-2001"
    domain_admins = "S-1-5-21-100-200-300-512"
    domain_computers = "S-1-5-21-100-200-300-515"
    archive_path = tmp_path / "primary_group.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "pg_users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": user_id,
                            "ObjectType": "user",
                            "PrimaryGroupSID": domain_admins,
                            "Properties": {"name": "pg-admin@example.test"},
                        },
                        {
                            "ObjectIdentifier": "S-1-5-21-100-200-300-1002",
                            "ObjectType": "user",
                            "PrimaryGroupSID": None,
                        },
                        {
                            "ObjectIdentifier": "S-1-5-21-100-200-300-1003",
                            "ObjectType": "user",
                            "PrimaryGroupSID": 513,
                        },
                        {
                            "ObjectIdentifier": "S-1-5-21-100-200-300-1004",
                            "ObjectType": "user",
                            "PrimaryGroupSID": "   ",
                        },
                        {
                            "ObjectIdentifier": "S-1-5-21-100-200-300-1005",
                            "ObjectType": "user",
                            "PrimaryGroupSID": f" {domain_admins} ",
                        },
                        {
                            "ObjectIdentifier": "S-1-5-21-100-200-300-1006",
                            "ObjectType": "user",
                            "PrimaryGroupSID": "S-1-5-21-100-200-300-1006",
                        },
                    ],
                }
            ),
        )
        archive.writestr(
            "pg_computers.json",
            json.dumps(
                {
                    "meta": {"type": "computers", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": computer_id,
                            "ObjectType": "computer",
                            "PrimaryGroupSID": domain_computers,
                        }
                    ],
                }
            ),
        )
        archive.writestr(
            "pg_groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": domain_admins,
                            "ObjectType": "group",
                            "PrimaryGroupSID": domain_computers,
                        }
                    ],
                }
            ),
        )

    imported = import_collection(archive_path)
    # 5 invalid PrimaryGroupSID records: 513 (int), "   " (blank), padded whitespace, self-ref,
    # and PrimaryGroupSID on a group record. PrimaryGroupSID=None is valid/absent.
    assert imported.metadata["invalid_records"] == 5

    pg_edges = [rel for rel in imported.dataset.relationships if rel.type.value == "primary_group"]
    member_edges = [rel for rel in imported.dataset.relationships if rel.type.value == "member_of"]
    assert member_edges == []
    assert {(rel.source_id, rel.target_id) for rel in pg_edges} == {
        (user_id, domain_admins),
        (computer_id, domain_computers),
    }
    for rel in pg_edges:
        assert rel.provenance is not None
        assert "PrimaryGroupSID" in (rel.provenance.source or "")

    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))
    initialize()
    runner = CliRunner()
    assert runner.invoke(app, ["import", str(archive_path)]).exit_code == 0
    findings_doc = json.loads(runner.invoke(app, ["--json", "findings"]).stdout)
    assert len(findings_doc["findings"]) == 1
    assert findings_doc["findings"][0]["rule_id"] == "LATTICE-AD-PRIMARY-GROUP-PRIV-001"
    assert findings_doc["findings"][0]["source_id"] == user_id
    assert findings_doc["findings"][0]["target_id"] == domain_admins


def test_import_ous_gpos_and_domain_trusts_fail_closed_and_keep_opengraph_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    domain_a = "S-1-5-21-100-200-300"
    domain_b = "S-1-5-21-900-800-700"
    ou_id = "OU-11111111-1111-1111-1111-111111111111"
    container_id = "CNT-22222222-2222-2222-2222-222222222222"
    gpo_ou_id = "GPO-33333333-3333-3333-3333-333333333333"
    gpo_dom_id = "GPO-44444444-4444-4444-4444-444444444444"
    domain_admins = f"{domain_a}-512"

    archive_path = tmp_path / "ou_gpo_trust.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "20261214_gpos.json",
            json.dumps(
                {
                    "meta": {"type": "gpos", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": gpo_ou_id,
                            "ObjectType": "GPO",
                            "Properties": {"name": "Tier0-GPO"},
                        }
                    ],
                }
            ),
        )
        archive.writestr(
            "20261214_ous.json",
            json.dumps(
                {
                    "meta": {"type": "ous", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": ou_id,
                            "ObjectType": "OU",
                            "Properties": {"name": "Tier0-OU", "blocksinheritance": True},
                            "Links": [
                                {"GUID": gpo_ou_id, "IsEnforced": True},
                                # Malformed IsEnforced string + blank GUID -> 2 invalid records.
                                {"GUID": gpo_dom_id, "IsEnforced": "yes"},
                                {"GUID": "   ", "IsEnforced": False},
                            ],
                            "ChildObjects": [
                                {"ObjectIdentifier": domain_admins, "ObjectType": "Group"},
                                {"ObjectIdentifier": container_id, "ObjectType": "Container"},
                                # Non-string ObjectType -> 1 invalid record.
                                {"ObjectIdentifier": "BAD-CHILD", "ObjectType": 123},
                            ],
                        }
                    ],
                }
            ),
        )
        archive.writestr(
            "20261214_domains.json",
            json.dumps(
                {
                    "meta": {"type": "domains", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": domain_a,
                            "ObjectType": "Domain",
                            "Properties": {"name": "CORP.TEST"},
                            "Links": [{"GUID": gpo_dom_id, "IsEnforced": False}],
                            "ChildObjects": [{"ObjectIdentifier": ou_id, "ObjectType": "OU"}],
                            "Trusts": [
                                {
                                    "TargetDomainSid": domain_b,
                                    "TargetDomainName": "PARTNER.TEST",
                                    "TrustDirection": "Bidirectional",
                                    "TrustType": "Forest",
                                    "SidFilteringEnabled": True,
                                },
                                # Malformed non-str direction and non-bool filtering -> 2 invalid.
                                {
                                    "TargetDomainSid": "S-1-5-21-555-666-777",
                                    "TrustDirection": 3,
                                },
                                {
                                    "TargetDomainSid": "S-1-5-21-555-666-778",
                                    "TrustDirection": "Inbound",
                                    "SidFilteringEnabled": "true",
                                },
                            ],
                        }
                    ],
                }
            ),
        )

    imported = import_collection(archive_path)
    # Invalid: IsEnforced="yes", blank GUID, ChildObject ObjectType=123,
    # TrustDirection=3, SidFilteringEnabled="true".
    assert imported.metadata["invalid_records"] == 5
    # Container child counted under unsupported_fields without breaking import.
    assert imported.metadata["unsupported_fields"] >= 1
    assert set(str(imported.metadata["categories"]).split(",")) == {"domains", "gpos", "ous"}

    rel_types = {rel.type.value for rel in imported.dataset.relationships}
    assert rel_types == {"gpo_link", "contains", "domain_trust"}

    with pytest.raises(ExportError, match="no OpenGraph"):
        build_opengraph_export(imported.dataset)

    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))
    initialize()
    runner = CliRunner()
    assert runner.invoke(app, ["import", str(archive_path)]).exit_code == 0

    inspected = json.loads(runner.invoke(app, ["--json", "inspect"]).stdout)
    assert sorted(inspected["available_categories"]) == ["domains", "gpos", "ous"]
    assert inspected["missing_categories"] == ["computers", "groups", "users"]

    findings_doc = json.loads(runner.invoke(app, ["--json", "findings"]).stdout)
    rules = {item["rule_id"] for item in findings_doc["findings"]}
    assert rules == {"LATTICE-AD-GPO-LINK-SCOPE-001", "LATTICE-AD-DOMAIN-TRUST-001"}
    assert findings_doc["finding_count"] == 3


def test_import_collection_directory_skips_symlinks_and_non_json(tmp_path: Path) -> None:
    export_dir = tmp_path / "sh_export_dir"
    export_dir.mkdir()
    _category(
        export_dir / "20261214_users.json",
        "users",
        [
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1001",
                "Properties": {"name": "USER1@CORP.LOCAL"},
            }
        ],
    )
    _category(
        export_dir / "20261214_groups.json",
        "groups",
        [
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-512",
                "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                "Members": [
                    {"ObjectIdentifier": "S-1-5-21-100-200-300-1001", "ObjectType": "User"}
                ],
            }
        ],
    )
    (export_dir / "README.txt").write_text("not json", encoding="utf-8")
    try:
        (export_dir / "20261214_computers.json").symlink_to(export_dir / "20261214_users.json")
    except OSError:
        pass

    imported = import_collection(export_dir)
    assert set(str(imported.metadata["categories"]).split(",")) == {"groups", "users"}
    assert len(imported.dataset.objects) == 2
    assert len(imported.dataset.relationships) == 1
