"""Regression coverage for the Milestone 1.1 release-blocking remediation."""

import hashlib
import json
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.cli import app
from lattice.input import MAX_ESCAPED_DIAGNOSTIC_CHARS, _escape_diagnostic_text, validate_value
from lattice.interop import ExportError, _validate_payload
from lattice.sharphound import SharpHoundError, import_collection
from lattice.temporal import compare_snapshots
from lattice.workspace import workspace_path


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _write_category(
    path: Path, kind: str, records: list[dict[str, object]], *, version: int = 5
) -> Path:
    path.write_text(
        json.dumps({"meta": {"type": kind, "version": version}, "data": records}),
        encoding="utf-8",
    )
    return path


def _import_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: Path) -> str:
    _environment(tmp_path, monkeypatch)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    imported = runner.invoke(app, ["import", str(source)])
    assert imported.exit_code == 0, imported.output
    return Path(source).stem


def test_show_renders_property_evidence_when_no_path_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write_category(
        tmp_path / "delegation_users.json",
        "users",
        [
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300-1001",
                "ObjectType": "user",
                "Properties": {"name": "delegated@example.test", "unconstraineddelegation": True},
            }
        ],
    )
    _import_workspace(tmp_path, monkeypatch, source)
    runner = CliRunner()
    listed = runner.invoke(app, ["findings", "--rule", "LATTICE-AD-DELEGATION-UNCONSTRAINED-001"])
    assert listed.exit_code == 0, listed.output
    finding_id = next(line for line in listed.output.splitlines() if " — " in line).rsplit(
        " — ", maxsplit=1
    )[-1]
    shown = runner.invoke(app, ["show", finding_id])
    assert shown.exit_code == 0, shown.output
    assert "property evidence: unconstrained_delegation" in shown.output
    assert "Traceback" not in shown.output


def test_import_rejects_a_membership_that_would_fail_analysis(tmp_path: Path) -> None:
    user_id = "S-1-5-21-100-200-300-1001"
    group_id = "S-1-5-21-100-200-300-512"
    source = tmp_path / "invalid_membership_groups.json"
    _write_category(
        source,
        "groups",
        [
            {
                "ObjectIdentifier": group_id,
                "ObjectType": "group",
                "Members": [{"MemberId": user_id, "MemberType": "Domain"}],
            },
            {
                "ObjectIdentifier": "S-1-5-21-100-200-300",
                "ObjectType": "domain",
                "Members": [],
            },
        ],
    )
    with pytest.raises(SharpHoundError, match="semantic validation"):
        import_collection(source)


def test_import_manifest_verifies_source_identity(tmp_path: Path) -> None:
    source = _write_category(
        tmp_path / "manifest_users.json",
        "users",
        [{"ObjectIdentifier": "S-1-5-21-100-200-300-1001", "ObjectType": "user"}],
    )
    imported = import_collection(source)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    assert imported.metadata["source_sha256"] == digest
    assert imported.metadata["source_bytes"] == source.stat().st_size
    manifest = json.loads(str(imported.metadata["source_manifest"]))
    assert manifest["algorithm"] == "sha256"
    assert manifest["entries"] == [
        {
            "category": "users.json",
            "bytes": source.stat().st_size,
            "sha256": digest,
        }
    ]
    # A changed source no longer matches the recorded manifest.
    assert (
        hashlib.sha256(source.read_bytes() + b"\n").hexdigest()
        != imported.metadata["source_sha256"]
    )


def test_inspect_tolerates_partial_collection_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write_category(
        tmp_path / "partial_users.json",
        "users",
        [{"ObjectIdentifier": "S-1-5-21-100-200-300-1001", "ObjectType": "user"}],
    )
    _import_workspace(tmp_path, monkeypatch, source)
    collection_path = workspace_path() / "datasets" / "partial_users" / "collection.json"
    collection_path.write_text(json.dumps({"categories": "users"}), encoding="utf-8")
    collection_path.chmod(0o600)
    inspected = CliRunner().invoke(app, ["inspect"])
    assert inspected.exit_code == 0, inspected.output
    assert "Format: not provided vnot provided" in inspected.output
    assert "Invalid records/entries skipped: unknown" in inspected.output
    assert "Unsupported source fields discarded: unknown" in inspected.output


def test_force_change_password_on_group_is_reported_as_unmodeled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_id = "S-1-5-21-100-200-300-1001"
    group_id = "S-1-5-21-100-200-300-512"
    source = tmp_path / "unmodeled_groups.json"
    _write_category(
        source,
        "groups",
        [
            {
                "ObjectIdentifier": group_id,
                "ObjectType": "group",
                "Aces": [
                    {
                        "PrincipalSID": user_id,
                        "PrincipalType": "User",
                        "RightName": "ForceChangePassword",
                    }
                ],
            }
        ],
    )
    _import_workspace(tmp_path, monkeypatch, source)
    runner = CliRunner()
    analysis = runner.invoke(
        app,
        ["analyze", "unmodeled_groups", "--source", user_id, "--target", group_id],
    )
    assert analysis.exit_code == 0, analysis.output
    assert "outside implemented rule scope: 1" in analysis.output
    assert "no password-reset rule finding was generated" in analysis.output
    listed = runner.invoke(app, ["findings"])
    assert listed.exit_code == 0, listed.output
    assert "outside implemented rule scope: 1" in listed.output
    report = runner.invoke(
        app,
        [
            "report",
            "unmodeled_groups",
            "--source",
            user_id,
            "--target",
            group_id,
            "--format",
            "json",
        ],
    )
    assert report.exit_code == 0, report.output
    assert "outside implemented rule scope" in report.output


def test_findings_can_target_a_non_latest_dataset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_id = "S-1-5-21-100-200-300-1001"
    group_id = "S-1-5-21-100-200-300-512"
    first = tmp_path / "first_groups.json"
    _write_category(
        first,
        "groups",
        [
            {
                "ObjectIdentifier": group_id,
                "ObjectType": "group",
                "Members": [{"MemberId": user_id, "MemberType": "User"}],
            }
        ],
    )
    second = tmp_path / "second_users.json"
    _write_category(
        second,
        "users",
        [{"ObjectIdentifier": "S-1-5-21-100-200-300-2002", "ObjectType": "user"}],
    )
    _import_workspace(tmp_path, monkeypatch, first)
    _import_workspace(tmp_path, monkeypatch, second)
    runner = CliRunner()
    listed = runner.invoke(app, ["findings", "--dataset", "first_groups"])
    assert listed.exit_code == 0, listed.output
    finding_id = next(line for line in listed.output.splitlines() if " — " in line).rsplit(
        " — ", maxsplit=1
    )[-1]
    annotated = runner.invoke(
        app, ["annotate", finding_id, "--dataset", "first_groups", "--note", "selected dataset"]
    )
    assert annotated.exit_code == 0, annotated.output
    shown = runner.invoke(app, ["show", finding_id, "--dataset", "first_groups"])
    assert shown.exit_code == 0, shown.output
    assert "selected dataset" in shown.output


def test_compare_exposes_content_fingerprints() -> None:
    before = validate_value(
        {
            "schema_version": "1.0",
            "metadata": {
                "lattice_snapshot_source": "synthetic",
                "lattice_snapshot_scope": "example.test",
            },
            "objects": [
                {"id": "S", "type": "user"},
                {"id": "T", "type": "group"},
            ],
            "relationships": [],
        }
    )
    after = validate_value(
        {
            "schema_version": "1.0",
            "metadata": {
                "lattice_snapshot_source": "synthetic",
                "lattice_snapshot_scope": "example.test",
            },
            "objects": [
                {"id": "S", "type": "user"},
                {"id": "T", "type": "group"},
                {"id": "U", "type": "user"},
            ],
            "relationships": [],
        }
    )
    assert before.data is not None and after.data is not None
    comparison = compare_snapshots(before.data, after.data, source_id="S", target_ids=["T"])
    compatibility = comparison["compatibility"]
    assert (
        compatibility["before_snapshot"]["fingerprint"]
        != compatibility["after_snapshot"]["fingerprint"]
    )
    assert compatibility["content_identical"] is False

    identical = compare_snapshots(before.data, before.data, source_id="S", target_ids=["T"])
    assert identical["compatibility"]["content_identical"] is True


def test_opengraph_payload_rejects_invalid_endpoint_kind() -> None:
    payload = {
        "graph": {
            "nodes": [{"id": "n1", "kinds": ["Lattice_User"]}],
            "edges": [
                {
                    "start": {"match_by": "id", "value": "n1", "kind": "bad kind"},
                    "end": {"match_by": "id", "value": "n1"},
                    "kind": "Lattice_MemberOf",
                    "properties": {},
                }
            ],
        }
    }
    with pytest.raises(ExportError, match="ASCII letters"):
        _validate_payload(payload)


def test_diagnostic_text_is_bounded() -> None:
    escaped = _escape_diagnostic_text("A" * (MAX_ESCAPED_DIAGNOSTIC_CHARS + 500))
    assert len(escaped) <= MAX_ESCAPED_DIAGNOSTIC_CHARS + 3
    assert escaped.endswith("...")


def test_zip_skipped_entries_are_counted(tmp_path: Path) -> None:
    source = tmp_path / "with_extra.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(
            "users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 5},
                    "data": [{"ObjectIdentifier": "S-1", "ObjectType": "user"}],
                }
            ),
        )
        archive.writestr("README.txt", "not a collection file")
    imported = import_collection(source)
    assert imported.metadata["source_entries_skipped"] == 1


def test_malformed_collection_diagnostics_are_specific(tmp_path: Path) -> None:
    duplicate = tmp_path / "duplicate_users.json"
    duplicate.write_text(
        '{"meta":{"type":"users","version":5,"version":6},"data":[]}', encoding="utf-8"
    )
    with pytest.raises(SharpHoundError, match="duplicate object key"):
        import_collection(duplicate)

    long_integer = tmp_path / "integer_users.json"
    long_integer.write_text(
        '{"meta":{"type":"users","version":5},"data":[{"ObjectIdentifier":"S-1",'
        '"ObjectType":"user","Properties":{"number":' + "9" * 4097 + "}}]}",
        encoding="utf-8",
    )
    with pytest.raises(SharpHoundError, match="over-long integer literal"):
        import_collection(long_integer)


def test_inspect_surfaces_import_identity_limitations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write_category(
        tmp_path / "identity_users.json",
        "users",
        [{"ObjectIdentifier": "S-1-5-21-100-200-300-1001", "ObjectType": "user"}],
    )
    _import_workspace(tmp_path, monkeypatch, source)
    inspected = CliRunner().invoke(app, ["inspect"])
    assert inspected.exit_code == 0, inspected.output
    assert "Snapshot identity: SharpHound import does not provide verified source" in (
        inspected.output
    )
    collection = json.loads(
        (workspace_path() / "datasets" / "identity_users" / "collection.json").read_text()
    )
    assert collection["lattice_snapshot_complete"] is False
    assert (
        stat.S_IMODE(
            (workspace_path() / "datasets" / "identity_users" / "collection.json").stat().st_mode
        )
        == 0o600
    )
