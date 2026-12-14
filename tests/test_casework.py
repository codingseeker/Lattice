"""Analyst notes and status changes stay private and never erase source findings."""

import json
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.cli import app
from lattice.findings import generate_privileged_findings
from lattice.input import validate_value
from lattice.workspace import initialize, workspace_path


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _import_sample(tmp_path: Path) -> tuple[str, str, str]:
    user_id = "S-1-5-21-100-200-300-1001"
    group_id = "S-1-5-21-100-200-300-512"
    source = tmp_path / "casework.zip"
    with zipfile.ZipFile(source, "w") as archive:
        for kind, records in (
            (
                "users",
                [{"ObjectIdentifier": user_id, "Properties": {"name": "analyst@example.test"}}],
            ),
            (
                "groups",
                [
                    {
                        "ObjectIdentifier": group_id,
                        "Properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST"},
                        "Members": [{"MemberId": user_id, "MemberType": "User"}],
                    }
                ],
            ),
        ):
            archive.writestr(
                f"sample_{kind}.json",
                json.dumps({"meta": {"type": kind, "version": 6}, "data": records}),
            )
    assert CliRunner().invoke(app, ["import", str(source)]).exit_code == 0
    dataset_value = json.loads(
        (workspace_path() / "datasets" / "casework" / "dataset.json").read_text()
    )
    parsed = validate_value(dataset_value)
    assert parsed.valid and parsed.data is not None
    finding = generate_privileged_findings(parsed.data)[0]
    return finding.finding_id, user_id, group_id


def test_false_positive_requires_reason_and_remains_visible_in_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    initialize()
    finding_id, user_id, group_id = _import_sample(tmp_path)
    runner = CliRunner()
    missing_reason = runner.invoke(app, ["annotate", finding_id, "--status", "false-positive"])
    assert missing_reason.exit_code == 2

    updated = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "false-positive",
            "--justification",
            "Owner validated the synthetic record.",
            "--expires",
            "2099-01-01T00:00:00Z",
            "--note",
            "Review complete \u202e",
        ],
    )
    assert updated.exit_code == 0, updated.output
    filtered = runner.invoke(app, ["findings", "--status", "false-positive"])
    assert filtered.exit_code == 0 and finding_id in filtered.output
    shown = runner.invoke(app, ["show", finding_id])
    assert shown.exit_code == 0
    assert "Review complete \\u202e" in shown.output
    assert "Evidence remains in reports" in shown.output
    report = runner.invoke(
        app,
        [
            "report",
            "casework",
            "--source",
            user_id,
            "--target",
            group_id,
            "--format",
            "json",
        ],
    )
    assert report.exit_code == 0
    assert '"category": "privileged_group_membership"' in report.output

    state_path = workspace_path() / "investigations.json"
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600


def test_invalid_status_and_justification_combinations_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    initialize()
    finding_id, _, _ = _import_sample(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["annotate", finding_id, "--status", "accepted-risk"]).exit_code == 2
    assert runner.invoke(app, ["annotate", finding_id, "--expires", "2099-01-01"]).exit_code == 2
    assert (
        runner.invoke(
            app,
            [
                "annotate",
                finding_id,
                "--status",
                "accepted-risk",
                "--justification",
                "Accepted by synthetic owner.",
            ],
        ).exit_code
        == 0
    )


def test_disposition_transitions_require_reopening_a_suppressed_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    initialize()
    finding_id, _, _ = _import_sample(tmp_path)
    runner = CliRunner()
    suppressed = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "false-positive",
            "--justification",
            "Synthetic owner confirmed the record is stale.",
        ],
    )
    assert suppressed.exit_code == 0, suppressed.output
    direct_accept = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "accepted-risk",
            "--justification",
            "Should require an explicit reopen first.",
        ],
    )
    assert direct_accept.exit_code == 2
    assert "not permitted" in direct_accept.output
    reopened = runner.invoke(app, ["annotate", finding_id, "--status", "open"])
    assert reopened.exit_code == 0, reopened.output
    accepted = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "accepted-risk",
            "--justification",
            "Re-reviewed and accepted by the synthetic owner.",
        ],
    )
    assert accepted.exit_code == 0, accepted.output


def test_workspace_selection_does_not_leak_notes_between_workspaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    monkeypatch.setenv("LATTICE_WORKSPACE", "first")
    initialize()
    finding_id, _, _ = _import_sample(tmp_path)
    assert (
        CliRunner().invoke(app, ["annotate", finding_id, "--note", "private note"]).exit_code == 0
    )
    monkeypatch.setenv("LATTICE_WORKSPACE", "second")
    initialize()
    assert CliRunner().invoke(app, ["show", finding_id]).exit_code == 2
