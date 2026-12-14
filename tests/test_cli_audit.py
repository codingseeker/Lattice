"""Full CLI --help, exit-code, global --json, and bounded-truncation audit tests."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import lattice.bundle as bundle_module
from lattice.analysis import analyze_paths
from lattice.bundle import build_investigation_bundle, verify_investigation_bundle
from lattice.cli import app
from lattice.findings import build_report
from lattice.graph import build_graph
from lattice.input import validate_value

USER_ID = "S-1-5-21-100-200-300-1001"
USER_TWO_ID = "S-1-5-21-100-200-300-1002"
GROUP_ID = "S-1-5-21-100-200-300-512"

ALL_HELP_PATHS: tuple[list[str], ...] = (
    ["--help"],
    ["rules", "--help"],
    ["rules", "list", "--help"],
    ["rules", "show", "--help"],
    ["dataset", "--help"],
    ["dataset", "list", "--help"],
    ["dataset", "show", "--help"],
    ["snapshot", "--help"],
    ["snapshot", "list", "--help"],
    ["snapshot", "show", "--help"],
    ["investigation", "--help"],
    ["investigation", "create", "--help"],
    ["investigation", "list", "--help"],
    ["investigation", "show", "--help"],
    ["investigation", "attach", "--help"],
    ["investigation", "status", "--help"],
    ["investigation", "add-run", "--help"],
    ["investigation", "export", "--help"],
    ["investigation", "verify-bundle", "--help"],
    ["investigation", "report", "--help"],
    ["workspace", "--help"],
    ["workspace", "backup", "--help"],
    ["workspace", "verify-backup", "--help"],
    ["run", "--help"],
    ["run", "list", "--help"],
    ["run", "show", "--help"],
    ["init", "--help"],
    ["status", "--help"],
    ["doctor", "--help"],
    ["import", "--help"],
    ["inspect", "--help"],
    ["findings", "--help"],
    ["show", "--help"],
    ["annotate", "--help"],
    ["validate", "--help"],
    ["graph", "--help"],
    ["analyze", "--help"],
    ["report", "--help"],
    ["compare", "--help"],
    ["investigate", "--help"],
    ["export", "--help"],
    ["scan", "--help"],
    ["diff", "--help"],
)


def _set_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _assert_ascii_json(stdout: str) -> Any:
    assert stdout.strip()
    assert stdout.isascii()
    return json.loads(stdout)


@pytest.mark.parametrize("args", ALL_HELP_PATHS, ids=lambda a: " ".join(a))
def test_every_cli_command_and_subcommand_help_succeeds(args: list[str]) -> None:
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "Usage:" in result.output


def test_cli_global_json_consistency_and_exit_codes_across_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_xdg(tmp_path, monkeypatch)
    runner = CliRunner()

    # Uninitialized / invalid operations exit cleanly with code 2.
    assert runner.invoke(app, ["doctor"]).exit_code == 2
    assert runner.invoke(app, ["rules", "show", "NONEXISTENT-RULE"]).exit_code == 2
    assert (
        runner.invoke(app, ["workspace", "verify-backup", str(tmp_path / "missing")]).exit_code == 2
    )

    rules_doc = _assert_ascii_json(runner.invoke(app, ["--json", "rules", "list"]).stdout)
    assert rules_doc["command"] == "rules_list"
    rule_id = rules_doc["rules"][0]["rule_id"]
    show_rule_doc = _assert_ascii_json(
        runner.invoke(app, ["--json", "rules", "show", str(rule_id)]).stdout
    )
    assert show_rule_doc["command"] == "rules_show"

    init_doc = _assert_ascii_json(runner.invoke(app, ["--json", "init"]).stdout)
    assert init_doc["command"] == "init"
    assert (
        _assert_ascii_json(runner.invoke(app, ["--json", "status"]).stdout)["command"] == "status"
    )
    doctor_doc = _assert_ascii_json(runner.invoke(app, ["--json", "doctor"]).stdout)
    assert doctor_doc["command"] == "doctor" and doctor_doc["ok"] is True

    # Build minimal ZIP export and verify import hint matches actual inspect CLI syntax.
    zip_one = tmp_path / "corp_one.zip"
    with zipfile.ZipFile(zip_one, "w") as archive:
        archive.writestr(
            "users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 6, "collected": "2026-12-10T00:00:00Z"},
                    "data": [{"ObjectIdentifier": USER_ID, "ObjectType": "User"}],
                }
            ),
        )
        archive.writestr(
            "groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups", "version": 6, "collected": "2026-12-10T00:00:00Z"},
                    "data": [
                        {
                            "ObjectIdentifier": GROUP_ID,
                            "ObjectType": "Group",
                            "Members": [{"MemberId": USER_ID, "MemberType": "User"}],
                        }
                    ],
                }
            ),
        )

    human_import = runner.invoke(app, ["import", str(zip_one), "--dataset", "corp"])
    assert human_import.exit_code == 0, human_import.output
    assert "Next: lattice inspect --dataset corp_one" in human_import.output

    inspect_doc = _assert_ascii_json(
        runner.invoke(app, ["--json", "inspect", "--dataset", "corp_one"]).stdout
    )
    assert inspect_doc["command"] == "inspect"

    ds_list = _assert_ascii_json(runner.invoke(app, ["--json", "dataset", "list"]).stdout)
    assert ds_list["datasets"][0]["name"] == "corp"
    snp_list = _assert_ascii_json(runner.invoke(app, ["--json", "snapshot", "list"]).stdout)
    snp_id = snp_list["snapshots"][0]["snapshot_id"]
    _assert_ascii_json(runner.invoke(app, ["--json", "snapshot", "show", str(snp_id)]).stdout)
    _assert_ascii_json(runner.invoke(app, ["--json", "dataset", "show", "corp"]).stdout)

    findings_doc = _assert_ascii_json(
        runner.invoke(app, ["--json", "findings", "--dataset", str(snp_id)]).stdout
    )
    assert findings_doc["command"] == "findings"
    finding_id = findings_doc["findings"][0]["finding_id"]
    assert (
        _assert_ascii_json(
            runner.invoke(app, ["--json", "show", str(finding_id), "--dataset", str(snp_id)]).stdout
        )["command"]
        == "show"
    )
    assert (
        _assert_ascii_json(
            runner.invoke(
                app,
                ["--json", "annotate", str(finding_id), "--dataset", str(snp_id), "--note", "ok"],
            ).stdout
        )["command"]
        == "annotate"
    )

    valid_json = tmp_path / "valid.json"
    valid_json.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "objects": [
                    {"id": USER_ID, "type": "user"},
                    {"id": GROUP_ID, "type": "group"},
                ],
                "relationships": [
                    {
                        "id": "REL-1",
                        "source_id": USER_ID,
                        "target_id": GROUP_ID,
                        "type": "member_of",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert _assert_ascii_json(runner.invoke(app, ["--json", "validate", str(valid_json)]).stdout)[
        "valid"
    ]
    assert (
        _assert_ascii_json(runner.invoke(app, ["--json", "graph", str(valid_json)]).stdout)[
            "command"
        ]
        == "graph"
    )
    assert (
        _assert_ascii_json(
            runner.invoke(
                app,
                ["--json", "analyze", str(valid_json), "--source", USER_ID, "--target", GROUP_ID],
            ).stdout
        )["command"]
        == "analyze"
    )

    report_out = tmp_path / "rep.json"
    assert (
        _assert_ascii_json(
            runner.invoke(
                app,
                [
                    "--json",
                    "report",
                    "corp",
                    "--source",
                    USER_ID,
                    "--target",
                    GROUP_ID,
                    "--record-run",
                    "--output",
                    str(report_out),
                ],
            ).stdout
        )["command"]
        == "report"
    )
    runs_doc = _assert_ascii_json(runner.invoke(app, ["--json", "run", "list"]).stdout)
    run_id = runs_doc["runs"][0]["run_id"]
    _assert_ascii_json(runner.invoke(app, ["--json", "run", "show", str(run_id)]).stdout)

    inv_doc = _assert_ascii_json(
        runner.invoke(
            app, ["--json", "investigation", "create", "--title", "Audit", "--dataset", "corp"]
        ).stdout
    )
    inv_id = str(inv_doc["investigation_id"])
    _assert_ascii_json(runner.invoke(app, ["--json", "investigation", "list"]).stdout)
    _assert_ascii_json(runner.invoke(app, ["--json", "investigation", "show", inv_id]).stdout)
    _assert_ascii_json(
        runner.invoke(app, ["--json", "investigation", "add-run", inv_id, str(run_id)]).stdout
    )

    bundle_out = tmp_path / "bundle.json"
    assert (
        _assert_ascii_json(
            runner.invoke(
                app, ["--json", "investigation", "export", inv_id, "--output", str(bundle_out)]
            ).stdout
        )["command"]
        == "investigation_export"
    )
    assert (
        _assert_ascii_json(
            runner.invoke(
                app,
                ["--json", "investigation", "verify-bundle", str(bundle_out), "--workspace"],
            ).stdout
        )["command"]
        == "investigation_verify_bundle"
    )
    assert (
        _assert_ascii_json(
            runner.invoke(app, ["--json", "investigation", "report", inv_id]).stdout
        )["investigation_report_schema_version"]
        == "1.0"
    )

    backup_dir = tmp_path / "backup"
    assert (
        _assert_ascii_json(
            runner.invoke(app, ["--json", "workspace", "backup", str(backup_dir)]).stdout
        )["command"]
        == "workspace_backup"
    )
    assert (
        _assert_ascii_json(
            runner.invoke(app, ["--json", "workspace", "verify-backup", str(backup_dir)]).stdout
        )["command"]
        == "workspace_verify_backup"
    )

    og_out = tmp_path / "opengraph.json"
    assert (
        _assert_ascii_json(
            runner.invoke(
                app, ["--json", "export", str(valid_json), "--output", str(og_out)]
            ).stdout
        )["command"]
        == "export"
    )


def test_scale_limits_truncation_and_fail_closed_zero_partial_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Bounded branching path & expansion truncation with explicit warnings/omissions.
    validated = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": USER_ID, "type": "user"},
                {"id": "G-MID", "type": "group"},
                {"id": GROUP_ID, "type": "group"},
            ],
            "relationships": [
                {"id": "R1", "source_id": USER_ID, "target_id": GROUP_ID, "type": "member_of"},
                {"id": "R2", "source_id": USER_ID, "target_id": "G-MID", "type": "member_of"},
                {"id": "R3", "source_id": "G-MID", "target_id": GROUP_ID, "type": "member_of"},
            ],
        }
    )
    assert validated.valid and validated.data is not None
    graph = build_graph(validated.data)

    capped_paths = analyze_paths(graph, USER_ID, [GROUP_ID], max_paths=1)
    assert capped_paths.truncated is True
    assert capped_paths.stop_reason == "max_paths"
    assert len(capped_paths.known_omitted_candidates) == 1
    rep_capped = build_report(validated.data, capped_paths)
    assert any("incomplete" in w for w in rep_capped.warnings)

    capped_exp = analyze_paths(graph, USER_ID, [GROUP_ID], max_expansions=1)
    assert capped_exp.truncated is True
    assert capped_exp.stop_reason == "max_expansions"
    assert capped_exp.known_omitted_candidates == ()

    # 2. Bundle max_findings cap & MAX_REPORT_BYTES fail-closed (no partial file written).
    _set_xdg(tmp_path, monkeypatch)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0

    zip_multi = tmp_path / "multi.zip"
    with zipfile.ZipFile(zip_multi, "w") as archive:
        archive.writestr(
            "users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 6},
                    "data": [
                        {"ObjectIdentifier": USER_ID, "ObjectType": "User"},
                        {"ObjectIdentifier": USER_TWO_ID, "ObjectType": "User"},
                    ],
                }
            ),
        )
        archive.writestr(
            "groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": GROUP_ID,
                            "ObjectType": "Group",
                            "Members": [
                                {"MemberId": USER_ID, "MemberType": "User"},
                                {"MemberId": USER_TWO_ID, "MemberType": "User"},
                            ],
                        }
                    ],
                }
            ),
        )

    assert runner.invoke(app, ["import", str(zip_multi), "--dataset", "corp"]).exit_code == 0
    inv_doc = json.loads(
        runner.invoke(
            app, ["--json", "investigation", "create", "--title", "Cap test", "--dataset", "corp"]
        ).stdout
    )
    inv_id = str(inv_doc["investigation_id"])

    from lattice.workspace import workspace_path

    capped_bundle = build_investigation_bundle(workspace_path(), inv_id, max_findings=1)
    assert capped_bundle["derived_findings"]["truncated"] is True
    assert capped_bundle["derived_findings"]["omissions"]
    capped_file = tmp_path / "capped-bundle.json"
    capped_file.write_text(json.dumps(capped_bundle), encoding="utf-8")
    assert verify_investigation_bundle(capped_file)["truncated"] is True

    over_cap_target = tmp_path / "never-written.json"
    monkeypatch.setattr(bundle_module, "MAX_REPORT_BYTES", 128)
    monkeypatch.setattr("lattice.reporting.MAX_REPORT_BYTES", 128)
    res = runner.invoke(app, ["investigation", "export", inv_id, "--output", str(over_cap_target)])
    assert res.exit_code == 2
    assert not over_cap_target.exists()
