"""Regression tests for nmap-style single-command scan, direct diff, and Rich UX."""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import lattice.console as console_module
from lattice.cli import app

DOMAIN_SID = "S-1-5-21-100-200-300"
USER_ALICE_ID = f"{DOMAIN_SID}-1101"
USER_BOB_ID = f"{DOMAIN_SID}-1102"
USER_ADMIN2_ID = f"{DOMAIN_SID}-1103"
GROUP_HELP_ID = f"{DOMAIN_SID}-2101"
GROUP_DA_ID = f"{DOMAIN_SID}-512"


def _write_sharphound_dir(target_dir: Path, *, include_bob_pg: bool = True) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    users_data: list[dict[str, Any]] = [
        {
            "ObjectIdentifier": USER_ALICE_ID,
            "Properties": {"name": "ALICE@CORP.LOCAL"},
            "PrimaryGroupSID": f"{DOMAIN_SID}-513",
        },
        {
            "ObjectIdentifier": USER_BOB_ID,
            "Properties": {"name": "BOB@CORP.LOCAL"},
            "PrimaryGroupSID": GROUP_DA_ID if include_bob_pg else f"{DOMAIN_SID}-513",
        },
    ]
    if not include_bob_pg:
        users_data.append(
            {
                "ObjectIdentifier": USER_ADMIN2_ID,
                "Properties": {"name": "ALICE.SVC@CORP.LOCAL"},
                "PrimaryGroupSID": GROUP_DA_ID,
            }
        )
    users_doc = {
        "meta": {"methods": 0, "type": "users", "count": len(users_data), "version": 6},
        "data": users_data,
    }
    groups_doc = {
        "meta": {"methods": 0, "type": "groups", "count": 2, "version": 6},
        "data": [
            {
                "ObjectIdentifier": GROUP_HELP_ID,
                "Properties": {"name": "HELPDESK@CORP.LOCAL"},
                "Members": [{"ObjectIdentifier": USER_ALICE_ID, "ObjectType": "User"}],
            },
            {
                "ObjectIdentifier": GROUP_DA_ID,
                "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                "Members": [{"ObjectIdentifier": GROUP_HELP_ID, "ObjectType": "Group"}],
            },
        ],
    }
    (target_dir / "20261214_users.json").write_text(json.dumps(users_doc), encoding="utf-8")
    (target_dir / "20261214_groups.json").write_text(json.dumps(groups_doc), encoding="utf-8")
    (target_dir / "notes.txt").write_text("collector log", encoding="utf-8")
    (target_dir / "misc.json").write_text('{"note": "ignored"}', encoding="utf-8")
    return target_dir


def _build_zip_from_dir(source_dir: Path, zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in ("20261214_users.json", "20261214_groups.json"):
            archive.write(source_dir / name, arcname=name)
    return zip_path


def _isolate_env_and_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    home_dir = tmp_path / "isolated_home"
    home_dir.mkdir()
    cwd_dir = tmp_path / "isolated_cwd"
    cwd_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(home_dir / key))
    monkeypatch.chdir(cwd_dir)
    return home_dir, cwd_dir


def test_single_command_scan_supports_dir_zip_json_and_zero_disk_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_dir = _write_sharphound_dir(tmp_path / "sharphound_dump")
    try:
        os.symlink(dump_dir / "20261214_users.json", dump_dir / "20261214_computers.json")
    except OSError:
        pass
    zip_path = _build_zip_from_dir(dump_dir, tmp_path / "collection.zip")
    valid_json = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic" / "valid.json"

    home_dir, cwd_dir = _isolate_env_and_cwd(tmp_path, monkeypatch)
    runner = CliRunner()

    for target_arg, expected_kind, expect_priv_badge in (
        (str(dump_dir), "sharphound_directory", True),
        (str(zip_path), "sharphound_zip", True),
        (str(dump_dir / "20261214_groups.json"), "sharphound_json", True),
        (str(valid_json), "lattice_json", False),
    ):
        res = runner.invoke(app, [target_arg])
        assert res.exit_code == 0, f"{target_arg}: {res.output}"
        assert "\x1b" not in res.stdout
        assert "Mode: offline-read-only" in res.stdout
        assert f"({expected_kind})" in res.stdout
        if expect_priv_badge:
            assert "[PRIV-GROUP]" in res.stdout
            assert "Verify:" in res.stdout
        else:
            assert "Findings: none matched." in res.stdout
        assert "does not establish exploitability" in res.stdout
        assert "Lattice done: 1 target scanned" in res.stdout

    assert list(home_dir.iterdir()) == []
    assert list(cwd_dir.iterdir()) == []


def test_scan_from_to_name_resolution_ambiguity_and_display_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_dir = _write_sharphound_dir(tmp_path / "dump", include_bob_pg=False)
    home_dir, cwd_dir = _isolate_env_and_cwd(tmp_path, monkeypatch)
    runner = CliRunner()

    # Exact case-insensitive match avoids substring collision with ALICE.SVC.
    unique = runner.invoke(
        app,
        [str(dump_dir), "--from", "ALICE@CORP.LOCAL", "--to", "Domain Admins"],
    )
    assert unique.exit_code == 0, unique.output
    assert "──[member_of]──▶" in unique.stdout
    assert "Paths (1): ALICE@CORP.LOCAL -> DOMAIN ADMINS@CORP.LOCAL" in unique.stdout

    # Ambiguous substring matching both ALICE@CORP.LOCAL and ALICE.SVC@CORP.LOCAL fails cleanly.
    ambiguous = runner.invoke(app, [str(dump_dir), "--from", "alice"])
    assert ambiguous.exit_code == 2
    assert "ambiguous" in ambiguous.output
    assert USER_ALICE_ID in ambiguous.output
    assert USER_ADMIN2_ID in ambiguous.output

    # Unmatched query fails closed.
    missing = runner.invoke(app, [str(dump_dir), "--from", "nobody-matches"])
    assert missing.exit_code == 2
    assert "no objects matched" in missing.output

    # --verbose includes evidence IDs; --quiet hides banners; --no-color drops ANSI.
    verbose_res = runner.invoke(app, ["scan", str(dump_dir), "--verbose"])
    assert verbose_res.exit_code == 0, verbose_res.output
    assert "Evidence:  relationships=" in verbose_res.stdout

    quiet_res = runner.invoke(app, ["scan", str(dump_dir), "--quiet"])
    assert quiet_res.exit_code == 0, quiet_res.output
    assert "Mode: offline-read-only" not in quiet_res.stdout
    assert "Lattice done:" not in quiet_res.stdout
    assert "[PRIV-GROUP]" in quiet_res.stdout

    no_color_res = runner.invoke(app, [str(dump_dir), "--no-color"])
    assert no_color_res.exit_code == 0, no_color_res.output
    assert "\x1b" not in no_color_res.stdout

    assert list(home_dir.iterdir()) == []
    assert list(cwd_dir.iterdir()) == []


def test_one_command_diff_supports_directories_zips_and_json_with_zero_disk_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before_dir = _write_sharphound_dir(tmp_path / "snap_before", include_bob_pg=True)
    after_dir = _write_sharphound_dir(tmp_path / "snap_after", include_bob_pg=False)
    after_zip = _build_zip_from_dir(after_dir, tmp_path / "after.zip")

    home_dir, cwd_dir = _isolate_env_and_cwd(tmp_path, monkeypatch)
    runner = CliRunner()

    diff_res = runner.invoke(app, ["diff", str(before_dir), str(after_zip)])
    assert diff_res.exit_code == 0, diff_res.output
    assert "\x1b" not in diff_res.stdout
    assert "Mode: offline-read-only" in diff_res.stdout
    assert "+ ADDED OBJECTS" in diff_res.stdout
    assert "ALICE.SVC@CORP.LOCAL" in diff_res.stdout
    assert "+ ADDED RELATIONSHIPS" in diff_res.stdout
    assert "- REMOVED RELATIONSHIPS" in diff_res.stdout
    assert "+ ADDED FINDINGS" in diff_res.stdout
    assert "- REMOVED FINDINGS" in diff_res.stdout
    assert "Lattice diff done in" in diff_res.stdout

    quiet_diff = runner.invoke(app, ["diff", str(before_dir), str(after_dir), "--quiet"])
    assert quiet_diff.exit_code == 0, quiet_diff.output
    assert "Mode: offline-read-only" not in quiet_diff.stdout
    assert "+ ADDED OBJECTS" in quiet_diff.stdout

    json_diff = runner.invoke(app, ["diff", str(before_dir), str(after_dir), "--json"])
    assert json_diff.exit_code == 0, json_diff.output
    assert "\x1b" not in json_diff.stdout
    assert json_diff.stdout.isascii()
    doc = json.loads(json_diff.stdout)
    assert doc["command"] == "diff"
    assert doc["summary"]["objects"]["added"] == 1
    assert doc["summary"]["findings"]["added"] >= 1
    assert doc["summary"]["findings"]["removed"] >= 1

    assert list(home_dir.iterdir()) == []
    assert list(cwd_dir.iterdir()) == []


def test_scan_json_output_and_tty_status_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_dir = _write_sharphound_dir(tmp_path / "dump")
    home_dir, _ = _isolate_env_and_cwd(tmp_path, monkeypatch)
    runner = CliRunner()

    for argv in (
        ["--json", str(dump_dir)],
        [str(dump_dir), "--json"],
        ["scan", str(dump_dir), "--json"],
    ):
        res = runner.invoke(app, argv)
        assert res.exit_code == 0, res.output
        assert "\x1b" not in res.output
        assert "Lattice done:" not in res.output
        assert res.stdout.isascii()
        doc: dict[str, Any] = json.loads(res.stdout)
        assert doc["command"] == "scan"
        assert doc["target_kind"] == "sharphound_directory"
        assert doc["finding_count"] >= 2
        assert doc["ingest"]["categories"] == ["groups", "users"]

    out_path = tmp_path / "scan-out.json"
    written = runner.invoke(app, [str(dump_dir), "--json", "--output", str(out_path)])
    assert written.exit_code == 0, written.output
    assert json.loads(out_path.read_text(encoding="utf-8"))["command"] == "scan"
    assert list(home_dir.iterdir()) == []

    # Simulated TTY enables stderr status only for non-quiet human output.
    monkeypatch.setattr(console_module, "is_interactive_stdout", lambda: True)
    assert console_module.should_show_status(json_mode=False, quiet=False) is True
    assert console_module.should_show_status(json_mode=True, quiet=False) is False
    assert console_module.should_show_status(json_mode=False, quiet=True) is False
    assert console_module.should_use_color(no_color=True, json_mode=False) is False
    assert console_module.should_use_color(no_color=False, json_mode=False, quiet=True) is False
    monkeypatch.setenv("NO_COLOR", "1")
    assert console_module.should_use_color(no_color=False, json_mode=False) is False


def test_existing_subcommands_continue_to_route_normally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home_dir, _ = _isolate_env_and_cwd(tmp_path, monkeypatch)
    runner = CliRunner()
    valid_json = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic" / "valid.json"

    assert runner.invoke(app, ["validate", str(valid_json)]).exit_code == 0
    assert (
        runner.invoke(
            app,
            ["analyze", str(valid_json), "--source", "SYN-USER-001", "--target", "SYN-GROUP-001"],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            ["report", str(valid_json), "--source", "SYN-USER-001", "--target", "SYN-GROUP-001"],
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["rules", "list"]).exit_code == 0
    assert runner.invoke(app, ["--version"]).exit_code == 0
    assert list(home_dir.iterdir()) == []

    assert runner.invoke(app, ["init"]).exit_code == 0
    assert runner.invoke(app, ["workspace", "--help"]).exit_code == 0
    assert runner.invoke(app, ["investigation", "list"]).exit_code == 0
    assert runner.invoke(app, ["nonexistent-target-or-cmd"]).exit_code == 2
