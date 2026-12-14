"""Tests for Phase 2 Track C: global --json, comparison linking, and export bundles."""

from __future__ import annotations

import json
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import lattice.bundle as bundle_module
from lattice import __version__
from lattice.bundle import BundleError, verify_investigation_bundle
from lattice.cli import app
from lattice.lifecycle import LifecycleError, check_lifecycle

USER_ID = "S-1-5-21-100-200-300-1001"
USER_TWO_ID = "S-1-5-21-100-200-300-1002"
GROUP_ID = "S-1-5-21-100-200-300-512"
COMPUTER_ID = "S-1-5-21-100-200-300-2001"


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _write_collection(
    tmp_path: Path,
    name: str,
    *,
    extra_user: bool = False,
    delegated: bool = False,
    group_session: bool = False,
) -> Path:
    archive_path = tmp_path / name
    stem = Path(name).stem
    users: list[dict[str, object]] = [
        {
            "ObjectIdentifier": USER_ID,
            "ObjectType": "user",
            "Properties": {
                "name": "alice@example.test",
                "unconstraineddelegation": delegated,
            },
        }
    ]
    if extra_user:
        users.append(
            {
                "ObjectIdentifier": USER_TWO_ID,
                "ObjectType": "user",
                "Properties": {"name": "bob@example.test"},
            }
        )
    members: list[dict[str, object]] = [{"MemberId": USER_ID, "MemberType": "User"}]
    if extra_user:
        members.append({"MemberId": USER_TWO_ID, "MemberType": "User"})
    groups = [
        {
            "ObjectIdentifier": GROUP_ID,
            "ObjectType": "group",
            "Properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST"},
            "Members": members,
        }
    ]
    computers: list[dict[str, object]] = [
        {
            "ObjectIdentifier": COMPUTER_ID,
            "ObjectType": "computer",
            "Properties": {"name": "SRV01@EXAMPLE.TEST"},
            "Sessions": (
                {
                    "Collected": True,
                    "Results": [
                        {
                            "UserSID": GROUP_ID,
                            "UserType": "Group",
                            "ComputerSID": COMPUTER_ID,
                        }
                    ],
                }
                if group_session
                else {"Collected": True, "Results": []}
            ),
        }
    ]
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            f"{stem}_users.json",
            json.dumps({"meta": {"type": "users", "version": 6}, "data": users}),
        )
        archive.writestr(
            f"{stem}_groups.json",
            json.dumps({"meta": {"type": "groups", "version": 6}, "data": groups}),
        )
        archive.writestr(
            f"{stem}_computers.json",
            json.dumps({"meta": {"type": "computers", "version": 6}, "data": computers}),
        )
    return archive_path


def _setup_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[CliRunner, Path]:
    _environment(tmp_path, monkeypatch)
    runner = CliRunner()
    init_res = runner.invoke(app, ["--json", "init"])
    assert init_res.exit_code == 0, init_res.output
    assert json.loads(init_res.stdout)["command"] == "init"
    return runner, tmp_path / "XDG_DATA_HOME" / "lattice" / "workspaces" / "default"


def test_global_json_mode_across_cli_commands_and_non_leakage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _setup_workspace(tmp_path, monkeypatch)
    fixture = Path("fixtures/synthetic/valid.json").resolve()

    version_res = runner.invoke(app, ["--json", "--version"])
    assert version_res.exit_code == 0
    assert json.loads(version_res.stdout) == {"command": "version", "version": __version__}

    rules_res = runner.invoke(app, ["--json", "rules", "list"])
    assert rules_res.exit_code == 0
    rules_doc = json.loads(rules_res.stdout)
    assert rules_doc["command"] == "rules_list"
    assert len(rules_doc["rules"]) >= 1

    # Confirm global --json state never leaks into a subsequent normal invocation.
    human_rules = runner.invoke(app, ["rules", "list"])
    assert human_rules.exit_code == 0
    assert "LATTICE-AD-" in human_rules.stdout
    assert not human_rules.stdout.lstrip().startswith("{")

    rule_show = runner.invoke(app, ["--json", "rules", "show", "LATTICE-AD-MEMBERSHIP-PRIV-001"])
    assert rule_show.exit_code == 0
    assert json.loads(rule_show.stdout)["rule"]["rule_id"] == "LATTICE-AD-MEMBERSHIP-PRIV-001"

    bad_rule = runner.invoke(app, ["--json", "rules", "show", "NO-SUCH-RULE"])
    assert bad_rule.exit_code == 2

    status_res = runner.invoke(app, ["--json", "status"])
    assert status_res.exit_code == 0
    assert json.loads(status_res.stdout)["command"] == "status"

    doctor_ok = runner.invoke(app, ["--json", "doctor"])
    assert doctor_ok.exit_code == 0
    assert json.loads(doctor_ok.stdout) == {"command": "doctor", "ok": True, "issues": []}

    archive = _write_collection(tmp_path, "sample.zip", delegated=True, group_session=True)
    imported = runner.invoke(app, ["--json", "import", str(archive)])
    assert imported.exit_code == 0, imported.output
    import_doc = json.loads(imported.stdout)
    assert import_doc["command"] == "import"
    assert import_doc["snapshot_id"].startswith("SNP-")

    inspected = runner.invoke(app, ["--json", "inspect"])
    assert inspected.exit_code == 0, inspected.output
    inspect_doc = json.loads(inspected.stdout)
    assert inspect_doc["command"] == "inspect"
    assert inspect_doc["dataset"] == "sample"
    assert "users" in inspect_doc["available_categories"]

    ds_list = runner.invoke(app, ["--json", "dataset", "list"])
    assert ds_list.exit_code == 0
    assert len(json.loads(ds_list.stdout)["datasets"]) == 1

    ds_show = runner.invoke(app, ["--json", "dataset", "show", "sample"])
    assert ds_show.exit_code == 0
    assert json.loads(ds_show.stdout)["name"] == "sample"

    snap_list = runner.invoke(app, ["--json", "snapshot", "list"])
    assert snap_list.exit_code == 0
    assert len(json.loads(snap_list.stdout)["snapshots"]) == 1

    snap_show = runner.invoke(app, ["--json", "snapshot", "show", import_doc["snapshot_id"]])
    assert snap_show.exit_code == 0
    assert json.loads(snap_show.stdout)["snapshot_id"] == import_doc["snapshot_id"]

    findings_res = runner.invoke(app, ["--json", "findings"])
    assert findings_res.exit_code == 0, findings_res.output
    findings_doc = json.loads(findings_res.stdout)
    assert findings_doc["command"] == "findings"
    assert findings_doc["finding_count"] >= 2
    assert len(findings_doc["unmodeled_observations"]) == 1
    finding_id = findings_doc["findings"][0]["finding_id"]

    show_res = runner.invoke(app, ["--json", "show", finding_id])
    assert show_res.exit_code == 0, show_res.output
    show_doc = json.loads(show_res.stdout)
    assert show_doc["command"] == "show"
    assert show_doc["finding_id"] == finding_id

    ann_res = runner.invoke(
        app,
        [
            "--json",
            "annotate",
            finding_id,
            "--status",
            "accepted-risk",
            "--justification",
            "Authorized review",
            "--note",
            "Reviewed",
            "--by",
            "analyst-1",
        ],
    )
    assert ann_res.exit_code == 0, ann_res.output
    ann_doc = json.loads(ann_res.stdout)
    assert ann_doc["command"] == "annotate"
    assert ann_doc["status"] == "accepted-risk"

    val_ok = runner.invoke(app, ["--json", "validate", str(fixture)])
    assert val_ok.exit_code == 0
    assert json.loads(val_ok.stdout)["valid"] is True

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not json", encoding="utf-8")
    val_bad = runner.invoke(app, ["--json", "validate", str(bad_file)])
    assert val_bad.exit_code == 2
    assert json.loads(val_bad.stdout)["valid"] is False

    graph_res = runner.invoke(app, ["--json", "graph", str(fixture)])
    assert graph_res.exit_code == 0
    graph_doc = json.loads(graph_res.stdout)
    assert graph_doc["command"] == "graph"
    assert graph_doc["nodes"] > 0

    analyze_res = runner.invoke(
        app,
        ["--json", "analyze", "sample", "--source", USER_ID, "--target", GROUP_ID],
    )
    assert analyze_res.exit_code == 0, analyze_res.output
    analyze_doc = json.loads(analyze_res.stdout)
    assert analyze_doc["command"] == "analyze"
    assert len(analyze_doc["unconstrained_delegation"]) == 1
    assert len(analyze_doc["unmodeled_observations"]) == 1
    assert len(analyze_doc["paths"]) == 1

    # Report without --format defaults to json under global --json.
    report_stdout = runner.invoke(
        app,
        ["--json", "report", "sample", "--source", USER_ID, "--target", GROUP_ID],
    )
    assert report_stdout.exit_code == 0, report_stdout.output
    assert json.loads(report_stdout.stdout)["report_schema_version"] == "1.4"

    report_out = tmp_path / "report.html"
    report_file = runner.invoke(
        app,
        [
            "--json",
            "report",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--format",
            "html",
            "--output",
            str(report_out),
        ],
    )
    assert report_file.exit_code == 0, report_file.output
    assert json.loads(report_file.stdout)["command"] == "report"
    assert report_out.is_file()

    multi_dir = tmp_path / "multi-reports"
    report_multi = runner.invoke(
        app,
        [
            "--json",
            "report",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--format",
            "json,md",
            "--output",
            str(multi_dir),
        ],
    )
    assert report_multi.exit_code == 0, report_multi.output
    assert set(json.loads(report_multi.stdout)["formats"]) == {"json", "md"}

    inv_out = tmp_path / "investigate.json"
    investigate_res = runner.invoke(
        app,
        [
            "--json",
            "investigate",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--output",
            str(inv_out),
        ],
    )
    assert investigate_res.exit_code == 0, investigate_res.output
    assert json.loads(investigate_res.stdout)["command"] == "investigate"
    assert inv_out.is_file()

    og_out = tmp_path / "opengraph.json"
    export_res = runner.invoke(app, ["--json", "export", str(fixture), "--output", str(og_out)])
    assert export_res.exit_code == 0, export_res.output
    assert json.loads(export_res.stdout)["command"] == "export"
    assert og_out.is_file()

    # Corrupted workspace still exits 2 and emits JSON diagnostic in doctor --json.
    (root / "datasets" / "orphan").mkdir(mode=0o700)
    doctor_bad = runner.invoke(app, ["--json", "doctor"])
    assert doctor_bad.exit_code == 2
    doctor_bad_doc = json.loads(doctor_bad.stdout)
    assert doctor_bad_doc["ok"] is False
    assert doctor_bad_doc["issues"]


def test_compare_links_to_investigation_with_provenance_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _setup_workspace(tmp_path, monkeypatch)
    snap_one_zip = _write_collection(tmp_path, "snap1.zip", extra_user=False)
    snap_two_zip = _write_collection(tmp_path, "snap2.zip", extra_user=True)

    imp1 = json.loads(runner.invoke(app, ["--json", "import", str(snap_one_zip)]).stdout)
    imp2 = json.loads(
        runner.invoke(app, ["--json", "import", str(snap_two_zip), "--dataset", "snap1"]).stdout
    )
    snp1 = imp1["snapshot_id"]
    snp2 = imp2["snapshot_id"]

    created = json.loads(
        runner.invoke(
            app, ["--json", "investigation", "create", "--title", "Temporal diff", "--by", "alice"]
        ).stdout
    )
    inv_id = created["investigation_id"]

    # Self-comparison and unregistered file inputs fail closed without writing runs.
    self_cmp = runner.invoke(
        app,
        [
            "compare",
            "snap1",
            "snap1",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--investigation",
            inv_id,
        ],
    )
    assert self_cmp.exit_code == 2
    assert "two distinct snapshots" in self_cmp.stderr
    assert json.loads(runner.invoke(app, ["--json", "run", "list"]).stdout)["runs"] == []

    fixture = Path("fixtures/synthetic/valid.json").resolve()
    unreg_cmp = runner.invoke(
        app,
        [
            "compare",
            str(fixture),
            snp2,
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--investigation",
            inv_id,
        ],
    )
    assert unreg_cmp.exit_code == 2
    assert "registered dataset or snapshot" in unreg_cmp.stderr
    assert json.loads(runner.invoke(app, ["--json", "run", "list"]).stdout)["runs"] == []

    # Pre-existing output without --force fails before recording a run.
    existing_out = tmp_path / "cmp.json"
    existing_out.write_text("existing", encoding="utf-8")
    collide_cmp = runner.invoke(
        app,
        [
            "compare",
            snp1,
            snp2,
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--investigation",
            inv_id,
            "--output",
            str(existing_out),
        ],
    )
    assert collide_cmp.exit_code == 2
    assert json.loads(runner.invoke(app, ["--json", "run", "list"]).stdout)["runs"] == []

    # Valid linked comparison writes output, links snapshots & run, and preserves provenance.
    out_file = tmp_path / "linked-compare.json"
    linked_res = runner.invoke(
        app,
        [
            "--json",
            "compare",
            snp1,
            snp2,
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--investigation",
            inv_id,
            "--by",
            "alice",
            "--output",
            str(out_file),
        ],
    )
    assert linked_res.exit_code == 0, linked_res.output
    cli_summary = json.loads(linked_res.stdout)
    assert cli_summary["command"] == "compare"
    assert cli_summary["investigation_id"] == inv_id
    run_id = cli_summary["run_id"]
    assert run_id.startswith("RUN-")

    written_doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert written_doc["investigation"]["before_snapshot_id"] == snp1
    assert written_doc["investigation"]["after_snapshot_id"] == snp2
    assert (
        written_doc["investigation"]["reproducibility_status"]
        == "registered_inputs_and_versions_recorded"
    )

    run_doc = json.loads(runner.invoke(app, ["run", "show", run_id]).stdout)
    assert run_doc["kind"] == "comparison"
    assert run_doc["tool_version"] == __version__
    assert {item["snapshot_id"] for item in run_doc["datasets"]} == {snp1, snp2}
    assert run_doc["reproducibility"]["input_fingerprint_matches_snapshot"] is True

    run_list = json.loads(
        runner.invoke(app, ["--json", "run", "list", "--dataset", "snap1"]).stdout
    )
    assert [item["run_id"] for item in run_list["runs"]] == [run_id]
    assert set(run_list["runs"][0]["snapshot_ids"]) == {snp1, snp2}

    inv_human = runner.invoke(app, ["investigation", "show", inv_id])
    assert inv_human.exit_code == 0
    assert "Comparisons: 1" in inv_human.stdout
    assert f"{run_id}: {snp1} -> {snp2}" in inv_human.stdout

    inv_doc = json.loads(runner.invoke(app, ["--json", "investigation", "show", inv_id]).stdout)
    assert {item["snapshot_id"] for item in inv_doc["snapshots"]} == {snp1, snp2}
    assert len(inv_doc["comparisons"]) == 1
    assert inv_doc["comparisons"][0]["run_id"] == run_id
    assert inv_doc["comparisons"][0]["recorded_by"] == "alice"
    assert any(event.get("event") == "comparison_recorded" for event in inv_doc["history"])

    assert check_lifecycle(root) == []
    assert runner.invoke(app, ["doctor"]).exit_code == 0


def test_investigation_export_bundle_separation_determinism_and_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _setup_workspace(tmp_path, monkeypatch)
    snap1_zip = _write_collection(tmp_path, "before.zip", delegated=True, group_session=True)
    snap2_zip = _write_collection(tmp_path, "after.zip", extra_user=True, delegated=True)

    snp1 = json.loads(runner.invoke(app, ["--json", "import", str(snap1_zip)]).stdout)[
        "snapshot_id"
    ]
    snp2 = json.loads(
        runner.invoke(app, ["--json", "import", str(snap2_zip), "--dataset", "before"]).stdout
    )["snapshot_id"]

    inv_id = json.loads(
        runner.invoke(
            app, ["--json", "investigation", "create", "--title", "Bundle case", "--by", "alice"]
        ).stdout
    )["investigation_id"]
    assert (
        runner.invoke(
            app,
            [
                "investigation",
                "status",
                inv_id,
                "--status",
                "active",
                "--note",
                "Initial triage note",
                "--by",
                "alice",
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            [
                "compare",
                snp1,
                snp2,
                "--source",
                USER_ID,
                "--target",
                GROUP_ID,
                "--investigation",
                inv_id,
            ],
        ).exit_code
        == 0
    )

    findings_doc = json.loads(runner.invoke(app, ["--json", "findings"]).stdout)
    first_finding_id = findings_doc["findings"][0]["finding_id"]
    assert (
        runner.invoke(
            app,
            [
                "annotate",
                first_finding_id,
                "--status",
                "false-positive",
                "--justification",
                "Test account scope",
                "--note",
                "Suppress in triage",
                "--by",
                "alice",
            ],
        ).exit_code
        == 0
    )

    export_one = runner.invoke(app, ["investigation", "export", inv_id])
    export_two = runner.invoke(app, ["--json", "investigation", "export", inv_id])
    assert export_one.exit_code == 0, export_one.output
    assert export_two.exit_code == 0, export_two.output
    assert export_one.stdout == export_two.stdout

    bundle = json.loads(export_one.stdout)
    assert bundle["bundle_schema_version"] == "1.0"
    assert set(bundle) == {
        "bundle_schema_version",
        "investigation",
        "evidence_references",
        "derived_findings",
        "analyst_annotations",
        "limitations",
    }

    evidence = bundle["evidence_references"]
    assert len(evidence["datasets"]) == 1
    assert {item["snapshot_id"] for item in evidence["snapshots"]} == {snp1, snp2}
    assert len(evidence["comparisons"]) == 1
    # References must never embed raw snapshot object/relationship arrays.
    for snap_ref in evidence["snapshots"]:
        assert "objects" not in snap_ref
        assert "relationships" not in snap_ref

    derived = bundle["derived_findings"]
    assert derived["tool_version"] == __version__
    assert "LATTICE-AD-MEMBERSHIP-PRIV-001" in derived["rule_versions"]
    assert derived["truncated"] is False
    assert derived["finding_count"] >= 3
    assert any(item["finding_id"] == first_finding_id for item in derived["findings"])

    annotations = bundle["analyst_annotations"]
    assert annotations["count"] == 1
    assert annotations["annotations"][first_finding_id]["status"] == "false-positive"
    assert len(annotations["investigation_notes"]) == 1
    assert annotations["investigation_notes"][0]["text"] == "Initial triage note"

    # Bounded export via --max-findings marks truncation and omissions explicitly.
    bounded_res = runner.invoke(app, ["investigation", "export", inv_id, "--max-findings", "1"])
    assert bounded_res.exit_code == 0
    bounded = json.loads(bounded_res.stdout)
    assert bounded["derived_findings"]["finding_count"] == 1
    assert bounded["derived_findings"]["truncated"] is True
    assert bounded["derived_findings"]["omissions"]

    # --force without --output is rejected; existing output without --force is rejected.
    force_no_out = runner.invoke(app, ["investigation", "export", inv_id, "--force"])
    assert force_no_out.exit_code == 2

    out_path = tmp_path / "bundle.json"
    out_res = runner.invoke(
        app, ["--json", "investigation", "export", inv_id, "--output", str(out_path)]
    )
    assert out_res.exit_code == 0, out_res.output
    assert json.loads(out_res.stdout)["command"] == "investigation_export"
    assert out_path.read_text(encoding="utf-8") == export_one.stdout

    no_force = runner.invoke(app, ["investigation", "export", inv_id, "--output", str(out_path)])
    assert no_force.exit_code == 2

    with_force = runner.invoke(
        app, ["investigation", "export", inv_id, "--output", str(out_path), "--force"]
    )
    assert with_force.exit_code == 0

    # Oversized bundle fails closed via MAX_REPORT_BYTES.
    monkeypatch.setattr(bundle_module, "MAX_REPORT_BYTES", 100)
    oversized = runner.invoke(app, ["investigation", "export", inv_id])
    assert oversized.exit_code == 2
    assert "ReportSizeError" in oversized.stderr

    # Tampered snapshot dataset fails fingerprint verification fail-closed.
    monkeypatch.undo()
    _environment(tmp_path, monkeypatch)
    dataset_json = root / "datasets" / "before" / "dataset.json"
    data = json.loads(dataset_json.read_text(encoding="utf-8"))
    data["metadata"]["tampered"] = True
    dataset_json.write_text(json.dumps(data), encoding="utf-8")
    tampered_res = runner.invoke(app, ["investigation", "export", inv_id])
    assert tampered_res.exit_code == 2
    assert "fingerprint does not match" in tampered_res.stderr
    with pytest.raises(LifecycleError):
        raise LifecycleError("sanity")


def test_verify_investigation_bundle_unit_and_cli_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _setup_workspace(tmp_path, monkeypatch)
    snap1_zip = _write_collection(tmp_path, "before.zip", delegated=True)
    snap2_zip = _write_collection(tmp_path, "after.zip", extra_user=True, delegated=True)

    snp1 = json.loads(runner.invoke(app, ["--json", "import", str(snap1_zip)]).stdout)[
        "snapshot_id"
    ]
    snp2 = json.loads(
        runner.invoke(app, ["--json", "import", str(snap2_zip), "--dataset", "before"]).stdout
    )["snapshot_id"]

    inv_id = json.loads(
        runner.invoke(app, ["--json", "investigation", "create", "--title", "Verify bundle"]).stdout
    )["investigation_id"]
    assert (
        runner.invoke(
            app,
            [
                "compare",
                snp1,
                snp2,
                "--source",
                USER_ID,
                "--target",
                GROUP_ID,
                "--investigation",
                inv_id,
            ],
        ).exit_code
        == 0
    )

    report_res = runner.invoke(
        app,
        [
            "report",
            snp1,
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--format",
            "json",
            "--record-run",
        ],
    )
    assert report_res.exit_code == 0, report_res.output
    run_id = report_res.stderr.split("Recorded analysis run ", maxsplit=1)[1].split()[0]
    assert runner.invoke(app, ["investigation", "add-run", inv_id, run_id]).exit_code == 0

    finding_id = json.loads(runner.invoke(app, ["--json", "findings"]).stdout)["findings"][0][
        "finding_id"
    ]
    assert (
        runner.invoke(
            app,
            [
                "annotate",
                finding_id,
                "--status",
                "accepted-risk",
                "--justification",
                "Documented exception",
            ],
        ).exit_code
        == 0
    )

    bundle_path = tmp_path / "valid-bundle.json"
    exp_res = runner.invoke(app, ["investigation", "export", inv_id, "--output", str(bundle_path)])
    assert exp_res.exit_code == 0, exp_res.output

    # Valid standalone verification (human-readable and global --json).
    human_ok = runner.invoke(app, ["investigation", "verify-bundle", str(bundle_path)])
    assert human_ok.exit_code == 0, human_ok.output
    assert f"Verified investigation bundle {inv_id}" in human_ok.stdout

    json_ok = runner.invoke(app, ["--json", "investigation", "verify-bundle", str(bundle_path)])
    assert json_ok.exit_code == 0, json_ok.output
    json_doc = json.loads(json_ok.stdout)
    assert json_doc["command"] == "investigation_verify_bundle"
    assert json_doc["valid"] is True
    assert json_doc["workspace_verified"] is False
    assert json_doc["snapshot_count"] == 2
    assert json_doc["run_count"] == 1
    assert json_doc["comparison_count"] == 1

    # Valid --workspace verification without modifying registry.json.
    registry_file = root / "registry.json"
    registry_before = registry_file.read_bytes()
    ws_ok = runner.invoke(
        app, ["--json", "investigation", "verify-bundle", str(bundle_path), "--workspace"]
    )
    assert ws_ok.exit_code == 0, ws_ok.output
    assert json.loads(ws_ok.stdout)["workspace_verified"] is True
    assert registry_file.read_bytes() == registry_before

    # Symlink, directory, empty file, oversized file, malformed JSON, and non-finite numbers fail.
    symlink_path = tmp_path / "link-bundle.json"
    symlink_path.symlink_to(bundle_path)
    assert runner.invoke(app, ["investigation", "verify-bundle", str(symlink_path)]).exit_code == 2
    assert runner.invoke(app, ["investigation", "verify-bundle", str(tmp_path)]).exit_code == 2

    empty_path = tmp_path / "empty.json"
    empty_path.write_text("", encoding="utf-8")
    assert runner.invoke(app, ["investigation", "verify-bundle", str(empty_path)]).exit_code == 2

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert runner.invoke(app, ["investigation", "verify-bundle", str(bad_json)]).exit_code == 2

    nan_json = tmp_path / "nan.json"
    raw_text = bundle_path.read_text(encoding="utf-8")
    nan_json.write_text(
        raw_text.replace('"object_count":3', '"object_count":NaN'), encoding="utf-8"
    )
    nan_res = runner.invoke(app, ["investigation", "verify-bundle", str(nan_json)])
    assert nan_res.exit_code == 2
    assert "non-finite" in nan_res.stderr

    monkeypatch.setattr(bundle_module, "MAX_REPORT_BYTES", 100)
    with pytest.raises(BundleError, match="limit"):
        verify_investigation_bundle(bundle_path)
    monkeypatch.undo()
    _environment(tmp_path, monkeypatch)

    def write_variant(name: str, mutator: Callable[[dict[str, Any]], Any]) -> Path:
        candidate = json.loads(raw_text)
        assert isinstance(candidate, dict)
        mutator(candidate)
        target = tmp_path / f"{name}.json"
        target.write_text(json.dumps(candidate), encoding="utf-8")
        return target

    # Unsupported schema version.
    bad_schema = write_variant(
        "bad-schema", lambda doc: doc.__setitem__("bundle_schema_version", "2.0")
    )
    assert runner.invoke(app, ["investigation", "verify-bundle", str(bad_schema)]).exit_code == 2

    # Missing required top-level sections.
    def _drop_section(name: str) -> Callable[[dict[str, Any]], None]:
        def _mutate(doc: dict[str, Any]) -> None:
            doc.pop(name)

        return _mutate

    for section in (
        "evidence_references",
        "derived_findings",
        "analyst_annotations",
        "limitations",
    ):
        missing = write_variant(f"missing-{section}", _drop_section(section))
        assert runner.invoke(app, ["investigation", "verify-bundle", str(missing)]).exit_code == 2

    # Internal reference mismatch: annotation referencing absent finding.
    orphan_ann = write_variant(
        "orphan-ann",
        lambda doc: (
            doc["analyst_annotations"]["annotations"].__setitem__("LAT-NONEXISTENT0001", {}),
            doc["analyst_annotations"].__setitem__("count", 2),
        ),
    )
    orphan_ann_res = runner.invoke(app, ["investigation", "verify-bundle", str(orphan_ann)])
    assert orphan_ann_res.exit_code == 2
    assert "not present in derived_findings" in orphan_ann_res.stderr

    # Internal reference mismatch: run referencing unknown snapshot.
    bad_run = write_variant(
        "bad-run",
        lambda doc: doc["evidence_references"]["runs"][0]["dataset"].__setitem__(
            "snapshot_id", "SNP-DEADBEEF"
        ),
    )
    bad_run_res = runner.invoke(app, ["investigation", "verify-bundle", str(bad_run)])
    assert bad_run_res.exit_code == 2
    assert "unknown snapshot" in bad_run_res.stderr

    # Workspace check fails closed when snapshot fingerprint mismatches registry.json.
    def _mutate_before_fp(doc: dict[str, Any]) -> None:
        comp = doc["evidence_references"]["comparisons"][0]
        comp["before_fingerprint"] = "0" * 64
        for snap in doc["evidence_references"]["snapshots"]:
            if snap["snapshot_id"] == comp["before_snapshot_id"]:
                snap["input_fingerprint"] = "0" * 64

    fp_mismatch = write_variant("fp-mismatch", _mutate_before_fp)
    # Without --workspace, internal comparison & snapshot match each other, so it passes;
    assert runner.invoke(app, ["investigation", "verify-bundle", str(fp_mismatch)]).exit_code == 0
    # With --workspace, mismatch against registry.json fails closed with exit 2.
    ws_fail = runner.invoke(
        app, ["investigation", "verify-bundle", str(fp_mismatch), "--workspace"]
    )
    assert ws_fail.exit_code == 2
    assert "registry.json" in ws_fail.stderr

    # --workspace is strictly read-only and never creates registry.json when absent.
    registry_file.unlink()
    missing_reg = runner.invoke(
        app, ["investigation", "verify-bundle", str(bundle_path), "--workspace"]
    )
    assert missing_reg.exit_code == 2
    assert not registry_file.exists()


def test_investigation_summary_report_markdown_json_bounds_and_non_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(tmp_path, monkeypatch)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0

    before_zip = _write_collection(tmp_path, "rep_v1.zip", extra_user=False)
    after_zip = _write_collection(tmp_path, "rep_v2.zip", extra_user=True)
    imp1 = json.loads(
        runner.invoke(app, ["--json", "import", str(before_zip), "--dataset", "corp"]).stdout
    )
    imp2 = json.loads(
        runner.invoke(app, ["--json", "import", str(after_zip), "--dataset", "corp"]).stdout
    )
    snp1 = imp1["snapshot_id"]
    snp2 = imp2["snapshot_id"]

    inv_id = json.loads(
        runner.invoke(
            app,
            [
                "--json",
                "investigation",
                "create",
                "--title",
                "Quarterly <Review> `Scope`",
                "--by",
                "analyst",
            ],
        ).stdout
    )["investigation_id"]
    assert (
        runner.invoke(
            app,
            ["investigation", "status", inv_id, "--status", "active", "--note", "Started triage"],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            [
                "compare",
                snp1,
                snp2,
                "--source",
                USER_ID,
                "--target",
                GROUP_ID,
                "--investigation",
                inv_id,
                "--by",
                "analyst",
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            [
                "report",
                snp2,
                "--source",
                USER_ID,
                "--target",
                GROUP_ID,
                "--record-run",
            ],
        ).exit_code
        == 0
    )
    runs_list = json.loads(runner.invoke(app, ["--json", "run", "list"]).stdout)["runs"]
    report_run = next(item for item in runs_list if item["kind"] == "report")
    assert (
        runner.invoke(
            app, ["investigation", "add-run", inv_id, str(report_run["run_id"])]
        ).exit_code
        == 0
    )

    findings_doc = json.loads(runner.invoke(app, ["--json", "findings", "--dataset", snp2]).stdout)
    target_finding_id = findings_doc["findings"][0]["finding_id"]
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
                "Documented break-glass access",
                "--by",
                "analyst",
            ],
        ).exit_code
        == 0
    )

    md_path = tmp_path / "inv-summary.md"
    md_res = runner.invoke(
        app,
        ["investigation", "report", inv_id, "--format", "markdown", "--output", str(md_path)],
    )
    assert md_res.exit_code == 0, md_res.output
    md_text = md_path.read_text(encoding="utf-8")
    assert "# Lattice Investigation Summary Report" in md_text
    assert "## Datasets and Snapshots" in md_text
    assert "## Recorded Analysis Runs" in md_text
    assert "## Snapshot Comparisons" in md_text
    assert "## Derived Findings" in md_text
    assert "## Analyst Annotations and Notes" in md_text
    assert "## Limitations" in md_text
    assert "Documented break-glass access" in md_text
    assert "Quarterly \\<Review\\> \\`Scope\\`" in md_text

    # Without --force, overwriting an existing report fails cleanly.
    assert (
        runner.invoke(
            app,
            ["investigation", "report", inv_id, "--format", "markdown", "--output", str(md_path)],
        ).exit_code
        == 2
    )

    # Global --json writing a JSON report to a file emits metadata on stdout and report to disk.
    json_path = tmp_path / "inv-summary.json"
    json_res = runner.invoke(
        app,
        [
            "--json",
            "investigation",
            "report",
            inv_id,
            "--format",
            "json",
            "--output",
            str(json_path),
        ],
    )
    assert json_res.exit_code == 0, json_res.output
    stdout_meta = json.loads(json_res.stdout)
    assert stdout_meta["command"] == "investigation_report"
    assert stdout_meta["format"] == "json"
    report_payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert report_payload["investigation_report_schema_version"] == "1.0"
    assert report_payload["summary"]["snapshot_count"] == 2
    assert report_payload["summary"]["comparison_count"] == 1
    assert report_payload["summary"]["run_count"] == 1
    assert report_payload["summary"]["annotated_finding_count"] == 1
    assert len(report_payload["derived_findings"]["findings"]) >= 1

    # Deterministic re-generation on unchanged workspace state.
    repeat = runner.invoke(app, ["--json", "investigation", "report", inv_id])
    assert repeat.exit_code == 0, repeat.output
    assert json.loads(repeat.stdout) == report_payload

    # Invalid format is rejected with exit 2.
    assert (
        runner.invoke(app, ["investigation", "report", inv_id, "--format", "html"]).exit_code == 2
    )

    # Enforces MAX_REPORT_BYTES limit.
    monkeypatch.setattr(bundle_module, "MAX_REPORT_BYTES", 256, raising=False)
    monkeypatch.setattr("lattice.reporting.MAX_REPORT_BYTES", 256, raising=False)
    over_limit = runner.invoke(app, ["investigation", "report", inv_id, "--format", "json"])
    assert over_limit.exit_code == 2
