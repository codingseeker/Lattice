"""Persistent dataset, snapshot, investigation, and analysis-run lifecycle."""

import json
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

import lattice.cli as cli_module
import lattice.lifecycle as lifecycle
from lattice.cli import app
from lattice.input import validate_value
from lattice.workspace import initialize, workspace_path

USER_ID = "S-1-5-21-100-200-300-1001"
GROUP_ID = "S-1-5-21-100-200-300-512"


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / key))


def _collection(tmp_path: Path, name: str = "sample.zip") -> Path:
    source = tmp_path / name
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(
            f"{Path(name).stem}_users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": USER_ID,
                            "ObjectType": "user",
                            "Properties": {"name": "analyst@example.test"},
                        }
                    ],
                }
            ),
        )
        archive.writestr(
            f"{Path(name).stem}_groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups", "version": 6},
                    "data": [
                        {
                            "ObjectIdentifier": GROUP_ID,
                            "ObjectType": "group",
                            "Properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST"},
                            "Members": [{"MemberId": USER_ID, "MemberType": "User"}],
                        }
                    ],
                }
            ),
        )
    return source


def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[CliRunner, Path]:
    _environment(tmp_path, monkeypatch)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    return runner, workspace_path()


def _finding_id(runner: CliRunner) -> str:
    listed = runner.invoke(app, ["findings"])
    assert listed.exit_code == 0, listed.output
    return next(line for line in listed.output.splitlines() if " — " in line).rsplit(
        " — ", maxsplit=1
    )[-1]


def _dataset_id(runner: CliRunner, name: str) -> str:
    listed = runner.invoke(app, ["dataset", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    datasets = json.loads(listed.stdout)["datasets"]
    return next(item["dataset_id"] for item in datasets if item["name"] == name)


def test_import_registers_dataset_and_snapshot_with_stable_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    source = _collection(tmp_path)
    imported = runner.invoke(app, ["import", str(source)])
    assert imported.exit_code == 0, imported.output

    listed = runner.invoke(app, ["dataset", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    datasets = json.loads(listed.stdout)["datasets"]
    assert len(datasets) == 1
    dataset = datasets[0]
    assert dataset["name"] == "sample"
    assert dataset["snapshot_count"] == 1
    assert dataset["latest_snapshot_id"].startswith("SNP-")

    snapshots = runner.invoke(app, ["snapshot", "list", "--json"])
    assert snapshots.exit_code == 0, snapshots.output
    snapshot = json.loads(snapshots.stdout)["snapshots"][0]
    assert snapshot["dataset_id"] == dataset["dataset_id"]
    assert snapshot["directory"] == "sample"
    assert snapshot["object_count"] == 2
    assert snapshot["relationship_count"] == 1
    assert len(snapshot["input_fingerprint"]) == 64

    # A fresh CLI invocation (a restart) reads the same persisted identities.
    reopened = runner.invoke(app, ["dataset", "list", "--json"])
    assert json.loads(reopened.stdout)["datasets"] == datasets
    registry = json.loads((root / "registry.json").read_text(encoding="utf-8"))
    assert registry["datasets"][dataset["dataset_id"]]["name"] == "sample"


def test_multiple_snapshots_belong_to_one_dataset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    first = _collection(tmp_path, "first.zip")
    second = _collection(tmp_path, "second.zip")
    assert runner.invoke(app, ["import", str(first)]).exit_code == 0
    dataset_id = _dataset_id(runner, "first")
    attached = runner.invoke(app, ["import", str(second), "--dataset", "first"])
    assert attached.exit_code == 0, attached.output

    shown = runner.invoke(app, ["dataset", "show", "first", "--json"])
    assert shown.exit_code == 0, shown.output
    record = json.loads(shown.stdout)
    assert record["dataset_id"] == dataset_id
    assert len(record["snapshots"]) == 2
    assert record["resolved_snapshot_id"] == record["snapshots"][-1]["snapshot_id"]
    assert record["snapshots"][0]["directory"] == "first"
    assert record["snapshots"][1]["directory"] == "second"

    filtered = runner.invoke(app, ["snapshot", "list", "--dataset", "first", "--json"])
    assert filtered.exit_code == 0, filtered.output
    assert len(json.loads(filtered.stdout)["snapshots"]) == 2

    # Findings resolve a logical dataset to the same latest snapshot as analyze,
    # report, and run, and accept a stable dataset identifier as well as a name.
    latest_directory = record["snapshots"][-1]["directory"]
    found_by_name = runner.invoke(app, ["findings", "--dataset", "first"])
    assert found_by_name.exit_code == 0, found_by_name.output
    assert f"Findings for {latest_directory}" in found_by_name.output
    found_by_id = runner.invoke(app, ["findings", "--dataset", dataset_id])
    assert found_by_id.exit_code == 0, found_by_id.output
    assert f"Findings for {latest_directory}" in found_by_id.output


def test_reimport_without_dataset_flag_creates_distinct_datasets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    source = _collection(tmp_path)
    assert runner.invoke(app, ["import", str(source)]).exit_code == 0
    assert runner.invoke(app, ["import", str(source)]).exit_code == 0
    names = [
        item["name"]
        for item in json.loads(runner.invoke(app, ["dataset", "list", "--json"]).stdout)["datasets"]
    ]
    assert names == ["sample", "sample-2"]
    for name in names:
        shown = runner.invoke(app, ["dataset", "show", name, "--json"])
        assert shown.exit_code == 0, shown.output
        assert len(json.loads(shown.stdout)["snapshots"]) == 1


def test_investigation_lifecycle_and_explicit_transitions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    dataset_id = _dataset_id(runner, "sample")

    created = runner.invoke(
        app,
        [
            "investigation",
            "create",
            "--title",
            "Synthetic exposure review",
            "--dataset",
            "sample",
            "--by",
            "Analyst A",
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output
    record = json.loads(created.stdout)
    investigation_id = record["investigation_id"]
    assert investigation_id.startswith("INV-")
    assert record["status"] == "open"
    assert record["created_by"] == "Analyst A"
    assert record["datasets"] == [{"dataset_id": dataset_id, "name": "sample"}]
    assert len(record["snapshots"]) == 1

    listed = runner.invoke(app, ["investigation", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    assert json.loads(listed.stdout)["investigations"][0]["investigation_id"] == investigation_id

    active = runner.invoke(
        app,
        [
            "investigation",
            "status",
            investigation_id,
            "--status",
            "active",
            "--note",
            "Triage started",
            "--by",
            "Analyst B",
        ],
    )
    assert active.exit_code == 0, active.output
    closed = runner.invoke(app, ["investigation", "status", investigation_id, "--status", "closed"])
    assert closed.exit_code == 0, closed.output
    illegal = runner.invoke(
        app, ["investigation", "status", investigation_id, "--status", "active"]
    )
    assert illegal.exit_code == 2
    assert "not permitted" in illegal.stderr
    reopened = runner.invoke(app, ["investigation", "status", investigation_id, "--status", "open"])
    assert reopened.exit_code == 0, reopened.output

    shown = runner.invoke(app, ["investigation", "show", investigation_id, "--json"])
    assert shown.exit_code == 0, shown.output
    record = json.loads(shown.stdout)
    assert record["status"] == "open"
    assert [item["to"] for item in record["history"]] == ["open", "active", "closed", "open"]
    assert record["notes"][0]["text"] == "Triage started"
    assert record["notes"][0]["by"] == "Analyst B"


def test_investigation_attachment_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    created = runner.invoke(
        app, ["investigation", "create", "--title", "Attachment review", "--json"]
    )
    investigation_id = json.loads(created.stdout)["investigation_id"]
    for _ in range(2):
        attached = runner.invoke(
            app, ["investigation", "attach", investigation_id, "--dataset", "sample"]
        )
        assert attached.exit_code == 0, attached.output
    shown = json.loads(
        runner.invoke(app, ["investigation", "show", investigation_id, "--json"]).stdout
    )
    assert len(shown["datasets"]) == 1
    assert len(shown["snapshots"]) == 1
    assert [item.get("event") for item in shown["history"]] == ["created", "evidence_attached"]


def test_investigation_accepts_dataset_and_snapshot_identifiers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    dataset_id = _dataset_id(runner, "sample")
    snapshots = json.loads(runner.invoke(app, ["snapshot", "list", "--json"]).stdout)["snapshots"]
    snapshot_id = snapshots[0]["snapshot_id"]

    created = runner.invoke(
        app,
        [
            "investigation",
            "create",
            "--title",
            "Identifier attachment",
            "--dataset",
            dataset_id,
            "--snapshot",
            snapshot_id,
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output
    record = json.loads(created.stdout)
    assert record["datasets"] == [{"dataset_id": dataset_id, "name": "sample"}]
    assert [item["snapshot_id"] for item in record["snapshots"]] == [snapshot_id]
    # The initial association is part of creation, not a duplicate transition.
    assert [item.get("event") for item in record["history"]] == ["created"]


def test_annotations_record_optional_analyst_and_never_mutate_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    finding_id = _finding_id(runner)
    dataset_path = root / "datasets" / "sample" / "dataset.json"
    before = dataset_path.read_bytes()

    annotated = runner.invoke(
        app,
        [
            "annotate",
            finding_id,
            "--status",
            "accepted-risk",
            "--justification",
            "Synthetic owner accepted the review lead.",
            "--by",
            "Analyst A",
        ],
    )
    assert annotated.exit_code == 0, annotated.output
    assert dataset_path.read_bytes() == before
    shown = runner.invoke(app, ["show", finding_id])
    assert shown.exit_code == 0, shown.output
    assert "by=Analyst A" in shown.output
    state = json.loads((root / "investigations.json").read_text(encoding="utf-8"))
    event = state["annotations"][finding_id]["history"][-1]
    assert event["by"] == "Analyst A"
    assert event["status"] == "accepted-risk"


def test_report_record_run_persists_provenance_and_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    dataset_id = _dataset_id(runner, "sample")

    reported = runner.invoke(
        app,
        [
            "report",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--format",
            "json",
            "--record-run",
        ],
    )
    assert reported.exit_code == 0, reported.output
    assert "Recorded analysis run RUN-" in reported.stderr
    report = json.loads(reported.stdout)
    run_id = reported.stderr.split("Recorded analysis run ", maxsplit=1)[1].split()[0]

    listed = runner.invoke(app, ["run", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    runs = json.loads(listed.stdout)["runs"]
    assert [item["run_id"] for item in runs] == [run_id]
    assert runs[0]["dataset_id"] == dataset_id
    assert runs[0]["reproducibility"] == "registered_inputs_and_versions_recorded"

    shown = runner.invoke(app, ["run", "show", run_id])
    assert shown.exit_code == 0, shown.output
    record = json.loads(shown.stdout)
    assert record["kind"] == "report"
    assert record["tool_version"] == report["tool_version"]
    assert record["report_schema_version"] == report["report_schema_version"]
    assert record["input_fingerprint"] == report["input_fingerprint"]
    assert record["dataset"]["dataset_id"] == dataset_id
    assert record["dataset"]["snapshot_id"]
    assert record["rule_versions"]
    assert record["analysis_configuration"]["source_id"] == USER_ID
    assert record["document"]["report_schema_version"] == report["report_schema_version"]
    assert any(item["finding_id"] for item in record["document"]["findings"])
    assert record["result_summary"]["finding_count"] == len(report["findings"])


def test_large_analysis_run_document_remains_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, root = _workspace(tmp_path, monkeypatch)
    padding = "x" * (5 * 1024 * 1024)
    record = lifecycle.record_analysis_run(
        root,
        kind="report",
        document={"tool_version": "0.1.0", "padding": padding},
        report_schema_version="1.4",
        input_fingerprint="0" * 64,
        dataset=None,
        analysis_configuration={},
        result_summary={},
        rule_versions={},
    )
    stored = lifecycle.read_run(root, record["run_id"])
    assert stored["document"]["padding"] == padding
    assert [item["run_id"] for item in lifecycle.list_runs(root)] == [record["run_id"]]


def test_file_input_run_does_not_claim_reproducibility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    fixture = Path("fixtures/synthetic/valid.json").resolve()
    reported = runner.invoke(
        app,
        [
            "report",
            str(fixture),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
            "--format",
            "json",
            "--record-run",
        ],
    )
    assert reported.exit_code == 0, reported.output
    run_id = reported.stderr.split("Recorded analysis run ", maxsplit=1)[1].split()[0]
    record = json.loads(runner.invoke(app, ["run", "show", run_id]).stdout)
    assert record["dataset"] is None
    assert record["reproducibility"]["status"] == ("not_claimed_inputs_or_versions_unavailable")
    assert record["reproducibility"]["input_fingerprint_matches_snapshot"] is False


def test_investigate_can_record_a_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, _ = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    investigated = runner.invoke(
        app,
        [
            "investigate",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--record-run",
        ],
    )
    assert investigated.exit_code == 0, investigated.output
    run_id = investigated.stderr.split("Recorded analysis run ", maxsplit=1)[1].split()[0]
    record = json.loads(runner.invoke(app, ["run", "show", run_id]).stdout)
    assert record["kind"] == "investigation"
    assert "cases" in record["document"]
    assert record["result_summary"]["case_count"] >= 1

    created = runner.invoke(app, ["investigation", "create", "--title", "Run link", "--json"])
    investigation_id = json.loads(created.stdout)["investigation_id"]
    linked = runner.invoke(app, ["investigation", "add-run", investigation_id, run_id])
    assert linked.exit_code == 0, linked.output
    shown = json.loads(
        runner.invoke(app, ["investigation", "show", investigation_id, "--json"]).stdout
    )
    assert shown["run_ids"] == [run_id]


def test_malformed_registry_is_reported_without_data_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    dataset_path = root / "datasets" / "sample" / "dataset.json"
    before = dataset_path.read_bytes()
    registry = root / "registry.json"
    registry.write_text("{not json", encoding="utf-8")
    registry.chmod(0o600)

    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert "Lifecycle registry problem" in doctor.stdout
    listed = runner.invoke(app, ["dataset", "list"])
    assert listed.exit_code == 2
    assert dataset_path.read_bytes() == before


def test_malformed_investigation_record_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    created = runner.invoke(app, ["investigation", "create", "--title", "Broken record", "--json"])
    investigation_id = json.loads(created.stdout)["investigation_id"]
    record_path = root / "investigations" / f"{investigation_id}.json"
    record_path.write_text("{}", encoding="utf-8")
    record_path.chmod(0o600)

    listed = runner.invoke(app, ["investigation", "list"])
    assert listed.exit_code == 2
    assert "unsupported investigation record format" in listed.stderr
    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert investigation_id in doctor.stdout


def test_failed_run_write_leaves_no_partial_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    original = lifecycle.atomic_write

    def fail_run_write(path: Path, value: object) -> None:
        if path.parent.name == "runs":
            raise OSError("synthetic run write failure")
        original(path, value)

    monkeypatch.setattr(lifecycle, "atomic_write", fail_run_write)
    reported = runner.invoke(
        app,
        [
            "report",
            "sample",
            "--source",
            USER_ID,
            "--target",
            GROUP_ID,
            "--format",
            "json",
            "--record-run",
        ],
    )
    assert reported.exit_code == 2
    assert "synthetic run write failure" in reported.stderr
    runs_directory = root / "runs"
    assert list(runs_directory.glob("*.json")) == []
    assert json.loads(runner.invoke(app, ["run", "list", "--json"]).stdout)["runs"] == []


def test_failed_import_rolls_back_registry_and_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    # The import command writes dataset.json and collection.json through its own
    # workspace-writer binding before registering the snapshot in lifecycle.
    original = cli_module.atomic_write

    def fail_collection(path: Path, value: object) -> None:
        if path.name == "collection.json":
            raise OSError("synthetic collection failure")
        original(path, value)

    monkeypatch.setattr(cli_module, "atomic_write", fail_collection)
    imported = runner.invoke(app, ["import", str(_collection(tmp_path))])
    assert imported.exit_code == 2
    assert not (root / "datasets" / "sample").exists()
    workspace = json.loads((root / "workspace.json").read_text(encoding="utf-8"))
    assert workspace["datasets"] == []
    registry = json.loads((root / "registry.json").read_text(encoding="utf-8"))
    assert registry["datasets"] == {}
    assert registry["snapshots"] == {}


def test_failed_workspace_index_write_rolls_back_registered_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    original = cli_module.atomic_write

    def fail_index(path: Path, value: object) -> None:
        if path.name == "workspace.json":
            raise OSError("synthetic workspace index failure")
        original(path, value)

    monkeypatch.setattr(cli_module, "atomic_write", fail_index)
    imported = runner.invoke(app, ["import", str(_collection(tmp_path))])
    assert imported.exit_code == 2
    assert "synthetic workspace index failure" in imported.stderr
    assert not (root / "datasets" / "sample").exists()
    assert json.loads((root / "workspace.json").read_text())["datasets"] == []
    registry = json.loads((root / "registry.json").read_text())
    assert registry["datasets"] == {}
    assert registry["snapshots"] == {}


def test_failed_second_snapshot_preserves_existing_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path, "first.zip"))]).exit_code == 0
    registry_before = json.loads((root / "registry.json").read_text())

    original = cli_module.atomic_write

    def fail_index(path: Path, value: object) -> None:
        if path.name == "workspace.json":
            raise OSError("synthetic workspace index failure")
        original(path, value)

    monkeypatch.setattr(cli_module, "atomic_write", fail_index)
    attached = runner.invoke(
        app, ["import", str(_collection(tmp_path, "second.zip")), "--dataset", "first"]
    )
    assert attached.exit_code == 2
    assert not (root / "datasets" / "second").exists()
    assert json.loads((root / "workspace.json").read_text())["datasets"] == ["first"]
    assert json.loads((root / "registry.json").read_text()) == registry_before
    shown = json.loads(runner.invoke(app, ["dataset", "show", "first", "--json"]).stdout)
    assert len(shown["snapshots"]) == 1


def test_unknown_snapshot_reference_is_reported_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    registry = json.loads((root / "registry.json").read_text(encoding="utf-8"))
    dataset_id = next(iter(registry["datasets"]))
    registry["datasets"][dataset_id]["snapshots"].append("SNP-AAAAAAAA")
    (root / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
    (root / "registry.json").chmod(0o600)

    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert "Lifecycle registry problem" in doctor.stdout
    assert "unknown snapshot" in doctor.stdout
    shown = runner.invoke(app, ["dataset", "show", "sample", "--json"])
    assert shown.exit_code == 2
    assert "unknown snapshot" in shown.stderr
    assert "Traceback" not in shown.stderr


def test_duplicate_snapshot_directory_is_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    registry = json.loads((root / "registry.json").read_text(encoding="utf-8"))
    snapshot_id, snapshot = next(iter(registry["snapshots"].items()))
    duplicate = dict(snapshot)
    duplicate["snapshot_id"] = "SNP-AAAAAAAA"
    registry["snapshots"]["SNP-AAAAAAAA"] = duplicate
    registry["datasets"][snapshot["dataset_id"]]["snapshots"].append("SNP-AAAAAAAA")
    (root / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
    (root / "registry.json").chmod(0o600)

    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert "maps two snapshots to one directory" in doctor.stdout


def test_orphan_dataset_directory_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    orphan = root / "datasets" / "orphan"
    orphan.mkdir(mode=0o700)
    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert "Dataset directory is not registered" in doctor.stdout


def test_registry_entry_missing_from_workspace_index_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    metadata = json.loads((root / "workspace.json").read_text(encoding="utf-8"))
    metadata["datasets"] = []
    (root / "workspace.json").write_text(json.dumps(metadata), encoding="utf-8")
    (root / "workspace.json").chmod(0o600)

    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 2
    assert "missing from the workspace index: sample" in doctor.stdout


def test_workspace_dataset_round_trips_and_fingerprint_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    stored = json.loads((root / "datasets" / "sample" / "dataset.json").read_text())
    parsed = validate_value(stored)
    assert parsed.valid and parsed.data is not None
    assert parsed.data.model_dump(mode="json") == stored

    snapshot = json.loads(runner.invoke(app, ["snapshot", "show", "sample", "--json"]).stdout)
    assert snapshot["input_fingerprint"] == lifecycle._dataset_fingerprint(parsed.data)
    dataset_file = root / "datasets" / "sample" / "dataset.json"
    assert stat.S_IMODE(dataset_file.stat().st_mode) == 0o600
    assert stat.S_IMODE((root / "registry.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((root / "investigations").stat().st_mode) == 0o700
    assert stat.S_IMODE((root / "runs").stat().st_mode) == 0o700


def test_new_files_are_owner_only_and_survive_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, root = _workspace(tmp_path, monkeypatch)
    assert runner.invoke(app, ["import", str(_collection(tmp_path))]).exit_code == 0
    created = runner.invoke(
        app, ["investigation", "create", "--title", "Reopen", "--dataset", "sample", "--json"]
    )
    investigation_id = json.loads(created.stdout)["investigation_id"]
    assert (
        runner.invoke(
            app,
            ["investigation", "status", investigation_id, "--status", "active"],
        ).exit_code
        == 0
    )

    reopened = CliRunner().invoke(app, ["investigation", "show", investigation_id, "--json"])
    assert reopened.exit_code == 0, reopened.output
    record = json.loads(reopened.stdout)
    assert record["status"] == "active"
    record_file = root / "investigations" / f"{investigation_id}.json"
    assert stat.S_IMODE(record_file.stat().st_mode) == 0o600
    assert initialize() == root
