"""Tests for deterministic workspace backup, verification, and clean recovery."""

from __future__ import annotations

import json
import os
import shutil
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.backup import MANIFEST_FILENAME, backup_workspace, verify_workspace_backup
from lattice.cli import app
from lattice.workspace import workspace_path

USER_ID = "S-1-5-21-100-200-300-1001"
GROUP_ID = "S-1-5-21-100-200-300-512"


def _set_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slot: str = "xdg") -> None:
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(tmp_path / slot / key))


def _seed_workspace(tmp_path: Path, runner: CliRunner) -> tuple[Path, str]:
    assert runner.invoke(app, ["init"]).exit_code == 0
    root = workspace_path()

    archive = tmp_path / "corp.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(
            "users.json",
            json.dumps(
                {
                    "meta": {"type": "users", "version": 6, "collected": "2026-12-10T00:00:00Z"},
                    "data": [{"ObjectIdentifier": USER_ID, "ObjectType": "User"}],
                }
            ),
        )
        bundle.writestr(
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

    imported = json.loads(
        runner.invoke(app, ["--json", "import", str(archive), "--dataset", "corp"]).stdout
    )
    snap_id = imported["snapshot_id"]
    inv_doc = json.loads(
        runner.invoke(
            app,
            ["--json", "investigation", "create", "--title", "Backup Drill", "--dataset", "corp"],
        ).stdout
    )
    findings_doc = json.loads(
        runner.invoke(app, ["--json", "findings", "--dataset", snap_id]).stdout
    )
    finding_id = findings_doc["findings"][0]["finding_id"]
    assert (
        runner.invoke(
            app,
            [
                "annotate",
                finding_id,
                "--dataset",
                snap_id,
                "--status",
                "accepted-risk",
                "--justification",
                "Verified test exception",
                "--by",
                "analyst",
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            ["report", "corp", "--source", USER_ID, "--target", GROUP_ID, "--record-run"],
        ).exit_code
        == 0
    )
    # Reports directory must remain excluded from private state backup.
    stale_report = root / "reports" / "scratch.txt"
    stale_report.write_text("do-not-back-up", encoding="utf-8")
    os.chmod(stale_report, 0o600)
    return root, str(inv_doc["investigation_id"])


def test_workspace_backup_determinism_permissions_and_non_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_xdg(tmp_path, monkeypatch)
    runner = CliRunner()
    root, _ = _seed_workspace(tmp_path, runner)

    before_files = sorted(
        (
            path.relative_to(root).as_posix(),
            path.read_bytes(),
        )
        for path in root.rglob("*")
        if path.is_file()
    )

    backup_one = tmp_path / "backup-one"
    backup_two = tmp_path / "backup-two"

    res_one = runner.invoke(app, ["--json", "workspace", "backup", str(backup_one)])
    assert res_one.exit_code == 0, res_one.output
    doc_one = json.loads(res_one.stdout)
    assert doc_one["command"] == "workspace_backup"
    assert doc_one["backup_schema_version"] == "1.0"
    assert not (backup_one / "reports").exists()

    res_two = runner.invoke(app, ["workspace", "backup", str(backup_two)])
    assert res_two.exit_code == 0, res_two.output
    assert (backup_one / MANIFEST_FILENAME).read_bytes() == (
        backup_two / MANIFEST_FILENAME
    ).read_bytes()

    # Enforce 0700 on all directories and 0600 on all files in backup.
    assert stat.S_IMODE(backup_one.stat().st_mode) == 0o700
    for item in backup_one.rglob("*"):
        if item.is_dir():
            assert stat.S_IMODE(item.stat().st_mode) == 0o700
        else:
            assert stat.S_IMODE(item.stat().st_mode) == 0o600

    verified = runner.invoke(app, ["--json", "workspace", "verify-backup", str(backup_one)])
    assert verified.exit_code == 0, verified.output
    verify_doc = json.loads(verified.stdout)
    assert verify_doc["command"] == "workspace_verify_backup"
    assert verify_doc["valid"] is True
    assert verify_doc["workspace_verified"] is True

    # Live workspace remains untouched after backup and verification.
    after_files = sorted(
        (
            path.relative_to(root).as_posix(),
            path.read_bytes(),
        )
        for path in root.rglob("*")
        if path.is_file()
    )
    assert before_files == after_files

    # Existing destination and in-workspace destinations are refused.
    assert runner.invoke(app, ["workspace", "backup", str(backup_one)]).exit_code == 2
    assert runner.invoke(app, ["workspace", "backup", str(root / "nested")]).exit_code == 2


def test_workspace_verify_backup_detects_tampering_symlinks_and_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_xdg(tmp_path, monkeypatch)
    runner = CliRunner()
    _seed_workspace(tmp_path, runner)

    source_backup = tmp_path / "good-backup"
    assert runner.invoke(app, ["workspace", "backup", str(source_backup)]).exit_code == 0

    def clone(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(source_backup, target)
        os.chmod(target, 0o700)
        for item in target.rglob("*"):
            os.chmod(item, 0o700 if item.is_dir() else 0o600)
        return target

    # 1. Modified file -> SHA-256 / byte mismatch.
    tampered = clone("tampered-file")
    ws_file = tampered / "workspace.json"
    ws_data = json.loads(ws_file.read_text(encoding="utf-8"))
    ws_data["name"] = "tampered"
    ws_file.write_text(json.dumps(ws_data), encoding="utf-8")
    os.chmod(ws_file, 0o600)
    assert runner.invoke(app, ["workspace", "verify-backup", str(tampered)]).exit_code == 2

    # 2. Missing backed-up file.
    missing = clone("missing-file")
    (missing / "investigations.json").unlink()
    assert runner.invoke(app, ["workspace", "verify-backup", str(missing)]).exit_code == 2

    # 3. Manifest mismatch (tampered entry digest).
    manifest_tamper = clone("manifest-mismatch")
    manifest_path = manifest_tamper / MANIFEST_FILENAME
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["entries"][-1]["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest_doc), encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    assert runner.invoke(app, ["workspace", "verify-backup", str(manifest_tamper)]).exit_code == 2

    # 4. Symlink inside backup & symlink backup root.
    symlinked_entry = clone("symlink-entry")
    decoy = tmp_path / "outside.json"
    decoy.write_text("{}", encoding="utf-8")
    (symlinked_entry / "runs" / "evil.json").symlink_to(decoy)
    assert runner.invoke(app, ["workspace", "verify-backup", str(symlinked_entry)]).exit_code == 2

    symlink_root = tmp_path / "symlink-root"
    symlink_root.symlink_to(source_backup)
    assert runner.invoke(app, ["workspace", "verify-backup", str(symlink_root)]).exit_code == 2

    # 5. Broad file permissions (0644 instead of 0600) & broad dir permissions (0755).
    broad_perm = clone("broad-perm")
    os.chmod(broad_perm / "workspace.json", 0o644)
    assert runner.invoke(app, ["workspace", "verify-backup", str(broad_perm)]).exit_code == 2

    broad_dir = clone("broad-dir")
    os.chmod(broad_dir / "datasets", 0o755)  # noqa: S103
    assert runner.invoke(app, ["workspace", "verify-backup", str(broad_dir)]).exit_code == 2


def test_workspace_clean_restore_passes_doctor_and_preserves_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_xdg(tmp_path, monkeypatch, slot="src_xdg")
    runner = CliRunner()
    _, inv_id = _seed_workspace(tmp_path, runner)

    backup_dir = tmp_path / "clean-backup"
    backup_workspace(workspace_path(), backup_dir)
    verify_doc = verify_workspace_backup(backup_dir)
    assert verify_doc["valid"] is True

    # Restore into a fresh XDG workspace tree without mutating the backup.
    _set_xdg(tmp_path, monkeypatch, slot="restored_xdg")
    assert runner.invoke(app, ["init"]).exit_code == 0
    restored_root = workspace_path()
    for name in (
        "workspace.json",
        "registry.json",
        "investigations.json",
        "datasets",
        "investigations",
        "runs",
    ):
        src_item = backup_dir / name
        dst_item = restored_root / name
        if src_item.is_dir():
            if dst_item.exists():
                shutil.rmtree(dst_item)
            shutil.copytree(src_item, dst_item)
            os.chmod(dst_item, 0o700)
            for child in dst_item.rglob("*"):
                os.chmod(child, 0o700 if child.is_dir() else 0o600)
        elif src_item.is_file():
            shutil.copyfile(src_item, dst_item)
            os.chmod(dst_item, 0o600)

    doctor = runner.invoke(app, ["--json", "doctor"])
    assert doctor.exit_code == 0, doctor.output
    assert json.loads(doctor.stdout)["ok"] is True

    inv_show = json.loads(runner.invoke(app, ["--json", "investigation", "show", inv_id]).stdout)
    assert inv_show["title"] == "Backup Drill"
    assert len(inv_show["snapshots"]) == 1

    runs_doc = json.loads(runner.invoke(app, ["--json", "run", "list"]).stdout)
    assert len(runs_doc["runs"]) == 1
