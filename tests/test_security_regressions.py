"""Security regression tests for local-input and local-output boundaries.

Each test names the security requirement it protects. These are behavioral
checks, not proof that the application is secure.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import socket
import stat
import tempfile
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

import lattice.reporting as reporting
from lattice.cli import app
from lattice.input import parse_text, validate_value
from lattice.reporting import ReportWriteError, write_report_content

runner = CliRunner()


def _minimal() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "objects": [
            {"id": "SYN-S", "type": "user"},
            {"id": "SYN-T", "type": "group"},
        ],
        "relationships": [
            {"id": "SYN-R", "source_id": "SYN-S", "target_id": "SYN-T", "type": "member_of"}
        ],
    }


def _mode_stat(mode: int, uid: int) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 0, uid, 0, 0, 0, 0, 0))


def _assert_no_staging_entries(directory: Path) -> None:
    assert list(directory.glob(".lattice-report-*")) == []


def _require_descriptor_publication() -> None:
    if not reporting._descriptor_publication_supported():
        pytest.skip("descriptor-relative publication primitives are unavailable")


def test_diagnostic_location_escapes_terminal_controls() -> None:
    """SR-1 / ASVS V1: untrusted diagnostic text cannot emit terminal controls."""
    key = "\x1b[31mFAKE\x1b[0m"
    result = validate_value(
        {**_minimal(), "metadata": {key: [1, 2]}},
    )
    assert not result.valid
    location = result.errors[0].location
    assert "\x1b" not in location
    assert "\\x1b[31m" in location


def test_duplicate_key_echo_escapes_terminal_controls() -> None:
    """SR-1 / ASVS V1: duplicate-key echoes are printable and bounded."""
    text = '{"schema_version":"1.0","\\u001b[31m":1,"\\u001b[31m":2}'
    result = parse_text(text)
    assert result.errors[0].code == "duplicate_json_field"
    message = result.errors[0].message
    assert "\x1b" not in message
    assert "\\x1b" in message


@pytest.mark.parametrize("escaped_key", ["\\u202e", "\\u2069"])
def test_bidi_controls_are_escaped(escaped_key: str) -> None:
    """SR-1 / ASVS V1: bidi overrides cannot visually reorder diagnostics."""
    text = (
        '{"schema_version":"1.0","metadata":{"'
        + escaped_key
        + '":[1]},"objects":[],"relationships":[]}'
    )
    result = parse_text(text)
    assert not result.valid
    assert escaped_key in result.errors[0].location


def test_lone_surrogate_in_duplicate_key_is_escaped() -> None:
    """SR-1 / ASVS V1: lone surrogates cannot break terminal encoding."""
    result = parse_text('{"\\ud800":1,"\\ud800":2}')
    assert result.errors[0].code == "duplicate_json_field"
    message = result.errors[0].message
    assert "\\ud800" in message
    assert all(ord(character) < 0xD800 or ord(character) > 0xDFFF for character in message)


def test_cli_validate_does_not_emit_raw_terminal_escapes(tmp_path: Path) -> None:
    """SR-1 / ASVS V1: the CLI prints escaped diagnostics, not terminal controls."""
    input_path = tmp_path / "hostile.json"
    input_path.write_text(
        '{"schema_version":"1.0","metadata":{"\\u001b[31mFAKE\\u001b[0m":[1]},'
        '"objects":[],"relationships":[]}',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["validate", str(input_path)])
    assert result.exit_code == 2
    assert "\x1b" not in result.output
    assert "\\x1b[31m" in result.output
    assert "Traceback" not in result.output


def test_terminal_report_escapes_untrusted_identifiers(tmp_path: Path) -> None:
    """C1 and bidi controls in valid IDs are printable in terminal reports."""
    source_id = "S\u009bOURCE"
    target_id = "T\u202eARGET"
    dataset = _minimal()
    dataset["objects"] = [
        {"id": source_id, "type": "user"},
        {"id": target_id, "type": "group"},
    ]
    dataset["relationships"] = [
        {
            "id": "SYN-R",
            "source_id": source_id,
            "target_id": target_id,
            "type": "member_of",
        }
    ]
    input_path = tmp_path / "hostile-identifiers.json"
    input_path.write_text(json.dumps(dataset, ensure_ascii=False), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "report",
            str(input_path),
            "--source",
            source_id,
            "--target",
            target_id,
            "--format",
            "terminal",
            "--include-identifiers",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "S\\x9bOURCE" in result.output
    assert "T\\u202eARGET" in result.output
    assert "\u009b" not in result.output
    assert "\u202e" not in result.output
    assert "S\\x9bOURCE -> T\\u202eARGET" in result.output
    assert "Analysis: structural | source=S\\x9bOURCE" in result.output


def test_report_writer_creates_owner_only_file(tmp_path: Path) -> None:
    """SR-2 / ASVS V14: generated reports use owner-only permissions."""
    if os.name != "posix":
        pytest.skip("POSIX file modes are required for this check")
    destination = tmp_path / "report.json"
    write_report_content("sensitive report\n", destination)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_report_writer_refuses_non_regular_destinations(tmp_path: Path, kind: str) -> None:
    """SR-3 / ASVS V5: --force cannot replace devices, FIFOs, sockets, or directories."""
    destination = tmp_path / kind
    if kind == "directory":
        destination.mkdir()
    else:
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFOs are not supported on this platform")
        os.mkfifo(destination)
    with pytest.raises(ReportWriteError, match="non-regular output path"):
        write_report_content("replacement\n", destination, overwrite=True)
    assert not list(tmp_path.glob(f".{kind}.*.tmp"))


def test_report_writer_checks_destination_before_content_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Destination errors take precedence over report-size errors."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are not supported on this platform")
    destination = tmp_path / "destination.fifo"
    os.mkfifo(destination)
    monkeypatch.setattr("lattice.reporting.MAX_REPORT_BYTES", 1)

    with pytest.raises(ReportWriteError, match="non-regular output path"):
        write_report_content("over limit\n", destination, overwrite=True)
    assert not list(tmp_path.glob(".destination.fifo.*.tmp"))


def test_report_writer_replaces_symlink_without_following_it(tmp_path: Path) -> None:
    """SR-4 / ASVS V5: a symlink destination is replaced, never written through."""
    target = tmp_path / "target.txt"
    target.write_text("original\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    with pytest.raises(ReportWriteError, match="already exists"):
        write_report_content("replacement\n", link)
    assert target.read_text(encoding="utf-8") == "original\n"

    write_report_content("replacement\n", link, overwrite=True)
    assert not link.is_symlink()
    assert link.read_text(encoding="utf-8") == "replacement\n"
    assert target.read_text(encoding="utf-8") == "original\n"


def test_report_writer_replacing_hard_link_leaves_other_link_unchanged(
    tmp_path: Path,
) -> None:
    """SR-4 / ASVS V5: replacement changes one directory entry, not the inode."""
    original = tmp_path / "original.txt"
    original.write_text("original\n", encoding="utf-8")
    linked = tmp_path / "linked.txt"
    os.link(original, linked)

    write_report_content("replacement\n", linked, overwrite=True)

    assert linked.read_text(encoding="utf-8") == "replacement\n"
    assert original.read_text(encoding="utf-8") == "original\n"
    assert original.stat().st_ino != linked.stat().st_ino


def test_concurrent_non_overwriting_writes_publish_one_complete_file(
    tmp_path: Path,
) -> None:
    """SR-6 / ASVS V5: concurrent writers cannot interleave or both win."""
    destination = tmp_path / "concurrent.txt"
    contents = ["A" * 4096 + "\n", "B" * 4096 + "\n"]
    barrier = threading.Barrier(len(contents))

    def attempt(content: str) -> bool:
        barrier.wait(timeout=5)
        try:
            write_report_content(content, destination)
        except ReportWriteError:
            return False
        return True

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(contents)) as pool:
        results = list(pool.map(attempt, contents))

    assert results.count(True) == 1
    assert destination.read_text(encoding="utf-8") in contents


@pytest.mark.parametrize(
    ("parent_mode", "parent_uid", "destination_uid", "effective_uid", "trusted"),
    [
        (stat.S_IFDIR | 0o700, 1000, 1000, 1000, True),
        (stat.S_IFDIR | 0o750, 0, 1000, 1000, True),
        (stat.S_IFDIR | 0o777, 1000, 1000, 1000, False),
        (stat.S_IFDIR | 0o770, 0, 1000, 1000, False),
        (stat.S_IFDIR | 0o1777, 1000, 1000, 1000, False),
        (stat.S_IFDIR | 0o1777, 0, 1000, 1000, True),
        (stat.S_IFDIR | 0o1777, 0, 2000, 1000, False),
        (stat.S_IFDIR | 0o1777, 1001, 1000, 1000, False),
        (stat.S_IFDIR | 0o777, 0, 0, 0, False),
        (stat.S_IFDIR | 0o1777, 0, 0, 0, False),
        (stat.S_IFDIR | 0o700, 0, 0, 0, True),
        (stat.S_IFREG | 0o700, 1000, 1000, 1000, False),
    ],
)
def test_replacement_trust_predicate_matrix(
    parent_mode: int,
    parent_uid: int,
    destination_uid: int,
    effective_uid: int,
    trusted: bool,
) -> None:
    """SR-7 / ASVS V5: trust is a directory that cannot be modified, plus root-owned sticky."""
    parent = _mode_stat(parent_mode, parent_uid)
    destination = _mode_stat(stat.S_IFREG | 0o600, destination_uid)
    assert (
        reporting._replacement_is_trusted(parent, destination, effective_uid=effective_uid)
        is trusted
    )


def test_replacement_trust_predicate_excludes_non_root_sticky_directories() -> None:
    """SR-7: only a root-owned sticky directory is trusted for an absent entry."""
    root_sticky = _mode_stat(stat.S_IFDIR | 0o1777, 0)
    other_sticky = _mode_stat(stat.S_IFDIR | 0o1777, 1001)
    process_sticky = _mode_stat(stat.S_IFDIR | 0o1777, 1000)
    assert reporting._replacement_is_trusted(root_sticky, None, effective_uid=1000) is True
    assert reporting._replacement_is_trusted(other_sticky, None, effective_uid=1000) is False
    assert reporting._replacement_is_trusted(process_sticky, None, effective_uid=1000) is False
    assert reporting._replacement_is_trusted(root_sticky, None, effective_uid=0) is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory modes are required")
def test_force_replacement_is_refused_in_group_writable_directory(tmp_path: Path) -> None:
    """SR-7 / ASVS V5: --force does not race a replacement in a shared directory."""
    destination = tmp_path / "report.txt"
    write_report_content("original\n", destination)
    os.chmod(tmp_path, 0o777)  # noqa: S103 - deliberately untrusted for the test
    try:
        with pytest.raises(ReportWriteError, match="dedicated output directory"):
            write_report_content("replacement\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert destination.read_text(encoding="utf-8") == "original\n"
    _assert_no_staging_entries(tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory modes are required")
def test_force_replacement_is_refused_in_process_owned_sticky_directory(
    tmp_path: Path,
) -> None:
    """SR-7: the owner of a sticky directory can remove any entry, so it is untrusted."""
    destination = tmp_path / "report.txt"
    write_report_content("original\n", destination)
    os.chmod(tmp_path, 0o1777)  # noqa: S103 - deliberately untrusted for the test
    try:
        with pytest.raises(ReportWriteError, match="dedicated output directory"):
            write_report_content("replacement\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert destination.read_text(encoding="utf-8") == "original\n"
    _assert_no_staging_entries(tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory modes are required")
def test_force_replacement_allows_own_file_in_root_owned_sticky_directory() -> None:
    """SR-7: an ordinary user may replace their own entry in /tmp-style directories."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        pytest.skip("requires a non-root effective UID")
    try:
        directory_stat = os.stat("/tmp")  # noqa: S108 - testing sticky-directory semantics
    except OSError:
        pytest.skip("cannot inspect the system temporary directory")
    if not (directory_stat.st_mode & stat.S_ISVTX):
        pytest.skip("system temporary directory is not sticky")
    if not (directory_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        pytest.skip("system temporary directory is not group/other writable")
    if directory_stat.st_uid != 0:
        pytest.skip("system temporary directory is not owned by root")

    descriptor, name = tempfile.mkstemp(prefix=".lattice-sticky-report-", dir="/tmp")
    os.close(descriptor)
    destination = Path(name)
    try:
        write_report_content("first\n", destination, overwrite=True)
        write_report_content("second\n", destination, overwrite=True)
        assert destination.read_text(encoding="utf-8") == "second\n"
        assert not list(Path("/tmp").glob(".lattice-report-*"))  # noqa: S108
    finally:
        destination.unlink(missing_ok=True)


def test_destination_swapped_to_fifo_after_initial_validation_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7 / ASVS V5: a late FIFO swap is revalidated and never replaced."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are not supported on this platform")
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")
    real_check = reporting._check_report_size

    def swap_destination(content: str) -> None:
        real_check(content)
        destination.unlink()
        os.mkfifo(destination)

    monkeypatch.setattr(reporting, "_check_report_size", swap_destination)

    with pytest.raises(ReportWriteError, match="non-regular output path"):
        write_report_content("replacement\n", destination, overwrite=True)

    assert stat.S_ISFIFO(destination.lstat().st_mode)
    _assert_no_staging_entries(tmp_path)


def test_destination_swapped_to_fifo_after_descriptor_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: a swap after the trust gate is still revalidated before publication."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are not supported on this platform")
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")
    real_create = reporting._create_private_staging_directory

    def swap_then_create(parent_fd: int) -> tuple[str, int]:
        destination.unlink()
        os.mkfifo(destination)
        return real_create(parent_fd)

    monkeypatch.setattr(reporting, "_create_private_staging_directory", swap_then_create)

    with pytest.raises(ReportWriteError, match="non-regular output path"):
        write_report_content("replacement\n", destination, overwrite=True)

    assert stat.S_ISFIFO(destination.lstat().st_mode)
    _assert_no_staging_entries(tmp_path)


def test_destination_swapped_to_fifo_in_untrusted_directory_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: an untrusted parent prevents a late FIFO swap from being replaced."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are not supported on this platform")
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")
    os.chmod(tmp_path, 0o777)  # noqa: S103 - deliberately untrusted for the test
    real_check = reporting._check_report_size

    def swap_destination(content: str) -> None:
        real_check(content)
        destination.unlink()
        os.mkfifo(destination)

    monkeypatch.setattr(reporting, "_check_report_size", swap_destination)
    try:
        with pytest.raises(ReportWriteError, match="non-regular output path"):
            write_report_content("replacement\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert stat.S_ISFIFO(destination.lstat().st_mode)
    _assert_no_staging_entries(tmp_path)


def test_descriptor_relative_replacement_uses_private_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: replacement uses relative names, pinned dir fds, and a private staging dir."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")
    captured: dict[str, object] = {}
    real_replace = os.replace

    def inspect_replace(
        src: str,
        dst: str,
        *args: object,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        assert src_dir_fd is not None
        assert dst_dir_fd is not None
        captured["src"] = src
        captured["dst"] = dst
        captured["src_fd"] = src_dir_fd
        captured["dst_fd"] = dst_dir_fd
        staging_stat = os.fstat(src_dir_fd)
        captured["staging_mode"] = stat.S_IMODE(staging_stat.st_mode)
        captured["staging_uid"] = staging_stat.st_uid
        with pytest.raises(FileNotFoundError):
            os.stat(src, dir_fd=dst_dir_fd, follow_symlinks=False)
        real_replace(
            src,
            dst,
            *args,
            src_dir_fd=src_dir_fd,
            dst_dir_fd=dst_dir_fd,
        )

    monkeypatch.setattr(reporting.os, "replace", inspect_replace)
    write_report_content("replacement\n", destination, overwrite=True)

    assert destination.read_text(encoding="utf-8") == "replacement\n"
    assert captured["src"] != str(destination)
    assert "/" not in str(captured["src"])
    assert captured["dst"] == "report.txt"
    assert captured["src_fd"] != captured["dst_fd"]
    assert captured["staging_mode"] == 0o700
    assert captured["staging_uid"] == os.geteuid()
    _assert_no_staging_entries(tmp_path)


def test_descriptor_relative_creation_uses_private_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: non-overwrite publication links from the private staging directory."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    captured: dict[str, object] = {}
    real_link = os.link

    def inspect_link(
        src: str,
        dst: str,
        *args: object,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        assert src_dir_fd is not None
        assert dst_dir_fd is not None
        captured["src"] = src
        captured["dst"] = dst
        captured["src_fd"] = src_dir_fd
        captured["dst_fd"] = dst_dir_fd
        with pytest.raises(FileNotFoundError):
            os.stat(src, dir_fd=dst_dir_fd, follow_symlinks=False)
        real_link(
            src,
            dst,
            *args,
            src_dir_fd=src_dir_fd,
            dst_dir_fd=dst_dir_fd,
        )

    monkeypatch.setattr(reporting.os, "link", inspect_link)
    write_report_content("created\n", destination)

    assert destination.read_text(encoding="utf-8") == "created\n"
    assert captured["src"] != str(destination)
    assert "/" not in str(captured["src"])
    assert captured["dst"] == "report.txt"
    assert captured["src_fd"] != captured["dst_fd"]
    _assert_no_staging_entries(tmp_path)


@pytest.mark.parametrize("kind", ["symlink", "file"])
def test_precreated_staging_entry_is_refused_without_following(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """SR-7: a pre-created entry at the staging name is never opened as a directory."""
    _require_descriptor_publication()
    outside = tmp_path / "outside"
    outside.mkdir()
    fixed_name = "a" * 24
    monkeypatch.setattr(reporting.secrets, "token_hex", lambda _size: fixed_name)
    staging_entry = tmp_path / f".lattice-report-{fixed_name}"
    if kind == "symlink":
        staging_entry.symlink_to(outside, target_is_directory=True)
    else:
        staging_entry.write_text("intruder\n", encoding="utf-8")

    with pytest.raises(ReportWriteError):
        write_report_content("report\n", tmp_path / "report.txt")

    assert list(outside.iterdir()) == []
    assert not (tmp_path / "report.txt").exists()
    if kind == "symlink":
        assert staging_entry.is_symlink()
    else:
        assert staging_entry.read_text(encoding="utf-8") == "intruder\n"


def test_staging_directory_replaced_by_symlink_before_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: O_NOFOLLOW prevents a swapped staging name from redirecting the write."""
    _require_descriptor_publication()
    outside = tmp_path / "outside"
    outside.mkdir()
    os.chmod(outside, 0o700)
    real_mkdir = os.mkdir
    swapped: list[str] = []

    def attacking_mkdir(path: str, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        real_mkdir(path, mode, dir_fd=dir_fd)
        if isinstance(path, str) and path.startswith(".lattice-report-"):
            moved = f"{path}-moved"
            os.rename(path, moved, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.symlink(outside, path, target_is_directory=True, dir_fd=dir_fd)
            os.rmdir(moved, dir_fd=dir_fd)
            swapped.append(path)

    monkeypatch.setattr(reporting.os, "mkdir", attacking_mkdir)

    with pytest.raises(ReportWriteError):
        write_report_content("report\n", tmp_path / "report.txt")

    assert swapped
    assert list(outside.iterdir()) == []
    assert not (tmp_path / "report.txt").exists()


def test_descriptor_writer_cleans_staging_after_success_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: staging and temporary files are removed on success and injected failure."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    write_report_content("original\n", destination)
    _assert_no_staging_entries(tmp_path)

    def fail_replace(*args: object, **kwargs: object) -> None:
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(reporting.os, "replace", fail_replace)
    with pytest.raises(ReportWriteError, match="simulated replacement failure"):
        write_report_content("replacement\n", destination, overwrite=True)

    assert destination.read_text(encoding="utf-8") == "original\n"
    _assert_no_staging_entries(tmp_path)


def test_early_staging_open_failure_does_not_remove_substituted_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: a failed staging open must not delete an entry substituted by name."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    real_open = os.open
    substituted: list[str] = []

    def substituting_open(
        path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if isinstance(path, str) and path.startswith(".lattice-report-") and dir_fd is not None:
            moved = f"{path}-moved"
            os.rename(path, moved, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.symlink("substituted-target", path, dir_fd=dir_fd)
            substituted.append(path)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(reporting.os, "open", substituting_open)

    with pytest.raises(ReportWriteError, match="could not write output file"):
        write_report_content("report\n", destination)

    assert substituted
    assert (tmp_path / substituted[0]).is_symlink()
    assert not destination.exists()


def test_staging_verification_failure_does_not_remove_substituted_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: failed verification leaves a substituted entry and closes the staging fd."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    real_open = os.open
    real_mkdir = os.mkdir
    substituted: list[str] = []
    opened: list[int] = []

    def substituting_open(
        path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if isinstance(path, str) and path.startswith(".lattice-report-") and dir_fd is not None:
            moved = f"{path}-moved"
            os.rename(path, moved, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real_mkdir(path, 0o755, dir_fd=dir_fd)
            substituted.append(path)
        descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
        if isinstance(path, str) and path.startswith(".lattice-report-"):
            opened.append(descriptor)
        return descriptor

    monkeypatch.setattr(reporting.os, "open", substituting_open)

    with pytest.raises(ReportWriteError, match="group or other permissions"):
        write_report_content("report\n", destination)

    assert substituted
    assert opened
    substituted_entry = tmp_path / substituted[0]
    assert substituted_entry.is_dir()
    assert stat.S_IMODE(substituted_entry.stat().st_mode) == 0o755
    assert not destination.exists()
    with pytest.raises(OSError):
        os.fstat(opened[0])


def test_staging_ownership_verification_failure_preserves_foreign_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: cleanup refuses a directory that the writer sees as foreign-owned."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    real_euid = os.geteuid()
    monkeypatch.setattr(reporting.os, "geteuid", lambda: real_euid + 1)

    with pytest.raises(ReportWriteError, match="owned by another user"):
        write_report_content("report\n", destination)

    assert not destination.exists()
    staging_entries = list(tmp_path.glob(".lattice-report-*"))
    assert len(staging_entries) == 1
    assert staging_entries[0].is_dir()


def test_pre_identity_staging_substitution_is_not_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: cleanup refuses a captured identity owned by another principal.

    The substitute is created before the writer records the staging identity.
    On this host it is owned by the process's real UID; presenting a different
    effective UID makes it foreign to the writer without ``chown`` or root.
    """
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    real_euid = os.geteuid()
    real_stat = os.stat
    real_rmdir = os.rmdir
    substituted: list[str] = []
    rmdir_calls: list[str] = []

    monkeypatch.setattr(reporting.os, "geteuid", lambda: real_euid + 1)

    def substituting_stat(
        path: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        if (
            isinstance(path, str)
            and path.startswith(".lattice-report-")
            and dir_fd is not None
            and path not in substituted
        ):
            moved = f"{path}-original"
            os.rename(path, moved, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.mkdir(path, 0o755, dir_fd=dir_fd)
            substituted.append(path)
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def tracking_rmdir(path: str, *, dir_fd: int | None = None) -> None:
        rmdir_calls.append(path)
        real_rmdir(path, dir_fd=dir_fd)

    monkeypatch.setattr(reporting.os, "stat", substituting_stat)
    monkeypatch.setattr(reporting.os, "rmdir", tracking_rmdir)

    with pytest.raises(ReportWriteError, match="owned by another user"):
        write_report_content("report\n", destination)

    assert substituted
    substitute = tmp_path / substituted[0]
    assert substitute.is_dir()
    assert substitute.stat().st_uid == real_euid
    assert stat.S_IMODE(substitute.stat().st_mode) == 0o755
    assert not destination.exists()
    assert rmdir_calls == []


def test_staging_sync_failure_preserves_destination_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: a failed sync never publishes and never disturbs the original file."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")

    def fail_fsync(fd: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(reporting.os, "fsync", fail_fsync)

    with pytest.raises(ReportWriteError, match="simulated fsync failure"):
        write_report_content("replacement\n", destination, overwrite=True)

    assert destination.read_text(encoding="utf-8") == "original\n"
    _assert_no_staging_entries(tmp_path)


def test_cleanup_failure_does_not_mask_the_original_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: best-effort cleanup failures are swallowed while the write error surfaces."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    destination.write_text("original\n", encoding="utf-8")

    def fail_sync(fd: int) -> None:
        raise OSError("simulated sync failure")

    def fail_cleanup(*args: object, **kwargs: object) -> None:
        raise OSError("simulated cleanup failure")

    monkeypatch.setattr(reporting.os, "fsync", fail_sync)
    monkeypatch.setattr(reporting.os, "unlink", fail_cleanup)
    monkeypatch.setattr(reporting.os, "rmdir", fail_cleanup)

    with pytest.raises(ReportWriteError, match="simulated sync failure"):
        write_report_content("replacement\n", destination, overwrite=True)

    assert destination.read_text(encoding="utf-8") == "original\n"


def test_overwrite_creates_new_file_in_untrusted_directory_via_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: --force on an absent destination uses safe hard-link creation."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    os.chmod(tmp_path, 0o777)  # noqa: S103 - deliberately untrusted for the test
    real_link = os.link

    def racing_link(
        src: str,
        dst: str,
        *args: object,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        assert dst_dir_fd is not None
        descriptor = os.open(
            dst,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
            dir_fd=dst_dir_fd,
        )
        try:
            os.write(descriptor, b"intruder\n")
        finally:
            os.close(descriptor)
        real_link(
            src,
            dst,
            *args,
            src_dir_fd=src_dir_fd,
            dst_dir_fd=dst_dir_fd,
        )

    monkeypatch.setattr(reporting.os, "link", racing_link)
    try:
        with pytest.raises(ReportWriteError, match="already exists"):
            write_report_content("intended\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert destination.read_text(encoding="utf-8") == "intruder\n"
    _assert_no_staging_entries(tmp_path)


def test_force_on_absent_destination_does_not_replace_concurrent_creator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: --force on an initially absent destination links, so the creator wins."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    os.chmod(tmp_path, 0o777)  # noqa: S103 - deliberately untrusted for the test
    real_create = reporting._create_private_staging_directory

    def create_destination_then_stage(parent_fd: int) -> tuple[str, int]:
        descriptor = os.open(
            destination.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
            dir_fd=parent_fd,
        )
        try:
            os.write(descriptor, b"intruder\n")
        finally:
            os.close(descriptor)
        return real_create(parent_fd)

    monkeypatch.setattr(
        reporting, "_create_private_staging_directory", create_destination_then_stage
    )
    try:
        with pytest.raises(ReportWriteError, match="already exists"):
            write_report_content("intended\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert destination.read_text(encoding="utf-8") == "intruder\n"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    _assert_no_staging_entries(tmp_path)


def test_non_overwrite_does_not_replace_a_concurrently_created_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-6: a concurrent destination wins; hard-link publication never replaces it."""
    _require_descriptor_publication()
    destination = tmp_path / "report.txt"
    real_link = os.link

    def racing_link(
        src: str,
        dst: str,
        *args: object,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        assert dst_dir_fd is not None
        descriptor = os.open(
            dst,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
            dir_fd=dst_dir_fd,
        )
        try:
            os.write(descriptor, b"intruder\n")
        finally:
            os.close(descriptor)
        real_link(
            src,
            dst,
            *args,
            src_dir_fd=src_dir_fd,
            dst_dir_fd=dst_dir_fd,
        )

    monkeypatch.setattr(reporting.os, "link", racing_link)
    with pytest.raises(ReportWriteError, match="already exists"):
        write_report_content("intended\n", destination)

    assert destination.read_text(encoding="utf-8") == "intruder\n"
    _assert_no_staging_entries(tmp_path)


def test_report_writer_refuses_socket_destination(tmp_path: Path) -> None:
    """SR-3 / ASVS V5: --force cannot replace a Unix socket entry."""
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("Unix sockets are not supported on this platform")
    destination = tmp_path / "report.sock"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            sock.bind(str(destination))
        except PermissionError as exc:
            pytest.skip(f"environment does not permit Unix socket creation: {exc}")
        with pytest.raises(ReportWriteError, match="non-regular output path"):
            write_report_content("replacement\n", destination, overwrite=True)
        assert stat.S_ISSOCK(destination.lstat().st_mode)
    finally:
        sock.close()


def test_report_writer_refuses_character_device_destination(tmp_path: Path) -> None:
    """SR-3 / ASVS V5: --force cannot replace a device entry when one can be created."""
    if not (hasattr(os, "mknod") and hasattr(os, "makedev")):
        pytest.skip("device nodes are not supported on this platform")
    destination = tmp_path / "report.device"
    try:
        os.mknod(destination, stat.S_IFCHR | 0o600, os.makedev(1, 3))
    except (PermissionError, OSError):
        pytest.skip("creating a device node requires privileges unavailable here")

    with pytest.raises(ReportWriteError, match="non-regular output path"):
        write_report_content("replacement\n", destination, overwrite=True)
    assert stat.S_ISCHR(destination.lstat().st_mode)


def test_path_fallback_still_uses_replacement_trust_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-7: the documented weaker fallback still refuses shared-directory replacement."""
    if os.name != "posix":
        pytest.skip("POSIX directory modes are required")
    destination = tmp_path / "report.txt"
    write_report_content("original\n", destination)
    monkeypatch.setattr(reporting, "_descriptor_publication_supported", lambda: False)
    os.chmod(tmp_path, 0o777)  # noqa: S103 - deliberately untrusted for the test
    try:
        with pytest.raises(ReportWriteError, match="dedicated output directory"):
            write_report_content("replacement\n", destination, overwrite=True)
    finally:
        os.chmod(tmp_path, 0o700)

    assert destination.read_text(encoding="utf-8") == "original\n"
    assert not list(tmp_path.glob(".report.txt.*.tmp"))


def test_report_does_not_disclose_input_filesystem_path(tmp_path: Path) -> None:
    """SR-5 / ASVS V14: reports contain the input fingerprint, not the local path."""
    input_path = tmp_path / "analyst-private-export.json"
    input_path.write_text(json.dumps(_minimal()), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "report",
            str(input_path),
            "--source",
            "SYN-S",
            "--target",
            "SYN-T",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "analyst-private-export" not in result.output
    assert str(tmp_path) not in result.output
    payload = json.loads(result.output)
    assert payload["input_fingerprint_algorithm"] == "sha256"
    assert len(payload["input_fingerprint"]) == 64
