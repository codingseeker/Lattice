"""Deterministic JSON and terminal rendering for Lattice analysis reports."""

import json
import os
import secrets
import stat
import tempfile
from pathlib import Path

from lattice.findings import AnalysisReport, Finding
from lattice.input import _escape_diagnostic_text as _escape_terminal_text

MAX_REPORT_BYTES = 32 * 1024 * 1024


def _terminal_identifier(value: str) -> str:
    """Render an untrusted identifier without terminal controls or bidi formatting."""
    return _escape_terminal_text(value)


class ReportWriteError(OSError):
    """Raised when a report cannot be written completely and safely."""


class ReportSizeError(ValueError):
    """Raised when a serialized report exceeds the documented byte limit."""


def _check_report_size(content: str) -> None:
    try:
        byte_count = len(content.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ReportSizeError("report contains text that cannot be encoded as UTF-8") from exc
    if byte_count > MAX_REPORT_BYTES:
        raise ReportSizeError(f"report exceeds the {MAX_REPORT_BYTES}-byte output limit")


def serialize_json_report(report: AnalysisReport) -> str:
    """Serialize a report with stable key ordering and a trailing newline."""
    content = (
        json.dumps(
            report.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )
    _check_report_size(content)
    return content


def _render_finding(index: int, finding: Finding) -> list[str]:
    source_id = _terminal_identifier(finding.source_id)
    target_id = _terminal_identifier(finding.target_id)
    lines = [
        f"{index}. {finding.title} [{finding.finding_id}]",
        f"   Category: {finding.category.value}",
        f"   Source: {source_id} -> Target: {target_id}",
        f"   Mode: {finding.analysis_mode.value}; severity: {finding.severity.value}; "
        f"confidence: {finding.confidence.value}; priority: {finding.priority.value}",
        f"   Explanation: {finding.explanation}",
        "   Supporting paths:",
    ]
    for path in finding.supporting_paths:
        object_ids = " -> ".join(_terminal_identifier(value) for value in path.object_ids)
        lines.append(f"     {object_ids} ({path.length} relationship(s))")
        for relationship in path.relationships:
            provenance = (
                f" provenance={json.dumps(relationship.provenance, sort_keys=True)}"
                if relationship.provenance
                else " provenance unavailable"
            )
            lines.append(
                f"       {_terminal_identifier(relationship.relationship_id)}: "
                f"{_terminal_identifier(relationship.source_id)} "
                f"-{relationship.relationship_type}-> "
                f"{_terminal_identifier(relationship.target_id)}{provenance}"
            )
    lines.extend(
        [
            f"   Severity rationale: {finding.severity_rationale}",
            f"   Confidence rationale: {finding.confidence_rationale}",
            f"   Priority rationale: {finding.priority_rationale}",
            "   Assumptions and unverified conditions:",
        ]
    )
    lines.extend(f"     - {item}" for item in finding.assumptions)
    lines.extend(f"     - Unverified: {item}" for item in finding.unverified_conditions)
    lines.append("   Recommended action:")
    for recommendation in finding.recommendations:
        lines.extend(
            [
                f"     - {recommendation.action}",
                f"       Why: {recommendation.why}",
                f"       Inspect first: {recommendation.inspect_before_change}",
                f"       Verify: {recommendation.verification}",
                f"       Operational risks: {recommendation.operational_risks}",
            ]
        )
    lines.extend(f"   Limitation: {item}" for item in finding.limitations)
    return lines


def render_terminal_report(report: AnalysisReport) -> str:
    """Render a readable report with caveats and completeness near the top."""
    analysis = report.analysis
    status = "complete within configured bounds" if analysis.complete else "INCOMPLETE / TRUNCATED"
    lines = [
        "Lattice Offline Analysis Report",
        f"Report schema: {report.report_schema_version} | "
        f"Tool: {report.tool_name} {report.tool_version}",
        f"Input fingerprint (SHA-256): {report.input_fingerprint}",
        f"Analysis: {analysis.mode.value} | source={_terminal_identifier(analysis.source_id)} | "
        f"targets={', '.join(_terminal_identifier(value) for value in analysis.target_ids)}",
        f"Search status: {status}; examined {analysis.expanded_relationships} relationship(s).",
        "Security caveat: paths and findings represent offline input evidence and modeled "
        "connectivity. They do not confirm live permissions, privilege escalation, "
        "or exploitability.",
        "",
        f"Summary: {report.summary.finding_count} review finding(s)",
        "Findings by category: "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(report.summary.by_category.items()))
            or "none"
        ),
        "Findings by severity: "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(report.summary.by_severity.items()))
            or "none"
        ),
        "",
    ]
    if analysis.known_omitted_candidates:
        lines.append("Known omitted path candidates (not returned paths):")
        for index, path in enumerate(analysis.known_omitted_candidates, start=1):
            lines.append(
                f"  Candidate {index}: "
                f"{' -> '.join(_terminal_identifier(value) for value in path.object_ids)} "
                f"({path.length} relationship(s))"
            )
            for evidence in path.relationships:
                provenance = (
                    f" provenance={json.dumps(evidence.provenance, sort_keys=True)}"
                    if evidence.provenance
                    else " provenance unavailable"
                )
                lines.append(
                    f"    Candidate evidence {_terminal_identifier(evidence.relationship_id)}: "
                    f"{_terminal_identifier(evidence.source_id)} "
                    f"-{evidence.relationship_type}-> "
                    f"{_terminal_identifier(evidence.target_id)}{provenance}"
                )
        lines.append("")
    if report.findings:
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(_render_finding(index, finding))
            lines.append("")
    else:
        lines.append(
            "No review findings were produced under the selected options and available evidence. "
            "This does not prove the environment is secure."
        )
        lines.append("")
    if report.warnings:
        lines.append("Warnings:")
        lines.extend(f"  - {_escape_terminal_text(warning)}" for warning in report.warnings)
    lines.append("Limitations:")
    lines.extend(f"  - {limitation}" for limitation in report.limitations)
    content = "\n".join(lines) + "\n"
    _check_report_size(content)
    return content


def _reject_non_regular_mode(mode: int, destination: Path) -> None:
    """Refuse devices, FIFOs, sockets, and directories as replacement targets."""
    if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
        raise ReportWriteError(
            f"refusing to replace non-regular output path {destination}; choose a regular file"
        )


def _lstat_destination(destination: Path) -> os.stat_result | None:
    """Return a non-following stat for the destination, or ``None`` if absent."""
    try:
        return os.lstat(destination)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ReportWriteError(f"could not inspect output path {destination}: {exc}") from exc


def _stat_destination_at(parent_fd: int, name: str, destination: Path) -> os.stat_result | None:
    """Return a descriptor-relative, non-following stat for the destination."""
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ReportWriteError(f"could not inspect output path {destination}: {exc}") from exc


def _reject_non_regular_destination(destination: Path) -> None:
    """Refuse to replace devices, FIFOs, sockets, or directories.

    ``os.replace`` would otherwise unlink a non-regular destination entry when
    ``--force`` is used (for example, replacing ``/dev/null`` when running with
    sufficient privileges). Symlinks are allowed because replacement operates on
    the link itself, never on its target.
    """
    destination_stat = _lstat_destination(destination)
    if destination_stat is not None:
        _reject_non_regular_mode(destination_stat.st_mode, destination)


def _replacement_is_trusted(
    parent_stat: os.stat_result,
    destination_stat: os.stat_result | None,
    *,
    effective_uid: int,
) -> bool:
    """Decide whether an untrusted principal can race a destination replacement.

    A directory that group or other cannot write is trusted. In a group- or
    other-writable directory, replacement is permitted only for a non-root
    process replacing its own existing entry in a sticky directory owned by
    root. A sticky directory owned by another non-root UID is not trusted
    because that owner can remove any entry. A sticky directory owned by the
    process UID is also refused. Root is never trusted in a group- or
    other-writable directory.
    """
    if not stat.S_ISDIR(parent_stat.st_mode):
        return False
    if not (parent_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        return True
    if effective_uid == 0:
        return False
    if not (parent_stat.st_mode & stat.S_ISVTX):
        return False
    if parent_stat.st_uid != 0:
        return False
    if destination_stat is None:
        return True
    return destination_stat.st_uid == effective_uid


def _require_trusted_replacement(
    destination: Path,
    parent_stat: os.stat_result,
    destination_stat: os.stat_result,
) -> None:
    """Refuse replacement when another principal could win the race."""
    if _replacement_is_trusted(parent_stat, destination_stat, effective_uid=os.geteuid()):
        return
    raise ReportWriteError(
        f"refusing to replace existing output {destination}: the output directory is "
        "writable by another user or group and is not safe for replacement; write to a "
        "dedicated output directory that only your account can modify"
    )


def _detect_descriptor_publication() -> bool:
    """Return whether this platform provides the descriptor-relative primitives."""
    if os.name != "posix":
        return False
    if not (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")):
        return False
    required = (os.open, os.stat, os.mkdir, os.unlink, os.rmdir, os.link, os.rename)
    if not all(operation in os.supports_dir_fd for operation in required):
        return False
    return os.stat in os.supports_follow_symlinks


_DESCRIPTOR_PUBLICATION_SUPPORTED = _detect_descriptor_publication()


def _descriptor_publication_supported() -> bool:
    """Return the platform capability captured when the module was imported."""
    return _DESCRIPTOR_PUBLICATION_SUPPORTED


def _open_parent_directory(destination: Path) -> int:
    """Open the destination's parent directory for descriptor-relative writes."""
    access = getattr(os, "O_PATH", os.O_RDONLY)
    flags = access | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(destination.parent, flags)
    except (OSError, ValueError) as exc:
        raise ReportWriteError(f"could not write output file to {destination}: {exc}") from exc


def _remove_entry(name: str, dir_fd: int) -> None:
    """Best-effort descriptor-relative unlink that never masks the original error."""
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _remove_directory(name: str, dir_fd: int) -> None:
    """Best-effort descriptor-relative rmdir that never masks the original error."""
    try:
        os.rmdir(name, dir_fd=dir_fd)
    except OSError:
        pass


def _remove_verified_directory(
    name: str,
    parent_fd: int,
    expected_stat: os.stat_result | None,
) -> None:
    """Remove a staging directory only when it is still the verified entry.

    ``expected_stat`` is the identity captured by name immediately after
    ``mkdir`` or from the opened staging descriptor. Removal is skipped when the
    identity is unavailable, is not a directory, is not owned by the effective
    UID, no longer resolves to the same ``st_dev``/``st_ino``, or the name no
    longer resolves to a directory.

    Identity capture after ``mkdir`` is not atomic. A writer that substitutes the
    staging entry between creation and capture can make ``expected_stat``
    describe that substitute. The effective-UID ownership guard ensures cleanup
    does not remove a directory owned by another principal in that window; the
    inode check then prevents removal of an entry substituted after capture.
    Cleanup remains best-effort and never masks the original error.
    """
    if expected_stat is None:
        return
    if not stat.S_ISDIR(expected_stat.st_mode):
        return
    if expected_stat.st_uid != os.geteuid():
        return
    try:
        named_stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        return
    if not stat.S_ISDIR(named_stat.st_mode):
        return
    if named_stat.st_dev != expected_stat.st_dev or named_stat.st_ino != expected_stat.st_ino:
        return
    _remove_directory(name, parent_fd)


def _create_private_staging_directory(parent_fd: int) -> tuple[str, int]:
    """Create and verify an owner-only staging directory inside the parent."""
    name = ""
    for _ in range(16):
        name = f".lattice-report-{secrets.token_hex(12)}"
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            continue
        break
    else:
        raise ReportWriteError("could not create a private staging directory for the report")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        created_stat: os.stat_result | None = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        # Without a captured identity, cleanup must not guess by name.
        created_stat = None

    try:
        staging_fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError:
        _remove_verified_directory(name, parent_fd, created_stat)
        raise
    try:
        staging_stat = os.fstat(staging_fd)
        if not stat.S_ISDIR(staging_stat.st_mode):
            raise ReportWriteError("refusing to use a non-directory staging path")
        if staging_stat.st_uid != os.geteuid():
            raise ReportWriteError("refusing to use a staging directory owned by another user")
        if stat.S_IMODE(staging_stat.st_mode) & 0o077:
            raise ReportWriteError(
                "refusing to use a staging directory with group or other permissions"
            )
    except BaseException:
        try:
            os.close(staging_fd)
        except OSError:
            pass
        _remove_verified_directory(name, parent_fd, created_stat)
        raise
    return name, staging_fd


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte to a descriptor, retrying partial writes."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write while creating the report")
        view = view[written:]


def _write_staging_file(staging_fd: int, content: str) -> str:
    """Create, write, flush, and sync an owner-only file inside the staging directory."""
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    name = ""
    for _ in range(16):
        name = f"report-{secrets.token_hex(12)}.tmp"
        try:
            fd = os.open(name, flags, 0o600, dir_fd=staging_fd)
        except FileExistsError:
            continue
        break
    else:
        raise OSError("could not create a temporary report file")
    try:
        _write_all(fd, content.encode("utf-8"))
        os.fsync(fd)
    except BaseException:
        _remove_entry(name, staging_fd)
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return name


def _write_report_content_descriptor_relative(
    content: str, destination: Path, *, overwrite: bool
) -> Path:
    """Publish through pinned directory descriptors and a private staging directory."""
    parent_fd: int | None = None
    staging_name: str | None = None
    staging_fd: int | None = None
    temporary_name: str | None = None
    try:
        parent_fd = _open_parent_directory(destination)
        destination_stat = _stat_destination_at(parent_fd, destination.name, destination)
        if destination_stat is not None:
            _reject_non_regular_mode(destination_stat.st_mode, destination)
        if overwrite and destination_stat is not None:
            _require_trusted_replacement(destination, os.fstat(parent_fd), destination_stat)

        staging_name, staging_fd = _create_private_staging_directory(parent_fd)
        temporary_name = _write_staging_file(staging_fd, content)

        # Revalidate through the pinned parent descriptor immediately before publication.
        final_stat = _stat_destination_at(parent_fd, destination.name, destination)
        if final_stat is not None:
            _reject_non_regular_mode(final_stat.st_mode, destination)

        # Replacement is considered only when the destination already existed at
        # the initial inspection and still exists. A destination that was absent
        # then is always published by hard link, even under --force, so a
        # concurrent creator wins with EEXIST instead of being replaced.
        if overwrite and destination_stat is not None and final_stat is not None:
            _require_trusted_replacement(destination, os.fstat(parent_fd), final_stat)
            os.replace(
                temporary_name,
                destination.name,
                src_dir_fd=staging_fd,
                dst_dir_fd=parent_fd,
            )
        else:
            # Hard-link publication never replaces an existing entry.
            os.link(
                temporary_name,
                destination.name,
                src_dir_fd=staging_fd,
                dst_dir_fd=parent_fd,
            )
        return destination
    except ReportWriteError:
        raise
    except FileExistsError as exc:
        raise ReportWriteError(
            f"output file already exists at {destination}; use --force to replace it"
        ) from exc
    except OSError as exc:
        raise ReportWriteError(f"could not write output file to {destination}: {exc}") from exc
    finally:
        if staging_fd is not None and temporary_name is not None:
            _remove_entry(temporary_name, staging_fd)
        if staging_fd is not None and staging_name is not None and parent_fd is not None:
            try:
                open_stat: os.stat_result | None = os.fstat(staging_fd)
            except OSError:
                open_stat = None
            _remove_verified_directory(staging_name, parent_fd, open_stat)
        if staging_fd is not None:
            try:
                os.close(staging_fd)
            except OSError:
                pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _write_report_content_fallback(content: str, destination: Path, *, overwrite: bool) -> Path:
    """Path-based fallback for platforms without descriptor-relative primitives.

    This retains the previous temporary-file and ``os.replace``/``os.link``
    behavior. It does not provide the Linux descriptor-relative or private
    staging guarantees, and the replacement trust gate is only meaningful where
    POSIX mode bits describe the directory's access controls.
    """
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            destination_stat = _lstat_destination(destination)
            if destination_stat is not None:
                if os.name == "posix":
                    try:
                        parent_stat = os.stat(destination.parent)
                    except (OSError, ValueError) as exc:
                        raise ReportWriteError(
                            f"could not inspect output directory {destination.parent}: {exc}"
                        ) from exc
                    _require_trusted_replacement(destination, parent_stat, destination_stat)
                os.replace(temporary, destination)
            else:
                os.link(temporary, destination)
        else:
            os.link(temporary, destination)
        return destination
    except ReportWriteError:
        raise
    except FileExistsError as exc:
        raise ReportWriteError(
            f"output file already exists at {destination}; use --force to replace it"
        ) from exc
    except OSError as exc:
        raise ReportWriteError(f"could not write output file to {destination}: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def write_report_content(content: str, path: str | Path, *, overwrite: bool = False) -> Path:
    """Atomically write output text without replacing an existing file by default.

    On Linux and other POSIX platforms with descriptor-relative primitives, the
    temporary report is created inside a verified private ``0700`` staging
    directory and published relative to pinned parent and staging descriptors.
    A destination that was absent at the initial inspection is always created by
    hard link, even with ``overwrite``, so a concurrent creator wins instead of
    being replaced. Replacement of a destination that existed initially is
    permitted only when its directory cannot be raced by an untrusted principal
    and the final entry passes the same trust gate. The final rename remains
    type-agnostic; the guarantee comes from the trust gate and the initial
    absence check, not from an atomic type-conditional operation.
    """
    try:
        destination = Path(path)
    except (TypeError, ValueError) as exc:
        raise ReportWriteError(f"invalid output path {path!r}: {exc}") from exc
    _reject_non_regular_destination(destination)
    _check_report_size(content)
    if _descriptor_publication_supported():
        return _write_report_content_descriptor_relative(content, destination, overwrite=overwrite)
    return _write_report_content_fallback(content, destination, overwrite=overwrite)
