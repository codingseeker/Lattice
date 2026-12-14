"""Private analyst annotations for evidence-backed finding identifiers."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lattice.workspace import WorkspaceError, atomic_write

CASEWORK_FORMAT = 1
MAX_CASEWORK_BYTES = 4 * 1024 * 1024
MAX_ANNOTATION_TEXT = 4096
ALLOWED_STATUSES = {"open", "accepted-risk", "false-positive"}
ALLOWED_TRANSITIONS = {
    "open": {"accepted-risk", "false-positive"},
    "accepted-risk": {"open", "false-positive"},
    # A suppressed finding must be reopened and re-reviewed before it can be
    # accepted as risk in a later decision.
    "false-positive": {"open"},
}


class CaseworkError(ValueError):
    """Invalid or unsafe analyst annotation state."""


def read_casework(path: Path) -> dict[str, Any]:
    file_path = path / "investigations.json"
    if file_path.is_symlink():
        raise CaseworkError("investigation state must not be a symbolic link")
    if not file_path.exists():
        return {"format": CASEWORK_FORMAT, "annotations": {}}
    try:
        info = file_path.lstat()
    except FileNotFoundError:
        return {"format": CASEWORK_FORMAT, "annotations": {}}
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CASEWORK_BYTES:
        raise CaseworkError("investigation state is not a bounded regular file")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise CaseworkError("investigation state permissions must be 0600")
    try:
        state = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaseworkError("investigation state is invalid") from exc
    if (
        not isinstance(state, dict)
        or state.get("format") != CASEWORK_FORMAT
        or not isinstance(state.get("annotations"), dict)
    ):
        raise CaseworkError("unsupported investigation state format")
    return state


def annotate_finding(
    path: Path,
    finding_id: str,
    *,
    status: str | None = None,
    note: str | None = None,
    justification: str | None = None,
    expires: str | None = None,
    by: str | None = None,
) -> dict[str, Any]:
    """Append analyst history and atomically store an annotation without altering evidence."""
    if by is not None:
        if (
            not by.strip()
            or len(by) > 128
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in by)
        ):
            raise CaseworkError(
                "analyst identity must be 1-128 printable characters without controls"
            )
    if status is not None and status not in ALLOWED_STATUSES:
        raise CaseworkError("status must be open, accepted-risk, or false-positive")
    if status == "false-positive" and (justification is None or not justification.strip()):
        raise CaseworkError("false-positive status requires a non-empty justification")
    if status == "accepted-risk" and (justification is None or not justification.strip()):
        raise CaseworkError("accepted-risk status requires a non-empty justification")
    if note is not None and not note.strip():
        raise CaseworkError("note must not be empty")
    if any(len(text) > MAX_ANNOTATION_TEXT for text in (note, justification) if text is not None):
        raise CaseworkError("notes and justifications must be at most 4096 characters")
    parsed_expiry: str | None = None
    if expires is not None:
        try:
            parsed = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        except ValueError as exc:
            raise CaseworkError("expiration must be an ISO 8601 timestamp with a timezone") from exc
        if parsed.tzinfo is None:
            raise CaseworkError("expiration must include a timezone offset")
        parsed_expiry = parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if expires is not None and status != "false-positive":
        raise CaseworkError("expiration is supported only for false-positive status")

    state = read_casework(path)
    annotations = state["annotations"]
    current = annotations.get(finding_id, {"status": "open", "notes": [], "history": []})
    if not isinstance(current, dict):
        raise CaseworkError("finding annotation is invalid")
    current_status = current.get("status", "open")
    if not isinstance(current_status, str) or current_status not in ALLOWED_STATUSES:
        raise CaseworkError("existing finding annotation status is invalid")
    if status is not None and status != current_status:
        permitted = ALLOWED_TRANSITIONS.get(current_status, set())
        if status not in permitted:
            raise CaseworkError(
                f"status transition {current_status} -> {status} is not permitted; "
                "reopen the finding before changing its disposition"
            )
    updated = dict(current)
    if status is not None:
        updated["status"] = status
    if justification is not None:
        updated["justification"] = justification
    if status == "false-positive":
        updated["expires"] = parsed_expiry
    elif status in {"open", "accepted-risk"}:
        updated.pop("expires", None)
    if status == "open":
        updated.pop("justification", None)
    notes = updated.get("notes", [])
    history = updated.get("history", [])
    if not isinstance(notes, list) or not isinstance(history, list):
        raise CaseworkError("finding notes or history are invalid")
    if note is not None:
        notes = [*notes, note]
    event = {
        "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "status": updated.get("status", "open"),
        "note_added": note is not None,
        "justification": justification,
        "expires": parsed_expiry,
    }
    if by is not None:
        event["by"] = by
    updated["notes"] = notes[-500:]
    updated["history"] = [*history[-999:], event]
    annotations[finding_id] = updated
    if len(json.dumps(state, ensure_ascii=True).encode("utf-8")) > MAX_CASEWORK_BYTES:
        raise CaseworkError("investigation state would exceed the 4 MiB limit")
    try:
        atomic_write(path / "investigations.json", state)
    except (OSError, WorkspaceError) as exc:
        raise CaseworkError("could not safely write investigation state") from exc
    return updated
