"""Parsing and validation for local Lattice JSON inputs."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from lattice.models import (
    MAX_METADATA_ENTRIES,
    MAX_OBJECTS,
    MAX_RELATIONSHIPS,
    DirectoryDataset,
    DirectoryObject,
)

MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_DIAGNOSTICS = 100
MAX_JSON_DEPTH = 128


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """A stable, user-facing validation diagnostic."""

    code: str
    severity: str
    location: str
    message: str


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Validated dataset and diagnostics; data is absent when errors exist."""

    data: DirectoryDataset | None
    errors: tuple[Diagnostic, ...]
    warnings: tuple[Diagnostic, ...]

    @property
    def valid(self) -> bool:
        return self.data is not None and not self.errors


class _DuplicateKeyError(ValueError):
    pass


class _InvalidJSONConstant(ValueError):
    pass


def _reject_constant(value: str) -> None:
    raise _InvalidJSONConstant(f"non-standard JSON constant {value!r}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def _exceeds_json_depth(text: str) -> int | None:
    depth = 0
    in_string = False
    escaped = False
    for index, character in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return index
        elif character in "]}":
            depth = max(0, depth - 1)
    return None


def _format_location(parts: tuple[object, ...]) -> str:
    location = "$"
    for part in parts:
        if isinstance(part, int):
            location += f"[{part}]"
        else:
            location += f".{part}"
    return location


def _semantic_diagnostics(dataset: DirectoryDataset) -> tuple[Diagnostic, ...]:
    errors: list[Diagnostic] = []
    object_ids: set[str] = set()
    objects_by_id: dict[str, DirectoryObject] = {}
    for index, item in enumerate(dataset.objects):
        if item.id in object_ids:
            errors.append(
                Diagnostic(
                    "duplicate_object_id",
                    "error",
                    f"$.objects[{index}].id",
                    f"duplicate object ID {item.id!r}",
                )
            )
        object_ids.add(item.id)
        objects_by_id[item.id] = item

    relationship_ids: set[str] = set()
    seen_relationships: set[tuple[str, str, str]] = set()
    warnings: list[Diagnostic] = []
    for index, relationship in enumerate(dataset.relationships):
        base = f"$.relationships[{index}]"
        if relationship.id in relationship_ids:
            errors.append(
                Diagnostic(
                    "duplicate_relationship_id",
                    "error",
                    f"{base}.id",
                    f"duplicate relationship ID {relationship.id!r}",
                )
            )
        relationship_ids.add(relationship.id)
        for field_name, object_id in (
            ("source_id", relationship.source_id),
            ("target_id", relationship.target_id),
        ):
            if object_id not in object_ids:
                errors.append(
                    Diagnostic(
                        "dangling_reference",
                        "error",
                        f"{base}.{field_name}",
                        f"object ID {object_id!r} does not exist in $.objects",
                    )
                )
        source_object = objects_by_id.get(relationship.source_id)
        target_object = objects_by_id.get(relationship.target_id)
        if source_object is not None and source_object.type.value not in {
            "user",
            "group",
            "computer",
        }:
            errors.append(
                Diagnostic(
                    "invalid_relationship_endpoint_type",
                    "error",
                    f"{base}.source_id",
                    "member_of source must be a user, group, or computer object",
                )
            )
        if target_object is not None and target_object.type.value != "group":
            errors.append(
                Diagnostic(
                    "invalid_relationship_endpoint_type",
                    "error",
                    f"{base}.target_id",
                    "member_of target must be a group object",
                )
            )
        key = (relationship.source_id, relationship.target_id, relationship.type.value)
        if key in seen_relationships:
            warnings.append(
                Diagnostic(
                    "repeated_relationship",
                    "warning",
                    base,
                    "relationship repeats an earlier source, target, and type; "
                    "both records are retained",
                )
            )
        seen_relationships.add(key)
    return tuple(errors + warnings)


def validate_value(value: Any) -> ValidationResult:
    """Validate an already-decoded JSON value without coercing ambiguous fields."""
    if isinstance(value, dict):
        for field_name, limit in (
            ("objects", MAX_OBJECTS),
            ("relationships", MAX_RELATIONSHIPS),
            ("metadata", MAX_METADATA_ENTRIES),
        ):
            items = value.get(field_name)
            if isinstance(items, (list, dict)) and len(items) > limit:
                diagnostic = Diagnostic(
                    "collection_too_large",
                    "error",
                    f"$.{field_name}",
                    f"{field_name} exceeds the {limit}-item limit",
                )
                return ValidationResult(None, (diagnostic,), ())
    try:
        dataset = DirectoryDataset.model_validate(value)
    except ValidationError as exc:
        all_diagnostics = tuple(
            Diagnostic(
                code="schema_validation",
                severity="error",
                location=_format_location(tuple(error["loc"])),
                message=str(error["msg"]),
            )
            for error in exc.errors(include_url=False)
        )
        diagnostics = _bounded_diagnostics(all_diagnostics, "error")
        return ValidationResult(None, diagnostics, ())

    semantic = _semantic_diagnostics(dataset)
    errors = tuple(item for item in semantic if item.severity == "error")
    warnings = tuple(item for item in semantic if item.severity == "warning")
    errors = _bounded_diagnostics(errors, "error")
    warnings = _bounded_diagnostics(warnings, "warning")
    return ValidationResult(dataset if not errors else None, errors, warnings)


def _bounded_diagnostics(
    diagnostics: tuple[Diagnostic, ...], severity: str
) -> tuple[Diagnostic, ...]:
    if len(diagnostics) <= MAX_DIAGNOSTICS:
        return diagnostics
    return diagnostics[:MAX_DIAGNOSTICS] + (
        Diagnostic(
            "diagnostics_truncated",
            severity,
            "$",
            f"additional diagnostics omitted after the {MAX_DIAGNOSTICS}-diagnostic limit",
        ),
    )


def parse_text(text: str) -> ValidationResult:
    """Decode and validate JSON text, rejecting duplicate keys and malformed JSON."""
    if not isinstance(text, str):
        return ValidationResult(
            None,
            (Diagnostic("invalid_input_type", "error", "$", "input must be JSON text"),),
            (),
        )
    try:
        input_size = len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "invalid_encoding",
                    "error",
                    f"character {exc.start}",
                    "input contains text that cannot be encoded as UTF-8",
                ),
            ),
            (),
        )
    if input_size > MAX_INPUT_BYTES:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "input_too_large",
                    "error",
                    "$",
                    f"input exceeds the {MAX_INPUT_BYTES}-byte limit",
                ),
            ),
            (),
        )
    depth_location = _exceeds_json_depth(text)
    if depth_location is not None:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "json_nesting_too_deep",
                    "error",
                    f"character {depth_location}",
                    f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit",
                ),
            ),
            (),
        )
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError as exc:
        diagnostic = Diagnostic("duplicate_json_field", "error", "$", str(exc))
        return ValidationResult(None, (diagnostic,), ())
    except _InvalidJSONConstant as exc:
        diagnostic = Diagnostic("malformed_json", "error", "$", str(exc))
        return ValidationResult(None, (diagnostic,), ())
    except json.JSONDecodeError as exc:
        diagnostic = Diagnostic(
            "malformed_json", "error", f"line {exc.lineno}, column {exc.colno}", exc.msg
        )
        return ValidationResult(None, (diagnostic,), ())
    except RecursionError:
        diagnostic = Diagnostic(
            "json_nesting_too_deep",
            "error",
            "$",
            "JSON nesting exceeds the parser's supported depth",
        )
        return ValidationResult(None, (diagnostic,), ())
    return validate_value(value)


def parse_file(path: str | Path) -> ValidationResult:
    """Read a bounded local UTF-8 JSON file and validate its contents."""
    try:
        source = Path(path)
    except (TypeError, ValueError) as exc:
        return ValidationResult(
            None,
            (Diagnostic("invalid_path", "error", "$", str(exc)),),
            (),
        )
    try:
        with source.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        return ValidationResult(
            None,
            (Diagnostic("input_read_error", "error", str(source), str(exc)),),
            (),
        )
    if len(raw) > MAX_INPUT_BYTES:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "input_too_large",
                    "error",
                    str(source),
                    f"input exceeds the {MAX_INPUT_BYTES}-byte limit",
                ),
            ),
            (),
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "invalid_encoding",
                    "error",
                    f"byte {exc.start}",
                    "input must be UTF-8",
                ),
            ),
            (),
        )
    return parse_text(text)
