"""Parsing and validation for local Lattice JSON inputs."""

import json
import os
import stat
import sys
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
    RelationshipType,
)

MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_DIAGNOSTICS = 100
MAX_JSON_DEPTH = 128
MAX_INT_DIGITS = 4096
MAX_DIAGNOSTIC_ECHO_CHARS = 64
MAX_ESCAPED_DIAGNOSTIC_CHARS = 4096
_COMPUTER_RELATIONSHIP_TYPES = {
    RelationshipType.ADMIN_TO,
    RelationshipType.CAN_RDP,
    RelationshipType.CAN_DCOM,
    RelationshipType.CAN_PS_REMOTE,
    RelationshipType.HAS_SESSION,
}
_REPLICATION_RELATIONSHIP_TYPES = {
    RelationshipType.DCSYNC_GET_CHANGES,
    RelationshipType.DCSYNC_GET_CHANGES_ALL,
}
_DELEGATION_RELATIONSHIP_TYPES = {
    RelationshipType.ALLOWED_TO_DELEGATE,
    RelationshipType.ALLOWED_TO_ACT,
}
_DELEGATION_SOURCE_TYPES = {
    RelationshipType.ALLOWED_TO_DELEGATE: {"user", "computer"},
    RelationshipType.ALLOWED_TO_ACT: {"user", "group", "computer"},
}
_PRINCIPAL_TYPES = frozenset({"user", "group", "computer"})
_PERMISSION_SOURCE_TYPES = frozenset({"user", "group", "computer", "domain"})
_CONTAINS_SOURCE_TYPES = frozenset({"domain", "ou"})
_CONTAINS_TARGET_TYPES = frozenset({"ou", "user", "group", "computer"})
_GPO_LINK_TARGET_TYPES = frozenset({"ou", "domain"})

_ENDPOINT_RULES: dict[RelationshipType, tuple[frozenset[str], frozenset[str] | None, str, str]] = {
    RelationshipType.MEMBER_OF: (
        _PRINCIPAL_TYPES,
        frozenset({"group"}),
        "member_of source must be a user, group, or computer object",
        "member_of target must be a group object",
    ),
    RelationshipType.PRIMARY_GROUP: (
        frozenset({"user", "computer"}),
        frozenset({"group"}),
        "primary_group source must be a user or computer object",
        "primary_group target must be a group object",
    ),
    RelationshipType.CONTAINS: (
        _CONTAINS_SOURCE_TYPES,
        _CONTAINS_TARGET_TYPES,
        "contains source must be a domain or ou object",
        "contains target must be an ou, user, group, or computer object",
    ),
    RelationshipType.GPO_LINK: (
        frozenset({"gpo"}),
        _GPO_LINK_TARGET_TYPES,
        "gpo_link source must be a gpo object",
        "gpo_link target must be an ou or domain object",
    ),
    RelationshipType.DOMAIN_TRUST: (
        frozenset({"domain"}),
        frozenset({"domain"}),
        "domain_trust source must be a domain object",
        "domain_trust target must be a domain object",
    ),
    RelationshipType.ALLOWED_TO_DELEGATE: (
        frozenset(_DELEGATION_SOURCE_TYPES[RelationshipType.ALLOWED_TO_DELEGATE]),
        frozenset({"computer"}),
        "delegation source type is not supported for this relationship",
        "delegation relationship target must be a computer object",
    ),
    RelationshipType.ALLOWED_TO_ACT: (
        frozenset(_DELEGATION_SOURCE_TYPES[RelationshipType.ALLOWED_TO_ACT]),
        frozenset({"computer"}),
        "delegation source type is not supported for this relationship",
        "delegation relationship target must be a computer object",
    ),
    **{
        rel_type: (
            _PRINCIPAL_TYPES,
            frozenset({"computer"}),
            "computer relationship source must be a user, group, or computer object",
            "computer relationship target must be a computer object",
        )
        for rel_type in _COMPUTER_RELATIONSHIP_TYPES
    },
    **{
        rel_type: (
            _PRINCIPAL_TYPES,
            frozenset({"domain"}),
            "replication-right source must be a user, group, or computer object",
            "replication-right target must be a domain object",
        )
        for rel_type in _REPLICATION_RELATIONSHIP_TYPES
    },
}


def _input_open_flags() -> int:
    """Return read-only open flags with every platform-hardening flag available.

    O_NONBLOCK keeps a FIFO from blocking the open, O_CLOEXEC prevents
    descriptor leaks into child processes, O_NOCTTY avoids acquiring a
    controlling terminal, and O_BINARY disables Windows text translation.
    Missing flags are simply skipped.
    """
    flags: int = os.O_RDONLY
    for name in ("O_BINARY", "O_CLOEXEC", "O_NOCTTY", "O_NONBLOCK"):
        flags |= int(getattr(os, name, 0))
    return flags


_OPEN_FLAGS = _input_open_flags()


def _escape_diagnostic_text(value: str) -> str:
    """Escape terminal controls, bidi overrides, separators, and lone surrogates.

    Diagnostic text can include keys copied from an untrusted JSON document.
    Raw C0/C1 controls can inject ANSI sequences or forge report lines, bidi
    controls can visually reorder text, zero-width formatting characters can
    hide or alter displayed identifiers, line and paragraph separators can
    break report lines, and lone surrogates can raise encoding errors when a
    terminal writes the diagnostic. The escaped form is printable, bounded,
    and deterministic so an adversarial path or message cannot flood a
    terminal or log.
    """
    escaped: list[str] = []
    length = 0
    truncated = False
    for character in value:
        if length >= MAX_ESCAPED_DIAGNOSTIC_CHARS:
            truncated = True
            break
        code = ord(character)
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or code in {0x061C, 0x200E, 0x200F}
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
            or 0x200B <= code <= 0x200D
            or code in {0x2028, 0x2029, 0x2060, 0xFEFF}
            or 0xD800 <= code <= 0xDFFF
        ):
            if code <= 0xFF:
                text = f"\\x{code:02x}"
            else:
                text = f"\\u{code:04x}"
        else:
            text = character
        escaped.append(text)
        length += len(text)
    result = "".join(escaped)
    if truncated:
        return result + "..."
    return result


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """A stable, user-facing validation diagnostic.

    ``location`` and ``message`` are escaped on construction so that every
    consumer, including the CLI, can print them without honoring terminal
    control sequences embedded in untrusted input.
    """

    code: str
    severity: str
    location: str
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "location", _escape_diagnostic_text(self.location))
        object.__setattr__(self, "message", _escape_diagnostic_text(self.message))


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


class _IntegerConversionLimitError(ValueError):
    """An integer literal exceeded the interpreter's conversion limit."""


def _reject_constant(value: str) -> None:
    raise _InvalidJSONConstant(f"non-standard JSON constant {value!r}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(f"duplicate JSON field {_truncate_echo(key)!r}")
        result[key] = value
    return result


def _truncate_echo(value: str) -> str:
    """Bound text echoed inside diagnostics so hostile keys stay bounded."""
    if len(value) <= MAX_DIAGNOSTIC_ECHO_CHARS:
        return value
    return value[:MAX_DIAGNOSTIC_ECHO_CHARS] + "..."


# Pydantic union locations end with a branch tag (e.g. int_type -> "int") that
# must not be mistaken for a user key; mapping by error type keeps keys named
# "int", "str", or "model" while removing the framework suffix.
_UNION_BRANCH_TAG_BY_ERROR_TYPE = {
    "bool_type": "bool",
    "dict_type": "dict",
    "finite_number": "float",
    "float_type": "float",
    "int_type": "int",
    "list_type": "list",
    "literal_error": "literal",
    "model_type": "model",
    "none_required": "none",
    "string_type": "str",
}

# Pydantic renders validator wrappers in error locations using these core-schema
# formats, for example ``function-after[...]``. Only these known wrappers are
# removed; extra-field names are never removed even when they start with
# ``function-``.
_VALIDATOR_WRAPPER_PREFIXES = (
    "function-after[",
    "function-before[",
    "function-wrap[",
    "function-plain[",
)


def _stable_error_location(parts: tuple[object, ...], error_type: str = "") -> tuple[object, ...]:
    """Return bounded, deterministic location parts with one framework suffix removed.

    Only the final entry is inspected. Known validator-wrapper suffixes are
    removed unless the error is an extra-field rejection, so user keys (including
    names beginning with ``function-``) are preserved. Overlong key echoes are
    truncated.
    """
    trimmed = list(parts)
    if trimmed and isinstance(trimmed[-1], str):
        suffix = trimmed[-1]
        branch_tag = _UNION_BRANCH_TAG_BY_ERROR_TYPE.get(error_type)
        if error_type != "extra_forbidden" and suffix.startswith(_VALIDATOR_WRAPPER_PREFIXES):
            trimmed.pop()
        elif branch_tag is not None and suffix == branch_tag:
            trimmed.pop()
    bounded: list[object] = []
    for part in trimmed:
        if isinstance(part, str) and len(part) > MAX_DIAGNOSTIC_ECHO_CHARS:
            part = _truncate_echo(part)
        bounded.append(part)
    return tuple(bounded)


def _interpreter_int_digit_limit() -> int | None:
    """Return CPython's configured integer-conversion guard, or ``None`` if disabled."""
    limit = sys.get_int_max_str_digits()
    return limit if limit > 0 else None


def _parse_int(text: str) -> int:
    """Parse a JSON integer, isolating the interpreter's conversion-limit failure.

    ``json.loads`` receives this callable so that only the expected integer
    conversion failure is translated into a bounded diagnostic. Any other
    ``ValueError`` remains visible to the caller instead of being misreported
    as an input-limit problem.
    """
    try:
        return int(text)
    except ValueError as exc:
        raise _IntegerConversionLimitError from exc


def _is_json_digit(character: str) -> bool:
    return "0" <= character <= "9"


def _scan_json_number(text: str, start: int) -> tuple[int, int]:
    """Return ``(end, integer_component_digits)`` for a number at ``start``.

    Only the integer component is counted; fraction and exponent digits are not.
    Malformed input is left for the JSON parser to diagnose.
    """
    length = len(text)
    index = start
    if text[index] == "-":
        index += 1
    integer_start = index
    if index >= length or not _is_json_digit(text[index]):
        return start, 0
    if text[index] == "0":
        index += 1
        integer_digits = 1
        if index < length and _is_json_digit(text[index]):
            # Leading-zero digits are malformed; leave them to the JSON parser.
            return index, integer_digits
    else:
        while index < length and _is_json_digit(text[index]):
            index += 1
        integer_digits = index - integer_start
    if index < length and text[index] == ".":
        index += 1
        while index < length and _is_json_digit(text[index]):
            index += 1
    if index < length and text[index] in "eE":
        index += 1
        if index < length and text[index] in "+-":
            index += 1
        while index < length and _is_json_digit(text[index]):
            index += 1
    return index, integer_digits


def _is_value_position(previous: str, containers: list[str]) -> bool:
    """Whether a number may start here according to the surrounding JSON tokens."""
    if previous in ("", "[", ":"):
        return True
    # A comma starts a value in arrays but a key in objects.
    return previous == "," and bool(containers) and containers[-1] == "["


def _reject_before_decode(text: str) -> Diagnostic | None:
    """Find over-deep nesting or over-long integer components before decoding."""
    containers: list[str] = []
    in_string = False
    escaped = False
    previous = ""
    index = 0
    while index < len(text):
        character = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
                previous = character
            index += 1
            continue
        if character == '"':
            in_string = True
            previous = character
            index += 1
            continue
        if character in "[{":
            containers.append(character)
            if len(containers) > MAX_JSON_DEPTH:
                return Diagnostic(
                    "json_nesting_too_deep",
                    "error",
                    f"character {index}",
                    f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit",
                )
            previous = character
            index += 1
            continue
        if character in "]}":
            if containers:
                containers.pop()
            previous = character
            index += 1
            continue
        if (character == "-" or _is_json_digit(character)) and _is_value_position(
            previous, containers
        ):
            end, integer_digits = _scan_json_number(text, index)
            if integer_digits > MAX_INT_DIGITS:
                return Diagnostic(
                    "numeric_literal_too_long",
                    "error",
                    f"character {index}",
                    f"an integer literal exceeds the {MAX_INT_DIGITS}-digit limit",
                )
            if end > index:
                previous = text[end - 1]
                index = end
                continue
        if not character.isspace():
            previous = character
        index += 1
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
    warnings: list[Diagnostic] = []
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
        if item.unconstrained_delegation is not None and item.type.value not in {
            "user",
            "computer",
        }:
            errors.append(
                Diagnostic(
                    "invalid_property_scope",
                    "error",
                    f"$.objects[{index}].unconstrained_delegation",
                    "unconstrained_delegation is only supported on user or computer objects",
                )
            )
        if item.blocks_inheritance is not None and item.type.value != "ou":
            errors.append(
                Diagnostic(
                    "invalid_property_scope",
                    "error",
                    f"$.objects[{index}].blocks_inheritance",
                    "blocks_inheritance is only supported on ou objects",
                )
            )

    relationship_ids: set[str] = set()
    seen_relationships: set[tuple[str, str, str]] = set()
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
        relationship_type = relationship.type
        if relationship.enforced is not None and relationship_type is not RelationshipType.GPO_LINK:
            errors.append(
                Diagnostic(
                    "invalid_property_scope",
                    "error",
                    f"{base}.enforced",
                    "enforced is only supported on gpo_link relationships",
                )
            )
        for field_name in ("trust_direction", "trust_type", "sid_filtering_enabled"):
            if (
                getattr(relationship, field_name) is not None
                and relationship_type is not RelationshipType.DOMAIN_TRUST
            ):
                errors.append(
                    Diagnostic(
                        "invalid_property_scope",
                        "error",
                        f"{base}.{field_name}",
                        f"{field_name} is only supported on domain_trust relationships",
                    )
                )
        allowed_sources, allowed_targets, source_msg, target_msg = _ENDPOINT_RULES.get(
            relationship_type,
            (
                _PERMISSION_SOURCE_TYPES,
                None,
                "permission source must be a supported principal object",
                "",
            ),
        )
        if source_object is not None and source_object.type.value not in allowed_sources:
            errors.append(
                Diagnostic(
                    "invalid_relationship_endpoint_type",
                    "error",
                    f"{base}.source_id",
                    source_msg,
                )
            )
        if (
            allowed_targets is not None
            and target_object is not None
            and target_object.type.value not in allowed_targets
        ):
            errors.append(
                Diagnostic(
                    "invalid_relationship_endpoint_type",
                    "error",
                    f"{base}.target_id",
                    target_msg,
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
                location=_format_location(
                    _stable_error_location(tuple(error["loc"]), str(error["type"]))
                ),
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
    # UTF-8 uses at least one byte per character, so this cheap check avoids
    # encoding a clearly oversized caller-supplied string before rejecting it.
    if len(text) > MAX_INPUT_BYTES:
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
    preflight = _reject_before_decode(text)
    if preflight is not None:
        return ValidationResult(None, (preflight,), ())
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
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
    except _IntegerConversionLimitError:
        interpreter_limit = _interpreter_int_digit_limit()
        if interpreter_limit is not None and interpreter_limit < MAX_INT_DIGITS:
            message = (
                "an integer literal exceeds the interpreter's configured "
                f"{interpreter_limit}-digit integer-conversion limit"
            )
        else:
            message = f"a JSON integer literal exceeds the supported {MAX_INT_DIGITS}-digit limit"
        diagnostic = Diagnostic(
            "numeric_literal_too_long",
            "error",
            "$",
            message,
        )
        return ValidationResult(None, (diagnostic,), ())
    return validate_value(value)


def _unsupported_input_diagnostic(location: str, mode: int) -> Diagnostic:
    """Describe a rejected non-regular input without exposing filesystem internals."""
    if stat.S_ISDIR(mode):
        kind = "a directory"
    elif stat.S_ISFIFO(mode):
        kind = "a FIFO"
    elif stat.S_ISSOCK(mode):
        kind = "a socket"
    elif stat.S_ISCHR(mode):
        kind = "a character device"
    elif stat.S_ISBLK(mode):
        kind = "a block device"
    else:
        kind = "a special file"
    return Diagnostic(
        "unsupported_input_type",
        "error",
        location,
        f"input must be a regular file; {kind} is not supported",
    )


def _read_regular_file(fd: int) -> bytes:
    """Read at most MAX_INPUT_BYTES + 1 from an already-validated regular file."""
    chunks: list[bytes] = []
    remaining = MAX_INPUT_BYTES + 1
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_stdin_bytes() -> bytes:
    """Read at most MAX_INPUT_BYTES + 1 bytes from the binary standard input."""
    stream = getattr(sys.stdin, "buffer", None)
    if stream is None:
        raise OSError("standard input is not available as a binary stream")
    chunks: list[bytes] = []
    remaining = MAX_INPUT_BYTES + 1
    while remaining > 0:
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _parse_input_bytes(raw: bytes, location: str) -> ValidationResult:
    """Apply the shared size, UTF-8, and JSON checks to bounded input bytes."""
    if len(raw) > MAX_INPUT_BYTES:
        return ValidationResult(
            None,
            (
                Diagnostic(
                    "input_too_large",
                    "error",
                    location,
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


def parse_stdin() -> ValidationResult:
    """Read a bounded UTF-8 JSON document from standard input.

    The explicit CLI convention is ``-``. Standard input is a byte stream, not
    a filesystem path, so it is read directly with the same size bound as a
    regular file and never passes through the regular-file preflight.
    """
    try:
        raw = _read_stdin_bytes()
    except (OSError, ValueError) as exc:
        return ValidationResult(
            None,
            (Diagnostic("input_read_error", "error", "<stdin>", str(exc)),),
            (),
        )
    return _parse_input_bytes(raw, "<stdin>")


def parse_file(path: str | Path) -> ValidationResult:
    """Read a bounded local UTF-8 JSON regular file and validate its contents.

    The explicit path ``"-"`` reads standard input instead of opening a file;
    callers that need a literal file named ``-`` must pass a ``Path`` object.
    Named paths must be regular files. Symlinks are followed, so a symlink that
    resolves to a regular file is accepted and a symlink to a directory, FIFO,
    socket, or device is rejected. The path is checked before opening for an
    early, clear diagnostic, then opened with ``O_NONBLOCK`` where available and
    validated again with ``fstat()`` on the descriptor. The descriptor check is
    authoritative and occurs before any data is read, so a FIFO cannot block the
    open and a path replaced after the preflight check is still rejected.
    """
    if isinstance(path, str) and path == "-":
        return parse_stdin()
    try:
        source = Path(path)
    except (TypeError, ValueError) as exc:
        return ValidationResult(
            None,
            (Diagnostic("invalid_path", "error", "$", str(exc)),),
            (),
        )
    location = str(source)

    try:
        preflight = os.stat(source)
    except (OSError, ValueError) as exc:
        # ValueError covers paths with embedded NULs and unencodable surrogates;
        # they must become diagnostics rather than tracebacks.
        return ValidationResult(
            None,
            (Diagnostic("input_read_error", "error", location, str(exc)),),
            (),
        )
    if not stat.S_ISREG(preflight.st_mode):
        return ValidationResult(
            None, (_unsupported_input_diagnostic(location, preflight.st_mode),), ()
        )

    try:
        fd = os.open(source, _OPEN_FLAGS)
    except (OSError, ValueError) as exc:
        return ValidationResult(
            None,
            (Diagnostic("input_read_error", "error", location, str(exc)),),
            (),
        )
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            return ValidationResult(
                None, (_unsupported_input_diagnostic(location, opened.st_mode),), ()
            )
        if opened.st_size > MAX_INPUT_BYTES:
            return ValidationResult(
                None,
                (
                    Diagnostic(
                        "input_too_large",
                        "error",
                        location,
                        f"input exceeds the {MAX_INPUT_BYTES}-byte limit",
                    ),
                ),
                (),
            )
        raw = _read_regular_file(fd)
    except (OSError, ValueError) as exc:
        return ValidationResult(
            None,
            (Diagnostic("input_read_error", "error", location, str(exc)),),
            (),
        )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return _parse_input_bytes(raw, location)
