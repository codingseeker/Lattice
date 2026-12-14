"""Tests for the versioned JSON input contract."""

import json
import os
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import lattice.input as input_module
from lattice.cli import app
from lattice.input import parse_file, parse_text, validate_value

FIXTURES = Path(__file__).parents[1] / "fixtures" / "synthetic"
runner = CliRunner()


def _minimal(**updates: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "schema_version": "1.0",
        "objects": [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        "relationships": [
            {"id": "SYN-R1", "source_id": "SYN-U1", "target_id": "SYN-G1", "type": "member_of"}
        ],
    }
    value.update(updates)
    return value


def test_valid_synthetic_fixture_parses_and_keeps_provenance() -> None:
    result = parse_file(FIXTURES / "valid.json")
    assert result.valid
    assert result.errors == ()
    assert result.data is not None
    assert result.data.relationships[0].provenance is not None
    assert result.data.relationships[0].provenance.source_record_id == "SYN-ROW-17"


@pytest.mark.parametrize(
    ("filename", "code"),
    [
        ("duplicate-object-ids.json", "duplicate_object_id"),
        ("dangling-reference.json", "dangling_reference"),
        ("unsupported-relationship.json", "schema_validation"),
        ("malformed-fields.json", "schema_validation"),
    ],
)
def test_synthetic_invalid_fixtures_are_rejected(filename: str, code: str) -> None:
    result = parse_file(FIXTURES / filename)
    assert not result.valid
    assert result.data is None
    assert code in {item.code for item in result.errors}


@pytest.mark.parametrize(
    ("value", "location"),
    [
        ({"objects": [], "relationships": []}, "$.schema_version"),
        (_minimal(schema_version="2.0"), "$.schema_version"),
        (_minimal(objects=[{"id": "SYN-U1", "type": "organizational_unit"}]), "$.objects[0].type"),
        (_minimal(objects=[{"id": "SYN-U1", "type": "user", "name": 7}]), "$.objects[0].name"),
        (_minimal(objects=[{"id": "  ", "type": "user"}]), "$.objects[0].id"),
        (
            _minimal(relationships=[{"id": "SYN-R1", "source_id": "SYN-U1", "type": "member_of"}]),
            "$.relationships[0].target_id",
        ),
    ],
)
def test_schema_and_identifier_errors_have_locations(value: Any, location: str) -> None:
    result = validate_value(value)
    assert not result.valid
    assert any(item.location == location for item in result.errors)


def test_unsupported_relationship_is_an_error_not_an_accepted_record() -> None:
    value = _minimal(
        relationships=[
            {
                "id": "SYN-R1",
                "source_id": "SYN-U1",
                "target_id": "SYN-G1",
                "type": "unknown_relationship",
            }
        ]
    )
    result = validate_value(value)
    assert result.data is None
    assert result.errors[0].location == "$.relationships[0].type"


def test_member_of_requires_member_and_group_endpoint_types() -> None:
    wrong_target = validate_value(
        _minimal(
            objects=[
                {"id": "SYN-U1", "type": "user"},
                {"id": "SYN-G1", "type": "computer"},
            ]
        )
    )
    wrong_source = validate_value(
        _minimal(
            objects=[
                {"id": "SYN-U1", "type": "domain"},
                {"id": "SYN-G1", "type": "group"},
            ]
        )
    )
    assert not wrong_target.valid and not wrong_source.valid
    assert any(item.code == "invalid_relationship_endpoint_type" for item in wrong_target.errors)
    assert any(item.location == "$.relationships[0].source_id" for item in wrong_source.errors)


def test_unconstrained_delegation_outside_user_or_computer_scope_is_rejected() -> None:
    result = validate_value(
        _minimal(
            objects=[
                {"id": "SYN-U1", "type": "user"},
                {
                    "id": "SYN-G1",
                    "type": "group",
                    "unconstrained_delegation": True,
                },
            ]
        )
    )
    assert not result.valid and result.data is None
    assert [item.code for item in result.errors] == ["invalid_property_scope"]
    assert "$.objects[1].unconstrained_delegation" in result.errors[0].location
    assert "only supported on user or computer" in result.errors[0].message


def test_computer_relationships_require_principal_and_computer_endpoints() -> None:
    base = _minimal(
        objects=[
            {"id": "SYN-U1", "type": "user"},
            {"id": "SYN-PC1", "type": "computer"},
        ],
        relationships=[
            {"id": "SYN-ADMIN", "source_id": "SYN-U1", "target_id": "SYN-PC1", "type": "admin_to"},
            {
                "id": "SYN-SESSION",
                "source_id": "SYN-U1",
                "target_id": "SYN-PC1",
                "type": "has_session",
            },
        ],
    )
    assert validate_value(base).valid

    invalid_target = _minimal(
        objects=[{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        relationships=[
            {"id": "SYN-R1", "source_id": "SYN-U1", "target_id": "SYN-G1", "type": "can_rdp"}
        ],
    )
    result = validate_value(invalid_target)
    assert not result.valid
    assert any(item.location == "$.relationships[0].target_id" for item in result.errors)

    invalid_source = _minimal(
        objects=[{"id": "SYN-DOMAIN", "type": "domain"}, {"id": "SYN-PC1", "type": "computer"}],
        relationships=[
            {"id": "SYN-R1", "source_id": "SYN-DOMAIN", "target_id": "SYN-PC1", "type": "can_rdp"}
        ],
    )
    result = validate_value(invalid_source)
    assert not result.valid
    assert any(item.location == "$.relationships[0].source_id" for item in result.errors)


def test_delegation_relationships_require_supported_principals_and_computer_targets() -> None:
    objects = [
        {"id": "SYN-U1", "type": "user"},
        {"id": "SYN-G1", "type": "group"},
        {"id": "SYN-PC1", "type": "computer"},
        {"id": "SYN-D1", "type": "domain"},
    ]
    valid = _minimal(
        objects=objects,
        relationships=[
            {
                "id": "SYN-DELEGATE",
                "source_id": "SYN-U1",
                "target_id": "SYN-PC1",
                "type": "allowed_to_delegate",
            },
            {
                "id": "SYN-ACT",
                "source_id": "SYN-G1",
                "target_id": "SYN-PC1",
                "type": "allowed_to_act",
            },
        ],
    )
    assert validate_value(valid).valid

    invalid = _minimal(
        objects=objects,
        relationships=[
            {
                "id": "SYN-BAD-DELEGATE",
                "source_id": "SYN-G1",
                "target_id": "SYN-PC1",
                "type": "allowed_to_delegate",
            },
            {
                "id": "SYN-BAD-ACT",
                "source_id": "SYN-U1",
                "target_id": "SYN-D1",
                "type": "allowed_to_act",
            },
        ],
    )
    result = validate_value(invalid)
    assert not result.valid
    assert {
        item.location for item in result.errors if item.code == "invalid_relationship_endpoint_type"
    } == {"$.relationships[0].source_id", "$.relationships[1].target_id"}


def test_multiple_errors_are_reported_in_stable_order() -> None:
    value = _minimal(
        schema_version="9.0",
        objects=[{"id": " ", "type": "alien"}, {"id": "X", "type": "group", "extra": 1}],
        relationships=[{"id": "R", "source_id": "missing", "target_id": "X", "type": "unknown"}],
    )
    first = validate_value(value)
    second = validate_value(value)
    assert first == second
    assert len(first.errors) >= 4
    assert all(item.severity == "error" and item.location.startswith("$") for item in first.errors)


def test_optional_metadata_is_accepted_but_wrong_value_types_are_not() -> None:
    without_metadata = validate_value(_minimal())
    with_metadata = validate_value(_minimal(metadata={"export": "example", "count": 2, "ok": True}))
    invalid_metadata = validate_value(_minimal(metadata={"count": [1, 2]}))
    assert without_metadata.valid and with_metadata.valid
    assert with_metadata.data is not None and with_metadata.data.metadata["count"] == 2
    assert not invalid_metadata.valid


def test_repeated_relationship_is_warning_and_both_records_are_retained() -> None:
    result = parse_file(FIXTURES / "repeated-relationship.json")
    assert result.valid
    assert not result.errors
    assert [warning.code for warning in result.warnings] == ["repeated_relationship"]
    assert result.data is not None and len(result.data.relationships) == 2


def test_malformed_json_duplicate_keys_and_duplicate_ids_are_diagnosed() -> None:
    malformed = parse_text('{"schema_version":')
    duplicate_key = parse_text('{"schema_version":"1.0","schema_version":"1.0"}')
    duplicate_ids = parse_file(FIXTURES / "duplicate-object-ids.json")
    assert malformed.errors[0].code == "malformed_json"
    assert duplicate_key.errors[0].code == "duplicate_json_field"
    assert duplicate_ids.errors[0].location == "$.objects[1].id"


@pytest.mark.parametrize("text", ["", "   \n\t", "{invalid", "NaN"])
def test_empty_whitespace_malformed_and_nonstandard_json_are_rejected(text: str) -> None:
    result = parse_text(text)
    assert not result.valid
    assert result.errors[0].code == "malformed_json"


def test_deeply_nested_json_and_unpaired_surrogates_fail_without_tracebacks() -> None:
    deep = parse_text("[" * 1_200 + "]" * 1_200)
    surrogate = parse_text(
        r'{"schema_version":"1.0","objects":[{"id":"U","type":"user","name":"\ud800"}],"relationships":[]}'
    )
    assert deep.errors[0].code == "json_nesting_too_deep"
    assert not surrogate.valid


@pytest.mark.parametrize("root", [None, [], 1, "text", True])
def test_incorrect_json_root_types_are_actionable(root: Any) -> None:
    result = validate_value(root)
    assert not result.valid and result.data is None
    assert result.errors


def test_long_identifiers_and_descriptive_strings_are_rejected() -> None:
    long_id = validate_value(
        _minimal(objects=[{"id": "X" * 257, "type": "user"}], relationships=[])
    )
    long_name = validate_value(
        _minimal(objects=[{"id": "SYN-U1", "type": "user", "name": "n" * 1025}], relationships=[])
    )
    long_provenance = validate_value(
        _minimal(
            relationships=[
                {
                    "id": "SYN-R1",
                    "source_id": "SYN-U1",
                    "target_id": "SYN-G1",
                    "type": "member_of",
                    "provenance": {"source": "s" * 2049},
                }
            ]
        )
    )
    assert not long_id.valid and not long_name.valid and not long_provenance.valid


def test_collection_limits_and_diagnostic_limit_are_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(input_module, "MAX_OBJECTS", 2)
    too_many = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "SYN-U1", "type": "user"},
                {"id": "SYN-U2", "type": "user"},
                {"id": "SYN-U3", "type": "user"},
            ],
            "relationships": [],
        }
    )
    assert too_many.errors[0].code == "collection_too_large"

    monkeypatch.setattr(input_module, "MAX_OBJECTS", 1_000)
    invalid_records = {**_minimal(), "objects": [{"id": 3, "type": True}] * 120}
    diagnostics = validate_value(invalid_records)
    assert len(diagnostics.errors) == input_module.MAX_DIAGNOSTICS + 1
    assert diagnostics.errors[-1].code == "diagnostics_truncated"


def test_text_api_rejects_wrong_type_and_size_before_json_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert parse_text(b"{}").errors[0].code == "invalid_input_type"  # type: ignore[arg-type]
    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", 5)
    assert parse_text(" " * 6).errors[0].code == "input_too_large"


def test_input_byte_limit_accepts_exact_limit_and_rejects_one_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = json.dumps(
        _minimal(
            objects=[
                {"id": "SYN-U1", "type": "user", "name": "sensitive-marker"},
                {"id": "SYN-G1", "type": "group"},
            ]
        ),
        separators=(",", ":"),
    )
    size = len(text.encode("utf-8"))
    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", size)

    assert parse_text(text).valid
    over_limit = parse_text(text + " ")
    assert over_limit.errors[0].code == "input_too_large"
    assert f"{size}-byte limit" in over_limit.errors[0].message
    assert "sensitive-marker" not in over_limit.errors[0].message


def test_json_nesting_limit_accepts_exact_limit_and_rejects_one_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(input_module, "MAX_JSON_DEPTH", 3)

    # This is valid JSON with three nested containers, but not a schema-1.0 dataset.
    at_limit = parse_text("[[[]]]")
    assert at_limit.errors[0].code == "schema_validation"

    over_limit = parse_text('[[[["sensitive-marker"]]]]')
    assert over_limit.errors[0].code == "json_nesting_too_deep"
    assert "3-level limit" in over_limit.errors[0].message
    assert "sensitive-marker" not in over_limit.errors[0].message


@pytest.mark.parametrize("collection", ["objects", "relationships"])
def test_collection_limits_accept_exact_limit_and_reject_one_over(
    monkeypatch: pytest.MonkeyPatch, collection: str
) -> None:
    monkeypatch.setattr(input_module, "MAX_OBJECTS", 2)
    monkeypatch.setattr(input_module, "MAX_RELATIONSHIPS", 2)
    value = _minimal()
    if collection == "objects":
        value["objects"] = [
            {"id": "SYN-U1", "type": "user"},
            {"id": "SYN-G1", "type": "group"},
        ]
    else:
        value["relationships"] = [
            {
                "id": f"SYN-R{index}",
                "source_id": "SYN-U1",
                "target_id": "SYN-G1",
                "type": "member_of",
            }
            for index in (1, 2)
        ]

    assert validate_value(value).valid
    value[collection].append(value[collection][-1].copy())
    over_limit = validate_value(value)
    assert over_limit.errors[0].code == "collection_too_large"
    assert over_limit.errors[0].location == f"$.{collection}"
    assert "2-item limit" in over_limit.errors[0].message


def test_integer_literal_limit_accepts_exact_limit_and_rejects_one_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    at_limit = parse_text(
        '{"schema_version":"1.0","metadata":{"x":'
        + "9" * input_module.MAX_INT_DIGITS
        + '},"objects":[],"relationships":[]}'
    )
    assert at_limit.valid
    over_limit = parse_text(
        '{"schema_version":"1.0","metadata":{"x":'
        + "9" * (input_module.MAX_INT_DIGITS + 1)
        + '},"objects":[],"relationships":[]}'
    )
    assert over_limit.data is None
    assert all(item.code == "numeric_literal_too_long" for item in over_limit.errors)
    assert f"{input_module.MAX_INT_DIGITS}-digit limit" in over_limit.errors[0].message

    # CPython's integer guard must surface as a bounded diagnostic, not a traceback.
    guarded_text = (
        '{"schema_version":"1.0","metadata":{"x":' + "9" * 5000 + "},"
        '"objects":[],"relationships":[]}'
    )
    assert parse_text(guarded_text).errors[0].code == "numeric_literal_too_long"


def test_unexpected_json_value_error_is_not_reported_as_numeric_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(*args: object, **kwargs: object) -> object:
        raise ValueError("unexpected parser failure")

    monkeypatch.setattr(input_module.json, "loads", explode)
    with pytest.raises(ValueError, match="unexpected parser failure"):
        parse_text('{"schema_version":"1.0","objects":[],"relationships":[]}')


def test_lowered_interpreter_integer_guard_is_reported_as_interpreter_limit() -> None:
    document = _document_with_metadata('{"x":' + "9" * 1_000 + "}")
    code = (
        "from lattice.input import parse_text\n"
        f"value = {document!r}\n"
        "result = parse_text(value)\n"
        "print(result.errors[0].code)\n"
        "print(result.errors[0].message)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONINTMAXSTRDIGITS": "640"},
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    diagnostic_code, message = completed.stdout.splitlines()
    assert diagnostic_code == "numeric_literal_too_long"
    assert "interpreter" in message
    assert "640" in message
    assert "4,096" not in message
    assert "4096" not in message


def test_zero_interpreter_integer_guard_disables_interpreter_limit() -> None:
    document = _document_with_metadata('{"x":' + "9" * 1_000 + "}")
    code = (
        "from lattice.input import parse_text\n"
        f"value = {document!r}\n"
        "result = parse_text(value)\n"
        "print(result.valid)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONINTMAXSTRDIGITS": "0"},
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "True"


def _document_with_metadata(metadata_json: str) -> str:
    return (
        '{"schema_version":"1.0","metadata":' + metadata_json + ',"objects":[],"relationships":[]}'
    )


def test_integer_component_limit_ignores_fractional_and_exponent_digits() -> None:
    limit = input_module.MAX_INT_DIGITS
    assert parse_text(_document_with_metadata('{"x":' + "9" * limit + "}")).valid

    over_limit = parse_text(_document_with_metadata('{"x":' + "9" * (limit + 1) + "}"))
    assert over_limit.errors[0].code == "numeric_literal_too_long"

    fraction = parse_text(_document_with_metadata('{"x":1.' + "9" * (limit + 1) + "}"))
    assert fraction.valid

    exponent = parse_text(_document_with_metadata('{"x":1e' + "9" * (limit + 1) + "}"))
    assert exponent.errors
    assert all(item.code != "numeric_literal_too_long" for item in exponent.errors)
    assert exponent.errors[0].code == "schema_validation"


def test_integer_component_limit_applies_to_integer_part_of_fraction() -> None:
    limit = input_module.MAX_INT_DIGITS
    result = parse_text(_document_with_metadata('{"x":' + "9" * (limit + 1) + ".5}"))
    assert result.data is None
    assert result.errors[0].code == "numeric_literal_too_long"
    assert f"{limit}-digit limit" in result.errors[0].message


def test_negative_integer_component_limit_counts_digits_only() -> None:
    limit = input_module.MAX_INT_DIGITS
    at_limit = parse_text(_document_with_metadata('{"x":-' + "9" * limit + "}"))
    assert at_limit.valid

    over_limit = parse_text(_document_with_metadata('{"x":-' + "9" * (limit + 1) + "}"))
    assert over_limit.errors[0].code == "numeric_literal_too_long"


def test_numeric_text_inside_strings_is_not_treated_as_integer_literal() -> None:
    digits = "9" * (input_module.MAX_INT_DIGITS + 1)
    plain = parse_text(_document_with_metadata('{"x":"' + digits + '"}'))
    escaped = parse_text(_document_with_metadata('{"x":"a\\"' + digits + '"}'))
    for result in (plain, escaped):
        assert result.errors
        assert result.errors[0].code == "schema_validation"
        assert all(item.code != "numeric_literal_too_long" for item in result.errors)


@pytest.mark.parametrize(
    "metadata_json",
    [
        '{"x":01}',
        '{"x":1e}',
        '{"x":1..2}',
        '{"x":+1}',
        '{"x":1 2}',
        '{"x":x' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        '{"x":+' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        "{" + "9" * (input_module.MAX_INT_DIGITS + 1) + ":1}",
    ],
)
def test_malformed_numbers_are_not_reported_as_integer_literals(
    metadata_json: str,
) -> None:
    result = parse_text(_document_with_metadata(metadata_json))
    assert result.errors[0].code == "malformed_json"


def test_adjacent_integer_tokens_are_measured_separately() -> None:
    limit = input_module.MAX_INT_DIGITS
    result = parse_text("[" + ",".join(["9" * limit] * 2) + "]")
    assert result.errors[0].code == "schema_validation"
    assert all(item.code != "numeric_literal_too_long" for item in result.errors)


@pytest.mark.parametrize(
    "metadata_json",
    [
        '{"x":0' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        '{"x":.' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        '{"x":--' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        '{"x":1e--' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
        '{"x":1.' + "9" * (input_module.MAX_INT_DIGITS + 1) + "e}",
        '{"x":1 -' + "9" * (input_module.MAX_INT_DIGITS + 1) + "}",
    ],
)
def test_malformed_numeric_tokens_with_over_limit_digits_are_malformed_json(
    metadata_json: str,
) -> None:
    result = parse_text(_document_with_metadata(metadata_json))
    assert result.errors
    assert result.errors[0].code == "malformed_json"
    assert all(item.code != "numeric_literal_too_long" for item in result.errors)


@pytest.mark.parametrize(
    "text",
    [
        '[{"a":1}' + "9" * (input_module.MAX_INT_DIGITS + 1) + "]",
        "[[1]" + "9" * (input_module.MAX_INT_DIGITS + 1) + "]",
        "[[1]]" + "9" * (input_module.MAX_INT_DIGITS + 1),
        _document_with_metadata('{"x":{"a":1},' + "9" * (input_module.MAX_INT_DIGITS + 1) + ":2}"),
        _document_with_metadata('{"x":[1],' + "9" * (input_module.MAX_INT_DIGITS + 1) + ":2}"),
    ],
)
def test_over_limit_digits_after_nested_container_are_not_scanned(
    text: str,
) -> None:
    result = parse_text(text)
    assert result.errors
    assert result.errors[0].code == "malformed_json"
    assert all(item.code != "numeric_literal_too_long" for item in result.errors)


@pytest.mark.parametrize(
    "text",
    [
        "[[" + "9" * (input_module.MAX_INT_DIGITS + 1) + "]]",
        '[{"a":1},' + "9" * (input_module.MAX_INT_DIGITS + 1) + "]",
        '{"x":' + "9" * (input_module.MAX_INT_DIGITS + 1) + ',"y":{"z":1}}',
    ],
)
def test_over_limit_number_adjacent_to_nested_container_is_still_limited(
    text: str,
) -> None:
    result = parse_text(text)
    assert result.errors[0].code == "numeric_literal_too_long"


def test_cli_integer_literal_limit_has_no_traceback(tmp_path: Path) -> None:
    input_path = tmp_path / "bigint.json"
    input_path.write_text(
        '{"schema_version":"1.0","metadata":{"x":'
        + "9" * 5000
        + '},"objects":[],"relationships":[]}',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["validate", str(input_path)])
    assert result.exit_code == 2
    assert "numeric_literal_too_long" in result.output
    assert "Traceback" not in result.output


def test_schema_validation_locations_are_stable_across_interpreter_runs() -> None:
    code = (
        "from lattice.input import parse_text\n"
        'value = \'{"schema_version":"1.0",'
        '"metadata":{"x":{"nested":[1e999]}},"objects":[],"relationships":[]}\'\n'
        "result = parse_text(value)\n"
        "print([item.location for item in result.errors])"
    )
    runs = [
        subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout
        for _ in range(3)
    ]
    assert all(run.strip() for run in runs)
    assert len(set(runs)) == 1
    locations = runs[0]
    assert "$.metadata.x" in locations
    assert "function-after" not in locations


@pytest.mark.parametrize("key", ["int", "str", "model"])
def test_validation_location_preserves_metadata_key_named_like_union_tag(
    key: str,
) -> None:
    result = validate_value(_minimal(metadata={key: [1, 2]}))
    assert not result.valid
    locations = {item.location for item in result.errors}
    assert f"$.metadata.{key}" in locations
    assert "$.metadata" not in locations


def test_validation_location_preserves_extra_field_named_like_union_tag() -> None:
    result = validate_value(_minimal(objects=[{"id": "SYN-U1", "type": "user", "int": 1}]))
    assert not result.valid
    assert any(item.location == "$.objects[0].int" for item in result.errors)


@pytest.mark.parametrize("field_name", ["function-x", "function-after"])
def test_extra_field_names_starting_with_function_are_preserved(field_name: str) -> None:
    top_level = {**_minimal(), field_name: 1}
    object_record = _minimal(
        objects=[{"id": "SYN-U1", "type": "user", field_name: 1}],
        relationships=[],
    )
    provenance_record = _minimal(
        relationships=[
            {
                "id": "SYN-R1",
                "source_id": "SYN-U1",
                "target_id": "SYN-G1",
                "type": "member_of",
                "provenance": {field_name: 1},
            }
        ]
    )
    cases = [
        (top_level, f"$.{field_name}"),
        (object_record, f"$.objects[0].{field_name}"),
        (provenance_record, f"$.relationships[0].provenance.{field_name}"),
    ]
    for value, location in cases:
        result = validate_value(value)
        assert not result.valid
        assert any(item.location == location for item in result.errors)


def test_validation_location_still_strips_known_validator_wrappers() -> None:
    result = validate_value(_minimal(metadata={"x": {"nested": [1]}}))
    assert not result.valid
    assert any(item.location == "$.metadata.x" for item in result.errors)
    assert all("function-" not in item.location for item in result.errors)


def test_diagnostic_locations_and_messages_bound_echoed_text() -> None:
    long_key = "k" * 200_000
    keyed = parse_text(
        '{"schema_version":"1.0","metadata":{"' + long_key + '":1},"objects":[],"relationships":[]}'
    )
    assert keyed.errors
    assert len(keyed.errors[0].location) < 200
    duplicated = parse_text('{"schema_version":"1.0","' + "k" * 300 + '":1,"' + "k" * 300 + '":2}')
    assert duplicated.errors[0].code == "duplicate_json_field"
    assert len(duplicated.errors[0].message) < 120


def test_documented_echo_bound_does_not_truncate_semantic_ids() -> None:
    long_key = "k" * 200
    keyed = parse_text(
        '{"schema_version":"1.0","metadata":{"' + long_key + '":1},"objects":[],"relationships":[]}'
    )
    location = keyed.errors[0].location
    assert "k" * 64 + "..." in location
    assert "k" * 65 not in location

    identifier = "O" * 256
    duplicates = validate_value(
        _minimal(objects=[{"id": identifier, "type": "user"}] * 2, relationships=[])
    )
    diagnostic = next(item for item in duplicates.errors if item.code == "duplicate_object_id")
    assert identifier in diagnostic.message
    assert len(diagnostic.message) > 64


def test_invalid_utf8_file_and_invalid_path_return_diagnostics(tmp_path: Path) -> None:
    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_bytes(b"\xff")
    assert parse_file(invalid_file).errors[0].code == "invalid_encoding"
    assert parse_file(None).errors[0].code == "invalid_path"  # type: ignore[arg-type]


def test_unusable_path_text_returns_a_diagnostic_not_an_exception() -> None:
    for path in ("embedded\x00nul", "\ud800"):
        result = parse_file(path)
        assert not result.valid
        assert result.errors[0].code == "input_read_error"
        location = result.errors[0].location
        assert "\x00" not in location
        assert all(not 0xD800 <= ord(character) <= 0xDFFF for character in location)


def test_cli_validate_success_and_failure() -> None:
    success = runner.invoke(app, ["validate", str(FIXTURES / "valid.json")])
    failure = runner.invoke(app, ["validate", str(FIXTURES / "dangling-reference.json")])
    assert success.exit_code == 0
    assert "Valid schema 1.0" in success.stdout
    assert failure.exit_code == 2
    assert "dangling_reference" in failure.output


def test_cli_expected_input_errors_have_no_traceback(tmp_path: Path) -> None:
    runner_result = runner.invoke(app, ["validate", str(tmp_path / "missing.json")])
    assert runner_result.exit_code == 2
    assert "input_read_error" in runner_result.output
    assert "Traceback" not in runner_result.output


def test_cli_validate_reads_stdin_with_dash() -> None:
    result = runner.invoke(
        app,
        ["validate", "-"],
        input=json.dumps(_minimal()).encode("utf-8"),
    )

    assert result.exit_code == 0, result.output
    assert "Valid schema 1.0" in result.stdout


def test_cli_validate_stdin_malformed_json_has_no_traceback() -> None:
    result = runner.invoke(app, ["validate", "-"], input=b"{")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "ERROR [malformed_json]" in result.stderr
    assert "Traceback" not in result.output


def test_cli_validate_stdin_invalid_utf8_is_rejected() -> None:
    result = runner.invoke(app, ["validate", "-"], input=b"\xff")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "ERROR [invalid_encoding]" in result.stderr


def test_cli_validate_stdin_enforces_size_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", 4)

    result = runner.invoke(app, ["validate", "-"], input=b"12345")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "ERROR [input_too_large]" in result.stderr
    assert "4-byte limit" in result.stderr


def test_stdin_read_failure_returns_a_controlled_diagnostic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _BrokenStdin:
        def __init__(self) -> None:
            self.buffer = self

        def read(self, size: int) -> bytes:
            raise OSError("simulated stdin read failure")

    monkeypatch.setattr(input_module.sys, "stdin", _BrokenStdin())

    result = input_module.parse_stdin()

    assert not result.valid
    assert result.errors[0].code == "input_read_error"
    assert result.errors[0].location == "<stdin>"
    assert "simulated stdin read failure" in result.errors[0].message


def test_stdin_read_is_bounded_for_an_endless_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _EndlessStdin:
        def __init__(self) -> None:
            self.buffer = self

        def read(self, size: int) -> bytes:
            return b"x" * size

    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", 8)
    monkeypatch.setattr(input_module.sys, "stdin", _EndlessStdin())

    result = input_module.parse_stdin()

    assert not result.valid
    assert result.errors[0].code == "input_too_large"
    assert "8-byte limit" in result.errors[0].message


def test_json_object_key_order_does_not_change_result() -> None:
    value = _minimal(metadata={"z": "last", "a": "first"})
    forward = validate_value(value)
    reverse = validate_value(json.loads(json.dumps(value, sort_keys=True)))
    assert forward.valid and reverse.valid
    assert forward == reverse


def test_clearly_oversized_text_is_rejected_before_utf8_encoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _NoEncode(str):
        def encode(self, *args: Any, **kwargs: Any) -> bytes:
            raise AssertionError("oversized input must be rejected before encoding")

    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", 1)
    result = parse_text(_NoEncode("ab"))
    assert result.errors[0].code == "input_too_large"


def test_cli_analyze_escapes_untrusted_identifiers(tmp_path: Path) -> None:
    source_id = "S\u009bOURCE"
    target_id = "T\u202eARGET"
    relationship_id = "R\u009bEL"
    value = _minimal(
        objects=[
            {"id": source_id, "type": "user"},
            {"id": target_id, "type": "group"},
        ],
        relationships=[
            {
                "id": relationship_id,
                "source_id": source_id,
                "target_id": target_id,
                "type": "member_of",
            }
        ],
    )
    input_path = tmp_path / "hostile-identifiers.json"
    input_path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")

    result = runner.invoke(
        app,
        ["analyze", str(input_path), "--source", source_id, "--target", target_id],
    )

    assert result.exit_code == 0, result.output
    assert "\u009b" not in result.output
    assert "\u202e" not in result.output
    assert "S\\x9bOURCE" in result.output
    assert "T\\u202eARGET" in result.output
    assert "R\\x9bEL" in result.output


def _parse_file_in_thread(path: Path, timeout: float = 2.0) -> Any:
    """Run parse_file with a deadline so a blocking regression cannot hang pytest."""
    outcomes: list[Any] = []
    failures: list[BaseException] = []

    def invoke() -> None:
        try:
            outcomes.append(parse_file(path))
        except BaseException as exc:  # pragma: no cover - re-raised in the test thread
            failures.append(exc)

    thread = threading.Thread(target=invoke, daemon=True)
    thread.start()
    thread.join(timeout)
    assert not thread.is_alive(), "parse_file blocked instead of rejecting the input"
    if failures:
        raise failures[0]
    assert outcomes, "parse_file returned no result"
    return outcomes[0]


def _symlink_or_skip(target: Path, link: Path) -> None:
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlinks are not available: {exc}")


def test_nonexistent_input_returns_controlled_diagnostic(tmp_path: Path) -> None:
    result = parse_file(tmp_path / "missing.json")
    assert not result.valid
    assert result.errors[0].code == "input_read_error"


def test_directory_input_is_rejected(tmp_path: Path) -> None:
    result = parse_file(tmp_path)
    assert not result.valid
    assert result.errors[0].code == "unsupported_input_type"
    assert "directory" in result.errors[0].message


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX FIFO support")
def test_fifo_input_is_rejected_without_waiting_for_writer(tmp_path: Path) -> None:
    fifo = tmp_path / "input.fifo"
    os.mkfifo(fifo)

    result = _parse_file_in_thread(fifo)

    assert not result.valid
    assert result.errors[0].code == "unsupported_input_type"
    assert "FIFO" in result.errors[0].message


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX FIFO support")
def test_fifo_replaced_after_preflight_is_rejected_by_fstat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "input.fifo"
    os.mkfifo(fifo)
    regular = tmp_path / "regular.json"
    regular.write_text(json.dumps(_minimal()), encoding="utf-8")

    class _StatRedirect:
        """Make the preflight stat report a regular file while open uses the FIFO."""

        def __getattr__(self, name: str) -> Any:
            return getattr(os, name)

        def stat(self, path: Any, *args: Any, **kwargs: Any) -> Any:
            return os.stat(regular, *args, **kwargs)

    monkeypatch.setattr(input_module, "os", _StatRedirect())

    result = _parse_file_in_thread(fifo)

    assert result.errors[0].code == "unsupported_input_type"
    assert "FIFO" in result.errors[0].message


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="requires Unix-domain sockets")
def test_unix_socket_input_is_rejected(tmp_path: Path) -> None:
    socket_path = tmp_path / "input.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            server.bind(str(socket_path))
        except PermissionError as exc:
            pytest.skip(f"environment does not permit Unix socket creation: {exc}")
        result = parse_file(socket_path)
    finally:
        server.close()

    assert result.errors[0].code == "unsupported_input_type"
    assert "socket" in result.errors[0].message


def test_character_device_input_is_rejected_when_available() -> None:
    device = Path("/dev/null")
    try:
        device_stat = os.stat(device)
    except OSError:
        pytest.skip("/dev/null is not available")
    if not stat.S_ISCHR(device_stat.st_mode):
        pytest.skip("/dev/null is not a character device")

    result = parse_file(device)

    assert result.errors[0].code == "unsupported_input_type"
    assert "character device" in result.errors[0].message


def test_symlink_to_regular_file_is_followed(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text(json.dumps(_minimal()), encoding="utf-8")
    link = tmp_path / "link.json"
    _symlink_or_skip(target, link)

    result = parse_file(link)

    assert result.valid
    assert result.data is not None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX FIFO support")
def test_symlink_to_fifo_is_rejected(tmp_path: Path) -> None:
    fifo = tmp_path / "input.fifo"
    os.mkfifo(fifo)
    link = tmp_path / "link.json"
    _symlink_or_skip(fifo, link)

    result = _parse_file_in_thread(link)

    assert result.errors[0].code == "unsupported_input_type"
    assert "FIFO" in result.errors[0].message


def test_dangling_symlink_returns_read_error(tmp_path: Path) -> None:
    link = tmp_path / "dangling.json"
    _symlink_or_skip(tmp_path / "missing.json", link)

    result = parse_file(link)

    assert result.errors[0].code == "input_read_error"


def test_unreadable_file_returns_read_error(tmp_path: Path) -> None:
    path = tmp_path / "unreadable.json"
    path.write_text(json.dumps(_minimal()), encoding="utf-8")
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("current user can read the file despite mode 000")
        result = parse_file(path)
    finally:
        path.chmod(0o600)

    assert result.errors[0].code == "input_read_error"


def test_file_input_enforces_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "input.json"
    path.write_text("12345", encoding="utf-8")
    monkeypatch.setattr(input_module, "MAX_INPUT_BYTES", 4)

    result = parse_file(path)

    assert result.errors[0].code == "input_too_large"
    assert "4-byte limit" in result.errors[0].message


@pytest.mark.parametrize(
    ("mode", "description"),
    [
        (stat.S_IFIFO, "FIFO"),
        (stat.S_IFSOCK, "socket"),
        (stat.S_IFCHR, "character device"),
        (stat.S_IFBLK, "block device"),
    ],
)
def test_unsupported_input_diagnostic_names_the_file_type(mode: int, description: str) -> None:
    diagnostic = input_module._unsupported_input_diagnostic("input", mode)
    assert diagnostic.code == "unsupported_input_type"
    assert description in diagnostic.message


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX FIFO support")
def test_cli_rejects_unsupported_input_type_without_traceback(tmp_path: Path) -> None:
    fifo = tmp_path / "input.fifo"
    os.mkfifo(fifo)

    result = runner.invoke(app, ["validate", str(fifo)])

    assert result.exit_code == 2
    assert "unsupported_input_type" in result.output
    assert "Traceback" not in result.output
