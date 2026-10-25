"""Tests for the versioned JSON input contract."""

import json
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
            {"id": "SYN-R1", "source_id": "SYN-U1", "target_id": "SYN-G1", "type": "admin_to"}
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


def test_invalid_utf8_file_and_invalid_path_return_diagnostics(tmp_path: Path) -> None:
    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_bytes(b"\xff")
    assert parse_file(invalid_file).errors[0].code == "invalid_encoding"
    assert parse_file(None).errors[0].code == "invalid_path"  # type: ignore[arg-type]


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


def test_json_object_key_order_does_not_change_result() -> None:
    value = _minimal(metadata={"z": "last", "a": "first"})
    forward = validate_value(value)
    reverse = validate_value(json.loads(json.dumps(value, sort_keys=True)))
    assert forward.valid and reverse.valid
    assert forward == reverse
