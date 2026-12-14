import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.cli import app
from lattice.input import _escape_diagnostic_text

runner = CliRunner()


def _minimal() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "objects": [
            {"id": "SYN-S", "type": "user"},
            {"id": "SYN-T", "type": "group"},
        ],
        "relationships": [
            {
                "id": "SYN-R",
                "source_id": "SYN-S",
                "target_id": "SYN-T",
                "type": "member_of",
            }
        ],
    }


@pytest.mark.parametrize(
    "character",
    ["\u200b", "\u200c", "\u200d", "\u2060", "\u2028", "\u2029", "\ufeff"],
)
def test_zero_width_and_separator_characters_are_escaped(character: str) -> None:
    escaped = _escape_diagnostic_text(f"a{character}b")
    assert escaped == f"a\\u{ord(character):04x}b"


def test_json_report_preserves_zero_width_and_separator_characters(tmp_path: Path) -> None:
    source_id = "S\u200b\u2028\ufeffOURCE"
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
    input_path = tmp_path / "formatting-characters.json"
    input_path.write_text(json.dumps(dataset, ensure_ascii=False), encoding="utf-8")

    json_result = runner.invoke(
        app,
        [
            "report",
            str(input_path),
            "--source",
            source_id,
            "--target",
            target_id,
            "--format",
            "json",
            "--include-identifiers",
        ],
    )

    assert json_result.exit_code == 0, json_result.output
    payload = json.loads(json_result.stdout)
    assert payload["analysis"]["source_id"] == source_id
    assert payload["analysis"]["target_ids"] == [target_id]

    terminal_result = runner.invoke(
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

    assert terminal_result.exit_code == 0, terminal_result.output
    assert source_id not in terminal_result.stdout
    assert "S\\u200b\\u2028\\ufeffOURCE" in terminal_result.stdout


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
