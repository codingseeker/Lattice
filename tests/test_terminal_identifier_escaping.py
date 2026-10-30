import json
from pathlib import Path

from typer.testing import CliRunner

from lattice.cli import app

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
        ["report", str(input_path), "--source", source_id, "--target", target_id],
    )

    assert result.exit_code == 0, result.output
    assert "S\\x9bOURCE" in result.output
    assert "T\\u202eARGET" in result.output
    assert "\u009b" not in result.output
    assert "\u202e" not in result.output
    assert "S\\x9bOURCE -> T\\u202eARGET" in result.output
    assert "Analysis: structural | source=S\\x9bOURCE" in result.output
