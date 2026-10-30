#!/usr/bin/env python3
"""Evaluate labeled synthetic structural and membership-context paths."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from lattice import __version__  # noqa: E402
from lattice.analysis import AnalysisMode, analyze_paths  # noqa: E402
from lattice.graph import build_graph  # noqa: E402
from lattice.input import validate_value  # noqa: E402

CATALOG = ROOT / "fixtures" / "scenarios" / "catalog.json"


def _case_graph(case: dict[str, Any]) -> Any | None:
    if "graph" in case:
        import networkx as nx

        graph: nx.MultiDiGraph[str, dict[str, object], dict[str, object]] = nx.MultiDiGraph()
        for item in case["graph"]["objects"]:
            graph.add_node(item["id"], **item)
        for edge in case["graph"]["relationships"]:
            graph.add_edge(
                edge["source_id"],
                edge["target_id"],
                key=edge["id"],
                relationship_id=edge["id"],
                source_id=edge["source_id"],
                target_id=edge["target_id"],
                type=edge["type"],
            )
        return graph
    result = validate_value(case["input"])
    return build_graph(result.data) if result.valid and result.data is not None else None


def _score(
    expected: set[tuple[str, tuple[str, ...]]], predicted: set[tuple[str, tuple[str, ...]]]
) -> dict[str, Any]:
    true_positive = len(expected & predicted)
    false_positive = len(predicted - expected)
    false_negative = len(expected - predicted)
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "false_positive_examples": sorted(predicted - expected)[:20],
        "false_negative_examples": sorted(expected - predicted)[:20],
        "precision": (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else None
        ),
        "recall": (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else None
        ),
    }


def evaluate(catalog: dict[str, Any]) -> dict[str, Any]:
    labels = {
        AnalysisMode.STRUCTURAL: "structural_paths",
        AnalysisMode.SEMANTICS_AWARE: "membership_context_paths",
    }
    scored: dict[str, dict[str, Any]] = {}
    for mode, expected_key in labels.items():
        expected: set[tuple[str, tuple[str, ...]]] = set()
        predicted: set[tuple[str, tuple[str, ...]]] = set()
        known_cases = 0
        invalid_cases = 0
        truncated_cases = 0
        for case in catalog["cases"]:
            expected_paths = case["expected"][expected_key]
            if expected_paths is None:
                invalid_cases += 1
                continue
            graph = _case_graph(case)
            if graph is None:
                invalid_cases += 1
                continue
            specification = case["graph"] if "graph" in case else case["input"]
            objects = specification["objects"]
            source = next(item["id"] for item in objects if item["type"] == "user")
            target = next(item["id"] for item in reversed(objects) if item["type"] == "group")
            actual = analyze_paths(
                graph,
                source,
                [target],
                mode=mode,
                **case.get("analysis_limits", {}),
            )
            if actual.truncated:
                truncated_cases += 1
                continue
            known_cases += 1
            expected.update((case["id"], tuple(path["relationships"])) for path in expected_paths)
            predicted.update(
                (case["id"], tuple(edge.relationship_id for edge in path.relationships))
                for path in actual.paths
            )
        scored[mode.value] = {
            **_score(expected, predicted),
            "known_complete_cases": known_cases,
            "invalid_or_not_evaluated_cases": invalid_cases,
            "truncated_cases_excluded": truncated_cases,
            "unit": "exact ordered relationship-ID path per scenario and target",
        }
    return {
        "catalog_version": catalog["catalog_version"],
        "structural_path_metrics": scored[AnalysisMode.STRUCTURAL.value],
        "membership_context_metrics": scored[AnalysisMode.SEMANTICS_AWARE.value],
        "security_transition_metrics": {
            "status": "not_evaluable",
            "reason": "schema 1.0 implements no security-relevant transition rules",
        },
        "unknown_labels": "excluded from precision/recall; not counted as positive or negative",
        "duplicate_records": (
            "distinct relationship IDs are distinct evidence; duplicate IDs invalidate the case"
        ),
        "catalog_human_review": "not performed by a separate human reviewer",
        "limitations": [
            "Synthetic scenarios check specified cases, not representative AD exports.",
            "Structural and membership-context metrics do not measure exploitability accuracy.",
            "Invalid and truncated cases are not treated as complete negative path labels.",
        ],
    }


def _git_revision() -> str | None:
    """Read the current Git revision; None when Git metadata is unavailable."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    revision = result.stdout.strip()
    return revision or None


def _source_fingerprint() -> dict[str, Any]:
    paths = [
        ROOT / "src/lattice/analysis.py",
        ROOT / "src/lattice/findings.py",
        ROOT / "src/lattice/graph.py",
        ROOT / "src/lattice/input.py",
        ROOT / "src/lattice/models.py",
        ROOT / "src/lattice/reporting.py",
        Path(__file__).resolve(),
    ]
    hashes = {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }
    return {
        "git_revision": _git_revision(),
        "source_file_sha256": hashes,
        "code_fingerprint_sha256": hashlib.sha256(
            json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
    }


def main() -> None:
    raw = CATALOG.read_bytes()
    catalog = json.loads(raw)
    output = evaluate(catalog)
    output["environment"] = {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "lattice": __version__,
        "networkx": importlib.metadata.version("networkx"),
        "pydantic": importlib.metadata.version("pydantic"),
        "typer": importlib.metadata.version("typer"),
        "analysis_limits": "analyzer defaults; path-limit case uses max_paths=1",
        "catalog_sha256": hashlib.sha256(raw).hexdigest(),
        "source": _source_fingerprint(),
    }
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
