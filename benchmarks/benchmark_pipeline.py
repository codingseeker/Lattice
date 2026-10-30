#!/usr/bin/env python3
"""Reproducible stdlib-only timing and memory benchmark for Lattice."""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.metadata
import json
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

try:
    import resource
except ImportError:  # pragma: no cover - resource is unavailable on Windows
    resource = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from lattice.analysis import analyze_paths  # noqa: E402
from lattice.findings import build_report, generate_findings  # noqa: E402
from lattice.graph import build_graph  # noqa: E402
from lattice.input import parse_text  # noqa: E402
from lattice.reporting import MAX_REPORT_BYTES, serialize_json_report  # noqa: E402

T = TypeVar("T")
DEFAULT_SIZES = (100, 1_000, 5_000, 20_000)


def make_input(group_count: int, shape: str) -> tuple[str, list[str]]:
    """Generate a deterministic star or branching membership dataset and targets."""
    objects = [{"id": "SYN-USER-0000", "type": "user"}]
    objects.extend(
        {"id": f"SYN-GROUP-{index:06d}", "type": "group"} for index in range(group_count)
    )
    if shape == "star":
        relationships = [
            {
                "id": f"SYN-REL-{index:06d}",
                "source_id": "SYN-USER-0000",
                "target_id": f"SYN-GROUP-{index:06d}",
                "type": "member_of",
                "provenance": {"source_record_id": f"SYN-ROW-{index:06d}"},
            }
            for index in range(group_count)
        ]
        target_indexes = list(range(min(10, group_count)))
    elif shape == "branching":
        relationships = []
        for index in range(group_count):
            parent_id = "SYN-USER-0000" if index == 0 else f"SYN-GROUP-{(index - 1) // 4:06d}"
            relationships.append(
                {
                    "id": f"SYN-REL-{index:06d}",
                    "source_id": parent_id,
                    "target_id": f"SYN-GROUP-{index:06d}",
                    "type": "member_of",
                    "provenance": {"source_record_id": f"SYN-ROW-{index:06d}"},
                }
            )
        leaves = [index for index in range(group_count) if 4 * index + 1 >= group_count]
        target_indexes = leaves[: min(10, len(leaves))]
    else:
        raise ValueError(f"unsupported benchmark shape: {shape}")
    raw = json.dumps(
        {
            "schema_version": "1.0",
            "metadata": {"is_synthetic": True},
            "objects": objects,
            "relationships": relationships,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return raw, [f"SYN-GROUP-{index:06d}" for index in target_indexes]


def measure(function: Callable[[], T], repeats: int) -> tuple[T, float, int]:
    """Time uninstrumented runs, then measure one isolated Python-allocation run."""
    durations: list[float] = []
    last: T
    for _ in range(repeats):
        gc.collect()
        start = time.perf_counter()
        last = function()
        durations.append((time.perf_counter() - start) * 1_000)

    gc.collect()
    tracemalloc.start()
    try:
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        function()
        _, peak = tracemalloc.get_traced_memory()
        peak_additional_bytes = max(0, peak - baseline)
    finally:
        tracemalloc.stop()
    return last, statistics.median(durations), peak_additional_bytes


def _measure_entry(
    measurements: dict[str, dict[str, float | int]],
    name: str,
    function: Callable[[], T],
    repeats: int,
) -> T:
    result, milliseconds, peak = measure(function, repeats)
    measurements[name] = {
        "median_ms": round(milliseconds, 3),
        "peak_python_allocation_kib": round(peak / 1024, 3),
    }
    return result


def _environment() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "networkx": importlib.metadata.version("networkx"),
        "pydantic": importlib.metadata.version("pydantic"),
        "typer": importlib.metadata.version("typer"),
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


def _source_fingerprint() -> dict[str, object]:
    files = [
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
        for path in files
    }
    fingerprint = hashlib.sha256(
        json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "git_revision": _git_revision(),
        "source_file_sha256": hashes,
        "code_fingerprint_sha256": fingerprint,
    }


def _peak_rss_kib() -> float | None:
    if resource is None:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / 1024 if sys.platform == "darwin" else float(peak), 3)


def benchmark_size(group_count: int, shape: str, repeats: int) -> dict[str, object]:
    raw, targets = make_input(group_count, shape)
    target_count = len(targets)
    max_path_length = 1 if shape == "star" else 32
    measurements: dict[str, dict[str, float | int]] = {}

    parsed = _measure_entry(measurements, "parse_validate", lambda: parse_text(raw), repeats)
    if not parsed.valid or parsed.data is None:
        raise RuntimeError(f"generated benchmark input did not validate: {parsed.errors[:3]}")
    dataset = parsed.data

    graph = _measure_entry(measurements, "graph_build", lambda: build_graph(dataset), repeats)
    analysis = _measure_entry(
        measurements,
        "path_analysis",
        lambda: analyze_paths(
            graph,
            "SYN-USER-0000",
            targets,
            max_path_length=max_path_length,
            max_paths=target_count,
        ),
        repeats,
    )
    findings = _measure_entry(
        measurements, "finding_generation", lambda: generate_findings(dataset, analysis), repeats
    )
    report = _measure_entry(
        measurements, "report_assembly", lambda: build_report(dataset, analysis), repeats
    )
    encoded = _measure_entry(
        measurements, "json_serialization", lambda: serialize_json_report(report), repeats
    )

    def full_pipeline() -> tuple[int, int, int, bool, bool, int]:
        full_validation = parse_text(raw)
        if not full_validation.valid or full_validation.data is None:
            raise RuntimeError("pipeline input failed validation")
        full_graph = build_graph(full_validation.data)
        full_analysis = analyze_paths(
            full_graph,
            "SYN-USER-0000",
            targets,
            max_path_length=max_path_length,
            max_paths=target_count,
        )
        full_report = build_report(full_validation.data, full_analysis)
        full_json = serialize_json_report(full_report)
        return (
            len(full_analysis.paths),
            len(full_analysis.known_omitted_candidates),
            len(full_report.findings),
            full_analysis.complete,
            full_analysis.truncated,
            len(full_json.encode("utf-8")),
        )

    pipeline_counts = _measure_entry(measurements, "end_to_end_pipeline", full_pipeline, repeats)
    return {
        "objects": len(dataset.objects),
        "relationships": len(dataset.relationships),
        "input_bytes": len(raw.encode("utf-8")),
        "input_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "graph_density": round(len(dataset.relationships) / max(1, len(dataset.objects) ** 2), 8),
        "workload": f"{shape}; one source; up to ten requested targets",
        "analysis_configuration": {
            "max_path_length": max_path_length,
            "max_paths": target_count,
            "max_expansions": analysis.max_expansions,
            "mode": analysis.mode.value,
        },
        "paths_returned": len(analysis.paths),
        "known_omitted_candidates": len(analysis.known_omitted_candidates),
        "findings_produced": len(findings),
        "analysis_complete": analysis.complete,
        "analysis_truncated": analysis.truncated,
        "report_bytes": len(encoded.encode("utf-8")),
        "pipeline_paths": pipeline_counts[0],
        "pipeline_known_omitted_candidates": pipeline_counts[1],
        "pipeline_findings": pipeline_counts[2],
        "pipeline_complete": pipeline_counts[3],
        "pipeline_truncated": pipeline_counts[4],
        "stop_reason": analysis.stop_reason,
        "pipeline_report_bytes": pipeline_counts[5],
        "report_output_limit_bytes": MAX_REPORT_BYTES,
        "report_within_output_limit": len(encoded.encode("utf-8")) <= MAX_REPORT_BYTES,
        "measurements": measurements,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sizes",
        default=",".join(map(str, DEFAULT_SIZES)),
        help="number of synthetic target groups per dataset (comma-separated; max 50,000)",
    )
    parser.add_argument("--repeats", type=int, default=3, help="number of measured repetitions")
    parser.add_argument("--worker-size", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--rss-worker-size", type=int, help=argparse.SUPPRESS)
    parser.add_argument(
        "--shapes", default="star,branching", help="comma-separated workload shapes: star,branching"
    )
    parser.add_argument("--worker-shape", choices=("star", "branching"), help=argparse.SUPPRESS)
    parser.add_argument("--rss-worker-shape", choices=("star", "branching"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    worker_size = args.worker_size if args.worker_size is not None else args.rss_worker_size
    if worker_size is not None:
        if not 1 <= worker_size <= 50_000:
            parser.error("worker size must be from 1 through 50,000")
        if not 1 <= args.repeats <= 20:
            parser.error("--repeats must be from 1 through 20")
        if args.worker_shape is None and args.rss_worker_shape is None:
            parser.error("worker shape is required")
        args.sizes = (worker_size,)
        return args
    try:
        sizes = tuple(int(item) for item in args.sizes.split(","))
    except ValueError as exc:
        parser.error("--sizes must be comma-separated positive integers")
        raise AssertionError from exc
    if not sizes or any(size < 1 or size > 50_000 for size in sizes):
        parser.error("each size must be from 1 through 50,000")
    if not 1 <= args.repeats <= 20:
        parser.error("--repeats must be from 1 through 20")
    shapes = tuple(item.strip() for item in args.shapes.split(","))
    if not shapes or any(item not in {"star", "branching"} for item in shapes):
        parser.error("--shapes must contain star and/or branching")
    args.sizes = sizes
    args.shapes = shapes
    return args


def main() -> None:
    args = parse_args()
    if args.rss_worker_size is not None:
        raw, targets = make_input(args.rss_worker_size, args.rss_worker_shape)
        validation = parse_text(raw)
        if not validation.valid or validation.data is None:
            raise RuntimeError("generated benchmark input failed validation")
        graph = build_graph(validation.data)
        result = analyze_paths(
            graph,
            "SYN-USER-0000",
            targets,
            max_path_length=1 if args.rss_worker_shape == "star" else 32,
            max_paths=len(targets),
        )
        serialize_json_report(build_report(validation.data, result))
        print(json.dumps({"process_peak_rss_kib": _peak_rss_kib()}))
        return
    if args.worker_size is not None:
        rss_run = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--rss-worker-size",
                str(args.worker_size),
                "--rss-worker-shape",
                args.worker_shape,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        process_peak_rss = json.loads(rss_run.stdout)["process_peak_rss_kib"]
        output = {
            "environment": _environment(),
            "source": _source_fingerprint(),
            "repeats": args.repeats,
            "timing_method": "median perf_counter wall time; timing runs without tracemalloc",
            "allocation_method": "peak additional Python allocations from separate tracemalloc run",
            "rss_method": (
                "fresh uninstrumented process high-water RSS; includes interpreter and imports"
            ),
            "dataset": {
                **benchmark_size(args.worker_size, args.worker_shape, args.repeats),
                "process_peak_rss_kib": process_peak_rss,
            },
        }
        print(json.dumps(output, indent=2, sort_keys=True))
        return

    workers: list[dict[str, object]] = []
    for shape in args.shapes:
        for size in args.sizes:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--worker-size",
                    str(size),
                    "--worker-shape",
                    shape,
                    "--repeats",
                    str(args.repeats),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            workers.append(json.loads(completed.stdout))
    print(json.dumps({"workers": workers}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
