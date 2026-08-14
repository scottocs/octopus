#!/usr/bin/env python3
"""Validate and finalize the canonical paper result and run-log packages.

``paper/results`` is the source of truth for every plotted point. WAN summary
rows reference their exact runs under ``paper/run-logs``. The compact WAN
parameter screen retains portable source identifiers because its original
per-node ``pa*`` campaigns are not present in this workspace.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
from pathlib import Path
from statistics import mean


NODES = (8, 16, 32)
WAN_BATCHES = (200, 600, 1000, 1400, 1800, 2200)
WAN_SERIES = (
    "Octopus f=0",
    "Octopus f=max",
    "Dumbo-NG f=0",
    "Dumbo-NG f=max",
    "Alea-BFT f=0",
    "Alea-BFT f=max",
)
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")
BLOCK_RE = re.compile(r"Avg committed blocks:\s*([\d,]+)")


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader.fieldnames), list(reader)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_metadata(package: Path, counts: dict[str, int]) -> None:
    manifest_path = package / "package-manifest.json"
    checksum_path = package / "checksums.csv"
    files = sorted(
        path
        for path in package.rglob("*")
        if path.is_file() and path not in {manifest_path, checksum_path}
    )
    manifest = {
        "schema_version": 1,
        "package": package.name,
        "counts": counts,
        "file_count_before_manifest": len(files),
        "total_bytes_before_manifest": sum(path.stat().st_size for path in files),
    }
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    checksum_files = sorted(
        path for path in package.rglob("*") if path.is_file() and path != checksum_path
    )
    with checksum_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=("sha256", "path", "bytes"))
        writer.writeheader()
        for path in checksum_files:
            writer.writerow(
                {
                    "sha256": sha256_file(path),
                    "path": path.relative_to(package).as_posix(),
                    "bytes": path.stat().st_size,
                }
            )


def metric(pattern: re.Pattern[str], text: str, source: Path) -> float:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing {pattern.pattern!r} in {source}")
    return float(match.group(1).replace(",", ""))


def validate_run_identity(
    run: Path, nodes: int, row: dict[str, str]
) -> tuple[float, float, float]:
    manifest_path = run / "manifest.json"
    summary_path = run / "results" / "summary.txt"
    if not manifest_path.is_file() or not summary_path.is_file():
        raise FileNotFoundError(f"Incomplete run package: {run}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    parameters = manifest["parameters"]
    raw_nodes = parameters["nodes"]
    actual_nodes = max(raw_nodes) if isinstance(raw_nodes, list) else int(raw_nodes)
    expected = (
        nodes,
        int(row["faults"]),
        row["protocol"],
        int(row["batch_size"]),
    )
    actual = (
        actual_nodes,
        int(parameters["faults"]),
        str(parameters["protocol"]),
        int(parameters["batch_size"]),
    )
    if actual != expected:
        raise ValueError(f"Run identity mismatch in {manifest_path}: {actual} != {expected}")
    text = summary_path.read_text(encoding="utf-8", errors="replace")
    return (
        metric(TPS_RE, text, summary_path),
        metric(LATENCY_RE, text, summary_path),
        metric(BLOCK_RE, text, summary_path),
    )


def validate_wan_package(
    results_root: Path, run_log_root: Path, nodes: int
) -> dict[str, int]:
    package = results_root / f"all-n{nodes}-aliyun"
    run_package = (run_log_root / package.name).resolve()
    _, rows = read_csv(package / "summary.csv")
    expected_keys = {
        (series, batch) for series in WAN_SERIES for batch in WAN_BATCHES
    }
    keys = {(row["series_label"], int(row["batch_size"])) for row in rows}
    if keys != expected_keys:
        raise ValueError(
            f"WAN grid mismatch for n={nodes}; "
            f"missing={sorted(expected_keys - keys)}, extra={sorted(keys - expected_keys)}"
        )

    physical_runs: set[Path] = set()
    for row in rows:
        references = [value for value in row["packaged_runs"].split(";") if value]
        if len(references) != int(row["replicate_count"]):
            raise ValueError(
                f"Run-count mismatch for n={nodes}, {row['series_label']}, "
                f"batch={row['batch_size']}"
            )
        values = []
        for reference in references:
            run = (package / reference).resolve()
            run.relative_to(run_package)
            values.append(validate_run_identity(run, nodes, row))
            physical_runs.add(run)
        for index, column in enumerate(
            ("throughput_tps_mean", "latency_ms_mean", "committed_blocks_mean")
        ):
            observed = mean(value[index] for value in values)
            if not math.isclose(observed, float(row[column]), rel_tol=0, abs_tol=0.51):
                raise ValueError(
                    f"Aggregate mismatch for n={nodes}, {row['series_label']}, "
                    f"batch={row['batch_size']}, {column}: {observed} != {row[column]}"
                )

    stored_runs = {
        path.parent.resolve() for path in run_package.rglob("manifest.json")
    }
    if stored_runs != physical_runs:
        raise ValueError(
            f"Run-log inventory mismatch for n={nodes}; "
            f"unreferenced={len(stored_runs - physical_runs)}, "
            f"missing={len(physical_runs - stored_runs)}"
        )
    counts = {
        "curve_points": len(rows),
        "summary_rows": len(rows),
        "plotted_curve_points": len(rows),
        "runs": len(physical_runs),
        "curve_points_with_packaged_runs": sum(bool(row["packaged_runs"]) for row in rows),
    }
    write_metadata(package, counts)
    write_metadata(run_package, {"runs": len(physical_runs)})
    return counts


def validate_local_package(results_root: Path, run_log_root: Path) -> dict[str, int]:
    package = results_root / "octopus-local"
    run_package = (run_log_root / package.name).resolve()
    _, rows = read_csv(package / "summary.csv")
    physical_runs: set[Path] = set()
    for row in rows:
        references = [value for value in row["run_directories"].split(";") if value]
        if len(references) != int(row["replicate_count"]):
            raise ValueError(f"Local run-count mismatch in row: {row}")
        for reference in references:
            run = (package / reference).resolve()
            run.relative_to(run_package)
            if not run.is_dir():
                raise FileNotFoundError(run)
            physical_runs.add(run)
    stored_runs = {path.resolve() for path in run_package.iterdir() if path.is_dir()}
    if stored_runs != physical_runs or len(physical_runs) != 108:
        raise ValueError(
            "Local run-log inventory mismatch; "
            f"referenced={len(physical_runs)}, stored={len(stored_runs)}"
        )
    counts = {
        "parameter_points": len(rows),
        "source_runs": len(physical_runs),
        "packaged_run_logs": len(physical_runs),
    }
    write_metadata(package, counts)
    write_metadata(run_package, {"runs": len(physical_runs)})
    return counts


def validate_parameter_package(results_root: Path) -> dict[str, int]:
    package = results_root / "octopus-parameter"
    _, rows = read_csv(package / "summary.csv")
    if len(rows) != 72:
        raise ValueError(f"Expected 72 WAN parameter points, found {len(rows)}")
    for row in rows:
        source = row["source"]
        if Path(source).is_absolute() or "\\" in source:
            raise ValueError(f"Non-portable source identifier: {source}")
        if not source.startswith(f"{row['campaign_id']}/"):
            raise ValueError(f"Source campaign mismatch: {source}")
    counts = {
        "parameter_points": len(rows),
        "campaigns": len({row["campaign_id"] for row in rows}),
        "packaged_run_logs": 0,
    }
    write_metadata(package, counts)
    return counts


def parse_args() -> argparse.Namespace:
    repository_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--results-root",
        type=Path,
        default=repository_root / "paper" / "results",
    )
    parser.add_argument(
        "--run-log-root",
        type=Path,
        default=repository_root / "paper" / "run-logs",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    results_root = args.results_root.resolve()
    run_log_root = args.run_log_root.resolve()
    report: dict[str, dict[str, int]] = {}
    for nodes in NODES:
        report[f"all-n{nodes}-aliyun"] = validate_wan_package(
            results_root, run_log_root, nodes
        )
    report["octopus-local"] = validate_local_package(results_root, run_log_root)
    report["octopus-parameter"] = validate_parameter_package(results_root)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
