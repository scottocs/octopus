#!/usr/bin/env python3
"""Plot the final WAN8 Latency-TPS matrix with six curves per committee size.

Campaign directories are processed in command-line order. A later complete run
replaces an earlier run with the same (n, f, protocol, batch) key, so focused
reruns can override suspicious points without deleting the original artifacts.
The standard plot contains f=0 and f=max for Octopus, Dumbo-NG, and Alea-BFT.
The historical root-only best-case curve can be restored explicitly for archival
comparisons with ``--include-rootbest``.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, stdev

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter


PROTOCOLS = ("octopus", "dumbong", "aleabft")
PROTOCOL_LABELS = {
    "octopus": "Octopus",
    "dumbong": "Dumbo-NG",
    "aleabft": "Alea-BFT",
}
PROTOCOL_STYLES = {
    "octopus": {"color": "#0072B2", "marker": "o"},
    "dumbong": {"color": "#D55E00", "marker": "s"},
    "aleabft": {"color": "#009E73", "marker": "^"},
}
EXPECTED_NODES = (8, 16, 32)
EXPECTED_BATCHES = (200, 600, 1000, 1400, 1800, 2200)

PROTOCOL_RE = re.compile(r"Protocol:\s*(\S+)")
NODE_RE = re.compile(r"Committee size:\s*(\d+)\s+nodes")
FAULT_RE = re.compile(r"Faults:\s*(\d+)\s+nodes")
BLOCK_RE = re.compile(r"Avg committed blocks:\s*([\d,]+)")
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")


@dataclass(frozen=True)
class Point:
    nodes: int
    faults: int
    protocol: str
    batch_size: int
    throughput_tps: float
    latency_ms: float
    committed_blocks: float
    source_campaign: str
    source: Path
    binary_sha256: str = ""
    root_only_best_case: bool = False


def _required(pattern: re.Pattern[str], text: str, field: str, source: Path) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing {field} in {source}")
    return match.group(1)


def parse_summary(summary: Path, campaign: Path) -> Point | None:
    manifest_file = summary.parents[1] / "manifest.json"
    if not manifest_file.is_file():
        raise ValueError(f"Missing run manifest next to {summary}")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if manifest.get("status") != "complete":
        return None
    parameters = manifest["parameters"]
    raw_nodes = parameters["nodes"]
    nodes = max(raw_nodes) if isinstance(raw_nodes, list) else int(raw_nodes)
    text = summary.read_text(encoding="utf-8", errors="replace")
    point = Point(
        nodes=nodes,
        faults=int(parameters["faults"]),
        protocol=str(parameters["protocol"]).lower(),
        batch_size=int(parameters["batch_size"]),
        throughput_tps=int(_required(TPS_RE, text, "throughput", summary).replace(",", "")),
        latency_ms=float(_required(LATENCY_RE, text, "latency", summary).replace(",", "")),
        committed_blocks=int(
            _required(BLOCK_RE, text, "average committed blocks", summary).replace(",", "")
        ),
        source_campaign=campaign.name,
        source=summary.resolve(),
        binary_sha256=str(manifest.get("binary_sha256", "")),
        root_only_best_case=bool(
            parameters.get("octopus_root_only_best_case", False)
        ),
    )
    summary_identity = (
        int(_required(NODE_RE, text, "committee size", summary)),
        int(_required(FAULT_RE, text, "fault count", summary)),
        _required(PROTOCOL_RE, text, "protocol", summary).lower(),
    )
    if summary_identity != (point.nodes, point.faults, point.protocol):
        raise ValueError(
            f"Summary/manifest identity mismatch in {summary}: "
            f"summary={summary_identity}, manifest="
            f"{(point.nodes, point.faults, point.protocol)}"
        )
    return point


def load_points(
    campaign_dirs: list[Path], *, include_rootbest: bool = False
) -> dict[tuple[int, int, str, int], Point]:
    points: dict[tuple[int, int, str, int], Point] = {}
    for campaign in campaign_dirs:
        if not campaign.is_dir():
            raise FileNotFoundError(f"Campaign directory does not exist: {campaign}")
        summaries = sorted(campaign.glob("**/run-*/results/summary.txt"))
        if not summaries:
            raise ValueError(f"No run summaries found under {campaign}")
        for summary in summaries:
            point = parse_summary(summary, campaign)
            if point is None:
                continue
            if point.root_only_best_case != include_rootbest:
                continue
            if (
                point.nodes not in EXPECTED_NODES
                or point.protocol not in PROTOCOLS
                or point.batch_size not in EXPECTED_BATCHES
                or point.faults not in {0, (point.nodes - 1) // 3}
            ):
                continue
            points[(point.nodes, point.faults, point.protocol, point.batch_size)] = point
    return points


def load_points_csv(input_csv: Path) -> dict[tuple[int, int, str, int], Point]:
    """Load a previously validated matrix as a baseline for focused reruns."""
    if not input_csv.is_file():
        raise FileNotFoundError(f"Baseline CSV does not exist: {input_csv}")
    points: dict[tuple[int, int, str, int], Point] = {}
    with input_csv.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            point = Point(
                nodes=int(row["nodes"]),
                faults=int(row["faults"]),
                protocol=row["protocol"].lower(),
                batch_size=int(row["batch_size"]),
                throughput_tps=int(row["throughput_tps"]),
                latency_ms=float(row["latency_ms"]),
                committed_blocks=int(row["committed_blocks"]),
                source_campaign=row["source_campaign"],
                source=Path(row["source"]),
                binary_sha256=row.get("binary_sha256", ""),
                root_only_best_case=(
                    row.get("octopus_root_only_best_case", "").strip().lower()
                    in {"1", "true", "yes", "on"}
                ),
            )
            points[(point.nodes, point.faults, point.protocol, point.batch_size)] = point
    return points


def load_packaged_summary(
    input_csv: Path,
) -> tuple[
    dict[tuple[int, int, str, int], Point],
    dict[tuple[int, int, str, int], Point],
]:
    """Load baseline and root-only curves from a packaged summary.csv."""
    if not input_csv.is_file():
        raise FileNotFoundError(f"Packaged summary CSV does not exist: {input_csv}")
    points: dict[tuple[int, int, str, int], Point] = {}
    rootbest_points: dict[tuple[int, int, str, int], Point] = {}
    with input_csv.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            nodes = int(row["nodes"])
            batch = int(row["batch_size"])
            if nodes not in EXPECTED_NODES or batch not in EXPECTED_BATCHES:
                continue
            protocol = row["protocol"].lower()
            if protocol not in PROTOCOLS:
                continue
            root_only = row.get("octopus_mode") == "root-only-best-case"
            point = Point(
                nodes=nodes,
                faults=int(row["faults"]),
                protocol=protocol,
                batch_size=batch,
                throughput_tps=float(row["throughput_tps_mean"]),
                latency_ms=float(row["latency_ms_mean"]),
                committed_blocks=float(row["committed_blocks_mean"]),
                source_campaign=row.get("source_campaigns", ""),
                source=input_csv,
                binary_sha256=row.get("binary_sha256s", ""),
                root_only_best_case=root_only,
            )
            key = (point.nodes, point.faults, point.protocol, point.batch_size)
            target = rootbest_points if root_only else points
            if key in target:
                raise ValueError(f"Duplicate packaged summary point: {key}")
            target[key] = point

    validate_matrix(points)
    expected_rootbest = {
        (nodes, 0, "octopus", batch)
        for nodes in EXPECTED_NODES
        for batch in EXPECTED_BATCHES
    }
    if rootbest_points and set(rootbest_points) != expected_rootbest:
        raise ValueError(
            "Incomplete packaged root-only matrix: "
            f"missing={sorted(expected_rootbest - set(rootbest_points))}, "
            f"unexpected={sorted(set(rootbest_points) - expected_rootbest)}"
        )
    return points, rootbest_points


def load_octopus_f0_replicates(
    source_file: Path, benchmark_root: Path
) -> tuple[
    dict[tuple[int, int, str, int], Point],
    list[tuple[str, Point]],
    list[dict[str, float | int]],
]:
    """Load three explicit Octopus f=0 result groups and calculate per-point means."""
    raw = json.loads(source_file.read_text(encoding="utf-8"))
    replicates = raw.get("replicates", [])
    if len(replicates) != 3:
        raise ValueError(f"Expected exactly three replicates in {source_file}")

    expected = {
        (nodes, 0, "octopus", batch)
        for nodes in EXPECTED_NODES
        for batch in EXPECTED_BATCHES
    }
    grouped: dict[tuple[int, int, str, int], list[Point]] = {
        key: [] for key in expected
    }
    raw_rows: list[tuple[str, Point]] = []

    for replicate in replicates:
        replicate_id = str(replicate["id"])
        campaign_dirs = []
        for value in replicate["campaign_dirs"]:
            path = Path(value)
            campaign_dirs.append(path if path.is_absolute() else benchmark_root / path)
        selected = {
            key: point
            for key, point in load_points(campaign_dirs).items()
            if key in expected
        }
        missing = sorted(expected - set(selected))
        if missing:
            formatted = ", ".join(
                f"n={nodes}/b={batch}" for nodes, _, _, batch in missing
            )
            raise ValueError(f"Replicate {replicate_id} is incomplete: {formatted}")
        for key in sorted(expected):
            point = selected[key]
            grouped[key].append(point)
            raw_rows.append((replicate_id, point))

    averaged: dict[tuple[int, int, str, int], Point] = {}
    mean_rows: list[dict[str, float | int]] = []
    for key in sorted(expected):
        series = grouped[key]
        tps_values = [point.throughput_tps for point in series]
        latency_values = [point.latency_ms for point in series]
        block_values = [point.committed_blocks for point in series]
        tps_mean = mean(tps_values)
        latency_mean = mean(latency_values)
        block_mean = mean(block_values)
        averaged[key] = Point(
            nodes=key[0],
            faults=0,
            protocol="octopus",
            batch_size=key[3],
            throughput_tps=round(tps_mean),
            latency_ms=round(latency_mean, 3),
            committed_blocks=round(block_mean),
            source_campaign="mean-of-3-octopus-f0",
            source=source_file.resolve(),
            binary_sha256="mixed" if len({p.binary_sha256 for p in series}) > 1 else series[0].binary_sha256,
            root_only_best_case=False,
        )
        mean_rows.append(
            {
                "nodes": key[0],
                "batch_size": key[3],
                "throughput_tps_mean": round(tps_mean, 3),
                "throughput_tps_sample_sd": round(stdev(tps_values), 3),
                "latency_ms_mean": round(latency_mean, 3),
                "latency_ms_sample_sd": round(stdev(latency_values), 3),
                "committed_blocks_mean": round(block_mean, 3),
            }
        )
    return averaged, raw_rows, mean_rows


def load_octopus_rootbest_replicates(
    source_file: Path, benchmark_root: Path
) -> tuple[
    dict[tuple[int, int, str, int], Point],
    list[tuple[str, Point]],
    list[dict[str, float | int]],
]:
    """Load three explicit root-only result groups and calculate point means."""
    raw = json.loads(source_file.read_text(encoding="utf-8"))
    replicates = raw.get("replicates", [])
    if len(replicates) != 3:
        raise ValueError(f"Expected exactly three replicates in {source_file}")

    expected = {
        (nodes, 0, "octopus", batch)
        for nodes in EXPECTED_NODES
        for batch in EXPECTED_BATCHES
    }
    grouped: dict[tuple[int, int, str, int], list[Point]] = {
        key: [] for key in expected
    }
    raw_rows: list[tuple[str, Point]] = []

    for replicate in replicates:
        replicate_id = str(replicate["id"])
        selected: dict[tuple[int, int, str, int], Point] = {}
        for selector in replicate.get("sources", []):
            campaign = Path(selector["campaign_dir"])
            if not campaign.is_absolute():
                campaign = benchmark_root / campaign
            if not campaign.is_dir():
                raise FileNotFoundError(
                    f"Campaign directory does not exist: {campaign}"
                )
            run_index = int(selector["run_index"])
            selected_nodes = {int(value) for value in selector.get("nodes", EXPECTED_NODES)}
            selected_batches = {
                int(value) for value in selector.get("batches", EXPECTED_BATCHES)
            }
            for summary in sorted(campaign.glob("**/run-*/results/summary.txt")):
                manifest_file = summary.parents[1] / "manifest.json"
                manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
                if int(manifest["run_index"]) + 1 != run_index:
                    continue
                point = parse_summary(summary, campaign)
                if point is None:
                    continue
                key = (point.nodes, point.faults, point.protocol, point.batch_size)
                if point.nodes not in selected_nodes or point.batch_size not in selected_batches:
                    continue
                if key not in expected:
                    raise ValueError(
                        f"Unexpected root-only point in {summary}: {key}"
                    )
                if not point.root_only_best_case:
                    raise ValueError(
                        f"Root-only source does not enable the explicit switch: {summary}"
                    )
                if key in selected:
                    raise ValueError(
                        f"Replicate {replicate_id} selects {key} more than once"
                    )
                selected[key] = point

        missing = sorted(expected - set(selected))
        if missing:
            formatted = ", ".join(
                f"n={nodes}/b={batch}" for nodes, _, _, batch in missing
            )
            raise ValueError(f"Replicate {replicate_id} is incomplete: {formatted}")
        for key in sorted(expected):
            point = selected[key]
            grouped[key].append(point)
            raw_rows.append((replicate_id, point))

    averaged: dict[tuple[int, int, str, int], Point] = {}
    mean_rows: list[dict[str, float | int]] = []
    for key in sorted(expected):
        series = grouped[key]
        tps_values = [point.throughput_tps for point in series]
        latency_values = [point.latency_ms for point in series]
        block_values = [point.committed_blocks for point in series]
        tps_mean = mean(tps_values)
        latency_mean = mean(latency_values)
        block_mean = mean(block_values)
        averaged[key] = Point(
            nodes=key[0],
            faults=0,
            protocol="octopus",
            batch_size=key[3],
            throughput_tps=round(tps_mean),
            latency_ms=round(latency_mean, 3),
            committed_blocks=round(block_mean),
            source_campaign="mean-of-3-octopus-rootbest",
            source=source_file.resolve(),
            binary_sha256=(
                "mixed"
                if len({point.binary_sha256 for point in series}) > 1
                else series[0].binary_sha256
            ),
            root_only_best_case=True,
        )
        mean_rows.append(
            {
                "nodes": key[0],
                "batch_size": key[3],
                "throughput_tps_mean": round(tps_mean, 3),
                "throughput_tps_sample_sd": round(stdev(tps_values), 3),
                "latency_ms_mean": round(latency_mean, 3),
                "latency_ms_sample_sd": round(stdev(latency_values), 3),
                "committed_blocks_mean": round(block_mean, 3),
            }
        )
    return averaged, raw_rows, mean_rows


def write_replicate_csvs(
    raw_rows: list[tuple[str, Point]],
    mean_rows: list[dict[str, float | int]],
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_file = output_dir / "octopus-f0-three-runs-data.csv"
    with raw_file.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "replicate",
                "nodes",
                "batch_size",
                "throughput_tps",
                "latency_ms",
                "committed_blocks",
                "binary_sha256",
                "source_campaign",
                "source",
            ]
        )
        for replicate_id, point in raw_rows:
            writer.writerow(
                [
                    replicate_id,
                    point.nodes,
                    point.batch_size,
                    point.throughput_tps,
                    point.latency_ms,
                    point.committed_blocks,
                    point.binary_sha256,
                    point.source_campaign,
                    str(point.source),
                ]
            )

    mean_file = output_dir / "octopus-f0-three-run-means.csv"
    with mean_file.open("w", newline="", encoding="utf-8") as handle:
        fieldnames = list(mean_rows[0])
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(mean_rows)


def write_rootbest_replicate_csvs(
    raw_rows: list[tuple[str, Point]],
    mean_rows: list[dict[str, float | int]],
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_file = output_dir / "octopus-rootbest-three-runs-data.csv"
    with raw_file.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "replicate",
                "nodes",
                "batch_size",
                "throughput_tps",
                "latency_ms",
                "committed_blocks",
                "binary_sha256",
                "source_campaign",
                "source",
            ]
        )
        for replicate_id, point in raw_rows:
            writer.writerow(
                [
                    replicate_id,
                    point.nodes,
                    point.batch_size,
                    point.throughput_tps,
                    point.latency_ms,
                    point.committed_blocks,
                    point.binary_sha256,
                    point.source_campaign,
                    str(point.source),
                ]
            )

    mean_file = output_dir / "octopus-rootbest-three-run-means.csv"
    with mean_file.open("w", newline="", encoding="utf-8") as handle:
        fieldnames = list(mean_rows[0])
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(mean_rows)


def validate_matrix(points: dict[tuple[int, int, str, int], Point]) -> None:
    expected = {
        (nodes, faults, protocol, batch)
        for nodes in EXPECTED_NODES
        for faults in (0, (nodes - 1) // 3)
        for protocol in PROTOCOLS
        for batch in EXPECTED_BATCHES
    }
    actual = set(points)
    missing = sorted(expected - actual)
    if missing:
        formatted = ", ".join(
            f"n={nodes}/f={faults}/{protocol}/b={batch}"
            for nodes, faults, protocol, batch in missing
        )
        raise ValueError(f"Incomplete six-curve matrix: {formatted}")


def load_rootbest_points(
    campaign_dirs: list[Path],
) -> dict[tuple[int, int, str, int], Point]:
    points = load_points(campaign_dirs, include_rootbest=True)
    expected = {
        (nodes, 0, "octopus", batch)
        for nodes in EXPECTED_NODES
        for batch in EXPECTED_BATCHES
    }
    actual = set(points)
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if missing or unexpected:
        raise ValueError(
            "Incomplete root-only best-case matrix: "
            f"missing={missing}, unexpected={unexpected}"
        )
    disabled = [key for key, point in points.items() if not point.root_only_best_case]
    if disabled:
        raise ValueError(
            "Root-only campaign contains runs without the explicit switch: "
            + ", ".join(str(key) for key in sorted(disabled))
        )
    return points


def write_points_csv(
    points: dict[tuple[int, int, str, int], Point],
    rootbest_points: dict[tuple[int, int, str, int], Point],
    output: Path,
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "nodes",
                "faults",
                "fault_mode",
                "protocol",
                "batch_size",
                "throughput_tps",
                "latency_ms",
                "committed_blocks",
                "source_campaign",
                "source",
                "binary_sha256",
                "octopus_root_only_best_case",
                "curve",
            ]
        )
        for series_name, series_points in (
            ("baseline", points),
            ("octopus-root-only-best-case", rootbest_points),
        ):
            for key in sorted(series_points):
                point = series_points[key]
                writer.writerow(
                    [
                        point.nodes,
                        point.faults,
                        "f=0" if point.faults == 0 else "f=max",
                        point.protocol,
                        point.batch_size,
                        point.throughput_tps,
                        point.latency_ms,
                        point.committed_blocks,
                        point.source_campaign,
                        str(point.source),
                        point.binary_sha256,
                        point.root_only_best_case,
                        series_name,
                    ]
                )


def plot_node(
    points: dict[tuple[int, int, str, int], Point],
    rootbest_points: dict[tuple[int, int, str, int], Point],
    nodes: int,
    output_dir: Path,
    *,
    include_rootbest: bool = False,
) -> None:
    max_faults = (nodes - 1) // 3
    fig, axis = plt.subplots(figsize=(8.2, 5.8))

    for protocol_index, protocol in enumerate(PROTOCOLS):
        for fault_index, faults in enumerate((0, max_faults)):
            series = [
                points[(nodes, faults, protocol, batch)] for batch in EXPECTED_BATCHES
            ]
            x_values = [point.throughput_tps / 1000 for point in series]
            y_values = [point.latency_ms / 1000 for point in series]
            style = PROTOCOL_STYLES[protocol]
            is_fault_free = faults == 0
            is_three_run_mean = (
                protocol == "octopus"
                and is_fault_free
                and all(point.source_campaign == "mean-of-3-octopus-f0" for point in series)
            )
            axis.plot(
                x_values,
                y_values,
                label=(
                    f"{PROTOCOL_LABELS[protocol]} (f=0, mean of 3)"
                    if is_three_run_mean
                    else f"{PROTOCOL_LABELS[protocol]} (f=0)"
                    if is_fault_free
                    else f"{PROTOCOL_LABELS[protocol]} (f=max={max_faults})"
                ),
                color=style["color"],
                linestyle="-" if is_fault_free else "--",
                marker=style["marker"],
                markerfacecolor=style["color"] if is_fault_free else "white",
                markeredgecolor=style["color"],
                linewidth=1.9,
                markersize=5.7,
            )
            y_offset = 6 if fault_index == 0 else -12
            x_offset = 5 + 2 * protocol_index
            endpoints = (
                (series[0], x_values[0], y_values[0]),
                (series[-1], x_values[-1], y_values[-1]),
            )
            for point, x_value, y_value in endpoints:
                axis.annotate(
                    f"b{point.batch_size}",
                    (x_value, y_value),
                    xytext=(x_offset, y_offset),
                    textcoords="offset points",
                    fontsize=7.2,
                    color=style["color"],
                )

    rootbest_series: list[Point] = []
    if include_rootbest:
        rootbest_series = [
            rootbest_points[(nodes, 0, "octopus", batch)]
            for batch in EXPECTED_BATCHES
        ]
        rootbest_x = [point.throughput_tps / 1000 for point in rootbest_series]
        rootbest_y = [point.latency_ms / 1000 for point in rootbest_series]
        rootbest_color = "#CC79A7"
        axis.plot(
            rootbest_x,
            rootbest_y,
            label=(
                "Octopus (root-only best case, mean of 3)"
                if all(
                    point.source_campaign == "mean-of-3-octopus-rootbest"
                    for point in rootbest_series
                )
                else "Octopus (root-only best case)"
            ),
            color=rootbest_color,
            linestyle=":",
            marker="D",
            markerfacecolor=rootbest_color,
            markeredgecolor=rootbest_color,
            linewidth=2.1,
            markersize=5.7,
        )
        for point, x_value, y_value in (
            (rootbest_series[0], rootbest_x[0], rootbest_y[0]),
            (rootbest_series[-1], rootbest_x[-1], rootbest_y[-1]),
        ):
            axis.annotate(
                f"b{point.batch_size}",
                (x_value, y_value),
                xytext=(-28, 11),
                textcoords="offset points",
                fontsize=7.2,
                color=rootbest_color,
            )

    axis.set_title(f"WAN8 Latency-Throughput Trade-off (n={nodes})")
    axis.set_xlabel("Throughput (kTPS)")
    axis.set_ylabel("Latency (s, log scale)")
    axis.set_yscale("log", base=2)
    axis.set_ylim(0.75, 128)
    axis.set_yticks((1, 2, 4, 8, 16, 32, 64, 128))
    axis.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    axis.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    axis.grid(True, color="#B0B0B0", linestyle=":", linewidth=0.7, alpha=0.55)
    axis.margins(x=0.07, y=0.11)
    handles, labels = axis.get_legend_handles_labels()
    legend_order = [6, 0, 2, 4, 1, 3, 5] if include_rootbest else [0, 2, 4, 1, 3, 5]
    axis.legend(
        [handles[index] for index in legend_order],
        [labels[index] for index in legend_order],
        frameon=False,
        ncol=2,
        fontsize=8.3,
        loc="best",
    )
    mean_note = (
        "Octopus f=0: arithmetic mean of 3 runs. "
        if all(
            points[(nodes, 0, "octopus", batch)].source_campaign
            == "mean-of-3-octopus-f0"
            for batch in EXPECTED_BATCHES
        )
        else ""
    )
    rootbest_note = ""
    if include_rootbest:
        rootbest_note = (
            "Root-only best case: arithmetic mean of 3 runs; forced root=true, "
            "row ABA disabled. "
            if all(
                point.source_campaign == "mean-of-3-octopus-rootbest"
                for point in rootbest_series
            )
            else "Root-only best case: one run, forced root=true, row ABA disabled. "
        )
    fig.text(
        0.5,
        0.012,
        mean_note
        + rootbest_note
        + f"Endpoints: b{EXPECTED_BATCHES[0]}/b{EXPECTED_BATCHES[-1]}; "
        + "intermediate markers: "
        + ",".join(f"b{batch}" for batch in EXPECTED_BATCHES[1:-1])
        + ". "
        + "WAN8; 100 Mbps/ECS; latency axis uses log2 scale.",
        ha="center",
        fontsize=7.5,
    )
    fig.tight_layout(rect=(0, 0.035, 1, 1))

    output_dir.mkdir(parents=True, exist_ok=True)
    curve_count = "seven" if include_rootbest else "six"
    stem = output_dir / f"latency-tps-{curve_count}-curves-n{nodes}"
    fig.savefig(stem.with_suffix(".png"), dpi=300, bbox_inches="tight")
    fig.savefig(stem.with_suffix(".pdf"), bbox_inches="tight")
    plt.close(fig)


def parse_args() -> argparse.Namespace:
    benchmark_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--nodes",
        default="8,16,32",
        help="Comma-separated committee sizes to validate and plot (default: 8,16,32).",
    )
    parser.add_argument(
        "--batches",
        default=",".join(str(value) for value in EXPECTED_BATCHES),
        help=(
            "Comma-separated batch sizes to validate and plot "
            "(default: 200,600,1000,1400,1800,2200)."
        ),
    )
    parser.add_argument(
        "--campaign-dir",
        action="append",
        default=[],
        type=Path,
        help="Campaign directory; repeat in precedence order (later runs override earlier ones).",
    )
    parser.add_argument(
        "--baseline-csv",
        type=Path,
        help="Existing matrix to preserve before applying focused campaign reruns.",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        help=(
            "Packaged summary.csv containing *_mean fields and an explicit "
            "octopus_mode column; mutually exclusive with raw-run inputs."
        ),
    )
    parser.add_argument(
        "--octopus-f0-replicates",
        type=Path,
        help="JSON source list for replacing Octopus f=0 with the mean of three runs.",
    )
    parser.add_argument(
        "--octopus-rootbest-campaign-dir",
        action="append",
        default=[],
        type=Path,
        help="Root-only best-case campaign directory; repeat for n=8 and n=16.",
    )
    parser.add_argument(
        "--octopus-rootbest-replicates",
        type=Path,
        help="JSON source selectors for replacing root-only best case with the mean of three runs.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=benchmark_root / "plots" / "aliyun-latency-tps-six-curves",
    )
    parser.add_argument(
        "--include-rootbest",
        action="store_true",
        help="Restore the historical seventh root-only best-case curve.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    global EXPECTED_NODES, EXPECTED_BATCHES
    try:
        selected_nodes = tuple(
            int(value.strip()) for value in args.nodes.split(",") if value.strip()
        )
    except ValueError as error:
        raise ValueError("--nodes must be a comma-separated list of integers") from error
    if not selected_nodes or any(nodes <= 0 for nodes in selected_nodes):
        raise ValueError("--nodes must contain positive committee sizes")
    if len(set(selected_nodes)) != len(selected_nodes):
        raise ValueError("--nodes must not contain duplicates")
    EXPECTED_NODES = selected_nodes
    try:
        selected_batches = tuple(
            int(value.strip())
            for value in args.batches.split(",")
            if value.strip()
        )
    except ValueError as error:
        raise ValueError("--batches must be a comma-separated list of integers") from error
    if not selected_batches or any(batch <= 0 for batch in selected_batches):
        raise ValueError("--batches must contain positive batch sizes")
    if len(set(selected_batches)) != len(selected_batches):
        raise ValueError("--batches must not contain duplicates")
    if tuple(sorted(selected_batches)) != selected_batches:
        raise ValueError("--batches must be in increasing order")
    EXPECTED_BATCHES = selected_batches
    raw_inputs = bool(
        args.baseline_csv
        or args.campaign_dir
        or args.octopus_f0_replicates
        or args.octopus_rootbest_campaign_dir
        or args.octopus_rootbest_replicates
    )
    if args.summary_csv and raw_inputs:
        raise ValueError("--summary-csv cannot be combined with raw-run inputs")
    if not args.summary_csv and not args.baseline_csv and not args.campaign_dir:
        raise ValueError("Provide --baseline-csv, --campaign-dir, or both")
    if (
        not args.summary_csv
        and args.include_rootbest
        and not args.octopus_rootbest_campaign_dir
        and not args.octopus_rootbest_replicates
    ):
        raise ValueError(
            "Provide --octopus-rootbest-campaign-dir or --octopus-rootbest-replicates"
        )
    if args.summary_csv:
        points, rootbest_points = load_packaged_summary(args.summary_csv)
    else:
        points = load_points_csv(args.baseline_csv) if args.baseline_csv else {}
        points.update(load_points(args.campaign_dir))
        if args.octopus_f0_replicates:
            benchmark_root = Path(__file__).resolve().parents[1]
            averaged, raw_rows, mean_rows = load_octopus_f0_replicates(
                args.octopus_f0_replicates, benchmark_root
            )
            points.update(averaged)
            write_replicate_csvs(raw_rows, mean_rows, args.output_dir)
        validate_matrix(points)
        if not args.include_rootbest:
            rootbest_points = {}
        elif args.octopus_rootbest_replicates:
            benchmark_root = Path(__file__).resolve().parents[1]
            rootbest_points, rootbest_raw_rows, rootbest_mean_rows = (
                load_octopus_rootbest_replicates(
                    args.octopus_rootbest_replicates, benchmark_root
                )
            )
            write_rootbest_replicate_csvs(
                rootbest_raw_rows, rootbest_mean_rows, args.output_dir
            )
        else:
            rootbest_points = load_rootbest_points(
                args.octopus_rootbest_campaign_dir
            )
    curve_count = "seven" if args.include_rootbest else "six"
    plotted_rootbest = rootbest_points if args.include_rootbest else {}
    write_points_csv(
        points,
        plotted_rootbest,
        args.output_dir / f"latency-tps-{curve_count}-curves-data.csv",
    )
    for nodes in EXPECTED_NODES:
        plot_node(
            points,
            rootbest_points,
            nodes,
            args.output_dir,
            include_rootbest=args.include_rootbest,
        )
        print(f"Saved {args.output_dir / f'latency-tps-{curve_count}-curves-n{nodes}.png'}")
        print(f"Saved {args.output_dir / f'latency-tps-{curve_count}-curves-n{nodes}.pdf'}")


if __name__ == "__main__":
    main()
