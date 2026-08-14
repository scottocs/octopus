#!/usr/bin/env python3
"""Plot throughput vs batch size for dumbong, octopus, sdumbo, and aleabft."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt


PROTOCOLS = {
    "dumbong": "Dumbo-NG",
    "octopus": "Octopus",
    "octopus-2": "Octopus-2",
    "sdumbo": "sDumbo",
    "aleabft": "Alea-BFT",
}

BATCH_PATTERN = re.compile(r"bt(\d+)")
OCTOPUS_VARIANT_PATTERN = re.compile(r"aba(\d+)-ps(\d+)")
NODE_COUNT_PATTERN = re.compile(r"(?:^|-)n(\d+)(?:-|$)")
FAULT_COUNT_PATTERN = re.compile(r"(?:^|-)f(\d+)(?:-|$)")
THROUGHPUT_PATTERN = re.compile(r"Throughput:\s*([\d,]+)\s*tx/s")
LATENCY_PATTERN = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s*ms")


def extract_batch_size(config_dir_name: str) -> int | None:
    match = BATCH_PATTERN.search(config_dir_name)
    return int(match.group(1)) if match else None


def extract_throughput(result_text: str) -> int | None:
    matches = THROUGHPUT_PATTERN.findall(result_text)
    if not matches:
        return None
    return int(matches[-1].replace(",", ""))


def extract_latency(result_text: str) -> float | None:
    matches = LATENCY_PATTERN.findall(result_text)
    if not matches:
        return None
    return float(matches[-1].replace(",", ""))


def extract_octopus_variant(config_dir_name: str) -> tuple[int, int] | None:
    match = OCTOPUS_VARIANT_PATTERN.search(config_dir_name)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def extract_node_count(config_dir_name: str) -> int | None:
    match = NODE_COUNT_PATTERN.search(config_dir_name)
    if not match:
        return None
    return int(match.group(1))


def extract_fault_count(config_dir_name: str) -> int | None:
    match = FAULT_COUNT_PATTERN.search(config_dir_name)
    if not match:
        return None
    return int(match.group(1))


def load_protocol_points(
    download_dir: Path,
    protocol: str,
    include_substring: str = "",
    batch_size_filter: set[int] | None = None,
    fault_filter: set[int] | None = None,
) -> dict[str, list[tuple[int, int, float]]]:
    protocol_dir = download_dir / protocol
    if not protocol_dir.exists():
        return {}

    grouped_points: dict[str, dict[int, tuple[int, float]]] = {}
    for config_dir in protocol_dir.iterdir():
        if not config_dir.is_dir():
            continue
        if include_substring and include_substring not in config_dir.name:
            continue

        batch_size = extract_batch_size(config_dir.name)
        if batch_size is None:
            continue
        if batch_size_filter is not None and batch_size not in batch_size_filter:
            continue

        results_dir = config_dir / "results"
        if not results_dir.exists():
            continue

        result_files = sorted(results_dir.glob("bench-*.txt"))
        if not result_files:
            continue

        result_text = result_files[0].read_text(encoding="utf-8", errors="ignore")
        throughput = extract_throughput(result_text)
        if throughput is None:
            continue
        if throughput <= 0:
            continue

        latency = extract_latency(result_text)
        if latency is None:
            continue
        if latency <= 0:
            continue

        node_count = extract_node_count(config_dir.name)
        if node_count is None:
            continue
        fault_count = extract_fault_count(config_dir.name)
        if fault_count is None:
            continue
        if fault_filter is not None and fault_count not in fault_filter:
            continue

        if protocol in ("octopus", "octopus-2"):
            variant = extract_octopus_variant(config_dir.name)
            if variant is None:
                continue
            aba, ps = variant
            series_label = f"{PROTOCOLS[protocol]} (n={node_count}, f={fault_count}, aba={aba}, ps={ps})"
        else:
            series_label = f"{PROTOCOLS[protocol]} (n={node_count}, f={fault_count})"

        if series_label not in grouped_points:
            grouped_points[series_label] = {}
        grouped_points[series_label][batch_size] = (throughput, latency)

    return {
        label: sorted(
            ((batch_size, throughput, latency) for batch_size, (throughput, latency) in points.items()),
            key=lambda x: x[0],
        )
        for label, points in grouped_points.items()
    }


def plot_throughput(data: dict[str, list[tuple[int, int, float]]], output_file: Path) -> None:
    plt.figure(figsize=(9, 5.5))

    for label, points in sorted(data.items()):
        if not points:
            continue

        x = [p[0] for p in points]
        y = [p[1] for p in points]
        plt.plot(x, y, marker="o", linewidth=2, markersize=5, label=label)

    plt.xlabel("Batch size")
    plt.ylabel("Throughput (tx/s)")
    plt.title("Throughput vs Batch Size")
    plt.grid(True, linestyle="--", alpha=0.35)
    plt.legend()
    plt.tight_layout()

    output_file.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_file, dpi=300, bbox_inches="tight")
    plt.close()


def plot_throughput_latency(
    data: dict[str, list[tuple[int, int, float]]], output_file: Path, max_batch_size: int = 12000
) -> None:
    plt.figure(figsize=(9, 5.5))

    for label, points in sorted(data.items()):
        filtered_points = [p for p in points if p[0] <= max_batch_size]
        if not filtered_points:
            continue

        x = [p[1] for p in filtered_points]
        y = [p[2] for p in filtered_points]
        plt.plot(x, y, marker="o", linewidth=2, markersize=5, label=label)

    plt.xlabel("Throughput (tx/s)")
    plt.ylabel("Latency (ms)")
    plt.title(f"Latency vs Throughput (Batch size <= {max_batch_size})")
    plt.grid(True, linestyle="--", alpha=0.35)
    plt.legend()
    plt.tight_layout()

    output_file.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_file, dpi=300, bbox_inches="tight")
    plt.close()


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    benchmark_root = script_dir.parent

    parser = argparse.ArgumentParser(
        description="Extract throughput from benchmark/download and plot 3 protocols in one chart."
    )
    parser.add_argument(
        "--download-dir",
        type=Path,
        default=benchmark_root / "download",
        help="Path to benchmark download directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=benchmark_root / "plots" / "throughput_by_batch.png",
        help="Output image path.",
    )
    parser.add_argument(
        "--include-substring",
        default="",
        help="Only include config directories whose names contain this substring.",
    )
    parser.add_argument(
        "--batch-sizes",
        default="",
        help="Comma-separated batch sizes to include.",
    )
    parser.add_argument(
        "--faults",
        default="",
        help="Comma-separated fault counts to include.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    batch_size_filter = None
    if args.batch_sizes:
        batch_size_filter = {
            int(x.strip())
            for x in args.batch_sizes.split(",")
            if x.strip()
        }
    fault_filter = None
    if args.faults:
        fault_filter = {
            int(x.strip())
            for x in args.faults.split(",")
            if x.strip()
        }

    data: dict[str, list[tuple[int, int, float]]] = {}
    for protocol in PROTOCOLS:
        series = load_protocol_points(
            args.download_dir,
            protocol,
            args.include_substring,
            batch_size_filter,
            fault_filter,
        )
        data.update(series)

    for label, points in sorted(data.items()):
        if not points:
            print(f"[WARN] No valid points found for series: {label}")
            continue
        print(f"{label}: {[(batch, throughput) for batch, throughput, _ in points]}")

    plot_throughput(data, args.output)
    print(f"Saved plot: {args.output}")

    max_latency_batch_size = max(batch_size_filter) if batch_size_filter else 12000
    latency_output = args.output.with_name(
        f"{args.output.stem}_latency_vs_throughput_le{max_latency_batch_size}{args.output.suffix}"
    )
    plot_throughput_latency(data, latency_output, max_batch_size=max_latency_batch_size)
    print(f"Saved plot: {latency_output}")


if __name__ == "__main__":
    main()
