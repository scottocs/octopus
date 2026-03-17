#!/usr/bin/env python3
"""Plot throughput vs batch size for dumbong, octopus, and sdumbo."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt


PROTOCOLS = {
    "dumbong": "Dumbo-NG",
    "octopus": "Octopus",
    "sdumbo": "sDumbo",
}

BATCH_PATTERN = re.compile(r"bt(\d+)")
THROUGHPUT_PATTERN = re.compile(r"Throughput:\s*([\d,]+)\s*tx/s")


def extract_batch_size(config_dir_name: str) -> int | None:
    match = BATCH_PATTERN.search(config_dir_name)
    return int(match.group(1)) if match else None


def extract_throughput(result_text: str) -> int | None:
    match = THROUGHPUT_PATTERN.search(result_text)
    if not match:
        return None
    return int(match.group(1).replace(",", ""))


def load_protocol_points(download_dir: Path, protocol: str) -> list[tuple[int, int]]:
    protocol_dir = download_dir / protocol
    if not protocol_dir.exists():
        return []

    points: dict[int, int] = {}
    for config_dir in protocol_dir.iterdir():
        if not config_dir.is_dir():
            continue

        batch_size = extract_batch_size(config_dir.name)
        if batch_size is None:
            continue

        results_dir = config_dir / "results"
        if not results_dir.exists():
            continue

        result_files = sorted(results_dir.glob("bench-*.txt"))
        if not result_files:
            continue

        throughput = extract_throughput(result_files[0].read_text(encoding="utf-8", errors="ignore"))
        if throughput is None:
            continue

        points[batch_size] = throughput

    return sorted(points.items(), key=lambda x: x[0])


def plot_throughput(data: dict[str, list[tuple[int, int]]], output_file: Path) -> None:
    plt.figure(figsize=(9, 5.5))

    for protocol, label in PROTOCOLS.items():
        points = data.get(protocol, [])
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
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    data: dict[str, list[tuple[int, int]]] = {}
    for protocol in PROTOCOLS:
        points = load_protocol_points(args.download_dir, protocol)
        data[protocol] = points

    for protocol, points in data.items():
        if not points:
            print(f"[WARN] No valid points found for protocol: {protocol}")
            continue
        print(f"{protocol}: {points}")

    plot_throughput(data, args.output)
    print(f"Saved plot: {args.output}")


if __name__ == "__main__":
    main()
