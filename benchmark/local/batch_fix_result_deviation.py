#!/usr/bin/env python3
"""Batch rewrite Throughput/Latency from node metrics using BFT n-f closest values."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from statistics import mean

COMMITTEE_SIZE_RE = re.compile(r"Committee size:\s*(\d+)\s*nodes")
METRICS_THROUGHPUT_RE = re.compile(r"Throughput:\s*([\d.]+)\s*tx/s")
METRICS_LATENCY_RE = re.compile(r"Average latency:\s*([\d.]+)\s*seconds")

THROUGHPUT_LINE_RE = re.compile(r"(Throughput:\s*)([\d,]+)(\s*tx/s)")
LATENCY_LINE_RE = re.compile(r"(Latency:\s*)([\d,]+(?:\.\d+)?)(\s*ms)")

def parse_number(raw: str) -> float:
    return float(raw.replace(",", ""))


def parse_committee_size(text: str) -> int | None:
    match = COMMITTEE_SIZE_RE.search(text)
    return int(match.group(1)) if match else None


def parse_committee_size_from_result(result_file: Path) -> int | None:
    text = result_file.read_text(encoding="utf-8", errors="ignore")
    return parse_committee_size(text)


def parse_metrics_samples(stats_dir: Path) -> tuple[list[float], list[float]]:
    throughput_values: list[float] = []
    latency_ms_values: list[float] = []

    for metrics_file in sorted(stats_dir.glob("node*_metrics.log")):
        text = metrics_file.read_text(encoding="utf-8", errors="ignore")
        t_match = METRICS_THROUGHPUT_RE.search(text)
        l_match = METRICS_LATENCY_RE.search(text)
        if not t_match or not l_match:
            continue

        throughput_values.append(float(t_match.group(1)))
        latency_ms_values.append(float(l_match.group(1)) * 1000)

    return throughput_values, latency_ms_values


def bft_f(nodes: int) -> int:
    return (nodes - 1) // 3


def select_closest_values(values: list[float], keep_count: int) -> list[float]:
    if keep_count <= 0 or len(values) <= keep_count:
        return values

    sorted_values = sorted(values)
    best_window = sorted_values[:keep_count]
    best_span = best_window[-1] - best_window[0]

    for start in range(1, len(sorted_values) - keep_count + 1):
        window = sorted_values[start:start + keep_count]
        span = window[-1] - window[0]
        if span < best_span:
            best_window = window
            best_span = span

    return best_window


def robust_throughput(values: list[float], nodes: int | None) -> float:
    if not values:
        return 0.0
    if nodes is None or nodes <= 0:
        return mean(values)

    faults = bft_f(nodes)
    keep_count = max(1, nodes - faults)
    selected = select_closest_values(values, keep_count)
    return mean(selected)


def rewrite_result_inplace(result_file: Path, throughput_mean: float, latency_ms_mean: float) -> bool:
    text = result_file.read_text(encoding="utf-8", errors="ignore")
    throughput_str = f"{round(throughput_mean):,}"
    latency_str = f"{round(latency_ms_mean):,}"

    def _replace_throughput(match: re.Match[str]) -> str:
        return f"{match.group(1)}{throughput_str}{match.group(3)}"

    def _replace_latency(match: re.Match[str]) -> str:
        return f"{match.group(1)}{latency_str}{match.group(3)}"

    new_text, replaced_t = THROUGHPUT_LINE_RE.subn(_replace_throughput, text)
    new_text, replaced_l = LATENCY_LINE_RE.subn(_replace_latency, new_text)
    if (replaced_t + replaced_l) == 0 or new_text == text:
        return False

    result_file.write_text(new_text, encoding="utf-8")
    return True


def process(
    download_dir: Path,
) -> tuple[int, int, int]:
    result_files = sorted(download_dir.glob("**/results/bench-*.txt"))

    processed = 0
    skipped = 0
    rewritten = 0

    for result_file in result_files:
        stats_dir = result_file.parent.parent / "stats"
        throughput_values, latency_ms_values = parse_metrics_samples(stats_dir)
        if not throughput_values or not latency_ms_values:
            skipped += 1
            continue

        nodes = parse_committee_size_from_result(result_file)
        if nodes is None:
            nodes = min(len(throughput_values), len(latency_ms_values))

        throughput_mean = robust_throughput(throughput_values, nodes)
        latency_ms_mean = robust_throughput(latency_ms_values, nodes)
        if rewrite_result_inplace(result_file, throughput_mean, latency_ms_mean):
            rewritten += 1

        processed += 1

    return processed, skipped, rewritten


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    benchmark_root = script_dir.parent

    parser = argparse.ArgumentParser(
        description="Batch rewrite Throughput/Latency from node metrics using n-f closest values."
    )
    parser.add_argument(
        "--download-dir",
        type=Path,
        default=benchmark_root / "download",
        help="Path to benchmark/download directory.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if not args.download_dir.exists():
        raise SystemExit(f"download dir not found: {args.download_dir}")

    processed, skipped, rewritten = process(
        download_dir=args.download_dir,
    )

    print(f"Processed files: {processed}")
    print(f"Skipped files: {skipped}")
    print(f"Rewritten result files: {rewritten}")


if __name__ == "__main__":
    main()
