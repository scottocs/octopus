#!/usr/bin/env python3
"""Build WAN8 latency-throughput trade-off figures from campaign summaries.

Campaign directories are processed in command-line order. If more than one
campaign contains the same (committee, protocol, batch size) point, the point
from the later campaign replaces the earlier one. This lets a focused rerun
override a suspicious point without modifying or deleting the original run.
"""

from __future__ import annotations

import argparse
import csv
import re
from dataclasses import dataclass
from pathlib import Path

import matplotlib.pyplot as plt


PROTOCOL_LABELS = {"octopus": "Octopus", "dumbong": "Dumbo-NG"}
PROTOCOL_STYLES = {
    "octopus": {"color": "#0072B2", "marker": "o"},
    "dumbong": {"color": "#D55E00", "marker": "s"},
}
EXPECTED_NODES = (8, 16, 32)
EXPECTED_BATCHES = (200, 400, 600, 800, 1000, 1200)

PROTOCOL_RE = re.compile(r"Protocol:\s*(\S+)")
NODE_RE = re.compile(r"Committee size:\s*(\d+)\s+nodes")
FAULT_RE = re.compile(r"Faults:\s*(\d+)\s+nodes")
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")
BATCH_RE = re.compile(r"(?:^|-)bt(\d+)(?:-|$)")


@dataclass(frozen=True)
class Point:
    nodes: int
    faults: int
    protocol: str
    batch_size: int
    throughput_tps: int
    latency_ms: float
    source: Path


def _required(pattern: re.Pattern[str], text: str, field: str, source: Path) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing {field} in {source}")
    return match.group(1)


def parse_summary(summary: Path) -> Point:
    text = summary.read_text(encoding="utf-8", errors="replace")
    config_name = summary.parents[2].name
    batch_match = BATCH_RE.search(config_name)
    if not batch_match:
        raise ValueError(f"Missing batch size in config directory {config_name}")

    return Point(
        nodes=int(_required(NODE_RE, text, "committee size", summary)),
        faults=int(_required(FAULT_RE, text, "fault count", summary)),
        protocol=_required(PROTOCOL_RE, text, "protocol", summary).lower(),
        batch_size=int(batch_match.group(1)),
        throughput_tps=int(_required(TPS_RE, text, "throughput", summary).replace(",", "")),
        latency_ms=float(_required(LATENCY_RE, text, "latency", summary).replace(",", "")),
        source=summary.resolve(),
    )


def load_points(campaign_dirs: list[Path]) -> dict[tuple[int, str, int], Point]:
    points: dict[tuple[int, str, int], Point] = {}
    for campaign_dir in campaign_dirs:
        if not campaign_dir.exists():
            raise FileNotFoundError(f"Campaign directory does not exist: {campaign_dir}")
        summaries = sorted(campaign_dir.glob("**/run-*/results/summary.txt"))
        if not summaries:
            raise ValueError(f"No run summaries found under {campaign_dir}")
        for summary in summaries:
            point = parse_summary(summary)
            if point.protocol not in PROTOCOL_LABELS:
                continue
            if point.nodes not in EXPECTED_NODES or point.batch_size not in EXPECTED_BATCHES:
                continue
            points[(point.nodes, point.protocol, point.batch_size)] = point
    return points


def validate_matrix(points: dict[tuple[int, str, int], Point]) -> None:
    missing = [
        (nodes, protocol, batch)
        for nodes in EXPECTED_NODES
        for protocol in PROTOCOL_LABELS
        for batch in EXPECTED_BATCHES
        if (nodes, protocol, batch) not in points
    ]
    if missing:
        formatted = ", ".join(f"n={n}/{p}/b={b}" for n, p, b in missing)
        raise ValueError(f"Incomplete trade-off matrix: {formatted}")

    for nodes in EXPECTED_NODES:
        expected_faults = (nodes - 1) // 3
        observed = {
            point.faults
            for key, point in points.items()
            if key[0] == nodes
        }
        if observed != {expected_faults}:
            raise ValueError(
                f"n={nodes} expected f={expected_faults}, observed fault counts {sorted(observed)}"
            )


def write_points_csv(points: dict[tuple[int, str, int], Point], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["nodes", "faults", "protocol", "batch_size", "throughput_tps", "latency_ms", "source"]
        )
        for key in sorted(points):
            point = points[key]
            writer.writerow(
                [
                    point.nodes,
                    point.faults,
                    point.protocol,
                    point.batch_size,
                    point.throughput_tps,
                    point.latency_ms,
                    str(point.source),
                ]
            )


def plot_node(points: dict[tuple[int, str, int], Point], nodes: int, output_dir: Path) -> None:
    faults = (nodes - 1) // 3
    fig, axis = plt.subplots(figsize=(6.4, 4.4))

    for protocol in PROTOCOL_LABELS:
        series = [points[(nodes, protocol, batch)] for batch in EXPECTED_BATCHES]
        x = [point.throughput_tps / 1000 for point in series]
        y = [point.latency_ms / 1000 for point in series]
        style = PROTOCOL_STYLES[protocol]
        axis.plot(
            x,
            y,
            label=PROTOCOL_LABELS[protocol],
            color=style["color"],
            marker=style["marker"],
            linewidth=2.0,
            markersize=5.5,
        )
        for point, x_value, y_value in zip(series, x, y):
            axis.annotate(
                str(point.batch_size),
                (x_value, y_value),
                xytext=(4, 5),
                textcoords="offset points",
                fontsize=7.5,
                color=style["color"],
            )

    axis.set_title(f"WAN8 Latency–Throughput Trade-off (n={nodes}, f={faults})")
    axis.set_xlabel("Throughput (k tx/s)")
    axis.set_ylabel("Latency (s)")
    axis.grid(True, linestyle="--", linewidth=0.6, alpha=0.4)
    axis.legend(frameon=False)
    fig.tight_layout()

    output_dir.mkdir(parents=True, exist_ok=True)
    stem = output_dir / f"latency-tps-n{nodes}"
    fig.savefig(stem.with_suffix(".png"), dpi=300, bbox_inches="tight")
    fig.savefig(stem.with_suffix(".pdf"), bbox_inches="tight")
    plt.close(fig)


def parse_args() -> argparse.Namespace:
    benchmark_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--campaign-dir",
        action="append",
        required=True,
        type=Path,
        help="Campaign directory; repeat in precedence order (later values override earlier points).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=benchmark_root / "plots" / "aliyun-latency-tps",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    points = load_points(args.campaign_dir)
    validate_matrix(points)
    write_points_csv(points, args.output_dir / "latency-tps-data.csv")
    for nodes in EXPECTED_NODES:
        plot_node(points, nodes, args.output_dir)
    for nodes in EXPECTED_NODES:
        print(f"Saved {args.output_dir / f'latency-tps-n{nodes}.png'}")
        print(f"Saved {args.output_dir / f'latency-tps-n{nodes}.pdf'}")


if __name__ == "__main__":
    main()
