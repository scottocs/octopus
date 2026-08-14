#!/usr/bin/env python3
"""Plot the 24-point Octopus n=16 local parameter exploration."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


def load_rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        rows = []
        for raw in csv.DictReader(handle):
            rows.append({
                "faults": int(raw["faults"]),
                "aba": int(raw["aba"]),
                "space": int(raw["space"]),
                "multiplier": int(raw["space"]) // int(raw["aba"]),
                "throughput": int(raw["throughput"]),
                "latency_ms": float(raw["latency_ms"]),
            })
    return rows


def plot(
    rows: list[dict], output: Path, selected: tuple[int, int], network_label: str,
    parameter_batch: int,
) -> None:
    thresholds = [1, 2, 5, 10]
    multipliers = [2, 3, 4]
    metrics = (
        ("throughput", "Throughput (kTPS)", "Blues"),
        ("latency_ms", "Latency (s)", "Oranges"),
    )
    figure, axes = plt.subplots(2, 2, figsize=(12.8, 7.4), constrained_layout=True)

    for row_index, faults in enumerate((0, 5)):
        subset = [row for row in rows if row["faults"] == faults]
        for column_index, (metric, label, cmap) in enumerate(metrics):
            axis = axes[row_index, column_index]
            matrix = np.full((len(multipliers), len(thresholds)), np.nan)
            lookup = {}
            for row in subset:
                y = multipliers.index(row["multiplier"])
                x = thresholds.index(row["aba"])
                display = row[metric] / 1000
                matrix[y, x] = display
                lookup[(y, x)] = row

            image = axis.imshow(matrix, aspect="auto", cmap=cmap, interpolation="nearest")
            figure.colorbar(image, ax=axis, shrink=0.84, label=label)
            axis.set_title(f"f={faults}: {label}")
            axis.set_xlabel("aba_row_threshold")
            axis.set_ylabel("producer_space / threshold")
            axis.set_xticks(range(len(thresholds)), thresholds)
            axis.set_yticks(range(len(multipliers)), [f"{value}×" for value in multipliers])

            low, high = np.nanmin(matrix), np.nanmax(matrix)
            for (y, x), row in lookup.items():
                value = matrix[y, x]
                fraction = (value - low) / (high - low) if high > low else 0
                color = "white" if fraction > 0.58 else "black"
                is_selected = (row["aba"], row["space"]) == selected
                axis.text(
                    x, y,
                    f"{'★ ' if is_selected else ''}{value:.2f}\nps={row['space']}",
                    ha="center", va="center", color=color,
                    fontsize=9, fontweight="bold" if is_selected else "normal",
                )
                if is_selected:
                    axis.add_patch(plt.Rectangle(
                        (x - 0.48, y - 0.48), 0.96, 0.96,
                        fill=False, edgecolor="#00AA55", linewidth=3,
                    ))

    figure.suptitle(
        f"Octopus n=16 local {network_label} parameter exploration\n"
        f"batch={parameter_batch}, 100 rounds; ★ selected aba_row_threshold={selected[0]}, "
        f"producer_space={selected[1]}",
        fontsize=14,
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output, dpi=300, bbox_inches="tight")
    figure.savefig(output.with_suffix(".pdf"), bbox_inches="tight")
    plt.close(figure)


def main() -> None:
    benchmark_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input", type=Path,
        default=benchmark_root / "plots/octopus-n16-local/parameter-results.csv",
    )
    parser.add_argument(
        "--output", type=Path,
        default=benchmark_root / "plots/octopus-n16-local/parameter-heatmaps.png",
    )
    parser.add_argument("--selected-aba", type=int, default=1)
    parser.add_argument("--selected-space", type=int, default=4)
    parser.add_argument("--network-label", default="WAN8")
    parser.add_argument("--parameter-batch", type=int, default=500)
    args = parser.parse_args()
    plot(
        load_rows(args.input), args.output,
        (args.selected_aba, args.selected_space), args.network_label,
        args.parameter_batch,
    )
    print(f"Saved {args.output}")
    print(f"Saved {args.output.with_suffix('.pdf')}")


if __name__ == "__main__":
    main()
