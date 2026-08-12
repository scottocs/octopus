#!/usr/bin/env python3
"""Aggregate the adaptive WAN8 n=16 Octopus batch-knee experiment."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

import matplotlib.pyplot as plt


NUMBER = re.compile(r"[-+]?\d[\d,]*(?:\.\d+)?")


def metric(text: str, label: str) -> float:
    match = re.search(rf"^\s*{re.escape(label)}:\s*([^\r\n]+)", text, re.MULTILINE)
    if not match:
        raise ValueError(f"Missing {label!r} in summary")
    number = NUMBER.search(match.group(1))
    if not number:
        raise ValueError(f"Missing numeric {label!r} value")
    return float(number.group(0).replace(",", ""))


def packaged_points(repository: Path) -> list[dict[str, object]]:
    path = repository / "paper/results/all-n16-aliyun/summary.csv"
    points: list[dict[str, object]] = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            if (
                row["protocol"] == "octopus"
                and row["octopus_mode"] in {"standard-f0", "standard-fmax"}
                and int(row["batch_size"]) <= 1000
                and int(row["aba_row_threshold"]) == 1
                and int(row["producer_space"]) == 4
            ):
                points.append(
                    {
                        "fault_mode": "f0" if int(row["faults"]) == 0 else "fmax",
                        "batch_size": int(row["batch_size"]),
                        "throughput_tps": float(row["throughput_tps_mean"]),
                        "latency_ms": float(row["latency_ms_mean"]),
                        "rounds": int(row["measurement_rounds"]),
                        "source_campaign": row["source_campaigns"],
                        "source_run": row["packaged_runs"],
                    }
                )
    return points


def raw_points(benchmark: Path, campaigns: list[str]) -> list[dict[str, object]]:
    points: list[dict[str, object]] = []
    for campaign in campaigns:
        root = benchmark / "download/aliyun" / campaign
        for summary in sorted(root.glob("**/run-*/results/summary.txt")):
            run = summary.parents[1]
            manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
            params = manifest["parameters"]
            if (
                manifest.get("status") != "complete"
                or max(params["nodes"]) != 16
                or int(params["round"]) != 100
                or int(params["aba_row_threshold"]) != 1
                or int(params["producer_space"]) != 4
            ):
                continue
            text = summary.read_text(encoding="utf-8", errors="replace")
            points.append(
                {
                    "fault_mode": "f0" if int(params["faults"]) == 0 else "fmax",
                    "batch_size": int(params["batch_size"]),
                    "throughput_tps": metric(text, "Throughput"),
                    "latency_ms": metric(text, "Latency"),
                    "rounds": int(params["round"]),
                    "source_campaign": campaign,
                    "source_run": run.relative_to(benchmark).as_posix(),
                }
            )
    return points


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    fields = [
        "fault_mode",
        "batch_size",
        "throughput_tps",
        "latency_ms",
        "rounds",
        "source_campaign",
        "source_run",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def plot(path: Path, rows: list[dict[str, object]]) -> None:
    colors = {"f0": "#0072B2", "fmax": "#D55E00"}
    figure, axes = plt.subplots(1, 2, figsize=(10.8, 4.2), constrained_layout=True)
    for fault_mode in ("f0", "fmax"):
        selected = sorted(
            (row for row in rows if row["fault_mode"] == fault_mode),
            key=lambda row: int(row["batch_size"]),
        )
        x = [int(row["batch_size"]) for row in selected]
        axes[0].plot(
            x,
            [float(row["throughput_tps"]) / 1000 for row in selected],
            marker="o",
            linewidth=2,
            color=colors[fault_mode],
            label="f=0" if fault_mode == "f0" else "f=5",
        )
        axes[1].plot(
            x,
            [float(row["latency_ms"]) / 1000 for row in selected],
            marker="o",
            linewidth=2,
            color=colors[fault_mode],
            label="f=0" if fault_mode == "f0" else "f=5",
        )

    for axis in axes:
        axis.axvline(1800, color="#777777", linestyle="--", linewidth=1)
        axis.grid(True, alpha=0.25)
        axis.set_xlabel("Batch size (transactions)")
        axis.legend(frameon=False)
    axes[0].annotate("f=0 invalid at 1800", (1800, 7), rotation=90, va="bottom", ha="right")
    axes[0].set_ylabel("Throughput (kTPS)")
    axes[0].set_title("Throughput knee")
    axes[1].annotate("f=0 invalid at 1800", (1800, 5.8), rotation=90, va="top", ha="right")
    axes[1].set_ylabel("Latency (s)")
    axes[1].set_title("Latency cost")
    figure.suptitle("WAN8 Octopus batch-size sweep (n=16, ABA/producer=1/4, 70 Mbps)")
    figure.savefig(path.with_suffix(".png"), dpi=220)
    figure.savefig(path.with_suffix(".pdf"))
    plt.close(figure)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument(
        "--campaigns",
        default="o16k0c-0811,o16km-0811,o16kmx-0811",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("plots/aliyun-octopus-n16-knee-v1"),
    )
    args = parser.parse_args()
    repository = args.repository_root.resolve()
    benchmark = repository / "benchmark"
    output = args.output if args.output.is_absolute() else benchmark / args.output
    output.mkdir(parents=True, exist_ok=True)
    rows = packaged_points(repository) + raw_points(
        benchmark, [value.strip() for value in args.campaigns.split(",") if value.strip()]
    )
    rows.sort(key=lambda row: (str(row["fault_mode"]), int(row["batch_size"])))
    keys = [(row["fault_mode"], row["batch_size"]) for row in rows]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate fault-mode/batch point in knee aggregation")
    write_csv(output / "summary.csv", rows)
    plot(output / "n16-octopus-batch-knee", rows)
    print(f"Wrote {len(rows)} points to {output}")


if __name__ == "__main__":
    main()
