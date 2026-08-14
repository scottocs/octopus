#!/usr/bin/env python3
"""Compare Octopus and Dumbo-NG at identical batch/fault settings."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    with args.input.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    lookup = {
        (row["protocol"], int(row["faults"]), int(row["batch_size"])): row
        for row in rows
    }
    keys = sorted({
        (int(row["faults"]), int(row["batch_size"]))
        for row in rows if row["protocol"] in {"octopus", "dumbong"}
    })
    output_rows = []
    for faults, batch in keys:
        octopus = lookup[("octopus", faults, batch)]
        dumbong = lookup[("dumbong", faults, batch)]
        octopus_tps = float(octopus["throughput_tps"])
        dumbong_tps = float(dumbong["throughput_tps"])
        octopus_latency = float(octopus["latency_ms"])
        dumbong_latency = float(dumbong["latency_ms"])
        output_rows.append({
            "faults": faults,
            "batch_size": batch,
            "octopus_tps": int(octopus_tps),
            "dumbong_tps": int(dumbong_tps),
            "octopus_over_dumbong_tps": f"{octopus_tps / dumbong_tps:.6f}",
            "octopus_latency_ms": f"{octopus_latency:.1f}",
            "dumbong_latency_ms": f"{dumbong_latency:.1f}",
            "octopus_over_dumbong_latency": f"{octopus_latency / dumbong_latency:.6f}",
            "throughput_winner": "octopus" if octopus_tps > dumbong_tps else "dumbong",
            "latency_winner": "octopus" if octopus_latency < dumbong_latency else "dumbong",
        })

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(output_rows[0]))
        writer.writeheader()
        writer.writerows(output_rows)

    throughput_wins = sum(row["throughput_winner"] == "octopus" for row in output_rows)
    latency_wins = sum(row["latency_winner"] == "octopus" for row in output_rows)
    best_tps = max(output_rows, key=lambda row: float(row["octopus_over_dumbong_tps"]))
    best_latency = min(output_rows, key=lambda row: float(row["octopus_over_dumbong_latency"]))
    print(f"Octopus throughput wins: {throughput_wins}/{len(output_rows)}")
    print(f"Octopus latency wins: {latency_wins}/{len(output_rows)}")
    print(f"Best throughput ratio: {best_tps}")
    print(f"Best latency ratio: {best_latency}")


if __name__ == "__main__":
    main()
