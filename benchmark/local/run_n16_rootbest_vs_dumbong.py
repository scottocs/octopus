#!/usr/bin/env python3
"""Run matched n=16 local Docker curves for Octopus root-best and Dumbo-NG."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import matplotlib.pyplot as plt


BENCHMARK_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCHMARK_ROOT))

from benchmark.docker_local import DockerLocalBench
from benchmark.utils import BenchError
from local.run_n16_local_campaign import read_result, result_path, simulation


BATCH_SIZES = [200, 600, 1000, 1400, 1800, 2200, 2600,
               3000, 3400, 3800, 4200, 4600, 5000]
CAMPAIGN_TAG = "rootbest-vs-dumbong-fixed30-10g-step400-bmax5000"
OUTPUT_DIR = BENCHMARK_ROOT / "plots" / CAMPAIGN_TAG


def parameters(protocol: str, batch_size: int) -> dict:
    rootbest = protocol == "octopus"
    return {
        "nodes": 16,
        "tx_size": 250,
        "faults": 0,
        "faulty_nodes": [],
        "duration": 1230,
        "runs": 1,
        "protocol": protocol,
        "batch_size": batch_size,
        "round": 100,
        "log_level": 3,
        # Match the WAN root-best configuration. Row ABA is disabled in this mode.
        "aba_row_threshold": 10 if rootbest else 1,
        "producer_space": 30 if rootbest else 51,
        "octopus_root_only_best_case": rootbest,
        "alea_queue_size": 1,
    }


def run_one(protocol: str, batch_size: int) -> dict | None:
    params = parameters(protocol, batch_size)
    bench = DockerLocalBench(
        params,
        simulation(CAMPAIGN_TAG + "-r100", "fixed30", "10gbit"),
    )
    path = result_path(bench, params)
    parsed = read_result(path)
    if parsed is None:
        print(f"RUN {protocol} f=0 b={batch_size}", flush=True)
        try:
            result = bench.run(debug=False)
            result.print(str(path))
        except BenchError as error:
            print(f"FAILED {protocol} f=0 b={batch_size}: {error}", flush=True)
            return None
        parsed = read_result(path)
    else:
        print(f"SKIP valid {protocol} f=0 b={batch_size}: {parsed}", flush=True)

    if parsed is None:
        print(f"FAILED {protocol} f=0 b={batch_size}: result did not parse", flush=True)
        return None
    blocks, throughput, latency = parsed
    config_name = bench._make_config_name(16)
    print(
        f"DONE {protocol} f=0 b={batch_size}: "
        f"blocks={blocks}, throughput={throughput}, latency={latency}",
        flush=True,
    )
    return {
        "protocol": protocol,
        "octopus_mode": "root-only-best-case" if protocol == "octopus" else "n/a",
        "faults": 0,
        "batch_size": batch_size,
        "aba_row_threshold": 10 if protocol == "octopus" else "",
        "producer_space": 30 if protocol == "octopus" else "",
        "rounds": 100,
        "delay_ms": 30,
        "bandwidth": "10gbit",
        "cpus_per_node": 1,
        "memory_per_node": "4g",
        "committed_blocks": blocks,
        "throughput_tps": throughput,
        "latency_ms": latency,
        "config_name": config_name,
    }


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def comparison_rows(rows: list[dict]) -> list[dict]:
    lookup = {(row["protocol"], row["batch_size"]): row for row in rows}
    compared = []
    for batch in BATCH_SIZES:
        octopus = lookup[("octopus", batch)]
        dumbong = lookup[("dumbong", batch)]
        octopus_tps = octopus["throughput_tps"]
        dumbong_tps = dumbong["throughput_tps"]
        octopus_latency = octopus["latency_ms"]
        dumbong_latency = dumbong["latency_ms"]
        compared.append({
            "batch_size": batch,
            "octopus_rootbest_tps": octopus_tps,
            "dumbong_tps": dumbong_tps,
            "octopus_over_dumbong_tps": f"{octopus_tps / dumbong_tps:.6f}",
            "octopus_rootbest_latency_ms": f"{octopus_latency:.1f}",
            "dumbong_latency_ms": f"{dumbong_latency:.1f}",
            "octopus_over_dumbong_latency": f"{octopus_latency / dumbong_latency:.6f}",
            "throughput_winner": "octopus-rootbest" if octopus_tps > dumbong_tps else "dumbong",
            "latency_winner": "octopus-rootbest" if octopus_latency < dumbong_latency else "dumbong",
        })
    return compared


def plot(rows: list[dict], output: Path) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(17, 5.2))
    styles = {
        "octopus": ("Octopus (root-only best case)", "#CC79A7", "o"),
        "dumbong": ("Dumbo-NG", "#0072B2", "s"),
    }
    for protocol in ("octopus", "dumbong"):
        series = sorted(
            (row for row in rows if row["protocol"] == protocol),
            key=lambda row: row["batch_size"],
        )
        label, color, marker = styles[protocol]
        batches = [row["batch_size"] for row in series]
        throughput = [row["throughput_tps"] / 1000 for row in series]
        latency = [row["latency_ms"] / 1000 for row in series]
        axes[0].plot(batches, throughput, label=label, color=color, marker=marker)
        axes[1].plot(batches, latency, label=label, color=color, marker=marker)
        axes[2].plot(throughput, latency, label=label, color=color, marker=marker)

    axes[0].set(xlabel="Batch size (tx)", ylabel="Throughput (k tx/s)", title="Throughput by batch")
    axes[1].set(xlabel="Batch size (tx)", ylabel="Latency (s)", title="Latency by batch")
    axes[2].set(xlabel="Throughput (k tx/s)", ylabel="Latency (s)", title="Latency-throughput curve")
    for axis in axes:
        axis.grid(True, alpha=0.25)
        axis.legend()
    fig.suptitle("n=16, f=0, 100 rounds, fixed 30 ms, 10 Gbps, 1 CPU / 4 GiB per node")
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    # Interleave matched points so host drift affects both protocols similarly.
    for batch_size in BATCH_SIZES:
        for protocol in ("octopus", "dumbong"):
            result = run_one(protocol, batch_size)
            if result is not None:
                rows.append(result)

    expected = len(BATCH_SIZES) * 2
    if len(rows) != expected:
        write_csv(OUTPUT_DIR / "partial-results.csv", rows)
        raise RuntimeError(f"Incomplete campaign: completed {len(rows)}/{expected} points")

    write_csv(OUTPUT_DIR / "raw-results.csv", rows)
    compared = comparison_rows(rows)
    write_csv(OUTPUT_DIR / "octopus-rootbest-vs-dumbong.csv", compared)
    plot(rows, OUTPUT_DIR / "octopus-rootbest-vs-dumbong.png")

    throughput_wins = sum(row["throughput_winner"] == "octopus-rootbest" for row in compared)
    latency_wins = sum(row["latency_winner"] == "octopus-rootbest" for row in compared)
    best_tps = max(compared, key=lambda row: float(row["octopus_over_dumbong_tps"]))
    print(f"Octopus root-best throughput wins: {throughput_wins}/{len(compared)}")
    print(f"Octopus root-best latency wins: {latency_wins}/{len(compared)}")
    print(f"Best Octopus/Dumbo-NG throughput ratio: {best_tps}")
    print(f"OUTPUT {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
