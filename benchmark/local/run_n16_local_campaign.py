#!/usr/bin/env python3
"""Run the two n=16 local Docker WAN8 campaigns end to end."""

from __future__ import annotations

import csv
import argparse
import math
import re
import subprocess
import sys
from pathlib import Path

BENCHMARK_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCHMARK_ROOT))

from benchmark.docker_local import DockerLocalBench
from benchmark.utils import BenchError, PathMaker


TOPOLOGIES = [
    BENCHMARK_ROOT / "download/aliyun/o16f0r46-0804/topology-pre.csv",
    BENCHMARK_ROOT / "download/aliyun/o16f0r46-0804/topology-post.csv",
    BENCHMARK_ROOT / "download/aliyun/a16f5c-0804/topology-pre.csv",
    BENCHMARK_ROOT / "download/aliyun/a16f5c-0804/topology-post.csv",
]
PARAMETER_PAIRS = [
    (1, 2), (1, 3), (1, 4),
    (2, 4), (2, 6), (2, 8),
    (5, 10), (5, 15), (5, 20),
    (10, 20), (10, 30), (10, 40),
]
DEFAULT_BATCH_SIZES = [100, 200, 500, 1000, 2000]
FAULTY_NODES = {0: [], 5: [0, 1, 2, 4, 6]}
RESULT_RE = re.compile(
    r"Avg committed blocks:\s*([\d,]+).*?"
    r"Throughput:\s*([\d,]+)\s*tx/s.*?"
    r"Latency:\s*([\d,]+(?:\.\d+)?)\s*ms",
    re.S,
)


def simulation(run_label: str, network_profile: str, bandwidth: str) -> dict:
    fixed30 = network_profile == "fixed30"
    return {
        "delay_ms": 30 if fixed30 else 50,
        "jitter_ms": 0 if fixed30 else 25,
        "bandwidth": bandwidth,
        "loss_pct": "0",
        "cpus": "1",
        "memory": "4g",
        "wait_seconds": 5,
        "max_run_seconds": 1200,
        "startup_wait": 0,
        "resource_sample_interval": 5,
        "topology_csvs": [] if fixed30 else [str(path) for path in TOPOLOGIES],
        "intra_region_rtt_ms": 1,
        "intra_region_jitter_ms": 0.1,
        "run_label": run_label,
    }


def parameters(protocol: str, faults: int, batch: int, aba: int, space: int) -> dict:
    return {
        "nodes": 16,
        "tx_size": 250,
        "faults": faults,
        "faulty_nodes": FAULTY_NODES[faults],
        "duration": 1230,
        "runs": 1,
        "protocol": protocol,
        "batch_size": batch,
        "round": 100,
        "log_level": 3,
        "aba_row_threshold": aba if protocol == "octopus" else 1,
        "producer_space": space if protocol == "octopus" else 51,
        "alea_queue_size": 1,
    }


def result_path(bench: DockerLocalBench, params: dict) -> Path:
    config_name = bench._make_config_name(16)
    return Path(PathMaker.result_file(
        16, params["batch_size"], 250, params["faults"],
        params["protocol"], config_name,
    ))


def read_result(path: Path) -> tuple[int, int, float] | None:
    if not path.exists():
        return None
    match = RESULT_RE.search(path.read_text(encoding="utf-8", errors="ignore"))
    if not match:
        return None
    blocks = int(match.group(1).replace(",", ""))
    throughput = int(match.group(2).replace(",", ""))
    latency = float(match.group(3).replace(",", ""))
    return blocks, throughput, latency


def execute(
    protocol: str, faults: int, batch: int, aba: int, space: int,
    label: str, network_profile: str,
    bandwidth: str,
):
    params = parameters(protocol, faults, batch, aba, space)
    bench = DockerLocalBench(params, simulation(label, network_profile, bandwidth))
    path = result_path(bench, params)
    existing = read_result(path)
    if existing is not None:
        print(f"SKIP valid {protocol} f={faults} b={batch} aba={aba} ps={space}: {existing}", flush=True)
        return existing
    print(f"RUN {protocol} f={faults} b={batch} aba={aba} ps={space}", flush=True)
    try:
        parser = bench.run(debug=False)
        parser.print(str(path))
        parsed = read_result(path)
        print(f"DONE {protocol} f={faults} b={batch} aba={aba} ps={space}: {parsed}", flush=True)
        return parsed
    except BenchError as error:
        print(f"FAILED {protocol} f={faults} b={batch} aba={aba} ps={space}: {error}", flush=True)
        return None


def select_parameters(rows: list[dict], output: Path) -> tuple[int, int]:
    maxima = {faults: max(row["throughput"] for row in rows if row["faults"] == faults) for faults in (0, 5)}
    minima = {faults: min(row["latency_ms"] for row in rows if row["faults"] == faults) for faults in (0, 5)}
    scores = []
    for aba, space in PARAMETER_PAIRS:
        pair = [row for row in rows if row["aba"] == aba and row["space"] == space]
        if len(pair) != 2:
            continue
        components = []
        for row in pair:
            faults = row["faults"]
            components.extend([
                row["throughput"] / maxima[faults],
                minima[faults] / row["latency_ms"],
            ])
        score = math.prod(components) ** (1 / len(components))
        scores.append((score, aba, space))
    if not scores:
        raise RuntimeError("No parameter pair completed successfully in both fault modes")
    scores.sort(reverse=True)
    output.mkdir(parents=True, exist_ok=True)
    with (output / "parameter-results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with (output / "selection.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["rank", "score", "aba_row_threshold", "producer_space"])
        for rank, (score, aba, space) in enumerate(scores, 1):
            writer.writerow([rank, f"{score:.9f}", aba, space])
    print(f"SELECT aba={scores[0][1]} ps={scores[0][2]} score={scores[0][0]:.6f}", flush=True)
    return scores[0][1], scores[0][2]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--network-profile", choices=("wan8", "fixed30"), default="wan8",
    )
    parser.add_argument("--parameter-batch", type=int, default=500)
    parser.add_argument(
        "--batch-sizes", default=",".join(map(str, DEFAULT_BATCH_SIZES)),
    )
    parser.add_argument("--campaign-tag", default="")
    parser.add_argument("--bandwidth", default="100mbit")
    parser.add_argument(
        "--resume-parameter-tag", default="",
        help="Reuse parameter results written under an earlier campaign tag.",
    )
    args = parser.parse_args()
    bandwidth = args.bandwidth.strip()
    if not bandwidth:
        raise ValueError("bandwidth must not be empty")
    batch_sizes = [
        int(value.strip()) for value in args.batch_sizes.split(",") if value.strip()
    ]
    if args.parameter_batch <= 0 or not batch_sizes or any(value <= 0 for value in batch_sizes):
        raise ValueError("parameter batch and comparison batch sizes must be positive")
    if sorted(set(batch_sizes)) != batch_sizes:
        raise ValueError("comparison batch sizes must be unique and increasing")
    base_suffix = "-fixed30" if args.network_profile == "fixed30" else ""
    tag = args.campaign_tag.strip().lower()
    suffix = f"{base_suffix}-{tag}" if tag else base_suffix
    parameter_tag = args.resume_parameter_tag.strip().lower() or tag
    parameter_suffix = (
        f"{base_suffix}-{parameter_tag}" if parameter_tag else base_suffix
    )
    octopus_label = f"octopus-n16-local{parameter_suffix}-r100"
    all_label = f"all-n16-local{suffix}-r100"
    parameter_output = BENCHMARK_ROOT / f"plots/octopus-n16-local{suffix}"
    curve_output = BENCHMARK_ROOT / f"plots/all-n16-local{suffix}"

    rows = []
    for faults in (0, 5):
        for aba, space in PARAMETER_PAIRS:
            result = execute(
                "octopus", faults, args.parameter_batch, aba, space,
                octopus_label, args.network_profile, bandwidth,
            )
            if result is not None:
                blocks, throughput, latency = result
                rows.append({
                    "faults": faults, "aba": aba, "space": space,
                    "blocks": blocks, "throughput": throughput,
                    "latency_ms": latency,
                })
    aba, space = select_parameters(rows, parameter_output)

    curve_rows = []
    for faults in (0, 5):
        for protocol in ("aleabft", "dumbong", "octopus"):
            for batch in batch_sizes:
                result = execute(
                    protocol, faults, batch, aba, space,
                    all_label, args.network_profile, bandwidth,
                )
                if result is not None:
                    blocks, throughput, latency = result
                    curve_rows.append({
                        "protocol": protocol,
                        "faults": faults,
                        "batch_size": batch,
                        "aba_row_threshold": aba if protocol == "octopus" else "",
                        "producer_space": space if protocol == "octopus" else "",
                        "committed_blocks": blocks,
                        "throughput_tps": throughput,
                        "latency_ms": latency,
                    })

    curve_output.mkdir(parents=True, exist_ok=True)
    with (curve_output / "six-curves-data.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(curve_rows[0]))
        writer.writeheader()
        writer.writerows(curve_rows)

    subprocess.run([
        sys.executable, str(BENCHMARK_ROOT / "local/plot_throughput_by_batch.py"),
        "--output", str(curve_output / "six-curves.png"),
        "--include-substring", all_label,
        "--batch-sizes", ",".join(map(str, batch_sizes)),
        "--faults", "0,5",
    ], cwd=BENCHMARK_ROOT, check=True)
    subprocess.run([
        sys.executable, str(BENCHMARK_ROOT / "local/plot_octopus_n16_local.py"),
        "--input", str(parameter_output / "parameter-results.csv"),
        "--output", str(parameter_output / "parameter-heatmaps.png"),
        "--selected-aba", str(aba),
        "--selected-space", str(space),
        "--parameter-batch", str(args.parameter_batch),
        "--network-label", (
            "fixed 30 ms delay" if args.network_profile == "fixed30" else "WAN8"
        ),
    ], cwd=BENCHMARK_ROOT, check=True)
    print("CAMPAIGN COMPLETE", flush=True)


if __name__ == "__main__":
    main()
