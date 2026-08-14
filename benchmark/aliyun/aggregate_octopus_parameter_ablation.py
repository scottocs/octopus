"""Validate and aggregate the fixed-70-Mbps Octopus WAN parameter ablation."""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


CAMPAIGNS = (
    "pa8f0r1d",
    "pa8f2r1b",
    "pa16f0r1b",
    "pa16f5r1",
    "pa32f0lr1b",
    "pa32f10lr1",
    "pa32f0hr1",
    "pa32f10hr1",
)
THRESHOLDS = (1, 2, 5, 10)
MULTIPLIERS = (2, 3, 4)
FAULTS = {8: (0, 2), 16: (0, 5), 32: (0, 10)}
BINARY_SHA256 = "691a720c6952fc8fbaa88177f520665824ecec528136639abf58f7ac2a9c5ef0"

PATTERNS = {
    "nodes": re.compile(r"Committee size:\s*([\d,]+)\s+nodes"),
    "faults": re.compile(r"Faults:\s*([\d,]+)\s+nodes"),
    "blocks": re.compile(r"Avg committed blocks:\s*([\d,]+)"),
    "throughput_tps": re.compile(r"Throughput:\s*([\d,]+)\s+tx/s"),
    "latency_ms": re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms"),
    "broadcast_percent": re.compile(r"Broadcast:\s*([\d.]+)%"),
    "wait_percent": re.compile(r"Wait:\s*([\d.]+)%"),
    "agreement_percent": re.compile(r"Agreement:\s*([\d.]+)%"),
}


def match_number(text: str, key: str, path: Path) -> float:
    match = PATTERNS[key].search(text)
    if not match:
        raise ValueError(f"Missing {key} in {path}")
    return float(match.group(1).replace(",", ""))


def resource_metrics(path: Path) -> dict[str, float]:
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows:
        raise ValueError(f"Empty resource summary: {path}")

    def values(field: str) -> np.ndarray:
        return np.asarray([float(row[field]) for row in rows], dtype=float)

    return {
        "process_cpu_mean_percent": float(np.mean(values("process_cpu_mean_percent"))),
        "process_cpu_p95_mean_percent": float(np.mean(values("process_cpu_p95_percent"))),
        "process_cpu_peak_percent": float(np.max(values("process_cpu_max_percent"))),
        "tx_mean_mbps": float(np.mean(values("tx_mean_mbps"))),
        "tx_p95_mean_mbps": float(np.mean(values("tx_p95_mbps"))),
        "tx_peak_mbps": float(np.max(values("tx_max_mbps"))),
        "rx_mean_mbps": float(np.mean(values("rx_mean_mbps"))),
        "rx_p95_mean_mbps": float(np.mean(values("rx_p95_mbps"))),
        "rx_peak_mbps": float(np.max(values("rx_max_mbps"))),
        "tx_total_gib": float(np.sum(values("tx_gib"))),
        "rx_total_gib": float(np.sum(values("rx_gib"))),
        "max_rss_mib": float(np.max(values("max_rss_mib"))),
        "tcp_retransmits_total": float(np.sum(values("tcp_retransmits_delta"))),
    }


def load_records(root: Path) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for campaign_id in CAMPAIGNS:
        campaign = root / "download" / "aliyun" / campaign_id
        summaries = sorted(campaign.glob("**/run-*/results/summary.txt"))
        if not summaries:
            raise ValueError(f"No summaries found for {campaign_id}")
        for summary in summaries:
            run_root = summary.parents[1]
            manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
            params = manifest["parameters"]
            text = summary.read_text(encoding="utf-8", errors="replace")
            nodes = int(params["nodes"][0])
            faults = int(params["faults"])
            threshold = int(params["aba_row_threshold"])
            producer = int(params["producer_space"])
            multiplier = producer // threshold
            rounds = int(params["round"])
            blocks = int(match_number(text, "blocks", summary))
            expected_blocks = (nodes - faults) * rounds
            record: dict[str, object] = {
                "campaign_id": campaign_id,
                "nodes": nodes,
                "faults": faults,
                "fault_mode": "f0" if faults == 0 else "fmax",
                "rounds": rounds,
                "batch_size": int(params["batch_size"]),
                "tx_size": int(params["tx_size"]),
                "aba_threshold": threshold,
                "producer_space": producer,
                "producer_multiplier": multiplier,
                "pacer_mbps": 70,
                "committed_blocks": blocks,
                "expected_blocks": expected_blocks,
                "completion_percent": 100.0 * blocks / expected_blocks,
                "throughput_tps": int(match_number(text, "throughput_tps", summary)),
                "latency_ms": match_number(text, "latency_ms", summary),
                "broadcast_percent": match_number(text, "broadcast_percent", summary),
                "wait_percent": match_number(text, "wait_percent", summary),
                "agreement_percent": match_number(text, "agreement_percent", summary),
                "binary_sha256": manifest["binary_sha256"],
                "source": summary.relative_to(root / "download" / "aliyun").as_posix(),
            }
            record.update(resource_metrics(run_root / "resources" / "summary.csv"))
            records.append(record)
    return records


def validate(records: list[dict[str, object]]) -> None:
    expected = {
        (nodes, faults, threshold, threshold * multiplier)
        for nodes, fault_values in FAULTS.items()
        for faults in fault_values
        for threshold in THRESHOLDS
        for multiplier in MULTIPLIERS
    }
    actual: set[tuple[int, int, int, int]] = set()
    errors: list[str] = []
    for record in records:
        key = tuple(
            int(record[field])
            for field in ("nodes", "faults", "aba_threshold", "producer_space")
        )
        if key in actual:
            errors.append(f"duplicate point {key}")
        actual.add(key)
        expected_rounds = 50 if int(record["nodes"]) == 32 else 100
        checks = {
            "rounds": (int(record["rounds"]), expected_rounds),
            "batch_size": (int(record["batch_size"]), 500),
            "tx_size": (int(record["tx_size"]), 250),
            "pacer_mbps": (int(record["pacer_mbps"]), 70),
            "binary_sha256": (record["binary_sha256"], BINARY_SHA256),
        }
        for name, (actual_value, expected_value) in checks.items():
            if actual_value != expected_value:
                errors.append(f"{key}: {name}={actual_value!r}, expected {expected_value!r}")
        phase_sum = sum(float(record[name]) for name in (
            "broadcast_percent", "wait_percent", "agreement_percent"
        ))
        if abs(phase_sum - 100.0) > 0.05:
            errors.append(f"{key}: phase sum is {phase_sum:.3f}")
    if actual != expected:
        errors.append(f"missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}")
    if len(records) != 72:
        errors.append(f"record count is {len(records)}, expected 72")
    if errors:
        raise ValueError("Ablation validation failed:\n" + "\n".join(errors))


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def select_points(records: list[dict[str, object]]) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    groups: dict[tuple[int, int], list[dict[str, object]]] = defaultdict(list)
    for record in records:
        groups[(int(record["nodes"]), int(record["faults"]))].append(record)

    selections: list[dict[str, object]] = []
    for (nodes, faults), values in sorted(groups.items()):
        best_tps = max(int(value["throughput_tps"]) for value in values)
        eligible = [value for value in values if int(value["throughput_tps"]) >= 0.95 * best_tps]
        choice = min(eligible, key=lambda value: float(value["latency_ms"]))
        selections.append({
            "nodes": nodes,
            "faults": faults,
            "aba_threshold": choice["aba_threshold"],
            "producer_space": choice["producer_space"],
            "producer_multiplier": choice["producer_multiplier"],
            "throughput_tps": choice["throughput_tps"],
            "best_throughput_tps": best_tps,
            "throughput_of_best_percent": 100.0 * int(choice["throughput_tps"]) / best_tps,
            "latency_ms": choice["latency_ms"],
            "completion_percent": choice["completion_percent"],
        })

    robust: list[dict[str, object]] = []
    by_nodes: dict[int, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        by_nodes[int(record["nodes"])].append(record)
    for nodes, values in sorted(by_nodes.items()):
        best_by_fault = {
            faults: max(int(v["throughput_tps"]) for v in values if int(v["faults"]) == faults)
            for faults in FAULTS[nodes]
        }
        candidates = []
        for threshold in THRESHOLDS:
            for multiplier in MULTIPLIERS:
                pair = [
                    value for value in values
                    if int(value["aba_threshold"]) == threshold
                    and int(value["producer_multiplier"]) == multiplier
                ]
                worst_tps_ratio = min(
                    int(value["throughput_tps"]) / best_by_fault[int(value["faults"])]
                    for value in pair
                )
                worst_latency = max(float(value["latency_ms"]) for value in pair)
                candidates.append((worst_tps_ratio, worst_latency, threshold, multiplier, pair))
        eligible = [candidate for candidate in candidates if candidate[0] >= 0.90]
        pool = eligible or sorted(candidates, reverse=True)[:1]
        choice = min(pool, key=lambda candidate: candidate[1])
        robust.append({
            "nodes": nodes,
            "aba_threshold": choice[2],
            "producer_space": choice[2] * choice[3],
            "producer_multiplier": choice[3],
            "worst_throughput_of_best_percent": 100.0 * choice[0],
            "worst_latency_ms": choice[1],
            "selection_floor_percent": 90,
        })
    return selections, robust


def pareto_points(records: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return points not dominated by a higher-TPS, lower-latency peer."""
    groups: dict[tuple[int, int], list[dict[str, object]]] = defaultdict(list)
    for record in records:
        groups[(int(record["nodes"]), int(record["faults"]))].append(record)
    result: list[dict[str, object]] = []
    for (nodes, faults), values in sorted(groups.items()):
        best_tps = max(int(value["throughput_tps"]) for value in values)
        for value in values:
            tps = int(value["throughput_tps"])
            latency = float(value["latency_ms"])
            dominated = any(
                int(other["throughput_tps"]) >= tps
                and float(other["latency_ms"]) <= latency
                and (
                    int(other["throughput_tps"]) > tps
                    or float(other["latency_ms"]) < latency
                )
                for other in values
            )
            if not dominated:
                result.append({
                    "nodes": nodes,
                    "faults": faults,
                    "aba_threshold": value["aba_threshold"],
                    "producer_space": value["producer_space"],
                    "producer_multiplier": value["producer_multiplier"],
                    "throughput_tps": tps,
                    "throughput_of_best_percent": 100.0 * tps / best_tps,
                    "latency_ms": latency,
                    "completion_percent": value["completion_percent"],
                })
    return sorted(result, key=lambda row: (
        int(row["nodes"]), int(row["faults"]), float(row["latency_ms"])
    ))


def plot_heatmaps(records: list[dict[str, object]], out: Path, metric: str, label: str, scale: float) -> None:
    fig, axes = plt.subplots(2, 3, figsize=(12.2, 7.0), constrained_layout=True)
    values = np.asarray([float(record[metric]) / scale for record in records])
    vmin, vmax = float(np.min(values)), float(np.max(values))
    image = None
    for column, nodes in enumerate((8, 16, 32)):
        for row, faults in enumerate(FAULTS[nodes]):
            axis = axes[row, column]
            grid = np.zeros((len(THRESHOLDS), len(MULTIPLIERS)))
            for y, threshold in enumerate(THRESHOLDS):
                for x, multiplier in enumerate(MULTIPLIERS):
                    record = next(
                        item for item in records
                        if int(item["nodes"]) == nodes
                        and int(item["faults"]) == faults
                        and int(item["aba_threshold"]) == threshold
                        and int(item["producer_multiplier"]) == multiplier
                    )
                    grid[y, x] = float(record[metric]) / scale
            image = axis.imshow(grid, cmap="viridis", aspect="auto", vmin=vmin, vmax=vmax)
            for y in range(grid.shape[0]):
                for x in range(grid.shape[1]):
                    color = "white" if (grid[y, x] - vmin) / max(vmax - vmin, 1e-9) < 0.45 else "black"
                    axis.text(x, y, f"{grid[y, x]:.1f}", ha="center", va="center", color=color, fontsize=8)
            axis.set_title(f"n={nodes}, f={faults}")
            axis.set_xticks(range(3), ["2x", "3x", "4x"])
            axis.set_yticks(range(4), [str(value) for value in THRESHOLDS])
            axis.set_xlabel("Producer space / ABA threshold")
            if column == 0:
                axis.set_ylabel("ABA threshold")
    assert image is not None
    fig.colorbar(image, ax=axes, label=label, shrink=0.9)
    fig.suptitle(f"Octopus WAN8 parameter ablation — {label} (70 Mbps, batch=500)")
    fig.savefig(out.with_suffix(".png"), dpi=220)
    fig.savefig(out.with_suffix(".pdf"))
    plt.close(fig)


def write_report(
    out: Path,
    records: list[dict[str, object]],
    selections: list[dict[str, object]],
    robust: list[dict[str, object]],
    pareto: list[dict[str, object]],
) -> None:
    completion_min = min(float(record["completion_percent"]) for record in records)
    lines = [
        "# Octopus WAN parameter ablation (fixed 70 Mbps)",
        "",
        f"Validated {len(records)} unique points; minimum completion ratio: {completion_min:.2f}%.",
        "",
        "## Per fault mode: minimum latency within 95% of best throughput",
        "",
        "| n | f | ABA threshold | producer | multiplier | TPS | best TPS | latency (ms) |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in selections:
        lines.append(
            f"| {row['nodes']} | {row['faults']} | {row['aba_threshold']} | {row['producer_space']} | "
            f"{row['producer_multiplier']}x | {row['throughput_tps']} | {row['best_throughput_tps']} | {float(row['latency_ms']):.0f} |"
        )
    lines += [
        "",
        "## Robust across f=0/f=max: minimum worst-case latency with >=90% throughput floor",
        "",
        "| n | ABA threshold | producer | multiplier | worst throughput / best | worst latency (ms) |",
        "|---:|---:|---:|---:|---:|---:|",
    ]
    for row in robust:
        lines.append(
            f"| {row['nodes']} | {row['aba_threshold']} | {row['producer_space']} | {row['producer_multiplier']}x | "
            f"{float(row['worst_throughput_of_best_percent']):.1f}% | {float(row['worst_latency_ms']):.0f} |"
        )
    lines += [
        "",
        "## n=32 Pareto frontier",
        "",
        "| f | ABA threshold | producer | multiplier | TPS | TPS / best | latency (ms) |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in pareto:
        if int(row["nodes"]) != 32:
            continue
        lines.append(
            f"| {row['faults']} | {row['aba_threshold']} | {row['producer_space']} | {row['producer_multiplier']}x | "
            f"{row['throughput_tps']} | {float(row['throughput_of_best_percent']):.1f}% | {float(row['latency_ms']):.0f} |"
        )
    lines += [
        "",
        "For n=32/f=0, (1,2) is the latency-first point (3.66 s at 88.6% of peak), while (5,10) is the strict >=95%-throughput point (14.96 s). For n=32/f=max, (1,4) keeps 97.5% of peak at 4.39 s.",
        "",
        "Selection rules are deterministic and operate on the raw single-run points. See `raw-runs.csv` for all metrics and provenance.",
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    out = root / "plots" / "aliyun-octopus-parameter-ablation-v1"
    out.mkdir(parents=True, exist_ok=True)
    records = sorted(
        load_records(root),
        key=lambda row: (
            int(row["nodes"]), int(row["faults"]),
            int(row["aba_threshold"]), int(row["producer_multiplier"]),
        ),
    )
    validate(records)
    selections, robust = select_points(records)
    pareto = pareto_points(records)
    write_csv(out / "raw-runs.csv", records)
    write_csv(out / "per-fault-selection.csv", selections)
    write_csv(out / "robust-selection.csv", robust)
    write_csv(out / "pareto-front.csv", pareto)
    plot_heatmaps(records, out / "throughput-heatmaps", "throughput_tps", "Throughput (kTPS)", 1000.0)
    plot_heatmaps(records, out / "latency-heatmaps", "latency_ms", "Latency (s)", 1000.0)
    write_report(out / "README.md", records, selections, robust, pareto)
    print(f"Validated {len(records)} points")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
