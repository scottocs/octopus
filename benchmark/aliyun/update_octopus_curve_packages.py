#!/usr/bin/env python3
"""Replace packaged standard Octopus curves with validated WAN8 reruns."""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import shutil
import tempfile
from pathlib import Path
from statistics import mean


BATCHES = (200, 400, 600, 800, 1000)
FAULTY_NODES = {
    8: {0: (), 2: (0, 4)},
    16: {0: (), 5: (0, 1, 2, 4, 6)},
    32: {0: (), 10: (0, 1, 2, 3, 4, 5, 6, 7, 8, 12)},
}
ROUNDS = {8: 100, 16: 100, 32: 50}
OCTOPUS_PARAMS = {
    8: {"aba_row_threshold": 2, "producer_space": 8},
    16: {"aba_row_threshold": 1, "producer_space": 4},
    32: {"aba_row_threshold": 1, "producer_space": 3},
}
MIN_PAYLOAD_COMPLETION_RATIO = 0.90
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")
BLOCK_RE = re.compile(r"Avg committed blocks:\s*([\d,]+)")
RESOURCE_FIELDS = {
    "cpu_process_mean_pct": ("process_cpu_mean_percent", "mean"),
    "cpu_process_p95_pct": ("process_cpu_p95_percent", "mean"),
    "cpu_process_peak_pct": ("process_cpu_max_percent", "max"),
    "cpu_system_mean_pct": ("system_cpu_mean_percent", "mean"),
    "cpu_system_p95_pct": ("system_cpu_p95_percent", "mean"),
    "memory_rss_peak_mib": ("max_rss_mib", "max"),
    "network_tx_mean_mbps": ("tx_mean_mbps", "mean"),
    "network_tx_p95_mbps": ("tx_p95_mbps", "mean"),
    "network_tx_peak_mbps": ("tx_max_mbps", "max"),
    "network_rx_mean_mbps": ("rx_mean_mbps", "mean"),
    "network_rx_p95_mbps": ("rx_p95_mbps", "mean"),
    "network_rx_peak_mbps": ("rx_max_mbps", "max"),
    "network_tx_total_gib": ("tx_gib", "sum"),
    "network_rx_total_gib": ("rx_gib", "sum"),
    "network_tcp_retransmits": ("tcp_retransmits_delta", "sum"),
}


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader.fieldnames), list(reader)


def atomic_csv(path: Path, fields: list[str], rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", newline="", encoding="utf-8", dir=path.parent,
        prefix=f".{path.name}.", suffix=".tmp", delete=False,
    ) as handle:
        temp = Path(handle.name)
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temp, path)


def atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent,
        prefix=f".{path.name}.", suffix=".tmp", delete=False,
    ) as handle:
        temp = Path(handle.name)
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(temp, path)


def metric(pattern: re.Pattern[str], text: str, path: Path) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing metric {pattern.pattern!r} in {path}")
    return match.group(1).replace(",", "")


def aggregate_resources(run_root: Path, active_nodes: set[int]) -> dict[str, object]:
    path = run_root / "resources" / "summary.csv"
    _, rows = read_csv(path)
    node_ids = [int(row["node_id"]) for row in rows]
    if len(node_ids) != len(set(node_ids)) or set(node_ids) != active_nodes:
        raise ValueError(
            f"Resource nodes mismatch in {path}: "
            f"found={sorted(set(node_ids))}, expected={sorted(active_nodes)}"
        )
    result: dict[str, object] = {"active_resource_nodes_per_run": len(rows)}
    for output, (source, reduction) in RESOURCE_FIELDS.items():
        values = [float(row[source]) for row in rows]
        if any(not math.isfinite(value) or value < 0 for value in values):
            raise ValueError(f"Invalid {source} in {path}")
        if reduction == "mean":
            result[output] = round(mean(values), 6)
        elif reduction == "max":
            result[output] = round(max(values), 6)
        else:
            result[output] = round(sum(values), 6)
    return result


def copy_checked(source: Path, destination: Path) -> None:
    if destination.exists():
        if source.is_file() and destination.is_file() and source.read_bytes() == destination.read_bytes():
            return
        raise FileExistsError(f"Refusing to replace different provenance: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def copy_run(run_root: Path, destination: Path) -> None:
    if destination.exists():
        for relative in (Path("manifest.json"), Path("results/summary.txt"), Path("resources/summary.csv")):
            if (run_root / relative).read_bytes() != (destination / relative).read_bytes():
                raise FileExistsError(f"Packaged run differs: {destination}")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(run_root, destination, copy_function=shutil.copy2)


def external_run_path(package: Path, relative: Path) -> tuple[Path, str]:
    destination = package.parents[1] / "run-logs" / package.name / relative
    reference = Path(os.path.relpath(destination, package)).as_posix()
    return destination, reference


def migrate_run_reference(package: Path, value: str) -> str:
    path = Path(value.replace("\\", "/"))
    if not path.parts or path.parts[0] != "runs":
        return value
    _, reference = external_run_path(package, Path(*path.parts[1:]))
    return reference


def parse_campaign(campaign: Path, nodes: int, faults: int, package: Path) -> dict[int, dict[str, object]]:
    summaries = sorted((campaign / "octopus").glob("**/results/summary.txt"))
    if len(summaries) != len(BATCHES):
        raise ValueError(f"Expected five Octopus summaries in {campaign}, found {len(summaries)}")
    records: dict[int, dict[str, object]] = {}
    expected_faulty = FAULTY_NODES[nodes][faults]
    octopus_params = OCTOPUS_PARAMS[nodes]
    for summary in summaries:
        run_root = summary.parents[1]
        manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
        params = dict(manifest.get("parameters") or {})
        raw_nodes = params.get("nodes")
        actual_nodes = max(int(value) for value in raw_nodes) if isinstance(raw_nodes, list) else int(raw_nodes)
        batch = int(params.get("batch_size", 0))
        checks = {
            "status": (manifest.get("status"), "complete"),
            "protocol": (params.get("protocol"), "octopus"),
            "nodes": (actual_nodes, nodes),
            "faults": (int(params.get("faults", -1)), faults),
            "faulty_nodes": (tuple(sorted(int(value) for value in params.get("faulty_nodes", []))), expected_faulty),
            "round": (int(params.get("round", 0)), ROUNDS[nodes]),
            "tx_size": (int(params.get("tx_size", 0)), 250),
            "aba_row_threshold": (
                int(params.get("aba_row_threshold", 0)),
                octopus_params["aba_row_threshold"],
            ),
            "producer_space": (
                int(params.get("producer_space", 0)),
                octopus_params["producer_space"],
            ),
            "threshold_crypto": (bool(params.get("use_threshold_crypto")), True),
            "root_only": (bool(params.get("octopus_root_only_best_case")), False),
        }
        bad = [f"{name}={actual!r}, expected {expected!r}" for name, (actual, expected) in checks.items() if actual != expected]
        if bad:
            raise ValueError(f"Invalid manifest {run_root / 'manifest.json'}: {'; '.join(bad)}")
        if batch not in BATCHES or batch in records:
            raise ValueError(f"Unexpected/duplicate batch {batch} in {campaign}")
        text = summary.read_text(encoding="utf-8", errors="replace")
        throughput = int(metric(TPS_RE, text, summary))
        latency = float(metric(LATENCY_RE, text, summary))
        blocks = int(metric(BLOCK_RE, text, summary))
        expected_blocks = ROUNDS[nodes] * (nodes - faults)
        # A low ABA threshold can intentionally finalize DQC slots. The exported
        # committed-block metric counts only payload-bearing RQC slots, so retain
        # the observed value and reject only materially incomplete measurements.
        minimum_blocks = math.ceil(expected_blocks * MIN_PAYLOAD_COMPLETION_RATIO)
        if throughput <= 0 or latency <= 0 or blocks < minimum_blocks:
            raise ValueError(
                f"Invalid performance/completion in {summary}: "
                f"tps={throughput}, latency={latency}, blocks={blocks}, expected>={minimum_blocks}"
            )
        active_nodes = set(range(nodes)) - set(expected_faulty)
        resources = aggregate_resources(run_root, active_nodes)
        run_relative = Path(campaign.name) / "octopus" / run_root.parent.name / run_root.name
        run_destination, packaged_run = external_run_path(package, run_relative)
        copy_run(run_root, run_destination)
        records[batch] = {
            "replicate_count": 1,
            "aggregation": "single_run",
            "measurement_rounds": ROUNDS[nodes],
            "tx_size_bytes": 250,
            "aba_row_threshold": octopus_params["aba_row_threshold"],
            "producer_space": octopus_params["producer_space"],
            "throughput_tps_mean": throughput,
            "throughput_tps_sample_sd": "",
            "latency_ms_mean": latency,
            "latency_ms_sample_sd": "",
            "committed_blocks_mean": blocks,
            "committed_blocks_sample_sd": "",
            **resources,
            "source_campaigns": campaign.name,
            "packaged_runs": packaged_run,
            "binary_sha256s": str(manifest.get("binary_sha256", "")),
        }
    if set(records) != set(BATCHES):
        raise ValueError(f"Missing batches in {campaign}: {sorted(set(BATCHES) - set(records))}")
    provenance = package / "provenance" / "campaigns" / campaign.name
    for name in ("campaign.json", "topology-pre.csv", "topology-post.csv"):
        source = campaign / name
        if source.is_file():
            copy_checked(source, provenance / name)
    return records


def update_package(package: Path, nodes: int, f0_campaign: Path, fmax_campaign: Path, definition: Path) -> None:
    max_faults = (nodes - 1) // 3
    records = {
        0: parse_campaign(f0_campaign, nodes, 0, package),
        max_faults: parse_campaign(fmax_campaign, nodes, max_faults, package),
    }
    summary = package / "summary.csv"
    fields, rows = read_csv(summary)
    for row in rows:
        migrated_runs = (
            migrate_run_reference(package, value)
            for value in row.get("packaged_runs", "").split(";")
            if value
        )
        # ``packaged_runs`` is an inventory, not a historical source locator.
        # Drop legacy references whose run directories were never retained.
        row["packaged_runs"] = ";".join(
            value for value in migrated_runs if (package / value).is_dir()
        )
    replaced: set[tuple[int, int]] = set()
    for row in rows:
        if row["protocol"] != "octopus" or row["octopus_mode"] not in {"standard-f0", "standard-fmax"}:
            continue
        batch = int(row["batch_size"])
        faults = int(row["faults"])
        if batch not in BATCHES:
            continue
        key = (faults, batch)
        if key in replaced or faults not in records:
            raise ValueError(f"Duplicate/unexpected Octopus target row in {summary}: {key}")
        row.update({name: str(value) for name, value in records[faults][batch].items()})
        replaced.add(key)
    expected = {(faults, batch) for faults in (0, max_faults) for batch in BATCHES}
    if replaced != expected:
        raise ValueError(f"Summary target mismatch for n={nodes}: missing={sorted(expected - replaced)}")
    atomic_csv(summary, fields, rows)
    copy_checked(definition, package / "provenance" / "experiment-definitions" / definition.name)
    manifest_path = package / "package-manifest.json"
    referenced_runs = {
        value
        for row in rows
        for value in row.get("packaged_runs", "").split(";")
        if value
    }
    run_count = sum(
        (package / value / "manifest.json").is_file()
        for value in referenced_runs
    )
    packaged_points = sum(
        bool(row.get("packaged_runs")) and all((package / value).is_dir() for value in row["packaged_runs"].split(";") if value)
        for row in rows
    )
    files = [path for path in package.rglob("*") if path.is_file() and path != manifest_path]
    atomic_json(manifest_path, {
        "schema_version": 1,
        "package": package.name,
        "counts": {
            "curve_points": len(rows),
            "summary_rows": len(rows),
            "plotted_curve_points": sum(
                int(row["batch_size"]) in BATCHES
                and row.get("octopus_mode") != "root-only-best-case"
                for row in rows
            ),
            "runs": run_count,
            "curve_points_with_packaged_runs": packaged_points,
        },
        "file_count_before_manifest": len(files),
        "total_bytes_before_manifest": sum(path.stat().st_size for path in files),
    })
    print(f"Updated n={nodes}: {len(replaced)} Octopus rows, {run_count} packaged runs")


def parse_args() -> argparse.Namespace:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=root)
    parser.add_argument(
        "--nodes",
        default="8,16,32",
        help="Comma-separated committee sizes to update (default: 8,16,32).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    root = args.repository_root.resolve()
    selected_nodes = tuple(
        int(value.strip()) for value in args.nodes.split(",") if value.strip()
    )
    if not selected_nodes or any(nodes not in {8, 16, 32} for nodes in selected_nodes):
        raise ValueError("--nodes must select from 8,16,32")
    if len(set(selected_nodes)) != len(selected_nodes):
        raise ValueError("--nodes must not contain duplicates")
    download = root / "benchmark" / "download" / "aliyun"
    results = root / "paper" / "results"
    specs = {
        8: (
            download / "oc8f0v3",
            download / "oc8f2v3",
            root / "benchmark" / "experiments" / "wan8-octopus-balanced-curve-n8-n16-r100-v3.json",
        ),
        16: (
            download / "oc16f0v3",
            download / "oc16f5v3c",
            root / "benchmark" / "experiments" / "wan8-octopus-balanced-curve-n8-n16-r100-v3.json",
        ),
        32: (
            download / "oc32f0v3",
            download / "oc32f10v3",
            root / "benchmark" / "experiments" / "wan8-octopus-balanced-curve-n32-r50-v3.json",
        ),
    }
    for nodes in selected_nodes:
        f0, fmax, definition = specs[nodes]
        update_package(results / f"all-n{nodes}-aliyun", nodes, f0, fmax, definition)


if __name__ == "__main__":
    main()
