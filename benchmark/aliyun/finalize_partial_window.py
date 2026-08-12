#!/usr/bin/env python3
"""Finalize an explicitly accepted time-bounded partial WAN measurement."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace


BENCHMARK_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCHMARK_ROOT))

from benchmark.logs import LogParser, _parse_metrics_log, _parse_stats_csv  # noqa: E402

from aliyun.artifacts import RunLayout, write_json  # noqa: E402
from aliyun.runner import WanRunner  # noqa: E402
from aliyun.telemetry import summarize_resources  # noqa: E402


def finalize(manifest_file: Path) -> None:
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if manifest.get("status") != "invalid":
        raise ValueError(f"Expected invalid manifest: {manifest_file}")
    params = manifest["parameters"]
    nodes = max(int(value) for value in params["nodes"])
    faults = int(params["faults"])
    expected_ids = set(range(nodes)) - {int(value) for value in params.get("faulty_nodes", [])}
    layout = RunLayout(manifest_file.parent)
    available_ids: list[int] = []
    stats = []

    for node_id in sorted(expected_ids):
        csv_file = layout.stats / f"node{node_id}_data.csv"
        log_file = layout.stats / f"node{node_id}_metrics.log"
        if not csv_file.is_file() or not log_file.is_file():
            continue
        node = _parse_metrics_log(str(log_file))
        node.blocks = _parse_stats_csv(str(csv_file))
        if node.valid_blocks != len(node.blocks) or node.total_blocks != node.valid_blocks:
            raise ValueError(f"node{node_id}: invalid complete/CSV block counts")
        if node.throughput <= 0 or node.latency <= 0:
            raise ValueError(f"node{node_id}: invalid throughput/latency")
        available_ids.append(node_id)
        stats.append(node)
    missing_ids = sorted(expected_ids - set(available_ids))
    if len(stats) < len(expected_ids) - 1 or len(missing_ids) > 1:
        raise ValueError(
            f"Partial-window finalization allows at most one missing node; "
            f"available={len(stats)}, expected={len(expected_ids)}"
        )
    counts = [node.valid_blocks for node in stats]
    if min(counts) <= 0 or max(counts) >= int(params["round"]) * (nodes - faults):
        raise ValueError("Measurement is not a positive, incomplete partial window")

    parser = LogParser(stats, faults=faults, protocol=str(params["protocol"]), nodes=nodes)
    layout.results.mkdir(parents=True, exist_ok=True)
    (layout.results / "summary.txt").write_text(parser.result(), encoding="utf-8")
    resource_summary = summarize_resources(layout.resources)
    runner = WanRunner(
        SimpleNamespace(runtime=SimpleNamespace(output_root=str(layout.root))),
        manifest.get("campaign_id", "partial-window"),
        [],
    )
    manifest.update(
        {
            "status": "complete",
            "parsed_at_utc": datetime.now(timezone.utc).isoformat(),
            "resource_nodes": len(resource_summary),
            "artifact_sha256": runner._artifact_hashes(layout),
            "partial_window": True,
            "partial_window_reason": "user-accepted 30-minute saturation window",
            "partial_stats_nodes": available_ids,
            "partial_missing_stats_nodes": missing_ids,
            "partial_payload_blocks_min": min(counts),
            "partial_payload_blocks_max": max(counts),
        }
    )
    write_json(manifest_file, manifest)
    print(parser.result())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    finalize(args.manifest)


if __name__ == "__main__":
    main()
