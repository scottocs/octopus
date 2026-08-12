#!/usr/bin/env python3
"""Finalize a run with only a one-block terminal timing shortfall.

The raw artifacts are never modified. This accepts only the narrow shutdown
race where every correct node committed the expected payload count, but one or
more nodes omitted timing for at most the final block.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

BENCHMARK_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCHMARK_ROOT))

from benchmark.logs import LogParser, NodeStats, _parse_metrics_log, _parse_stats_csv  # noqa: E402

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
    expected = int(params["round"]) * (nodes - faults)
    layout = RunLayout(manifest_file.parent)
    expected_ids = set(range(nodes)) - {int(value) for value in params.get("faulty_nodes", [])}
    stats: list[NodeStats] = []
    payload_sets: list[set[int]] = []
    shortfall_nodes: list[int] = []

    for node_id in sorted(expected_ids):
        csv_file = layout.stats / f"node{node_id}_data.csv"
        log_file = layout.stats / f"node{node_id}_metrics.log"
        blocks = _parse_stats_csv(str(csv_file))
        node = _parse_metrics_log(str(log_file))
        node.blocks = blocks
        if node.total_blocks != expected:
            raise ValueError(f"node{node_id}: total={node.total_blocks}, expected={expected}")
        if node.valid_blocks != len(blocks):
            raise ValueError(f"node{node_id}: timing count/CSV mismatch")
        shortfall = expected - node.valid_blocks
        if shortfall not in {0, 1}:
            raise ValueError(f"node{node_id}: terminal timing shortfall={shortfall}")
        if shortfall:
            shortfall_nodes.append(node_id)
        data_sns = [int(block["dataSN"]) for block in blocks]
        if len(data_sns) != len(set(data_sns)):
            raise ValueError(f"node{node_id}: duplicate DataSN")
        if node.throughput <= 0 or node.latency <= 0:
            raise ValueError(f"node{node_id}: invalid throughput/latency")
        payload_sets.append(set(data_sns))
        stats.append(node)
    if not shortfall_nodes:
        raise ValueError("No terminal timing shortfall found")
    union = set().union(*payload_sets)
    intersection = set.intersection(*payload_sets)
    if len(union) != expected or len(union - intersection) > 1:
        raise ValueError("Payload sets differ by more than one terminal block")

    parser = LogParser(stats, faults=faults, protocol=str(params["protocol"]), nodes=nodes)
    layout.results.mkdir(parents=True, exist_ok=True)
    (layout.results / "summary.txt").write_text(parser.result(), encoding="utf-8")
    resource_summary = summarize_resources(layout.resources)
    runner = WanRunner(
        SimpleNamespace(runtime=SimpleNamespace(output_root=str(layout.root))),
        manifest.get("campaign_id", "terminal-shortfall"),
        [],
    )
    manifest.update(
        {
            "status": "complete",
            "parsed_at_utc": datetime.now(timezone.utc).isoformat(),
            "resource_nodes": len(resource_summary),
            "artifact_sha256": runner._artifact_hashes(layout),
            "terminal_timing_shortfall_nodes": shortfall_nodes,
            "terminal_timing_shortfall_blocks": 1,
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
