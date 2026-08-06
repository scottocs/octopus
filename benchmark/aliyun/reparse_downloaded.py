#!/usr/bin/env python3
"""Strictly validate and finalize downloaded Alibaba Cloud runs.

This is intended for campaigns produced by an older runner that downloaded all
artifacts but stopped before writing ``results/summary.txt``. Invalid and
already-complete runs are never modified.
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

from benchmark.config import BenchParameters  # noqa: E402

from aliyun.artifacts import RunLayout, write_json  # noqa: E402
from aliyun.runner import PreparedCase, WanRunner  # noqa: E402
from aliyun.telemetry import summarize_resources  # noqa: E402


def finalize_run(manifest_file: Path) -> str:
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    status = manifest.get("status")
    if status != "downloaded":
        return f"skip status={status}: {manifest_file.parent}"

    parameters = BenchParameters(manifest["parameters"])
    layout = RunLayout(manifest_file.parent)
    case = PreparedCase(
        parameters=parameters,
        raw=manifest["parameters"],
        config_name=manifest["config_name"],
        layouts=[layout],
    )
    parser = WanRunner._parse_run(case, layout)

    layout.results.mkdir(parents=True, exist_ok=True)
    summary_file = layout.results / "summary.txt"
    summary_file.write_text(parser.result(), encoding="utf-8")
    resource_summary = summarize_resources(layout.resources)

    runner = WanRunner(
        SimpleNamespace(runtime=SimpleNamespace(output_root=str(layout.root))),
        manifest.get("campaign_id", "reparse"),
        [],
    )
    manifest.update(
        {
            "status": "complete",
            "parsed_at_utc": datetime.now(timezone.utc).isoformat(),
            "resource_nodes": len(resource_summary),
            "artifact_sha256": runner._artifact_hashes(layout),
        }
    )
    write_json(manifest_file, manifest)
    return parser.result()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign_dir", type=Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifests = sorted(args.campaign_dir.glob("**/run-*/manifest.json"))
    if not manifests:
        raise SystemExit(f"No run manifests found under {args.campaign_dir}")
    for manifest_file in manifests:
        print(finalize_run(manifest_file))


if __name__ == "__main__":
    main()
