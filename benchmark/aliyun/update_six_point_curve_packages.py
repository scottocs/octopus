#!/usr/bin/env python3
"""Build the final six-point WAN curves from existing and focused reruns."""

from __future__ import annotations

import csv
import json
import math
import shutil
from pathlib import Path

from .telemetry import summarize_resources

from .update_octopus_curve_packages import (
    BLOCK_RE,
    LATENCY_RE,
    TPS_RE,
    aggregate_resources,
    atomic_csv,
    atomic_json,
    copy_checked,
    copy_run,
    external_run_path,
    metric,
    read_csv,
)


BATCHES = (200, 600, 1000, 1400, 1800, 2200)
NEW_BATCHES = {1400, 1800, 2200}
PROTOCOLS = ("aleabft", "dumbong", "octopus")
ROUNDS = {8: 100, 16: 100, 32: 50}
FAULTY_NODES = {
    8: {0: (), 2: (0, 4)},
    16: {0: (), 5: (0, 1, 2, 4, 6)},
    32: {0: (), 10: (0, 1, 2, 3, 4, 5, 6, 7, 8, 12)},
}
OCTOPUS_PARAMS = {
    8: {"aba_row_threshold": 2, "producer_space": 8},
    16: {"aba_row_threshold": 1, "producer_space": 4},
    32: {"aba_row_threshold": 1, "producer_space": 3},
}


def actual_nodes(params: dict[str, object]) -> int:
    raw = params.get("nodes")
    return max(int(value) for value in raw) if isinstance(raw, list) else int(raw)


def parse_campaign(
    campaign: Path,
    package: Path,
    *,
    nodes: int,
    expected: set[tuple[int, str, int]],
) -> dict[tuple[int, str, int], dict[str, object]]:
    records: dict[tuple[int, str, int], dict[str, object]] = {}
    for summary in sorted(campaign.glob("**/run-*/results/summary.txt")):
        run_root = summary.parents[1]
        manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
        params = dict(manifest.get("parameters") or {})
        protocol = str(params.get("protocol", "")).lower()
        faults = int(params.get("faults", -1))
        batch = int(params.get("batch_size", 0))
        key = (faults, protocol, batch)
        if key not in expected:
            continue
        if key in records:
            raise ValueError(f"Duplicate run for {key} in {campaign}")
        expected_faulty = FAULTY_NODES[nodes][faults]
        if manifest.get("status") not in {"complete", "downloaded"}:
            raise ValueError(
                f"Invalid manifest status in {run_root / 'manifest.json'}: "
                f"{manifest.get('status')!r}"
            )
        checks: dict[str, tuple[object, object]] = {
            "nodes": (actual_nodes(params), nodes),
            "faulty_nodes": (
                tuple(sorted(int(value) for value in params.get("faulty_nodes", []))),
                expected_faulty,
            ),
            "round": (int(params.get("round", 0)), ROUNDS[nodes]),
            "tx_size": (int(params.get("tx_size", 0)), 250),
            "threshold_crypto": (bool(params.get("use_threshold_crypto")), True),
        }
        if protocol == "octopus":
            checks.update(
                {
                    "aba_row_threshold": (
                        int(params.get("aba_row_threshold", 0)),
                        OCTOPUS_PARAMS[nodes]["aba_row_threshold"],
                    ),
                    "producer_space": (
                        int(params.get("producer_space", 0)),
                        OCTOPUS_PARAMS[nodes]["producer_space"],
                    ),
                    "root_only": (
                        bool(params.get("octopus_root_only_best_case")),
                        False,
                    ),
                }
            )
        bad = [
            f"{name}={actual!r}, expected {wanted!r}"
            for name, (actual, wanted) in checks.items()
            if actual != wanted
        ]
        if bad:
            raise ValueError(f"Invalid manifest {run_root / 'manifest.json'}: {'; '.join(bad)}")

        text = summary.read_text(encoding="utf-8", errors="replace")
        throughput = int(metric(TPS_RE, text, summary))
        latency = float(metric(LATENCY_RE, text, summary))
        blocks = int(metric(BLOCK_RE, text, summary))
        # Octopus may naturally finalize a small number of DQC/empty slots after
        # the configured protocol rounds. Preserve complete protocol runs while
        # keeping the stricter completion requirement for the baselines.
        minimum_ratio = (
            0.0
            if manifest.get("partial_window")
            else (0.70 if protocol == "octopus" else 0.90)
        )
        minimum_blocks = math.ceil(ROUNDS[nodes] * (nodes - faults) * minimum_ratio)
        if throughput <= 0 or latency <= 0 or blocks < minimum_blocks:
            raise ValueError(
                f"Invalid result {summary}: tps={throughput}, latency={latency}, "
                f"blocks={blocks}, expected>={minimum_blocks}"
            )
        active_nodes = set(range(nodes)) - set(expected_faulty)
        resource_summary = run_root / "resources" / "summary.csv"
        if not resource_summary.is_file():
            summarize_resources(run_root / "resources")
        resources = aggregate_resources(run_root, active_nodes)
        relative = Path(campaign.name) / protocol / run_root.parent.name / run_root.name
        destination, reference = external_run_path(package, relative)
        copy_run(run_root, destination)
        records[key] = {
            "replicate_count": 1,
            "aggregation": (
                "partial_window_30m"
                if manifest.get("partial_window")
                else "single_run"
            ),
            "measurement_rounds": ROUNDS[nodes],
            "tx_size_bytes": 250,
            "aba_row_threshold": int(params.get("aba_row_threshold", 1)),
            "producer_space": int(params.get("producer_space", 51)),
            "throughput_tps_mean": throughput,
            "throughput_tps_sample_sd": "",
            "latency_ms_mean": latency,
            "latency_ms_sample_sd": "",
            "committed_blocks_mean": blocks,
            "committed_blocks_sample_sd": "",
            **resources,
            "source_campaigns": campaign.name,
            "packaged_runs": reference,
            "binary_sha256s": str(manifest.get("binary_sha256", "")),
        }

    provenance = package / "provenance" / "campaigns" / campaign.name
    for name in ("campaign.json", "topology-pre.csv", "topology-post.csv"):
        source = campaign / name
        if source.is_file():
            copy_checked(source, provenance / name)
    return records


def campaign_specs(download: Path, nodes: int) -> list[tuple[Path, set[tuple[int, str, int]]]]:
    fmax = (nodes - 1) // 3
    common = {
        (faults, protocol, batch)
        for faults in (0, fmax)
        for protocol in PROTOCOLS
        for batch in NEW_BATCHES
    }
    if nodes == 8:
        return [
            (download / "s8f0d-0812", {key for key in common if key[0] == 0}),
            (download / "s8fm-0812", {key for key in common if key[0] == fmax}),
        ]
    if nodes == 16:
        original_f0 = {
            key
            for key in common
            if key[0] == 0 and key != (0, "octopus", 1400) and key != (0, "octopus", 2200)
        }
        return [
            (download / "s16f0b-0812", original_f0),
            (download / "pull16c-0812", {(0, "octopus", 2200)}),
            (download / "s16rm-0812", {(fmax, "aleabft", 1400), (fmax, "dumbong", 1400), (fmax, "dumbong", 2200)}),
            (download / "s16ra-0812", {(fmax, "aleabft", 1800), (fmax, "aleabft", 2200)}),
            (download / "s16rf-0812", {(fmax, "dumbong", 1800), (fmax, "octopus", 1800), (fmax, "octopus", 2200)}),
            (download / "o16k0c-0811", {(0, "octopus", 1400)}),
            (download / "o16km-0811", {(fmax, "octopus", 1400)}),
        ]
    original_f0 = {
        key
        for key in common
        if key[0] == 0
        and key not in {
            (0, "octopus", 1400),
            (0, "octopus", 2200),
            (0, "aleabft", 2200),
            (0, "dumbong", 2200),
        }
    }
    return [
        (download / "s32f0-0812", original_f0),
        (download / "s32r0-0812", {(0, "dumbong", 2200)}),
        (download / "s32r1-0812", {(0, "aleabft", 2200)}),
        (download / "pull32-0812", {(0, "octopus", 2200)}),
        (download / "s32fm-0812", {
            (fmax, "aleabft", 1400),
            (fmax, "dumbong", 1400),
            (fmax, "dumbong", 2200),
        }),
        (download / "s32ma-0812", {
            (fmax, "aleabft", 1800),
            (fmax, "aleabft", 2200),
        }),
        (download / "s32mf-0812", {
            (fmax, "dumbong", 1800),
            (fmax, "octopus", 1800),
            (fmax, "octopus", 2200),
        }),
        (download / "o32k0b-0811", {(0, "octopus", 1400)}),
        (download / "o32km-0811", {(fmax, "octopus", 1400)}),
    ]


def update_package(root: Path, nodes: int) -> None:
    package = root / "paper" / "results" / f"all-n{nodes}-aliyun"
    download = root / "benchmark" / "download" / "aliyun"
    summary = package / "summary.csv"
    fields, old_rows = read_csv(summary)
    target_rows = {
        (int(row["faults"]), row["protocol"], int(row["batch_size"])): row
        for row in old_rows
        if row["protocol"] in PROTOCOLS
        and row.get("octopus_mode") != "root-only-best-case"
        and int(row["batch_size"]) in BATCHES
    }
    expected_all = {
        (faults, protocol, batch)
        for faults in (0, (nodes - 1) // 3)
        for protocol in PROTOCOLS
        for batch in BATCHES
    }
    old_expected = {key for key in expected_all if key[2] not in NEW_BATCHES}
    if not old_expected <= set(target_rows):
        raise ValueError(f"Missing retained points in {summary}: {sorted(old_expected - set(target_rows))}")

    records: dict[tuple[int, str, int], dict[str, object]] = {}
    for campaign, expected in campaign_specs(download, nodes):
        if not campaign.is_dir():
            raise FileNotFoundError(campaign)
        parsed = parse_campaign(campaign, package, nodes=nodes, expected=expected)
        if set(parsed) != expected:
            raise ValueError(f"Incomplete {campaign}: missing={sorted(expected - set(parsed))}")
        overlap = set(records) & set(parsed)
        if overlap:
            raise ValueError(f"Duplicate focused points: {sorted(overlap)}")
        records.update(parsed)

    for key, values in records.items():
        template_key = (key[0], key[1], 1000)
        row = dict(target_rows[template_key])
        row["batch_size"] = str(key[2])
        row.update({name: str(value) for name, value in values.items()})
        target_rows[key] = row
    if set(target_rows) != expected_all:
        raise ValueError(f"Final matrix mismatch n={nodes}: missing={sorted(expected_all - set(target_rows))}")

    protocol_order = {"aleabft": 0, "dumbong": 1, "octopus": 2}
    rows = [
        target_rows[key]
        for key in sorted(target_rows, key=lambda value: (protocol_order[value[1]], value[0], value[2]))
    ]
    atomic_csv(summary, fields, rows)
    for definition in (
        root / "benchmark" / "experiments" / "wan8-six-point-missing-runs-v1.json",
        root / "benchmark" / "experiments" / "wan8-six-point-missing-runs-n32-v1.json",
        root / "benchmark" / "experiments" / "wan8-six-point-n16-extended-retries-v1.json",
        root / "benchmark" / "experiments" / "wan8-octopus-priority-pull-b2200-v1.json",
        root / "benchmark" / "experiments" / "wan8-octopus-priority-pull-b2200-n32-v1.json",
    ):
        destination = package / "provenance" / "experiment-definitions" / definition.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(definition, destination)

    manifest_path = package / "package-manifest.json"
    references = {
        value
        for row in rows
        for value in row.get("packaged_runs", "").split(";")
        if value
    }
    run_count = sum((package / value / "manifest.json").is_file() for value in references)
    files = [path for path in package.rglob("*") if path.is_file() and path != manifest_path]
    atomic_json(
        manifest_path,
        {
            "schema_version": 1,
            "package": package.name,
            "counts": {
                "curve_points": len(rows),
                "summary_rows": len(rows),
                "plotted_curve_points": len(rows),
                "runs": run_count,
                "curve_points_with_packaged_runs": sum(bool(row.get("packaged_runs")) for row in rows),
            },
            "file_count_before_manifest": len(files),
            "total_bytes_before_manifest": sum(path.stat().st_size for path in files),
        },
    )
    print(f"Updated n={nodes}: {len(rows)} points, {run_count} external run logs")


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    for nodes in (8, 16, 32):
        update_package(root, nodes)


if __name__ == "__main__":
    main()
