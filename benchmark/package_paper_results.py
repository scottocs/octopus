#!/usr/bin/env python3
"""Build compact paper-result packages and separate run-log bundles.

The packager copies only runs referenced by the final figures and their explicit
replicate source files. Original benchmark/download trees are never moved or
deleted. Result packages contain summaries, figures, and provenance; detailed
run artifacts are written under a sibling ``run-logs`` root.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from statistics import mean


EXPECTED_BATCHES = (200, 400, 600, 800, 1000, 1200)
PROTOCOLS = ("octopus", "dumbong", "aleabft")
PACK_NAMES = (
    "octopus-local",
    "octopus-parameter",
    "all-n8-aliyun",
    "all-n16-aliyun",
    "all-n32-aliyun",
)
WAN_PARAMETER_CAMPAIGNS = (
    "pa8f0r1d",
    "pa8f2r1b",
    "pa16f0r1b",
    "pa16f5r1",
    "pa32f0lr1b",
    "pa32f10lr1",
    "pa32f0hr1",
    "pa32f10hr1",
)

BLOCK_RE = re.compile(r"Avg committed blocks:\s*([\d,]+)")
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")


@dataclass(frozen=True)
class RunSource:
    summary: Path
    replicate: str
    plotted_curve: str


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def copy_file(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise FileNotFoundError(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def normalized_path(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def required_match(pattern: re.Pattern[str], text: str, source: Path) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing metric {pattern.pattern!r} in {source}")
    return match.group(1).replace(",", "")


def aggregate_resources(run_root: Path) -> dict[str, float | int]:
    summary = run_root / "resources" / "summary.csv"
    if not summary.is_file():
        return {
            "resource_nodes": 0,
            "process_cpu_mean_percent": 0.0,
            "system_cpu_mean_percent": 0.0,
            "tx_mean_mbps": 0.0,
            "tx_max_mbps": 0.0,
            "rx_mean_mbps": 0.0,
            "rx_max_mbps": 0.0,
            "tx_gib_total": 0.0,
            "rx_gib_total": 0.0,
            "max_rss_mib": 0.0,
            "tcp_retransmits_total": 0,
        }
    rows = read_csv(summary)
    numeric = lambda key: [float(row[key]) for row in rows]
    return {
        "resource_nodes": len(rows),
        "process_cpu_mean_percent": mean(numeric("process_cpu_mean_percent")),
        "system_cpu_mean_percent": mean(numeric("system_cpu_mean_percent")),
        "tx_mean_mbps": mean(numeric("tx_mean_mbps")),
        "tx_max_mbps": max(numeric("tx_max_mbps")),
        "rx_mean_mbps": mean(numeric("rx_mean_mbps")),
        "rx_max_mbps": max(numeric("rx_max_mbps")),
        "tx_gib_total": sum(numeric("tx_gib")),
        "rx_gib_total": sum(numeric("rx_gib")),
        "max_rss_mib": max(numeric("max_rss_mib")),
        "tcp_retransmits_total": round(sum(numeric("tcp_retransmits_delta"))),
    }


def copy_campaign_provenance(campaign_root: Path, package: Path) -> None:
    destination = package / "provenance" / "campaigns" / campaign_root.name
    for name in ("campaign.json", "topology-pre.csv", "topology-post.csv"):
        source = campaign_root / name
        if source.is_file():
            copy_file(source, destination / name)


def copy_cloud_run(
    source: RunSource, package: Path, run_log_package: Path
) -> dict[str, object]:
    summary = source.summary.resolve()
    if summary.name != "summary.txt" or summary.parent.name != "results":
        raise ValueError(f"Unexpected summary path: {summary}")
    run_root = summary.parents[1]
    config_root = run_root.parent
    protocol_root = config_root.parent
    campaign_root = protocol_root.parent
    if protocol_root.name not in PROTOCOLS:
        raise ValueError(f"Unexpected protocol directory in {summary}")
    manifest_file = run_root / "manifest.json"
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if manifest.get("status") != "complete":
        raise ValueError(f"Run is not complete: {manifest_file}")
    parameters = manifest["parameters"]
    relative_run = Path(
        campaign_root.name, protocol_root.name, config_root.name, run_root.name
    )
    destination = run_log_package / relative_run
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(run_root, destination, copy_function=shutil.copy2)
    copy_campaign_provenance(campaign_root, package)

    summary_text = summary.read_text(encoding="utf-8", errors="replace")
    raw_nodes = parameters["nodes"]
    nodes = max(raw_nodes) if isinstance(raw_nodes, list) else int(raw_nodes)
    resources = aggregate_resources(run_root)
    return {
        "replicate": source.replicate,
        "plotted_curve": source.plotted_curve,
        "nodes": nodes,
        "faults": int(parameters["faults"]),
        "fault_mode": "f=0" if int(parameters["faults"]) == 0 else "f=max",
        "protocol": str(parameters["protocol"]),
        "batch_size": int(parameters["batch_size"]),
        "round": int(parameters["round"]),
        "tx_size": int(parameters["tx_size"]),
        "aba_row_threshold": int(parameters.get("aba_row_threshold", 1)),
        "producer_space": int(parameters.get("producer_space", 51)),
        "octopus_root_only_best_case": bool(
            parameters.get("octopus_root_only_best_case", False)
        ),
        "throughput_tps": int(required_match(TPS_RE, summary_text, summary)),
        "latency_ms": float(required_match(LATENCY_RE, summary_text, summary)),
        "committed_blocks": int(required_match(BLOCK_RE, summary_text, summary)),
        "binary_sha256": str(manifest.get("binary_sha256", "")),
        "source_campaign": campaign_root.name,
        "source_run": str(run_root),
        "packaged_run": Path(
            "..", "..", "run-logs", package.name, relative_run
        ).as_posix(),
        **resources,
    }


def select_cloud_sources(
    nodes: int,
    curve_rows: list[dict[str, str]],
    f0_replicates: list[dict[str, str]],
    rootbest_replicates: list[dict[str, str]],
) -> list[RunSource]:
    selected: dict[str, RunSource] = {}

    def add(summary_value: str, replicate: str, curve: str) -> None:
        summary = Path(summary_value)
        if not summary.is_absolute():
            raise ValueError(f"Cloud source path must be absolute: {summary_value}")
        key = normalized_path(summary)
        selected[key] = RunSource(summary, replicate, curve)

    for row in curve_rows:
        if int(row["nodes"]) != nodes:
            continue
        if row["source_campaign"].startswith("mean-of-3-"):
            continue
        add(row["source"], "single", row["curve"])
    for row in f0_replicates:
        if int(row["nodes"]) == nodes:
            add(row["source"], row["replicate"], "octopus-f0-mean-input")
    for row in rootbest_replicates:
        if int(row["nodes"]) == nodes:
            add(row["source"], row["replicate"], "octopus-rootbest-mean-input")
    return [selected[key] for key in sorted(selected)]


def validate_curve_rows(rows: list[dict[str, str]], nodes: int) -> None:
    selected = [row for row in rows if int(row["nodes"]) == nodes]
    if len(selected) != 42:
        raise ValueError(f"n={nodes} curve data has {len(selected)} rows, expected 42")
    keys = {
        (
            row["curve"],
            int(row["faults"]),
            row["protocol"],
            int(row["batch_size"]),
        )
        for row in selected
    }
    expected = {
        ("baseline", faults, protocol, batch)
        for faults in (0, (nodes - 1) // 3)
        for protocol in PROTOCOLS
        for batch in EXPECTED_BATCHES
    } | {
        ("octopus-root-only-best-case", 0, "octopus", batch)
        for batch in EXPECTED_BATCHES
    }
    if keys != expected:
        raise ValueError(
            f"n={nodes} curve identity mismatch: "
            f"missing={sorted(expected - keys)}, extra={sorted(keys - expected)}"
        )


def cloud_readme(nodes: int, run_count: int) -> str:
    max_faults = (nodes - 1) // 3
    return f"""# All n={nodes} Alibaba Cloud WAN8 results

This package is the complete provenance bundle for the seven-curve
Latency-Throughput figure in `figures/`. It contains all plotted Octopus,
Dumbo-NG, and Alea-BFT points for `f=0` and `f=max={max_faults}`, plus the
Octopus root-only best-case curve.

## Experimental setting

- Eight geographically dispersed Alibaba Cloud regions: Virginia, Silicon
  Valley, Frankfurt, Dubai, Tokyo, Hong Kong, Singapore, and Jakarta.
- Logical committee size: `n={nodes}`; maximum silent faults: `f={max_faults}`.
  Silent fault processes do no work and are not allocated ECS instances.
- ECS: 2 vCPU, 4 GiB RAM, 100 Mbps public egress, pay-as-you-go.
- Transaction size: 250 bytes; batch sizes: 200, 400, 600, 800, 1000, 1200.
- Octopus uses `aba_row_threshold=10` and `producer_space=30`.
- Every run preserves its exact measurement-window length in its manifest and
  node YAML. The package and curves do not split results by round count because
  round controls measurement duration rather than the protocol configuration.
- CPU, memory, bandwidth, and TCP telemetry are sampled per node under each
  run's `resources/` directory.

## Aggregation and files

- `curve-data.csv`: exactly 42 plotted points (7 curves x 6 batch sizes).
- `all-runs.csv`: {run_count} underlying independent runs and resource totals.
- `octopus-*-replicates.csv`: retained three-run Octopus inputs when present.
- Octopus three-run points use the arithmetic mean of the three retained runs;
  sample standard deviations are in the corresponding means CSV.
- `../../run-logs/all-n{nodes}-aliyun`: exact run manifest, node YAML, every node
  log, statistics, results, per-node resource CSV, and resource plots.
- `provenance/campaigns/`: campaign manifest and pre/post WAN topology probes.
- `provenance/experiment-definitions/`: matrix or source-selector definitions.

All source runs passed the benchmark parser's completion and consistency
checks before packaging.
"""


def package_cloud(
    benchmark_root: Path,
    package: Path,
    nodes: int,
    plot_dir: Path,
    curve_csv: Path,
    definitions: list[Path],
    run_log_package: Path,
) -> dict[str, int]:
    curve_rows_all = read_csv(curve_csv)
    validate_curve_rows(curve_rows_all, nodes)
    curve_rows = [row for row in curve_rows_all if int(row["nodes"]) == nodes]

    shared_plot = benchmark_root / "plots" / "aliyun-latency-tps-seven-curves"
    f0_raw_file = shared_plot / "octopus-f0-three-runs-data.csv"
    f0_mean_file = shared_plot / "octopus-f0-three-run-means.csv"
    root_raw_file = shared_plot / "octopus-rootbest-three-runs-data.csv"
    root_mean_file = shared_plot / "octopus-rootbest-three-run-means.csv"
    f0_raw = read_csv(f0_raw_file) if nodes in {8, 16} else []
    root_raw = read_csv(root_raw_file) if nodes in {8, 16} else []
    sources = select_cloud_sources(nodes, curve_rows, f0_raw, root_raw)

    run_rows = [
        copy_cloud_run(source, package, run_log_package) for source in sources
    ]
    run_rows.sort(
        key=lambda row: (
            str(row["protocol"]),
            int(row["faults"]),
            bool(row["octopus_root_only_best_case"]),
            int(row["batch_size"]),
            str(row["replicate"]),
        )
    )
    run_fields = list(run_rows[0])
    write_csv(package / "all-runs.csv", run_rows, run_fields)
    write_csv(package / "curve-data.csv", curve_rows, list(curve_rows[0]))

    if nodes in {8, 16}:
        selected_f0_raw = [row for row in f0_raw if int(row["nodes"]) == nodes]
        selected_f0_mean = [
            row for row in read_csv(f0_mean_file) if int(row["nodes"]) == nodes
        ]
        selected_root_raw = [row for row in root_raw if int(row["nodes"]) == nodes]
        selected_root_mean = [
            row for row in read_csv(root_mean_file) if int(row["nodes"]) == nodes
        ]
        write_csv(
            package / "octopus-f0-replicates.csv",
            selected_f0_raw,
            list(selected_f0_raw[0]),
        )
        write_csv(
            package / "octopus-f0-means.csv",
            selected_f0_mean,
            list(selected_f0_mean[0]),
        )
        write_csv(
            package / "octopus-rootbest-replicates.csv",
            selected_root_raw,
            list(selected_root_raw[0]),
        )
        write_csv(
            package / "octopus-rootbest-means.csv",
            selected_root_mean,
            list(selected_root_mean[0]),
        )

    for suffix in (".png", ".pdf"):
        copy_file(
            plot_dir / f"latency-tps-seven-curves-n{nodes}{suffix}",
            package / "figures" / f"latency-tps-seven-curves-n{nodes}{suffix}",
        )
    for definition in definitions:
        copy_file(
            definition,
            package / "provenance" / "experiment-definitions" / definition.name,
        )
    example_settings = benchmark_root / "settings.aliyun.example.json"
    if example_settings.is_file():
        copy_file(
            example_settings,
            package / "provenance" / "experiment-definitions" / example_settings.name,
        )
    (package / "README.md").write_text(
        cloud_readme(nodes, len(run_rows)), encoding="utf-8"
    )
    return {"curve_points": len(curve_rows), "runs": len(run_rows)}


def package_local(
    benchmark_root: Path, package: Path, run_log_package: Path
) -> dict[str, int]:
    study = benchmark_root / "plots" / "octopus-n16-parameter-study-v1"
    raw_rows = read_csv(study / "raw-runs.csv")
    if len(raw_rows) != 108 or any(row["valid"].lower() != "true" for row in raw_rows):
        raise ValueError("Local parameter study must contain 108 valid runs")
    for source in study.iterdir():
        if source.is_file():
            copy_file(source, package / source.name)
    definition = benchmark_root / "experiments" / "octopus-local-parameter-study-v1.json"
    copy_file(definition, package / "experiment-definition.json")

    source_rows = []
    seen = set()
    for row in raw_rows:
        relative = Path(row["config_dir"].replace("\\", os.sep))
        source = (benchmark_root / relative).resolve()
        if not source.is_dir():
            raise FileNotFoundError(source)
        if source.name in seen:
            raise ValueError(f"Duplicate local run directory name: {source.name}")
        seen.add(source.name)
        destination = run_log_package / source.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination, copy_function=shutil.copy2)
        source_rows.append(
            {
                "replicate": int(row["replicate"]),
                "faults": int(row["faults"]),
                "aba_row_threshold": int(row["aba_row_threshold"]),
                "producer_space": int(row["producer_space"]),
                "source_run": str(source),
                "packaged_run": Path(
                    "..", "..", "run-logs", package.name, source.name
                ).as_posix(),
            }
        )
    write_csv(
        package / "source-index.csv",
        source_rows,
        list(source_rows[0]),
    )
    return {"parameter_points": 36, "runs": len(raw_rows)}


def package_wan_parameter(benchmark_root: Path, package: Path) -> dict[str, int]:
    """Package the validated 72-point WAN screen without embedding run logs."""
    study = benchmark_root / "plots" / "aliyun-octopus-parameter-ablation-v1"
    file_map = {
        "raw-runs.csv": "summary.csv",
        "per-fault-selection.csv": "per-fault-selection.csv",
        "robust-selection.csv": "robust-selection.csv",
        "pareto-front.csv": "pareto-front.csv",
        "throughput-heatmaps.pdf": "throughput-heatmaps.pdf",
        "throughput-heatmaps.png": "throughput-heatmaps.png",
        "latency-heatmaps.pdf": "latency-heatmaps.pdf",
        "latency-heatmaps.png": "latency-heatmaps.png",
        "README.md": "README.md",
    }
    for source_name, destination_name in file_map.items():
        copy_file(study / source_name, package / destination_name)
    readme = package / "README.md"
    readme_text = readme.read_text(encoding="utf-8")
    readme_text = readme_text.replace(
        "Validated 72 unique points; minimum completion ratio: 94.19%.\n",
        "Validated 72 unique points; minimum completion ratio: 94.19%.\n\n"
        "This compact package excludes detailed per-node run logs; source "
        "campaigns remain under `benchmark/download/aliyun/`.\n",
    ).replace("`raw-runs.csv`", "`summary.csv`")
    readme.write_text(readme_text, encoding="utf-8")

    definition_dir = package / "provenance" / "experiment-definitions"
    for name in (
        "wan8-octopus-parameter-ablation-n8-n16-r100-v1.json",
        "wan8-octopus-parameter-ablation-n32-r50-v1.json",
        "wan8-octopus-parameter-ablation-plan-v1.md",
    ):
        copy_file(benchmark_root / "experiments" / name, definition_dir / name)
    settings = benchmark_root / "settings.aliyun.example.json"
    if settings.is_file():
        copy_file(settings, definition_dir / settings.name)

    for campaign_id in WAN_PARAMETER_CAMPAIGNS:
        campaign = benchmark_root / "download" / "aliyun" / campaign_id
        destination = package / "provenance" / "campaigns" / campaign_id
        for name in ("campaign.json", "topology-pre.csv", "topology-post.csv"):
            source = campaign / name
            if source.is_file():
                copy_file(source, destination / name)
    return {
        "parameter_points": 72,
        "campaigns": len(WAN_PARAMETER_CAMPAIGNS),
        "packaged_run_logs": 0,
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def finalize_package(package: Path, counts: dict[str, int]) -> None:
    files = sorted(
        path
        for path in package.rglob("*")
        if path.is_file()
        and path.name not in {"checksums.csv", "package-manifest.json"}
    )
    manifest = {
        "schema_version": 1,
        "package": package.name,
        "counts": counts,
        "file_count_before_manifest": len(files),
        "total_bytes_before_manifest": sum(path.stat().st_size for path in files),
    }
    (package / "package-manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    checksum_rows = []
    for path in sorted(
        path
        for path in package.rglob("*")
        if path.is_file() and path.name != "checksums.csv"
    ):
        checksum_rows.append(
            {
                "sha256": sha256_file(path),
                "path": str(path.relative_to(package)).replace("\\", "/"),
                "bytes": path.stat().st_size,
            }
        )
    write_csv(
        package / "checksums.csv",
        checksum_rows,
        ["sha256", "path", "bytes"],
    )


def parse_args() -> argparse.Namespace:
    benchmark_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-root", type=Path, default=benchmark_root)
    parser.add_argument("--output-root", type=Path, default=benchmark_root / "results")
    parser.add_argument(
        "--run-log-root",
        type=Path,
        help="Separate run-log root (default: sibling run-logs directory).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    benchmark_root = args.benchmark_root.resolve()
    output_root = args.output_root.resolve()
    run_log_root = (
        args.run_log_root.resolve()
        if args.run_log_root
        else (output_root.parent / "run-logs").resolve()
    )
    if output_root.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing result root: {output_root}"
        )
    if run_log_root.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing run-log root: {run_log_root}"
        )
    output_root.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix="paper-results-", dir=str(output_root.parent))
    )
    log_staging = Path(
        tempfile.mkdtemp(prefix="paper-run-logs-", dir=str(output_root.parent))
    )
    try:
        local_counts = package_local(
            benchmark_root,
            staging / "octopus-local",
            log_staging / "octopus-local",
        )
        parameter_counts = package_wan_parameter(
            benchmark_root, staging / "octopus-parameter"
        )
        shared_plot = benchmark_root / "plots" / "aliyun-latency-tps-seven-curves"
        n32_plot = benchmark_root / "plots" / "aliyun-latency-tps-seven-curves-n32"
        cloud_specs = {
            8: {
                "package": "all-n8-aliyun",
                "plot": shared_plot,
                "curve": shared_plot / "latency-tps-seven-curves-data.csv",
                "definitions": [
                    benchmark_root / "experiments" / "octopus-f0-three-run-sources.json",
                    benchmark_root / "experiments" / "octopus-rootbest-three-run-sources.json",
                ],
            },
            16: {
                "package": "all-n16-aliyun",
                "plot": shared_plot,
                "curve": shared_plot / "latency-tps-seven-curves-data.csv",
                "definitions": [
                    benchmark_root / "experiments" / "octopus-f0-three-run-sources.json",
                    benchmark_root / "experiments" / "octopus-rootbest-three-run-sources.json",
                ],
            },
            32: {
                "package": "all-n32-aliyun",
                "plot": n32_plot,
                "curve": n32_plot / "latency-tps-seven-curves-data.csv",
                "definitions": [
                    benchmark_root / "experiments" / "wan8-n32-completion-v1.json",
                    benchmark_root / "experiments" / "wan8-n32-resume-v2.json",
                    benchmark_root / "experiments" / "wan8-n32-remaining-r50-v1.json",
                ],
            },
        }
        all_counts = {
            "octopus-local": local_counts,
            "octopus-parameter": parameter_counts,
        }
        for nodes, spec in cloud_specs.items():
            all_counts[spec["package"]] = package_cloud(
                benchmark_root,
                staging / spec["package"],
                nodes,
                spec["plot"],
                spec["curve"],
                spec["definitions"],
                log_staging / spec["package"],
            )
        for name in PACK_NAMES:
            finalize_package(staging / name, all_counts[name])
            if "runs" in all_counts[name]:
                finalize_package(
                    log_staging / name,
                    {"runs": all_counts[name]["runs"]},
                )
        staging.rename(output_root)
        log_staging.rename(run_log_root)
    except BaseException:
        print(
            "Packaging failed; staging retained for inspection: "
            f"{staging}, {log_staging}"
        )
        raise
    print(json.dumps(all_counts, indent=2))
    print(f"Created {output_root}")
    print(f"Created {run_log_root}")


if __name__ == "__main__":
    main()
