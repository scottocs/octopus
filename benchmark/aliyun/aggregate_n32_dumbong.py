#!/usr/bin/env python3
"""Aggregate explicit raw Dumbo-NG n=32 replicates into a paper package.

The source plan selects every contributing raw run by campaign directory and
one-based run index. A scalar copied from an older summary is never treated as
a replicate. Optional replicates are skipped only when at least one of their
declared raw campaign directories is absent; an existing but incomplete
replicate is an error.
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import math
import os
import re
import shutil
import tempfile
import warnings
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, stdev


TARGET_NODES = 32
TARGET_PROTOCOL = "dumbong"
TARGET_FAULTS = (0, 10)
TARGET_BATCHES = (200, 400, 600, 800, 1000)
TARGET_TX_SIZE = 250
TARGET_FAULTY_NODES = {
    0: (),
    10: (0, 1, 2, 3, 4, 5, 6, 7, 8, 12),
}

PROTOCOL_RE = re.compile(r"Protocol:\s*(\S+)")
NODE_RE = re.compile(r"Committee size:\s*(\d+)\s+nodes")
FAULT_RE = re.compile(r"Faults:\s*(\d+)\s+nodes")
BLOCK_RE = re.compile(r"Avg committed blocks:\s*([\d,]+)")
TPS_RE = re.compile(r"Throughput:\s*([\d,]+)\s+tx/s")
LATENCY_RE = re.compile(r"Latency:\s*([\d,]+(?:\.\d+)?)\s+ms")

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

PERFORMANCE_FIELDS = {
    "throughput_tps_mean": ("throughput_tps", "throughput_tps_sample_sd"),
    "latency_ms_mean": ("latency_ms", "latency_ms_sample_sd"),
    "committed_blocks_mean": (
        "committed_blocks",
        "committed_blocks_sample_sd",
    ),
}


@dataclass(frozen=True)
class RawRun:
    replicate_id: str
    nodes: int
    faults: int
    batch_size: int
    measurement_rounds: int
    throughput_tps: int
    latency_ms: float
    committed_blocks: int
    resources: dict[str, float]
    active_resource_nodes: int
    binary_sha256: str
    campaign_root: Path
    run_root: Path
    source_campaign: str
    packaged_run: str

    @property
    def key(self) -> tuple[int, int]:
        return self.faults, self.batch_size


@dataclass(frozen=True)
class AggregationResult:
    records: tuple[RawRun, ...]
    included_replicates: tuple[str, ...]
    skipped_replicates: tuple[str, ...]


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader.fieldnames), list(reader)


def _required_match(
    pattern: re.Pattern[str], text: str, field: str, path: Path
) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Missing {field} in {path}")
    return match.group(1).replace(",", "")


def _node_count(parameters: dict[str, object]) -> int:
    raw = parameters.get("nodes")
    if isinstance(raw, list):
        if not raw:
            raise ValueError("manifest parameters.nodes is empty")
        return max(int(value) for value in raw)
    return int(raw)


def _finite_number(row: dict[str, str], field: str, path: Path) -> float:
    try:
        value = float(row[field])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"Invalid resource field {field!r} in {path}") from error
    if not math.isfinite(value) or value < 0:
        raise ValueError(
            f"Resource field {field!r} must be finite and non-negative in {path}"
        )
    return value


def _aggregate_resources(
    run_root: Path, expected_node_ids: set[int]
) -> dict[str, object]:
    path = run_root / "resources" / "summary.csv"
    _, rows = _read_csv(path)
    try:
        node_ids = [int(row.get("node_id", "")) for row in rows]
    except ValueError as error:
        raise ValueError(f"Resource node IDs must be integers in {path}") from error
    if len(rows) != len(expected_node_ids):
        raise ValueError(
            f"Expected telemetry for {len(expected_node_ids)} active nodes in {path}; "
            f"found {len(rows)}"
        )
    if set(node_ids) != expected_node_ids or len(node_ids) != len(set(node_ids)):
        raise ValueError(
            f"Resource node IDs do not match the active committee in {path}: "
            f"found={sorted(set(node_ids))}, expected={sorted(expected_node_ids)}"
        )

    result: dict[str, object] = {"active_resource_nodes": len(rows)}
    for output_field, (input_field, reduction) in RESOURCE_FIELDS.items():
        values = [_finite_number(row, input_field, path) for row in rows]
        if reduction == "mean":
            result[output_field] = mean(values)
        elif reduction == "max":
            result[output_field] = max(values)
        else:
            result[output_field] = sum(values)
    return result


def _validate_parameters(
    parameters: dict[str, object], summary: Path, expected_round: int | None
) -> tuple[int, int, int, int]:
    nodes = _node_count(parameters)
    faults = int(parameters.get("faults", -1))
    batch_size = int(parameters.get("batch_size", -1))
    rounds = int(parameters.get("round", 0))
    faulty_nodes = tuple(
        sorted(int(value) for value in parameters.get("faulty_nodes", []))
    )
    checks = {
        "nodes": (nodes, TARGET_NODES),
        "protocol": (
            str(parameters.get("protocol", "")).lower(),
            TARGET_PROTOCOL,
        ),
        "faults": (faults, faults if faults in TARGET_FAULTS else "0 or 10"),
        "batch_size": (
            batch_size,
            batch_size if batch_size in TARGET_BATCHES else "200..1000",
        ),
        "tx_size": (int(parameters.get("tx_size", 0)), TARGET_TX_SIZE),
        "aba_row_threshold": (int(parameters.get("aba_row_threshold", 1)), 1),
        "producer_space": (int(parameters.get("producer_space", 51)), 51),
        "use_threshold_crypto": (
            bool(parameters.get("use_threshold_crypto", True)),
            True,
        ),
        "octopus_root_only_best_case": (
            bool(parameters.get("octopus_root_only_best_case", False)),
            False,
        ),
        "faulty_nodes": (faulty_nodes, TARGET_FAULTY_NODES.get(faults, ())),
    }
    if expected_round is not None:
        checks["round"] = (rounds, expected_round)
    bad = [
        f"{name}={actual!r} (expected {expected!r})"
        for name, (actual, expected) in checks.items()
        if actual != expected
    ]
    if rounds <= 0:
        bad.append(f"round={rounds!r} (expected a positive integer)")
    if bad:
        raise ValueError(
            f"Unexpected Dumbo-NG configuration in {summary}: " + "; ".join(bad)
        )
    return nodes, faults, batch_size, rounds


def _parse_run(
    summary: Path,
    campaign_root: Path,
    replicate_id: str,
    expected_round: int | None,
) -> RawRun:
    run_root = summary.parents[1]
    manifest_path = run_root / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"Missing run manifest next to {summary}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("status") != "complete":
        raise ValueError(f"Selected run is not complete: {manifest_path}")
    parameters = dict(manifest.get("parameters") or {})
    nodes, faults, batch_size, rounds = _validate_parameters(
        parameters, summary, expected_round
    )

    text = summary.read_text(encoding="utf-8", errors="replace")
    summary_identity = (
        int(_required_match(NODE_RE, text, "committee size", summary)),
        int(_required_match(FAULT_RE, text, "fault count", summary)),
        _required_match(PROTOCOL_RE, text, "protocol", summary).lower(),
    )
    manifest_identity = (nodes, faults, TARGET_PROTOCOL)
    if summary_identity != manifest_identity:
        raise ValueError(
            f"Summary/manifest identity mismatch in {summary}: "
            f"summary={summary_identity}, manifest={manifest_identity}"
        )

    throughput = int(_required_match(TPS_RE, text, "throughput", summary))
    latency = float(_required_match(LATENCY_RE, text, "latency", summary))
    blocks = int(_required_match(BLOCK_RE, text, "committed blocks", summary))
    expected_blocks = rounds * (nodes - faults)
    if throughput <= 0 or latency <= 0:
        raise ValueError(f"Throughput and latency must be positive in {summary}")
    if blocks != expected_blocks:
        raise ValueError(
            f"Unexpected Dumbo-NG completion count in {summary}: "
            f"{blocks}, expected {expected_blocks}"
        )

    resource_values = _aggregate_resources(
        run_root,
        set(range(nodes)) - set(TARGET_FAULTY_NODES[faults]),
    )
    relative_run = run_root.relative_to(campaign_root)
    packaged_run = Path("runs") / campaign_root.name / relative_run
    return RawRun(
        replicate_id=replicate_id,
        nodes=nodes,
        faults=faults,
        batch_size=batch_size,
        measurement_rounds=rounds,
        throughput_tps=throughput,
        latency_ms=latency,
        committed_blocks=blocks,
        resources={
            field: float(resource_values[field]) for field in RESOURCE_FIELDS
        },
        active_resource_nodes=int(resource_values["active_resource_nodes"]),
        binary_sha256=str(manifest.get("binary_sha256", "")),
        campaign_root=campaign_root.resolve(),
        run_root=run_root.resolve(),
        source_campaign=campaign_root.name,
        packaged_run=str(packaged_run).replace("\\", "/"),
    )


def _campaign_path(value: object, benchmark_root: Path) -> Path:
    path = Path(str(value))
    return path.resolve() if path.is_absolute() else (benchmark_root / path).resolve()


def _source_campaign_path(
    source: dict[str, object],
    benchmark_root: Path,
    source_overrides: dict[str, Path],
) -> Path:
    source_id = str(source.get("source_id", "")).strip()
    if source_id and source_id in source_overrides:
        return _campaign_path(source_overrides[source_id], benchmark_root)
    return _campaign_path(source.get("campaign_dir"), benchmark_root)


def _load_replicate(
    replicate: dict[str, object],
    benchmark_root: Path,
    source_overrides: dict[str, Path],
) -> tuple[RawRun, ...] | None:
    replicate_id = str(replicate.get("id", "")).strip()
    if not replicate_id:
        raise ValueError("Every source-plan replicate needs a non-empty id")
    sources = list(replicate.get("sources") or [])
    if not sources:
        raise ValueError(f"Replicate {replicate_id} has no sources")

    missing_campaigns = [
        _source_campaign_path(source, benchmark_root, source_overrides)
        for source in sources
        if not _source_campaign_path(
            source, benchmark_root, source_overrides
        ).is_dir()
    ]
    if missing_campaigns:
        if bool(replicate.get("optional", False)):
            warnings.warn(
                f"Skipping optional replicate {replicate_id}; raw campaign(s) "
                f"not found: {', '.join(str(path) for path in missing_campaigns)}",
                RuntimeWarning,
                stacklevel=2,
            )
            return None
        raise FileNotFoundError(
            f"Required replicate {replicate_id} is missing raw campaign(s): "
            + ", ".join(str(path) for path in missing_campaigns)
        )

    selected: dict[tuple[int, int], RawRun] = {}
    for source in sources:
        campaign = _source_campaign_path(
            source, benchmark_root, source_overrides
        )
        run_index = int(source.get("run_index", 0))
        if run_index <= 0:
            raise ValueError(
                f"Replicate {replicate_id} needs one-based run_index values"
            )
        source_faults = {
            int(value) for value in source.get("faults", TARGET_FAULTS)
        }
        source_batches = {
            int(value) for value in source.get("batches", TARGET_BATCHES)
        }
        expected_round = source.get("round")
        expected_round = int(expected_round) if expected_round is not None else None
        matches = 0
        for summary in sorted(campaign.glob("**/run-*/results/summary.txt")):
            manifest_path = summary.parents[1] / "manifest.json"
            if not manifest_path.is_file():
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if int(manifest.get("run_index", -1)) + 1 != run_index:
                continue
            parameters = dict(manifest.get("parameters") or {})
            try:
                nodes = _node_count(parameters)
                faults = int(parameters.get("faults", -1))
                batch = int(parameters.get("batch_size", -1))
            except (TypeError, ValueError):
                continue
            if (
                nodes != TARGET_NODES
                or str(parameters.get("protocol", "")).lower() != TARGET_PROTOCOL
                or faults not in source_faults
                or batch not in source_batches
            ):
                continue
            record = _parse_run(summary, campaign, replicate_id, expected_round)
            if record.key in selected:
                raise ValueError(
                    f"Replicate {replicate_id} selects {record.key} more than once"
                )
            selected[record.key] = record
            matches += 1
        if matches == 0:
            raise ValueError(
                f"Source {campaign} run_index={run_index} selected no target runs"
            )

    expected = {
        (faults, batch) for faults in TARGET_FAULTS for batch in TARGET_BATCHES
    }
    if set(selected) != expected:
        missing = sorted(expected - set(selected))
        unexpected = sorted(set(selected) - expected)
        raise ValueError(
            f"Replicate {replicate_id} does not exactly cover the n=32 Dumbo-NG "
            f"grid; missing={missing}, unexpected={unexpected}"
        )
    return tuple(selected[key] for key in sorted(expected))


def load_aggregation(
    source_plan: Path,
    benchmark_root: Path,
    *,
    source_overrides: dict[str, Path] | None = None,
) -> AggregationResult:
    raw = json.loads(source_plan.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1:
        raise ValueError("Dumbo-NG source plan schema_version must be 1")
    replicates = list(raw.get("replicates") or [])
    if len(replicates) not in {2, 3}:
        raise ValueError("Dumbo-NG source plan must declare two or three replicates")

    records: list[RawRun] = []
    included: list[str] = []
    skipped: list[str] = []
    seen_ids: set[str] = set()
    overrides = dict(source_overrides or {})
    for replicate in replicates:
        replicate_id = str(replicate.get("id", "")).strip()
        if replicate_id in seen_ids:
            raise ValueError(f"Duplicate replicate id: {replicate_id}")
        seen_ids.add(replicate_id)
        loaded = _load_replicate(replicate, benchmark_root, overrides)
        if loaded is None:
            skipped.append(replicate_id)
        else:
            included.append(replicate_id)
            records.extend(loaded)

    if len(included) not in {2, 3}:
        raise ValueError(
            f"Need two or three complete raw replicates; found {len(included)}"
        )
    return AggregationResult(tuple(records), tuple(included), tuple(skipped))


def _format_number(value: float, digits: int) -> str:
    rounded = f"{value:.{digits}f}".rstrip("0").rstrip(".")
    return "0" if rounded in {"", "-0"} else rounded


def update_summary_rows(
    rows: list[dict[str, str]], result: AggregationResult
) -> list[dict[str, str]]:
    by_key: dict[tuple[int, int], list[RawRun]] = {}
    for record in result.records:
        by_key.setdefault(record.key, []).append(record)
    expected = {
        (faults, batch) for faults in TARGET_FAULTS for batch in TARGET_BATCHES
    }
    if set(by_key) != expected:
        raise ValueError(f"Raw aggregate grid mismatch: {sorted(set(by_key))}")
    if any(
        len(values) != len(result.included_replicates)
        for values in by_key.values()
    ):
        raise ValueError("Every target point must have one run from each replicate")

    target_rows: dict[tuple[int, int], dict[str, str]] = {}
    for row in rows:
        if (
            row.get("protocol", "").lower() == TARGET_PROTOCOL
            and int(row.get("nodes", 0)) == TARGET_NODES
            and int(row.get("faults", -1)) in TARGET_FAULTS
            and int(row.get("batch_size", -1)) in TARGET_BATCHES
        ):
            key = (int(row["faults"]), int(row["batch_size"]))
            if key in target_rows:
                raise ValueError(f"Duplicate target row in summary.csv: {key}")
            target_rows[key] = row
    if set(target_rows) != expected:
        raise ValueError(
            "summary.csv does not exactly contain the target rows; "
            f"missing={sorted(expected - set(target_rows))}"
        )

    updated = [dict(row) for row in rows]
    indexed = {
        (int(row["faults"]), int(row["batch_size"])): row
        for row in updated
        if row.get("protocol", "").lower() == TARGET_PROTOCOL
        and int(row.get("nodes", 0)) == TARGET_NODES
        and int(row.get("faults", -1)) in TARGET_FAULTS
        and int(row.get("batch_size", -1)) in TARGET_BATCHES
    }
    for key in sorted(expected):
        row = indexed[key]
        records = sorted(by_key[key], key=lambda value: value.replicate_id)
        row["replicate_count"] = str(len(records))
        row["aggregation"] = "arithmetic_mean"
        row["measurement_rounds"] = ";".join(
            str(value)
            for value in sorted(
                {record.measurement_rounds for record in records}
            )
        )
        row["active_resource_nodes_per_run"] = ";".join(
            str(value)
            for value in sorted(
                {record.active_resource_nodes for record in records}
            )
        )
        for mean_field, (record_field, sd_field) in PERFORMANCE_FIELDS.items():
            values = [float(getattr(record, record_field)) for record in records]
            row[mean_field] = _format_number(mean(values), 3)
            row[sd_field] = _format_number(stdev(values), 3)
        for field in RESOURCE_FIELDS:
            row[field] = _format_number(
                mean(record.resources[field] for record in records), 6
            )
        row["source_campaigns"] = ";".join(
            sorted({record.source_campaign for record in records})
        )
        row["packaged_runs"] = ";".join(
            record.packaged_run for record in records
        )
        row["binary_sha256s"] = ";".join(
            sorted(
                {
                    record.binary_sha256
                    for record in records
                    if record.binary_sha256
                }
            )
        )
    return updated


def _atomic_write_csv(
    path: Path, fieldnames: list[str], rows: list[dict[str, object]]
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        newline="",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        writer = csv.DictWriter(
            handle, fieldnames=fieldnames, extrasaction="raise"
        )
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temporary, path)


def _atomic_write_json(path: Path, value: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(temporary, path)


def _resolved_source_plan(
    plan: dict[str, object],
    benchmark_root: Path,
    source_overrides: dict[str, Path],
) -> dict[str, object]:
    def portable(path: Path) -> str:
        resolved = _campaign_path(path, benchmark_root)
        try:
            return resolved.relative_to(benchmark_root).as_posix()
        except ValueError:
            return resolved.as_posix()

    resolved = copy.deepcopy(plan)
    resolved["resolved_source_overrides"] = {
        source_id: portable(path)
        for source_id, path in sorted(source_overrides.items())
    }
    for replicate in resolved.get("replicates", []):
        for source in replicate.get("sources", []):
            source["campaign_dir"] = portable(
                _source_campaign_path(source, benchmark_root, source_overrides)
            )
    return resolved


def _same_file(source: Path, destination: Path) -> bool:
    return destination.is_file() and source.read_bytes() == destination.read_bytes()


def _copy_file_checked(source: Path, destination: Path) -> None:
    if destination.exists():
        if not _same_file(source, destination):
            raise FileExistsError(
                f"Refusing to replace different provenance file: {destination}"
            )
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def _copy_run_checked(record: RawRun, package_dir: Path) -> None:
    destination = package_dir / record.packaged_run
    if destination.exists():
        for relative in (
            Path("manifest.json"),
            Path("results") / "summary.txt",
            Path("resources") / "summary.csv",
        ):
            if not _same_file(record.run_root / relative, destination / relative):
                raise FileExistsError(
                    "Existing packaged run differs from selected raw run: "
                    f"{destination}"
                )
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(record.run_root, destination, copy_function=shutil.copy2)


def _replicate_rows(
    records: tuple[RawRun, ...]
) -> tuple[list[str], list[dict[str, object]]]:
    fields = [
        "replicate_id",
        "nodes",
        "faults",
        "batch_size",
        "measurement_rounds",
        "throughput_tps",
        "latency_ms",
        "committed_blocks",
        "active_resource_nodes",
        *RESOURCE_FIELDS,
        "source_campaign",
        "source_run",
        "packaged_run",
        "binary_sha256",
    ]
    rows: list[dict[str, object]] = []
    for record in sorted(
        records, key=lambda value: (value.replicate_id, value.key)
    ):
        rows.append(
            {
                "replicate_id": record.replicate_id,
                "nodes": record.nodes,
                "faults": record.faults,
                "batch_size": record.batch_size,
                "measurement_rounds": record.measurement_rounds,
                "throughput_tps": record.throughput_tps,
                "latency_ms": record.latency_ms,
                "committed_blocks": record.committed_blocks,
                "active_resource_nodes": record.active_resource_nodes,
                **record.resources,
                "source_campaign": record.source_campaign,
                "source_run": str(record.run_root),
                "packaged_run": record.packaged_run,
                "binary_sha256": record.binary_sha256,
            }
        )
    return fields, rows


def _write_package_manifest(
    package_dir: Path, rows: list[dict[str, str]]
) -> None:
    manifest_path = package_dir / "package-manifest.json"
    run_manifests = list((package_dir / "runs").glob("**/manifest.json"))
    packaged_curve_points = 0
    plotted_curve_points = sum(
        int(row["batch_size"]) in TARGET_BATCHES for row in rows
    )
    for row in rows:
        paths = [
            package_dir / value
            for value in row.get("packaged_runs", "").split(";")
            if value
        ]
        if paths and all(path.is_dir() for path in paths):
            packaged_curve_points += 1
    files = [
        path
        for path in package_dir.rglob("*")
        if path.is_file() and path != manifest_path
    ]
    _atomic_write_json(
        manifest_path,
        {
            "schema_version": 1,
            "package": package_dir.name,
            "counts": {
                "curve_points": len(rows),
                "summary_rows": len(rows),
                "plotted_curve_points": plotted_curve_points,
                "runs": len(run_manifests),
                "curve_points_with_packaged_runs": packaged_curve_points,
            },
            "file_count_before_manifest": len(files),
            "total_bytes_before_manifest": sum(
                path.stat().st_size for path in files
            ),
        },
    )


def _clear_unavailable_packaged_runs(
    package_dir: Path, rows: list[dict[str, str]]
) -> None:
    """Keep packaged_runs limited to run directories present in the package."""
    for row in rows:
        values = [
            value for value in row.get("packaged_runs", "").split(";") if value
        ]
        if values and not all(
            (package_dir / value).is_dir() for value in values
        ):
            row["packaged_runs"] = ""


def update_package(
    package_dir: Path,
    source_plan: Path,
    benchmark_root: Path,
    *,
    copy_runs: bool = True,
    source_overrides: dict[str, Path] | None = None,
) -> AggregationResult:
    summary_path = package_dir / "summary.csv"
    fieldnames, rows = _read_csv(summary_path)
    result = load_aggregation(
        source_plan,
        benchmark_root,
        source_overrides=source_overrides,
    )
    updated = update_summary_rows(rows, result)

    if copy_runs:
        copied: set[Path] = set()
        for record in result.records:
            if record.run_root not in copied:
                _copy_run_checked(record, package_dir)
                copied.add(record.run_root)
        for campaign in sorted(
            {record.campaign_root for record in result.records}
        ):
            destination = (
                package_dir / "provenance" / "campaigns" / campaign.name
            )
            for name in (
                "campaign.json",
                "topology-pre.csv",
                "topology-post.csv",
            ):
                source = campaign / name
                if source.is_file():
                    _copy_file_checked(source, destination / name)

    _clear_unavailable_packaged_runs(package_dir, updated)

    plan = json.loads(source_plan.read_text(encoding="utf-8"))
    overrides = dict(source_overrides or {})
    definition_dir = package_dir / "provenance" / "experiment-definitions"
    _copy_file_checked(source_plan, definition_dir / source_plan.name)
    for value in plan.get("experiment_definitions", []):
        source = _campaign_path(value, benchmark_root)
        _copy_file_checked(source, definition_dir / source.name)
    _atomic_write_json(
        definition_dir / f"{source_plan.stem}-resolved.json",
        _resolved_source_plan(plan, benchmark_root, overrides),
    )

    replicate_fields, replicate_rows = _replicate_rows(result.records)
    _atomic_write_csv(
        package_dir / "dumbong-n32-replicates.csv",
        replicate_fields,
        replicate_rows,
    )
    _atomic_write_csv(summary_path, fieldnames, updated)
    _write_package_manifest(package_dir, updated)
    return result


def parse_args() -> argparse.Namespace:
    benchmark_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-plan",
        type=Path,
        default=(
            benchmark_root
            / "experiments"
            / "n32-dumbong-replicate-sources.json"
        ),
    )
    parser.add_argument("--benchmark-root", type=Path, default=benchmark_root)
    parser.add_argument("--package-dir", type=Path, required=True)
    parser.add_argument(
        "--new-f0-campaign-dir",
        type=Path,
        help="Override the selector's new-f0 raw campaign directory.",
    )
    parser.add_argument(
        "--new-f10-campaign-dir",
        type=Path,
        help="Override the selector's new-f10 raw campaign directory.",
    )
    parser.add_argument(
        "--no-copy-runs",
        action="store_true",
        help=(
            "Update tables and provenance only; intended for a lightweight "
            "package mirror."
        ),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    source_overrides = {
        source_id: path
        for source_id, path in (
            ("new-f0", args.new_f0_campaign_dir),
            ("new-f10", args.new_f10_campaign_dir),
        )
        if path is not None
    }
    result = update_package(
        args.package_dir.resolve(),
        args.source_plan.resolve(),
        args.benchmark_root.resolve(),
        copy_runs=not args.no_copy_runs,
        source_overrides=source_overrides,
    )
    print(
        f"Updated {args.package_dir.resolve()}: "
        f"replicate_count={len(result.included_replicates)}, "
        f"included={','.join(result.included_replicates)}, "
        f"skipped={','.join(result.skipped_replicates) or 'none'}"
    )


if __name__ == "__main__":
    main()
