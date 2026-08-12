import csv
import json
from pathlib import Path

import pytest

from aliyun.aggregate_n32_dumbong import (
    RESOURCE_FIELDS,
    TARGET_BATCHES,
    TARGET_FAULTY_NODES,
    load_aggregation,
    update_package,
    update_summary_rows,
)


SUMMARY_FIELDS = [
    "series_label",
    "protocol",
    "octopus_mode",
    "fault_mode",
    "nodes",
    "faults",
    "batch_size",
    "replicate_count",
    "aggregation",
    "measurement_rounds",
    "tx_size_bytes",
    "aba_row_threshold",
    "producer_space",
    "throughput_tps_mean",
    "throughput_tps_sample_sd",
    "latency_ms_mean",
    "latency_ms_sample_sd",
    "committed_blocks_mean",
    "committed_blocks_sample_sd",
    "active_resource_nodes_per_run",
    *RESOURCE_FIELDS,
    "source_campaigns",
    "packaged_runs",
    "binary_sha256s",
]

RESOURCE_INPUT_FIELDS = [
    "node_id",
    "process_cpu_mean_percent",
    "process_cpu_p95_percent",
    "process_cpu_max_percent",
    "system_cpu_mean_percent",
    "system_cpu_p95_percent",
    "max_rss_mib",
    "tx_mean_mbps",
    "tx_p95_mbps",
    "tx_max_mbps",
    "rx_mean_mbps",
    "rx_p95_mbps",
    "rx_max_mbps",
    "tx_gib",
    "rx_gib",
    "tcp_retransmits_delta",
]


def test_checked_in_source_plan_selects_optional_old_and_two_new_runs():
    benchmark_root = Path(__file__).parents[1]
    plan = json.loads(
        (
            benchmark_root
            / "experiments"
            / "n32-dumbong-replicate-sources.json"
        ).read_text(encoding="utf-8")
    )

    assert [replicate["id"] for replicate in plan["replicates"]] == [
        "old-r200",
        "new-r50-run-1",
        "new-r50-run-2",
    ]
    assert plan["replicates"][0]["optional"] is True
    new_sources = [
        source
        for replicate in plan["replicates"][1:]
        for source in replicate["sources"]
    ]
    assert {source["source_id"] for source in new_sources} == {
        "new-f0",
        "new-f10",
    }
    assert sorted(source["run_index"] for source in new_sources) == [1, 1, 2, 2]


def _write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _summary_rows():
    rows = []
    for faults in (0, 10):
        for batch in (*TARGET_BATCHES, 1200):
            row = {field: "" for field in SUMMARY_FIELDS}
            row.update(
                {
                    "series_label": (
                        "Dumbo-NG f=0" if faults == 0 else "Dumbo-NG f=max"
                    ),
                    "protocol": "dumbong",
                    "octopus_mode": "not-applicable",
                    "fault_mode": "f=0" if faults == 0 else "f=max",
                    "nodes": "32",
                    "faults": str(faults),
                    "batch_size": str(batch),
                    "replicate_count": "1",
                    "aggregation": "single_run",
                    "measurement_rounds": "200",
                    "tx_size_bytes": "250",
                    "aba_row_threshold": "1",
                    "producer_space": "51",
                    "throughput_tps_mean": "999999",
                    "latency_ms_mean": "999999",
                    "committed_blocks_mean": "999999",
                    "active_resource_nodes_per_run": str(32 - faults),
                    "source_campaigns": "legacy-summary-only",
                    "packaged_runs": "runs/legacy/run-001",
                    "binary_sha256s": "legacy-hash",
                }
            )
            rows.append(row)
    return rows


def _create_campaign(
    benchmark_root,
    name,
    faults,
    *,
    rounds,
    run_indexes=(1, 2),
    batches=TARGET_BATCHES,
    metric_offset=0,
):
    campaign = benchmark_root / "download" / "aliyun" / name
    campaign.mkdir(parents=True, exist_ok=True)
    (campaign / "campaign.json").write_text(
        json.dumps({"campaign_id": name}) + "\n", encoding="utf-8"
    )
    for batch in batches:
        config = (
            f"n32-f{faults}-tx250-ts1-bt{batch}"
            + (
                "-fn0_1_2_3_4_5_6_7_8_12"
                if faults == 10
                else ""
            )
        )
        for one_based_index in run_indexes:
            run = (
                campaign
                / "dumbong"
                / config
                / f"run-{one_based_index:03d}"
            )
            parameters = {
                "nodes": [32],
                "faults": faults,
                "faulty_nodes": list(TARGET_FAULTY_NODES[faults]),
                "protocol": "dumbong",
                "batch_size": batch,
                "round": rounds,
                "duration": 600,
                "tx_size": 250,
                "aba_row_threshold": 1,
                "producer_space": 51,
                "use_threshold_crypto": True,
                "octopus_root_only_best_case": False,
            }
            (run / "results").mkdir(parents=True, exist_ok=True)
            (run / "manifest.json").write_text(
                json.dumps(
                    {
                        "status": "complete",
                        "run_index": one_based_index - 1,
                        "parameters": parameters,
                        "binary_sha256": f"hash-{name}",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            throughput = (
                1000 + batch + faults * 10 + one_based_index * 100 + metric_offset
            )
            latency = (
                2000 + batch + faults + one_based_index * 20 + metric_offset
            )
            blocks = rounds * (32 - faults)
            (run / "results" / "summary.txt").write_text(
                "\n".join(
                    [
                        "Protocol: dumbong",
                        "Committee size: 32 nodes",
                        f"Faults: {faults} nodes",
                        f"Avg committed blocks: {blocks}",
                        f"Throughput: {throughput} tx/s",
                        f"Latency: {latency} ms",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            resource_value = float(one_based_index * 10 + faults + metric_offset)
            resource_rows = []
            active_node_ids = sorted(
                set(range(32)) - set(TARGET_FAULTY_NODES[faults])
            )
            for node_id in active_node_ids:
                resource_rows.append(
                    {
                        "node_id": str(node_id),
                        **{
                            field: resource_value
                            for field in RESOURCE_INPUT_FIELDS
                            if field != "node_id"
                        },
                    }
                )
            _write_csv(
                run / "resources" / "summary.csv",
                RESOURCE_INPUT_FIELDS,
                resource_rows,
            )
    return campaign


def _write_plan(path, replicates):
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "experiment_definitions": [],
                "replicates": replicates,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _new_replicates():
    return [
        {
            "id": "new-run-1",
            "sources": [
                {
                    "campaign_dir": "download/aliyun/new-f0",
                    "run_index": 1,
                    "round": 50,
                    "faults": [0],
                },
                {
                    "campaign_dir": "download/aliyun/new-f10",
                    "run_index": 1,
                    "round": 50,
                    "faults": [10],
                },
            ],
        },
        {
            "id": "new-run-2",
            "sources": [
                {
                    "campaign_dir": "download/aliyun/new-f0",
                    "run_index": 2,
                    "round": 50,
                    "faults": [0],
                },
                {
                    "campaign_dir": "download/aliyun/new-f10",
                    "run_index": 2,
                    "round": 50,
                    "faults": [10],
                },
            ],
        },
    ]


def _prepare_new_runs(benchmark_root):
    _create_campaign(benchmark_root, "new-f0", 0, rounds=50)
    _create_campaign(benchmark_root, "new-f10", 10, rounds=50)


def test_missing_old_raw_uses_only_two_new_runs_and_updates_package(tmp_path):
    benchmark_root = tmp_path / "benchmark"
    _prepare_new_runs(benchmark_root)
    package = tmp_path / "package"
    _write_csv(package / "summary.csv", SUMMARY_FIELDS, _summary_rows())
    plan = benchmark_root / "sources.json"
    plan.parent.mkdir(parents=True, exist_ok=True)
    new_replicates = _new_replicates()
    for replicate in new_replicates:
        for source in replicate["sources"]:
            source_id = "new-f0" if source["faults"] == [0] else "new-f10"
            source["source_id"] = source_id
            source["campaign_dir"] = f"download/aliyun/default-{source_id}"
    _write_plan(
        plan,
        [
            {
                "id": "old-r200",
                "optional": True,
                "sources": [
                    {
                        "campaign_dir": "download/aliyun/missing-old",
                        "run_index": 1,
                        "round": 200,
                    }
                ],
            },
            *new_replicates,
        ],
    )

    with pytest.warns(RuntimeWarning, match="Skipping optional replicate old-r200"):
        result = update_package(
            package,
            plan,
            benchmark_root,
            source_overrides={
                "new-f0": Path("download/aliyun/new-f0"),
                "new-f10": Path("download/aliyun/new-f10"),
            },
        )

    assert result.included_replicates == ("new-run-1", "new-run-2")
    assert result.skipped_replicates == ("old-r200",)
    _, rows = _read_csv(package / "summary.csv")
    row = next(
        value
        for value in rows
        if value["faults"] == "0" and value["batch_size"] == "200"
    )
    assert row["replicate_count"] == "2"
    assert row["aggregation"] == "arithmetic_mean"
    assert row["measurement_rounds"] == "50"
    assert row["throughput_tps_mean"] == "1350"
    assert row["throughput_tps_sample_sd"] == "70.711"
    assert row["latency_ms_mean"] == "2230"
    assert row["latency_ms_sample_sd"] == "14.142"
    assert row["committed_blocks_mean"] == "1600"
    assert row["committed_blocks_sample_sd"] == "0"
    assert row["active_resource_nodes_per_run"] == "32"
    assert row["cpu_process_mean_pct"] == "15"
    assert row["network_tcp_retransmits"] == "480"
    assert "legacy-summary-only" not in row["source_campaigns"]
    packaged_runs = row["packaged_runs"].split(";")
    assert len(packaged_runs) == 2
    assert all((package / value).is_dir() for value in packaged_runs)

    untouched = next(
        value
        for value in rows
        if value["faults"] == "0" and value["batch_size"] == "1200"
    )
    assert untouched["replicate_count"] == "1"
    assert untouched["throughput_tps_mean"] == "999999"
    assert untouched["source_campaigns"] == "legacy-summary-only"
    assert untouched["packaged_runs"] == ""
    assert sum(bool(value["packaged_runs"]) for value in rows) == 10
    _, replicate_rows = _read_csv(package / "dumbong-n32-replicates.csv")
    assert len(replicate_rows) == 20
    assert (
        package
        / "provenance"
        / "experiment-definitions"
        / "sources.json"
    ).is_file()
    resolved_plan = json.loads(
        (
            package
            / "provenance"
            / "experiment-definitions"
            / "sources-resolved.json"
        ).read_text(encoding="utf-8")
    )
    assert Path(
        resolved_plan["resolved_source_overrides"]["new-f0"]
    ).name == "new-f0"
    package_manifest = json.loads(
        (package / "package-manifest.json").read_text(encoding="utf-8")
    )
    assert package_manifest["counts"] == {
        "curve_points": 12,
        "summary_rows": 12,
        "plotted_curve_points": 10,
        "runs": 20,
        "curve_points_with_packaged_runs": 10,
    }
    physical_files = [
        path
        for path in package.rglob("*")
        if path.is_file() and path.name != "package-manifest.json"
    ]
    assert package_manifest["file_count_before_manifest"] == len(physical_files)
    assert package_manifest["total_bytes_before_manifest"] == sum(
        path.stat().st_size for path in physical_files
    )


def test_complete_old_raw_is_a_third_equal_weight_replicate(tmp_path):
    benchmark_root = tmp_path / "benchmark"
    _prepare_new_runs(benchmark_root)
    _create_campaign(
        benchmark_root,
        "old-f0",
        0,
        rounds=200,
        run_indexes=(1,),
        metric_offset=500,
    )
    _create_campaign(
        benchmark_root,
        "old-f10",
        10,
        rounds=200,
        run_indexes=(1,),
        metric_offset=500,
    )
    plan = benchmark_root / "sources.json"
    _write_plan(
        plan,
        [
            {
                "id": "old-r200",
                "optional": True,
                "sources": [
                    {
                        "campaign_dir": "download/aliyun/old-f0",
                        "run_index": 1,
                        "round": 200,
                        "faults": [0],
                    },
                    {
                        "campaign_dir": "download/aliyun/old-f10",
                        "run_index": 1,
                        "round": 200,
                        "faults": [10],
                    },
                ],
            },
            *_new_replicates(),
        ],
    )

    result = load_aggregation(plan, benchmark_root)
    updated = update_summary_rows(_summary_rows(), result)
    row = next(
        value
        for value in updated
        if value["faults"] == "0" and value["batch_size"] == "200"
    )

    assert result.included_replicates == (
        "old-r200",
        "new-run-1",
        "new-run-2",
    )
    assert result.skipped_replicates == ()
    assert row["replicate_count"] == "3"
    assert row["measurement_rounds"] == "50;200"
    assert row["throughput_tps_mean"] == "1500"
    assert row["committed_blocks_mean"] == "3200"
    assert len(row["packaged_runs"].split(";")) == 3


def test_existing_but_incomplete_optional_old_replicate_is_an_error(tmp_path):
    benchmark_root = tmp_path / "benchmark"
    _prepare_new_runs(benchmark_root)
    _create_campaign(
        benchmark_root,
        "incomplete-old",
        0,
        rounds=200,
        run_indexes=(1,),
        batches=(200,),
    )
    plan = benchmark_root / "sources.json"
    _write_plan(
        plan,
        [
            {
                "id": "old-r200",
                "optional": True,
                "sources": [
                    {
                        "campaign_dir": "download/aliyun/incomplete-old",
                        "run_index": 1,
                        "round": 200,
                    }
                ],
            },
            *_new_replicates(),
        ],
    )

    with pytest.raises(ValueError, match="does not exactly cover"):
        load_aggregation(plan, benchmark_root)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)
