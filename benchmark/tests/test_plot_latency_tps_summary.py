import csv

import pytest

import aliyun.plot_latency_tps_six_curves as plotter


FIELDS = [
    "nodes",
    "faults",
    "protocol",
    "batch_size",
    "octopus_mode",
    "throughput_tps_mean",
    "latency_ms_mean",
    "committed_blocks_mean",
    "source_campaigns",
    "binary_sha256s",
]


def _write_summary(path, *, omit_root_batch=None):
    rows = []
    for protocol in plotter.PROTOCOLS:
        for faults in (0, 10):
            for batch in plotter.EXPECTED_BATCHES:
                rows.append(
                    {
                        "nodes": 32,
                        "faults": faults,
                        "protocol": protocol,
                        "batch_size": batch,
                        "octopus_mode": "not-applicable",
                        "throughput_tps_mean": 1000.5 + batch,
                        "latency_ms_mean": 2000.5 + batch,
                        "committed_blocks_mean": 1600,
                        "source_campaigns": "campaign",
                        "binary_sha256s": "hash",
                    }
                )
    for batch in plotter.EXPECTED_BATCHES:
        if batch == omit_root_batch:
            continue
        rows.append(
            {
                "nodes": 32,
                "faults": 0,
                "protocol": "octopus",
                "batch_size": batch,
                "octopus_mode": "root-only-best-case",
                "throughput_tps_mean": 3000.5 + batch,
                "latency_ms_mean": 1000.5 + batch,
                "committed_blocks_mean": 1600,
                "source_campaigns": "rootbest",
                "binary_sha256s": "root-hash",
            }
        )
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def test_load_packaged_summary_keeps_means_and_rootbest_separate(tmp_path, monkeypatch):
    monkeypatch.setattr(plotter, "EXPECTED_NODES", (32,))
    summary = tmp_path / "summary.csv"
    _write_summary(summary)

    points, rootbest = plotter.load_packaged_summary(summary)

    assert len(points) == 36
    assert len(rootbest) == 6
    assert points[(32, 0, "dumbong", 200)].throughput_tps == 1200.5
    assert rootbest[(32, 0, "octopus", 200)].root_only_best_case is True


def test_load_packaged_summary_requires_complete_rootbest_curve(tmp_path, monkeypatch):
    monkeypatch.setattr(plotter, "EXPECTED_NODES", (32,))
    summary = tmp_path / "summary.csv"
    _write_summary(summary, omit_root_batch=2200)

    with pytest.raises(ValueError, match="Incomplete packaged root-only"):
        plotter.load_packaged_summary(summary)
