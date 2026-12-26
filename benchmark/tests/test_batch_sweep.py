import pytest

import batch_sweep
from performance.plan import write_json
from performance.report import read, table
from performance.runner import validate_plan


def record_stage(root, nodes, batch, **delay):
    """The last protocol at each size stops growing at a different batch."""
    path = root / ("aws" if batch == 2000 else f"batch-{batch}")
    path.mkdir()
    write_json(path / "campaign.json", dict(
        mode="aws", binary="test", generator="test", hosts_sha256="test", arch="amd64", collector={},
    ))
    rows = []
    plan = batch_sweep.batch_plan(nodes, batch, **delay)
    write_json(path / "plan.json", plan)
    for c in plan["runs"]:
        if c["rep"] != 1:
            continue
        n = c["nodes"]
        limit = {4: 2000, 8: 18000, 16: 36000, 32: 40000}[n] if c["protocol"] == "fin" else 2000
        rows.append(dict(c, studies="batch,scale" if batch == 2000 else "batch",
                         completed=3, planned=3, tps=min(batch, limit), latency_s=batch / 1000,
                         tps_sd=1, latency_s_sd=0.1))
    table(path / "summary.csv", rows)
    return path, rows


def test_staged_sweep_and_two_points_after_last_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_sweep, "draw", lambda *_: None)
    batches = [*range(2000, 20001, 2000), 24000, 28000, 32000, 36000, 40000, 50000, 60000, 70000]
    stop = {4: 8000, 8: 28000, 16: 60000, 32: 70000}
    for b in batches:
        nodes = [n for n, last in stop.items() if b <= last]
        if b != 2000:
            plan = read(tmp_path / f"batch-{b}.json")
            validate_plan(plan)
            assert plan["options"]["nodes"] == nodes
            assert {c["delay_ms"] for c in plan["runs"] if c["protocol"] == "octopus"} == {200}
            assert len(plan["runs"]) == len(nodes) * 15
            assert all(c["batch_size"] == b and not c["faults"] for c in plan["runs"])
        record_stage(tmp_path, nodes, b)
        batch_sweep.sweep(tmp_path)
    assert not (tmp_path / "batch-80000.json").exists()
    assert (tmp_path / "batch-summary.csv").exists()


def test_sweep_inherits_scaled_delay_from_first_stage(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_sweep, "draw", lambda *_: None)
    record_stage(tmp_path, batch_sweep.SIZES, 2000, zero_delay_ms=200, scale_zero_delay=True)
    batch_sweep.sweep(tmp_path)
    plan = read(tmp_path / "batch-4000.json")
    validate_plan(plan)
    assert plan["options"]["scale_zero_delay"]
    assert {(c["nodes"], c["delay_ms"]) for c in plan["runs"] if c["protocol"] == "octopus"} == {
        (4, 200), (8, 283), (16, 400), (32, 566),
    }


def test_sweep_rejects_incomplete_or_skipped_stages(tmp_path):
    path, rows = record_stage(tmp_path, batch_sweep.SIZES, 2000)
    table(path / "summary.csv", [*rows[:-1], dict(rows[-1], completed=2)])
    with pytest.raises(ValueError, match="incomplete"):
        batch_sweep.collect(tmp_path)
    table(path / "summary.csv", rows)
    record_stage(tmp_path, batch_sweep.SIZES, 6000)
    with pytest.raises(ValueError, match="missing earlier stage"):
        batch_sweep.collect(tmp_path)


def test_no_knee_without_both_conditions(tmp_path):
    record_stage(tmp_path, batch_sweep.SIZES, 2000)
    path, rows = record_stage(tmp_path, batch_sweep.SIZES, 4000)
    table(path / "summary.csv", [dict(row, latency_s=2) for row in rows])
    assert not batch_sweep.collect(tmp_path)[1]
    table(path / "summary.csv", [dict(row, tps=2000.01) for row in rows])
    assert not batch_sweep.collect(tmp_path)[1]
