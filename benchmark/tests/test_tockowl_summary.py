import csv
import importlib.util
from pathlib import Path

import pytest


@pytest.fixture
def module():
    path = Path(__file__).resolve().parents[1] / "local/run_tockowl_comparison.py"
    spec = importlib.util.spec_from_file_location("tockowl_summary", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


def test_silent_fault_cases_use_committee_bound_and_deduplicate(module):
    assert module.fault_cases([4, 8, 12], [1, "max"]) == [
        (4, 1), (8, 1), (8, 2), (12, 1), (12, 3)
    ]
    assert module.fault_cases([12], [0, 1, 3, "max"]) == [(12, 0), (12, 1), (12, 3)]
    for invalid in (-1, 4):
        with pytest.raises(ValueError, match="0..3 silent faults"):
            module.fault_cases([12], [invalid])


@pytest.mark.parametrize("n,q", [(8, 6), (12, 9)])
def test_tockowl_needs_quorum_of_owners_but_all_active_decisions(module, n, q):
    # One silent node. A slow owner can still decide using certificates from peers.
    reports = [dict(events=dict(coin_recovered=1, best_sent=1, decisions=1,
                                qc1=1, qc2=1, qc3=int(i < q))) for i in range(n-1)]
    module.validate_tockowl_phases(reports, q)
    reports[0]["events"]["qc3"] = 0
    with pytest.raises(ValueError, match="quorum"):
        module.validate_tockowl_phases(reports, q)
    reports[0]["events"]["qc3"] = 1
    reports[-1]["events"]["decisions"] = 0
    with pytest.raises(ValueError, match="agreement"):
        module.validate_tockowl_phases(reports, q)


def test_five_protocol_schedule_balances_mean_position(module):
    protocols = list(module.PROTOCOLS)
    orders = [module.protocol_order(protocols, rep, 3) for rep in (1, 2, 3)]
    assert set(protocols) == {"octopus", "dumbong", "tockowl", "fin", "aleabft"}
    assert all(sorted(order) == sorted(protocols) for order in orders)
    assert all(sum(order.index(p) for order in orders) == 6 for p in protocols)
    assert module.protocol_order(["a", "b", "c"], 2, 6) == ["a", "c", "b"]


def test_alea_order_uses_delivery_log_instead_of_sorted_csv(module):
    alea_order = module.alea_order
    log = (
        "AC-DELIVER: round=1 proposer=1 slot=0 dataSN=1\n"
        "AC-DELIVER: round=4 proposer=0 slot=0 dataSN=0\n"
        "RunLoop finished all rounds: agreementRounds=8 slotsPerProposer=2\n"
    )
    assert alea_order(log, {0, 1}, 4, 2) == [1, 0]
    with pytest.raises(ValueError):
        alea_order(log, {0}, 4, 2)
    with pytest.raises(ValueError):
        alea_order(log.replace("round=4", "round=3"), {0, 1}, 4, 2)
    with pytest.raises(ValueError):
        alea_order(log, {0, 1}, 4, 3)


def test_summary_has_no_cli_global_and_separates_faults(tmp_path, module):
    records = []
    for faults, tps in [(0, 100.0), (0, 200.0), (1, 20.0)]:
        row = dict(nodes=4, faults=faults, batch_size=100, protocol="tockowl")
        for field in ("throughput_tps", "latency_mean_s", "latency_p50_s", "latency_p95_s",
                      "latency_p99_s", "payload_fraction", "alignment_mean_s", "switches_mean"):
            row[field] = tps if field == "throughput_tps" else 1.0
        records.append(row)
    assert not hasattr(module, "args")
    module.summarize(records, tmp_path)
    with (tmp_path / "summary.csv").open() as stream:
        groups = list(csv.DictReader(stream))
    assert len(groups) == 2
    by_faults = {int(row["faults"]): row for row in groups}
    assert float(by_faults[0]["throughput_tps"]) == 150.0
    assert int(by_faults[0]["repetitions"]) == 2
    assert float(by_faults[1]["throughput_tps"]) == 20.0
    assert int(by_faults[1]["repetitions"]) == 1
    assert float(by_faults[0]["throughput_latency_ratio"]) == 150.0
    # Ratio means TPS_mean / latency_mean, not the mean of each run's ratio.
    records[1]["latency_mean_s"] = 3.0
    module.summarize(records, tmp_path)
    with (tmp_path / "summary.csv").open() as stream:
        groups = list(csv.DictReader(stream))
    by_faults = {int(row["faults"]): row for row in groups}
    assert float(by_faults[0]["throughput_latency_ratio"]) == 75.0
    assert float(by_faults[1]["throughput_latency_ratio"]) == 20.0
    assert "Faults" in (tmp_path / "REPORT.md").read_text()
