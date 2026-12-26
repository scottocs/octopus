import csv
import hashlib
import json
from types import SimpleNamespace

import pytest
from performance import hosts
from performance.plan import active, build_plan, digest, write_json
from performance.report import check_order, report, resources
from performance.runner import validate_plan


def test_full_grid_reuses_measurements_and_rotates_failures():
    plan = build_plan()
    validate_plan(plan)
    assert "max_silent_only" not in plan["options"]
    cases = plan["runs"]
    assert len(cases) == len({c["id"] for c in cases}) == 281 * 3
    assert sum("sensitivity" in c["studies"] for c in cases) == 72 * 3
    assert sum("ablation" in c["studies"] for c in cases) == 16 * 3
    for n, q in [(4, 3), (8, 6), (16, 11), (32, 22), (64, 43)]:
        group = [c for c in cases if c["nodes"] == n]
        assert all(c["quorum"] == q and len(active(c)) == n - c["faults"] for c in group)
        maximum = [c for c in group if c["faults"] == n - q and "scale" in c["studies"]]
        assert len(maximum) == 15
        assert len({tuple(c["silent"]) for c in maximum}) == 3
        for rep in range(1, 4):
            assert len({tuple(c["silent"]) for c in maximum if c["rep"] == rep}) == 1
    primary = [
        c
        for c in cases
        if c["nodes"] == 16
        and c["protocol"] == "octopus"
        and c["faults"] == 0
        and c["batch_size"] == 1000
        and "scale" in c["studies"]
    ]
    assert len(primary) == 3
    assert set(primary[0]["studies"]) == {"scale", "batch", "faults", "sensitivity", "ablation"}
    assert all((c["ell"], c["window"], c["lookahead"], c["delay_ms"]) == (2, 4, 1, 200) for c in primary)
    assert all(c["delay_ms"] is None and c["lookahead"] is None for c in cases if c["protocol"] != "octopus")


def test_scaled_octopus_delay_uses_full_committee_for_all_batches():
    plan = build_plan(
        studies=["batch", "scale"], batches=[2000], fixed_batch=2000,
        max_silent_only=True, ell=2, window=5, zero_delay_ms=200, scale_zero_delay=True,
    )
    validate_plan(plan)
    assert len(plan["runs"]) == 150
    delays = {4: 200, 8: 283, 16: 400, 32: 566, 64: 800}
    for c in plan["runs"]:
        expected = delays[c["nodes"]] if c["protocol"] == "octopus" else None
        assert c["delay_ms"] == expected


def test_legacy_plan_without_delay_keeps_15_ms():
    plan = build_plan(studies=["scale"], nodes=[8], protocols=["octopus"], reps=1, zero_delay_ms=15)
    del plan["options"]["zero_delay_ms"]
    validate_plan(plan)
    assert all(c["delay_ms"] == 15 for c in plan["runs"])
    plan["runs"][0]["delay_ms"] = 30
    with pytest.raises(ValueError):
        validate_plan(plan)


def test_max_silent_only_keeps_baseline_and_deduplicates_scale():
    plan = build_plan(studies=["batch", "scale", "sensitivity", "ablation"], max_silent_only=True)
    validate_plan(plan)
    cases = plan["runs"]
    assert len(cases) == len({c["id"] for c in cases}) == 226 * 3
    assert sum(not c["faults"] for c in cases) == 163 * 3
    assert all(c["faults"] in (0, (c["nodes"] - 1) // 3) for c in cases)
    main = [c for c in cases if "batch" in c["studies"] or "scale" in c["studies"]]
    assert len(main) == 150 * 3
    for n, maximum in [(4, 1), (8, 2), (16, 5), (32, 10), (64, 21)]:
        scale = [c for c in main if c["nodes"] == n and "scale" in c["studies"]]
        assert {c["faults"] for c in scale} == {0, maximum}
        assert len(scale) == 2 * 5 * 3
        assert all(c["batch_size"] == 1000 for c in scale)


def test_max_silent_only_filters_intermediate_faults():
    plan = build_plan(studies=["faults"], max_silent_only=True, reps=1)
    validate_plan(plan)
    assert {(c["nodes"], c["faults"]) for c in plan["runs"]} == {(16, 0), (16, 5), (32, 0), (32, 10)}


def test_wan_first_batch_is_shared_and_later_batches_are_independent():
    main = dict(ell=2, window=5, zero_delay_ms=20)
    plan = build_plan(
        studies=["batch", "scale", "sensitivity", "ablation"], max_silent_only=True,
        batches=[2000], fixed_batch=2000, sensitivity_windows=[5, 8, 12], ablation_window=5, **main,
    )
    validate_plan(plan)
    cases = plan["runs"]
    assert len(cases) == len({c["id"] for c in cases}) == 378
    assert sum(c["faults"] > 0 for c in cases) == 189
    assert all(c["faults"] in (0, (c["nodes"] - 1) // 3) and c["batch_size"] == 2000 for c in cases)
    assert all("scale" in c["studies"] for c in cases if "batch" in c["studies"])
    octopus = [c for c in cases if c["protocol"] == "octopus"]
    assert {(c["window"], c["delay_ms"]) for c in octopus if "scale" in c["studies"]} == {(5, 20)}
    assert {(c["window"], c["delay_ms"]) for c in octopus if "sensitivity" in c["studies"]} == {
        (5, 20), (8, 20), (12, 20),
    }
    assert {(c["window"], c["lookahead"], c["delay_ms"]) for c in octopus if "ablation" in c["studies"]} == {
        (5, 1, 0), (5, 1, 20), (5, 2, 0), (5, 2, 20),
    }
    extra = build_plan(studies=["batch"], nodes=[8], batches=[4000], **main)
    validate_plan(extra)
    assert len(extra["runs"]) == 15
    assert all(c["batch_size"] == 4000 and c["faults"] == 0 for c in extra["runs"])


@pytest.mark.parametrize("delay", [0, 26, 30, 40])
def test_explicit_octopus_delay(delay):
    plan = build_plan(studies=["scale"], nodes=[8], protocols=["octopus"], reps=1, zero_delay_ms=delay)
    validate_plan(plan)
    assert all(c["delay_ms"] == delay for c in plan["runs"])


def test_invalid_matrix_inputs():
    for args in (dict(zero_delay_ms=-1), dict(fixed_batch=0), dict(ablation_window=3)):
        with pytest.raises(ValueError):
            build_plan(**args)
    with pytest.raises(ValueError):
        build_plan(rounds=121)
    with pytest.raises(ValueError):
        build_plan(ell=3, window=3)
    with pytest.raises(ValueError):
        build_plan(studies=["sensitivity"], protocols=["fin"])
    plan = build_plan(studies=["scale"], nodes=[8], reps=1)
    plan["runs"][0]["quorum"] = 5
    with pytest.raises(ValueError):
        validate_plan(plan)


def test_finite_window_hash_and_dummy_counts():
    c = build_plan(nodes=[4], protocols=["octopus"], studies=["scale"], rounds=1, reps=1, ell=1)["runs"][1]
    order = [{"id": i, "hash": f"b{i}", "kind": "normal"} for i in range(3)]
    full = order + [{"id": 3, "hash": "dummy", "kind": "dummy"}]
    d = {
        "protocol": "octopus",
        "quorum": 3,
        "threshold_crypto": True,
        "ell": 1,
        "producer_space": 4,
        "lookahead": 1,
        "root_only_best_case": False,
        "aba_input_zero_delay_ms": 200,
        "order": order,
        "resolved_positions": 4,
        "ordered_log_hash": hashlib.sha256(json.dumps(full, separators=(",", ":")).encode()).hexdigest(),
        "events": {"root_true": 0, "root_false": 1, "row_aba": 4, "refinement_aba": 0, "dummy": 1},
    }
    check_order(c, d, {0, 1, 2}, "ABA Instance count: 5")
    with pytest.raises(ValueError, match="ABA totals"):
        check_order(c, d, {0, 1, 2}, "ABA Instance count: 4")
    order[1]["hash"] = "changed"
    with pytest.raises(ValueError, match="digest"):
        check_order(c, d, {0, 1, 2}, "ABA Instance count: 5")


def test_inventory_clock_and_resources(tmp_path):
    inventory = tmp_path / "hosts.csv"
    inventory.write_text(
        "node_id,ssh,address,region,instance_id,instance_type\n"
        + "".join(f"{i},ec{i},192.0.2.{i + 1},r{i % 4},i-{i},same\n" for i in range(16))
    )
    assert len(hosts.load_hosts(inventory, 4)) == 4
    assert len(hosts.load_hosts(inventory, 8)) == 8
    assert len(hosts.load_hosts(inventory, 16)) == 16
    inv8 = tmp_path / "hosts8.csv"
    inv8.write_text(
        "node_id,ssh,address,region,instance_id,instance_type\n"
        + "".join(f"{i},ec{i},192.0.2.{i + 1},r{i % 8},i-{i},same\n" for i in range(16))
    )
    assert len(hosts.load_hosts(inv8, 16)) == 16
    bad_cycle = tmp_path / "hosts_bad.csv"
    bad_cycle.write_text(
        "node_id,ssh,address,region,instance_id,instance_type\n"
        + "".join(f"{i},ec{i},192.0.2.{i + 1},r{i % 2},i-{i},same\n" for i in range(8))
    )
    with pytest.raises(ValueError):
        hosts.load_hosts(bad_cycle, 8)
    inventory.write_text(inventory.read_text().replace("ec2,", "ec1,"))
    with pytest.raises(ValueError):
        hosts.load_hosts(inventory, 4)
    tracking = "System time     : 0.000345 seconds slow of NTP time\nLeap status : Normal"
    assert hosts.clock_offset(tracking) == pytest.approx(-0.345)
    for invalid in ("", tracking.replace("Normal", "Not synchronised"), tracking.replace("0.000", "0.01")):
        with pytest.raises(ValueError):
            hosts.clock_offset(invalid)
    csv_file = tmp_path / "node-0.csv"
    csv_file.write_text(
        "node_id,process_cpu_percent_capacity,rss_bytes,net_tx_bytes_total,net_rx_bytes_total,net_tx_mbps,tcp_retransmits_total\n"
        "0,0,0,100,200,0,1\n0,50,1048576,103,209,2,7\n"
    )
    r = resources(csv_file, 0)
    assert (r["tx_bytes"], r["rx_bytes"], r["rss_peak_mib"], r["retransmits"]) == (3, 9, 1, 6)
    with pytest.raises(ValueError):
        resources(csv_file, 1)


def test_report_keeps_failures_out_of_averages(tmp_path):
    plan = build_plan(studies=["batch"], nodes=[4], protocols=["fin"], reps=1)
    first = plan["runs"][0]
    write_json(tmp_path / "plan.json", plan)
    write_json(
        tmp_path / "campaign.json",
        {"plan_sha256": digest(tmp_path / "plan.json"), "binary": "test", "mode": "local"},
    )
    folder = tmp_path / first["id"] / "attempt-001"
    folder.mkdir(parents=True)
    write_json(folder / "status.json", {"state": "failed", "error": "watchdog"})
    assert not report(tmp_path)
    with (tmp_path / "summary.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["completed"] == "0" and rows[0]["failed_attempts"] == "1"
    assert all("tps" not in row for row in rows)


def test_ssh_collection_writes_only_active_hosts(tmp_path, monkeypatch):
    addresses = [
        {"ssh": f"host{i}", "region": f"r{i}", "instance_id": f"i-{i}", "instance_type": "same"}
        for i in range(4)
    ]
    calls = []
    start = 1720000000.0
    monkeypatch.setattr(hosts.time, "time", lambda: start - 20)

    def fake_ssh(host, command, timeout=60):
        calls.append((host["ssh"], command))
        tracking = "System time : 0.001 seconds fast of NTP time\nLeap status : Normal"
        if "uname" in command:
            return "x86_64\n2\n4194304\n" + tracking
        if "cat start.txt" in command:
            return str(start) + "\n" + tracking
        return ""

    monkeypatch.setattr(hosts, "ssh", fake_ssh)
    monkeypatch.setattr(hosts, "copy", lambda *args: None)
    fleet = hosts.Fleet(addresses, tmp_path / "bin", SimpleNamespace(timeout=90, arch="amd64"))
    fleet.staged = {i: f"/tmp/octopus-perf.{i:012d}" for i in range(3)}
    try:
        fleet.run(tmp_path, {i: tmp_path / f"node{i}.yaml" for i in range(3)})
    finally:
        fleet.close()
    assert not any(alias == "host3" for alias, _ in calls)
    assert sum("worker.py" in cmd for _, cmd in calls) == 3
    assert set(json.loads((tmp_path / "hosts.json").read_text())["after"]) == {"0", "1", "2"}
