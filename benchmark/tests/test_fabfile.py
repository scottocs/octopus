from types import SimpleNamespace

import pytest

from fabfile import (
    _aliyun_cases,
    _confirm,
    _raise_invalid_aliyun_runs,
    _validate_auto_release_window,
)


def test_aliyun_cases_preserve_requested_wan_scale_and_200_rounds():
    cases = _aliyun_cases(
        nodes="8",
        protocols="octopus,dumbong",
        batch_sizes="1000",
        duration="60",
        runs="2",
    )

    assert len(cases) == 2
    assert all(case["nodes"] == [8] for case in cases)
    assert all(case["round"] == 200 for case in cases)
    assert sum(case["duration"] * case["runs"] for case in cases) == 240


def test_aliyun_cases_reject_unrequested_node_count():
    with pytest.raises(ValueError, match="one of"):
        _aliyun_cases(nodes="4")


def test_aliyun_cases_support_n96_with_balanced_maximum_silent_faults():
    cases = _aliyun_cases(
        nodes="96",
        protocols="octopus,dumbong",
        batch_sizes="1000",
        faults="max",
        duration="60",
    )

    assert len(cases) == 2
    assert all(case["faults"] == 31 for case in cases)
    assert all(len(case["faulty_nodes"]) == 31 for case in cases)


def test_aliyun_cases_record_explicit_faulty_regions():
    cases = _aliyun_cases(
        nodes="8",
        protocols="octopus",
        batch_sizes="1000",
        faults="2",
        faulty_nodes="0,4",
        duration="60",
    )

    assert cases[0]["faults"] == 2
    assert cases[0]["faulty_nodes"] == [0, 4]


def test_aliyun_cases_reject_faults_beyond_bft_bound():
    with pytest.raises(ValueError, match="between 0 and 2"):
        _aliyun_cases(nodes="8", faults="3")


def test_root_only_best_case_requires_fault_free_octopus():
    cases = _aliyun_cases(
        nodes="8",
        protocols="octopus",
        faults="0",
        duration="60",
        root_only_best_case="true",
    )
    assert cases[0]["octopus_root_only_best_case"] is True

    with pytest.raises(ValueError, match="requires protocols=octopus and faults=0"):
        _aliyun_cases(
            nodes="8",
            protocols="octopus",
            faults="2",
            duration="60",
            root_only_best_case="true",
        )


def test_billable_action_requires_explicit_confirmation():
    with pytest.raises(RuntimeError, match="confirm=true"):
        _confirm("false", "test action")


def test_auto_release_window_includes_provisioning_reserve():
    loaded = SimpleNamespace(
        instance=SimpleNamespace(auto_release_minutes=60),
        runtime=SimpleNamespace(synchronized_start_delay_seconds=12),
    )
    cases = [{"duration": 1801, "runs": 1}]

    with pytest.raises(ValueError, match="too short"):
        _validate_auto_release_window(loaded, cases)


def test_invalid_runs_are_reported_after_campaign_cleanup():
    runner = SimpleNamespace(
        run_failures=[
            {
                "protocol": "octopus",
                "config_name": "n16-bt2000",
                "run_index": 0,
                "error": "missing stats",
            }
        ]
    )

    with pytest.raises(RuntimeError, match="octopus/n16-bt2000/run-001"):
        _raise_invalid_aliyun_runs(runner)


def test_aliyun_cases_reject_unknown_protocol_before_deployment():
    with pytest.raises(ValueError, match="Unsupported protocol"):
        _aliyun_cases(nodes="8", protocols="octopus,unknown")
