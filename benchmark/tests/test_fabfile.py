from types import SimpleNamespace

import pytest

from fabfile import _aliyun_cases, _confirm, _validate_auto_release_window


def test_aliyun_cases_are_fixed_to_wan8_and_preserve_100_mbps_scope():
    cases = _aliyun_cases(
        nodes="8",
        protocols="octopus,sdumbo",
        batch_sizes="1000",
        duration="60",
        runs="2",
    )

    assert len(cases) == 2
    assert all(case["nodes"] == [8] for case in cases)
    assert sum(case["duration"] * case["runs"] for case in cases) == 240


def test_aliyun_cases_reject_non_wan8_node_count():
    with pytest.raises(ValueError, match="exactly 8"):
        _aliyun_cases(nodes="4")


def test_billable_action_requires_explicit_confirmation():
    with pytest.raises(RuntimeError, match="confirm=true"):
        _confirm("false", "test action")


def test_auto_release_window_includes_provisioning_reserve():
    loaded = SimpleNamespace(
        instance=SimpleNamespace(auto_release_minutes=60)
    )
    cases = [{"duration": 1801, "runs": 1}]

    with pytest.raises(ValueError, match="too short"):
        _validate_auto_release_window(loaded, cases)
