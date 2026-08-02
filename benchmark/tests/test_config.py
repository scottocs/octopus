import pytest

from benchmark.config import BenchParameters, ConfigError


def _case(**updates):
    value = {
        "nodes": [8],
        "tx_size": 250,
        "faults": 0,
        "faulty_nodes": [],
        "duration": 60,
        "runs": 1,
        "protocol": "octopus",
        "batch_size": 1000,
        "round": 100,
        "log_level": 3,
        "aba_row_threshold": 10,
        "producer_space": 30,
    }
    value.update(updates)
    return value


def test_faulty_nodes_are_stable_and_part_of_config_name():
    parameters = BenchParameters(
        _case(faults=2, faulty_nodes=[4, 0])
    )

    assert parameters.faulty_nodes == [0, 4]
    assert parameters.config_name(8).endswith("-fn0_4")


def test_faulty_nodes_must_match_fault_count():
    with pytest.raises(ConfigError, match="length must equal"):
        BenchParameters(_case(faults=2, faulty_nodes=[0]))
