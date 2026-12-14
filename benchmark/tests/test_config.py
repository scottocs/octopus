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


def test_alea_queue_size_is_positive_and_part_of_config_name():
    parameters = BenchParameters(
        _case(protocol="aleabft", alea_queue_size=8)
    )

    assert parameters.alea_queue_size == 8
    assert parameters.config_name(8).endswith("-aq8")

    with pytest.raises(ConfigError, match="alea_queue_size must be positive"):
        BenchParameters(_case(protocol="aleabft", alea_queue_size=0))


def test_octopus_default_window_covers_batch_and_lookahead():
    case = _case()
    del case["aba_row_threshold"], case["producer_space"]
    defaults = BenchParameters(case)
    assert (defaults.aba_row_threshold, defaults.producer_space) == (2, 4)
    assert BenchParameters(dict(case, aba_row_threshold=4)).producer_space == 5
    with pytest.raises(ConfigError, match="producer_space"):
        BenchParameters(_case(aba_row_threshold=2, producer_space=2))


def test_octopus_root_only_best_case_is_explicit_and_named():
    normal = BenchParameters(_case())
    best = BenchParameters(_case(octopus_root_only_best_case=True))

    assert normal.octopus_root_only_best_case is False
    assert "rootbest" not in normal.config_name(8)
    assert best.octopus_root_only_best_case is True
    assert best.config_name(8).endswith("-rootbest")


def test_protocols_must_have_a_node_implementation():
    for protocol in ("octopus", "dumbong", "tockowl", "fin", "aleabft"):
        assert BenchParameters(_case(protocol=protocol)).protocol == protocol
    with pytest.raises(ConfigError, match="Unsupported protocol"):
        BenchParameters(_case(protocol="unknown"))
