from collections import Counter

from aliyun.matrix import ExperimentMatrix
from aliyun.topology import balanced_faulty_nodes, maximum_faults


MATRIX = "experiments/wan8-scale-v2.json"


def test_scale_matrix_has_expected_scope_and_budget_envelope():
    matrix = ExperimentMatrix.load(MATRIX)
    rows, total = matrix.estimate()

    assert len(rows) == 64
    assert total["cases"] == 314
    assert total["runs"] == 314
    assert total["active_seconds"] == 155_160
    assert round(total["instance_hours"], 2) == 1_965.13
    assert round(total["max_egress_gb"]) == 88_431


def test_paper_grid_is_exactly_the_requested_protocols_scales_batches_and_rounds():
    matrix = ExperimentMatrix.load(MATRIX)
    paper_cases = [
        case
        for campaign in matrix.campaigns
        if campaign.stage in {"main", "fault"}
        for case in campaign.cases
    ]

    assert {case["protocol"] for case in paper_cases} == {"octopus", "dumbong"}
    assert {max(case["nodes"]) for case in paper_cases} == {8, 16, 32, 64, 96}
    assert {case["batch_size"] for case in paper_cases} == {1000, 2000, 3000, 4000, 5000}
    assert {case["round"] for case in paper_cases} == {200}
    assert all(
        case["aba_row_threshold"] == 10 and case["producer_space"] == 30
        for case in paper_cases
        if case["protocol"] == "octopus"
    )
    assert Counter(case["matrix_replicate"] for case in paper_cases) == {
        1: 100,
        2: 100,
        3: 100,
    }


def test_fault_campaigns_use_balanced_fixed_silent_nodes_and_no_fault_instances():
    matrix = ExperimentMatrix.load(MATRIX)
    for campaign in matrix.campaigns:
        if campaign.stage != "fault":
            continue
        expected = balanced_faulty_nodes(
            campaign.node_count,
            maximum_faults(campaign.node_count),
        )
        assert campaign.faulty_nodes == expected
        assert campaign.provisioned_instances == campaign.node_count - len(expected)
        assert all(case["faulty_nodes"] == list(expected) for case in campaign.cases)


def test_case_order_is_seeded_and_reproducible():
    first = ExperimentMatrix.load(MATRIX).select("main-n96-octopus-r1")[0]
    second = ExperimentMatrix.load(MATRIX).select("main-n96-octopus-r1")[0]
    other = ExperimentMatrix.load(MATRIX).select("main-n96-octopus-r2")[0]

    assert first.cases == second.cases
    assert first.cases != other.cases
