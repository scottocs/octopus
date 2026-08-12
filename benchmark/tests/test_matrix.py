from collections import Counter

from aliyun.matrix import ExperimentMatrix
from aliyun.topology import balanced_faulty_nodes, maximum_faults


MATRIX = "experiments/wan8-scale-v2.json"
N32_COMPLETION_MATRIX = "experiments/wan8-n32-completion-v1.json"
N32_RESUME_MATRIX = "experiments/wan8-n32-resume-v2.json"
N32_REMAINING_R50_MATRIX = "experiments/wan8-n32-remaining-r50-v1.json"
READY_DIAGNOSTIC_MATRIX = "experiments/wan8-octopus-ready-diagnostic-r100-v1.json"
READY_FIX_MATRIX = "experiments/wan8-octopus-ready-fix-r100-v1.json"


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


def test_n32_completion_matrix_covers_only_the_missing_or_changed_curves():
    matrix = ExperimentMatrix.load(N32_COMPLETION_MATRIX)
    fault_free, fault_max = matrix.campaigns

    assert fault_free.provisioned_instances == 32
    assert fault_free.run_count == 24
    assert Counter(case["protocol"] for case in fault_free.cases) == {
        "octopus": 12,
        "dumbong": 6,
        "aleabft": 6,
    }
    root_only = [
        case
        for case in fault_free.cases
        if case["octopus_root_only_best_case"]
    ]
    assert len(root_only) == 6
    assert {case["protocol"] for case in root_only} == {"octopus"}
    assert {case["faults"] for case in root_only} == {0}

    assert fault_max.provisioned_instances == 22
    assert fault_max.run_count == 12
    assert {case["protocol"] for case in fault_max.cases} == {
        "octopus",
        "aleabft",
    }
    assert all(case["faults"] == 10 for case in fault_max.cases)
    assert all(
        case["faulty_nodes"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 12]
        for case in fault_max.cases
    )
    assert not any(case["protocol"] == "dumbong" for case in fault_max.cases)


def test_n32_resume_matrix_excludes_completed_points_and_uses_measured_caps():
    matrix = ExperimentMatrix.load(N32_RESUME_MATRIX)
    campaigns = {campaign.id: campaign for campaign in matrix.campaigns}

    mixed = campaigns["n32-f0-dumbong-octopus-resume"]
    dumbong_batches = {
        case["batch_size"]
        for case in mixed.cases
        if case["protocol"] == "dumbong"
    }
    assert dumbong_batches == {200, 400, 600, 1000, 1200}
    assert 800 not in dumbong_batches
    assert all(
        case["duration"] == 2100
        for case in mixed.cases
        if case["protocol"] == "octopus"
    )
    assert mixed.cases[-1]["protocol"] == "octopus"
    assert mixed.cases[-1]["batch_size"] == 1200

    rootbest = campaigns["n32-f0-rootbest-resume"]
    assert {case["batch_size"] for case in rootbest.cases} == {
        600,
        800,
        1000,
        1200,
    }
    assert all(case["octopus_root_only_best_case"] for case in rootbest.cases)
    assert rootbest.cases[-1]["batch_size"] == 1200

    for campaign_id in ("n32-fmax-aleabft", "n32-f0-aleabft"):
        campaign = campaigns[campaign_id]
        expected_caps = {
            200: 3600,
            400: 3600,
            600: 4800,
            800: 4800,
            1000: 6000,
            1200: 6000,
        }
        assert {
            case["batch_size"]: case["duration"] for case in campaign.cases
        } == expected_caps
        assert campaign.cases[-1]["batch_size"] == 1200


def test_n32_remaining_r50_matrix_contains_only_the_16_missing_points():
    matrix = ExperimentMatrix.load(N32_REMAINING_R50_MATRIX)
    cases = [case for campaign in matrix.campaigns for case in campaign.cases]

    assert len(matrix.campaigns) == 2
    assert len(cases) == 16
    assert {case["round"] for case in cases} == {50}
    assert {case["runs"] for case in cases} == {1}

    rootbest = [case for case in cases if case["octopus_root_only_best_case"]]
    assert len(rootbest) == 4
    assert {case["protocol"] for case in rootbest} == {"octopus"}
    assert {case["faults"] for case in rootbest} == {0}
    assert {case["batch_size"] for case in rootbest} == {600, 800, 1000, 1200}

    alea = [case for case in cases if case["protocol"] == "aleabft"]
    assert len(alea) == 12
    assert Counter(case["faults"] for case in alea) == {0: 6, 10: 6}
    assert all(
        case["faulty_nodes"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 12]
        for case in alea
        if case["faults"] == 10
    )
    assert {
        case["batch_size"] for case in alea if case["faults"] == 0
    } == {200, 400, 600, 800, 1000, 1200}
    assert {
        case["batch_size"] for case in alea if case["faults"] == 10
    } == {200, 400, 600, 800, 1000, 1200}


def test_ready_diagnostic_matrix_uses_round_100_and_scoped_parameter_variants():
    matrix = ExperimentMatrix.load(READY_DIAGNOSTIC_MATRIX)
    n8, n16 = matrix.campaigns

    assert {case["round"] for campaign in matrix.campaigns for case in campaign.cases} == {100}
    assert n8.node_count == 8
    assert n16.node_count == 16
    assert {
        (case["aba_row_threshold"], case["producer_space"])
        for case in n8.cases
        if case["protocol"] == "octopus" and not case["octopus_root_only_best_case"]
    } == {(5, 15), (10, 20), (10, 30)}
    assert {
        (case["aba_row_threshold"], case["producer_space"])
        for case in n16.cases
        if case["protocol"] == "octopus" and not case["octopus_root_only_best_case"]
    } == {(10, 20), (10, 30)}


def test_ready_fix_matrix_keeps_10_30_and_covers_both_fault_modes():
    matrix = ExperimentMatrix.load(READY_FIX_MATRIX)
    assert [campaign.node_count for campaign in matrix.campaigns] == [8, 8, 16, 16]
    assert {case["round"] for campaign in matrix.campaigns for case in campaign.cases} == {100}
    assert {
        (case["aba_row_threshold"], case["producer_space"])
        for campaign in matrix.campaigns
        for case in campaign.cases
    } == {(10, 30)}
    assert {
        (campaign.node_count, case["faults"], tuple(case["faulty_nodes"]))
        for campaign in matrix.campaigns
        for case in campaign.cases
    } == {
        (8, 0, ()),
        (8, 2, (0, 4)),
        (16, 0, ()),
        (16, 5, (0, 1, 2, 4, 6)),
    }
