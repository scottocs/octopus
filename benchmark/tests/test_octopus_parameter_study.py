import json
from pathlib import Path

import pytest

from local.summarize_octopus_param_exploration import (
    _mean_std,
    _obvious_outliers,
    _replicate,
)


def test_replicate_is_derived_from_run_label_suffix():
    base = 'config-wan8-param-study-n16-r200-b200-v1'
    assert _replicate(base) == 1
    assert _replicate(base + '-rep2') == 2
    assert _replicate(base + '-rep3') == 3


def test_mean_std_uses_sample_standard_deviation():
    mean, std = _mean_std([10, 20, 30])
    assert mean == 20
    assert std == pytest.approx(10)


def test_obvious_outlier_requires_two_consistent_reference_runs():
    consistent_pair = [
        {'replicate': 1, 'throughput_tps': 100},
        {'replicate': 2, 'throughput_tps': 105},
        {'replicate': 3, 'throughput_tps': 160},
    ]
    gradual_spread = [
        {'replicate': 1, 'throughput_tps': 100},
        {'replicate': 2, 'throughput_tps': 120},
        {'replicate': 3, 'throughput_tps': 150},
    ]

    assert _obvious_outliers(consistent_pair, 'throughput_tps') == [3]
    assert _obvious_outliers(gradual_spread, 'throughput_tps') == []


def test_manifest_cases_cover_threshold_multiplier_grid():
    manifest_path = (
        Path(__file__).parents[1]
        / 'experiments'
        / 'octopus-local-parameter-study-v1.json'
    )
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    design = manifest['parameter_design']
    expected = {
        (threshold, threshold * multiplier)
        for threshold in design['aba_row_thresholds']
        for multiplier in design['producer_space_multipliers']
    }
    actual = {
        (case['aba_row_threshold'], case['producer_space'])
        for case in design['cases']
    }

    assert actual == expected
    assert len(actual) == 18
