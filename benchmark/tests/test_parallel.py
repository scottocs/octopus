import time

import pytest

from aliyun.parallel import ParallelStageError, parallel_map


def test_parallel_map_preserves_input_order():
    def worker(value):
        time.sleep((4 - value) * 0.005)
        return value * 10

    assert parallel_map("order", [1, 2, 3], worker) == [10, 20, 30]


def test_parallel_map_collects_target_errors():
    def worker(value):
        if value in {2, 4}:
            raise ValueError(f"bad {value}")
        return value

    with pytest.raises(ParallelStageError) as captured:
        parallel_map("failure", [1, 2, 3, 4], worker)

    assert set(captured.value.failures) == {"2", "4"}
