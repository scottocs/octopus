import pytest

from aliyun.topology import (
    TopologyError,
    active_node_ids,
    balanced_faulty_nodes,
    maximum_faults,
    node_ids_by_region,
)


@pytest.mark.parametrize(
    ("nodes", "faults"),
    [(8, 2), (16, 5), (32, 10), (64, 21), (96, 31)],
)
def test_maximum_faults_and_balanced_sparse_allocation(nodes, faults):
    faulty = balanced_faulty_nodes(nodes, faults)
    allocation = node_ids_by_region(nodes, faulty)

    assert maximum_faults(nodes) == faults
    assert len(faulty) == faults
    assert sum(map(len, allocation)) == nodes - faults
    assert max(map(len, allocation)) - min(map(len, allocation)) <= 1
    assert set(active_node_ids(nodes, faulty)).isdisjoint(faulty)


def test_fault_order_keeps_wan8_virginia_and_tokyo_first():
    assert balanced_faulty_nodes(8, 2) == (0, 4)


def test_only_requested_scale_points_are_accepted():
    with pytest.raises(TopologyError, match="one of"):
        node_ids_by_region(24)
