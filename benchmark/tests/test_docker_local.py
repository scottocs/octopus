import csv

import pytest

from benchmark.docker_local import DockerLocalBench
from benchmark.utils import BenchError


REGIONS = DockerLocalBench.WAN8_REGIONS


def _bench_parameters():
    return {
        'nodes': 16,
        'tx_size': 250,
        'faults': 0,
        'duration': 10,
        'runs': 1,
        'protocol': 'octopus',
        'batch_size': 1000,
        'round': 10,
        'log_level': 3,
        'aba_row_threshold': 10,
        'producer_space': 30,
    }


def _write_topology(path, omit=None, rtt_offset=0):
    fields = [
        'source_node',
        'source_region',
        'destination_node',
        'destination_region',
        'rtt_avg_ms',
        'rtt_mdev_ms',
    ]
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for source_id, source in enumerate(REGIONS):
            for destination_id, destination in enumerate(REGIONS):
                if source == destination or (source, destination) == omit:
                    continue
                writer.writerow({
                    'source_node': source_id,
                    'source_region': source,
                    'destination_node': destination_id,
                    'destination_region': destination,
                    'rtt_avg_ms': 100 + source_id + destination_id + rtt_offset,
                    'rtt_mdev_ms': 2,
                })


def test_topology_profile_aggregates_samples_and_halves_rtt(tmp_path):
    first = tmp_path / 'first.csv'
    second = tmp_path / 'second.csv'
    _write_topology(first, rtt_offset=0)
    _write_topology(second, rtt_offset=20)

    bench = DockerLocalBench(
        _bench_parameters(),
        {'topology_csvs': [first, second]},
    )

    link = bench.topology_profile['links'][(REGIONS[0], REGIONS[1])]
    assert bench.topology_profile['sample_count'] == 112
    assert link['samples'] == 2
    assert link['rtt_mean_ms'] == pytest.approx(111)
    assert link['delay_ms'] == pytest.approx(55.5)
    assert link['jitter_ms'] == pytest.approx((10 ** 2 + 2 ** 2) ** 0.5 / 2)


def test_topology_node_mapping_uses_node_id_modulo_eight(tmp_path):
    topology = tmp_path / 'topology.csv'
    _write_topology(topology)
    bench = DockerLocalBench(
        _bench_parameters(),
        {
            'topology_csvs': [topology],
            'intra_region_rtt_ms': 1,
            'intra_region_jitter_ms': 0.1,
        },
    )

    rows = dict(
        (destination, (delay, jitter))
        for destination, delay, jitter in bench._topology_rows_for_node(0, 16)
    )
    assert rows['node8'] == pytest.approx((0.5, 0.1))
    assert rows['node1'][0] == pytest.approx(50.5)


def test_topology_suffix_contains_content_hash(tmp_path):
    topology = tmp_path / 'topology.csv'
    _write_topology(topology)
    bench = DockerLocalBench(
        _bench_parameters(),
        {'topology_csvs': [topology]},
    )

    assert f'wan8{bench.topology_profile["sha256"][:10]}' in bench.simulation_suffix


def test_topology_profile_rejects_missing_directed_pair(tmp_path):
    topology = tmp_path / 'topology.csv'
    _write_topology(topology, omit=(REGIONS[0], REGIONS[1]))

    with pytest.raises(BenchError, match='Invalid WAN topology CSV'):
        DockerLocalBench(
            _bench_parameters(),
            {'topology_csvs': [topology]},
        )


def test_uniform_delay_mode_remains_available():
    bench = DockerLocalBench(
        _bench_parameters(),
        {'delay_ms': 50, 'jitter_ms': 25, 'bandwidth': '100mbit'},
    )

    assert bench.topology_profile is None
    assert bench.simulation_suffix.startswith('docker-d50ms-j25ms-bw100mbit')


def test_resource_limits_are_part_of_reproducible_suffix():
    bench = DockerLocalBench(
        _bench_parameters(),
        {'bandwidth': '100mbit', 'cpus': '1', 'memory': '4g'},
    )

    assert 'bw100mbit-cpus1-mem4g' in bench.simulation_suffix
