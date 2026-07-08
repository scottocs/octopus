import os
import subprocess
import sys

from fabric import task

from benchmark.docker_local import DockerLocalBench
from benchmark.local import LocalBench
from benchmark.logs import ParseError, LogParser
from benchmark.utils import Print, PathMaker
from benchmark.plot import Ploter, PlotError
from aws.instance import InstanceManager
from aws.remote import Bench, BenchError


@task
def local(ctx):
    ''' Run benchmarks on localhost '''
    bench_params = {
        'nodes': 4,
        'tx_size': 200,
        'faults': 0,
        'duration': 60,
        'runs': 1,
        'protocol': 'octopus',   # octopus / sdumbo / dumbong / aleabft
        'batch_size': 500,
        'round': 50,
        'log_level': 1,
        'aba_row_threshold': 10,
        'producer_space': 21,
    }
    try:
        ret = LocalBench(bench_params).run(debug=False).result()
        print(ret)
    except BenchError as e:
        Print.error(e)


def _split_csv(value, cast=str):
    items = [x.strip() for x in str(value).split(',') if x.strip()]
    return [cast(x) for x in items]


def _to_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {'1', 'true', 'yes', 'y', 'on'}


def _faults_for_node_count(faults, node_count, node_index):
    raw = str(faults).strip().lower()
    if raw in {'auto', 'max', 'third', '1/3'}:
        return (int(node_count) - 1) // 3

    values = _split_csv(faults, int)
    if len(values) == 1:
        return values[0]
    if len(values) <= node_index:
        raise ValueError('faults must be auto, one value, or one value per node count')
    return values[node_index]


def _max_run_seconds_for_local_sim(value, duration, wait_seconds):
    raw = str(value).strip().lower()
    if raw in {'auto', ''}:
        margin = max(10, 2 * int(wait_seconds) + 2)
        return max(1, int(duration) - margin)
    return max(0, int(float(value)))


def _mvba_timeout_seconds_for_local_sim(value, node_count):
    raw = str(value).strip().lower()
    if raw in {'auto', ''}:
        return max(20, int(node_count) * 2)
    return max(0, int(float(value)))


@task
def local_sim(
    ctx,
    nodes='4,8,16',
    protocols='octopus,sdumbo,dumbong,aleabft',
    batch_sizes='1000,2000,3000,4000,5000',
    tx_size='250',
    faults='auto',
    duration='300',
    runs='1',
    round='100',
    log_level='3',
    aba_row_thresholds='10',
    producer_spaces='30',
    delay_ms='50',
    jitter_ms='25',
    bandwidth='1gbit',
    loss_pct='0',
    cpus='1',
    cpu_stress_load='0',
    cpu_stress_workers='1',
    wait_seconds='3',
    max_run_seconds='auto',
    smvba_timeout_seconds='auto',
    startup_wait='0',
    resource_sample_interval='5',
    auto_plot='1',
    plot_output='plots/local_sim_throughput_by_batch.png',
):
    ''' Run local benchmarks in Docker containers with optional netem/cpu limits '''
    node_list = _split_csv(nodes, int)
    protocol_list = _split_csv(protocols)
    batch_size_list = _split_csv(batch_sizes, int)
    aba_row_threshold_list = _split_csv(aba_row_thresholds, int)
    producer_space_list = _split_csv(producer_spaces, int)

    if len(aba_row_threshold_list) != len(producer_space_list):
        Print.error(BenchError(
            'Invalid octopus params',
            ValueError('aba_row_thresholds and producer_spaces must have the same number of items'),
        ))
        return

    simulation_params = {
        'delay_ms': int(delay_ms),
        'jitter_ms': int(jitter_ms),
        'bandwidth': str(bandwidth).strip(),
        'loss_pct': str(loss_pct).strip(),
        'cpus': str(cpus).strip(),
        'cpu_stress_load': int(float(cpu_stress_load)),
        'cpu_stress_workers': int(cpu_stress_workers),
        'wait_seconds': int(wait_seconds),
        'max_run_seconds': _max_run_seconds_for_local_sim(max_run_seconds, duration, wait_seconds),
        'startup_wait': float(startup_wait),
        'resource_sample_interval': float(resource_sample_interval),
    }
    octopus_param_pairs = list(zip(aba_row_threshold_list, producer_space_list))
    plot_filter = ''
    completed = 0
    failures = []

    resolved_faults = []

    for node_index, node_count in enumerate(node_list):
        node_faults = _faults_for_node_count(faults, node_count, node_index)
        resolved_faults.append(node_faults)
        for protocol in protocol_list:
            for batch_size in batch_size_list:
                base_params = {
                    'nodes': node_count,
                    'tx_size': int(tx_size),
                    'faults': node_faults,
                    'duration': int(duration),
                    'runs': int(runs),
                    'protocol': protocol,
                    'batch_size': batch_size,
                    'round': int(round),
                    'log_level': int(log_level),
                }

                variants = [{}]
                if protocol in ('octopus', 'octopus-2'):
                    variants = [
                        {
                            'aba_row_threshold': aba_row_threshold,
                            'producer_space': producer_space,
                        }
                        for aba_row_threshold, producer_space in octopus_param_pairs
                    ]

                for variant in variants:
                    bench_params = dict(base_params)
                    bench_params.update(variant)
                    if protocol not in ('octopus', 'octopus-2'):
                        bench_params['aba_row_threshold'] = 1
                        bench_params['producer_space'] = 51
                    if protocol == 'sdumbo':
                        bench_params['mvba_decision_timeout_seconds'] = (
                            _mvba_timeout_seconds_for_local_sim(smvba_timeout_seconds, node_count)
                        )

                    for run_index in range(bench_params['runs']):
                        try:
                            Print.heading(
                                f'Local simulation run {run_index + 1}/{bench_params["runs"]}: '
                                f'nodes={node_count}, faults={node_faults}, '
                                f'protocol={protocol}, batch_size={batch_size}'
                            )
                            bench = DockerLocalBench(bench_params, simulation_params)
                            plot_filter = bench.simulation_suffix
                            parser = bench.run(debug=False)
                            parser.print(
                                PathMaker.result_file(
                                    bench_params['nodes'],
                                    bench_params['batch_size'],
                                    bench_params['tx_size'],
                                    bench_params['faults'],
                                    protocol,
                                    bench.config_name,
                                )
                            )
                            print(parser.result())
                            completed += 1
                        except BenchError as e:
                            failures.append((node_count, node_faults, protocol, batch_size, str(e)))
                            Print.error(e)

    if _to_bool(auto_plot) and plot_filter and completed > 0:
        Print.heading('Generating local benchmark plots')
        subprocess.run(
            [
                sys.executable,
                os.path.join('local', 'plot_throughput_by_batch.py'),
                '--output', plot_output,
                '--include-substring', plot_filter,
                '--batch-sizes', ','.join(str(x) for x in batch_size_list),
                '--faults', ','.join(str(x) for x in sorted(set(resolved_faults))),
            ],
            check=True,
        )

    if failures:
        Print.warn(f'{len(failures)} local simulation run(s) failed')
        for node_count, node_faults, protocol, batch_size, error in failures[:10]:
            Print.warn(
                f'failed: nodes={node_count}, faults={node_faults}, '
                f'protocol={protocol}, batch_size={batch_size}: {error}'
            )


@task
def create(ctx, nodes=4):
    ''' Create a testbed. nodes = instances per region '''
    try:
        mgr = InstanceManager.make()
        regions = len(mgr.settings.aws_regions)
        instance_list = [int(nodes)] * regions
        mgr.create_instances(instance_list)
    except BenchError as e:
        Print.error(e)


@task
def destroy(ctx):
    ''' Destroy the testbed '''
    try:
        InstanceManager.make().terminate_instances()
    except BenchError as e:
        Print.error(e)


@task
def start(ctx, max=10):
    ''' Start at most `max` machines per data center '''
    try:
        InstanceManager.make().start_instances(max)
    except BenchError as e:
        Print.error(e)


@task
def stop(ctx):
    ''' Stop all machines '''
    try:
        InstanceManager.make().stop_instances()
    except BenchError as e:
        Print.error(e)


@task
def info(ctx):
    ''' Display connect information about all the available machines '''
    try:
        InstanceManager.make().print_info()
    except BenchError as e:
        Print.error(e)


@task
def install(ctx):
    ''' Install Go and the octopus repo on all machines '''
    try:
        Bench(ctx).install()
    except BenchError as e:
        Print.error(e)


@task
def remote(
    ctx,
    nodes='4',
    protocols='octopus,sdumbo,dumbong,aleabft',
    batch_sizes='1000',
    aba_row_thresholds='10',
    producer_spaces='30',
):
    ''' Run benchmarks on AWS for multiple protocols and batch sizes '''
    protocol_list = [p.strip() for p in protocols.split(',')]
    batch_size_list = [int(b) for b in batch_sizes.split(',')]
    aba_row_threshold_list = [int(a) for a in aba_row_thresholds.split(',')]
    producer_space_list = [int(p) for p in producer_spaces.split(',')]
    octopus_param_pairs = list(zip(aba_row_threshold_list, producer_space_list))

    if len(aba_row_threshold_list) != len(producer_space_list):
        Print.error(BenchError(
            'Invalid octopus params',
            ValueError('aba_row_thresholds and producer_spaces must have the same number of items'),
        ))
        return

    for protocol in protocol_list:
        for batch_size in batch_size_list:
            base_params = {
                'nodes': [int(nodes)],
                'tx_size': 250,
                'faults': 0,
                'duration': 150+batch_size/10000*100,
                'runs': 1,
                'protocol': protocol,
                'batch_size': batch_size,
                'round': 100,
                'log_level': 3,
            }

            if protocol == 'octopus':
                for aba_row_threshold, producer_space in octopus_param_pairs:
                    bench_params = dict(base_params)
                    bench_params['aba_row_threshold'] = aba_row_threshold
                    bench_params['producer_space'] = producer_space
                    try:
                        print(
                            f'Running protocol={protocol}, batch_size={batch_size}, '
                            f'aba_row_threshold={aba_row_threshold}, producer_space={producer_space}'
                        )
                        Bench(ctx).run(bench_params, debug=False)
                    except BenchError as e:
                        Print.error(e)
            else:
                try:
                    print(f'Running protocol={protocol}, batch_size={batch_size}')
                    Bench(ctx).run(base_params, debug=False)
                except BenchError as e:
                    Print.error(e)


@task
def plot(ctx):
    ''' Plot performance using the logs generated by "fab remote" '''
    plot_params = {
        'nodes': [10, 20, 50],
        'tx_size': 250,
        'faults': [0],
        'max_latency': [3_000, 6_000]
    }
    try:
        Ploter.plot(plot_params)
    except PlotError as e:
        Print.error(BenchError('Failed to plot performance', e))


@task
def kill(ctx):
    ''' Stop execution on all machines '''
    try:
        Bench(ctx).kill()
    except BenchError as e:
        Print.error(e)


@task
def logs(ctx, protocol='octopus', config_name=''):
    ''' Print a summary of the logs '''
    try:
        if not config_name:
            protocol_dir = PathMaker.protocol_path(protocol)
            if not os.path.isdir(protocol_dir):
                Print.warn(f'No benchmark outputs found for protocol={protocol}')
                return

            candidates = [
                name for name in os.listdir(protocol_dir)
                if os.path.isdir(os.path.join(protocol_dir, name))
            ]
            if not candidates:
                Print.warn(f'No config directories found under {protocol_dir}')
                return

            config_name = max(
                candidates,
                key=lambda name: os.path.getmtime(os.path.join(protocol_dir, name)),
            )

        print(LogParser.process(
            PathMaker.logs_path(protocol, config_name),
            PathMaker.stats_path(protocol, config_name),
            protocol=protocol,
        ).result())
    except ParseError as e:
        Print.error(BenchError('Failed to parse logs', e))
