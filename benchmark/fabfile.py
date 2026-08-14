import os
import subprocess
import sys

from fabric import task

from benchmark.docker_local import DockerLocalBench
from benchmark.local import LocalBench
from benchmark.logs import ParseError, LogParser
from benchmark.utils import Print, PathMaker, BenchError
from benchmark.plot import Ploter, PlotError
from aliyun.instance import AliyunInstanceManager
from aliyun.foundation import AliyunFoundationManager
from aliyun.matrix import ExperimentMatrix
from aliyun.runner import WanRunner
from aliyun.settings import AliyunSettings
from aliyun.artifacts import sha256_file
from aliyun.topology import (
    active_node_ids,
    balanced_faulty_nodes,
    node_ids_by_region,
    validate_node_count,
)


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
    alea_queue_sizes='1',
    delay_ms='50',
    jitter_ms='25',
    bandwidth='1gbit',
    loss_pct='0',
    cpus='1',
    memory='4g',
    cpu_stress_load='0',
    cpu_stress_workers='1',
    wait_seconds='3',
    max_run_seconds='auto',
    smvba_timeout_seconds='auto',
    startup_wait='0',
    resource_sample_interval='5',
    topology_csvs='',
    intra_region_rtt_ms='1',
    intra_region_jitter_ms='0.1',
    faulty_nodes='',
    run_label='',
    auto_plot='1',
    plot_output='plots/local_sim_throughput_by_batch.png',
):
    ''' Run local benchmarks in Docker containers with optional netem/cpu limits '''
    node_list = _split_csv(nodes, int)
    protocol_list = _split_csv(protocols)
    batch_size_list = _split_csv(batch_sizes, int)
    aba_row_threshold_list = _split_csv(aba_row_thresholds, int)
    producer_space_list = _split_csv(producer_spaces, int)
    alea_queue_size_list = _split_csv(alea_queue_sizes, int)
    if not alea_queue_size_list or any(value <= 0 for value in alea_queue_size_list):
        Print.error(BenchError(
            'Invalid AleaBFT queue sizes',
            ValueError('alea_queue_sizes must contain positive integers'),
        ))
        return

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
        'memory': str(memory).strip(),
        'cpu_stress_load': int(float(cpu_stress_load)),
        'cpu_stress_workers': int(cpu_stress_workers),
        'wait_seconds': int(wait_seconds),
        'max_run_seconds': _max_run_seconds_for_local_sim(max_run_seconds, duration, wait_seconds),
        'startup_wait': float(startup_wait),
        'resource_sample_interval': float(resource_sample_interval),
        'topology_csvs': _split_csv(topology_csvs),
        'intra_region_rtt_ms': float(intra_region_rtt_ms),
        'intra_region_jitter_ms': float(intra_region_jitter_ms),
        'run_label': str(run_label).strip(),
    }
    octopus_param_pairs = list(zip(aba_row_threshold_list, producer_space_list))
    plot_filter = ''
    completed = 0
    failures = []

    resolved_faults = []

    for node_index, node_count in enumerate(node_list):
        node_faults = _faults_for_node_count(faults, node_count, node_index)
        raw_faulty_nodes = str(faulty_nodes).strip().lower()
        if raw_faulty_nodes == 'balanced':
            selected_faulty_nodes = list(
                balanced_faulty_nodes(node_count, node_faults)
            )
        elif raw_faulty_nodes:
            selected_faulty_nodes = _split_csv(faulty_nodes, int)
        else:
            selected_faulty_nodes = list(range(node_faults))
        if len(selected_faulty_nodes) != node_faults:
            raise ValueError('faulty_nodes length must equal faults')
        resolved_faults.append(node_faults)
        for protocol in protocol_list:
            for batch_size in batch_size_list:
                base_params = {
                    'nodes': node_count,
                    'tx_size': int(tx_size),
                    'faults': node_faults,
                    'faulty_nodes': selected_faulty_nodes,
                    'duration': int(duration),
                    'runs': int(runs),
                    'protocol': protocol,
                    'batch_size': batch_size,
                    'round': int(round),
                    'log_level': int(log_level),
                }

                variants = [{}]
                if protocol == 'octopus':
                    variants = [
                        {
                            'aba_row_threshold': aba_row_threshold,
                            'producer_space': producer_space,
                        }
                        for aba_row_threshold, producer_space in octopus_param_pairs
                    ]
                elif protocol == 'aleabft':
                    variants = [
                        {'alea_queue_size': queue_size}
                        for queue_size in alea_queue_size_list
                    ]

                for variant in variants:
                    bench_params = dict(base_params)
                    bench_params.update(variant)
                    if protocol != 'octopus':
                        bench_params['aba_row_threshold'] = 1
                        bench_params['producer_space'] = 51
                    if protocol != 'aleabft':
                        bench_params['alea_queue_size'] = 1
                    if protocol == 'sdumbo':
                        bench_params['mvba_decision_timeout_seconds'] = (
                            _mvba_timeout_seconds_for_local_sim(smvba_timeout_seconds, node_count)
                        )

                    for run_index in range(bench_params['runs']):
                        try:
                            Print.heading(
                                f'Local simulation run {run_index + 1}/{bench_params["runs"]}: '
                                f'nodes={node_count}, faults={node_faults}, '
                                f'protocol={protocol}, batch_size={batch_size}, '
                                f'alea_queue_size={bench_params["alea_queue_size"]}'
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


def _confirm(value, action):
    if not _to_bool(value):
        raise RuntimeError(
            f'{action} changes billable Alibaba Cloud resources; rerun with --confirm=true'
        )


def _confirm_foundation(value):
    if not _to_bool(value):
        raise RuntimeError(
            'aliyun-bootstrap creates persistent Alibaba Cloud network, security-group, '
            'and key-pair resources; rerun with --confirm=true'
        )


def _aliyun_cases(
    nodes='8',
    protocols='octopus,dumbong',
    batch_sizes='1000',
    aba_row_thresholds='10',
    producer_spaces='30',
    root_only_best_case='false',
    tx_size='250',
    faults='0',
    faulty_nodes='',
    duration='auto',
    runs='1',
    round='200',
    log_level='3',
):
    node_count = int(nodes)
    validate_node_count(node_count)
    protocol_list = _split_csv(protocols)
    batch_size_list = _split_csv(batch_sizes, int)
    aba_values = _split_csv(aba_row_thresholds, int)
    producer_values = _split_csv(producer_spaces, int)
    root_only = _to_bool(root_only_best_case)
    if len(aba_values) != len(producer_values):
        raise ValueError(
            'aba_row_thresholds and producer_spaces must have the same number of items'
        )
    raw_faults = str(faults).strip().lower()
    fault_count = (
        (node_count - 1) // 3
        if raw_faults in {'auto', 'max', 'third', '1/3'}
        else int(faults)
    )
    max_faults = (node_count - 1) // 3
    if fault_count < 0 or fault_count > max_faults:
        raise ValueError(f'faults must be between 0 and {max_faults} for WAN8')
    faulty_node_ids = (
        _split_csv(faulty_nodes, int)
        if str(faulty_nodes).strip()
        else list(balanced_faulty_nodes(node_count, fault_count))
    )
    if len(faulty_node_ids) != fault_count:
        raise ValueError('faulty_nodes length must equal faults')
    if len(set(faulty_node_ids)) != len(faulty_node_ids):
        raise ValueError('faulty_nodes must be unique')
    if any(index < 0 or index >= node_count for index in faulty_node_ids):
        raise ValueError('faulty_nodes contains an out-of-range node index')
    if int(round) != 200:
        raise ValueError('Alibaba Cloud paper experiments fix round at 200')
    if root_only and (protocol_list != ['octopus'] or fault_count != 0):
        raise ValueError('root_only_best_case requires protocols=octopus and faults=0')
    cases = []
    for protocol in protocol_list:
        for batch_size in batch_size_list:
            case_duration = (
                int(150 + batch_size / 10000 * 100)
                if str(duration).strip().lower() == 'auto'
                else int(float(duration))
            )
            base = {
                'nodes': [node_count],
                'tx_size': int(tx_size),
                'faults': fault_count,
                'faulty_nodes': sorted(faulty_node_ids),
                'duration': case_duration,
                'runs': int(runs),
                'protocol': protocol,
                'batch_size': batch_size,
                'round': int(round),
                'log_level': int(log_level),
                'octopus_root_only_best_case': root_only,
            }
            variants = list(zip(aba_values, producer_values)) if protocol == 'octopus' else [(1, 51)]
            for aba_value, producer_value in variants:
                case = dict(base)
                case['aba_row_threshold'] = aba_value
                case['producer_space'] = producer_value
                cases.append(case)
    return cases


def _validate_auto_release_window(loaded, cases):
    active_seconds = sum(case['duration'] * case['runs'] for case in cases)
    run_count = sum(case['runs'] for case in cases)
    synchronized_delay = getattr(
        getattr(loaded, 'runtime', None),
        'synchronized_start_delay_seconds',
        0,
    )
    launch_delay_seconds = run_count * synchronized_delay
    reserve_seconds = 30 * 60
    watchdog_seconds = loaded.instance.auto_release_minutes * 60
    if active_seconds + launch_delay_seconds + reserve_seconds > watchdog_seconds:
        required_minutes = (
            active_seconds + launch_delay_seconds + reserve_seconds + 59
        ) // 60
        raise ValueError(
            'auto_release_minutes is too short for this campaign; '
            f'use at least {required_minutes} minutes '
            '(active runs, synchronized starts, and a 30-minute provisioning/download reserve)'
        )
    return active_seconds


def _print_hosts(hosts):
    Print.heading(f'Campaign has {len(hosts)} Alibaba Cloud instance(s)')
    for host in hosts:
        print(
            f'node{host.node_id}: {host.region_id}/{host.zone_id} '
            f'{host.instance_id} ssh={host.ssh_ip}'
        )


@task(name='aliyun-doctor')
def aliyun_doctor(ctx, settings='settings.aliyun.json'):
    '''Validate the WAN8 settings without creating resources.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    Print.heading(
        f'Valid Alibaba Cloud configuration: {len(loaded.regions)} region(s), '
        f'{loaded.instance.type}, 100 Mbps'
    )


@task(name='aliyun-bootstrap')
def aliyun_bootstrap(
    ctx,
    settings='settings.aliyun.json',
    public_key='',
    confirm='false',
):
    '''Idempotently prepare the free persistent foundation in all WAN8 regions.'''
    _confirm_foundation(confirm)
    loaded = AliyunSettings.load(settings, require_complete=False)
    results = AliyunFoundationManager(loaded).bootstrap(settings, public_key)
    for result in results:
        print(
            f'{result.region_id:<18} {result.zone_id:<18} '
            f'vpc={result.vpc_id} vsw={result.v_switch_id} '
            f'sg={result.security_group_id} key={result.key_pair_name}'
        )


@task(name='aliyun-plan')
def aliyun_plan(
    ctx,
    settings='settings.aliyun.json',
    nodes='8',
    protocols='octopus,dumbong',
    batch_sizes='1000',
    aba_row_thresholds='10',
    producer_spaces='30',
    root_only_best_case='false',
    faults='0',
    faulty_nodes='',
    duration='auto',
    runs='1',
):
    '''Read-only stock check and campaign size estimate.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    cases = _aliyun_cases(
        nodes=nodes,
        protocols=protocols,
        batch_sizes=batch_sizes,
        aba_row_thresholds=aba_row_thresholds,
        producer_spaces=producer_spaces,
        root_only_best_case=root_only_best_case,
        faults=faults,
        faulty_nodes=faulty_nodes,
        duration=duration,
        runs=runs,
    )
    plans = AliyunInstanceManager(loaded).plan()
    for plan in plans:
        state = 'available' if plan.available else 'UNAVAILABLE'
        print(
            f'{plan.region_id:<18} {plan.zone_id:<18} {state:<12} '
            f'{plan.instance_type} image={plan.image_id}'
        )
    unavailable = [plan.region_id for plan in plans if not plan.available]
    if unavailable:
        raise RuntimeError('instance type unavailable in: ' + ', '.join(unavailable))
    active_seconds = sum(case['duration'] * case['runs'] for case in cases)
    node_count = int(nodes)
    active_count = len(active_node_ids(node_count, cases[0]['faulty_nodes']))
    max_egress_gb = active_count * active_seconds * 100_000_000 / 8 / 1_000_000_000
    Print.heading(
        f'{len(cases)} case(s), {active_seconds}s active time, '
        f'{active_count * active_seconds / 3600:.2f} instance-hours active, '
        f'{max_egress_gb:.2f} GB maximum egress at sustained 100 Mbps'
    )


@task(name='aliyun-matrix-plan')
def aliyun_matrix_plan(
    ctx,
    matrix='experiments/wan8-scale-v2.json',
    campaign='all',
    settings='settings.aliyun.json',
    check_stock='true',
):
    '''Validate and estimate a staged paper matrix without creating instances.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    experiment = ExperimentMatrix.load(matrix)
    selected = experiment.select(campaign)
    if _to_bool(check_stock):
        plans = AliyunInstanceManager(loaded).plan()
        unavailable = [plan.region_id for plan in plans if not plan.available]
        if unavailable:
            raise RuntimeError('instance type unavailable in: ' + ', '.join(unavailable))
    rows, total = experiment.estimate(campaign, bandwidth_mbps=100)
    for matrix_campaign, estimate in zip(selected, rows):
        _validate_auto_release_window(loaded, matrix_campaign.cases)
        print(
            f'{matrix_campaign.id:<28} stage={matrix_campaign.stage:<8} '
            f'n={estimate["logical_nodes"]:<3} f={estimate["faults"]:<2} '
            f'ecs={estimate["instances"]:<3} '
            f'cases={estimate["cases"]:<3} runs={estimate["runs"]:<3} '
            f'active={estimate["active_minutes"]:>5.1f}m '
            f'instance-hours={estimate["instance_hours"]:>5.2f} '
            f'max-egress={estimate["max_egress_gb"]:>6.1f}GB '
            f'seed={matrix_campaign.order_seed}'
        )
    Print.heading(
        f'{experiment.name}: {total["campaigns"]} campaign(s), '
        f'{total["cases"]} cases/runs, '
        f'{total["active_seconds"] / 60:.1f} active minutes, '
        f'{total["instance_hours"]:.2f} instance-hours, '
        f'{total["max_egress_gb"]:.1f} GB theoretical maximum egress'
    )


@task(name='aliyun-matrix-prepare')
def aliyun_matrix_prepare(
    ctx,
    matrix='experiments/wan8-scale-v2.json',
    campaign='all',
    settings='settings.aliyun.json',
):
    '''Build Linux artifacts and generate every selected config locally.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    experiment = ExperimentMatrix.load(matrix)
    result = experiment.preflight(loaded, selector=campaign)
    Print.heading(
        f'Prepared {result["matrix"]}: {result["campaigns"]} campaign(s), '
        f'{result["cases"]} cases, {result["configs"]} node configs'
    )
    print(f'node_binary_sha256={result["node_binary_sha256"]}')
    print(f'bundle_sha256={result["bundle_sha256"]}')
    print(f'preflight_output={result["output_root"]}')


@task(name='aliyun-matrix-campaign')
def aliyun_matrix_campaign(
    ctx,
    matrix_campaign,
    matrix='experiments/wan8-scale-v2.json',
    campaign_id='',
    settings='settings.aliyun.json',
    confirm='false',
):
    '''Run exactly one confirmed campaign from the staged paper matrix.'''
    _confirm(confirm, 'aliyun-matrix-campaign')
    loaded = AliyunSettings.load(settings, require_complete=True)
    experiment = ExperimentMatrix.load(matrix)
    selected = experiment.select(matrix_campaign)
    if len(selected) != 1:
        raise ValueError('matrix_campaign must select exactly one campaign')
    plan = selected[0]
    _validate_auto_release_window(loaded, plan.cases)
    resolved_campaign_id = campaign_id or f'{experiment.name}-{plan.id}'
    manager = AliyunInstanceManager(loaded)
    runner = WanRunner(loaded, resolved_campaign_id, [])
    build_info = runner.build_before_instances()
    hosts = []
    completed = []
    try:
        hosts, creation = manager.create_campaign(
            resolved_campaign_id,
            node_ids_by_region=plan.allocation(len(loaded.regions)),
        )
        runner.set_hosts(hosts)
        runner.connect_all()
        runner.upload_bundle()
        prepared = runner.prepare_cases(plan.cases)
        clocks = runner.verify_clock_sync()
        runner.write_campaign_manifest(
            plan.cases,
            clocks,
            build_info,
            creation,
            experiment={
                'matrix_name': experiment.name,
                'matrix_sha256': sha256_file(experiment.source),
                'matrix_campaign': plan.id,
                'stage': plan.stage,
                'replicate': plan.replicate,
                'order_seed': plan.order_seed,
            },
        )
        runner.probe_topology('pre')
        completed = runner.run_cases(prepared)
        runner.probe_topology('post')
    finally:
        runner.close()
        if hosts:
            manager.terminate_campaign(resolved_campaign_id)
    for result in runner.parse_downloaded(completed):
        print(result)
    _raise_invalid_aliyun_runs(runner)


@task(name='aliyun-create')
def aliyun_create(
    ctx,
    campaign,
    settings='settings.aliyun.json',
    instances_per_region='1',
    confirm='false',
):
    '''Create one tagged pay-as-you-go testbed in parallel across all regions.'''
    _confirm(confirm, 'aliyun-create')
    loaded = AliyunSettings.load(settings, require_complete=True)
    hosts, _ = AliyunInstanceManager(loaded).create_campaign(
        campaign, instances_per_region=int(instances_per_region)
    )
    _print_hosts(hosts)


@task(name='aliyun-info')
def aliyun_info(ctx, campaign, settings='settings.aliyun.json'):
    '''Show all instances belonging to one exact campaign tag.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    _print_hosts(AliyunInstanceManager(loaded).hosts(campaign))


@task(name='aliyun-destroy')
def aliyun_destroy(ctx, campaign, settings='settings.aliyun.json', confirm='false'):
    '''Release only instances matching the exact project and campaign tags.'''
    _confirm(confirm, 'aliyun-destroy')
    loaded = AliyunSettings.load(settings, require_complete=True)
    released = AliyunInstanceManager(loaded).terminate_campaign(campaign)
    Print.heading(f'Released Alibaba Cloud campaign {campaign}: {released}')


@task(name='aliyun-stop')
def aliyun_stop(ctx, campaign, settings='settings.aliyun.json', confirm='false'):
    '''Stop a campaign in economical mode; disks continue to incur charges.'''
    _confirm(confirm, 'aliyun-stop')
    loaded = AliyunSettings.load(settings, require_complete=True)
    print(AliyunInstanceManager(loaded).stop_campaign(campaign))


@task(name='aliyun-start')
def aliyun_start(ctx, campaign, settings='settings.aliyun.json', confirm='false'):
    '''Start an economically stopped campaign.'''
    _confirm(confirm, 'aliyun-start')
    loaded = AliyunSettings.load(settings, require_complete=True)
    print(AliyunInstanceManager(loaded).start_campaign(campaign))


def _case_allocation(loaded, cases):
    keys = {
        (max(case['nodes']), tuple(case.get('faulty_nodes') or []))
        for case in cases
    }
    if len(keys) != 1:
        raise ValueError('one Alibaba Cloud campaign cannot mix node/fault allocations')
    node_count, faulty_nodes = next(iter(keys))
    return node_ids_by_region(
        node_count,
        faulty_nodes,
        region_count=len(loaded.regions),
    )


def _run_aliyun_existing(loaded, campaign, cases, creation_info=None, prebuilt=None):
    manager = AliyunInstanceManager(loaded)
    hosts = manager.hosts(campaign, node_ids_by_region=_case_allocation(loaded, cases))
    if not hosts:
        raise RuntimeError(f'no running instances found for campaign {campaign}')
    runner = WanRunner(loaded, campaign, hosts)
    build_info = prebuilt or runner.build_before_instances()
    completed = []
    try:
        runner.connect_all()
        runner.upload_bundle()
        prepared = runner.prepare_cases(cases)
        clocks = runner.verify_clock_sync()
        runner.write_campaign_manifest(cases, clocks, build_info, creation_info)
        runner.probe_topology('pre')
        completed = runner.run_cases(prepared)
        runner.probe_topology('post')
    finally:
        runner.close()
    return runner, completed


def _raise_invalid_aliyun_runs(runner):
    if not runner.run_failures:
        return
    details = '; '.join(
        f"{failure['protocol']}/{failure['config_name']}/"
        f"run-{failure['run_index'] + 1:03d}: {failure['error']}"
        for failure in runner.run_failures
    )
    raise RuntimeError(f'{len(runner.run_failures)} Alibaba Cloud run(s) invalid: {details}')


@task(name='aliyun-remote')
def aliyun_remote(
    ctx,
    campaign,
    settings='settings.aliyun.json',
    nodes='8',
    protocols='octopus,dumbong',
    batch_sizes='1000',
    aba_row_thresholds='10',
    producer_spaces='30',
    root_only_best_case='false',
    faults='0',
    faulty_nodes='',
    duration='auto',
    runs='1',
):
    '''Run on an existing campaign without changing instance lifecycle.'''
    loaded = AliyunSettings.load(settings, require_complete=True)
    cases = _aliyun_cases(
        nodes=nodes,
        protocols=protocols,
        batch_sizes=batch_sizes,
        aba_row_thresholds=aba_row_thresholds,
        producer_spaces=producer_spaces,
        root_only_best_case=root_only_best_case,
        faults=faults,
        faulty_nodes=faulty_nodes,
        duration=duration,
        runs=runs,
    )
    runner, completed = _run_aliyun_existing(loaded, campaign, cases)
    for result in runner.parse_downloaded(completed):
        print(result)
    _raise_invalid_aliyun_runs(runner)


@task(name='aliyun-campaign')
def aliyun_campaign(
    ctx,
    campaign,
    settings='settings.aliyun.json',
    nodes='8',
    protocols='octopus,dumbong',
    batch_sizes='1000',
    aba_row_thresholds='10',
    producer_spaces='30',
    root_only_best_case='false',
    faults='0',
    faulty_nodes='',
    duration='auto',
    runs='1',
    confirm='false',
):
    '''Build locally, create WAN8, run, download, release, and only then parse.'''
    _confirm(confirm, 'aliyun-campaign')
    loaded = AliyunSettings.load(settings, require_complete=True)
    cases = _aliyun_cases(
        nodes=nodes,
        protocols=protocols,
        batch_sizes=batch_sizes,
        aba_row_thresholds=aba_row_thresholds,
        producer_spaces=producer_spaces,
        root_only_best_case=root_only_best_case,
        faults=faults,
        faulty_nodes=faulty_nodes,
        duration=duration,
        runs=runs,
    )
    _validate_auto_release_window(loaded, cases)
    manager = AliyunInstanceManager(loaded)
    runner = WanRunner(loaded, campaign, [])
    build_info = runner.build_before_instances()
    hosts = []
    completed = []
    try:
        hosts, creation = manager.create_campaign(
            campaign,
            node_ids_by_region=_case_allocation(loaded, cases),
        )
        runner.set_hosts(hosts)
        runner.connect_all()
        runner.upload_bundle()
        prepared = runner.prepare_cases(cases)
        clocks = runner.verify_clock_sync()
        runner.write_campaign_manifest(cases, clocks, build_info, creation)
        runner.probe_topology('pre')
        completed = runner.run_cases(prepared)
        runner.probe_topology('post')
    finally:
        runner.close()
        if hosts:
            manager.terminate_campaign(campaign)
    for result in runner.parse_downloaded(completed):
        print(result)
    _raise_invalid_aliyun_runs(runner)


@task
def plot(ctx):
    ''' Plot performance using the legacy local result layout. '''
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
