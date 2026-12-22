import csv
import hashlib
import os
import re
import shutil
import statistics
import subprocess
import time
from collections import defaultdict

import yaml

from benchmark.config import GoConfigGenerator, BenchParameters, ConfigError
from benchmark.logs import LogParser, ParseError
from benchmark.utils import BenchError, PathMaker, Print


class DockerLocalBench:
    BASE_PORT = 9000
    IMAGE_NAME = 'octopus-local-bench:latest'
    NETWORK_NAME = 'octopus-local-bench'
    IMAGE_READY = False
    WAN8_REGIONS = (
        'us-east-1',
        'us-west-1',
        'eu-central-1',
        'me-east-1',
        'ap-northeast-1',
        'cn-hongkong',
        'ap-southeast-1',
        'ap-southeast-5',
    )

    def __init__(self, bench_parameters_dict, simulation_parameters=None):
        try:
            self.bench_parameters = BenchParameters(bench_parameters_dict)
        except ConfigError as e:
            raise BenchError('Invalid bench parameters', e)

        simulation_parameters = simulation_parameters or {}
        self.delay_ms = int(simulation_parameters.get('delay_ms', 0))
        self.jitter_ms = int(simulation_parameters.get('jitter_ms', 0))
        self.bandwidth = str(simulation_parameters.get('bandwidth', '')).strip()
        self.loss_pct = str(simulation_parameters.get('loss_pct', '0')).strip()
        self.cpus = str(simulation_parameters.get('cpus', '')).strip()
        self.memory = str(simulation_parameters.get('memory', '')).strip()
        self.cpu_stress_load = int(float(simulation_parameters.get('cpu_stress_load', 0)))
        self.cpu_stress_workers = int(simulation_parameters.get('cpu_stress_workers', 1))
        self.wait_seconds = int(simulation_parameters.get('wait_seconds', 3))
        self.max_run_seconds = int(simulation_parameters.get('max_run_seconds', 0))
        self.startup_wait = float(simulation_parameters.get('startup_wait', 0))
        self.resource_sample_interval = float(
            simulation_parameters.get('resource_sample_interval', 5)
        )
        self.run_label = self._safe_name(simulation_parameters.get('run_label', ''))
        self.topology_csvs = self._topology_paths(
            simulation_parameters.get('topology_csvs', [])
        )
        self.intra_region_rtt_ms = float(
            simulation_parameters.get('intra_region_rtt_ms', 1)
        )
        self.intra_region_jitter_ms = float(
            simulation_parameters.get('intra_region_jitter_ms', 0.1)
        )
        raw_link_bw_col = str(
            simulation_parameters.get('link_bandwidth_col', '')
        ).strip()
        self.link_bandwidth_col = (
            '' if raw_link_bw_col.lower() in ('', 'none') else raw_link_bw_col
        )
        self.topology_profile = (
            self._load_topology_profile(self.topology_csvs)
            if self.topology_csvs
            else None
        )
        self.config_name = ''
        self.last_completed_early = False

    def __getattr__(self, attr):
        return getattr(self.bench_parameters, attr)

    @staticmethod
    def _safe_name(value):
        value = re.sub(r'[^a-zA-Z0-9_.-]+', '-', str(value))
        return value.strip('-').lower() or 'default'

    @staticmethod
    def _topology_paths(value):
        if not value:
            return []
        values = value if isinstance(value, (list, tuple)) else str(value).split(',')
        return [
            os.path.abspath(os.path.expanduser(str(path).strip()))
            for path in values
            if str(path).strip()
        ]

    def _load_topology_profile(self, paths):
        samples = defaultdict(list)
        expected_regions = set(self.WAN8_REGIONS)
        required_fields = {
            'source_node',
            'source_region',
            'destination_node',
            'destination_region',
            'rtt_avg_ms',
            'rtt_mdev_ms',
        }
        if self.link_bandwidth_col:
            required_fields.add(self.link_bandwidth_col)

        try:
            for path in paths:
                with open(path, newline='', encoding='utf-8-sig') as f:
                    reader = csv.DictReader(f)
                    missing_fields = required_fields - set(reader.fieldnames or [])
                    if missing_fields:
                        raise ValueError(
                            f'{path} is missing fields: {sorted(missing_fields)}'
                        )
                    for row in reader:
                        source_region = row['source_region'].strip()
                        destination_region = row['destination_region'].strip()
                        if source_region not in expected_regions:
                            raise ValueError(f'unknown source region: {source_region}')
                        if destination_region not in expected_regions:
                            raise ValueError(
                                f'unknown destination region: {destination_region}'
                            )
                        if source_region == destination_region:
                            continue

                        source_slot = int(row['source_node']) % len(self.WAN8_REGIONS)
                        destination_slot = (
                            int(row['destination_node']) % len(self.WAN8_REGIONS)
                        )
                        if self.WAN8_REGIONS[source_slot] != source_region:
                            raise ValueError(
                                f'node/region mismatch for source node '
                                f'{row["source_node"]}: {source_region}'
                            )
                        if self.WAN8_REGIONS[destination_slot] != destination_region:
                            raise ValueError(
                                f'node/region mismatch for destination node '
                                f'{row["destination_node"]}: {destination_region}'
                            )

                        rtt_avg_ms = float(row['rtt_avg_ms'])
                        rtt_mdev_ms = float(row['rtt_mdev_ms'])
                        if rtt_avg_ms <= 0 or rtt_mdev_ms < 0:
                            raise ValueError('RTT values must be positive')
                        bw_mbps = None
                        if self.link_bandwidth_col:
                            bw_mbps = float(row[self.link_bandwidth_col])
                            if bw_mbps <= 0:
                                raise ValueError('link bandwidth must be positive')
                        samples[(source_region, destination_region)].append(
                            (rtt_avg_ms, rtt_mdev_ms, bw_mbps)
                        )
        except (OSError, TypeError, ValueError) as e:
            raise BenchError('Invalid WAN topology CSV', e)

        expected_pairs = {
            (source, destination)
            for source in self.WAN8_REGIONS
            for destination in self.WAN8_REGIONS
            if source != destination
        }
        missing_pairs = sorted(expected_pairs - set(samples))
        if missing_pairs:
            raise BenchError(
                'Invalid WAN topology CSV',
                ValueError(f'missing directed region pairs: {missing_pairs}'),
            )

        links = {}
        canonical = []
        for pair in sorted(expected_pairs):
            values = samples[pair]
            rtt_values = [value[0] for value in values]
            mdev_values = [value[1] for value in values]
            rtt_mean_ms = statistics.fmean(rtt_values)
            cross_sample_std_ms = (
                statistics.pstdev(rtt_values) if len(rtt_values) > 1 else 0.0
            )
            mdev_rms_ms = (
                statistics.fmean(value * value for value in mdev_values) ** 0.5
            )
            jitter_ms = (
                cross_sample_std_ms ** 2 + mdev_rms_ms ** 2
            ) ** 0.5 / 2
            bw_values = [value[2] for value in values if value[2] is not None]
            bw_mbps = statistics.fmean(bw_values) if bw_values else None
            links[pair] = {
                'samples': len(values),
                'rtt_mean_ms': rtt_mean_ms,
                'delay_ms': rtt_mean_ms / 2,
                'jitter_ms': jitter_ms,
                'bw_mbps': bw_mbps,
            }
            bw_part = f',{bw_mbps:.6f}' if bw_mbps is not None else ''
            canonical.append(
                f'{pair[0]},{pair[1]},{len(values)},'
                f'{rtt_mean_ms:.9f},{jitter_ms:.9f}{bw_part}'
            )

        digest = hashlib.sha256('\n'.join(canonical).encode('utf-8')).hexdigest()
        return {
            'regions': self.WAN8_REGIONS,
            'links': links,
            'sha256': digest,
            'sample_count': sum(len(values) for values in samples.values()),
        }

    def _topology_rows_for_node(self, node_id, nodes):
        if not self.topology_profile:
            return []
        if nodes % len(self.WAN8_REGIONS):
            raise BenchError(
                'Invalid WAN topology mapping',
                ValueError('node count must be divisible by eight'),
            )

        source_region = self.WAN8_REGIONS[node_id % len(self.WAN8_REGIONS)]
        rows = []
        for destination_id in range(nodes):
            if destination_id == node_id:
                continue
            destination_region = self.WAN8_REGIONS[
                destination_id % len(self.WAN8_REGIONS)
            ]
            if source_region == destination_region:
                delay_ms = self.intra_region_rtt_ms / 2
                jitter_ms = self.intra_region_jitter_ms
                bw_mbps = None
            else:
                link = self.topology_profile['links'][
                    (source_region, destination_region)
                ]
                delay_ms = link['delay_ms']
                jitter_ms = link['jitter_ms']
                bw_mbps = link.get('bw_mbps')
            if self.link_bandwidth_col:
                rows.append((f'node{destination_id}', delay_ms, jitter_ms, bw_mbps))
            else:
                rows.append((f'node{destination_id}', delay_ms, jitter_ms))
        return rows

    def _write_topology_profiles(self, nodes, protocol, config_name):
        if not self.topology_profile:
            return
        config_dir = PathMaker.config_path(protocol, config_name)
        for node_id in range(nodes):
            path = os.path.join(config_dir, f'netem-node{node_id}.tsv')
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, delimiter='\t', lineterminator='\n')
                for entry in self._topology_rows_for_node(node_id, nodes):
                    destination, delay_ms, jitter_ms = entry[:3]
                    bw_mbps = entry[3] if len(entry) > 3 else None
                    row = [
                        destination,
                        f'{delay_ms:.6f}',
                        f'{jitter_ms:.6f}',
                    ]
                    if bw_mbps is not None:
                        row.append(f'{bw_mbps:.2f}mbit')
                    writer.writerow(row)

        summary_path = os.path.join(config_dir, 'netem-topology-summary.csv')
        with open(summary_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'source_region',
                'destination_region',
                'samples',
                'rtt_mean_ms',
                'one_way_delay_ms',
                'one_way_jitter_ms',
                'link_bw_mbps',
            ])
            for pair, link in sorted(self.topology_profile['links'].items()):
                bw_str = f'{link["bw_mbps"]:.2f}' if link.get('bw_mbps') is not None else ''
                writer.writerow([
                    pair[0],
                    pair[1],
                    link['samples'],
                    f'{link["rtt_mean_ms"]:.6f}',
                    f'{link["delay_ms"]:.6f}',
                    f'{link["jitter_ms"]:.6f}',
                    bw_str,
                ])

    @staticmethod
    def _run(cmd, **kwargs):
        return subprocess.run(cmd, check=True, text=True, **kwargs)

    def _simulation_suffix(self):
        parts = ['docker']
        if self.topology_profile:
            parts.append(f'wan8{self.topology_profile["sha256"][:10]}')
        elif self.delay_ms:
            parts.append(f'd{self.delay_ms}ms')
        if not self.topology_profile and self.jitter_ms:
            parts.append(f'j{self.jitter_ms}ms')
        if self.bandwidth:
            parts.append(f'bw{self._safe_name(self.bandwidth)}')
        if self.loss_pct not in {'', '0', '0.0'}:
            parts.append(f'loss{self._safe_name(self.loss_pct)}')
        if self.cpus:
            parts.append(f'cpus{self._safe_name(self.cpus)}')
        if self.memory:
            parts.append(f'mem{self._safe_name(self.memory)}')
        if self.cpu_stress_load:
            parts.append(f'load{self.cpu_stress_load}')
        if self.run_label and self.run_label != 'default':
            parts.append(self.run_label)
        return '-'.join(parts)

    @property
    def simulation_suffix(self):
        return self._simulation_suffix()

    def _make_config_name(self, nodes):
        return f'{self.bench_parameters.config_name(nodes)}-{self._simulation_suffix()}'

    def _container_names(self, nodes, config_name):
        digest = hashlib.sha1(config_name.encode('utf-8')).hexdigest()[:10]
        return [
            f'octopus-local-{self.protocol}-{digest}-node{i}'
            for i in range(nodes)
        ]

    @staticmethod
    def _reset_dir(target, allowed_root):
        target_abs = os.path.abspath(target)
        allowed_abs = os.path.abspath(allowed_root)
        if not (
            target_abs == allowed_abs
            or target_abs.startswith(allowed_abs + os.sep)
        ):
            raise BenchError(
                'Refusing to delete path outside benchmark output directory',
                ValueError(target_abs),
            )
        if os.path.exists(target_abs):
            shutil.rmtree(target_abs)
        os.makedirs(target_abs, exist_ok=True)

    def _prepare_output_dirs(self, protocol, config_name):
        download_root = PathMaker.download_path()
        self._reset_dir(PathMaker.config_path(protocol, config_name), download_root)
        self._reset_dir(PathMaker.logs_path(protocol, config_name), download_root)
        self._reset_dir(PathMaker.stats_path(protocol, config_name), download_root)
        self._reset_dir(PathMaker.results_path(protocol, config_name), download_root)

    def _build_image(self):
        if DockerLocalBench.IMAGE_READY:
            return

        Print.info('Building Linux binary...')
        env = os.environ.copy()
        env['GOOS'] = 'linux'
        env['GOARCH'] = 'amd64'
        env['CGO_ENABLED'] = '0'
        self._run(
            ['go', 'build', '-o', 'octopus-node', '.'],
            cwd=PathMaker.project_root(),
            env=env,
        )

        Print.info('Building Docker image...')
        try:
            self._run(
                [
                    'docker', 'build',
                    '--quiet',
                    '-f', os.path.join('benchmark', 'docker', 'Dockerfile.local'),
                    '-t', self.IMAGE_NAME,
                    '.',
                ],
                cwd=PathMaker.project_root(),
                stdout=subprocess.DEVNULL,
            )
        except subprocess.CalledProcessError:
            inspect = subprocess.run(
                ['docker', 'image', 'inspect', self.IMAGE_NAME],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            if inspect.returncode != 0:
                raise

            Print.warn(
                'Docker base image is unavailable; refreshing the cached local '
                'benchmark image with the newly built node binary.'
            )
            staging = 'octopus-local-image-refresh'
            subprocess.run(
                ['docker', 'rm', '-f', staging],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            try:
                self._run(
                    ['docker', 'create', '--name', staging, self.IMAGE_NAME],
                    stdout=subprocess.DEVNULL,
                )
                self._run([
                    'docker', 'cp',
                    os.path.join(PathMaker.project_root(), 'octopus-node'),
                    f'{staging}:/usr/local/bin/octopus-node',
                ])
                self._run(
                    ['docker', 'commit', staging, self.IMAGE_NAME],
                    stdout=subprocess.DEVNULL,
                )
            finally:
                subprocess.run(
                    ['docker', 'rm', '-f', staging],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
        DockerLocalBench.IMAGE_READY = True

    def _ensure_network(self):
        result = subprocess.run(
            ['docker', 'network', 'inspect', self.NETWORK_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if result.returncode != 0:
            self._run(
                ['docker', 'network', 'create', self.NETWORK_NAME],
                stdout=subprocess.DEVNULL,
            )

    def _remove_containers(self, containers):
        if not containers:
            return
        subprocess.run(
            ['docker', 'rm', '-f', *containers],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def _start_containers(self, containers, protocol, config_name):
        config_dir = os.path.abspath(PathMaker.config_path(protocol, config_name))
        stats_dir = os.path.abspath(PathMaker.stats_path(protocol, config_name))

        for i, container in enumerate(containers):
            cmd = [
                'docker', 'run', '-d',
                '--name', container,
                '--hostname', f'node{i}',
                '--network', self.NETWORK_NAME,
                '--network-alias', f'node{i}',
                '--cap-add', 'NET_ADMIN',
                '--mount', f'type=bind,source={config_dir},target=/bench/config,readonly',
                '--mount', f'type=bind,source={stats_dir},target=/bench/stats',
                '-e', f'CONFIG_FILE=/bench/config/node{i}_0.yaml',
                '-e', 'STATS_DIR=/bench/stats',
                '-e', f'NETEM_DELAY_MS={self.delay_ms}',
                '-e', f'NETEM_JITTER_MS={self.jitter_ms}',
                '-e', f'NETEM_LOSS_PCT={self.loss_pct}',
                '-e', f'CPU_STRESS_LOAD={self.cpu_stress_load}',
                '-e', f'CPU_STRESS_WORKERS={self.cpu_stress_workers}',
                '-e', f'WAIT_SECONDS={self.wait_seconds}',
                '-e', f'MAX_RUN_SECONDS={self.max_run_seconds}',
            ]
            if self.topology_profile:
                cmd += [
                    '-e', f'NETEM_TOPOLOGY_FILE=/bench/config/netem-node{i}.tsv',
                    '-e', 'NETEM_DELAY_DISTRIBUTION=normal',
                ]
            if self.bandwidth:
                cmd += ['-e', f'NETEM_BANDWIDTH={self.bandwidth}']
            if self.cpus:
                cmd += ['--cpus', self.cpus]
            if self.memory:
                cmd += ['--memory', self.memory]
            cmd += [self.IMAGE_NAME]
            self._run(cmd, stdout=subprocess.DEVNULL)

    def _stop_containers(self, containers):
        if not containers:
            return
        subprocess.run(
            ['docker', 'stop', '--time', '3', *containers],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def _collect_logs(self, containers, protocol, config_name):
        for i, container in enumerate(containers):
            log_file = PathMaker.node_log_file(i, protocol, config_name)
            with open(log_file, 'w', encoding='utf-8') as f:
                subprocess.run(
                    ['docker', 'logs', container],
                    stdout=f,
                    stderr=subprocess.STDOUT,
                    text=True,
                )

    def _expected_stats_indices(self, protocol, config_name, nodes):
        expected = []
        for i in range(nodes):
            config_file = PathMaker.node_config_file(i, protocol, config_name)
            try:
                with open(config_file, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f) or {}
            except OSError:
                expected.append(i)
                continue

            if not bool(config.get('is_faulty', False)):
                expected.append(i)
        return expected

    def _stats_ready(self, protocol, config_name, nodes):
        expected = self._expected_stats_indices(protocol, config_name, nodes)
        if not expected:
            return False
        return all(
            os.path.getsize(PathMaker.node_stats_log(i, protocol, config_name)) > 0
            for i in expected
            if os.path.exists(PathMaker.node_stats_log(i, protocol, config_name))
        ) and len([
            i for i in expected
            if os.path.exists(PathMaker.node_stats_log(i, protocol, config_name))
        ]) == len(expected)

    def _containers_running(self, containers):
        result = subprocess.run(
            [
                'docker', 'ps',
                '--filter', 'status=running',
                '--format', '{{.Names}}',
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return True
        running = set(result.stdout.splitlines())
        return any(container in running for container in containers)

    def _running_containers(self, containers):
        result = subprocess.run(
            [
                'docker', 'ps',
                '--filter', 'status=running',
                '--format', '{{.Names}}',
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return set(containers)
        running = set(result.stdout.splitlines())
        return {container for container in containers if container in running}

    def _missing_stats(self, protocol, config_name, nodes):
        missing = []
        for i in self._expected_stats_indices(protocol, config_name, nodes):
            log_file = PathMaker.node_stats_log(i, protocol, config_name)
            if not os.path.exists(log_file) or os.path.getsize(log_file) == 0:
                missing.append(i)
        return missing

    def _sample_resources(self, containers, protocol, config_name, nodes, deadline):
        self.last_completed_early = False

        if self.resource_sample_interval <= 0:
            while time.monotonic() < deadline:
                if self._stats_ready(protocol, config_name, nodes):
                    self.last_completed_early = True
                    return
                running = self._running_containers(containers)
                if not running:
                    self.last_completed_early = True
                    return
                time.sleep(min(1, max(0, deadline - time.monotonic())))
            return

        usage_file = os.path.join(
            PathMaker.stats_path(protocol, config_name),
            'resource_usage.csv',
        )
        with open(usage_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'timestamp',
                'container',
                'cpu_percent',
                'mem_usage',
                'net_io',
                'block_io',
                'pids',
            ])
            while True:
                now = time.monotonic()
                if now >= deadline:
                    break
                if self._stats_ready(protocol, config_name, nodes):
                    self.last_completed_early = True
                    break
                running = self._running_containers(containers)
                if not running:
                    self.last_completed_early = True
                    break

                result = subprocess.run(
                    [
                        'docker', 'stats',
                        '--no-stream',
                        '--format',
                        '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.NetIO}},{{.BlockIO}},{{.PIDs}}',
                        *containers,
                    ],
                    capture_output=True,
                    text=True,
                )
                timestamp = time.time()
                if result.returncode == 0:
                    for line in result.stdout.splitlines():
                        writer.writerow([timestamp, *line.split(',', 5)])
                    f.flush()

                sleep_for = min(self.resource_sample_interval, deadline - now)
                if sleep_for > 0:
                    time.sleep(sleep_for)

    def run(self, debug=False):
        assert isinstance(debug, bool)
        Print.heading('Starting Docker local benchmark')

        nodes = self.nodes[0]
        protocol = self.protocol
        self.config_name = self._make_config_name(nodes)
        containers = self._container_names(nodes, self.config_name)

        try:
            self._remove_containers(containers)
            self._prepare_output_dirs(protocol, self.config_name)
            self._build_image()
            self._ensure_network()

            hosts = [f'node{i}' for i in range(nodes)]
            config_gen = GoConfigGenerator(hosts, self.BASE_PORT, self.bench_parameters)
            config_gen.generate_template(
                PathMaker.config_template_file(protocol, self.config_name)
            )

            Print.info('Generating node configs...')
            GoConfigGenerator.run_config_gen(
                PathMaker.config_gen_path(),
                PathMaker.config_template_file(protocol, self.config_name),
                PathMaker.config_path(protocol, self.config_name),
            )
            self._write_topology_profiles(nodes, protocol, self.config_name)

            network_description = (
                f'WAN8={self.topology_profile["sha256"][:10]}, '
                f'samples={self.topology_profile["sample_count"]}'
                if self.topology_profile
                else f'delay={self.delay_ms}ms, jitter={self.jitter_ms}ms'
            )
            Print.info(
                f'Running protocol: {protocol} '
                f'({nodes} containers, {network_description}, '
                f'bandwidth={self.bandwidth or "unlimited"}, '
                f'cpus={self.cpus or "unlimited"}, '
                f'memory={self.memory or "unlimited"}, '
                f'loss={self.loss_pct}%, max_run={self.max_run_seconds}s)'
            )

            self._start_containers(containers, protocol, self.config_name)

            if self.startup_wait > 0:
                Print.info(f'Waiting {self.startup_wait:g} sec before monitoring...')
                time.sleep(self.startup_wait)

            Print.info(f'Running benchmark (up to {self.duration} sec)...')
            deadline = time.monotonic() + self.duration
            self._sample_resources(containers, protocol, self.config_name, nodes, deadline)
            if self.last_completed_early:
                Print.info('Benchmark completed before timeout.')

            self._stop_containers(containers)
            self._collect_logs(containers, protocol, self.config_name)
            missing_stats = self._missing_stats(protocol, self.config_name, nodes)
            if missing_stats:
                raise ParseError(f'Missing metrics logs for nodes: {missing_stats}')

            Print.info('Parsing logs...')
            return LogParser.process(
                PathMaker.logs_path(protocol, self.config_name),
                PathMaker.stats_path(protocol, self.config_name),
                faults=self.faults,
                protocol=protocol,
                nodes=nodes,
            )

        except (subprocess.SubprocessError, ParseError) as e:
            self._stop_containers(containers)
            self._collect_logs(containers, protocol, self.config_name)
            raise BenchError('Failed to run Docker local benchmark', e)
        finally:
            self._remove_containers(containers)
