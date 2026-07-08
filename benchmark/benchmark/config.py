import subprocess
from os import path

import yaml


class ConfigError(Exception):
    pass


class GoConfigGenerator:
    """Generates config_template.yaml and runs config_gen to produce per-node YAML configs."""

    def __init__(self, hosts, p2p_port, bench_parameters):
        """
        hosts: list of IP addresses for each node
        p2p_port: the P2P listening port (e.g. 9000)
        bench_parameters: BenchParameters instance with protocol, batch_size, round, etc.
        """
        self.hosts = hosts
        self.p2p_port = p2p_port
        self.bench_parameters = bench_parameters

    def generate_template(self, filename):
        """Write a config_template.yaml suitable for config_gen."""
        n = len(self.hosts)
        bp = self.bench_parameters

        template = {
            'index': {f'node{i}': i for i in range(n)},
            'IPs': {f'node{i}': self.hosts[i] for i in range(n)},
            'peers_p2p_port': {f'node{i}': self.p2p_port for i in range(n)},
            'max_pool': 31,
            'log_level': bp.log_level,
            'batch_size': bp.batch_size,
            'round': bp.round,
            'faulty_number': bp.faults,
            'protocol': bp.protocol,
            'use_threshold_crypto': bp.use_threshold_crypto,
            'tx_size': bp.tx_size,
            'aba_row_threshold': bp.aba_row_threshold,
            'producer_space': bp.producer_space,
        }
        if bp.mvba_decision_timeout_seconds > 0:
            template['mvba_decision_timeout_seconds'] = bp.mvba_decision_timeout_seconds

        with open(filename, 'w') as f:
            yaml.dump(template, f, default_flow_style=False)

    @staticmethod
    def run_config_gen(config_gen_path, template_path, output_dir):
        """Run the Go config_gen tool to generate per-node configs."""
        cmd = [
            'go', 'run', 'main.go',
            '--template', path.abspath(template_path),
            '--output-dir', path.abspath(output_dir),
        ]
        result = subprocess.run(
            cmd, cwd=config_gen_path,
            capture_output=True, text=True, check=True
        )
        if result.stdout:
            print(result.stdout.strip())
        return result


class BenchParameters:
    def __init__(self, json):
        def _to_bool(value, default=True):
            if value is None:
                return default
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return bool(value)
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {'1', 'true', 'yes', 'y', 'on'}:
                    return True
                if lowered in {'0', 'false', 'no', 'n', 'off'}:
                    return False
            raise ValueError('Invalid boolean value')

        try:
            nodes = json['nodes']
            nodes = nodes if isinstance(nodes, list) else [nodes]
            if not nodes or any(x <= 0 for x in nodes):
                raise ConfigError('Missing or invalid number of nodes')

            self.nodes = [int(x) for x in nodes]
            self.tx_size = int(json['tx_size'])
            self.faults = int(json['faults'])
            self.duration = int(json['duration'])
            self.runs = int(json['runs']) if 'runs' in json else 1
            self.protocol = str(json.get('protocol', 'octopus'))
            self.batch_size = int(json.get('batch_size', 500))
            self.round = int(json.get('round', 50))
            self.log_level = int(json.get('log_level', 1))
            self.aba_row_threshold = int(json.get('aba_row_threshold', 1))
            self.producer_space = int(json.get('producer_space', self.aba_row_threshold + 50))
            self.use_threshold_crypto = _to_bool(json.get('use_threshold_crypto', True), default=True)
            self.mvba_decision_timeout_seconds = int(json.get('mvba_decision_timeout_seconds', 0))
        except KeyError as e:
            raise ConfigError(f'Malformed bench parameters: missing key {e}')
        except ValueError:
            raise ConfigError('Invalid parameters type')

        if min(self.nodes) <= self.faults:
            raise ConfigError('There should be more nodes than faults')

    def config_name(self, nodes):
        nodes = int(nodes)
        ts = 1 if self.use_threshold_crypto else 0
        name = (
            f'n{nodes}-f{self.faults}-tx{self.tx_size}-ts{ts}-bt{self.batch_size}'
        )
        if self.protocol in ('octopus', 'octopus-2'):
            name += f'-aba{self.aba_row_threshold}-ps{self.producer_space}'
        return name


class PlotParameters:
    def __init__(self, json):
        try:
            nodes = json['nodes']
            nodes = nodes if isinstance(nodes, list) else [nodes]
            if not nodes:
                raise ConfigError('Missing number of nodes')
            self.nodes = [int(x) for x in nodes]

            self.tx_size = int(json['tx_size'])

            faults = json['faults']
            faults = faults if isinstance(faults, list) else [faults]
            self.faults = [int(x) for x in faults] if faults else [0]

            max_lat = json['max_latency']
            max_lat = max_lat if isinstance(max_lat, list) else [max_lat]
            if not max_lat:
                raise ConfigError('Missing max latency')
            self.max_latency = [int(x) for x in max_lat]

        except KeyError as e:
            raise ConfigError(f'Malformed bench parameters: missing key {e}')

        except ValueError:
            raise ConfigError('Invalid parameters type')

