import subprocess
from os import makedirs
from os.path import basename, splitext
from time import sleep

from benchmark.commands import CommandMaker
from benchmark.config import GoConfigGenerator, BenchParameters, ConfigError
from benchmark.logs import LogParser, ParseError
from benchmark.utils import Print, BenchError, PathMaker


class LocalBench:
    BASE_PORT = 9000

    def __init__(self, bench_parameters_dict):
        try:
            self.bench_parameters = BenchParameters(bench_parameters_dict)
        except ConfigError as e:
            raise BenchError('Invalid bench parameters', e)

    def __getattr__(self, attr):
        return getattr(self.bench_parameters, attr)

    def _background_run(self, command, log_file):
        name = splitext(basename(log_file))[0]
        cmd = f'{command} 2>&1 | tee {log_file}'
        subprocess.run(['tmux', 'new', '-d', '-s', name, cmd], check=True)

    def _kill_nodes(self):
        try:
            cmd = CommandMaker.kill().split()
            subprocess.run(cmd, stderr=subprocess.DEVNULL)
        except subprocess.SubprocessError:
            pass

    def run(self, debug=False):
        assert isinstance(debug, bool)
        Print.heading('Starting local benchmark')

        # Kill any previous testbed.
        self._kill_nodes()

        try:
            Print.info('Setting up testbed...')
            nodes = self.nodes[0]
            config_name = self.bench_parameters.config_name(nodes)

            # Cleanup all files.
            cmd = f'{CommandMaker.clean_logs(self.protocol, config_name)} ; {CommandMaker.cleanup(self.protocol, config_name)}'
            subprocess.run([cmd], shell=True, stderr=subprocess.DEVNULL)
            sleep(0.5)

            # Build the Go binary.
            Print.info('Compiling Go binary...')
            cmd = CommandMaker.compile().split()
            subprocess.run(cmd, check=True, cwd=PathMaker.project_root())

            # Create alias for the binary.
            cmd = CommandMaker.alias_binary(PathMaker.binary_path())
            subprocess.run([cmd], shell=True)

            # Generate config_template.yaml with localhost addresses.
            hosts = ['127.0.0.1'] * nodes
            config_gen = GoConfigGenerator(
                hosts, self.BASE_PORT, self.bench_parameters
            )
            makedirs(PathMaker.config_path(self.protocol, config_name), exist_ok=True)
            config_gen.generate_template(PathMaker.config_template_file(self.protocol, config_name))

            # Run config_gen to produce per-node YAML configs.
            Print.info('Generating node configs...')
            GoConfigGenerator.run_config_gen(
                PathMaker.config_gen_path(),
                PathMaker.config_template_file(self.protocol, config_name),
                PathMaker.config_path(self.protocol, config_name),
            )

            # Boot all nodes; generated configs mark random faulty nodes.
            active_nodes = nodes

            Print.info(f'Running protocol: {self.protocol}')
            Print.info(f'{self.faults} faults, {nodes - self.faults} correct nodes, {active_nodes} total processes')

            # Run the nodes.
            node_logs = [
                PathMaker.node_log_file(i, self.protocol, config_name)
                for i in range(active_nodes)
            ]
            for i, log_file in enumerate(node_logs):
                cmd = CommandMaker.run_node(
                    PathMaker.node_config_file(i, self.protocol, config_name),
                    stats_dir=PathMaker.stats_path(self.protocol, config_name),
                    debug=debug,
                )
                self._background_run(cmd, log_file)

            # Wait for nodes to establish connections.
            Print.info('Waiting for nodes to connect...')
            sleep(15)

            # Wait for protocol to finish.
            Print.info(f'Running benchmark ({self.duration} sec)...')
            sleep(self.duration)
            self._kill_nodes()

            # Parse logs and return the parser.
            Print.info('Parsing logs...')
            return LogParser.process(
                PathMaker.logs_path(self.protocol, config_name),
                PathMaker.stats_path(self.protocol, config_name),
                faults=self.faults,
                protocol=self.protocol,
                nodes=nodes,
            )

        except (subprocess.SubprocessError, ParseError) as e:
            self._kill_nodes()
            raise BenchError('Failed to run benchmark', e)
