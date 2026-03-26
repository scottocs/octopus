from fabric import Connection, ThreadingGroup as Group
from fabric.exceptions import GroupException
from paramiko import RSAKey, Ed25519Key, ECDSAKey
from paramiko.ssh_exception import PasswordRequiredException, SSHException
from os.path import basename, splitext
from time import sleep
from os.path import join
import subprocess
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

from benchmark.config import GoConfigGenerator, BenchParameters, ConfigError
from benchmark.utils import BenchError, Print, PathMaker, progress_bar
from benchmark.commands import CommandMaker
from benchmark.logs import LogParser, ParseError
from aws.instance import InstanceManager


class FabricError(Exception):
    ''' Wrapper for Fabric exception with a meaningful error message. '''

    def __init__(self, error):
        assert isinstance(error, GroupException)
        message = list(error.result.values())[-1]
        super().__init__(message)


class ExecutionError(Exception):
    pass


class Bench:
    SSH_CONNECT_TIMEOUT = 30
    UPLOAD_RETRIES = 3
    RETRY_DELAY_SECONDS = 2
    REMOTE_CMD_RETRIES = 3

    def __init__(self, ctx):
        self.manager = InstanceManager.make()
        self.settings = self.manager.settings
        try:
            key_path = self.manager.settings.key_path
            key_loaders = [RSAKey, Ed25519Key, ECDSAKey]
            
            pkey = None
            for key_cls in key_loaders:
                try:
                    pkey = key_cls.from_private_key_file(key_path)
                    break
                except SSHException:
                    continue
            
            if pkey is None:
                raise SSHException('Unsupported private key type or invalid key format')
            
            ctx.connect_kwargs.pkey = pkey
            self.connect = ctx.connect_kwargs
        except (IOError, PasswordRequiredException, SSHException) as e:
            raise BenchError('Failed to load SSH key', e)

    def _new_connection(self, host):
        return Connection(
            host,
            user='ubuntu',
            connect_kwargs=self.connect,
            connect_timeout=self.SSH_CONNECT_TIMEOUT,
        )

    def _check_stderr(self, output):
        if isinstance(output, dict):
            for x in output.values():
                if x.stderr:
                    raise ExecutionError(x.stderr)
        else:
            if output.stderr:
                raise ExecutionError(output.stderr)

    def install(self):
        Print.info('Installing basic dependencies on remote nodes...')
        cmd = [
            'sudo apt-get update',
            'sudo apt-get -y upgrade',
            'sudo apt-get -y autoremove',
        ]
        hosts = self.manager.hosts(flat=True)
        try:
            g = Group(*hosts, user='ubuntu', connect_kwargs=self.connect)
            g.run(' && '.join(cmd), hide=True)
            Print.heading(f'Initialized testbed of {len(hosts)} nodes')
        except (GroupException, ExecutionError) as e:
            e = FabricError(e) if isinstance(e, GroupException) else e
            raise BenchError('Failed to install dependencies on testbed', e)

    def kill(self, hosts=[], delete_logs=False, strict=True):
        assert isinstance(hosts, list)
        assert isinstance(delete_logs, bool)
        assert isinstance(strict, bool)
        hosts = hosts if hosts else self.manager.hosts(flat=True)
        if not hosts:
            return
        delete_logs = CommandMaker.clean_logs() if delete_logs else 'true'
        cmd = [delete_logs, f'({CommandMaker.kill()} || true)']
        shell_cmd = ' && '.join(cmd)

        def kill_on_host(host):
            last_exc = None
            for attempt in range(1, self.REMOTE_CMD_RETRIES + 1):
                try:
                    c = self._new_connection(host)
                    c.run(shell_cmd, hide=True)
                    return
                except Exception as exc:
                    last_exc = exc
                    if attempt < self.REMOTE_CMD_RETRIES:
                        sleep(self.RETRY_DELAY_SECONDS)
            return str(last_exc)

        failures = {}
        with ThreadPoolExecutor(max_workers=min(len(hosts), 16)) as executor:
            futures = {executor.submit(kill_on_host, host): host for host in hosts}
            for future in as_completed(futures):
                host = futures[future]
                err = future.result()
                if err:
                    failures[host] = err

        if failures:
            preview = [f'{host}: {err}' for host, err in list(failures.items())[:5]]
            remaining = len(failures) - len(preview)
            details = '\n'.join(preview)
            if remaining > 0:
                details += f'\n... and {remaining} more host(s)'

            if strict:
                raise BenchError('Failed to kill nodes', ExecutionError(details))

            Print.warn(f'Kill failed on {len(failures)} host(s), continuing:\n{details}')

    def _select_hosts(self, bench_parameters):
        nodes = max(bench_parameters.nodes)

        # Ensure there are enough hosts.
        hosts = self.manager.hosts()
        if sum(len(x) for x in hosts.values()) < nodes:
            return []

        # Select hosts in round-robin order across regions so overprovisioned
        # instances remain available as same-region standbys.
        region_queues = {region: list(region_hosts) for region, region_hosts in hosts.items()}
        selected = []
        while len(selected) < nodes:
            progressed = False
            for region in hosts.keys():
                queue = region_queues[region]
                if not queue:
                    continue
                selected.append(queue.pop(0))
                progressed = True
                if len(selected) >= nodes:
                    break
            if not progressed:
                break

        return selected

    def _background_run(self, host, command, log_file):
        name = splitext(basename(log_file))[0]
        cmd = f'tmux new -d -s "{name}" "{command} |& tee {log_file}"'
        c = self._new_connection(host)
        output = c.run(cmd, hide=True)
        self._check_stderr(output)

    def _upload_binary_hosts(self, hosts, binary_path, binary_name):
        def upload_binary(host):
            last_exc = None
            for attempt in range(1, self.UPLOAD_RETRIES + 1):
                try:
                    c = self._new_connection(host)
                    c.put(binary_path, binary_name)
                    c.run(f'chmod +x {binary_name}', hide=True)
                    return
                except Exception as exc:
                    last_exc = exc
                    if attempt < self.UPLOAD_RETRIES:
                        sleep(self.RETRY_DELAY_SECONDS)

            raise ExecutionError(
                f'upload failed on {host} after {self.UPLOAD_RETRIES} attempts: {last_exc}'
            )

        failures = {}
        with ThreadPoolExecutor(max_workers=min(len(hosts), 16)) as executor:
            futures = {executor.submit(upload_binary, host): host for host in hosts}
            completed = 0
            total = len(hosts)
            for future in as_completed(futures):
                completed += 1
                host = futures[future]
                try:
                    future.result()
                except Exception as e:
                    failures[host] = str(e)
                percent = (completed / total) * 100
                print(f'\rUploading binary: {"█" * int(percent / 4)}{"-" * (25 - int(percent / 4))}| {percent:.1f}%', end='', flush=True)
            print()  # New line after progress bar

        return failures

    def _update(self, hosts):
        Print.info('Building binary locally with cross-compilation...')
        
        # Cross-compile for Linux AMD64
        binary_name = 'octopus-node'
        binary_path = join(PathMaker.project_root(), binary_name)
        
        env = os.environ.copy()
        env['GOOS'] = 'linux'
        env['GOARCH'] = 'amd64'
        env['CGO_ENABLED'] = '0'
        
        cmd = ['go', 'build', '-o', binary_name, '.']
        try:
            result = subprocess.run(
                cmd, 
                cwd=PathMaker.project_root(), 
                env=env, 
                check=True, 
                capture_output=True,
                text=True
            )
            Print.info(f'Binary compiled successfully: {binary_path}')
        except subprocess.CalledProcessError as e:
            raise BenchError(f'Failed to compile binary: {e.stderr}')

        # Upload binary to all selected hosts. If one host is unreachable,
        # replace it with a standby host from the same region and retry.
        selected_hosts = list(hosts)
        hosts_by_region = self.manager.hosts()
        host_to_region = {
            host: region for region, region_hosts in hosts_by_region.items()
            for host in region_hosts
        }
        standby_by_region = {
            region: [h for h in region_hosts if h not in selected_hosts]
            for region, region_hosts in hosts_by_region.items()
        }

        pending_hosts = list(selected_hosts)
        while pending_hosts:
            Print.info(f'Uploading binary to {len(pending_hosts)} nodes...')
            failures = self._upload_binary_hosts(pending_hosts, binary_path, binary_name)
            if not failures:
                break

            unrecoverable = []
            next_pending = []
            for failed_host, err in failures.items():
                region = host_to_region.get(failed_host)
                standby_pool = standby_by_region.get(region, [])
                if standby_pool:
                    replacement = standby_pool.pop(0)
                    idx = selected_hosts.index(failed_host)
                    selected_hosts[idx] = replacement
                    host_to_region[replacement] = region
                    next_pending.append(replacement)
                    Print.warn(
                        f'Host {failed_host} in region {region} unreachable; '
                        f'switched to standby {replacement}'
                    )
                else:
                    unrecoverable.append(err)

            if unrecoverable:
                preview = unrecoverable[:5]
                remaining = len(unrecoverable) - len(preview)
                details = '\n'.join(preview)
                if remaining > 0:
                    details += f'\n... and {remaining} more host(s)'
                raise ExecutionError(
                    f'Binary upload failed on {len(unrecoverable)} host(s) without same-region standby:\n{details}'
                )

            pending_hosts = next_pending
        
        Print.info('Binary uploaded to all nodes')
        return selected_hosts

    def _config(self, hosts, bench_parameters, config_name):
        Print.info('Generating configuration files...')
        protocol = bench_parameters.protocol

        # Cleanup all local configuration files.
        cmd = CommandMaker.cleanup(protocol, config_name)
        subprocess.run([cmd], shell=True, stderr=subprocess.DEVNULL)
        os.makedirs(PathMaker.config_path(protocol, config_name), exist_ok=True)

        # Generate config_template.yaml with the actual IPs
        p2p_port = self.settings.p2p_port
        config_gen = GoConfigGenerator(hosts, p2p_port, bench_parameters)
        config_gen.generate_template(PathMaker.config_template_file(protocol, config_name))

        # Run config_gen to produce per-node YAML configs
        GoConfigGenerator.run_config_gen(
            PathMaker.config_gen_path(),
            PathMaker.config_template_file(protocol, config_name),
            PathMaker.config_path(protocol, config_name),
        )

        # Cleanup all nodes.
        cmd = f'{CommandMaker.cleanup(protocol, config_name)} || true'
        g = Group(*hosts, user='ubuntu', connect_kwargs=self.connect)
        g.run(cmd, hide=True)

        # Upload configuration files in parallel.
        def upload_to_host(i, host):
            c = self._new_connection(host)
            config_file = PathMaker.node_config_file(i, protocol, config_name)
            remote_config_dir = PathMaker.config_path(protocol, config_name).replace('\\', '/')
            c.run(f'mkdir -p {remote_config_dir}', hide=True)
            c.put(config_file, PathMaker.node_config_file(i, protocol, config_name).replace('\\', '/'))
            return i

        Print.info('Uploading config files...')
        with ThreadPoolExecutor(max_workers=min(len(hosts), 16)) as executor:
            futures = {executor.submit(upload_to_host, i, host): i for i, host in enumerate(hosts)}
            completed = 0
            total = len(hosts)
            for future in as_completed(futures):
                completed += 1
                future.result()  # Raise exception if any occurred
                percent = (completed / total) * 100
                print(f'\rUploading config files: {"█" * int(percent / 4)}{"-" * (25 - int(percent / 4))}| {percent:.1f}%', end='', flush=True)
            print()  # New line after progress bar

    def _run_single(self, hosts, bench_parameters, protocol, config_name, debug=False):
        Print.info('Booting testbed...')

        # Kill any potentially unfinished run and delete logs.
        self.kill(hosts=hosts, delete_logs=True)

        Print.info('Killed previous instances')
        sleep(10)

        # Ensure logs directory exists on all hosts
        cmd_mkdir = 'mkdir -p logs'
        g = Group(*hosts, user='ubuntu', connect_kwargs=self.connect)
        g.run(cmd_mkdir, hide=True)

        # Run the nodes.
        # Go nodes self-generate transactions — no separate client needed.
        node_logs = [PathMaker.node_log_file(i) for i in range(len(hosts))]
        for i, (host, log_file) in enumerate(zip(hosts, node_logs)):
            # Ensure Unix-style path separator for remote execution
            remote_log_file = log_file.replace('\\', '/')
            cmd = CommandMaker.run_node(
                PathMaker.node_config_file(i, protocol, config_name).replace('\\', '/'),
                stats_dir='./stats',
                debug=debug,
            )
            self._background_run(host, cmd, remote_log_file)

        # Wait for nodes to connect to each other
        Print.info('Waiting for nodes to establish connections...')
        sleep(15)

        # Wait for the protocol to finish (duration-based timeout).
        duration = bench_parameters.duration
        for _ in progress_bar(range(100), prefix=f'Running benchmark ({duration} sec):'):
            sleep(duration / 100)
        self.kill(hosts=hosts, delete_logs=False, strict=False)

    def _logs(self, hosts, faults, protocol, config_name):
        # Delete local logs (if any).
        cmd = CommandMaker.clean_logs(protocol, config_name)
        subprocess.run([cmd], shell=True, stderr=subprocess.DEVNULL)

        # Download log files and stats files in parallel.
        def download_from_host(i, host):
            c = self._new_connection(host)
            # Use Unix-style paths for remote files
            remote_log = PathMaker.node_log_file(i).replace('\\', '/')
            remote_stats_csv = PathMaker.node_stats_csv(i).replace('\\', '/')
            remote_stats_log = PathMaker.node_stats_log(i).replace('\\', '/')
            
            # Download node log
            try:
                c.get(remote_log, local=PathMaker.node_log_file(i, protocol, config_name))
            except Exception:
                pass
            # Download stats CSV
            try:
                c.get(remote_stats_csv, local=PathMaker.node_stats_csv(i, protocol, config_name))
            except Exception:
                pass
            # Download stats log
            try:
                c.get(remote_stats_log, local=PathMaker.node_stats_log(i, protocol, config_name))
            except Exception:
                pass
            return i

        Print.info('Downloading logs...')
        with ThreadPoolExecutor(max_workers=min(len(hosts), 16)) as executor:
            futures = {executor.submit(download_from_host, i, host): i for i, host in enumerate(hosts)}
            completed = 0
            total = len(hosts)
            for future in as_completed(futures):
                completed += 1
                future.result()  # Raise exception if any occurred
                percent = (completed / total) * 100
                print(f'\rDownloading logs: {"█" * int(percent / 4)}{"-" * (25 - int(percent / 4))}| {percent:.1f}%', end='', flush=True)
            print()  # New line after progress bar

        # Parse logs and return the parser.
        Print.info('Parsing logs and computing performance...')
        return LogParser.process(
            PathMaker.logs_path(protocol, config_name),
            PathMaker.stats_path(protocol, config_name),
            faults=faults,
            protocol=protocol,
            nodes=len(hosts),
        )

    def run(self, bench_parameters_dict, debug=False):
        assert isinstance(debug, bool)
        Print.heading('Starting remote benchmark')
        try:
            bench_parameters = BenchParameters(bench_parameters_dict)
        except ConfigError as e:
            raise BenchError('Invalid bench parameters', e)

        # Select which hosts to use.
        selected_hosts = self._select_hosts(bench_parameters)
        if not selected_hosts:
            Print.warn('There are not enough instances available')
            return

        # Update nodes.
        try:
            selected_hosts = self._update(selected_hosts)
        except (GroupException, ExecutionError) as e:
            e = FabricError(e) if isinstance(e, GroupException) else e
            raise BenchError('Failed to update nodes', e)

        Print.info(f'Running protocol: {bench_parameters.protocol}')
        Print.info(f'{bench_parameters.faults} faults')

        # Run benchmarks.
        for n in bench_parameters.nodes:
            Print.heading(f'\nRunning {n} nodes (protocol: {bench_parameters.protocol})')
            config_name = bench_parameters.config_name(n)
            Print.info(f'Output folder: {config_name}')

            # Upload all configuration files for this node size.
            hosts = selected_hosts[:n]
            try:
                self._config(hosts, bench_parameters, config_name)
            except (subprocess.SubprocessError, GroupException) as e:
                e = FabricError(e) if isinstance(e, GroupException) else e
                Print.error(BenchError('Failed to configure nodes', e))
                continue

            # Do not boot faulty nodes.
            faults = bench_parameters.faults
            hosts = hosts[:n-faults]

            protocol = bench_parameters.protocol

            # Run the benchmark.
            for i in range(bench_parameters.runs):
                Print.heading(f'Run {i+1}/{bench_parameters.runs}')
                try:
                    self._run_single(
                        hosts, bench_parameters, protocol, config_name, debug
                    )
                    self._logs(hosts, faults, protocol, config_name).print(
                        PathMaker.result_file(
                            n,
                            bench_parameters.batch_size,
                            bench_parameters.tx_size,
                            faults,
                            protocol,
                            config_name,
                        ),
                    )
                except (subprocess.SubprocessError, GroupException, ParseError) as e:
                    try:
                        self.kill(hosts=hosts, strict=False)
                    except BenchError:
                        pass
                    if isinstance(e, GroupException):
                        e = FabricError(e)
                    Print.error(BenchError('Benchmark failed', e))
                    continue
