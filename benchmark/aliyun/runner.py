import csv
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from fabric import Connection
from paramiko import ECDSAKey, Ed25519Key, RSAKey
from paramiko.ssh_exception import PasswordRequiredException, SSHException

from benchmark.config import BenchParameters, ConfigError, GoConfigGenerator
from benchmark.logs import LogParser, ParseError
from benchmark.utils import Print

from .artifacts import ArtifactLayout, sha256_file, write_json
from .parallel import ParallelStageError, parallel_map
from .telemetry import summarize_resources
from .topology import active_node_ids, fault_placeholder_ip


class RunnerError(RuntimeError):
    pass


class RunValidationError(RunnerError):
    pass


@dataclass
class PreparedCase:
    parameters: BenchParameters
    raw: dict
    config_name: str
    layouts: list


class WanRunner:
    def __init__(self, settings, campaign_id, hosts):
        self.settings = settings
        self.campaign_id = campaign_id
        self.hosts = list(hosts)
        self.layout = ArtifactLayout(settings.runtime.output_root, campaign_id)
        self.connections = {}
        self.remote_homes = {}
        self.bundle_path = None
        self.bundle_sha256 = ""
        self.binary_sha256 = ""
        self.config_gen_binary = None
        self.run_failures = []
        self._connection_lock = threading.Lock()
        self._repo_root = Path(__file__).resolve().parents[2]
        self._cache_root = self._repo_root / "benchmark" / ".cache" / "aliyun"

    def set_hosts(self, hosts):
        if self.connections:
            raise RunnerError("cannot replace hosts while SSH connections are open")
        self.hosts = list(hosts)

    def build_before_instances(self):
        """Compile every local artifact before any billable instance is created."""
        self._cache_root.mkdir(parents=True, exist_ok=True)
        node_binary = self._cache_root / "octopus-node"
        config_gen = self._cache_root / (
            "config-gen.exe" if platform.system() == "Windows" else "config-gen"
        )
        env = os.environ.copy()
        env.update({"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
        subprocess.run(
            ["go", "build", "-trimpath", "-o", str(node_binary), "."],
            cwd=self._repo_root,
            env=env,
            check=True,
        )
        subprocess.run(
            ["go", "build", "-trimpath", "-o", str(config_gen), "."],
            cwd=self._repo_root / "config_gen",
            check=True,
        )
        self.binary_sha256 = sha256_file(node_binary)
        bundle = self._cache_root / f"bundle-{self.binary_sha256[:16]}.tar.gz"
        remote_dir = Path(__file__).resolve().parent / "remote"
        with tarfile.open(bundle, "w:gz") as archive:
            archive.add(node_binary, arcname="octopus-node")
            archive.add(remote_dir / "launcher.py", arcname="launcher.py")
            archive.add(remote_dir / "resource_monitor.py", arcname="resource_monitor.py")
        self.bundle_path = bundle
        self.bundle_sha256 = sha256_file(bundle)
        self.config_gen_binary = config_gen
        return {
            "node_binary": str(node_binary),
            "node_binary_sha256": self.binary_sha256,
            "config_gen_binary": str(config_gen),
            "bundle": str(bundle),
            "bundle_sha256": self.bundle_sha256,
        }

    def connect_all(self, timeout_seconds=300):
        key = self._load_ssh_key(self.settings.ssh.key_path)

        def connect(host):
            self._connect_host(host, key, timeout_seconds)
            return host.node_id

        return parallel_map(
            "parallel SSH readiness",
            self.hosts,
            connect,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )

    def _connect_host(self, host, key, timeout_seconds):
        deadline = time.monotonic() + timeout_seconds
        last_error = None
        while time.monotonic() < deadline:
            attempts = [(host.ssh_ip, None)]
            with self._connection_lock:
                connected_direct = [
                    (candidate, self.connections[candidate.node_id])
                    for candidate in sorted(self.hosts, key=lambda item: item.node_id)
                    if candidate.node_id != host.node_id
                    and candidate.node_id in self.connections
                    and self.connections[candidate.node_id].gateway is None
                ]
            if host.private_ip:
                direct_gateways = [
                    connection
                    for candidate, connection in connected_direct
                    if candidate.region_id == host.region_id
                ]
                if direct_gateways:
                    # Keep protocol traffic on the public WAN, but permit
                    # administration through a healthy same-VPC peer when the
                    # controller cannot route to one Alibaba Cloud public IP.
                    attempts.append((host.private_ip, direct_gateways[0]))

            # The instance manager temporarily authorizes the two lowest
            # logical node IDs as /32 SSH administration sources in every
            # campaign security group. This covers sparse f=max allocations
            # where an unreachable public IP has no same-region peer.
            admin_node_ids = {
                candidate.node_id
                for candidate in sorted(self.hosts, key=lambda item: item.node_id)[:2]
            }
            for candidate, gateway in connected_direct:
                if candidate.node_id in admin_node_ids:
                    attempts.append((host.ssh_ip, gateway))

            for address, gateway in attempts:
                connection = Connection(
                    address,
                    user=self.settings.ssh.user,
                    port=self.settings.ssh.port,
                    connect_kwargs={
                        "pkey": key,
                        # Paramiko's socket timeout does not bound the SSH
                        # banner or authentication phases.  A reachable but
                        # unhealthy public endpoint must time out so the WAN
                        # runner can fall back to an authorized ECS gateway.
                        "banner_timeout": self.settings.ssh.connect_timeout_seconds,
                        "auth_timeout": self.settings.ssh.connect_timeout_seconds,
                    },
                    connect_timeout=self.settings.ssh.connect_timeout_seconds,
                    gateway=gateway,
                )
                try:
                    connection.open()
                    result = connection.run('printf "%s" "$HOME"', hide=True)
                    with self._connection_lock:
                        previous = self.connections.get(host.node_id)
                        self.connections[host.node_id] = connection
                        self.remote_homes[host.node_id] = result.stdout.strip()
                    if previous is not None and previous is not connection:
                        try:
                            previous.close()
                        except Exception:
                            pass
                    if gateway is not None:
                        Print.warn(
                            f"node{host.node_id}@{host.region_id}: controller route to "
                            "the public SSH address failed; using an authorized "
                            "ECS SSH gateway"
                        )
                    return connection
                except Exception as error:
                    last_error = error
                    try:
                        connection.close()
                    except Exception:
                        pass
                if time.monotonic() >= deadline:
                    break
            time.sleep(3)
        raise RunnerError(f"SSH did not become ready: {last_error}")

    def _reconnect_host(self, host, timeout_seconds=60):
        key = self._load_ssh_key(self.settings.ssh.key_path)
        return self._connect_host(host, key, timeout_seconds)

    def _with_reconnect(self, host, operation, attempts=3):
        last_error = None
        for attempt in range(int(attempts)):
            try:
                return operation(self.connections[host.node_id])
            except Exception as error:
                last_error = error
                if attempt + 1 >= int(attempts):
                    break
                self._reconnect_host(host)
        raise last_error

    @staticmethod
    def _load_ssh_key(filename):
        last_error = None
        for key_type in (RSAKey, Ed25519Key, ECDSAKey):
            try:
                return key_type.from_private_key_file(filename)
            except (IOError, PasswordRequiredException, SSHException) as error:
                last_error = error
        raise RunnerError(f"failed to load SSH key {filename}: {last_error}")

    def upload_bundle(self):
        if not self.bundle_path or not self.bundle_sha256:
            raise RunnerError("build_before_instances must run before upload_bundle")

        def upload(host):
            def perform(connection):
                home = self.remote_homes[host.node_id]
                cache_dir = f"{home}/octopus-bench/cache/{self.bundle_sha256}"
                ready = connection.run(
                    f"test -f {shlex.quote(cache_dir + '/READY')}",
                    hide=True,
                    warn=True,
                )
                if ready.ok:
                    return {"node_id": host.node_id, "cached": True}
                temporary = f"/tmp/octopus-{self.bundle_sha256}.tar.gz"
                connection.put(str(self.bundle_path), remote=temporary)
                command = (
                    f"printf '%s  %s\n' {shlex.quote(self.bundle_sha256)} "
                    f"{shlex.quote(temporary)} | sha256sum -c - && "
                    f"mkdir -p {shlex.quote(cache_dir)} && "
                    f"tar -xzf {shlex.quote(temporary)} -C {shlex.quote(cache_dir)} && "
                    f"chmod +x {shlex.quote(cache_dir + '/octopus-node')} && "
                    f"printf '%s  %s\n' {shlex.quote(self.bundle_sha256)} bundle.tar.gz "
                    f"> {shlex.quote(cache_dir + '/SHA256SUMS')} && "
                    f"touch {shlex.quote(cache_dir + '/READY')} && "
                    f"rm -f {shlex.quote(temporary)}"
                )
                connection.run(command, hide=True)
                return {"node_id": host.node_id, "cached": False}

            return self._with_reconnect(host, perform)

        return parallel_map(
            "parallel bundle upload",
            self.hosts,
            upload,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )

    def prepare_cases(self, case_dicts):
        if not self.config_gen_binary:
            raise RunnerError("build_before_instances must run before prepare_cases")
        prepared = []
        for raw in case_dicts:
            try:
                parameters = BenchParameters(raw)
            except ConfigError as error:
                raise RunnerError(str(error)) from error
            nodes = max(parameters.nodes)
            expected_hosts = set(active_node_ids(nodes, parameters.faulty_nodes))
            actual_hosts = {host.node_id for host in self.hosts}
            if actual_hosts != expected_hosts:
                raise RunnerError(
                    "campaign host IDs do not match the active logical nodes: "
                    f"got {sorted(actual_hosts)}, expected {sorted(expected_hosts)}"
                )
            config_name = parameters.config_name(nodes)
            layouts = [
                self.layout.run(parameters.protocol, config_name, index)
                for index in range(parameters.runs)
            ]
            prepared.append(
                PreparedCase(
                    parameters=parameters,
                    raw=dict(raw),
                    config_name=config_name,
                    layouts=layouts,
                )
            )

        def generate(case):
            first = case.layouts[0]
            first.prepare(clean=True)
            host_by_id = {host.node_id: host for host in self.hosts}
            logical_ips = [
                host_by_id[node_id].p2p_ip
                if node_id in host_by_id
                else fault_placeholder_ip(node_id)
                for node_id in range(max(case.parameters.nodes))
            ]
            generator = GoConfigGenerator(
                logical_ips,
                self.settings.p2p_port,
                case.parameters,
            )
            template = first.config / ".config_template.yaml"
            generator.generate_template(str(template))
            subprocess.run(
                [
                    str(self.config_gen_binary),
                    "--template",
                    str(template.resolve()),
                    "--output-dir",
                    str(first.config.resolve()),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            for layout in case.layouts[1:]:
                layout.prepare(clean=True)
                shutil.copytree(first.config, layout.config, dirs_exist_ok=True)
            return case

        return parallel_map(
            "parallel config generation",
            prepared,
            generate,
            key=lambda case: f"{case.parameters.protocol}/{case.config_name}",
            max_workers=min(os.cpu_count() or 1, self.settings.runtime.max_parallelism),
        )

    def verify_clock_sync(self, attempts=6, retry_interval_seconds=10):
        def check(host):
            def perform(connection):
                sync_result = connection.run(
                    "timedatectl show -p NTPSynchronized --value 2>/dev/null || true",
                    hide=True,
                )
                synchronized = sync_result.stdout.strip().lower() == "yes"
                samples = []
                for _ in range(3):
                    before = time.time()
                    result = connection.run("date +%s.%N", hide=True)
                    after = time.time()
                    remote_time = float(result.stdout.strip())
                    samples.append(
                        {
                            "offset": remote_time - ((before + after) / 2),
                            "round_trip": after - before,
                        }
                    )
                best = min(samples, key=lambda sample: sample["round_trip"])
                return {
                    "node_id": host.node_id,
                    "region": host.region_id,
                    "ntp_synchronized": synchronized,
                    "estimated_offset_seconds": best["offset"],
                    "round_trip_seconds": best["round_trip"],
                }

            return self._with_reconnect(host, perform)

        for attempt in range(1, int(attempts) + 1):
            checks = parallel_map(
                "clock synchronization check",
                self.hosts,
                check,
                key=lambda host: f"node{host.node_id}@{host.region_id}",
                max_workers=self.settings.runtime.max_parallelism,
            )
            try:
                self._validate_clock_checks(checks)
            except RunnerError as error:
                if attempt >= int(attempts):
                    raise
                Print.warn(
                    f"Clock synchronization has not settled ({error}); "
                    f"retrying in {int(retry_interval_seconds)}s "
                    f"({attempt}/{int(attempts)})"
                )
                time.sleep(float(retry_interval_seconds))
                continue
            return checks
        raise RunnerError("clock synchronization check exhausted without a result")

    @staticmethod
    def _validate_clock_checks(checks, max_relative_skew_seconds=0.5):
        unsynchronized = [
            check["node_id"] for check in checks if not check["ntp_synchronized"]
        ]
        if unsynchronized:
            raise RunnerError(
                "NTP is not synchronized on nodes: "
                + ", ".join(str(node_id) for node_id in unsynchronized)
            )
        offsets = [float(check["estimated_offset_seconds"]) for check in checks]
        if offsets and max(offsets) - min(offsets) > float(max_relative_skew_seconds):
            raise RunnerError(
                "cloud-node clock skew exceeds "
                f"{float(max_relative_skew_seconds):.3f}s: "
                f"min={min(offsets):.3f}s, max={max(offsets):.3f}s"
            )

    def probe_topology(self, phase):
        representatives = []
        for region_id in dict.fromkeys(host.region_id for host in self.hosts):
            representatives.append(
                min(
                    (host for host in self.hosts if host.region_id == region_id),
                    key=lambda host: host.node_id,
                )
            )

        def probe_source(source):
            def perform(connection):
                rows = []
                for destination in representatives:
                    if destination.node_id == source.node_id:
                        continue
                    result = connection.run(
                        f"ping -n -q -c 5 -W 1 {shlex.quote(destination.p2p_ip)}",
                        hide=True,
                        warn=True,
                    )
                    output = f"{result.stdout}\n{result.stderr}"
                    loss_match = re.search(r"([0-9.]+)% packet loss", output)
                    rtt_match = re.search(
                        r"(?:rtt|round-trip) [^=]*= ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+) ms",
                        output,
                    )
                    rows.append(
                        {
                            "phase": phase,
                            "source_node": source.node_id,
                            "source_region": source.region_id,
                            "destination_node": destination.node_id,
                            "destination_region": destination.region_id,
                            "destination_ip": destination.p2p_ip,
                            "packet_loss_percent": float(loss_match.group(1)) if loss_match else 100.0,
                            "rtt_min_ms": float(rtt_match.group(1)) if rtt_match else "",
                            "rtt_avg_ms": float(rtt_match.group(2)) if rtt_match else "",
                            "rtt_max_ms": float(rtt_match.group(3)) if rtt_match else "",
                            "rtt_mdev_ms": float(rtt_match.group(4)) if rtt_match else "",
                        }
                    )
                return rows

            return self._with_reconnect(source, perform)

        groups = parallel_map(
            f"{phase} WAN topology probe",
            representatives,
            probe_source,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )
        rows = [row for group in groups for row in group]
        filename = self.layout.topology_file(phase)
        filename.parent.mkdir(parents=True, exist_ok=True)
        if rows:
            with open(filename, "w", encoding="utf-8", newline="") as target:
                writer = csv.DictWriter(target, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
        return rows

    def write_campaign_manifest(
        self,
        cases,
        clock_checks,
        build_info,
        creation_info=None,
        experiment=None,
    ):
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=self._repo_root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=self._repo_root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        manifest = {
            "schema_version": 1,
            "provider": "aliyun",
            "campaign_id": self.campaign_id,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "git_commit": commit,
            "working_tree_dirty": bool(dirty),
            "working_tree_changes": dirty,
            "build": build_info,
            "instance": asdict(self.settings.instance),
            "hosts": [host.to_dict() for host in self.hosts],
            "logical_node_count": max(
                (max(BenchParameters(case).nodes) for case in cases),
                default=len(self.hosts),
            ),
            "clock_checks": clock_checks,
            "cases": [dict(case) for case in cases],
            "creation": creation_info or [],
            "experiment": experiment or {},
        }
        write_json(self.layout.campaign_manifest, manifest)
        return manifest

    def run_cases(self, prepared_cases):
        completed = []
        for case in prepared_cases:
            for run_index, layout in enumerate(case.layouts):
                try:
                    completed.append(self._run_single(case, run_index, layout))
                except RunValidationError as error:
                    failure = {
                        "protocol": case.parameters.protocol,
                        "config_name": case.config_name,
                        "run_index": run_index,
                        "error": str(error),
                    }
                    self.run_failures.append(failure)
                    Print.warn(
                        "Invalid downloaded run; aborting the paid campaign: "
                        f"{case.parameters.protocol}/{case.config_name}/"
                        f"run-{run_index + 1:03d}: {error}"
                    )
                    raise
        return completed

    def _remote_run_dir(self, host, case, run_index):
        home = self.remote_homes[host.node_id]
        return (
            f"{home}/octopus-bench/runs/{self.campaign_id}/"
            f"{case.parameters.protocol}/{case.config_name}/run-{run_index + 1:03d}"
        )

    def _upload_run_configs(self, case, run_index, layout):
        def upload(host):
            def perform(connection):
                remote_dir = self._remote_run_dir(host, case, run_index)
                connection.run(
                    f"rm -rf {shlex.quote(remote_dir)} && mkdir -p "
                    f"{shlex.quote(remote_dir + '/config')} "
                    f"{shlex.quote(remote_dir + '/logs')} "
                    f"{shlex.quote(remote_dir + '/stats')} "
                    f"{shlex.quote(remote_dir + '/resources')}",
                    hide=True,
                )
                local_config = layout.config / f"node{host.node_id}_0.yaml"
                remote_config = f"{remote_dir}/config/node{host.node_id}_0.yaml"
                connection.put(str(local_config), remote=remote_config)
                return remote_config

            return self._with_reconnect(host, perform)

        return parallel_map(
            "parallel config upload",
            self.hosts,
            upload,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )

    def _run_single(self, case, run_index, layout):
        remote_configs = self._upload_run_configs(case, run_index, layout)
        start_at = time.time() + self.settings.runtime.synchronized_start_delay_seconds

        def launch(item):
            host, remote_config = item
            connection = self.connections[host.node_id]
            remote_dir = self._remote_run_dir(host, case, run_index)
            cache_dir = (
                f"{self.remote_homes[host.node_id]}/octopus-bench/cache/{self.bundle_sha256}"
            )
            command = [
                "python3",
                f"{cache_dir}/launcher.py",
                "--start-at",
                f"{start_at:.6f}",
                "--pid-file",
                f"{remote_dir}/node.pid",
                "--resource-output",
                f"{remote_dir}/resources/node-{host.node_id}.csv",
                "--sample-interval",
                str(self.settings.runtime.resource_sample_interval_seconds),
                "--node-id",
                str(host.node_id),
                "--region",
                host.region_id,
                "--instance-id",
                host.instance_id,
                "--",
                f"{cache_dir}/octopus-node",
                "--config",
                remote_config,
                "--stats-dir",
                f"{remote_dir}/stats",
                "--shutdown-grace-seconds",
                str(self._shutdown_grace_seconds(case)),
                "--max-run-seconds",
                str(max(1, case.parameters.duration - 5)),
            ]
            quoted = " ".join(shlex.quote(part) for part in command)
            shell = (
                f"nohup env GOMAXPROCS=2 {quoted} "
                f"> {shlex.quote(remote_dir + f'/logs/node-{host.node_id}.log')} 2>&1 "
                f"& echo $! > {shlex.quote(remote_dir + '/launcher.pid')}"
            )
            connection.run(shell, hide=True)
            return host.node_id

        layout.prepare(clean=False)
        manifest = {
            "schema_version": 1,
            "provider": "aliyun",
            "campaign_id": self.campaign_id,
            "protocol": case.parameters.protocol,
            "config_name": case.config_name,
            "run_index": run_index,
            "parameters": case.raw,
            "scheduled_start_utc": datetime.fromtimestamp(
                start_at, timezone.utc
            ).isoformat(),
            "status": "launching",
            "hosts": [host.to_dict() for host in self.hosts],
            "binary_sha256": self.binary_sha256,
            "bundle_sha256": self.bundle_sha256,
        }
        write_json(layout.manifest, manifest)
        try:
            parallel_map(
                "synchronized node launch",
                list(zip(self.hosts, remote_configs)),
                launch,
                key=lambda item: f"node{item[0].node_id}@{item[0].region_id}",
                max_workers=self.settings.runtime.max_parallelism,
            )

            deadline = start_at + case.parameters.duration
            completion_trigger = self._wait_for_nodes(
                case, run_index, start_at, deadline
            )
        except BaseException:
            try:
                self._stop_nodes(case, run_index)
            except Exception as stop_error:
                Print.warn(f"Failed to stop every node after run failure: {stop_error}")
            raise
        else:
            self._stop_nodes(case, run_index)
        self._download_run(case, run_index, layout)
        manifest.update(
            {
                "status": "downloaded",
                "completion_trigger": completion_trigger,
                "finished_at_utc": datetime.now(timezone.utc).isoformat(),
            }
        )
        write_json(layout.manifest, manifest)
        try:
            self._parse_run(case, layout)
        except ParseError as error:
            manifest.update(
                {
                    "status": "invalid",
                    "failure_stage": "protocol-output-validation",
                    "failure": str(error),
                }
            )
            write_json(layout.manifest, manifest)
            raise RunValidationError(str(error)) from error
        return {"case": case, "run_index": run_index, "layout": layout}

    @staticmethod
    def _shutdown_grace_seconds(case):
        return 60 if case.parameters.protocol == "dumbong" else 10

    def _wait_for_nodes(self, case, run_index, start_at, deadline):
        faulty_nodes = set(case.parameters.faulty_nodes)
        correct_hosts = [
            host for host in self.hosts if host.node_id not in faulty_nodes
        ]

        def running(host):
            def perform(connection):
                remote_dir = self._remote_run_dir(host, case, run_index)
                command = (
                    f"if ! test -f {shlex.quote(remote_dir + '/node.pid')}; then "
                    "echo pending; "
                    f"elif kill -0 $(cat {shlex.quote(remote_dir + '/node.pid')}) "
                    "2>/dev/null; then echo running; else echo exited; fi"
                )
                result = connection.run(command, hide=True, warn=True)
                return result.stdout.strip()

            return self._with_reconnect(host, perform)

        while time.time() < deadline:
            if time.time() < start_at + 2:
                time.sleep(min(1.0, max(0.0, start_at + 2 - time.time())))
                continue
            try:
                states = parallel_map(
                    "parallel completion poll",
                    correct_hosts,
                    running,
                    key=lambda host: f"node{host.node_id}@{host.region_id}",
                    max_workers=self.settings.runtime.max_parallelism,
                )
            except ParallelStageError as error:
                Print.warn(
                    "Transient completion poll failure; retrying until the "
                    f"run deadline: {error}"
                )
                time.sleep(min(5.0, max(0.0, deadline - time.time())))
                continue
            if states and all(state == "exited" for state in states):
                return "all-correct-nodes-exited"
            time.sleep(min(5.0, max(0.0, deadline - time.time())))
        return "duration-deadline"

    def _stop_nodes(self, case, run_index):
        def stop(host):
            def perform(connection):
                remote_dir = self._remote_run_dir(host, case, run_index)
                command = (
                    f"if test -f {shlex.quote(remote_dir + '/node.pid')}; then "
                    f"kill $(cat {shlex.quote(remote_dir + '/node.pid')}) 2>/dev/null || true; fi; "
                    f"if test -f {shlex.quote(remote_dir + '/launcher.pid')}; then "
                    f"kill $(cat {shlex.quote(remote_dir + '/launcher.pid')}) 2>/dev/null || true; fi"
                )
                connection.run(command, hide=True, warn=True)

            self._with_reconnect(host, perform)

        parallel_map(
            "parallel node stop",
            self.hosts,
            stop,
            key=lambda host: f"node{host.node_id}@{host.region_id}",
            max_workers=self.settings.runtime.max_parallelism,
        )

    @staticmethod
    def _safe_extract(archive_path, destination):
        destination = Path(destination).resolve()
        with tarfile.open(archive_path, "r:gz") as archive:
            for member in archive.getmembers():
                if member.issym() or member.islnk() or not (
                    member.isfile() or member.isdir()
                ):
                    raise RunnerError(
                        f"unsafe member type in remote archive: {member.name}"
                    )
                target = (destination / member.name).resolve()
                if os.path.commonpath((destination, target)) != str(destination):
                    raise RunnerError(f"unsafe path in remote archive: {member.name}")
            archive.extractall(destination, filter="data")

    def _download_run(self, case, run_index, layout):
        temporary_dir = Path(tempfile.mkdtemp(prefix="octopus-aliyun-download-"))

        def download(host):
            def perform(connection):
                remote_dir = self._remote_run_dir(host, case, run_index)
                remote_archive = f"/tmp/octopus-{self.campaign_id}-{host.node_id}.tar.gz"
                connection.run(
                    f"tar -czf {shlex.quote(remote_archive)} -C {shlex.quote(remote_dir)} "
                    "logs stats resources",
                    hide=True,
                )
                local_archive = temporary_dir / f"node-{host.node_id}.tar.gz"
                connection.get(remote_archive, local=str(local_archive))
                connection.run(f"rm -f {shlex.quote(remote_archive)}", hide=True)
                return local_archive

            return self._with_reconnect(host, perform)

        try:
            archives = parallel_map(
                "parallel result download",
                self.hosts,
                download,
                key=lambda host: f"node{host.node_id}@{host.region_id}",
                max_workers=self.settings.runtime.max_parallelism,
            )
            for archive in archives:
                self._safe_extract(archive, layout.root)
        finally:
            shutil.rmtree(temporary_dir, ignore_errors=True)

        missing = []
        faulty_nodes = set(case.parameters.faulty_nodes)
        for host in self.hosts:
            required = [
                layout.logs / f"node-{host.node_id}.log",
                layout.resources / f"node-{host.node_id}.csv",
            ]
            if host.node_id not in faulty_nodes:
                required.extend(
                    [
                        layout.stats / f"node{host.node_id}_data.csv",
                        layout.stats / f"node{host.node_id}_metrics.log",
                    ]
                )
            missing.extend(str(path) for path in required if not path.is_file())
        if missing:
            error_text = "missing downloaded artifacts: " + ", ".join(missing)
            if layout.manifest.is_file():
                manifest = json.loads(layout.manifest.read_text(encoding="utf-8"))
                manifest.update(
                    {
                        "status": "invalid",
                        "failure_stage": "download-validation",
                        "failure": error_text,
                        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
                    }
                )
                write_json(layout.manifest, manifest)
            raise RunValidationError(error_text)

    @staticmethod
    def _parse_run(case, layout):
        return LogParser.process(
            str(layout.logs),
            str(layout.stats),
            faults=case.parameters.faults,
            protocol=case.parameters.protocol,
            nodes=max(case.parameters.nodes),
            expected_blocks=(
                case.parameters.round
                * (max(case.parameters.nodes) - case.parameters.faults)
                if case.parameters.protocol == "dumbong"
                else 0
            ),
            max_blocks=(
                case.parameters.round
                * (max(case.parameters.nodes) - case.parameters.faults)
            ),
            expected_node_ids=active_node_ids(
                max(case.parameters.nodes),
                case.parameters.faulty_nodes,
            ),
        )

    def parse_downloaded(self, completed):
        results = []
        for item in completed:
            case = item["case"]
            layout = item["layout"]
            parser = self._parse_run(case, layout)
            summary_file = layout.results / "summary.txt"
            parser.print(str(summary_file))
            resource_summary = summarize_resources(layout.resources)
            manifest = json.loads(layout.manifest.read_text(encoding="utf-8"))
            manifest.update(
                {
                    "status": "complete",
                    "parsed_at_utc": datetime.now(timezone.utc).isoformat(),
                    "resource_nodes": len(resource_summary),
                    "artifact_sha256": self._artifact_hashes(layout),
                }
            )
            write_json(layout.manifest, manifest)
            results.append(parser.result())
        return results

    @staticmethod
    def _artifact_hashes(layout):
        hashes = {}
        for directory in (
            layout.config,
            layout.logs,
            layout.stats,
            layout.resources,
            layout.results,
        ):
            for filename in sorted(directory.glob("*")):
                if filename.is_file():
                    hashes[str(filename.relative_to(layout.root)).replace("\\", "/")] = sha256_file(
                        filename
                    )
        return hashes

    def close(self):
        for connection in self.connections.values():
            try:
                connection.close()
            except Exception:
                pass
        self.connections.clear()
        self.remote_homes.clear()
