import io
import tarfile
import threading
import time
from types import SimpleNamespace

import pytest

from aliyun.artifacts import RunLayout
from aliyun.models import CloudHost
from aliyun.runner import RunValidationError, RunnerError, WanRunner


def _write_archive(filename, members):
    with tarfile.open(filename, "w:gz") as archive:
        for name, content, member_type in members:
            info = tarfile.TarInfo(name)
            if member_type == "file":
                payload = content.encode("utf-8")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            elif member_type == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = content
                archive.addfile(info)


def test_safe_extract_accepts_regular_files(tmp_path):
    archive = tmp_path / "valid.tar.gz"
    destination = tmp_path / "output"
    _write_archive(archive, [("logs/node-0.log", "ok", "file")])

    WanRunner._safe_extract(archive, destination)

    assert (destination / "logs" / "node-0.log").read_text(encoding="utf-8") == "ok"


def test_connect_host_falls_back_to_same_region_private_route(tmp_path, monkeypatch):
    class FakeConnection:
        def __init__(self, address="gateway", gateway=None, **kwargs):
            self.address = address
            self.gateway = gateway
            self.port = kwargs.get("port")
            self.closed = False

        def open(self):
            if self.address == "198.51.100.11":
                raise OSError("controller route is unreachable")

        def run(self, command, **kwargs):
            return SimpleNamespace(stdout="/root")

        def close(self):
            self.closed = True

    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(user="root", port=443, connect_timeout_seconds=1),
    )
    gateway_host = CloudHost(
        0, "region-0", "Region 0", "zone-0", "i-0",
        "198.51.100.10", "198.51.100.10", "10.0.0.10",
    )
    target_host = CloudHost(
        1, "region-0", "Region 0", "zone-0", "i-1",
        "198.51.100.11", "198.51.100.11", "10.0.0.11",
    )
    runner = WanRunner(settings, "ssh-private-fallback", [gateway_host, target_host])
    runner.connections[0] = FakeConnection()
    monkeypatch.setattr("aliyun.runner.Connection", FakeConnection)

    connection = runner._connect_host(target_host, object(), timeout_seconds=10)

    assert connection.address == "10.0.0.11"
    assert connection.port == 443
    assert connection.gateway is runner.connections[0]
    assert runner.connections[1] is connection
    assert runner.remote_homes[1] == "/root"


def test_connect_host_falls_back_to_authorized_cross_region_gateway(tmp_path, monkeypatch):
    class FakeConnection:
        def __init__(self, address="gateway", gateway=None, **kwargs):
            self.address = address
            self.gateway = gateway
            self.port = kwargs.get("port")

        def open(self):
            if self.address == "198.51.100.11" and self.gateway is None:
                raise OSError("controller route is unreachable")

        def run(self, command, **kwargs):
            return SimpleNamespace(stdout="/root")

        def close(self):
            pass

    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(user="root", port=443, connect_timeout_seconds=1),
    )
    gateway_host = CloudHost(
        1, "region-a", "Region A", "zone-a", "i-1",
        "198.51.100.10", "198.51.100.10", "10.0.0.10",
    )
    target_host = CloudHost(
        3, "region-b", "Region B", "zone-b", "i-3",
        "198.51.100.11", "198.51.100.11", "10.1.0.11",
    )
    runner = WanRunner(settings, "ssh-cross-region-fallback", [gateway_host, target_host])
    runner.connections[1] = FakeConnection()
    monkeypatch.setattr("aliyun.runner.Connection", FakeConnection)

    connection = runner._connect_host(target_host, object(), timeout_seconds=10)

    assert connection.address == target_host.ssh_ip
    assert connection.port == 443
    assert connection.gateway is runner.connections[1]
    assert runner.connections[3] is connection


@pytest.mark.parametrize(
    "member",
    [
        ("../escaped.txt", "bad", "file"),
        ("logs/latest", "../../outside", "symlink"),
    ],
)
def test_safe_extract_rejects_unsafe_members(tmp_path, member):
    archive = tmp_path / "unsafe.tar.gz"
    _write_archive(archive, [member])

    with pytest.raises(RunnerError, match="unsafe"):
        WanRunner._safe_extract(archive, tmp_path / "output")


def test_config_uploads_reach_all_hosts_in_parallel(tmp_path):
    barrier = threading.Barrier(2)

    class FakeConnection:
        def __init__(self):
            self.uploads = []

        def run(self, command, **kwargs):
            return SimpleNamespace(ok=True, stdout="", stderr="")

        def put(self, local, remote):
            barrier.wait(timeout=2)
            self.uploads.append((local, remote))

    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    hosts = [
        CloudHost(index, f"region-{index}", f"Region {index}", f"zone-{index}",
                  f"i-{index}", f"198.51.100.{10 + index}", f"198.51.100.{10 + index}")
        for index in range(2)
    ]
    runner = WanRunner(settings, "parallel-upload", hosts)
    runner.connections = {index: FakeConnection() for index in range(2)}
    runner.remote_homes = {index: f"/home/node{index}" for index in range(2)}
    layout = RunLayout(tmp_path / "run")
    layout.prepare()
    for host in hosts:
        (layout.config / f"node{host.node_id}_0.yaml").write_text(
            f"name: node{host.node_id}\n", encoding="utf-8"
        )
    case = SimpleNamespace(
        parameters=SimpleNamespace(protocol="octopus"),
        config_name="n8-test",
    )

    remote_configs = runner._upload_run_configs(case, 0, layout)

    assert len(remote_configs) == 2
    assert all(runner.connections[index].uploads for index in range(2))


def test_completion_poll_ignores_explicit_crash_nodes(tmp_path):
    class FakeConnection:
        def __init__(self):
            self.commands = []

        def run(self, command, **kwargs):
            self.commands.append(command)
            return SimpleNamespace(ok=True, stdout="exited\n", stderr="")

    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    hosts = [
        CloudHost(index, f"region-{index}", f"Region {index}", f"zone-{index}",
                  f"i-{index}", f"198.51.100.{10 + index}", f"198.51.100.{10 + index}")
        for index in range(2)
    ]
    runner = WanRunner(settings, "completion-poll", hosts)
    runner.connections = {index: FakeConnection() for index in range(2)}
    runner.remote_homes = {index: f"/home/node{index}" for index in range(2)}
    case = SimpleNamespace(
        parameters=SimpleNamespace(protocol="octopus", faulty_nodes=[1]),
        config_name="n8-test",
    )

    trigger = runner._wait_for_nodes(
        case,
        0,
        start_at=time.time() - 3,
        deadline=time.time() + 10,
    )

    assert trigger == "all-correct-nodes-exited"
    assert runner.connections[0].commands
    assert not runner.connections[1].commands


def test_completion_poll_retries_transient_parallel_failure(tmp_path, monkeypatch):
    class FakeConnection:
        def run(self, command, **kwargs):
            return SimpleNamespace(ok=True, stdout="exited\n", stderr="")

    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    host = CloudHost(
        0,
        "region-0",
        "Region 0",
        "zone-0",
        "i-0",
        "198.51.100.10",
        "198.51.100.10",
    )
    runner = WanRunner(settings, "completion-poll-retry", [host])
    runner.connections = {0: FakeConnection()}
    runner.remote_homes = {0: "/home/node0"}
    call_count = 0

    def transient_reconnect(host, operation, attempts=3):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise RunnerError("transient SSH failure")
        return operation(runner.connections[host.node_id])

    runner._with_reconnect = transient_reconnect
    monkeypatch.setattr("aliyun.runner.time.sleep", lambda _: None)
    case = SimpleNamespace(
        parameters=SimpleNamespace(protocol="octopus", faulty_nodes=[]),
        config_name="n8-test",
    )

    trigger = runner._wait_for_nodes(
        case,
        0,
        start_at=time.time() - 3,
        deadline=time.time() + 10,
    )

    assert trigger == "all-correct-nodes-exited"
    assert call_count == 2


def test_clock_gate_accepts_common_controller_offset():
    checks = [
        {
            "node_id": 3,
            "ntp_synchronized": True,
            "estimated_offset_seconds": 1.31,
        },
        {
            "node_id": 5,
            "ntp_synchronized": True,
            "estimated_offset_seconds": 1.47,
        },
    ]

    WanRunner._validate_clock_checks(checks)


def test_clock_gate_rejects_cloud_node_skew():
    checks = [
        {
            "node_id": 3,
            "ntp_synchronized": True,
            "estimated_offset_seconds": 1.2,
        },
        {
            "node_id": 5,
            "ntp_synchronized": True,
            "estimated_offset_seconds": 1.8,
        },
    ]

    with pytest.raises(RunnerError, match="clock skew"):
        WanRunner._validate_clock_checks(checks)


def test_clock_verification_retries_until_relative_skew_settles(monkeypatch):
    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root="unused", max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    runner = WanRunner(settings, "clock-retry", [])
    samples = iter(
        [
            [
                {
                    "node_id": 0,
                    "ntp_synchronized": True,
                    "estimated_offset_seconds": 0.2,
                },
                {
                    "node_id": 1,
                    "ntp_synchronized": True,
                    "estimated_offset_seconds": 0.8,
                },
            ],
            [
                {
                    "node_id": 0,
                    "ntp_synchronized": True,
                    "estimated_offset_seconds": 0.31,
                },
                {
                    "node_id": 1,
                    "ntp_synchronized": True,
                    "estimated_offset_seconds": 0.42,
                },
            ],
        ]
    )
    attempts = []

    def fake_parallel_map(*_args, **_kwargs):
        attempts.append(1)
        return next(samples)

    monkeypatch.setattr("aliyun.runner.parallel_map", fake_parallel_map)
    monkeypatch.setattr("aliyun.runner.time.sleep", lambda _: None)

    checks = runner.verify_clock_sync(attempts=2, retry_interval_seconds=0)

    assert len(attempts) == 2
    assert checks[1]["estimated_offset_seconds"] == 0.42


def test_idempotent_remote_operation_reconnects_once(tmp_path):
    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    host = CloudHost(
        0,
        "region-0",
        "Region 0",
        "zone-0",
        "i-0",
        "198.51.100.10",
        "198.51.100.10",
    )
    runner = WanRunner(settings, "retry", [host])

    class BrokenConnection:
        def run(self):
            raise OSError("reset")

    class WorkingConnection:
        def run(self):
            return "ok"

    runner.connections[0] = BrokenConnection()

    def reconnect(_host):
        runner.connections[0] = WorkingConnection()

    runner._reconnect_host = reconnect

    assert runner._with_reconnect(host, lambda connection: connection.run()) == "ok"


def test_run_cases_aborts_after_download_validation_failure(tmp_path):
    settings = SimpleNamespace(
        runtime=SimpleNamespace(output_root=str(tmp_path), max_parallelism=8),
        ssh=SimpleNamespace(),
    )
    runner = WanRunner(settings, "continue-invalid", [])
    invalid = SimpleNamespace(
        parameters=SimpleNamespace(protocol="octopus"),
        config_name="invalid",
        layouts=[SimpleNamespace()],
    )
    valid = SimpleNamespace(
        parameters=SimpleNamespace(protocol="dumbong"),
        config_name="valid",
        layouts=[SimpleNamespace()],
    )

    attempted = []

    def run_single(case, run_index, layout):
        attempted.append(case)
        if case is invalid:
            raise RunValidationError("missing stats")
        return {"case": case, "run_index": run_index, "layout": layout}

    runner._run_single = run_single

    with pytest.raises(RunValidationError, match="missing stats"):
        runner.run_cases([invalid, valid])

    assert attempted == [invalid]
    assert len(runner.run_failures) == 1


def test_dumbong_uses_longer_post_completion_network_grace():
    dumbong = SimpleNamespace(parameters=SimpleNamespace(protocol="dumbong"))
    octopus = SimpleNamespace(parameters=SimpleNamespace(protocol="octopus"))

    assert WanRunner._shutdown_grace_seconds(dumbong) == 60
    assert WanRunner._shutdown_grace_seconds(octopus) == 10
