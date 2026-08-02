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


def test_run_cases_continues_after_download_validation_failure(tmp_path):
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

    def run_single(case, run_index, layout):
        if case is invalid:
            raise RunValidationError("missing stats")
        return {"case": case, "run_index": run_index, "layout": layout}

    runner._run_single = run_single

    completed = runner.run_cases([invalid, valid])

    assert len(completed) == 1
    assert completed[0]["case"] is valid
    assert len(runner.run_failures) == 1
