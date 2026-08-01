import io
import tarfile
import threading
from types import SimpleNamespace

import pytest

from aliyun.artifacts import RunLayout
from aliyun.models import CloudHost
from aliyun.runner import RunnerError, WanRunner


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
