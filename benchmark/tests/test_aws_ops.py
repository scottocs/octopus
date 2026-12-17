import tarfile
from pathlib import Path

import pytest

import aws_ops
from performance.plan import build_plan
from performance.runner import validate_plan


def test_custom_batches_and_sensitivity_windows_roundtrip():
    plan = build_plan(
        studies=["batch", "sensitivity"],
        nodes=[8, 16],
        protocols=["octopus", "dumbong"],
        reps=2,
        rounds=240,
        ell=2,
        window=6,
        batches=[400, 1000, 1800, 2600],
        sensitivity_windows=[4, 6, 8, 12],
    )
    validate_plan(plan)
    batch_runs = [r for r in plan["runs"] if "batch" in r["studies"]]
    assert sorted({r["batch_size"] for r in batch_runs}) == [400, 1000, 1800, 2600]
    sens_runs = [r for r in plan["runs"] if "sensitivity" in r["studies"]]
    assert sorted({r["window"] for r in sens_runs}) == [4, 6, 8, 12]


def test_compute_static_window_first_principles():
    assert (aws_ops.compute_static_window(145.4, 1443.8)["ell"], aws_ops.compute_static_window(145.4, 1443.8)["window"]) == (2, 4)
    assert (aws_ops.compute_static_window(145.3, 436.9)["ell"], aws_ops.compute_static_window(145.3, 436.9)["window"]) == (2, 4)
    assert (aws_ops.compute_static_window(145.3, 185.6)["ell"], aws_ops.compute_static_window(145.3, 185.6)["window"]) == (2, 6)
    assert (aws_ops.compute_static_window(145.4, 112.5)["ell"], aws_ops.compute_static_window(145.4, 112.5)["window"]) == (2, 6)
    assert (aws_ops.compute_static_window(145.3, 97.8)["ell"], aws_ops.compute_static_window(145.3, 97.8)["window"]) == (2, 8)
    # Extrapolation check: high-core WAN (h = 4.0 -> ell = 4, L = 16, not artificially clamped at 8)
    ext = aws_ops.compute_static_window(200.0, 50.0)
    assert (ext["ell"], ext["window"]) == (4, 16)


def test_quorum_rtt_and_region_placement():
    regs = ["us-east-1", "us-west-2", "ca-central-1", "eu-west-1"]
    rtt = {
        "us-east-1": {"us-east-1": 0.5, "us-west-2": 65.0, "ca-central-1": 18.0, "eu-west-1": 75.0},
        "us-west-2": {"us-east-1": 65.0, "us-west-2": 0.5, "ca-central-1": 72.0, "eu-west-1": 135.0},
        "ca-central-1": {"us-east-1": 18.0, "us-west-2": 72.0, "ca-central-1": 0.5, "eu-west-1": 85.0},
        "eu-west-1": {"us-east-1": 75.0, "us-west-2": 135.0, "ca-central-1": 85.0, "eu-west-1": 0.5},
    }
    for n in (4, 8, 16, 32):
        rq = aws_ops.quorum_rtt_from_matrix(rtt, regs, n)
        assert 50.0 <= rq <= 90.0
    assert aws_ops.region_counts(16, regs) == {r: 4 for r in regs}
    with pytest.raises(ValueError):
        aws_ops.region_counts(10, regs)


def test_n32_safety_gate_requires_confirm_batches(tmp_path, monkeypatch):
    aws_ops.save_json(
        tmp_path / "aws_campaign.json",
        {
            "campaign": "octopus-aws-test",
            "regions": aws_ops.DEFAULT_REGIONS,
            "bastion_region": "us-east-1",
            "instance_type": "c6a.large",
            "bastion_type": "t3.medium",
            "key_name": "AWS-Hou",
            "key_path": str(tmp_path / "dummy.pem"),
            "volume_gb": 24,
            "port": 9000,
            "bastion": {"id": "i-b", "ip": "192.0.2.1", "region": "us-east-1"},
            "remote_root": "/home/ubuntu/octopus-aws-test",
        },
    )
    class DummyCluster:
        def __init__(self, root):
            self.root = root
            self.cfg = aws_ops.read_json(root / "aws_campaign.json")
    monkeypatch.setattr(aws_ops, "AWSCluster", DummyCluster)
    args = aws_ops.build_parser().parse_args(["launch", "--out", str(tmp_path), "--stage", "n32"])
    with pytest.raises(SystemExit, match="SAFETY GATE"):
        aws_ops.cmd_launch(args)


def test_repo_bundle_excludes_heavy_artifacts(tmp_path):
    tar_path = tmp_path / "bundle.tar.gz"
    aws_ops.make_repo_bundle(tar_path)
    assert tar_path.stat().st_size < 10 * 1024 * 1024
    with tarfile.open(tar_path, "r:gz") as tf:
        names = tf.getnames()
    assert "main.go" in names
    assert "benchmark/performance/hosts.py" in names
    assert not any("calibrate.pyz" in n or ".git/" in n or ".venv/" in n for n in names)
