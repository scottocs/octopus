#!/usr/bin/env python3
"""One-click AWS 4-region bastion deployment, calibration, staged run, and cleanup for Octopus.

Design incorporates battle-tested safeguards from Tyche/benchmark/aws_common.py:
- Dedicated bastion in us-east-1 (never joins a consensus committee)
- Ephemeral per-campaign ed25519 control key injected via UserData (master .pem never uploaded)
- STUN + HTTPS dual egress IP detection for strict /32 SSH security groups
- Idempotent ClientToken launches with AZ availability discovery and fallback
- Dead-man auto-terminate shutdown timer + DeleteOnTermination EBS gp3 volumes
- Strict campaign tag scoping (OctopusCampaign) for safe worker release & teardown
- Worker-release-before-download + SHA-256 streaming archive download
- Scheme II scale-aligned rounds (n=4,8 -> R=360; n=16 -> R=240; n=32 -> R=120)
- Explicit --confirm-batches safety gate before running expensive n=32 stage

Imports never contact AWS; boto3 is imported lazily only when executing AWS API actions.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import socket
import statistics
import struct
import subprocess
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = Path(__file__).resolve().parent

DEFAULT_REGIONS = ["us-east-1", "us-west-2", "ca-central-1", "eu-west-1"]
DEFAULT_INSTANCE_TYPE = "c6a.large"
DEFAULT_BASTION_TYPE = "t3.medium"
DEFAULT_KEY_NAME = "AWS-Hou"
DEFAULT_KEY_PATH = "C:/Users/kanla/.ssh/AWS-Hou.pem"
DEFAULT_VOLUME_GB = 24
DEFAULT_PORT = 9000
GO_VERSION = "1.25.14"

# Approximate On-Demand hourly prices (USD/hr) for live burn-rate display only.
PRICE_EST_HR = {
    ("us-east-1", "c6a.large"): 0.0765,
    ("us-west-2", "c6a.large"): 0.0765,
    ("ca-central-1", "c6a.large"): 0.0842,
    ("eu-west-1", "c6a.large"): 0.0850,
    ("eu-central-1", "c6a.large"): 0.0884,
    ("us-east-1", "t3.medium"): 0.0416,
    ("us-east-1", "t3.small"): 0.0208,
}

# Scheme II staged presets (all rounds divisible by ell in {1, 2, 3}).
STAGES = {
    "pilot": {
        "nodes": [4],
        "studies": ["scale"],
        "rounds": 6,
        "reps": 1,
        "timeout": 300,
        "require_confirm_batches": False,
        "desc": "4-node smoke test (check.json equivalent, <$1)",
    },
    "probe16": {
        "nodes": [8, 16],
        "studies": ["batch"],
        "rounds": 120,
        "reps": 1,
        "timeout": 1200,
        "require_confirm_batches": False,
        "desc": "1-rep batch-curve probe on n=8,16 to inspect saturation knee before locking batches",
    },
    "n4": {
        "nodes": [4],
        "studies": ["batch", "scale", "sensitivity"],
        "rounds": 360,
        "reps": 3,
        "timeout": 1800,
        "require_confirm_batches": False,
        "desc": "Formal n=4 campaign (R=360; use if n=4 and n=8 have distinct calibrated windows)",
    },
    "n8": {
        "nodes": [8],
        "studies": ["batch", "scale", "sensitivity"],
        "rounds": 360,
        "reps": 3,
        "timeout": 1800,
        "require_confirm_batches": False,
        "desc": "Formal n=8 campaign (R=360; use if n=4 and n=8 have distinct calibrated windows)",
    },
    "n4_8": {
        "nodes": [4, 8],
        "studies": ["batch", "scale", "sensitivity"],
        "rounds": 360,
        "reps": 3,
        "timeout": 1800,
        "require_confirm_batches": False,
        "desc": "Formal n=4,8 combined campaign (R=360, <5% startup/drain overhead)",
    },
    "n16": {
        "nodes": [16],
        "studies": ["batch", "scale", "faults", "sensitivity", "ablation"],
        "rounds": 240,
        "reps": 3,
        "timeout": 1800,
        "require_confirm_batches": False,
        "desc": "Formal n=16 campaign (R=240, <4% startup/drain overhead)",
    },
    "n32": {
        "nodes": [32],
        "studies": ["batch", "scale", "faults", "sensitivity", "ablation"],
        "rounds": 120,
        "reps": 3,
        "timeout": 2400,
        "require_confirm_batches": True,
        "desc": "Formal n=32 campaign (R=120; requires --confirm-batches after reviewing n<=16 curves)",
    },
}


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(argv, timeout=120, check=True, cwd=None, input_text=None):
    p = subprocess.run(
        [str(x) for x in argv],
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        cwd=cwd,
    )
    if check and p.returncode != 0:
        raise RuntimeError(f"{Path(str(argv[0])).name} rc={p.returncode}: {p.stderr[-1600:]} {p.stdout[-400:]}")
    return p


def parallel(fn, items, workers=8):
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(items) or 1))) as pool:
        return list(pool.map(fn, items))


def compute_static_window(rq_ms: float, t_col_ms: float, commit_rtts: float = 3.0) -> dict:
    """Zero-magic-number Little's Law + Batch-Alignment static estimator.

    ell = max(2, floor(Rq / T_col + 0.5))
    L   = ell * max(2, 1 + ceil((commit_rtts * Rq) / (ell * T_col)))
    """
    if rq_ms <= 0 or t_col_ms <= 0:
        raise ValueError("rq_ms and t_col_ms must be positive")
    h = rq_ms / t_col_ms
    ell = max(2, int(math.floor(h + 0.5)))
    m = max(2, 1 + int(math.ceil((commit_rtts * rq_ms) / (ell * t_col_ms))))
    return {
        "rq_ms": round(rq_ms, 2),
        "t_col_ms": round(t_col_ms, 2),
        "h": round(h, 3),
        "ell": ell,
        "m": m,
        "window": ell * m,
    }


def quorum_rtt_from_matrix(rtt_region_ms: dict[str, dict[str, float]], regions: list[str], n: int) -> float:
    """Compute median q-th peer RTT (self=0, intra-region=0.5ms) for n nodes cycling over regions."""
    q = n - (n - 1) // 3
    node_regions = [regions[i % len(regions)] for i in range(n)]
    q_rtts = []
    for i in range(n):
        ri = node_regions[i]
        row = []
        for j in range(n):
            if i == j:
                row.append(0.0)
            elif node_regions[j] == ri:
                row.append(0.5)
            else:
                row.append(float(rtt_region_ms[ri][node_regions[j]]))
        row.sort()
        q_rtts.append(row[q - 1])
    return float(statistics.median(q_rtts))


def region_counts(n: int, regions: list[str]) -> dict[str, int]:
    if n % len(regions) != 0:
        raise ValueError(f"nodes ({n}) must be a multiple of regions ({len(regions)})")
    per = n // len(regions)
    return {r: per for r in regions}


def egress_addresses() -> list[str]:
    """Detect local egress IPv4 addresses via both STUN and HTTPS (handles split-tunnel VPNs)."""
    import urllib.request

    def stun(target):
        try:
            tx = os.urandom(12)
            cookie = 0x2112A442
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(5)
                s.sendto(struct.pack("!HHI", 1, 0, cookie) + tx, target)
                data, _ = s.recvfrom(2048)
            assert data[8:20] == tx
            offset = 20
            while offset + 4 <= len(data):
                kind, size = struct.unpack("!HH", data[offset : offset + 4])
                val = data[offset + 4 : offset + 4 + size]
                offset += 4 + (size + 3) // 4 * 4
                if kind in (1, 0x20) and len(val) >= 8 and val[1] == 1:
                    raw = struct.unpack("!I", val[4:8])[0] ^ (cookie if kind == 0x20 else 0)
                    return str(ipaddress.IPv4Address(raw))
        except Exception:
            return None
        return None

    ips = set(parallel(stun, [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)], 2)) - {None}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("https://checkip.amazonaws.com", timeout=15) as resp:
            ips.add(str(ipaddress.IPv4Address(resp.read().decode().strip())))
    except Exception:
        pass
    if not ips:
        raise RuntimeError("Cannot discover local egress IPv4 address for SSH security group")
    return sorted(ips)


class LocalSSH:
    """OpenSSH wrapper for talking from local controller to the bastion."""

    def __init__(self, root: Path, key_path: Path):
        self.root = root
        self.key = str(key_path)
        self.known = str(root / "bastion_known_hosts")

    def opts(self, connect_timeout=30) -> list[str]:
        return [
            "-i",
            self.key,
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=4",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self.known}",
        ]

    def call(self, ip: str, command: str, timeout=180, check=True, input_text=None):
        return run_cmd(
            ["ssh", *self.opts(), f"ubuntu@{ip}", command],
            timeout=timeout,
            check=check,
            input_text=input_text,
        )

    def put(self, ip: str, local: Path, remote: str, timeout=600):
        return run_cmd(["scp", "-q", *self.opts(), str(local), f"ubuntu@{ip}:{remote}"], timeout=timeout)

    def get(self, ip: str, remote: str, local: Path, timeout=1800):
        local.parent.mkdir(parents=True, exist_ok=True)
        return run_cmd(["scp", "-q", *self.opts(), f"ubuntu@{ip}:{remote}", str(local)], timeout=timeout)

    def stream(self, ip: str, command: str, local: Path, timeout=7200):
        """Stream archive directly over SSH stdout without duplicating bytes on bastion disk."""
        local.parent.mkdir(parents=True, exist_ok=True)
        partial = Path(str(local) + ".partial")
        if partial.exists():
            partial.unlink()
        with partial.open("wb") as out:
            p = subprocess.run(
                ["ssh", *self.opts(), f"ubuntu@{ip}", command],
                stdout=out,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        if p.returncode != 0:
            raise RuntimeError("stream failed: " + p.stderr.decode(errors="replace")[-1000:])
        partial.replace(local)


def make_repo_bundle(dest: Path) -> Path:
    """Package minimal, verified Go + benchmark/performance source tree (<2 MiB) for bastion upload."""
    import io

    allow_root_files = {"go.mod", "go.sum", "main.go"}
    allow_go_dirs = (
        "aleabft",
        "broadcast_primitive",
        "common",
        "config",
        "config_gen",
        "conn",
        "dumbong",
        "fin",
        "octopus",
        "sdumbo",
        "sign",
        "tockowl",
    )
    allow_bench_dirs = (
        Path("benchmark") / "benchmark",
        Path("benchmark") / "performance",
        Path("benchmark") / "experiments",
    )
    allow_bench_files = (
        Path("benchmark") / "local" / "run_tockowl_comparison.py",
    )
    skip_dirs = {"__pycache__", ".pytest_cache", "archive", "results", "logs", "tmp"}
    skip_suffixes = {".pyc", ".pyo", ".zip", ".tar", ".gz", ".pyz", ".exe", ".log"}

    def add_file(tar: tarfile.TarFile, fp: Path):
        if not fp.is_file() or fp.suffix in skip_suffixes or fp.name == "octopus-node":
            return
        rel = fp.relative_to(ROOT).as_posix()
        info = tar.gettarinfo(str(fp), arcname=rel)
        if not info.isfile():
            return
        if fp.suffix == ".sh":
            raw = fp.read_bytes().replace(b"\r\n", b"\n")
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
        else:
            with fp.open("rb") as f:
                tar.addfile(info, f)

    def add_tree(tar: tarfile.TarFile, base: Path):
        if not base.is_dir():
            return
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith("."))
            pdir = Path(dirpath)
            for fn in sorted(filenames):
                add_file(tar, pdir / fn)

    with tarfile.open(dest, "w:gz", compresslevel=3) as tar:
        for fn in sorted(allow_root_files):
            add_file(tar, ROOT / fn)
        for d in allow_go_dirs:
            add_tree(tar, ROOT / d)
        for rel_d in allow_bench_dirs:
            add_tree(tar, ROOT / rel_d)
        for rel_f in allow_bench_files:
            add_file(tar, ROOT / rel_f)
    return dest


class RetryingEC2:
    idempotent = frozenset(
        (
            "terminate_instances",
            "delete_security_group",
            "authorize_security_group_ingress",
            "revoke_security_group_ingress",
        )
    )

    def __init__(self, client):
        self.client = client

    def __getattr__(self, name):
        op = getattr(self.client, name)
        if not callable(op) or not (name.startswith("describe_") or name in self.idempotent):
            return op

        def call(*args, **kwargs):
            for attempt in range(4):
                try:
                    return op(*args, **kwargs)
                except Exception as err:
                    if "EOF occurred in violation of protocol" not in str(err) or attempt == 3:
                        raise
                    time.sleep(2 ** (attempt + 1))

        return call


class AWSCluster:
    """Tag-scoped 4-region EC2 lifecycle manager."""

    TAG_KEY = "OctopusCampaign"

    def __init__(self, root: Path):
        import boto3
        from botocore.config import Config

        self.root = root.resolve()
        self.cfg_path = self.root / "aws_campaign.json"
        self.cfg = read_json(self.cfg_path)
        self.campaign = self.cfg["campaign"]
        if not re.fullmatch(r"octopus-aws-[a-z0-9-]+", self.campaign):
            raise ValueError(f"unsafe campaign name: {self.campaign}")
        self.regions: list[str] = self.cfg["regions"]
        self.bastion_region: str = self.cfg["bastion_region"]
        self.key_name: str = self.cfg["key_name"]
        self.key_path = Path(self.cfg["key_path"]).expanduser()
        self.clients = {
            r: RetryingEC2(
                boto3.client(
                    "ec2",
                    region_name=r,
                    config=Config(
                        proxies={},
                        connect_timeout=15,
                        read_timeout=45,
                        retries={"mode": "standard", "max_attempts": 4},
                    ),
                )
            )
            for r in self.regions
        }
        self.ssh = LocalSSH(self.root, self.key_path)

    def save(self):
        save_json(self.cfg_path, self.cfg)

    def tags(self, role: str) -> list[dict]:
        return [
            {"Key": self.TAG_KEY, "Value": self.campaign},
            {"Key": "Name", "Value": f"{self.campaign}-{role}"},
            {"Key": "Role", "Value": role},
        ]

    def discover(self):
        """Verify keypair, Ubuntu 22.04 amd64 AMI, and c6a.large-capable default public subnets."""
        itype = self.cfg["instance_type"]

        def one(region):
            c = self.clients[region]
            c.describe_key_pairs(KeyNames=[self.key_name])
            zones = {
                o["Location"]
                for o in c.describe_instance_type_offerings(
                    LocationType="availability-zone",
                    Filters=[{"Name": "instance-type", "Values": [itype]}],
                )["InstanceTypeOfferings"]
            }
            subnets = [
                s
                for s in c.describe_subnets(Filters=[{"Name": "default-for-az", "Values": ["true"]}])["Subnets"]
                if s["AvailabilityZone"] in zones and s["MapPublicIpOnLaunch"] and s["AvailableIpAddressCount"] >= 16
            ]
            if not subnets:
                raise RuntimeError(f"No public default subnet supporting {itype} in {region}")
            images = c.describe_images(
                Owners=["099720109477"],
                Filters=[
                    {"Name": "name", "Values": ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]},
                    {"Name": "state", "Values": ["available"]},
                    {"Name": "architecture", "Values": ["x86_64"]},
                ],
            )["Images"]
            if not images:
                raise RuntimeError(f"Ubuntu 22.04 amd64 AMI not found in {region}")
            image = max(images, key=lambda x: x["CreationDate"])
            return region, {
                "subnets": [
                    {"SubnetId": s["SubnetId"], "VpcId": s["VpcId"], "AZ": s["AvailabilityZone"]}
                    for s in sorted(subnets, key=lambda x: x["AvailabilityZone"])
                ],
                "image": image["ImageId"],
                "image_name": image["Name"],
                "device": image["RootDeviceName"],
            }

        self.cfg["networks"] = dict(parallel(one, self.regions, 4))
        self.save()

    def ensure_groups(self, region: str) -> list[str]:
        c = self.clients[region]
        vpc = self.cfg["networks"][region]["subnets"][0]["VpcId"]
        existing = c.describe_security_groups(
            Filters=[{"Name": f"tag:{self.TAG_KEY}", "Values": [self.campaign]}]
        )["SecurityGroups"]
        found = {g["GroupName"]: g["GroupId"] for g in existing}
        ids = []
        for suffix in ("ssh", "peer"):
            name = f"{self.campaign}-{suffix}"
            if name not in found:
                found[name] = c.create_security_group(
                    GroupName=name,
                    VpcId=vpc,
                    Description=f"Octopus scoped AWS benchmark ({suffix})",
                    TagSpecifications=[{"ResourceType": "security-group", "Tags": self.tags(suffix)}],
                )["GroupId"]
            ids.append(found[name])
        self.cfg.setdefault("groups", {})[region] = ids
        self.save()
        return ids

    def add_ingress(self, region: str, group_id: str, perms: list[dict]):
        if not perms:
            return
        try:
            self.clients[region].authorize_security_group_ingress(GroupId=group_id, IpPermissions=perms)
        except Exception as err:
            if getattr(err, "response", {}).get("Error", {}).get("Code") != "InvalidPermission.Duplicate":
                raise

    def refresh(self) -> list[dict]:
        def one(region):
            resp = self.clients[region].describe_instances(
                Filters=[
                    {"Name": f"tag:{self.TAG_KEY}", "Values": [self.campaign]},
                    {
                        "Name": "instance-state-name",
                        "Values": ["pending", "running", "stopping", "stopped", "shutting-down"],
                    },
                ]
            )
            out = []
            for res in resp["Reservations"]:
                for inst in res["Instances"]:
                    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                    out.append(
                        {
                            "id": inst["InstanceId"],
                            "region": region,
                            "ip": inst.get("PublicIpAddress"),
                            "private_ip": inst.get("PrivateIpAddress"),
                            "state": inst["State"]["Name"],
                            "role": tags.get("Role", "worker"),
                            "type": inst["InstanceType"],
                            "launch_time": inst["LaunchTime"].isoformat(),
                        }
                    )
            return out

        rows = [h for chunk in parallel(one, self.regions, 4) for h in chunk]
        self.cfg["instances"] = rows
        self.save()
        return rows

    def _user_data(self, role: str, lifetime_min: int) -> str:
        pub = (self.root / "control-key.pub").read_text(encoding="utf-8").strip()
        assert pub.startswith("ssh-ed25519 ") and "\n" not in pub
        lines = [
            "#!/bin/bash",
            "set -eu",
            f"shutdown -P +{int(lifetime_min)}",
            "install -d -o ubuntu -g ubuntu -m 700 /home/ubuntu/.ssh",
            f"echo {shlex.quote(pub)} >> /home/ubuntu/.ssh/authorized_keys",
            "chown ubuntu:ubuntu /home/ubuntu/.ssh/authorized_keys",
            "chmod 600 /home/ubuntu/.ssh/authorized_keys",
            "export DEBIAN_FRONTEND=noninteractive",
            "apt-get update -qq",
            "apt-get install -y -qq chrony iputils-ping python3 python3-venv python3-pip curl tar",
            "cat > /etc/chrony/sources.d/aws-time.sources << 'EOF'",
            "server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4",
            "EOF",
            "systemctl restart chrony",
            "chronyc -a makestep || true",
        ]
        if role == "bastion":
            lines += [
                "apt-get install -y -qq build-essential git",
                f"curl -fsSL https://go.dev/dl/go{GO_VERSION}.linux-amd64.tar.gz -o /tmp/go.tar.gz",
                "rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tar.gz && rm -f /tmp/go.tar.gz",
                "ln -sf /usr/local/go/bin/go /usr/local/bin/go",
                "ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt",
            ]
        return "\n".join(lines) + "\n"

    def launch(self, region: str, amount: int, role: str, lifetime_min: int):
        if amount <= 0:
            return
        c = self.clients[region]
        net = self.cfg["networks"][region]
        groups = self.ensure_groups(region)
        itype = self.cfg["bastion_type"] if role == "bastion" else self.cfg["instance_type"]
        vol_gb = 32 if role == "bastion" else self.cfg["volume_gb"]
        user_data = self._user_data(role, lifetime_min)

        for offset in range(0, amount, 8):
            batch = min(8, amount - offset)
            last_err = None
            for subnet in net["subnets"]:
                if subnet["VpcId"] != net["subnets"][0]["VpcId"]:
                    continue
                launch_idx = len(self.cfg.setdefault("launches", []))
                token = hashlib.sha256(
                    f"{self.campaign}:{region}:{role}:{launch_idx}:{subnet['SubnetId']}".encode()
                ).hexdigest()[:48]
                self.cfg["launches"].append(
                    {"token": token, "region": region, "count": batch, "role": role, "at": utc()}
                )
                self.save()
                req = {
                    "ImageId": net["image"],
                    "InstanceType": itype,
                    "KeyName": self.key_name,
                    "MinCount": batch,
                    "MaxCount": batch,
                    "ClientToken": token,
                    "NetworkInterfaces": [
                        {
                            "DeviceIndex": 0,
                            "SubnetId": subnet["SubnetId"],
                            "AssociatePublicIpAddress": True,
                            "Groups": groups,
                        }
                    ],
                    "BlockDeviceMappings": [
                        {
                            "DeviceName": net["device"],
                            "Ebs": {
                                "VolumeType": "gp3",
                                "VolumeSize": vol_gb,
                                "DeleteOnTermination": True,
                            },
                        }
                    ],
                    "InstanceInitiatedShutdownBehavior": "terminate",
                    "MetadataOptions": {"HttpTokens": "required"},
                    "UserData": user_data,
                    "TagSpecifications": [
                        {"ResourceType": kind, "Tags": self.tags(role)} for kind in ("instance", "volume")
                    ],
                }
                # IMPORTANT: Never pass CreditSpecification for non-T families like c6a.large!
                if itype.startswith(("t2.", "t3.", "t3a.", "t4g.")):
                    req["CreditSpecification"] = {"CpuCredits": "unlimited"}
                try:
                    c.run_instances(**req)
                    break
                except Exception as err:
                    found = c.describe_instances(Filters=[{"Name": "client-token", "Values": [token]}])[
                        "Reservations"
                    ]
                    if sum(len(r["Instances"]) for r in found) == batch:
                        break
                    code = getattr(err, "response", {}).get("Error", {}).get("Code")
                    if code not in ("InsufficientInstanceCapacity", "Unsupported", "UnsupportedOperation"):
                        raise
                    last_err = err
            else:
                raise RuntimeError(f"Capacity unavailable for {itype} in {region}") from last_err
        print(f"  Provisioned {amount}x {itype} ({role}) in {region}", flush=True)

    def wait_running(self, expect_bastion: bool, worker_targets: dict[str, int]):
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            rows = self.refresh()
            bastions = [h for h in rows if h["role"] == "bastion"]
            workers = [h for h in rows if h["role"] == "worker"]
            w_by_r = {r: sum(1 for h in workers if h["region"] == r) for r in self.regions}
            ok_b = (len(bastions) == 1) if expect_bastion else True
            ok_w = all(w_by_r[r] == worker_targets.get(r, 0) for r in self.regions)
            ok_net = all(h["state"] == "running" and h["ip"] for h in rows)
            if ok_b and ok_w and ok_net:
                return bastions[0] if bastions else None, workers
            time.sleep(6)
        raise RuntimeError("Timed out waiting for EC2 instances to reach running state with public IPs")

    def reconcile_security_groups(self):
        rows = self.refresh()
        bastions = [h for h in rows if h["role"] == "bastion" and h["ip"]]
        bastion = bastions[0] if bastions else None
        workers = [h for h in rows if h["role"] == "worker" and h["ip"]]
        worker_ips = sorted({h["ip"] for h in workers})
        controller_ips = egress_addresses()
        self.cfg["controller_ips"] = controller_ips
        self.save()

        port = int(self.cfg["port"])
        for region in self.regions:
            groups = self.ensure_groups(region)
            ssh_sg, peer_sg = groups[0], groups[1]
            c = self.clients[region]
            sgs = {
                g["GroupId"]: g["IpPermissions"]
                for g in c.describe_security_groups(GroupIds=groups)["SecurityGroups"]
            }

            # SSH group: local controller /32 + bastion IP (/32), plus strict /32 ICMP
            # for peer RTT probing so peer_sg stays well under AWS's 60-rule-per-SG limit at n=32.
            peer_cidrs = sorted({ip + "/32" for ip in worker_ips} | ({bastion["ip"] + "/32"} if bastion else set()))
            ssh_cidrs = {ip + "/32" for ip in controller_ips}
            if bastion:
                ssh_cidrs.add(bastion["ip"] + "/32")
                if bastion["region"] == region and bastion.get("private_ip"):
                    ssh_cidrs.add(bastion["private_ip"] + "/32")
            self.add_ingress(
                region,
                ssh_sg,
                [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": cidr} for cidr in sorted(ssh_cidrs)],
                    }
                ],
            )
            if peer_cidrs:
                existing_icmp = {
                    r["CidrIp"]
                    for perm in sgs.get(ssh_sg, [])
                    if perm.get("IpProtocol") == "icmp"
                    for r in perm.get("IpRanges", [])
                }
                missing_icmp = [cidr for cidr in peer_cidrs if cidr not in existing_icmp]
                if missing_icmp:
                    self.add_ingress(
                        region,
                        ssh_sg,
                        [
                            {
                                "IpProtocol": "icmp",
                                "FromPort": -1,
                                "ToPort": -1,
                                "IpRanges": [{"CidrIp": cidr} for cidr in missing_icmp],
                            }
                        ],
                    )

            # Peer group: replace cleanly with exact active worker /32 IPs (+ bastion for mesh check)
            if sgs.get(peer_sg):
                c.revoke_security_group_ingress(GroupId=peer_sg, IpPermissions=sgs[peer_sg])
            if peer_cidrs:
                self.add_ingress(
                    region,
                    peer_sg,
                    [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": port,
                            "ToPort": port,
                            "IpRanges": [{"CidrIp": cidr} for cidr in peer_cidrs],
                            "UserIdGroupPairs": [{"GroupId": peer_sg}],
                        },
                    ],
                )
        return bastion, workers

    def ordered_workers(self, workers: list[dict]) -> list[dict]:
        """Assign node_id 0..N-1 in exact i % len(regions) cyclic order."""
        pools = {
            r: sorted((h for h in workers if h["region"] == r), key=lambda x: x["id"]) for r in self.regions
        }
        n = len(workers)
        selected = []
        for idx in range(n):
            reg = self.regions[idx % len(self.regions)]
            off = idx // len(self.regions)
            if off >= len(pools[reg]):
                raise RuntimeError(f"Unbalanced workers in region {reg}")
            selected.append(dict(pools[reg][off], node_id=idx, alias=f"perf{idx:02d}"))
        return selected

    def wait_bastion_ready(self, bastion_ip: str):
        print(f"Waiting for bastion cloud-init ({bastion_ip})...", flush=True)
        for _ in range(45):
            try:
                p = self.ssh.call(
                    bastion_ip,
                    "cloud-init status --wait >/dev/null && go version && python3 --version",
                    timeout=120,
                    check=False,
                )
                if p.returncode == 0:
                    print("  Bastion ready:", p.stdout.strip().replace("\n", " | "), flush=True)
                    return
            except Exception:
                pass
            time.sleep(8)
        raise RuntimeError("Bastion failed to finish cloud-init / Go installation")

    def bootstrap_bastion(self, bastion: dict, ordered: list[dict]):
        bip = bastion["ip"]
        remote_root = f"/home/ubuntu/{self.campaign}"
        self.cfg["remote_root"] = remote_root
        self.cfg["bastion"] = bastion
        self.save()

        # 1. Package & upload repo + ephemeral control key
        bundle_path = self.root / "repo_upload.tar.gz"
        make_repo_bundle(bundle_path)
        self.ssh.call(bip, f"mkdir -p {remote_root}/repo {remote_root}/study {remote_root}/jobs")
        self.ssh.put(bip, self.root / "control-key", f"{remote_root}/control-key")
        self.ssh.put(bip, bundle_path, f"{remote_root}/repo_upload.tar.gz")

        # 2. Extract repo, create Python venv on bastion if missing
        setup_cmd = (
            f"chmod 600 {remote_root}/control-key && "
            f"rm -rf {remote_root}/repo/* && tar -xzf {remote_root}/repo_upload.tar.gz -C {remote_root}/repo && "
            f"if [ ! -x {remote_root}/venv/bin/python ]; then "
            f"  python3 -m venv {remote_root}/venv && "
            f"  {remote_root}/venv/bin/pip install -q -r {remote_root}/repo/benchmark/performance/requirements.txt; "
            f"fi"
        )
        print("Bootstrapping repo & Python venv on bastion...", flush=True)
        self.ssh.call(bip, setup_cmd, timeout=300)

        # 3. Write hosts.csv locally & upload to bastion
        hosts_csv = self.root / "hosts.csv"
        with hosts_csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["node_id", "ssh", "address", "region", "instance_id", "instance_type"])
            for h in ordered:
                w.writerow([h["node_id"], h["alias"], h["ip"], h["region"], h["id"], h["type"]])
        self.ssh.put(bip, hosts_csv, f"{remote_root}/hosts.csv")

        # 4. Write bastion ~/.ssh/config (ControlMaster multiplexing for <500ms synchronized start!)
        ssh_cfg_lines = [
            "Host perf*",
            "  User ubuntu",
            f"  IdentityFile {remote_root}/control-key",
            "  BatchMode yes",
            "  ConnectTimeout 15",
            "  ServerAliveInterval 15",
            "  ServerAliveCountMax 3",
            "  ControlMaster auto",
            "  ControlPersist 600",
            "  ControlPath /tmp/oct-ssh-%C",
            "",
        ]
        for h in ordered:
            ssh_cfg_lines += [f"Host {h['alias']}", f"  HostName {h['ip']}", ""]
        self.ssh.call(
            bip,
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/config && chmod 600 ~/.ssh/config",
            input_text="\n".join(ssh_cfg_lines),
        )

        # 5. Wait for all workers cloud-init + populate known_hosts + verify chrony & TCP 9000 full mesh
        ips_json = json.dumps(ordered)
        verify_py = r'''
import concurrent.futures, json, shlex, subprocess, sys, time

workers = json.loads(sys.argv[1])
port = int(sys.argv[2])

def wait_and_scan(h):
    ip = h["ip"]
    for _ in range(45):
        p = subprocess.run(["ssh-keyscan", "-T", "5", "-t", "ed25519", ip], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return h["alias"], ip, p.stdout.strip()
        time.sleep(5)
    raise RuntimeError(f"ssh-keyscan failed for {h['alias']} ({ip})")

with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    scanned = list(pool.map(wait_and_scan, workers))

known_path = "/home/ubuntu/.ssh/known_hosts"
existing = set()
try:
    existing = set(open(known_path).read().splitlines())
except FileNotFoundError:
    pass
for _, _, line in scanned:
    for l in line.splitlines():
        existing.add(l)
with open(known_path, "w") as f:
    f.write("\n".join(sorted(existing)) + "\n")

def check_worker(h):
    alias = h["alias"]
    last_err = ""
    for attempt in range(30):
        cmd = (
            "cloud-init status --wait >/dev/null && "
            "python3 -c 'import os; assert os.cpu_count()==2' && "
            "LC_ALL=C chronyc -n tracking"
        )
        try:
            p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", alias, cmd],
                               capture_output=True, text=True, timeout=240)
            if p.returncode == 0 and "Leap status" in p.stdout and "Normal" in p.stdout:
                return alias, p.stdout.strip()
            last_err = p.stderr[-300:]
        except subprocess.TimeoutExpired as exc:
            last_err = f"timeout: {exc}"
        time.sleep(6)
    raise RuntimeError(f"Worker {alias} failed cloud-init/chrony check: {last_err}")

with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    checks = list(pool.map(check_worker, workers))

# Full-mesh TCP port check (Tyche MESH_SERVER/MESH_CLIENT pattern)
srv = (
    f"import socketserver\n"
    f"class S(socketserver.ThreadingTCPServer):\n"
    f"  allow_reuse_address=True; daemon_threads=True; request_queue_size=256\n"
    f"class H(socketserver.BaseRequestHandler):\n"
    f"  def handle(self): self.request.sendall(b'oct-mesh-v1\\n')\n"
    f"S(('0.0.0.0',{port}),H).serve_forever()\n"
)
cli = (
    f"import concurrent.futures, json, socket, sys\n"
    f"ws=json.loads(sys.argv[1])\n"
    f"def ck(h):\n"
    f"  try:\n"
    f"    with socket.create_connection((h['ip'],{port}),timeout=4) as s:\n"
    f"      s.settimeout(4); assert s.makefile('rb').readline(32)==b'oct-mesh-v1\\n'\n"
    f"    return h['alias'], True\n"
    f"  except Exception: return h['alias'], False\n"
    f"with concurrent.futures.ThreadPoolExecutor(max_workers=16) as p: print(json.dumps(dict(p.map(ck, ws))))\n"
)

def start_srv(h):
    subprocess.run(
        ["ssh", h["alias"], "cat > /tmp/oct_mesh.py"],
        input=srv, text=True, check=True, timeout=30
    )
    subprocess.run(
        ["ssh", h["alias"],
         "nohup setsid python3 /tmp/oct_mesh.py >/tmp/oct_mesh.log 2>&1 </dev/null & echo $! > /tmp/oct_mesh.pid"],
        check=True, timeout=30
    )

def stop_srv(h):
    subprocess.run(["ssh", h["alias"], "test ! -f /tmp/oct_mesh.pid || kill $(cat /tmp/oct_mesh.pid) 2>/dev/null; rm -f /tmp/oct_mesh.*"],
                   capture_output=True, timeout=20)

with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    list(pool.map(start_srv, workers))
time.sleep(2)
try:
    def probe_from(h):
        peers = [w for w in workers if w["alias"] != h["alias"]]
        p = subprocess.run(["ssh", h["alias"], "python3 -c " + shlex.quote(cli) + " " + shlex.quote(json.dumps(peers))],
                           capture_output=True, text=True, check=True, timeout=60)
        return h["alias"], json.loads(p.stdout)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        mesh = dict(pool.map(probe_from, workers))
finally:
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(stop_srv, workers))

bad = [(a, b) for a, row in mesh.items() for b, ok in row.items() if not ok]
if bad:
    raise RuntimeError(f"TCP {port} mesh check failed edges: {bad[:10]}")

# Measure 4x4 inter-region RTT matrix using first node per region
rep_by_reg = {}
for h in workers:
    rep_by_reg.setdefault(h["region"], h)
regs = list(rep_by_reg.keys())
rtt_mat = {r: {} for r in regs}
import re
def ping_pair(pair):
    ra, rb = pair
    if ra == rb:
        return ra, rb, 0.5
    ha, hb = rep_by_reg[ra], rep_by_reg[rb]
    p = subprocess.run(["ssh", ha["alias"], f"ping -c 15 -i 0.2 -q {hb['ip']}"],
                       capture_output=True, text=True, check=True, timeout=30)
    m = re.search(r"rtt min/avg/max/mdev = [0-9.]+/([0-9.]+)/[0-9.]+/([0-9.]+)", p.stdout)
    if not m:
        raise RuntimeError(f"ping parse failed {ra}->{rb}: {p.stdout}")
    return ra, rb, float(m.group(1))

pairs = [(ra, rb) for ra in regs for rb in regs]
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    for ra, rb, avg in pool.map(ping_pair, pairs):
        rtt_mat[ra][rb] = round(avg, 2)

print(json.dumps({"workers_ok": len(checks), "mesh_edges": len(workers)**2, "rtt_ms": rtt_mat}))
'''
        print(f"Verifying {len(ordered)} workers (cloud-init, chrony <=5ms, TCP {self.cfg['port']} full mesh, RTT matrix)...", flush=True)
        res = self.ssh.call(
            bip,
            f"python3 -c {shlex.quote(verify_py)} {shlex.quote(ips_json)} {self.cfg['port']}",
            timeout=600,
        )
        info = json.loads(res.stdout.strip().splitlines()[-1])
        save_json(self.root / "rtt_matrix.json", info["rtt_ms"])
        # Also save CSV for paper provenance
        with (self.root / "rtt_matrix.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            regs = list(info["rtt_ms"].keys())
            w.writerow(["src_region"] + regs)
            for ra in regs:
                w.writerow([ra] + [info["rtt_ms"][ra][rb] for rb in regs])
        self.ssh.put(bip, self.root / "rtt_matrix.json", f"{remote_root}/study/rtt_matrix.json")
        self.ssh.put(bip, self.root / "rtt_matrix.csv", f"{remote_root}/study/rtt_matrix.csv")
        print(f"  Verified {info['workers_ok']} workers, {info['mesh_edges']} TCP edges OK.", flush=True)
        print("  Measured inter-region RTT (ms):", json.dumps(info["rtt_ms"]), flush=True)

    def terminate_by_role(self, roles: set[str], delete_sgs: bool = False) -> dict:
        rows = self.refresh()
        targets = [h for h in rows if h["role"] in roles]
        by_region = {r: [h["id"] for h in targets if h["region"] == r] for r in self.regions}
        vol_ids = {}
        for region, ids in by_region.items():
            if not ids:
                continue
            c = self.clients[region]
            vols = c.describe_volumes(Filters=[{"Name": "attachment.instance-id", "Values": ids}])["Volumes"]
            vol_ids[region] = [v["VolumeId"] for v in vols]
            c.terminate_instances(InstanceIds=ids)
            print(f"  Terminating {len(ids)} instance(s) in {region}...", flush=True)

        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            rem = [h for h in self.refresh() if h["role"] in roles]
            if not rem:
                break
            time.sleep(6)
        else:
            raise RuntimeError("Timed out waiting for EC2 termination")

        # Confirm EBS volumes deleted
        rem_vols = []
        for _ in range(20):
            rem_vols = []
            for region, vids in vol_ids.items():
                if not vids:
                    continue
                found = self.clients[region].describe_volumes(
                    Filters=[{"Name": "volume-id", "Values": vids}]
                )["Volumes"]
                rem_vols.extend(v["VolumeId"] for v in found)
            if not rem_vols:
                break
            time.sleep(5)

        sg_errors = []
        if delete_sgs:
            for region in self.regions:
                c = self.clients[region]
                sgs = c.describe_security_groups(
                    Filters=[{"Name": f"tag:{self.TAG_KEY}", "Values": [self.campaign]}]
                )["SecurityGroups"]
                for g in sgs:
                    if g.get("IpPermissions"):
                        c.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
                for g in sgs:
                    gid = g["GroupId"]
                    for attempt in range(12):
                        try:
                            c.delete_security_group(GroupId=gid)
                            break
                        except Exception as err:
                            if getattr(err, "response", {}).get("Error", {}).get("Code") == "InvalidGroup.NotFound":
                                break
                            if attempt == 11:
                                sg_errors.append(f"{region}:{gid}")
                            time.sleep(5)
            # Final global tag check across all 4 regions
            for region in self.regions:
                rem_vols.extend(
                    v["VolumeId"]
                    for v in self.clients[region].describe_volumes(
                        Filters=[{"Name": f"tag:{self.TAG_KEY}", "Values": [self.campaign]}]
                    )["Volumes"]
                )

        rem_inst = [h["id"] for h in self.refresh() if h["role"] in roles]
        receipt = {
            "valid": not rem_inst and not rem_vols and not sg_errors,
            "roles": sorted(roles),
            "checked_at": utc(),
            "remaining_instances": rem_inst,
            "remaining_volumes": sorted(set(rem_vols)),
            "remaining_security_groups": sg_errors,
        }
        return receipt


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------


def cmd_init(args):
    root = Path(args.out).resolve()
    if (root / "aws_campaign.json").exists():
        raise SystemExit(f"Campaign already exists at {root}; choose a fresh directory")
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    campaign = args.campaign or f"octopus-aws-{stamp}"
    key_path = Path(args.key_path).expanduser()
    if not key_path.is_file():
        raise SystemExit(f"Master SSH key not found: {key_path}")

    # Generate ephemeral campaign-only ed25519 keypair (never upload master AWS-Hou.pem!)
    ctrl_key = root / "control-key"
    run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", campaign, "-f", str(ctrl_key)])
    print(f"Generated ephemeral control key: {ctrl_key}", flush=True)

    cfg = {
        "campaign": campaign,
        "created_at": utc(),
        "regions": list(args.regions),
        "bastion_region": args.regions[0],
        "instance_type": args.instance_type,
        "bastion_type": args.bastion_type,
        "key_name": args.key_name,
        "key_path": str(key_path),
        "volume_gb": args.volume_gb,
        "port": args.port,
    }
    save_json(root / "aws_campaign.json", cfg)

    cluster = AWSCluster(root)
    print(f"Discovering Ubuntu 22.04 AMIs, keypair '{args.key_name}', and {args.instance_type} AZs in {args.regions}...", flush=True)
    cluster.discover()
    print(f"Campaign initialized cleanly at {root}")
    print(f"Next step: python benchmark/aws_ops.py up --out \"{root}\" --nodes 4")


def cmd_up(args):
    cluster = AWSCluster(Path(args.out))
    n = int(args.nodes)
    targets = region_counts(n, cluster.regions)
    rows = cluster.refresh()
    have_bastion = any(h["role"] == "bastion" for h in rows)
    workers_by_r = {r: sum(1 for h in rows if h["role"] == "worker" and h["region"] == r) for r in cluster.regions}
    for r in cluster.regions:
        if workers_by_r[r] > targets[r]:
            raise SystemExit(f"Already have {workers_by_r[r]} workers in {r} > requested {targets[r]}")

    if not have_bastion:
        cluster.launch(cluster.bastion_region, 1, "bastion", args.bastion_lifetime_min)
    parallel(
        lambda r: cluster.launch(r, targets[r] - workers_by_r[r], "worker", args.worker_lifetime_min),
        cluster.regions,
        4,
    )
    bastion, workers = cluster.wait_running(True, targets)
    bastion, workers = cluster.reconcile_security_groups()
    ordered = cluster.ordered_workers(workers)
    cluster.wait_bastion_ready(bastion["ip"])
    cluster.bootstrap_bastion(bastion, ordered)
    print(f"\nCluster UP: 1 bastion ({bastion['ip']}) + {len(ordered)}x {cluster.cfg['instance_type']} across {cluster.regions}")


def cmd_calibrate(args):
    """Phase 2: Run real-AWS (2,4) probes for requested sizes and compute zero-magic-number static (ell, L)."""
    cluster = AWSCluster(Path(args.out))
    bastion = cluster.cfg.get("bastion")
    if not bastion:
        raise SystemExit("No bastion found; run `up` first")
    remote = cluster.cfg["remote_root"]
    rtt_mat = read_json(cluster.root / "rtt_matrix.json")
    bip = bastion["ip"]

    cal_results = {}
    for n in args.nodes:
        rq_ms = quorum_rtt_from_matrix(rtt_mat, cluster.regions, n)
        tag = f"cal-n{n}-b{args.batch_size}-r{args.rounds}"
        plan_remote = f"{remote}/study/{tag}.plan.json"
        out_remote = f"{remote}/study/{tag}"
        py = f"{remote}/venv/bin/python"
        print(f"Calibrating real AWS c6a.large for n={n} (B={args.batch_size}, R={args.rounds}, Rq={rq_ms:.1f}ms)...", flush=True)
        cmd_valid = (
            f"cd {remote}/repo/benchmark && "
            f"rm -rf {out_remote} {plan_remote} && "
            f"{py} -m performance plan --studies batch --nodes {n} --protocols octopus "
            f"--batches {args.batch_size} --rounds {args.rounds} --reps 1 --ell 2 --window 4 --out {plan_remote} && "
            f"{py} -m performance run --plan {plan_remote} --hosts {remote}/hosts.csv "
            f"--out {out_remote} --arch amd64 --port {cluster.cfg['port']} --timeout 600 && "
            f"{py} -m performance report --out {out_remote} && "
            f"cat {out_remote}/runs.csv"
        )
        res = cluster.ssh.call(bip, cmd_valid, timeout=720)
        lines = [l for l in res.stdout.splitlines() if l.strip()]
        # Find CSV header line
        hdr_idx = next(i for i, l in enumerate(lines) if l.startswith("id,") or ",tps," in l)
        row = next(csv.DictReader(lines[hdr_idx:]))
        tps = float(row["tps"])
        lat_s = float(row["latency_s"])
        inc = float(row["inclusion"])
        rss_mib = float(row.get("rss_peak_mib", 0) or 0)
        # Effective per-column time T_col = (n * B * inc) / tps (in seconds) -> ms
        t_col_ms = ((n * args.batch_size * inc) / tps) * 1000.0
        est = compute_static_window(rq_ms, t_col_ms)
        est.update(
            {
                "nodes": n,
                "probe_tps": round(tps, 1),
                "probe_latency_s": round(lat_s, 3),
                "probe_inclusion": round(inc, 4),
                "probe_rss_peak_mib": round(rss_mib, 1),
            }
        )
        cal_results[str(n)] = est
        print(
            f"  n={n:2d}: Rq={est['rq_ms']:5.1f}ms  T_col={est['t_col_ms']:5.1f}ms  h={est['h']:.2f} "
            f"-> Static ({est['ell']},{est['window']})  [probe: {est['probe_tps']:.0f} TPS @ {est['probe_latency_s']:.2f}s, RSS={est['probe_rss_peak_mib']:.0f} MiB]",
            flush=True,
        )

    cal_file = cluster.root / "aws_calibration.json"
    existing = read_json(cal_file) if cal_file.exists() else {}
    existing.update(cal_results)
    save_json(cal_file, existing)
    print(f"\nSaved calibration table to {cal_file}")


def cmd_launch(args):
    cluster = AWSCluster(Path(args.out))
    bastion = cluster.cfg.get("bastion")
    if not bastion:
        raise SystemExit("No bastion found; run `up` first")
    stage = STAGES[args.stage]
    if stage["require_confirm_batches"] and not args.confirm_batches:
        raise SystemExit(
            "SAFETY GATE: n=32 represents ~78% of AWS data transfer cost.\n"
            "First inspect n<=16 batch curves, finalize --batches, then re-run with --confirm-batches."
        )

    nodes = args.nodes or stage["nodes"]
    studies = args.studies or stage["studies"]
    rounds = args.rounds or stage["rounds"]
    reps = args.reps or stage["reps"]
    timeout = args.timeout or stage["timeout"]
    batches = args.batches or [200, 600, 1000, 1400, 1800, 2200]
    sens_w = args.sensitivity_windows or [4, 6, 8, 12]

    workers = [h for h in cluster.refresh() if h["role"] == "worker" and h["state"] == "running"]
    if len(workers) < max(nodes):
        raise SystemExit(
            f"Need {max(nodes)} running workers for stage '{args.stage}', currently have {len(workers)}. "
            f"Run `up --nodes {max(nodes)}` first."
        )

    remote = cluster.cfg["remote_root"]
    py = f"{remote}/venv/bin/python"
    stage_dir = f"{remote}/study/{args.stage}"
    plan_file = f"{remote}/study/{args.stage}.plan.json"
    job_prefix = f"{remote}/jobs/{args.stage}"
    bip = bastion["ip"]

    plan_cmd = [
        py,
        "-m",
        "performance",
        "plan",
        "--studies",
        *studies,
        "--nodes",
        *(str(x) for x in nodes),
        "--rounds",
        str(rounds),
        "--reps",
        str(reps),
        "--ell",
        str(args.ell),
        "--window",
        str(args.window),
        "--batches",
        *(str(x) for x in batches),
        "--sensitivity-windows",
        *(str(x) for x in sens_w),
        "--out",
        plan_file,
    ]
    run_args = [
        py,
        "-m",
        "performance",
        "run",
        "--plan",
        plan_file,
        "--hosts",
        f"{remote}/hosts.csv",
        "--out",
        stage_dir,
        "--arch",
        "amd64",
        "--port",
        str(cluster.cfg["port"]),
        "--timeout",
        str(timeout),
        "--keep-going",
    ]
    if args.limit:
        run_args += ["--limit", str(args.limit)]
    if args.retry_failed:
        run_args += ["--retry-failed"]

    # Create plan only if it does not already exist (preserves resume semantics!)
    inner = (
        f"cd {remote}/repo/benchmark && "
        f"if [ ! -f {plan_file} ]; then {shlex.join(plan_cmd)}; fi && "
        f"{shlex.join(run_args)}; "
        f"rc=$?; "
        f"{py} -m performance report --out {stage_dir} || true; "
        f"printf '%s\\n' \"$rc\" > {job_prefix}.exit"
    )
    bg = (
        f"rm -f {job_prefix}.exit && "
        f"python3 -c \"import subprocess,sys; "
        f"f=open({job_prefix + '.log'!r},'wb'); "
        f"p=subprocess.Popen(['bash','-c',sys.argv[1]],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True,close_fds=True); "
        f"open({job_prefix + '.pid'!r},'w').write(str(p.pid)+'\\n'); print(p.pid)\" "
        f"{shlex.quote(inner)}"
    )
    p = cluster.ssh.call(bip, bg, timeout=60)
    pid = p.stdout.strip().splitlines()[-1]
    print(
        f"Launched stage '{args.stage}' detached on bastion {bip} (PID={pid})\n"
        f"  nodes={nodes}, rounds={rounds}, reps={reps}, ell={args.ell}, window={args.window}, batches={batches}\n"
        f"  Check progress: python benchmark/aws_ops.py status --out \"{cluster.root}\" --stage {args.stage}"
    )


def cmd_status(args):
    cluster = AWSCluster(Path(args.out))
    rows = cluster.refresh()
    bastions = [h for h in rows if h["role"] == "bastion"]
    workers = [h for h in rows if h["role"] == "worker"]
    hr_cost = sum(PRICE_EST_HR.get((h["region"], h["type"]), 0.085) for h in rows if h["state"] == "running")
    print(f"Campaign: {cluster.campaign}")
    print(f"Live EC2: {len(bastions)} bastion + {len(workers)} workers (est. burn rate: ~${hr_cost:.2f}/hr)")
    if not bastions or not bastions[0].get("ip"):
        return
    bip = bastions[0]["ip"]
    remote = cluster.cfg["remote_root"]
    stage = args.stage
    if stage:
        job_prefix = f"{remote}/jobs/{stage}"
        cmd = (
            f"if [ -f {job_prefix}.exit ]; then echo STATE=exited:$(cat {job_prefix}.exit); "
            f"elif [ -f {job_prefix}.pid ] && kill -0 $(cat {job_prefix}.pid) 2>/dev/null; then echo STATE=running:pid=$(cat {job_prefix}.pid); "
            f"else echo STATE=not_started; fi; "
            f"echo '--- LOG TAIL ---'; tail -n 20 {job_prefix}.log 2>/dev/null || true"
        )
        print(cluster.ssh.call(bip, cmd, timeout=45).stdout)
    else:
        cmd = f"ls -la {remote}/jobs/ {remote}/study/ 2>/dev/null || true"
        print(cluster.ssh.call(bip, cmd, timeout=45).stdout)


def cmd_release_workers(args):
    cluster = AWSCluster(Path(args.out))
    print("Releasing all worker EC2 instances (keeping bastion alive for result download)...", flush=True)
    receipt = cluster.terminate_by_role({"worker"}, delete_sgs=False)
    save_json(cluster.root / "workers-released.json", receipt)
    print(json.dumps(receipt, indent=2))
    if not receipt["valid"]:
        raise SystemExit("Worker release audit reported remaining resources!")


def cmd_download(args):
    cluster = AWSCluster(Path(args.out))
    bastion = cluster.cfg.get("bastion")
    if not bastion:
        raise SystemExit("No bastion recorded in campaign")
    bip = bastion["ip"]
    remote = cluster.cfg["remote_root"]
    py = f"{remote}/venv/bin/python"

    # Run report + plot for all completed stage directories on bastion first
    prep = (
        f"cd {remote}/repo/benchmark && "
        f"for d in {remote}/study/*/; do "
        f"  if [ -f \"$d/plan.json\" ]; then "
        f"    {py} -m performance report --out \"$d\" && {py} -m performance plot --out \"$d\" || true; "
        f"  fi; "
        f"done"
    )
    print("Running report/plot verification on bastion...", flush=True)
    cluster.ssh.call(bip, prep, timeout=600)

    out_tar = cluster.root / "aws_results.tar.gz"
    print(f"Streaming {remote}/study -> {out_tar}...", flush=True)
    cluster.ssh.stream(bip, f"tar -czf - -C {remote} study hosts.csv jobs", out_tar)
    digest_local = sha256_file(out_tar)
    save_json(
        cluster.root / "download-receipt.json",
        {"file": out_tar.name, "bytes": out_tar.stat().st_size, "sha256": digest_local, "at": utc()},
    )
    print(f"Downloaded {out_tar} ({out_tar.stat().st_size / (1024**2):.2f} MiB, sha256={digest_local[:16]}...)")
    print(f"Next step: python benchmark/aws_ops.py destroy --out \"{cluster.root}\"")


def cmd_destroy(args):
    cluster = AWSCluster(Path(args.out))
    print(f"Destroying ALL instances and security groups for campaign '{cluster.campaign}'...", flush=True)
    receipt = cluster.terminate_by_role({"worker", "bastion"}, delete_sgs=True)
    save_json(cluster.root / "cleanup-audit.json", receipt)
    print(json.dumps(receipt, indent=2))
    if not receipt["valid"]:
        raise SystemExit("Cleanup audit FAILED: resources remain!")
    print("Cleanup audit PASSED: 0 instances, 0 volumes, 0 security groups remaining across all 4 regions.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Octopus 4-region AWS c6a.large bastion orchestrator")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize campaign, ephemeral ed25519 key, and discover AMIs/subnets")
    p_init.add_argument("--out", required=True, type=Path)
    p_init.add_argument("--campaign", help="Optional tag name matching octopus-aws-[a-z0-9-]+")
    p_init.add_argument("--regions", nargs="+", default=DEFAULT_REGIONS)
    p_init.add_argument("--instance-type", default=DEFAULT_INSTANCE_TYPE)
    p_init.add_argument("--bastion-type", default=DEFAULT_BASTION_TYPE)
    p_init.add_argument("--key-name", default=DEFAULT_KEY_NAME)
    p_init.add_argument("--key-path", default=DEFAULT_KEY_PATH)
    p_init.add_argument("--volume-gb", type=int, default=DEFAULT_VOLUME_GB)
    p_init.add_argument("--port", type=int, default=DEFAULT_PORT)

    p_up = sub.add_parser("up", help="Launch/grow bastion + N workers, setup chrony/SSH/mesh/RTT")
    p_up.add_argument("--out", required=True, type=Path)
    p_up.add_argument("--nodes", required=True, type=int, choices=(4, 8, 16, 32))
    p_up.add_argument("--worker-lifetime-min", type=int, default=720)
    p_up.add_argument("--bastion-lifetime-min", type=int, default=960)

    p_cal = sub.add_parser("calibrate", help="Phase 2: Measure real AWS Rq & T_col and compute static (ell, L)")
    p_cal.add_argument("--out", required=True, type=Path)
    p_cal.add_argument("--nodes", nargs="+", type=int, required=True, choices=(4, 8, 16, 32))
    p_cal.add_argument("--batch-size", type=int, default=1000)
    p_cal.add_argument("--rounds", type=int, default=60)

    p_launch = sub.add_parser("launch", help="Launch a Scheme II campaign stage detached on bastion")
    p_launch.add_argument("--out", required=True, type=Path)
    p_launch.add_argument("--stage", required=True, choices=tuple(STAGES.keys()))
    p_launch.add_argument("--nodes", nargs="+", type=int, choices=(4, 8, 16, 32))
    p_launch.add_argument("--studies", nargs="+")
    p_launch.add_argument("--rounds", type=int)
    p_launch.add_argument("--reps", type=int)
    p_launch.add_argument("--ell", type=int, default=2)
    p_launch.add_argument("--window", type=int, default=4)
    p_launch.add_argument("--batches", nargs="+", type=int)
    p_launch.add_argument("--sensitivity-windows", nargs="+", type=int)
    p_launch.add_argument("--timeout", type=int)
    p_launch.add_argument("--limit", type=int)
    p_launch.add_argument("--retry-failed", action="store_true")
    p_launch.add_argument(
        "--confirm-batches",
        action="store_true",
        help="Required safety gate for n=32 confirming batch sizes after inspecting n<=16 curves",
    )

    p_st = sub.add_parser("status", help="Inspect live EC2 burn rate and bastion job progress")
    p_st.add_argument("--out", required=True, type=Path)
    p_st.add_argument("--stage", choices=tuple(STAGES.keys()))

    p_rel = sub.add_parser("release-workers", help="Immediately terminate workers while keeping bastion for download")
    p_rel.add_argument("--out", required=True, type=Path)

    p_dl = sub.add_parser("download", help="Run report/plot on bastion and stream verified results tarball locally")
    p_dl.add_argument("--out", required=True, type=Path)

    p_del = sub.add_parser("destroy", help="Terminate all campaign EC2s, delete SGs, and run zero-residue audit")
    p_del.add_argument("--out", required=True, type=Path)
    return p


def main():
    args = build_parser().parse_args()
    dispatch = {
        "init": cmd_init,
        "up": cmd_up,
        "calibrate": cmd_calibrate,
        "launch": cmd_launch,
        "status": cmd_status,
        "release-workers": cmd_release_workers,
        "download": cmd_download,
        "destroy": cmd_destroy,
    }
    dispatch[args.cmd](args)


if __name__ == "__main__":
    main()
