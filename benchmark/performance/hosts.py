"""Collect a fixed committee on pre-provisioned dedicated Linux hosts via OpenSSH."""

import csv
import ipaddress
import re
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from .plan import ROOT, digest, write_json
from .report import require

WORKER = ROOT / "benchmark/performance/worker.py"
SSH = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15"]


def load_hosts(path, n):
    with path.open() as f:
        hosts = list(csv.DictReader(f))[:n]
    require(len(hosts) == n, "inventory too small")
    cycle = len({h["region"] for h in hosts})
    require(cycle in (min(n, 4), min(n, 8)), "regions must form a 4- or 8-region cycle")
    require(len({h["region"] for h in hosts[:cycle]}) == cycle, "regions must be distinct within each cycle")
    for i, h in enumerate(hosts):
        require(
            int(h["node_id"]) == i
            and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", h["ssh"])
            and re.fullmatch(r"[a-z0-9-]+", h["region"])
            and re.fullmatch(r"[A-Za-z0-9_.-]+", h["instance_id"]),
            "invalid inventory row",
        )
        ipaddress.IPv4Address(h["address"])
        require(h["region"] == hosts[i % cycle]["region"], f"region mapping must repeat every {cycle} nodes")
    for k in ("ssh", "address", "instance_id"):
        require(len({h[k] for h in hosts}) == n, "duplicate " + k)
    require(
        len({h["instance_type"] for h in hosts}) == 1 and hosts[0]["instance_type"] not in ("", "replace-me"),
        "mixed or missing instance types",
    )
    return hosts


def ssh(h, command, timeout=60):
    return subprocess.run(
        ["ssh", *SSH, h["ssh"], command], check=True, text=True, capture_output=True, timeout=timeout
    ).stdout.strip()


def copy(*args):
    subprocess.run(["scp", "-q", *SSH, *args], capture_output=True, check=True, timeout=180)


def clock_offset(tracking):
    match = re.search(r"System time\s*:\s*([\d.eE+-]+) seconds (fast|slow)", tracking)
    require(match and re.search(r"Leap status\s*:\s*Normal", tracking), "chrony not synchronized")
    ms = float(match[1]) * 1000
    require(abs(ms) <= 5, "clock offset exceeds 5 ms")
    return ms if match[2] == "fast" else -ms


def inspect(h):
    output = ssh(
        h,
        "export LC_ALL=C; uname -m && getconf _NPROCESSORS_ONLN && "
        "awk '/^MemTotal:/ {print $2}' /proc/meminfo && chronyc -n tracking",
    )
    arch, cores, memory, clock = output.split("\n", 3)
    return {
        "arch": arch,
        "cores": int(cores),
        "memory_kib": int(memory),
        "offset_ms": clock_offset(clock),
        "region": h["region"],
        "instance_id": h["instance_id"],
        "instance_type": h["instance_type"],
    }


def cleanup(host, path):
    require(re.fullmatch(r"/tmp/octopus-perf\.[A-Za-z0-9]{12}(/trial)?", path), "unexpected cleanup path")
    code = "import pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); p.exists() and shutil.rmtree(p)"
    ssh(host, shlex.join(["python3", "-c", code, path]))


class Fleet:
    """Stage the immutable binary once per host, and fresh per-node YAML for each attempt."""

    def __init__(self, hosts, binary, args):
        self.hosts, self.binary, self.args = hosts, binary, args
        self.staged = {}
        self.pool = ThreadPoolExecutor(max_workers=len(hosts))

    def parallel(self, fn, ids):
        # Wait for all hosts even if one failed, before collecting or cleaning up.
        tasks = {i: self.pool.submit(fn, i) for i in ids}
        errors, results = [], {}
        for i, t in tasks.items():
            try:
                results[i] = t.result()
            except (
                ValueError,
                KeyError,
                IndexError,
                RuntimeError,
                OSError,
                subprocess.SubprocessError,
            ) as exc:
                errors.append(f"node{i}: {exc}")
        if errors:
            raise RuntimeError("\n".join(errors))
        return results

    def stage(self, i):
        h = self.hosts[i]
        path = ssh(h, "umask 077 && mktemp -d /tmp/octopus-perf.XXXXXXXXXXXX")
        require(re.fullmatch(r"/tmp/octopus-perf\.[A-Za-z0-9]{12}", path), "unexpected temporary path")
        try:
            copy(self.binary, WORKER, h["ssh"] + ":" + path + "/")
            actual = ssh(h, f"cd {path} && chmod 700 octopus-node && sha256sum octopus-node worker.py")
            require(actual.split()[::2] == [digest(self.binary), digest(WORKER)], "remote binary mismatch")
        except BaseException:
            cleanup(h, path)
            raise
        self.staged[i] = path

    def run(self, folder, files):
        ids = list(files)
        for i in ids:
            if i not in self.staged:
                raise RuntimeError("host not staged")

        def prepare(i):
            h, path = self.hosts[i], self.staged[i]
            info = inspect(h)
            require(
                info["arch"] == {"amd64": "x86_64", "arm64": "aarch64"}[self.args.arch],
                "architecture mismatch",
            )
            ssh(h, f"cd {path} && mkdir -m 700 trial")
            copy(files[i], h["ssh"] + ":" + path + "/trial/config.yaml")
            return info

        def launch(i):
            h, path = self.hosts[i], self.staged[i]
            args = [
                "python3",
                "../worker.py",
                "--start",
                str(start),
                "--node",
                str(i),
                "--timeout",
                str(self.args.timeout),
            ]
            cmd = (
                f"cd {path}/trial && umask 077 && export TMPDIR=$PWD GOMAXPROCS=2 GOMEMLIMIT=3072MiB && "
                f"exec {shlex.join(args)} > node-{i}.log 2>&1"
            )
            ssh(h, cmd, timeout=self.args.timeout + 90)

        def collect(i):
            h, path = self.hosts[i], self.staged[i]
            src = h["ssh"] + ":" + path + "/trial/"
            copy(src + f"node-{i}.log", folder / "logs")
            copy(src + f"node-{i}.csv", folder / "resources")
            copy(src + "stats/node" + str(i) + "_*", folder / "stats")
            actual, tracking = ssh(
                h, f"cd {path}/trial && cat start.txt && LC_ALL=C chronyc -n tracking"
            ).split("\n", 1)
            return {"started": float(actual), "offset_ms": clock_offset(tracking)}

        try:
            before = self.parallel(prepare, ids)
            require(len({x["cores"] for x in before.values()}) == 1, "mixed CPU counts")
            start = time.time() + 20
            write_json(folder / "hosts.json", {"before": before, "scheduled": start})
            try:
                self.parallel(launch, ids)
            finally:
                after = self.parallel(collect, ids)
                write_json(folder / "hosts.json", {"before": before, "after": after, "scheduled": start})
            require(
                all(abs(x["started"] - start) <= 0.5 for x in after.values()), "start drift exceeds 500 ms"
            )
        finally:
            self.parallel(lambda i: cleanup(self.hosts[i], self.staged[i] + "/trial"), ids)

    def close(self):
        try:
            self.parallel(lambda i: cleanup(self.hosts[i], self.staged[i]), list(self.staged))
        finally:
            self.pool.shutdown(wait=True)
