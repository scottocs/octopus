"""Generate ephemeral committee configs. Only pre-provisioned hosts are supported."""

import json
import os
import shutil
import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from benchmark.config import BenchParameters, ConfigError, GoConfigGenerator
from benchmark.logs import ParseError

from .plan import ROOT, build_plan, digest, write_json
from .report import check_run, read, require


def compile_go(binary, target, **env):
    subprocess.run(
        ["go", "build", "-trimpath", "-buildvcs=false", "-o", str(binary), target],
        env=dict(os.environ, CGO_ENABLED="0", **env),
        cwd=ROOT,
        check=True,
    )


def configs(c, work, generator, hosts, port):
    params = BenchParameters(
        {
            "nodes": c["nodes"],
            "faults": c["faults"],
            "faulty_nodes": c["silent"],
            "duration": 1,
            "runs": 1,
            "protocol": c["protocol"],
            "round": c["rounds"],
            "tx_size": c["tx_size"],
            "batch_size": c["batch_size"],
            "log_level": 3,
            "use_threshold_crypto": True,
            "aba_row_threshold": c["ell"] or 1,
            "producer_space": c["window"] or 4,
            "alea_queue_size": c["queue"] or 1,
        }
    )
    addresses = [hosts[i]["address"] if hosts else "127.0.0.1" for i in range(c["nodes"])]
    path = work / "template.yaml"
    GoConfigGenerator(addresses, port, params).generate_template(path)
    data = yaml.safe_load(path.read_text())
    if not hosts:
        # Allocate distinct ephemeral ports without assuming a local port range.
        sockets = []
        try:
            for name in data["peers_p2p_port"]:
                sock = socket.socket()
                sockets.append(sock)
                sock.bind(("127.0.0.1", 0))
                data["peers_p2p_port"][name] = sock.getsockname()[1]
        finally:
            for sock in sockets:
                sock.close()
    if c["protocol"] == "octopus":
        data.update(octopus_lookahead=c["lookahead"], octopus_zero_delay_ms=c["delay_ms"])
    path.write_text(yaml.safe_dump(data))
    subprocess.run(
        [generator, "--template", path, "--output-dir", work], check=True, stdout=subprocess.DEVNULL
    )
    files = {}
    for i in range(c["nodes"]):
        file = work / f"node{i}_0.yaml"
        file.chmod(0o600)
        cfg = yaml.safe_load(file.read_text())
        require(
            cfg["name"] == f"node{i}"
            and cfg["protocol"] == c["protocol"]
            and cfg["batch_size"] == c["batch_size"]
            and cfg["tx_size"] == c["tx_size"]
            and cfg["round"] == c["rounds"]
            and cfg["use_threshold_crypto"]
            and cfg["faulty_nodes"] == c["silent"]
            and cfg["faulty_number"] == c["faults"]
            and bool(cfg["is_faulty"]) == (i in c["silent"]),
            "generated configuration mismatch",
        )
        pub = json.loads(bytes.fromhex(cfg["tspubkey"]))
        require(len(pub["CommitBytes"]) == c["quorum"], "threshold key mismatch")
        if i not in c["silent"]:
            files[i] = file
    return files


def local_run(folder, binary, files, timeout):
    children = []
    deadline = time.monotonic() + timeout + 15
    try:
        for i, path in files.items():
            with (folder / "logs" / f"node-{i}.log").open("wb") as stream:
                children.append(
                    subprocess.Popen(
                        [
                            binary,
                            "--config",
                            path,
                            "--stats-dir",
                            folder / "stats",
                            "--wait-seconds",
                            "1",
                            "--shutdown-grace-seconds",
                            "1",
                            "--max-run-seconds",
                            str(timeout),
                        ],
                        env=dict(os.environ, GOMAXPROCS="2", TMPDIR=str(path.parent)),
                        cwd=path.parent,
                        stdout=stream,
                        stderr=subprocess.STDOUT,
                    )
                )
        while any(p.poll() is None for p in children):
            if any(p.returncode not in (0, None) for p in children):
                raise RuntimeError("local replica failed, see logs")
            if time.monotonic() >= deadline:
                raise TimeoutError("local run exceeded deadline")
            time.sleep(0.1)
        require(all(p.returncode == 0 for p in children), "nonzero exit")
    finally:
        for proc in children:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def validate_plan(plan):
    # Never derive output paths or remote commands from arbitrary user-supplied IDs.
    require(plan["version"] == 1 and plan["runs"], "empty or incompatible plan")
    # Earlier version 1 plans omitted the delay only for the old 15 ms default.
    options = {"zero_delay_ms": 15, **plan["options"]}
    require({**plan, "options": options} == build_plan(**options), "plan differs from the specified experiment matrix")


def run(args):
    plan = read(args.plan)
    validate_plan(plan)
    out = args.out.resolve()
    require(args.timeout > 0 and args.limit > 0, "invalid time or run limit")
    require(out != ROOT and ROOT not in out.parents, "keep output outside the source tree")
    remote = args.hosts is not None
    if remote:
        require(
            2001 <= args.port <= 65535 and args.timeout > 20, "invalid port or watchdog shorter than startup"
        )
    hosts = None
    if remote:
        from .hosts import Fleet, load_hosts

        hosts = load_hosts(args.hosts, max(c["nodes"] for c in plan["runs"]))
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="octopus-") as tmp, ExitStack() as stack:
        binary, generator = Path(tmp) / "octopus-node", Path(tmp) / "config-gen"
        compile_go(binary, ".", **({"GOOS": "linux", "GOARCH": args.arch} if remote else {}))
        compile_go(generator, "./config_gen")
        meta = {
            "mode": "aws" if remote else "local",
            "binary": digest(binary),
            "generator": digest(generator),
            "arch": args.arch if remote else "native",
            "timeout": args.timeout,
            "plan_sha256": digest(args.plan),
            "hosts_sha256": digest(args.hosts) if remote else None,
            "port": args.port,
            "collector": {
                str(f.relative_to(ROOT)): digest(f)
                for f in [
                    *Path(__file__).parent.glob("*.py"),
                    ROOT / "benchmark/benchmark/logs.py",
                    ROOT / "benchmark/benchmark/config.py",
                    ROOT / "benchmark/local/run_tockowl_comparison.py",
                ]
            },
        }
        if (out / "campaign.json").exists():
            require(
                read(out / "campaign.json") == meta and digest(out / "plan.json") == meta["plan_sha256"],
                "campaign, plan or binary changed, use a new output directory",
            )
        else:
            require(not any(out.iterdir()), "new output directory must be empty")
            shutil.copyfile(args.plan, out / "plan.json")
            write_json(out / "campaign.json", meta)
        if remote:
            fleet = Fleet(hosts, binary, args)
            stack.callback(fleet.close)
        count, failures = 0, 0
        for c in plan["runs"]:
            prefix = out / c["id"]
            previous = sorted(prefix.glob("attempt-*"))
            if any(
                (f / "status.json").exists() and read(f / "status.json")["state"] == "complete"
                for f in previous
            ):
                continue
            if previous and not args.retry_failed:
                print("Skipped failed attempt (use --retry-failed):", c["id"], flush=True)
                failures += 1
                continue
            attempt = max((int(x.name.split("-")[-1]) for x in previous), default=0) + 1
            folder = prefix / f"attempt-{attempt:03}"
            for name in ("stats", "logs", "resources"):
                (folder / name).mkdir(parents=True)
            write_json(folder / "case.json", c)
            started = time.time()
            count += 1
            print(f"[{count}] {c['id']}", flush=True)
            try:
                with TemporaryDirectory(dir=tmp) as scratch:
                    files = configs(c, Path(scratch), generator, hosts, args.port)
                    if remote:
                        fleet.parallel(fleet.stage, [i for i in files if i not in fleet.staged])
                        fleet.run(folder, files)
                    else:
                        local_run(folder, binary, files, args.timeout)
                row, _, _ = check_run(folder, c, remote)
                print(
                    f"  {row['tps']:.0f} TPS, {row['latency_s']:.3f} s, inclusion {row['inclusion']:.2%}",
                    flush=True,
                )
                state = {"state": "complete"}
            except (
                ConfigError,
                ParseError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                IndexError,
                RuntimeError,
                subprocess.SubprocessError,
                yaml.YAMLError,
            ) as exc:
                failures += 1
                state = {"state": "failed", "error": f"{type(exc).__name__}: {exc}"}
                print(state["error"], flush=True)
            except KeyboardInterrupt:
                write_json(folder / "status.json", {"state": "interrupted"})
                raise
            write_json(
                folder / "status.json",
                dict(**state, binary=meta["binary"], started=started, ended=time.time()),
            )
            if count >= args.limit or (state["state"] == "failed" and not args.keep_going):
                break
        return not failures
