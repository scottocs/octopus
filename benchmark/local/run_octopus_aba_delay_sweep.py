#!/usr/bin/env python3
"""Sweep only Octopus's ABAInputZeroDelay using one-line Go build overlays."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import time

from run_tockowl_comparison import PROJECT, REGIONS, command, csv_write, dump, percentile, validate
from benchmark.config import DEFAULT_OCTOPUS_ZERO_DELAY_MS


def summarize(records, output):
    rows = []
    keys = ("nodes", "faults", "batch_size", "delay_ms")
    for key in sorted({tuple(r[k] for k in keys) for r in records}):
        group = [r for r in records if tuple(r[k] for k in keys) == key]
        row = dict(zip(keys, key), repetitions=len(group))
        for field in ("throughput_tps", "latency_mean_s", "latency_p95_s", "payload_fraction",
                      "root_input_false", "root_decision_false", "row_aba_starts"):
            values = [r[field] for r in group]
            row[field] = statistics.mean(values)
            row[field + "_sd"] = statistics.stdev(values) if len(values) > 1 else 0.0
        # Ratio of the group means, not the mean of per-run ratios.
        row["throughput_latency_ratio"] = row["throughput_tps"] / row["latency_mean_s"]
        rows.append(row)
    for row in rows:
        baseline = next((r for r in rows if r["delay_ms"] == 10 and
                        all(r[k] == row[k] for k in ("nodes", "faults", "batch_size"))), None)
        row["throughput_vs_10ms_pct"] = (row["throughput_tps"] / baseline["throughput_tps"] - 1) * 100 if baseline else None
    csv_write(output / "runs.csv", records)
    csv_write(output / "summary.csv", rows)
    metadata = json.loads((output / "metadata.json").read_text())
    bandwidth = metadata.get("bandwidth", "100mbit")
    report = ["# Octopus ABA input-zero delay sweep", "",
              f"Real TBLS, 1 CPU / 1GiB per replica, GOMAXPROCS=1, egress={bandwidth or 'uncapped (netem ceiling 1000Gbit/s)'}, fixed four-region RTT profile. "
              "Finite saturated workload including startup/drain. TPS counts delivered payloads and averages replicas; "
              "it never sums replica TPS. All repetitions retained; payload fraction and SD reported. "
              "Only the Octopus global initializer differs between builds. Other protocols are not run or modified. "
              "TPS/mean latency is the ratio of group means (TPS/s).", "",
              f'Host CPU oversubscribed: {metadata.get("host_oversubscribed", False)}; Docker CPUs: {metadata.get("docker_cpus", "unknown")}.', "",
              "| Nodes | Faults | Batch | Delay ms | Runs | TPS ± SD | Mean s | P95 s | TPS / mean s | TPS vs 10ms % | Payload % | Root 0 inputs | Root 0 decisions | Row starts |",
              "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        gain = f'{r["throughput_vs_10ms_pct"]:.2f}' if r["throughput_vs_10ms_pct"] is not None else "n/a"
        report.append(f'| {r["nodes"]} | {r["faults"]} | {r["batch_size"]} | {r["delay_ms"]} | '
                      f'{r["repetitions"]} | {r["throughput_tps"]:.0f} ± {r["throughput_tps_sd"]:.0f} | '
                      f'{r["latency_mean_s"]:.4f} | {r["latency_p95_s"]:.4f} | {r["throughput_latency_ratio"]:.0f} | '
                      f'{gain} | {100*r["payload_fraction"]:.2f} | '
                      f'{r["root_input_false"]:.1f} | {r["root_decision_false"]:.1f} | {r["row_aba_starts"]:.1f} |')
    (output / "REPORT.md").write_text("\n".join(report) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--topology", required=True, type=Path)
    parser.add_argument("--cases", nargs="+", default=["8:1000:0"], help="nodes:batch:faults")
    parser.add_argument("--delays-ms", nargs="+", type=int, default=list(range(0, DEFAULT_OCTOPUS_ZERO_DELAY_MS + 1, 5)))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--runtime-base", default="octopus-runtime:local",
                        help="cached native image containing bash, iproute2, procps, stress-ng")
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--bandwidth", default="none", help="egress rate; use 'none' for unlimited bandwidth")
    parser.add_argument("--allow-oversubscription", action="store_true",
                        help="allow more replicas than physical Docker CPUs; record this limitation")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    bandwidth = "" if args.bandwidth.lower() == "none" else args.bandwidth
    cases = [tuple(map(int, case.split(":"))) for case in args.cases]
    if any(len(c) != 3 or c[0] < 4 or c[1] <= 0 or not 0 <= c[2] <= (c[0]-1)//3 for c in cases):
        raise ValueError("invalid nodes:batch:faults case")
    if min(args.delays_ms) < 0:
        parser.error("--delays-ms must be nonnegative")
    if args.runs < 1 or args.rounds < 1:
        raise ValueError("invalid runs/rounds")
    output, topology = args.output.resolve(), args.topology.resolve()
    if output == PROJECT or PROJECT in output.parents:
        raise ValueError("output must be outside the source tree")
    output.mkdir(parents=True, exist_ok=True)
    info = json.loads(command(["docker", "info", "--format", "{{json .}}"], capture_output=True).stdout)
    oversubscribed = max(c[0] for c in cases) > info["NCPU"] or max(c[0] for c in cases)*256*1024**2+1024**3 > info["MemTotal"]
    if oversubscribed and not args.allow_oversubscription:
        raise ValueError("insufficient Docker resources; explicitly allow and record oversubscription")
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[info["Architecture"]]
    runtime_base = json.loads(command(["docker", "image", "inspect", args.runtime_base], capture_output=True).stdout)[0]
    if runtime_base["Architecture"] != arch:
        raise ValueError("runtime base must match native architecture")
    # BuildKit resolves a bare sha256:... FROM as a registry image name. Use a
    # dedicated local tag, and retain the immutable ID in the manifest.
    runtime_tag = "octopus-aba-delay-runtime:" + runtime_base["Id"].split(":")[1][:16]
    command(["docker", "tag", runtime_base["Id"], runtime_tag])
    plan = dict(cases=cases, delays_ms=args.delays_ms, runs=args.runs, rounds=args.rounds,
                timeout=args.timeout, seed=args.seed, bandwidth=bandwidth, topology_sha256=hashlib.sha256(topology.read_bytes()).hexdigest())
    # JSON normalizes tuple cases to lists, also on a fresh invocation.
    plan = json.loads(json.dumps(plan))
    source = output / "source"
    if args.resume:
        metadata = json.loads((output / "metadata.json").read_text())
        metadata["plan"].setdefault("bandwidth", "100mbit")
        if metadata["plan"] != plan:
            raise ValueError("resume plan differs")
    else:
        if (output / "metadata.json").exists():
            raise ValueError("campaign exists; use --resume or a fresh output")
        files = [f for f in PROJECT.rglob("*.go") if "archive" not in f.relative_to(PROJECT).parts]
        files += [PROJECT / p for p in ("go.mod", "go.sum", "benchmark/local/run_octopus_aba_delay_sweep.py",
                  "benchmark/local/run_tockowl_comparison.py", "benchmark/benchmark/config.py",
                  "benchmark/benchmark/docker_local.py", "benchmark/benchmark/logs.py",
                  "benchmark/benchmark/utils.py", "benchmark/docker/local-entrypoint.sh")]
        for f in files:
            dest = source / f.relative_to(PROJECT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
        dump(output / "source-sha256.json", {str(f.relative_to(PROJECT)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files})
        shutil.copy2(topology, output / "topology.csv")
        metadata = dict(plan=plan, created_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                        native_arch=arch, docker_cpus=info["NCPU"], docker_memory=info["MemTotal"],
                        host_oversubscribed=oversubscribed, runtime_base_id=runtime_base["Id"],
                        cpus_per_replica=1, memory_per_replica="1g", gomaxprocs=1, gomemlimit="256MiB",
                        tx_bytes=250, bandwidth=bandwidth, wait_seconds=10, aba_row_threshold=1,
                        producer_space=4, threshold_crypto=True, protocol="octopus",
                        default_source_delay_ms=int(re.search(r"var ABAInputZeroDelay = (\d+) \* time.Millisecond", (source / "octopus/node.go").read_text()).group(1)),
                        build_difference="Only ABAInputZeroDelay initializer changes via Go overlay; source checkout is never edited",
                        metric="Mean per-replica delivered-payload TPS, complete finite window including startup/drain; latency covers delivered payloads only")
        dump(output / "metadata.json", metadata)
    frozen_topology = output / "topology.csv"
    original = source / "octopus/node.go"
    text = original.read_text()
    initializer = r"(?m)^var ABAInputZeroDelay = .+$"
    if len(re.findall(initializer, text)) != 1:
        raise ValueError("expected one Octopus delay initializer")
    variants = {}
    for delay in args.delays_ms:
        stage = output / "builds" / f"delay-{delay}ms"
        stage.mkdir(parents=True, exist_ok=True)
        replacement = stage / "node.go"
        replacement.write_text(re.sub(initializer, f"var ABAInputZeroDelay = {delay} * time.Millisecond", text))
        dump(stage / "overlay.json", dict(Replace={str(original): str(replacement)}))
        binary = stage / "octopus-node"
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
        command(["go", "build", "-trimpath", "-overlay", str(stage / "overlay.json"), "-o", str(binary), "."], cwd=source, env=env)
        binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
        image = "octopus-aba-delay:" + binary_hash[:16]
        shutil.copy2(source / "benchmark/docker/local-entrypoint.sh", stage / "entrypoint.sh")
        (stage / "Dockerfile").write_text(f'FROM {runtime_tag}\nCOPY octopus-node /usr/local/bin/octopus-node\n'
                'COPY entrypoint.sh /usr/local/bin/octopus-local-entrypoint\n'
                'RUN chmod +x /usr/local/bin/octopus-node /usr/local/bin/octopus-local-entrypoint\n'
                'ENV GOMEMLIMIT=256MiB GOMAXPROCS=1\nENTRYPOINT ["/usr/local/bin/octopus-local-entrypoint"]\n')
        command(["docker", "build", "--platform", "linux/" + arch, "-t", image, str(stage)], stdout=subprocess.DEVNULL)
        image_info = json.loads(command(["docker", "image", "inspect", image], capture_output=True).stdout)[0]
        dump(stage / "provenance.json", dict(delay_ms=delay, binary_sha256=binary_hash, image_id=image_info["Id"], image=image))
        variants[delay] = dict(binary_sha256=binary_hash, image=image)
    from benchmark.docker_local import DockerLocalBench
    from benchmark.utils import PathMaker
    runtime = output / "raw"
    runtime.mkdir(exist_ok=True)
    PathMaker.download_path = staticmethod(lambda: str(runtime))
    stamp = hashlib.sha256(str(output).encode()).hexdigest()[:12]
    class Bench(DockerLocalBench):
        WAN8_REGIONS = REGIONS
        NETWORK_NAME = "octopus-delay-" + stamp
        def _build_image(self):
            pass
        def _collect_logs(self, containers, protocol, config_name):
            target = Path(PathMaker.benchmark_path(protocol, config_name))
            inspected = command(["docker", "inspect", *containers], capture_output=True)
            dump(target / "container-provenance.json", json.loads(inspected.stdout))
            super()._collect_logs(containers, protocol, config_name)
        def _stop_containers(self, containers):
            deadline = time.monotonic() + 12
            while self.last_completed_early and self._running_containers(containers) and time.monotonic() < deadline:
                time.sleep(.25)
            super()._stop_containers(containers)
    records = json.loads((output / "runs.json").read_text()) if args.resume and (output / "runs.json").exists() else []
    done = {(r["nodes"], r["batch_size"], r["faults"], r["delay_ms"], r["repetition"]) for r in records}
    os.chdir(PROJECT / "benchmark")
    rng = random.Random(args.seed)
    try:
        for rep in range(1, args.runs + 1):
            for n, batch, faults in cases:
                delays = list(args.delays_ms)
                rng.shuffle(delays)
                for delay in delays:
                    if (n, batch, faults, delay, rep) in done:
                        continue
                    print(f"RUN rep={rep} n={n} batch={batch} faults={faults} delay_ms={delay}", flush=True)
                    params = dict(nodes=n, tx_size=250, faults=faults, faulty_nodes=list(range(n-faults,n)),
                        duration=args.timeout, runs=1, protocol="octopus", batch_size=batch, round=args.rounds,
                        log_level=3, octopus_root_only_best_case=False, aba_row_threshold=1, producer_space=4, use_threshold_crypto=True)
                    sim = dict(topology_csvs=[str(frozen_topology)], intra_region_rtt_ms=1, intra_region_jitter_ms=0,
                        bandwidth=bandwidth, cpus="1", memory="1g", wait_seconds=10, max_run_seconds=args.timeout-15,
                        resource_sample_interval=5, run_label=f"d{delay}ms-r{rep}")
                    bench = Bench(params, sim)
                    bench.IMAGE_NAME = variants[delay]["image"]
                    result = bench.run()
                    folder = Path(PathMaker.benchmark_path("octopus", bench.config_name))
                    details = validate(folder, "octopus", n, batch, args.rounds, faults)
                    for d in details:
                        if d.get("aba_input_zero_delay_ms") != delay:
                            raise ValueError("actual node delay differs from the requested variant")
                    stats = result.node_stats
                    latency = [sum(b[k] for k in ("broadcast_ms", "wait_ms", "agreement_ms"))/1000 for ns in stats for b in ns.blocks]
                    diagnostics = []
                    for i in range(n-faults):
                        log = (folder / "logs" / f"node-{i}.log").read_text()
                        matches = re.findall(r"Octopus diagnostics[^\n]*", log)
                        if not matches:
                            raise ValueError("missing Octopus diagnostic counters")
                        diagnostics.append(dict(re.findall(r"(\w+)=(\d+)", matches[-1])))
                    row = dict(nodes=n, batch_size=batch, faults=faults, delay_ms=delay, repetition=rep,
                        throughput_tps=statistics.mean(s.throughput for s in stats),
                        latency_mean_s=statistics.mean(s.latency for s in stats), latency_p95_s=percentile(latency,.95),
                        payload_fraction=stats[0].valid_blocks/((n-faults)*args.rounds),
                        payload_blocks=stats[0].valid_blocks, config_name=bench.config_name,
                        binary_sha256=variants[delay]["binary_sha256"])
                    for name, counter in (("root_input_false","rootInputFalse"), ("root_decision_false","rootDecisionFalse"), ("row_aba_starts","rowABAStarts")):
                        row[name] = statistics.mean(int(d[counter]) for d in diagnostics)
                    dump(folder / "validation.json", dict(delay_ms=delay, real_crypto=True, ordered_log_agreement=True,
                         complete_window=True, correct_replicas=n-faults, image=bench.IMAGE_NAME))
                    records.append(row)
                    dump(output / "runs.json", records)
                    summarize(records, output)
                    print("RESULT " + json.dumps(row), flush=True)
        (output / "COMPLETE").write_text("All requested runs completed and validated.\n")
    except Exception as exc:
        dump(output / "FAILED.json", dict(error=str(exc), valid_samples=len(records)))
        raise
    finally:
        subprocess.run(["docker", "network", "rm", Bench.NETWORK_NAME], capture_output=True)


if __name__ == "__main__":
    main()
