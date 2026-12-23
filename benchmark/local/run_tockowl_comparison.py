#!/usr/bin/env python3
"""Compare local protocols under the same Docker WAN profile.
Average replica TPS across all repetitions, including startup and drain."""
import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "benchmark"))

from performance.agreement import agreement_metrics, summarize_metrics

DEFAULT_ROUNDS = 50
PROTOCOLS = ("octopus", "tockowl", "dumbong", "fin", "aleabft")
REGIONS = ("us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1")


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def implementation_provenance():
    """Work in both the standalone snapshot and the original Git checkout."""
    report = PROJECT.parent / "provenance.json"
    if report.exists():
        info = json.loads(report.read_text())
        if info.get("upstream_commit"):
            return info
    def git_output(*args):
        result = subprocess.run(["git", "-C", str(PROJECT), *args],
                                capture_output=True, text=True)
        return result.stdout.strip() if result.returncode == 0 else None
    return dict(upstream="https://github.com/yrdsm666/tockowl",
                upstream_commit="ea2891262a2591445962817b8c31c79f9a3c32dd",
                basis="TockOwl Algorithms 1-2; Section 6 NG composition",
                source_root=str(PROJECT), source_commit=git_output("rev-parse", "HEAD"),
                source_status=git_output("status", "--porcelain"))


def csv_write(path, rows):
    if not rows:
        return
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)


def percentile(values, p):
    values = sorted(values)
    pos = (len(values) - 1) * p
    lo, hi = math.floor(pos), math.ceil(pos)
    return values[lo] + (values[hi] - values[lo]) * (pos - lo)


def fault_cases(nodes, requested):
    """Use the same bound as common/quorum.MaxFaults, keeping one run per (n, f)."""
    cases = []
    for n in nodes:
        limit = (n - 1) // 3
        for mode in requested:
            faults = limit if mode == "max" else mode
            if not 0 <= faults <= limit:
                raise ValueError(f"{n} nodes support 0..{limit} silent faults, got {faults}")
            if (n, faults) not in cases:
                cases.append((n, faults))
    return cases


def protocol_order(protocols, rep, runs):
    if len(protocols) == 5 and runs == 3:
        # Positions sum to nine for each protocol across the three repetitions.
        schedule = [(0, 1, 2, 3, 4), (3, 4, 0, 1, 2), (2, 4, 1, 3, 0)]
        return [protocols[i] for i in schedule[rep - 1]]
    start = (rep - 1) % len(protocols)
    order = protocols[start:] + protocols[:start]
    return order[::-1] if rep % 2 == 0 else order


def alea_order(log, ids, n, rounds):
    if f"RunLoop finished all rounds: agreementRounds={n * rounds} slotsPerProposer={rounds}" not in log:
        raise ValueError("Alea-BFT did not finish the configured rounds")
    entries = re.findall(r"AC-DELIVER: round=(\d+) proposer=(\d+) slot=(\d+) dataSN=(\d+)", log)
    sequence, last = [], -1
    for entry in entries:
        r, pid, slot, sn = map(int, entry)
        if not (last < r < n * rounds and r % n == pid and slot < rounds and slot * n + pid == sn):
            raise ValueError("invalid Alea-BFT ordered delivery")
        sequence.append(sn)
        last = r
    if not sequence or len(sequence) != len(ids) or set(sequence) != ids:
        raise ValueError("Alea-BFT deliveries differ from timed payload IDs")
    return sequence


def summarize(records, output):
    rows = []
    for n, faults, batch, protocol in sorted({(r["nodes"], r["faults"], r["batch_size"], r["protocol"]) for r in records}):
        group = [r for r in records if (r["nodes"], r["faults"], r["batch_size"], r["protocol"]) == (n, faults, batch, protocol)]
        row = dict(nodes=n, faults=faults, batch_size=batch, protocol=protocol, repetitions=len(group))
        for name in ("throughput_tps", "latency_mean_s", "latency_p50_s", "latency_p95_s", "latency_p99_s", "payload_fraction", "alignment_mean_s", "switches_mean"):
            vals = [r[name] for r in group]
            row[name] = statistics.mean(vals)
            row[name + "_sd"] = statistics.stdev(vals) if len(vals) > 1 else 0.0
        row["throughput_latency_ratio"] = row["throughput_tps"] / row["latency_mean_s"]
        row.update(summarize_metrics(group))
        rows.append(row)
    csv_write(output / "runs.csv", records)
    csv_write(output / "summary.csv", rows)
    text = ["# Docker WAN benchmark", "", "TPS / mean latency uses group means. All completed repetitions are included.", "", "| Nodes | Faults | Batch | Protocol | Runs | TPS (mean ± SD) | Mean latency (s) | P95 latency (s) | TPS / mean latency | Delivered fraction |", "|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        text.append(f'| {r["nodes"]} | {r["faults"]} | {r["batch_size"]} | {r["protocol"]} | {r["repetitions"]} | {r["throughput_tps"]:.1f} ± {r["throughput_tps_sd"]:.1f} | {r["latency_mean_s"]:.4f} | {r["latency_p95_s"]:.4f} | {r["throughput_latency_ratio"]:.1f} | {r["payload_fraction"]:.3f} |')
    (output / "REPORT.md").write_text("\n".join(text) + "\n")


def validate_tockowl_phases(details, quorum):
    # qc1..3 count certificates assembled by their owner, not those received.
    # A lagging proposer can learn the coin and decide without producing its own QC3.
    owners = 0
    for replica in details:
        events = replica["events"]
        if any(events.get(k, 0) <= 0 for k in ("coin_recovered", "best_sent", "decisions")):
            raise ValueError("TockOwl replica did not reach agreement")
        if all(events.get(k, 0) > 0 for k in ("qc1", "qc2", "qc3")):
            owners += 1
    if owners < quorum:
        raise ValueError("TockOwl lacks a quorum of distinct three-phase certificate owners")


def parse_memory_bytes(spec):
    s = str(spec).strip().lower()
    if s.endswith("g"):
        return int(float(s[:-1]) * 1024**3)
    if s.endswith("m"):
        return int(float(s[:-1]) * 1024**2)
    return int(s)


def load_topology_regions(path):
    mapping = {}
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            mapping[int(row["source_node"])] = row["source_region"].strip()
    if not mapping:
        return REGIONS
    return tuple(mapping[k] for k in sorted(mapping))


def validate(folder, protocol, n, batch, rounds, faults=0, memory_bytes=1_073_741_824):
    sets, hashes, details = [], [], []
    import yaml
    provenance = folder / "container-provenance.json"
    if not provenance.exists():
        raise ValueError("missing Docker resource/exit provenance")
    containers = json.loads(provenance.read_text())
    if len(containers) != n:
        raise ValueError("incomplete container provenance")
    if faults:
        live = json.loads((folder / "silent-at-stop.json").read_text())
        if live != [c["Name"].lstrip("/") for c in containers[n-faults:]]:
            raise ValueError("silent replicas exited before Docker cleanup")
    quorum = n - (n - 1) // 3
    for i in range(n):
        container = containers[i]
        state = container["State"]
        if state.get("OOMKilled") or state.get("Error"):
            raise ValueError(f"node{i}: Docker error or OOM")
        if container["HostConfig"]["NanoCpus"] != 1_000_000_000 or container["HostConfig"]["Memory"] != memory_bytes:
            raise ValueError("container resource limits differ")
        conf = yaml.safe_load((folder / "config" / f"node{i}_0.yaml").read_text())
        if conf["protocol"] != protocol or conf["batch_size"] != batch or conf["round"] != rounds or not conf["use_threshold_crypto"]:
            raise ValueError("configuration mismatch")
        if (conf["faulty_number"] != faults or conf["faulty_nodes"] != list(range(n-faults, n))
                or bool(conf["is_faulty"]) != (i >= n-faults)):
            raise ValueError("silent-fault identity mismatch")
        if len(json.loads(bytes.fromhex(conf["tspubkey"]))["CommitBytes"]) != quorum:
            raise ValueError("threshold key does not match full committee quorum")
        log = (folder / "logs" / f"node-{i}.log").read_text()
        if conf["is_faulty"]:
            # Docker stops sleepers explicitly. A signal may produce exit code 2 on this runtime.
            if (f"Starting {protocol} protocol as node{i} " not in log or "panic:" in log
                    or "protocol completed." in log or any((folder / "stats").glob(f"node{i}_*"))):
                raise ValueError(f"unexpected silent node{i} activity")
            continue
        if state["ExitCode"] not in (0, 137, 143):
            raise ValueError(f"active node{i} exit code {state['ExitCode']}")
        if "protocol completed." not in log or "max run time reached" in log or "panic:" in log:
            raise ValueError(f"{protocol} node{i}: incomplete or failed run")
        for line in log.splitlines():
            if "transport diagnostics" in line:
                import re
                values=dict(re.findall(r"(rejected|sendErrors)=(\d+)",line))
                if any(int(v) for v in values.values()): raise ValueError("control transport errors: "+line)
        with (folder / "stats" / f"node{i}_data.csv").open() as timings:
            blocks = list(csv.DictReader(timings))
        ids = frozenset(int(b["DataSN"]) for b in blocks)
        if any(sn % n >= n-faults for sn in ids):
            raise ValueError("committed a payload from a silent node")
        if len(ids) != len(blocks):
            raise ValueError("duplicate committed payload IDs")
        sets.append(ids)
        if protocol == "aleabft":
            sequence = alea_order(log, ids, n, rounds)
            hashes.append(tuple(sequence))
        elif protocol in ("octopus", "dumbong", "tockowl", "fin"):
            d = json.loads((folder / "stats" / f"node{i}_protocol.json").read_text())
            if d["quorum"] != quorum or not d["threshold_crypto"]:
                raise ValueError("wrong quorum or simulated crypto")
            import re
            if any(int(v) for _,v in re.findall(r"(rejected|sendErrors)=(\d+)",d.get("control_transport",""))):
                raise ValueError("runtime control transport rejected or failed a message")
            events = d.get("events", {})
            if any(events.get(k, 0) for k in ("send_errors", "invalid_envelopes", "invalid_blocks", "invalid_vote_shares", "qc_reconstruction_errors", "coin_reconstruction_errors", "qc_errors", "coin_errors", "conflicting_decisions")):
                raise ValueError(f"protocol validation errors: {events}")
            order = d["order"]
            if protocol == "fin":
                if any(x["transactions"] != batch or not 0 <= x["id"] < n * rounds for x in order):
                    raise ValueError("FIN batch or epoch out of range")
                counts = [0] * rounds
                for x in order:
                    counts[x["id"] // n] += 1
                if min(counts) < d["quorum"]:
                    raise ValueError("FIN delivered fewer than quorum batches in an epoch")
            if len(order) != len(ids) or frozenset(x["id"] for x in order) != ids:
                raise ValueError("ordered log differs from measured commits")
            import hashlib
            if protocol == "octopus":
                if d["resolved_positions"] != n * rounds or [x["id"] for x in order] != sorted(ids):
                    raise ValueError("Octopus did not export the exact ordered resolution window")
                lookup = {x["id"]: x for x in order}
                committed = [dict(id=k, hash=lookup[k]["hash"], kind="normal") if k in lookup
                             else dict(id=k, hash="dummy", kind="dummy") for k in range(n * rounds)]
            elif protocol in ("dumbong","tockowl"):
                committed = [dict(id=x["id"], hash=x["hash"]) for x in order]
            else:
                committed = [str(x["id"]) + "/" + x["hash"] for x in order]
            expected_hash = hashlib.sha256(json.dumps(committed, separators=(",", ":")).encode()).hexdigest()
            if expected_hash != d["ordered_log_hash"]:
                raise ValueError("ordered-log hash does not bind the exported sequence")
            hashes.append(expected_hash)
            details.append(d)
    if protocol == "tockowl":
        validate_tockowl_phases(details, quorum)
    if len(set(sets)) != 1 or (hashes and len(set(hashes)) != 1):
        raise ValueError("replicas disagree on committed set or ordered payload log")
    if protocol in ("dumbong","tockowl") and len(sets[0]) != (n-faults) * rounds:
        raise ValueError("missing required finite-workload payloads")
    return details


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--topology", required=True, type=Path)
    p.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=["octopus","tockowl"])
    p.add_argument("--nodes", nargs="+", type=int, default=[4, 8, 12, 16])
    p.add_argument("--batch-sizes", nargs="+", type=int, default=[500, 1000])
    p.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--faults", nargs="+", type=lambda x: x if x == "max" else int(x), default=[0],
                   metavar="COUNT|max", help="silent replicas (highest IDs), e.g. --faults 1 max. max = floor((n-1)/3)")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--base-image", default="debian:bookworm-slim")
    p.add_argument("--runtime-base", help="use a cached native image already containing bash, iproute2, procps and stress-ng")
    p.add_argument("--bandwidth", default="none", help="per-node egress rate; use 'none' for unlimited bandwidth")
    p.add_argument("--link-bandwidth-col", default="none", help="optional topology CSV column for per-link ceil (e.g. bw_p1_mbps, bw_p4_mbps)")
    p.add_argument("--memory", default="1g", help="Docker memory limit per container (e.g. 1g, 3g)")
    p.add_argument("--go-memory-limit", default="256MiB", help="GOMEMLIMIT inside container (e.g. 256MiB, 2GiB)")
    p.add_argument("--continue-on-error", action="store_true", help="log failure and continue remaining runs")
    p.add_argument("--allow-oversubscription",action="store_true",help="Explicitly allow host CPU/memory oversubscription; recorded in provenance")
    p.add_argument("--resume", action="store_true")
    args = p.parse_args()
    if len(set(args.protocols)) != len(args.protocols):
        p.error("each protocol must appear once")
    bandwidth = "" if args.bandwidth.lower() == "none" else args.bandwidth
    output, topology = args.output.resolve(), args.topology.resolve()
    if output==PROJECT or PROJECT in output.parents:
        raise ValueError("output must be outside the source snapshot")
    try:
        cases = fault_cases(args.nodes, args.faults)
    except ValueError as exc:
        p.error(str(exc))
    if len(args.faults) == 1:  # Keep existing single-count campaign metadata compatible.
        args.faults = args.faults[0]
    output.mkdir(parents=True, exist_ok=True)
    try:
        info = json.loads(command(["docker", "info", "--format", "{{json .}}"], capture_output=True).stdout)
    except (OSError,subprocess.CalledProcessError) as exc:
        reason=getattr(exc,"stderr",None) or str(exc)
        dump(output / "BLOCKED.json",dict(stage="Docker preflight",reason=reason,performance_samples=0))
        raise SystemExit("Docker preflight failed; no performance samples were produced. "+reason)
    oversubscribed=max(args.nodes)>info["NCPU"] or max(args.nodes)*256*1024**2+1024**3>info["MemTotal"]
    if oversubscribed and not args.allow_oversubscription:
        raise SystemExit("Host resources are below the requested matrix; reduce --nodes, increase Docker resources, or explicitly pass --allow-oversubscription.")
    global DockerLocalBench,LogParser,PathMaker
    from benchmark.config import DEFAULT_OCTOPUS_WIDTH, DEFAULT_OCTOPUS_WINDOW
    from benchmark.docker_local import DockerLocalBench
    from benchmark.logs import LogParser
    from benchmark.utils import PathMaker
    arch={"aarch64":"arm64","arm64":"arm64","x86_64":"amd64","amd64":"amd64"}.get(info["Architecture"])
    if arch is None:
        raise ValueError("unsupported native Docker architecture")
    binary = output / "octopus-node"
    env = os.environ.copy()
    env.update(GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
    command(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(binary), "."], cwd=PROJECT, env=env)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    runtime_base_id = None
    build_base = args.base_image
    install_tools = "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 procps stress-ng && rm -rf /var/lib/apt/lists/*\n"
    if args.runtime_base:
        runtime_info = json.loads(command(["docker", "image", "inspect", args.runtime_base], capture_output=True).stdout)[0]
        if runtime_info["Architecture"] != arch:
            raise ValueError("runtime image does not match native architecture")
        runtime_base_id = runtime_info["Id"]
        build_base = "octopus-comparison-runtime:" + runtime_base_id.split(":")[1][:16]
        command(["docker", "tag", runtime_base_id, build_base])
        install_tools = ""
    delay_match = re.search(r"var ABAInputZeroDelay = (\d+) \* time.Millisecond", (PROJECT / "octopus/node.go").read_text())
    octopus_delay_ms = int(delay_match.group(1))
    if args.resume:
        metadata = json.loads((output / "metadata.json").read_text())
        if metadata["binary_sha256"] != binary_hash:
            raise ValueError("source changed: start a new campaign instead of mixing binaries")
        expected=dict(nodes=args.nodes,batch_sizes=args.batch_sizes,protocols=args.protocols,rounds=args.rounds,runs=args.runs,faults=args.faults,bandwidth=bandwidth,runtime_base_id=runtime_base_id,topology_sha256=hashlib.sha256(topology.read_bytes()).hexdigest())
        if any(metadata.get(k)!=v for k,v in expected.items()):
            raise ValueError("resume parameters/topology differ from the existing campaign")
    else:
        metadata = dict(nodes=args.nodes, batch_sizes=args.batch_sizes, protocols=args.protocols, rounds=args.rounds, runs=args.runs,
                        tx_size=250, faults=args.faults, threshold_crypto=True, host_oversubscribed=oversubscribed, gomaxprocs=1,
                        octopus_batch_width=DEFAULT_OCTOPUS_WIDTH, octopus_producer_space=DEFAULT_OCTOPUS_WINDOW, application_cbc_pacing=False,
                        cpus_per_node=1, memory_per_node=args.memory, go_memory_limit=args.go_memory_limit, bandwidth=bandwidth,
                        link_bandwidth_col=args.link_bandwidth_col,
                        octopus_aba_input_zero_delay_ms=octopus_delay_ms,
                        wait_seconds=10, image_base=build_base, runtime_base_id=runtime_base_id, binary_sha256=binary_hash,
                        topology_sha256=hashlib.sha256(topology.read_bytes()).hexdigest(),
                        started_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                        docker=dict(architecture=info["Architecture"], cpus=info["NCPU"], memory_bytes=info["MemTotal"], version=info["ServerVersion"]),
                        source_snapshot=str(PROJECT),
                        implementation_provenance=implementation_provenance(),
                        metric="Per-replica actual delivered payload batches * batch size; mean of replica TPS, never sum. All startup/drain included. All replicas retained.",
                        profile="TockOwl Algorithms 1-2 (three CBCs, threshold coin, priority, Best exchange, parent QCs) composed with the exact local NG broadcast/recovery layer. No TockOwl+ fast track. Real TBLS; quorum n-f. Finite-workload startup/drain included.")
        metadata["control_transport"] = dict(batch_limit=64, max_item_bytes=16384, coalescing_us=200, ingress_capacity=8192,
            authentication="one ED25519 signature per batch; every inner sender bound to envelope; independent per-instance quorum accounting",
            destinations="independent retry mailboxes; pending control metadata retained for finite workload; no unavailable peer blocks other destinations",
            protocols="Octopus/Alea Cobalt ABA; Dumbo-NG MVBA control + election shares; TockOwl coin/Best exchange control",coin_share_once=True)
        metadata["wire_codec"] = "Shared msgpack binary codec; JSON only for canonical hashes/authentication and result files"
        metadata["partial_verification"] = "Shared cached VerifyTSPartial for admission and recovery; interpolation uses verified G1 points without repeating per-share pairings; intact signature verified separately"
        metadata["storage_policy"] = "Dumbo-NG/TockOwl share a file archive for peer recovery without fsync; Octopus uses memory retention. No crash durability guarantee. ABA grace duration recorded per Octopus node in protocol.json."
        metadata["schedule"] = [protocol_order(args.protocols, i, args.runs) for i in range(1, args.runs + 1)]
        metadata["timeout_seconds"] = args.timeout
        dump(output / "metadata.json", metadata)
        shutil.copy2(topology, output / "topology.csv")
        manifest = {str(f.relative_to(PROJECT)): hashlib.sha256(f.read_bytes()).hexdigest()
                    for f in PROJECT.rglob("*.go") if "archive" not in f.parts and ".git" not in f.parts}
        dump(output / "source-sha256.json", manifest)
        source = output / "source"
        for name in [*manifest, "go.mod", "go.sum", "benchmark/benchmark/config.py", "benchmark/benchmark/utils.py", "benchmark/benchmark/docker_local.py", "benchmark/benchmark/logs.py", "benchmark/docker/local-entrypoint.sh", "benchmark/local/run_tockowl_comparison.py", "benchmark/performance/agreement.py"]:
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PROJECT / name, dest)
    memory_bytes = parse_memory_bytes(args.memory)
    topo_regions = load_topology_regions(topology)
    stamp = hashlib.sha256(str(output).encode()).hexdigest()[:12]
    image = "octopus-comparison:" + hashlib.sha256(f"{binary_hash}:{args.go_memory_limit}".encode()).hexdigest()[:12]
    stage = output / "image"
    stage.mkdir(exist_ok=True)
    shutil.copy2(binary, stage / "octopus-node")
    shutil.copy2(PROJECT / "benchmark/docker/local-entrypoint.sh", stage / "entrypoint.sh")
    (stage / "Dockerfile").write_text(f"FROM {build_base}\n{install_tools}COPY octopus-node /usr/local/bin/octopus-node\nCOPY entrypoint.sh /usr/local/bin/octopus-local-entrypoint\nRUN chmod +x /usr/local/bin/octopus-node /usr/local/bin/octopus-local-entrypoint\nENV GOMEMLIMIT={args.go_memory_limit} GOMAXPROCS=1\nENTRYPOINT [\"/usr/local/bin/octopus-local-entrypoint\"]\n")
    command(["docker", "build", "--platform", "linux/"+arch, "-t", image, str(stage)], stdout=subprocess.DEVNULL)
    dump(output / "image-provenance.json", json.loads(command(["docker", "image", "inspect", image], capture_output=True).stdout)[0])
    runtime = output / "raw"
    runtime.mkdir(exist_ok=True)
    PathMaker.download_path = staticmethod(lambda: str(runtime))
    class Bench(DockerLocalBench):
        WAN8_REGIONS = topo_regions
        IMAGE_NAME = image
        NETWORK_NAME = "protocol-comparison-" + stamp
        def _build_image(self):
            pass  # one immutable native binary/image for all protocols/repetitions
        def _collect_logs(self, containers, protocol, config_name):
            target = Path(PathMaker.benchmark_path(protocol, config_name))
            inspected = subprocess.run(["docker", "inspect", *containers], capture_output=True, text=True)
            if inspected.returncode == 0:
                dump(target / "container-provenance.json", json.loads(inspected.stdout))
            super()._collect_logs(containers, protocol, config_name)
        def _stop_containers(self, containers):
            deadline = time.monotonic() + 30
            # Silent replicas sleep until Docker stops them. Only wait for active replicas to exit.
            active = containers[:len(containers) - self.faults]
            while self.last_completed_early and self._running_containers(active) and time.monotonic() < deadline:
                time.sleep(.25)
            if self.faults:
                silent = containers[-self.faults:]
                states = command(["docker", "inspect", "--format", "{{.State.Running}}", *silent],
                                 capture_output=True).stdout.splitlines()
                target = Path(PathMaker.benchmark_path(self.protocol, self.config_name))
                dump(target / "silent-at-stop.json", [c for c, s in zip(silent, states) if s == "true"])
            super()._stop_containers(containers)
    os.chdir(PROJECT / "benchmark")
    records = json.loads((output / "runs.json").read_text()) if args.resume and (output / "runs.json").exists() else []
    (output / "READY").write_text("Configuration validated; beginning Docker runs.\n")
    completed = {(r["nodes"], r["faults"], r["batch_size"], r["protocol"], r["repetition"]) for r in records}
    try:
        for rep in range(1, args.runs + 1):
            protocols = protocol_order(args.protocols, rep, args.runs)
            for n, faults in cases:
                for batch in args.batch_sizes:
                    for protocol in protocols:
                        if (n, faults, batch, protocol, rep) in completed:
                            continue
                        print(f"RUN rep={rep} n={n} faults={faults} batch={batch} protocol={protocol}", flush=True)
                        params = dict(nodes=n, tx_size=250, faults=faults, faulty_nodes=list(range(n-faults,n)), duration=args.timeout, runs=1, protocol=protocol,
                                      batch_size=batch, round=args.rounds, log_level=3, octopus_root_only_best_case=False, aba_row_threshold=DEFAULT_OCTOPUS_WIDTH if protocol == "octopus" else 1,
                                      producer_space=DEFAULT_OCTOPUS_WINDOW,
                                      use_threshold_crypto=True)
                        sim = dict(topology_csvs=[str(topology)], intra_region_rtt_ms=1, intra_region_jitter_ms=0,
                                   bandwidth=bandwidth, link_bandwidth_col=args.link_bandwidth_col,
                                   cpus="1", memory=args.memory, wait_seconds=10, max_run_seconds=args.timeout - 15,
                                   resource_sample_interval=5, run_label=f"r{rep}")
                        bench = Bench(params, sim)
                        try:
                            result = bench.run()
                        except Exception as exc:
                            dump(output / "FAILED.json",dict(protocol=protocol,nodes=n,faults=faults,batch_size=batch,repetition=rep,error=str(exc),kind="benchmark failure"))
                            if args.continue_on_error:
                                print(f"FAILED (benchmark) rep={rep} n={n} f={faults} b={batch} {protocol}: {exc}", flush=True)
                                continue
                            raise
                        folder = Path(PathMaker.benchmark_path(protocol, bench.config_name))
                        try:
                            details = validate(folder, protocol, n, batch, args.rounds, faults, memory_bytes=memory_bytes)
                            # Docker assigns silent replicas the highest node IDs.
                            agreement = agreement_metrics(
                                folder / "stats", protocol, n, args.rounds, dict(enumerate(details))
                            )
                            if protocol == "octopus" and any(d.get("aba_input_zero_delay_ms") != octopus_delay_ms for d in details):
                                raise ValueError("Octopus runtime ABA delay differs from the recorded parameter")
                            if protocol != "octopus" and any("aba_input_zero_delay_ms" in d for d in details):
                                raise ValueError("Octopus-only ABA delay leaked into another protocol")
                        except Exception as exc:
                            dump(output / "FAILED.json",dict(protocol=protocol,nodes=n,faults=faults,batch_size=batch,repetition=rep,error=str(exc),kind="validation failure",raw=str(folder)))
                            if args.continue_on_error:
                                print(f"FAILED (validation) rep={rep} n={n} f={faults} b={batch} {protocol}: {exc}", flush=True)
                                continue
                            raise
                        stats = result.node_stats
                        latency = [sum(b[k] for k in ("broadcast_ms", "wait_ms", "agreement_ms")) / 1000 for ns in stats for b in ns.blocks]
                        switches = [d.get("events", {}).get("completed_switches", 0) for d in details]
                        align = [d.get("events", {}).get("height_alignment_ns", 0) / 1e9 / max(d.get("events", {}).get("completed_switches", 0), 1) for d in details]
                        row = dict(nodes=n, faults=faults, batch_size=batch, protocol=protocol, repetition=rep,
                                   throughput_tps=statistics.mean(s.throughput for s in stats),
                                   latency_mean_s=statistics.mean(s.latency for s in stats),
                                   latency_p50_s=percentile(latency, .5), latency_p95_s=percentile(latency, .95), latency_p99_s=percentile(latency, .99),
                                   payload_blocks=stats[0].valid_blocks, payload_fraction=stats[0].valid_blocks / ((n-faults) * args.rounds),
                                   switches_mean=statistics.mean(switches) if switches else 0,
                                   alignment_mean_s=statistics.mean(align) if align else 0,
                                   config_name=bench.config_name, binary_sha256=binary_hash, source_provenance="current source", origin_campaign=str(output))
                        row.update(agreement)
                        row["throughput_latency_ratio"] = row["throughput_tps"] / row["latency_mean_s"]
                        dump(folder / "validation.json", dict(correct_replicas=n-faults, agreed_payloads=stats[0].valid_blocks,
                                                               ordered_log_checked=bool(details), ordered_ids_checked=True,
                                                               real_crypto=True, completed=True))
                        records.append(row)
                        dump(output / "runs.json", records)
                        summarize(records, output)
                        print(json.dumps(row), flush=True)
        (output / "COMPLETE").write_text("Every requested configuration/repetition completed and passed validation.\n")
    finally:
        subprocess.run(["docker", "network", "rm", Bench.NETWORK_NAME], capture_output=True)


if __name__ == "__main__":
    main()
