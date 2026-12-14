#!/usr/bin/env python3
"""Compare Octopus, Dumbo-NG and FIN under the same Docker WAN profile.
Average replica TPS across all repetitions, including startup and drain."""
import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "benchmark"))
from benchmark.config import DEFAULT_OCTOPUS_WIDTH, DEFAULT_OCTOPUS_WINDOW
from benchmark.docker_local import DockerLocalBench
from benchmark.logs import LogParser
from benchmark.utils import PathMaker

PROTOCOLS = ("octopus", "dumbong", "fin")
REGIONS = ("us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1")


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def csv_write(path, rows):
    if not rows:
        return
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def percentile(values, p):
    values = sorted(values)
    pos = (len(values) - 1) * p
    lo, hi = math.floor(pos), math.ceil(pos)
    return values[lo] + (values[hi] - values[lo]) * (pos - lo)


def summarize(records, output):
    rows = []
    for n, batch, protocol in sorted({(r["nodes"], r["batch_size"], r["protocol"]) for r in records}):
        group = [r for r in records if (r["nodes"], r["batch_size"], r["protocol"]) == (n, batch, protocol)]
        row = dict(nodes=n, batch_size=batch, protocol=protocol, repetitions=len(group))
        for name in ("throughput_tps", "latency_mean_s", "latency_p50_s", "latency_p95_s", "latency_p99_s", "payload_fraction", "alignment_mean_s", "switches_mean"):
            vals = [r[name] for r in group]
            row[name] = statistics.mean(vals)
            row[name + "_sd"] = statistics.stdev(vals) if len(vals) > 1 else 0.0
        rows.append(row)
    csv_write(output / "runs.csv", records)
    csv_write(output / "summary.csv", rows)
    text = ["# FIN / Octopus / Dumbo-NG", "", "Same Docker runtime base, real cryptography, per-node CPU/memory and WAN profile. Per-run build provenance is recorded. Finite saturated batches including startup and drain; not peak-throughput claims. No outlier removal.", "", "| Nodes | Batch | Protocol | Runs | TPS (mean ± SD) | Mean latency (s) | P95 latency (s) | Delivered fraction |", "|---:|---:|---|---:|---:|---:|---:|---:|"]
    for r in rows:
        text.append(f'| {r["nodes"]} | {r["batch_size"]} | {r["protocol"]} | {r["repetitions"]} | {r["throughput_tps"]:.1f} ± {r["throughput_tps_sd"]:.1f} | {r["latency_mean_s"]:.4f} | {r["latency_p95_s"]:.4f} | {r["payload_fraction"]:.3f} |')
    (output / "REPORT.md").write_text("\n".join(text) + "\n")


def validate(folder, protocol, n, batch, rounds):
    sets, hashes, details = [], [], []
    import yaml
    provenance = folder / "container-provenance.json"
    if provenance.exists():
        for container in json.loads(provenance.read_text()):
            if container["State"].get("OOMKilled"):
                raise ValueError("container OOM: the run is not a valid performance sample")
            if container["HostConfig"]["NanoCpus"] != 1_000_000_000 or container["HostConfig"]["Memory"] != 1_073_741_824:
                raise ValueError("container resource limits differ")
    for i in range(n):
        conf = yaml.safe_load((folder / "config" / f"node{i}_0.yaml").read_text())
        if conf["protocol"] != protocol or conf["batch_size"] != batch or conf["round"] != rounds or not conf["use_threshold_crypto"] or conf["is_faulty"]:
            raise ValueError("configuration mismatch")
        log = (folder / "logs" / f"node-{i}.log").read_text()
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
        if len(ids) != len(blocks):
            raise ValueError("duplicate committed payload IDs")
        sets.append(ids)
        if protocol in ("octopus", "dumbong", "fin"):
            d = json.loads((folder / "stats" / f"node{i}_protocol.json").read_text())
            if d["quorum"] != n - (n - 1) // 3 or not d["threshold_crypto"]:
                raise ValueError("wrong quorum or simulated crypto")
            import re
            if any(int(v) for _,v in re.findall(r"(rejected|sendErrors)=(\d+)",d.get("control_transport",""))):
                raise ValueError("runtime control transport rejected or failed a message")
            events = d.get("events", {})
            if any(events.get(k, 0) for k in ("send_errors", "invalid_envelopes", "invalid_blocks", "invalid_vote_shares", "qc_reconstruction_errors", "coin_reconstruction_errors")):
                raise ValueError(f"protocol validation errors: {events}")
            order = d["order"]
            if len(order) != len(ids) or frozenset(x["id"] for x in order) != ids:
                raise ValueError("ordered log differs from measured commits")
            import hashlib
            if protocol == "octopus":
                if d["resolved_positions"] != n * rounds or [x["id"] for x in order] != sorted(ids):
                    raise ValueError("Octopus did not export the exact ordered resolution window")
                lookup = {x["id"]: x for x in order}
                committed = [dict(id=k, hash=lookup[k]["hash"], kind="normal") if k in lookup
                             else dict(id=k, hash="dummy", kind="dummy") for k in range(n * rounds)]
            elif protocol == "dumbong":
                committed = [dict(id=x["id"], hash=x["hash"]) for x in order]
            else:
                committed = [str(x["id"]) + "/" + x["hash"] for x in order]
            expected_hash = hashlib.sha256(json.dumps(committed, separators=(",", ":")).encode()).hexdigest()
            if expected_hash != d["ordered_log_hash"]:
                raise ValueError("ordered-log hash does not bind the exported sequence")
            hashes.append(expected_hash)
            details.append(d)
    if len(set(sets)) != 1 or (hashes and len(set(hashes)) != 1):
        raise ValueError("replicas disagree on committed set or ordered payload log")
    if protocol == "dumbong" and len(sets[0]) != n * rounds:
        raise ValueError("missing required finite-workload payloads")
    if protocol == "fin" and len(sets[0]) < (n - (n - 1) // 3) * rounds:
        raise ValueError("FIN ACS output validity failed")
    return details


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--topology", required=True, type=Path)
    p.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=PROTOCOLS)
    p.add_argument("--nodes", nargs="+", type=int, default=[4, 8, 12, 16])
    p.add_argument("--batch-sizes", nargs="+", type=int, default=[500, 1000])
    p.add_argument("--rounds", type=int, default=30)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--base-image", default="octopus-runtime:local")
    p.add_argument("--bandwidth", default="none", help="per-node egress rate or none")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--import-baselines", type=Path, help="Reuse validated Octopus/Dumbo-NG/FIN runs only if all unchanged Go sources are identical")
    p.add_argument("--changed-protocol",choices=PROTOCOLS,default="octopus",help="Protocol excluded from validated run imports; every other Go file must match")
    args = p.parse_args()
    bandwidth = "" if args.bandwidth.lower() == "none" else args.bandwidth
    if args.import_baselines:
        args.import_baselines = args.import_baselines.resolve()
    output, topology = args.output.resolve(), args.topology.resolve()
    output.mkdir(parents=True, exist_ok=True)
    info = json.loads(command(["docker", "info", "--format", "{{json .}}"], capture_output=True).stdout)
    if info["Architecture"] not in ("aarch64", "arm64"):
        raise ValueError("this campaign expects native Linux ARM64, not emulation")
    binary = output / "octopus-node"
    env = os.environ.copy()
    env.update(GOOS="linux", GOARCH="arm64", CGO_ENABLED="0")
    command(["go", "build", "-o", str(binary), "."], cwd=PROJECT, env=env)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    if args.resume:
        metadata = json.loads((output / "metadata.json").read_text())
        if metadata.get("bandwidth") != bandwidth:
            raise ValueError("bandwidth differs from the existing campaign")
        if metadata["binary_sha256"] != binary_hash:
            raise ValueError("source changed: start a new campaign instead of mixing binaries")
    else:
        metadata = dict(nodes=args.nodes, batch_sizes=args.batch_sizes, protocols=args.protocols, rounds=args.rounds, runs=args.runs,
                        tx_size=250, faults=0, threshold_crypto=True,
                        octopus_batch_width=DEFAULT_OCTOPUS_WIDTH, octopus_producer_space=DEFAULT_OCTOPUS_WINDOW, application_cbc_pacing=False,
                        cpus_per_node=1, memory_per_node="1g", go_memory_limit="256MiB", bandwidth=bandwidth,
                        wait_seconds=10, image_base=args.base_image, binary_sha256=binary_hash,
                        topology_sha256=hashlib.sha256(topology.read_bytes()).hexdigest(),
                        started_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                        docker=dict(architecture=info["Architecture"], cpus=info["NCPU"], memory_bytes=info["MemTotal"], version=info["ServerVersion"]),
                        source_commit=command(["git", "rev-parse", "HEAD"], cwd=PROJECT, capture_output=True).stdout.strip(),
                        source_status=command(["git", "status", "--porcelain"], cwd=PROJECT, capture_output=True).stdout,
                        metric="Per-replica actual delivered payload batches * batch size; mean of replica TPS, never sum. All startup/drain included. All replicas retained.",
                        profile="FIN CT-RBC + Fig.5 WRBC + Pisa RABA. Authenticated channels and real TBLS coins.")
        metadata["control_transport"] = dict(batch_limit=64, max_item_bytes=16384, coalescing_us=200, ingress_capacity=8192,
            authentication="one ED25519 signature per batch; every inner sender bound to envelope; independent per-instance quorum accounting",
            destinations="independent retry mailboxes; pending control metadata retained for finite workload; no unavailable peer blocks other destinations",
            protocols="Octopus/Alea Cobalt ABA; Dumbo-NG MVBA control + election shares; FIN ABA/coin control",coin_share_once=True)
        metadata["wire_codec"] = "Shared msgpack binary codec; JSON only for canonical hashes/authentication and result files"
        metadata["partial_verification"] = "Sender/index admission binding; cryptographic validation and invalid-share filtering by the existing shared recovery backend"
        dump(output / "metadata.json", metadata)
        shutil.copy2(topology, output / "topology.csv")
        manifest = {str(f.relative_to(PROJECT)): hashlib.sha256(f.read_bytes()).hexdigest()
                    for f in PROJECT.rglob("*.go") if "archive" not in f.parts and ".git" not in f.parts}
        dump(output / "source-sha256.json", manifest)
        source = output / "source"
        for name in [*manifest, "go.mod", "go.sum", "benchmark/benchmark/config.py", "benchmark/benchmark/utils.py", "benchmark/benchmark/docker_local.py", "benchmark/benchmark/logs.py", "benchmark/docker/local-entrypoint.sh", "benchmark/local/run_protocol_comparison.py"]:
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PROJECT / name, dest)
    stamp = hashlib.sha256(str(output).encode()).hexdigest()[:12]
    image = "octopus-comparison:" + binary_hash[:12]
    stage = output / "image"
    stage.mkdir(exist_ok=True)
    shutil.copy2(binary, stage / "octopus-node")
    shutil.copy2(PROJECT / "benchmark/docker/local-entrypoint.sh", stage / "entrypoint.sh")
    (stage / "Dockerfile").write_text(f"FROM {args.base_image}\nCOPY octopus-node /usr/local/bin/octopus-node\nCOPY entrypoint.sh /usr/local/bin/octopus-local-entrypoint\nRUN chmod +x /usr/local/bin/octopus-node /usr/local/bin/octopus-local-entrypoint\nENV GOMEMLIMIT=256MiB\nENTRYPOINT [\"/usr/local/bin/octopus-local-entrypoint\"]\n")
    command(["docker", "build", "--platform", "linux/arm64", "-t", image, str(stage)], stdout=subprocess.DEVNULL)
    dump(output / "image-provenance.json", json.loads(command(["docker", "image", "inspect", image], capture_output=True).stdout)[0])
    runtime = output / "raw"
    runtime.mkdir(exist_ok=True)
    PathMaker.download_path = staticmethod(lambda: str(runtime))
    class Bench(DockerLocalBench):
        WAN8_REGIONS = REGIONS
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
            deadline = time.monotonic() + 12
            while self.last_completed_early and self._running_containers(containers) and time.monotonic() < deadline:
                time.sleep(.25)
            super()._stop_containers(containers)
    os.chdir(PROJECT / "benchmark")
    records = json.loads((output / "runs.json").read_text()) if args.resume and (output / "runs.json").exists() else []
    if args.import_baselines:
        if args.resume or records:
            raise ValueError("baseline import is only supported when creating a new campaign")
        origin = args.import_baselines.resolve()
        old_meta = json.loads((origin / "metadata.json").read_text())
        old_sources = json.loads((origin / "source-sha256.json").read_text())
        new_sources = json.loads((output / "source-sha256.json").read_text())
        shared = lambda d: {k:v for k,v in d.items() if not k.startswith(args.changed_protocol+"/")}
        if shared(old_sources) != shared(new_sources):
            raise ValueError("cannot reuse cases: shared or unchanged-protocol Go sources changed")
        for key in ("rounds", "tx_size", "faults", "threshold_crypto", "octopus_batch_width", "octopus_producer_space", "application_cbc_pacing", "cpus_per_node", "memory_per_node", "go_memory_limit", "bandwidth", "wait_seconds", "image_base", "topology_sha256", "docker", "control_transport"):
            if old_meta.get(key) != metadata.get(key):
                raise ValueError(f"baseline settings differ: {key}")
        for previous in json.loads((origin / "runs.json").read_text()):
            if previous["protocol"] == args.changed_protocol or previous["protocol"] not in args.protocols:
                continue
            if previous["nodes"] not in args.nodes or previous["batch_size"] not in args.batch_sizes or previous["repetition"] > args.runs:
                continue
            folder = origin / "raw" / previous["protocol"] / previous["config_name"]
            validate(folder, previous["protocol"], previous["nodes"], previous["batch_size"], args.rounds)
            shutil.copytree(folder, runtime / previous["protocol"] / previous["config_name"])
            row = dict(previous, binary_sha256=old_meta["binary_sha256"], source_provenance="validated unchanged implementation", origin_campaign=str(origin))
            records.append(row)
        provenance = output / "baseline-provenance"
        provenance.mkdir()
        for name in ("metadata.json", "source-sha256.json", "image-provenance.json", "octopus-node", "build-info.txt"):
            if (origin / name).exists(): shutil.copy2(origin / name, provenance / name)
        metadata["imported_baselines"] = dict(origin=str(origin), cases=len(records), original_binary_sha256=old_meta["binary_sha256"], changed_protocol=args.changed_protocol, check="All shared and unchanged-protocol Go sources identical; same Docker resources, topology, workload, control optimizations and runtime base; all imported cases revalidated")
        dump(output / "metadata.json", metadata)
        dump(output / "runs.json", records)
        summarize(records, output)
        print(f"Imported {len(records)} revalidated unchanged optimized cases; all {args.changed_protocol} cases will be rerun", flush=True)
    completed = {(r["nodes"], r["batch_size"], r["protocol"], r["repetition"]) for r in records}
    try:
        for rep in range(1, args.runs + 1):
            protocols = list(args.protocols)
            protocols = protocols[(rep - 1) % len(protocols):] + protocols[:(rep - 1) % len(protocols)]
            if rep % 2 == 0:
                protocols.reverse()
            for n in args.nodes:
                for batch in args.batch_sizes:
                    for protocol in protocols:
                        if (n, batch, protocol, rep) in completed:
                            continue
                        print(f"RUN rep={rep} n={n} batch={batch} protocol={protocol}", flush=True)
                        params = dict(nodes=n, tx_size=250, faults=0, duration=args.timeout, runs=1, protocol=protocol,
                                      batch_size=batch, round=args.rounds, log_level=3, aba_row_threshold=DEFAULT_OCTOPUS_WIDTH if protocol == "octopus" else 1,
                                      producer_space=DEFAULT_OCTOPUS_WINDOW,
                                      use_threshold_crypto=True)
                        sim = dict(topology_csvs=[str(topology)], intra_region_rtt_ms=1, intra_region_jitter_ms=0,
                                   bandwidth=bandwidth, cpus="1", memory="1g", wait_seconds=10, max_run_seconds=args.timeout - 15,
                                   resource_sample_interval=5, run_label=f"r{rep}")
                        bench = Bench(params, sim)
                        result = bench.run()
                        folder = Path(PathMaker.benchmark_path(protocol, bench.config_name))
                        details = validate(folder, protocol, n, batch, args.rounds)
                        stats = result.node_stats
                        latency = [sum(b[k] for k in ("broadcast_ms", "wait_ms", "agreement_ms")) / 1000 for ns in stats for b in ns.blocks]
                        switches = [d.get("events", {}).get("completed_switches", 0) for d in details]
                        align = [d.get("events", {}).get("height_alignment_ns", 0) / 1e9 / max(d.get("events", {}).get("completed_switches", 0), 1) for d in details]
                        row = dict(nodes=n, batch_size=batch, protocol=protocol, repetition=rep,
                                   throughput_tps=statistics.mean(s.throughput for s in stats),
                                   latency_mean_s=statistics.mean(s.latency for s in stats),
                                   latency_p50_s=percentile(latency, .5), latency_p95_s=percentile(latency, .95), latency_p99_s=percentile(latency, .99),
                                   payload_blocks=stats[0].valid_blocks, payload_fraction=stats[0].valid_blocks / (n * args.rounds),
                                   switches_mean=statistics.mean(switches) if switches else 0,
                                   alignment_mean_s=statistics.mean(align) if align else 0,
                                   config_name=bench.config_name, binary_sha256=binary_hash, source_provenance="current source", origin_campaign=str(output))
                        dump(folder / "validation.json", dict(correct_replicas=n, agreed_payloads=stats[0].valid_blocks,
                                                               ordered_log_checked=bool(details), real_crypto=True, completed=True))
                        records.append(row)
                        dump(output / "runs.json", records)
                        summarize(records, output)
                        print(json.dumps(row), flush=True)
        (output / "COMPLETE").write_text("Every requested configuration/repetition completed and passed validation.\n")
    finally:
        subprocess.run(["docker", "network", "rm", Bench.NETWORK_NAME], capture_output=True)


if __name__ == "__main__":
    main()
