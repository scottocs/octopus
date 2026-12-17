"""Recompute tables from replica evidence, including explicit failure counts."""

import csv
import hashlib
import json
import math
import re
from collections import defaultdict
from statistics import mean, stdev

from benchmark.logs import LogParser, ParseError
from local.run_tockowl_comparison import alea_order, percentile, validate_tockowl_phases

from .agreement import agreement_metrics, summarize_metrics
from .plan import active, build_plan, digest


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    return json.loads(path.read_text())


def table(path, rows):
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def check_order(c, d, ids, log):
    p, n, r, q = c["protocol"], c["nodes"], c["rounds"], c["quorum"]
    require(
        d["protocol"].lower() == p and d["quorum"] == q and d["threshold_crypto"],
        "protocol, quorum or real cryptography mismatch",
    )
    require(
        not re.search(r"(rejected|sendErrors)=[1-9]", d.get("control_transport", "")),
        "control transport rejected or failed a message",
    )
    events = d.get("events", {})
    for k in (
        "send_errors",
        "invalid_envelopes",
        "invalid_blocks",
        "invalid_vote_shares",
        "qc_reconstruction_errors",
        "coin_reconstruction_errors",
        "qc_errors",
        "coin_errors",
        "conflicting_decisions",
    ):
        require(not events.get(k), "protocol diagnostics: " + k)
    order = d["order"]
    seq = [x["id"] for x in order]
    first = 1 if p in ("dumbong", "tockowl") else 0
    require(len(ids) == len(seq) and set(seq) == ids, "ordered entries differ from timings")
    require(
        all(first <= i // n < first + r and i % n not in c["silent"] for i in seq),
        "silent or out-of-window payload",
    )
    require(all(x["hash"] for x in order), "missing payload hash")
    canonical = [{"id": x["id"], "hash": x["hash"]} for x in order]
    if p == "octopus":
        require(d["resolved_positions"] == n * r and seq == sorted(ids), "incomplete decision window")
        require(
            not d["root_only_best_case"]
            and (d["ell"], d["producer_space"], d["lookahead"], d["aba_input_zero_delay_ms"])
            == (c["ell"], c["window"], c["lookahead"], c["delay_ms"]),
            "Octopus settings differ",
        )
        hashes = {x["id"]: x["hash"] for x in order}
        canonical = [
            {"id": i, "hash": hashes.get(i, "dummy"), "kind": "normal" if i in ids else "dummy"}
            for i in range(n * r)
        ]
        roots = events["root_true"] + events["root_false"]
        require(
            roots <= r // c["ell"]
            and events["row_aba"] == n * events["root_false"]
            and events["dummy"] == n * r - len(ids),
            "incorrect decision or ABA counts",
        )
        require(not c["faults"] or not events["root_true"], "silent row on optimistic path")
        count = re.search(r"ABA Instance count: (\d+)", log)
        require(count, "missing ABA instance count")
        decided = int(count[1])
        if "agreement_instances" in d:
            # A replica may finish the last positions via peers' FINISH quorums
            # before an internal parent ABA (root/row/refinement) delivers
            # locally, leaving its *_aba start counters smaller by the skipped
            # parent's children. agreement_metrics() validates the full tree.
            require(decided <= d["agreement_instances"], "ABA totals differ from decisions")
        else:
            require(
                decided == roots + events["row_aba"] + events["refinement_aba"],
                "ABA totals differ from decisions",
            )
    elif p == "fin":
        require(all(x["transactions"] == c["batch_size"] for x in order), "wrong FIN payload size")
        counts = [0] * r
        for i in seq:
            counts[i // n] += 1
        require(min(counts) >= q and seq == sorted(ids), "invalid FIN epoch output")
        canonical = [str(x["id"]) + "/" + x["hash"] for x in order]
    elif p == "aleabft":
        require(d["simulated_placeholders"] == 0, "Alea-BFT used a simulated FILL-GAP value")
        require(
            d["queue_size"] == c["queue"] and alea_order(log, ids, n, r) == seq,
            "Alea-BFT queue or delivery mismatch",
        )
    else:
        require(len(ids) == (n - c["faults"]) * r, "incomplete NG payloads")
    encoded = json.dumps(canonical, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == d["ordered_log_hash"], "invalid ordered log digest")


def resources(path, node):
    with path.open() as f:
        rows = list(csv.DictReader(f))
    require(
        len(rows) >= 2 and all(int(x["node_id"]) == node for x in rows),
        "missing or inconsistent resource samples",
    )

    def series(k):
        values = [float(row[k]) for row in rows]
        require(all(math.isfinite(v) and v >= 0 for v in values), "invalid " + k)
        return values

    def delta(k):
        xs = series(k)
        require(xs == sorted(xs), "resource counter reset: " + k)
        return xs[-1] - xs[0]

    return {
        "cpu_mean_pct": mean(series("process_cpu_percent_capacity")[1:]),
        "rss_peak_mib": max(series("rss_bytes")) / 2**20,
        "tx_bytes": delta("net_tx_bytes_total"),
        "rx_bytes": delta("net_rx_bytes_total"),
        "tx_p95_mbps": percentile(series("net_tx_mbps")[1:], 0.95),
        "retransmits": delta("tcp_retransmits_total"),
    }


def check_run(folder, c, remote, *, allow_legacy=False):
    nodes = active(c)
    p, n, r, b = c["protocol"], c["nodes"], c["rounds"], c["batch_size"]
    stats, logs = folder / "stats", folder / "logs"
    if remote:
        host_data = read(folder / "hosts.json")
        for stage in ("before", "after"):
            require(
                set(host_data[stage]) == {str(i) for i in nodes}
                and all(abs(h["offset_ms"]) <= 5 for h in host_data[stage].values()),
                "invalid clock sample",
            )
        require(
            all(abs(h["started"] - host_data["scheduled"]) <= 0.5 for h in host_data["after"].values()),
            "start drift exceeds 500 ms",
        )
    parsed = LogParser.process(
        str(logs),
        str(stats),
        faults=c["faults"],
        protocol=p,
        nodes=n,
        expected_node_ids=nodes,
        max_blocks=len(nodes) * r,
    )
    details, replicas, durations = [], [], []
    # LogParser sorts file names lexically, including node10 before node2.
    for i, ns in zip(sorted(nodes, key=lambda j: f"node{j}"), parsed.node_stats, strict=True):
        log = (logs / f"node-{i}.log").read_text()
        require("protocol completed." in log and "max run time reached" not in log, f"incomplete node{i}")
        ids = {x["dataSN"] for x in ns.blocks}
        d = read(stats / f"node{i}_protocol.json")
        check_order(c, d, ids, log)
        details.append(d)
        times = [[x[k] / 1000 for k in ("broadcast_ms", "wait_ms", "agreement_ms")] for x in ns.blocks]
        require(all(all(math.isfinite(v) and v >= 0 for v in t) for t in times), "invalid timing sample")
        durations.extend(map(sum, times))
        phases = list(map(mean, zip(*times)))
        require(abs(sum(phases) - ns.latency) < 0.000066, "phase sum inconsistent with average latency")
        lo, hi = ns.total_run_time - 0.000051, ns.total_run_time + 0.000051
        require(
            lo * (ns.throughput - 0.0051) <= len(ids) * b <= hi * (ns.throughput + 0.0051),
            "inconsistent transaction count, TPS or time span",
        )
        row = {
            "node_id": i,
            "tps": ns.throughput,
            "latency_s": ns.latency,
            "broadcast_s": phases[0],
            "wait_s": phases[1],
            "agreement_s": phases[2],
        }
        if remote:
            row.update(resources(folder / "resources" / f"node-{i}.csv", i))
        if p == "octopus":
            row.update(d["events"])
        replicas.append(row)
    require(len({d["ordered_log_hash"] for d in details}) == 1, "replica order disagreement")
    if p == "octopus":
        require(
            len({(x["events"]["root_true"], x["events"]["dummy"]) for x in details}) == 1,
            "replica ABA decision totals differ",
        )
    if p == "tockowl":
        validate_tockowl_phases(details, c["quorum"])
    per_proposer = [{"proposer": i, "included": sum(sn % n == i for sn in ids), "offered": r} for i in nodes]
    per_node = {k: mean(row[k] for row in replicas) for k in replicas[0] if k != "node_id"}
    if remote:
        per_node["rss_peak_mib"] = max(row["rss_peak_mib"] for row in replicas)
        for k in ("tx_bytes", "rx_bytes", "retransmits"):
            per_node[k] = sum(row[k] for row in replicas)
        per_node["tx_bytes_per_transaction"] = per_node["tx_bytes"] / (len(ids) * b)
    if p == "octopus":
        roots = per_node["root_true"] + per_node["root_false"]
        per_node.update(
            root_aba=roots,
            fast_path_rate=per_node["root_true"] / roots,
            aba_per_column=(roots + per_node["row_aba"] + per_node["refinement_aba"]) / r,
            dqc_rate=per_node["dummy"] / (n * r),
        )
    per_node.update(
        latency_p95_s=percentile(durations, 0.95),
        payload_blocks=len(ids),
        inclusion=len(ids) / (len(nodes) * r),
        min_proposer_inclusion=min(x["included"] for x in per_proposer) / r,
        tps_per_latency=per_node["tps"] / per_node["latency_s"],
    )
    by_node = {row["node_id"]: d for row, d in zip(replicas, details, strict=True)}
    per_node.update(agreement_metrics(stats, p, n, r, by_node, allow_legacy=allow_legacy))
    return per_node, replicas, per_proposer


def report(out):
    meta, plan = read(out / "campaign.json"), read(out / "plan.json")
    require(meta["plan_sha256"] == digest(out / "plan.json"), "plan was modified")
    require(plan == build_plan(**plan["options"]), "experiment matrix mismatch")
    groups, attempts = defaultdict(list), defaultdict(list)
    runs, nodes, producers, statuses = [], [], [], []
    for c in plan["runs"]:
        key = c["group"]
        groups[key].append(c)
        tags = dict(c, silent=",".join(map(str, c["silent"])), studies=",".join(c["studies"]))
        valid = []
        for folder in sorted((out / c["id"]).glob("attempt-*")):
            state = (
                read(folder / "status.json")
                if (folder / "status.json").exists()
                else {"state": "interrupted"}
            )
            if state["state"] == "complete":
                try:
                    require(
                        read(folder / "case.json") == c and state["binary"] == meta["binary"],
                        "different build or configuration",
                    )
                    values = check_run(
                        folder, c, meta["mode"] == "aws",
                        allow_legacy="benchmark/performance/agreement.py" not in meta.get("collector", {}),
                    )
                    valid.append(values)
                except (
                    ParseError,
                    ValueError,
                    OSError,
                    KeyError,
                    RuntimeError,
                    TypeError,
                    IndexError,
                ) as exc:
                    state = {"state": "invalid", "error": str(exc)}
            statuses.append(dict(id=c["id"], attempt=folder.name, **state))
            attempts[key].append(state["state"])
        if not any((out / c["id"]).glob("attempt-*")):
            statuses.append({"id": c["id"], "state": "pending"})
        require(len(valid) <= 1, "duplicate successful attempt for " + c["id"])
        if valid:
            values, rep, prop = valid[0]
            runs.append({**tags, **values})
            nodes.extend(dict(id=c["id"], **x) for x in rep)
            producers.extend(dict(id=c["id"], **x, inclusion=x["included"] / x["offered"]) for x in prop)
    summary = []
    for group, cases in groups.items():
        c = cases[0]
        rows = [x for x in runs if x["group"] == group]
        summary_row = {k: v for k, v in c.items() if k not in ("rep", "silent", "id", "studies")}
        summary_row.update(
            studies=",".join(c["studies"]),
            planned=len(cases),
            completed=len(rows),
            failed_attempts=sum(s != "complete" for s in attempts[group]),
        )
        if rows:
            agreement = summarize_metrics(rows)
            summary_row.update(agreement)
            for k in sorted(rows[0].keys() - c.keys() - agreement.keys()):
                values = [x[k] for x in rows]
                summary_row[k] = mean(values)
                if k in ("tps", "latency_s", "inclusion", "latency_p95_s"):
                    summary_row[k + "_sd"] = stdev(values) if len(values) > 1 else None
            summary_row["tps_per_latency"] = summary_row["tps"] / summary_row["latency_s"]
        summary.append(summary_row)
    for name, data in (
        ("summary", summary),
        ("runs", runs),
        ("replicas", nodes),
        ("producers", producers),
        ("status", statuses),
    ):
        table(out / (name + ".csv"), data)
    print(f"{len(runs)}/{len(plan['runs'])} validated runs, {len(nodes)} active replicas")
    return len(runs) == len(plan["runs"])
