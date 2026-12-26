"""Merge completed AWS batch measurements and prepare one offline follow-up plan."""

import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path

from performance.plan import PROTOCOLS, build_plan, write_json
from performance.report import read, require, table

SIZES = (4, 8, 16, 32)


def next_batch(b):
    if b < 20_000:
        return b + 2_000
    if b < 40_000:
        return b + 4_000
    return b + 10_000


def delay_options(root):
    plan = root / "aws" / "plan.json"
    if not plan.exists():
        return {}
    options = read(plan)["options"]
    return {k: options[k] for k in ("zero_delay_ms", "scale_zero_delay") if k in options}


def batch_plan(nodes, b, **delay):
    return build_plan(studies=["batch"], nodes=nodes, batches=[b], reps=3,
                      ell=2, window=5, **delay)


def load_batch(path, plan, baseline):
    meta = read(path / "campaign.json")
    require(meta["mode"] == "aws", f"{path}: expected AWS results")
    for key in ("binary", "generator", "hosts_sha256", "arch", "collector"):
        require(meta[key] == baseline[key], f"{path}: different {key}")
    expected = {c["group"]: c for c in plan["runs"]}
    rows = []
    with (path / "summary.csv").open() as f:
        for row in csv.DictReader(f):
            require(row["completed"] == row["planned"], f"{path}: incomplete report")
            if "batch" not in row["studies"].split(","):
                continue
            require(row["group"] in expected, f"{path}: duplicate or unexpected {row['group']}")
            case = expected.pop(row["group"])
            fields = ("nodes", "protocol", "batch_size", "faults", "rounds", "tx_size")
            require(row["planned"] == str(plan["repetitions"]) and all(row[k] == str(case[k]) for k in fields),
                    f"{path}: mismatched batch settings for {row['group']}")
            require(all(math.isfinite(float(row[k])) for k in ("tps", "latency_s", "tps_sd", "latency_s_sd")),
                    f"{path}: invalid measurement")
            rows.append(row)
    require(not expected, f"{path}: missing batch measurements")
    return rows


def collect(root, sizes=SIZES):
    sizes = tuple(sizes)
    baseline = read(root / "aws" / "campaign.json")
    delay = delay_options(root)
    extra = [p for p in root.glob("batch-*") if p.is_dir() and p.name[6:].isdigit()]
    curves, confirmed = defaultdict(list), {}
    nodes, b = list(sizes), 2000
    for path in [root / "aws", *sorted(extra, key=lambda p: int(p.name[6:]))]:
        require(nodes and path.name == ("aws" if b == 2000 else f"batch-{b}"),
                f"{path}: unexpected batch or missing earlier stage")
        for row in load_batch(path, batch_plan(nodes, b, **delay), baseline):
            key = int(row["nodes"]), row["protocol"]
            points = curves[key]
            if points and key not in confirmed:
                prev = points[-1]
                if (float(row["tps"]) <= float(prev["tps"])
                        and float(row["latency_s"]) > float(prev["latency_s"])):
                    confirmed[key] = b
            points.append(row)
        # Each protocol needs two further measurements, even across a step change.
        nodes = [n for n in nodes if any(
            (n, p) not in confirmed or b < next_batch(next_batch(confirmed[n, p]))
            for p in PROTOCOLS
        )]
        b = next_batch(b)
    return curves, confirmed, nodes, b


def draw(root, curves, sizes=SIZES):
    from performance.plots import STYLES, plt

    sizes = tuple(sizes)
    fig, axes = plt.subplots(2, 2, figsize=(11, 8), layout="constrained")
    for ax, n in zip(axes.flat, sizes):
        for p, (label, color, marker) in STYLES.items():
            rows = curves[n, p]
            ax.errorbar(
                [float(r["tps"]) / 1000 for r in rows], [float(r["latency_s"]) for r in rows],
                xerr=[float(r["tps_sd"]) / 1000 for r in rows], yerr=[float(r["latency_s_sd"]) for r in rows],
                label=label, color=color, marker=marker, capsize=2,
            )
        ax.set(title=f"n = {n}", xlabel="Throughput (kTPS)", ylabel="Mean block latency (s)")
        ax.grid(alpha=0.2)
    for ax in list(axes.flat)[len(sizes):]:
        ax.set_visible(False)
    axes[0, 0].legend()
    for ext in ("png", "pdf"):
        fig.savefig(root / f"tradeoff.{ext}", dpi=200)
    plt.close(fig)


def sweep(root, sizes=SIZES):
    sizes = tuple(sizes)
    curves, confirmed, nodes, b = collect(root, sizes=sizes)
    table(root / "batch-summary.csv", [row for points in curves.values() for row in points])
    draw(root, curves, sizes)
    for n in sizes:
        status = "continue" if n in nodes else "complete"
        print(f"n={n}  {status}  " + "  ".join(f"{p}={confirmed.get((n, p), '-')}" for p in PROTOCOLS))
    if not nodes:
        print("All committee sizes complete.")
        return
    plan = batch_plan(nodes, b, **delay_options(root))
    target = root / f"batch-{b}.json"
    if target.exists():
        require(read(target) == plan, f"{target}: conflicting plan")
    else:
        write_json(target, plan)
    print(f"B={b}  n={nodes}  runs={len(plan['runs'])}  {target}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--nodes", nargs="+", type=int, default=list(SIZES))
    args = parser.parse_args()
    sweep(args.study, sizes=args.nodes)
