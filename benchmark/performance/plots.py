"""Paper graphics use the same validated records as summary.csv."""

import csv
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

STYLES = {
    "octopus": ("Octopus", "#006E65", "o"),
    "dumbong": ("Dumbo-NG", "#3660AF", "s"),
    "tockowl": ("TockOwl-NG", "#A24715", "^"),
    "fin": ("FIN", "#714C94", "D"),
    "aleabft": ("Alea-BFT", "#525F69", "v"),
}
SCALE = (("tps", "Throughput (kTPS)", 0.001), ("latency_s", "Mean latency (s)", 1))


def plot(out):
    with (out / "summary.csv").open() as f:
        rows = list(csv.DictReader(f))
    path = out / "figures"
    path.mkdir(exist_ok=True)
    local = json.loads((out / "campaign.json").read_text())["mode"] == "local"
    plt.rcParams.update(
        {
            "font.size": 9,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "pdf.fonttype": 42,
            "axes.titleweight": "bold",
            "legend.frameon": False,
        }
    )

    def save(fig, name, handles=None):
        if handles:
            fig.legend(handles=handles, loc="upper center", ncol=len(handles))
            fig.tight_layout(rect=(0, 0, 1, 0.935))
        else:
            fig.tight_layout()
        if local:
            fig.text(0.995, 0.005, "LOOPBACK  /  VALIDATION ONLY", ha="right", color="#9d3930", fontsize=7)
        for ext in ("pdf", "png"):
            fig.savefig(path / f"{name}.{ext}", bbox_inches="tight", dpi=220)
        plt.close(fig)

    def family(name):
        return [x for x in rows if name in x["studies"].split(",")]

    def lines(name, panels, xkey, xlabel, metrics=SCALE):
        panels = [(title, data) for title, data in panels if data]
        if not panels:
            return
        fig, axes = plt.subplots(
            len(metrics), len(panels), squeeze=False, figsize=(max(5, 3.3 * len(panels)), 2.45 * len(metrics))
        )
        handles = {}
        for j, (title, data) in enumerate(panels):
            for k, (field, ylabel, scale) in enumerate(metrics):
                ax = axes[k, j]
                for p, (label, color, marker) in STYLES.items():
                    group = sorted((x for x in data if x["protocol"] == p), key=lambda x: int(x[xkey]))
                    if not group:
                        continue
                    xx = [int(x[xkey]) for x in group]
                    yy = [float(x[field]) * scale for x in group]
                    errors = [float(x.get(field + "_sd") or 0) * scale for x in group]
                    # The trade-off curve connects points in increasing block size.
                    if name == "tradeoff":
                        xx = [float(x["tps"]) / 1000 for x in group]
                    handles[p] = ax.errorbar(
                        xx,
                        yy,
                        yerr=errors if any(errors) else None,
                        label=label,
                        color=color,
                        marker=marker,
                        ms=4,
                        lw=1.5,
                        capsize=2,
                    )
                if k == 0:
                    ax.set_title(title)
                if xkey == "nodes":
                    ax.set_xscale("log", base=2)
                    if len({x["nodes"] for x in data}) == 1:
                        x = int(data[0]["nodes"])
                        ax.set_xlim(x / 1.4, x * 1.4)
                if name != "tradeoff":
                    ticks = sorted({int(x[xkey]) for x in data})
                    ax.set_xticks(ticks, list(map(str, ticks)))
                if k == len(metrics) - 1:
                    ax.set_xlabel(xlabel)
                ax.set_ylabel(ylabel)
                ax.set_ylim(bottom=0)
                ax.grid(axis="y", alpha=0.22)
        save(fig, name, list(handles.values()))

    def split(tag):
        data = family(tag)
        return [
            (f"n = {n}", [x for x in data if int(x["nodes"]) == n])
            for n in sorted({int(x["nodes"]) for x in data})
        ]

    lines("batch", split("batch"), "batch_size", "Transactions per block")
    lines("tradeoff", split("batch"), "batch_size", "Throughput (kTPS)", SCALE[1:])
    lines("faults", split("faults"), "faults", "Silent replicas")
    scale = family("scale")
    panels = [("No faults", [x for x in scale if int(x["faults"]) == 0])]
    single = [x for x in scale if int(x["faults"]) == 1]
    # At n=4 a single silent replica is already the maximum.
    if any((int(x["nodes"]) - 1) // 3 > 1 for x in single):
        panels.append(("One silent replica", single))
    maximum = [x for x in scale if int(x["faults"]) == (int(x["nodes"]) - 1) // 3]
    panels.append(("Maximum silent faults", maximum))
    lines("scale", panels, "nodes", "Committee size")
    lines(
        "inclusion-tail",
        panels,
        "nodes",
        "Committee size",
        (("inclusion", "Active block inclusion (%)", 100), ("latency_p95_s", "P95 latency (s)", 1)),
    )
    lines(
        "aba",
        [(t, [x for x in group if x["protocol"] == "octopus"]) for t, group in panels],
        "nodes",
        "Committee size",
        (("fast_path_rate", "Root decision 1 (%)", 100), ("aba_per_column", "ABA instances per column", 1)),
    )
    if not local:
        lines(
            "resources",
            panels,
            "nodes",
            "Committee size",
            (
                ("cpu_mean_pct", "CPU capacity (%)", 1),
                ("rss_peak_mib", "Peak RSS (MiB)", 1),
                ("tx_bytes_per_transaction", "Egress (KiB / tx)", 1 / 1024),
            ),
        )

    sizes = sorted({int(x["nodes"]) for x in scale if int(x["nodes"]) in (8, 16, 32)})
    if sizes:
        phases = [
            ("broadcast_s", "Broadcast", "#3B609F"),
            ("wait_s", "Waiting", "#E0A34D"),
            ("agreement_s", "Agreement to delivery", "#148577"),
        ]
        fig, axes = plt.subplots(2, len(sizes), squeeze=False, figsize=(max(5, 3.45 * len(sizes)), 5.6))
        for j, n in enumerate(sizes):
            for i, s in enumerate((0, (n - 1) // 3)):
                ax = axes[i, j]
                selected = {x["protocol"]: x for x in scale if (int(x["nodes"]), int(x["faults"])) == (n, s)}
                labels = [p for p in STYLES if p in selected]
                bottom = [0.0] * len(labels)
                for field, _, color in phases:
                    values = [float(selected[p][field]) for p in labels]
                    ax.barh(range(len(labels)), values, left=bottom, color=color, height=0.62)
                    bottom = [a + b for a, b in zip(bottom, values)]
                ax.set_yticks(range(len(labels)), [STYLES[p][0] for p in labels])
                ax.invert_yaxis()
                ax.set_title(f"n = {n}   ·   s = {s}")
                ax.set_xlabel("Mean latency (s)")
        save(fig, "breakdown", [Patch(color=col, label=label) for _, label, col in phases])

    for name, xkey, ykey, xlabel, ylabel in (
        ("sensitivity", "window", "ell", "Producer window L", "Batch width ℓ"),
        ("ablation", "delay_ms", "lookahead", "Grace period (ms)", "Look-ahead columns"),
    ):
        data = family(name)
        if not data:
            continue
        sizes = sorted({int(x["nodes"]) for x in data})
        for field, title, factor in SCALE:
            fig, axes = plt.subplots(2, len(sizes), squeeze=False, figsize=(max(4, 3 * len(sizes)), 5.5))
            for j, n in enumerate(sizes):
                for i, s in enumerate((0, (n - 1) // 3)):
                    ax = axes[i, j]
                    grid = {
                        (int(x[xkey]), int(x[ykey])): float(x[field]) * factor
                        for x in data
                        if (int(x["nodes"]), int(x["faults"])) == (n, s)
                    }
                    xx, yy = [sorted({p[a] for p in grid}) for a in (0, 1)]
                    ax.imshow(
                        [[grid[x, y] for x in xx] for y in yy],
                        cmap="Blues" if field == "tps" else "Oranges",
                        vmin=0,
                        vmax=max(grid.values()),
                        aspect="auto",
                    )
                    for ix, x in enumerate(xx):
                        for iy, y in enumerate(yy):
                            v = grid[x, y]
                            ax.text(
                                ix,
                                iy,
                                f"{v:.2f}",
                                ha="center",
                                va="center",
                                color="white" if v > 0.63 * max(grid.values()) else "#152432",
                            )
                    ax.set_xticks(range(len(xx)), xx)
                    ax.set_yticks(range(len(yy)), yy)
                    ax.set_title(f"n = {n}   ·   s = {s}")
                    ax.set_xlabel(xlabel)
                    if j == 0:
                        ax.set_ylabel(ylabel)
            fig.suptitle(title + "   ·   colors normalized per panel")
            save(fig, name + "-" + field)
