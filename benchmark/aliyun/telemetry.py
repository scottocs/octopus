import csv
import math
from pathlib import Path
from statistics import mean


def _percentile(values, percentile):
    values = sorted(values)
    if not values:
        return 0.0
    index = (len(values) - 1) * percentile / 100.0
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return values[lower]
    return values[lower] + (values[upper] - values[lower]) * (index - lower)


def _numbers(rows, field):
    values = []
    for row in rows:
        try:
            values.append(float(row[field]))
        except (KeyError, TypeError, ValueError):
            continue
    return values


def summarize_resources(resource_dir):
    resource_dir = Path(resource_dir)
    records = []
    series = {}
    for filename in sorted(resource_dir.glob("node-*.csv")):
        with open(filename, "r", encoding="utf-8", newline="") as source:
            rows = list(csv.DictReader(source))
        if not rows:
            continue
        node_id = rows[0].get("node_id", filename.stem)
        series[str(node_id)] = rows
        cpu = _numbers(rows, "process_cpu_percent_capacity")
        system_cpu = _numbers(rows, "system_cpu_percent")
        tx = _numbers(rows, "net_tx_mbps")
        rx = _numbers(rows, "net_rx_mbps")
        rss = _numbers(rows, "rss_bytes")
        tx_total = _numbers(rows, "net_tx_bytes_total")
        rx_total = _numbers(rows, "net_rx_bytes_total")
        retrans = _numbers(rows, "tcp_retransmits_total")
        records.append(
            {
                "node_id": node_id,
                "region": rows[0].get("region", ""),
                "instance_id": rows[0].get("instance_id", ""),
                "samples": len(rows),
                "process_cpu_mean_percent": mean(cpu) if cpu else 0,
                "process_cpu_p95_percent": _percentile(cpu, 95),
                "process_cpu_max_percent": max(cpu, default=0),
                "system_cpu_mean_percent": mean(system_cpu) if system_cpu else 0,
                "system_cpu_p95_percent": _percentile(system_cpu, 95),
                "tx_mean_mbps": mean(tx) if tx else 0,
                "tx_p95_mbps": _percentile(tx, 95),
                "tx_max_mbps": max(tx, default=0),
                "rx_mean_mbps": mean(rx) if rx else 0,
                "rx_p95_mbps": _percentile(rx, 95),
                "rx_max_mbps": max(rx, default=0),
                "tx_gib": (max(tx_total) - min(tx_total)) / (1024 ** 3) if tx_total else 0,
                "rx_gib": (max(rx_total) - min(rx_total)) / (1024 ** 3) if rx_total else 0,
                "max_rss_mib": max(rss, default=0) / (1024 ** 2),
                "tcp_retransmits_delta": (
                    max(retrans) - min(retrans) if retrans else 0
                ),
            }
        )

    summary_file = resource_dir / "summary.csv"
    if records:
        with open(summary_file, "w", encoding="utf-8", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records)
        _plot_series(resource_dir, series)
    return records


def _plot_series(resource_dir, series):
    if not series:
        return
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        return

    plots = (
        ("process_cpu_percent_capacity", "Process CPU (% of 2-vCPU capacity)", "cpu-timeseries.png"),
        ("net_tx_mbps", "Outbound throughput (Mbps)", "network-tx-timeseries.png"),
        ("net_rx_mbps", "Inbound throughput (Mbps)", "network-rx-timeseries.png"),
        ("rss_bytes", "Process RSS (MiB)", "memory-timeseries.png"),
    )
    for field, ylabel, filename in plots:
        fig, axis = plt.subplots(figsize=(9, 4.5))
        for node_id, rows in series.items():
            x = _numbers(rows, "elapsed_seconds")
            y = _numbers(rows, field)
            if field == "rss_bytes":
                y = [value / (1024 ** 2) for value in y]
            count = min(len(x), len(y))
            if count:
                axis.plot(x[:count], y[:count], label=f"node{node_id}", linewidth=1)
        axis.set_xlabel("Elapsed time (s)")
        axis.set_ylabel(ylabel)
        axis.grid(True, alpha=0.25)
        axis.legend(ncol=4, fontsize=8)
        fig.tight_layout()
        fig.savefig(resource_dir / filename, dpi=160)
        plt.close(fig)
