"""Standalone Linux worker. Requires only Python's standard library."""

import argparse
import csv
import os
import signal
import subprocess
import time
from pathlib import Path


def network():
    # Count all non-loopback interfaces on the dedicated EC2 host.
    rx = tx = 0
    for row in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, values = row.split(":", 1)
        if name.strip() != "lo":
            fields = values.split()
            rx += int(fields[0])
            tx += int(fields[8])
    tcp = [
        line.split() for line in Path("/proc/net/snmp").read_text().splitlines() if line.startswith("Tcp:")
    ]
    return rx, tx, int(tcp[1][tcp[0].index("RetransSegs")])


def process_usage(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    seconds = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
    return seconds, int(stat[21]) * os.sysconf("SC_PAGE_SIZE")


def monitor(node, proc, timeout):
    total_cores = len(os.sched_getaffinity(0))
    previous, last_cpu, last_tx = None, 0, 0
    deadline = time.monotonic() + timeout
    with open(f"node-{node}.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "node_id",
                "unix_time_s",
                "process_cpu_percent_capacity",
                "rss_bytes",
                "net_rx_bytes_total",
                "net_tx_bytes_total",
                "net_tx_mbps",
                "tcp_retransmits_total",
            ]
        )
        while True:
            now = time.monotonic()
            if now >= deadline:
                raise TimeoutError("replica deadline exceeded")
            rx, tx, retrans = network()
            try:
                cpu, rss = process_usage(proc.pid)
            except (FileNotFoundError, ProcessLookupError):
                return proc.wait()
            seconds = now - previous if previous is not None else 0
            writer.writerow(
                [
                    node,
                    time.time(),
                    (cpu - last_cpu) * 100 / seconds / total_cores if seconds else 0,
                    rss,
                    rx,
                    tx,
                    (tx - last_tx) * 8e-6 / seconds if seconds else 0,
                    retrans,
                ]
            )
            f.flush()
            previous, last_cpu, last_tx = now, cpu, tx
            try:
                return proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--start", type=float, required=True)
    parser.add_argument("--node", type=int, required=True)
    parser.add_argument("--timeout", type=int, required=True)
    args = parser.parse_args()

    def interrupt(*_):
        raise SystemExit(1)

    signal.signal(signal.SIGHUP, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    time.sleep(max(0, args.start - time.time()))
    Path("start.txt").write_text(f"{time.time()}\n")
    proc = subprocess.Popen(
        [
            "../octopus-node",
            "--config",
            "config.yaml",
            "--stats-dir",
            "stats",
            "--wait-seconds",
            "10",
            "--shutdown-grace-seconds",
            "10",
            "--max-run-seconds",
            str(args.timeout),
        ]
    )
    try:
        return monitor(args.node, proc, args.timeout + 20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
