#!/usr/bin/env python3
import argparse
import csv
import datetime as dt
import os
import time


FIELDS = [
    "timestamp_utc",
    "elapsed_seconds",
    "node_id",
    "region",
    "instance_id",
    "process_pid",
    "system_cpu_percent",
    "process_cpu_cores",
    "process_cpu_percent_capacity",
    "rss_bytes",
    "system_memory_used_bytes",
    "load_1m",
    "net_rx_bytes_total",
    "net_tx_bytes_total",
    "net_rx_mbps",
    "net_tx_mbps",
    "process_disk_read_bytes_total",
    "process_disk_write_bytes_total",
    "tcp_retransmits_total",
    "tcp_established",
]


def _read_key_values(path, separator=":"):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as source:
            for line in source:
                if separator not in line:
                    continue
                key, value = line.split(separator, 1)
                values[key.strip()] = value.strip()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return {}
    return values


def _system_cpu():
    try:
        with open("/proc/stat", "r", encoding="utf-8") as source:
            parts = source.readline().split()
    except OSError:
        return 0, 0
    ticks = [int(value) for value in parts[1:]]
    idle = ticks[3] + (ticks[4] if len(ticks) > 4 else 0)
    return sum(ticks), idle


def _process_cpu_ticks(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as source:
            raw = source.read()
        fields = raw.rsplit(")", 1)[1].split()
        return int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError):
        return None


def _rss_bytes(pid):
    raw = _read_key_values(f"/proc/{pid}/status").get("VmRSS", "0 kB")
    try:
        return int(raw.split()[0]) * 1024
    except (ValueError, IndexError):
        return 0


def _memory_used_bytes():
    values = _read_key_values("/proc/meminfo")

    def kb(name):
        try:
            return int(values.get(name, "0 kB").split()[0])
        except (ValueError, IndexError):
            return 0

    return max(0, kb("MemTotal") - kb("MemAvailable")) * 1024


def _network_totals():
    rx_total = 0
    tx_total = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as source:
            lines = source.readlines()[2:]
    except OSError:
        return 0, 0
    for line in lines:
        if ":" not in line:
            continue
        interface, raw = line.split(":", 1)
        if interface.strip() == "lo":
            continue
        fields = raw.split()
        if len(fields) >= 9:
            rx_total += int(fields[0])
            tx_total += int(fields[8])
    return rx_total, tx_total


def _process_io(pid):
    values = _read_key_values(f"/proc/{pid}/io")
    try:
        return int(values.get("read_bytes", 0)), int(values.get("write_bytes", 0))
    except ValueError:
        return 0, 0


def _tcp_retransmits():
    try:
        with open("/proc/net/snmp", "r", encoding="utf-8") as source:
            lines = [line.split() for line in source if line.startswith("Tcp:")]
        if len(lines) >= 2:
            return int(dict(zip(lines[-2][1:], lines[-1][1:])).get("RetransSegs", 0))
    except (OSError, ValueError):
        pass
    return 0


def _tcp_established():
    count = 0
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", encoding="utf-8") as source:
                for line in source.readlines()[1:]:
                    fields = line.split()
                    if len(fields) > 3 and fields[3] == "01":
                        count += 1
        except OSError:
            continue
    return count


def _load_1m():
    try:
        return os.getloadavg()[0]
    except (AttributeError, OSError):
        return 0.0


def monitor(pid, output, interval, node_id, region, instance_id):
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    cpu_count = max(1, os.cpu_count() or 1)
    clock_ticks = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    started = time.monotonic()
    previous_time = started
    previous_system_total, previous_system_idle = _system_cpu()
    previous_process = _process_cpu_ticks(pid)
    previous_rx, previous_tx = _network_totals()

    with open(output, "w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        while previous_process is not None:
            now = time.monotonic()
            elapsed = max(now - previous_time, 1e-9)
            system_total, system_idle = _system_cpu()
            process_ticks = _process_cpu_ticks(pid)
            if process_ticks is None:
                break
            rx_total, tx_total = _network_totals()
            disk_read, disk_write = _process_io(pid)

            total_delta = system_total - previous_system_total
            idle_delta = system_idle - previous_system_idle
            system_cpu = (
                100.0 * max(0, total_delta - idle_delta) / total_delta
                if total_delta > 0
                else 0.0
            )
            process_cores = max(0, process_ticks - previous_process) / clock_ticks / elapsed
            writer.writerow(
                {
                    "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "elapsed_seconds": f"{now - started:.6f}",
                    "node_id": node_id,
                    "region": region,
                    "instance_id": instance_id,
                    "process_pid": pid,
                    "system_cpu_percent": f"{system_cpu:.6f}",
                    "process_cpu_cores": f"{process_cores:.6f}",
                    "process_cpu_percent_capacity": f"{100.0 * process_cores / cpu_count:.6f}",
                    "rss_bytes": _rss_bytes(pid),
                    "system_memory_used_bytes": _memory_used_bytes(),
                    "load_1m": f"{_load_1m():.6f}",
                    "net_rx_bytes_total": rx_total,
                    "net_tx_bytes_total": tx_total,
                    "net_rx_mbps": f"{max(0, rx_total - previous_rx) * 8 / elapsed / 1_000_000:.6f}",
                    "net_tx_mbps": f"{max(0, tx_total - previous_tx) * 8 / elapsed / 1_000_000:.6f}",
                    "process_disk_read_bytes_total": disk_read,
                    "process_disk_write_bytes_total": disk_write,
                    "tcp_retransmits_total": _tcp_retransmits(),
                    "tcp_established": _tcp_established(),
                }
            )
            target.flush()
            previous_time = now
            previous_system_total, previous_system_idle = system_total, system_idle
            previous_process = process_ticks
            previous_rx, previous_tx = rx_total, tx_total
            time.sleep(max(0.05, interval))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--instance-id", required=True)
    args = parser.parse_args()
    monitor(
        args.pid,
        args.output,
        args.interval,
        args.node_id,
        args.region,
        args.instance_id,
    )


if __name__ == "__main__":
    main()
