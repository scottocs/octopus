#!/usr/bin/env python3
import argparse
import os
import signal
import subprocess
import sys
import threading
import time

from resource_monitor import monitor


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--start-at", type=float, required=True)
    parser.add_argument("--pid-file", required=True)
    parser.add_argument("--resource-output", required=True)
    parser.add_argument("--sample-interval", type=float, default=1.0)
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--instance-id", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        parser.error("node command is required after --")

    while time.time() < args.start_at:
        time.sleep(min(0.1, args.start_at - time.time()))

    process = subprocess.Popen(command)
    os.makedirs(os.path.dirname(os.path.abspath(args.pid_file)), exist_ok=True)
    with open(args.pid_file, "w", encoding="utf-8") as target:
        target.write(str(process.pid))

    def terminate(_signum, _frame):
        if process.poll() is None:
            process.terminate()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    monitor_thread = threading.Thread(
        target=monitor,
        args=(
            process.pid,
            args.resource_output,
            args.sample_interval,
            args.node_id,
            args.region,
            args.instance_id,
        ),
        daemon=True,
    )
    monitor_thread.start()
    return_code = process.wait()
    monitor_thread.join(timeout=max(2.0, args.sample_interval * 2))
    raise SystemExit(return_code)


if __name__ == "__main__":
    main()
