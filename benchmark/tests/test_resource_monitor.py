import csv
import io
import subprocess
import sys
import threading

import pytest

from aliyun.remote import resource_monitor


def test_process_cpu_ticks_handles_parenthesized_process_names(monkeypatch):
    # Fields after the closing ')' start at proc(5)'s field 3 (state).  utime
    # and stime are therefore offsets 11 and 12 in this tail.
    fake_stat = "5 (octopus worker) S 1 2 3 4 5 6 7 8 9 10 120 30 0 0"
    monkeypatch.setattr("builtins.open", lambda *args, **kwargs: io.StringIO(fake_stat))

    assert resource_monitor._process_cpu_ticks(5) == 150


@pytest.mark.skipif(sys.platform != "linux", reason="remote monitor reads Linux /proc")
def test_resource_monitor_records_numeric_cpu_and_network(tmp_path):
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(0.35)"]
    )
    output = tmp_path / "node-0.csv"
    # Reap the child while sampling, as the remote launcher does.
    monitor = threading.Thread(
        target=resource_monitor.monitor,
        args=(process.pid, output, 0.05, "0", "test-region", "i-test"),
        daemon=True,
    )
    monitor.start()
    assert process.wait(timeout=2) == 0
    monitor.join(timeout=2)
    assert not monitor.is_alive()

    with open(output, "r", encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))

    assert len(rows) >= 2
    assert all(float(row["process_cpu_percent_capacity"]) >= 0 for row in rows)
    assert all(float(row["net_tx_mbps"]) >= 0 for row in rows)
    assert rows[0]["region"] == "test-region"
