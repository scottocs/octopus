from pathlib import Path

import pytest

from benchmark.logs import LogParser, NodeStats, ParseError


def _write_node_stats(stats_dir: Path, node_id: int, rows=2, total=2, valid=2):
    csv_lines = ["DataSN,BroadcastTime_ms,WaitTime_ms,AgreementTime_ms"]
    csv_lines.extend(f"{index},1.00,2.00,3.00" for index in range(rows))
    (stats_dir / f"node{node_id}_data.csv").write_text(
        "\n".join(csv_lines) + "\n",
        encoding="utf-8",
    )
    (stats_dir / f"node{node_id}_metrics.log").write_text(
        "\n".join(
            [
                f"Total committed blocks: {total}",
                f"Stats blocks (with complete timing): {valid}",
                "Throughput: 100.00 tx/s",
                "Average latency: 0.1000 seconds",
                "Total commit time: 0.2000 seconds",
                "Total broadcast time: 20.00%",
                "Total wait time: 30.00%",
                "Total agreement time: 50.00%",
                "Total run time: 1.0000 seconds",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_log_parser_accepts_exact_sparse_correct_node_set(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    for node_id in (1, 3):
        _write_node_stats(stats, node_id)

    parser = LogParser.process(
        str(logs),
        str(stats),
        faults=2,
        protocol="octopus",
        nodes=4,
        expected_blocks=2,
        expected_node_ids=(1, 3),
    )

    assert len(parser.node_stats) == 2


def test_log_parser_rejects_missing_sparse_correct_node(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    _write_node_stats(stats, 1)

    with pytest.raises(ParseError, match="provisioned correct nodes"):
        LogParser.process(
            str(logs),
            str(stats),
            nodes=4,
            faults=2,
            expected_node_ids=(1, 3),
        )


def test_log_parser_rejects_case_insensitive_panic(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    (logs / "node-1.log").write_text("runtime PANIC: failed\n", encoding="utf-8")

    with pytest.raises(ParseError, match="panic"):
        LogParser.process(str(logs), str(stats))


def test_log_parser_rejects_watchdog_export(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    (logs / "node-1.log").write_text(
        "Exporting statistics: max run time reached after 295s\n",
        encoding="utf-8",
    )

    with pytest.raises(ParseError, match="watchdog"):
        LogParser.process(str(logs), str(stats))


def test_log_parser_accepts_octopus_payload_count_below_window_maximum(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    _write_node_stats(stats, 0, rows=5, total=5, valid=5)

    parser = LogParser.process(
        str(logs),
        str(stats),
        protocol="octopus",
        nodes=4,
        max_blocks=6,
        expected_node_ids=(0,),
    )

    assert parser.node_stats[0].total_blocks == 5


def test_log_parser_rejects_csv_metric_block_mismatch(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    _write_node_stats(stats, 0, rows=1, total=2, valid=2)

    with pytest.raises(ParseError, match="CSV has 1 rows"):
        LogParser.process(str(logs), str(stats))


def test_log_parser_rejects_correct_nodes_with_different_payload_sets(tmp_path):
    logs = tmp_path / "logs"
    stats = tmp_path / "stats"
    logs.mkdir()
    stats.mkdir()
    _write_node_stats(stats, 0)
    _write_node_stats(stats, 1)
    node1_csv = stats / "node1_data.csv"
    node1_csv.write_text(
        node1_csv.read_text(encoding="utf-8").replace("1,1.00", "99,1.00"),
        encoding="utf-8",
    )

    with pytest.raises(ParseError, match="disagree"):
        LogParser.process(
            str(logs),
            str(stats),
            nodes=2,
            expected_node_ids=(0, 1),
        )


def test_phase_aggregation_preserves_the_mutually_exclusive_partition():
    first = NodeStats()
    first.broadcast_pct, first.wait_pct, first.agreement_pct = 20, 30, 50
    second = NodeStats()
    second.broadcast_pct, second.wait_pct, second.agreement_pct = 10, 20, 69

    parser = LogParser([first, second], faults=0, protocol="octopus", nodes=2)
    phases = parser._phase_breakdown()

    assert sum(phases) == pytest.approx(100)
