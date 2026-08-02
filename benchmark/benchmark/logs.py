import csv
import os
from glob import glob
from os.path import join
from re import IGNORECASE, search
from statistics import mean, median

from benchmark.utils import Print


class ParseError(Exception):
    pass


class NodeStats:
    """Parsed stats for a single Go node from its CSV and metrics.log files."""

    def __init__(self):
        # Per-block timing from CSV: list of dicts
        # Each dict: {dataSN, broadcast_ms, wait_ms, agreement_ms}
        self.blocks = []

        # Aggregate metrics from metrics.log
        self.total_blocks = 0
        self.valid_blocks = 0
        self.throughput = 0.0   # tx/s
        self.latency = 0.0     # seconds
        self.total_commit_time = 0.0
        self.broadcast_pct = 0.0
        self.wait_pct = 0.0
        self.agreement_pct = 0.0
        self.total_run_time = 0.0


def _parse_stats_csv(filepath):
    """Parse a node's *_data.csv file.

    CSV format:
        DataSN,BroadcastTime_ms,WaitTime_ms,AgreementTime_ms
    """
    blocks = []
    try:
        with open(filepath, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                blocks.append({
                    'dataSN': int(row['DataSN']),
                    'broadcast_ms': float(row['BroadcastTime_ms']),
                    'wait_ms': float(row['WaitTime_ms']),
                    'agreement_ms': float(row['AgreementTime_ms']),
                })
    except (FileNotFoundError, KeyError, ValueError) as e:
        raise ParseError(f'Failed to parse CSV {filepath}: {e}')
    return blocks


def _parse_metrics_log(filepath):
    """Parse a node's *_metrics.log file.

    Expected format (from ExportMetricsToLog):
        Total committed blocks:       N
        Stats blocks (with complete timing):  N
        Throughput:                    X.XX tx/s
        Average latency:              X.XXXX seconds
        Total commit time:            X.XXXX seconds
        Total broadcast time:         XX.XX%
        Total wait time:              XX.XX%
        Total agreement time:         XX.XX%
        Total run time:               X.XXXX seconds
    """
    stats = NodeStats()
    try:
        with open(filepath, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        return stats

    def _extract(pattern, default=0):
        m = search(pattern, content)
        return float(m.group(1)) if m else default

    stats.total_blocks = int(_extract(r'Total committed blocks:\s+(\d+)'))
    stats.valid_blocks = int(_extract(r'Stats blocks.*?:\s+(\d+)'))
    stats.throughput = _extract(r'Throughput:\s+([\d.]+)')
    stats.latency = _extract(r'Average latency:\s+([\d.]+)')
    stats.total_commit_time = _extract(r'Total commit time:\s+([\d.]+)')
    stats.broadcast_pct = _extract(r'Total broadcast time:\s+([\d.]+)')
    stats.wait_pct = _extract(r'Total wait time:\s+([\d.]+)')
    stats.agreement_pct = _extract(r'Total agreement time:\s+([\d.]+)')
    stats.total_run_time = _extract(r'Total run time:\s+([\d.]+)')
    return stats


class LogParser:
    """Parses Go protocol stats (CSV + metrics.log) produced by each node."""

    def __init__(self, node_stats_list, faults, protocol, nodes):
        """
        node_stats_list: list of NodeStats, one per non-faulty node
        faults: number of faulty nodes
        protocol: protocol name string (octopus/sdumbo/dumbong)
        nodes: total committee size (including faulty)
        """
        self.faults = faults
        self.protocol = protocol
        self.committee_size = nodes
        self.node_stats = node_stats_list

        if not node_stats_list:
            raise ParseError('No node stats to parse')

    @staticmethod
    def _drop_outliers(values, threshold=3.5):
        """Drop obvious outliers using MAD-based robust z-score."""
        if len(values) < 3:
            return values

        center = median(values)
        abs_deviations = [abs(x - center) for x in values]
        mad = median(abs_deviations)
        if mad == 0:
            return values

        filtered = []
        for x in values:
            modified_z = 0.6745 * (x - center) / mad
            if abs(modified_z) <= threshold:
                filtered.append(x)

        # Avoid dropping all or almost all samples on small committees.
        if len(filtered) < 2:
            return values
        return filtered

    def _robust_mean(self, values):
        if not values:
            return 0.0
        filtered = self._drop_outliers(values)
        return mean(filtered)

    def _aggregate_throughput(self):
        """Average throughput across nodes (tx/s)."""
        vals = [s.throughput for s in self.node_stats if s.throughput > 0]
        return self._robust_mean(vals)

    def _aggregate_latency(self):
        """Average latency across nodes (seconds)."""
        vals = [s.latency for s in self.node_stats if s.latency > 0]
        return self._robust_mean(vals)

    def _aggregate_blocks(self):
        """Average committed block count across nodes."""
        vals = [s.valid_blocks for s in self.node_stats if s.valid_blocks > 0]
        return self._robust_mean(vals)

    def _phase_breakdown(self):
        """Average each node's normalized, mutually exclusive phase partition."""
        normalized = []
        for stats in self.node_stats:
            total = stats.broadcast_pct + stats.wait_pct + stats.agreement_pct
            if total <= 0:
                continue
            normalized.append(
                (
                    100 * stats.broadcast_pct / total,
                    100 * stats.wait_pct / total,
                    100 * stats.agreement_pct / total,
                )
            )
        if not normalized:
            return 0.0, 0.0, 0.0
        return tuple(mean(values) for values in zip(*normalized))

    def result(self):
        tps = self._aggregate_throughput()
        latency_s = self._aggregate_latency()
        latency_ms = latency_s * 1000
        avg_blocks = self._aggregate_blocks()
        bc_pct, wt_pct, ag_pct = self._phase_breakdown()

        return (
            '\n'
            '-----------------------------------------\n'
            ' SUMMARY:\n'
            '-----------------------------------------\n'
            ' + CONFIG:\n'
            f' Protocol: {self.protocol}\n'
            f' Committee size: {self.committee_size} nodes\n'
            f' Faults: {self.faults} nodes\n'
            '\n'
            ' + RESULTS:\n'
            f' Avg committed blocks: {avg_blocks:.0f}\n'
            f' Throughput: {round(tps):,} tx/s\n'
            f' Latency: {round(latency_ms):,} ms\n'
            '\n'
            ' + PHASE BREAKDOWN (avg):\n'
            f' Broadcast: {bc_pct:.2f}%\n'
            f' Wait:      {wt_pct:.2f}%\n'
            f' Agreement: {ag_pct:.2f}%\n'
            '-----------------------------------------\n'
        )

    def print(self, r_filename):
        assert isinstance(r_filename, str)
        # Ensure the results directory exists.
        os.makedirs(os.path.dirname(r_filename), exist_ok=True)
        with open(r_filename, 'a') as f:
            f.write(self.result())

    @classmethod
    def process(
        cls,
        logs_dir,
        stats_dir,
        faults=0,
        protocol='octopus',
        nodes=0,
        expected_blocks=0,
        max_blocks=0,
        expected_node_ids=None,
    ):
        """Build a LogParser from downloaded stats files.

        logs_dir: directory containing node-*.log files (for error checking)
        stats_dir: directory containing node*_data.csv and node*_metrics.log
        faults: number of faulty nodes
        protocol: protocol name string
        nodes: total committee size
        """
        assert isinstance(stats_dir, str)

        # Optionally check node logs for panics.
        for filename in sorted(glob(join(logs_dir, 'node-*.log'))):
            with open(filename, 'r') as f:
                content = f.read()
            if search(r'\bpanic\b', content, IGNORECASE):
                raise ParseError(f'Node panic detected in {filename}')
            if search(r'max run time reached', content, IGNORECASE):
                raise ParseError(f'Node watchdog expired in {filename}')

        # Parse stats CSV and metrics.log for each node.
        node_stats_list = []
        csv_files = sorted(glob(join(stats_dir, '*_data.csv')))
        log_files = sorted(glob(join(stats_dir, '*_metrics.log')))

        if not csv_files and not log_files:
            raise ParseError(f'No stats files found in {stats_dir}')

        # Pair up by node index from the filenames.
        # CSV: node0_data.csv, node1_data.csv, ...
        # Log: node0_metrics.log, node1_metrics.log, ...
        csv_map = {}
        for fpath in csv_files:
            base = os.path.basename(fpath)
            name = base.replace('_data.csv', '')
            csv_map[name] = fpath

        log_map = {}
        for fpath in log_files:
            base = os.path.basename(fpath)
            name = base.replace('_metrics.log', '')
            log_map[name] = fpath

        if set(csv_map) != set(log_map):
            raise ParseError(
                'Stats CSV/metrics node sets differ: '
                f'csv={sorted(csv_map)}, metrics={sorted(log_map)}'
            )

        all_names = sorted(set(csv_map.keys()) | set(log_map.keys()))
        if expected_node_ids is not None:
            expected_names = {f'node{int(node_id)}' for node_id in expected_node_ids}
            if set(all_names) != expected_names:
                raise ParseError(
                    'Stats nodes differ from provisioned correct nodes: '
                    f'got={all_names}, expected={sorted(expected_names)}'
                )
        elif nodes and len(all_names) != int(nodes) - int(faults):
            raise ParseError(
                f'Stats contain {len(all_names)} nodes, expected '
                f'{int(nodes) - int(faults)} correct nodes'
            )

        for name in all_names:
            ns = NodeStats()
            if name in csv_map:
                ns.blocks = _parse_stats_csv(csv_map[name])
            if name in log_map:
                ns = _parse_metrics_log(log_map[name])
                # Re-attach blocks if we parsed CSV too
                if name in csv_map:
                    ns.blocks = _parse_stats_csv(csv_map[name])
            if ns.valid_blocks != len(ns.blocks):
                raise ParseError(
                    f'{name} reports {ns.valid_blocks} complete blocks but CSV has '
                    f'{len(ns.blocks)} rows'
                )
            data_sns = [block['dataSN'] for block in ns.blocks]
            if len(data_sns) != len(set(data_sns)):
                raise ParseError(f'{name} timing CSV contains duplicate DataSN values')
            if ns.total_blocks == 0 or ns.total_blocks != ns.valid_blocks:
                raise ParseError(
                    f'{name} has invalid total/complete payload block counts '
                    f'{ns.total_blocks}/{ns.valid_blocks}'
                )
            if expected_blocks and (
                ns.total_blocks != int(expected_blocks)
                or ns.valid_blocks != int(expected_blocks)
            ):
                raise ParseError(
                    f'{name} has total/complete blocks '
                    f'{ns.total_blocks}/{ns.valid_blocks}, expected '
                    f'{int(expected_blocks)}/{int(expected_blocks)}'
                )
            if max_blocks and ns.total_blocks > int(max_blocks):
                raise ParseError(
                    f'{name} has {ns.total_blocks} payload blocks, maximum is '
                    f'{int(max_blocks)} for the measurement window'
                )
            if ns.throughput <= 0 or ns.latency <= 0:
                raise ParseError(f'{name} has committed blocks but invalid throughput/latency')
            node_stats_list.append(ns)

        payload_counts = {ns.total_blocks for ns in node_stats_list}
        payload_sets = {
            frozenset(block['dataSN'] for block in ns.blocks)
            for ns in node_stats_list
        }
        if len(payload_counts) != 1 or len(payload_sets) != 1:
            raise ParseError(
                'Correct nodes disagree on committed payload blocks: '
                f'counts={sorted(payload_counts)}'
            )

        return cls(node_stats_list, faults=faults, protocol=protocol, nodes=nodes)
