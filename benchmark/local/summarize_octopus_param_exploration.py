"""Aggregate and plot the paper-oriented Octopus parameter study.

The study fixes n=16, round=200, batch_size=200, and evaluates the parameter
pairs declared in experiments/octopus-local-parameter-study-v1.json.
Each pair is expected to have three independent run labels.
"""

import argparse
import csv
import json
import math
import re
import shutil
import statistics
from collections import defaultdict
from pathlib import Path


STUDY_NAME = 'octopus-local-parameter-study-v1'
RUN_LABEL = 'wan8-param-study-n16-r200-b200-v1'
CONFIG_RE = re.compile(
    r'^n(?P<n>\d+)-f(?P<faults>\d+)-tx(?P<tx_size>\d+)-ts(?P<ts>[01])-'
    r'bt(?P<batch_size>\d+)-aba(?P<aba_row_threshold>\d+)-'
    r'ps(?P<producer_space>\d+)'
)
NODE_LOG_RE = re.compile(r'node-(?P<node>\d+)\.log$')
AGGREGATE_METRICS = (
    'committed_blocks',
    'correct_inclusion_pct',
    'throughput_tps',
    'latency_ms',
    'broadcast_pct',
    'wait_pct',
    'agreement_pct',
    'avg_aba_instances',
    'avg_dqc_pct',
    'avg_root_false',
    'avg_row_false',
    'avg_cpu_pct',
    'peak_cpu_pct',
    'peak_mem_mib',
    'avg_node_rx_mib',
    'avg_node_tx_mib',
)


def _extract(pattern, text, cast=float, default=0):
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return default
    return cast(match.group(1).replace(',', ''))


def _size_mib(value):
    raw = value.strip().split('/')[0].strip()
    match = re.fullmatch(r'([\d.]+)\s*([KMGT]?i?B)', raw, re.IGNORECASE)
    if not match:
        return 0.0
    amount = float(match.group(1))
    unit = match.group(2).lower()
    factors = {
        'b': 1 / (1024 * 1024),
        'kb': 1000 / (1024 * 1024),
        'mb': 1000 * 1000 / (1024 * 1024),
        'gb': 1000 * 1000 * 1000 / (1024 * 1024),
        'tb': 1000 * 1000 * 1000 * 1000 / (1024 * 1024),
        'kib': 1 / 1024,
        'mib': 1,
        'gib': 1024,
        'tib': 1024 * 1024,
    }
    return amount * factors[unit]


def _faulty_nodes(config_name):
    match = re.search(r'-fn([0-9_]+)-docker-', config_name)
    if not match:
        return set()
    return {int(value) for value in match.group(1).split('_')}


def _replicate(config_name):
    match = re.search(rf'{re.escape(RUN_LABEL)}-rep(\d+)', config_name)
    return int(match.group(1)) if match else 1


def _result_metrics(config_dir):
    files = sorted((config_dir / 'results').glob('bench-*.txt'))
    if len(files) != 1:
        return None
    text = files[0].read_text(encoding='utf-8')
    return {
        'committed_blocks': _extract(
            r'Avg committed blocks:\s+([\d,]+)', text, int
        ),
        'throughput_tps': _extract(r'Throughput:\s+([\d,]+)', text, int),
        'latency_ms': _extract(r'Latency:\s+([\d,]+)', text, int),
        'broadcast_pct': _extract(r'Broadcast:\s+([\d.]+)%', text),
        'wait_pct': _extract(r'Wait:\s+([\d.]+)%', text),
        'agreement_pct': _extract(r'Agreement:\s+([\d.]+)%', text),
    }


def _protocol_metrics(config_dir, faulty_nodes):
    aba_counts = []
    dqc_rates = []
    root_false_counts = []
    row_false_counts = []
    committed_counts = []
    completed_nodes = []

    for path in sorted((config_dir / 'logs').glob('node-*.log')):
        node_match = NODE_LOG_RE.search(path.name)
        if not node_match:
            continue
        node_id = int(node_match.group('node'))
        if node_id in faulty_nodes:
            continue
        text = path.read_text(encoding='utf-8', errors='replace')
        aba_count = re.search(r'ABA Instance count:\s+(\d+)', text)
        dqc_rate = re.search(r'DQC rate:\s+([\d.]+)%', text)
        committed = re.search(r'total committed blocks:\s+(\d+)', text)
        if aba_count:
            aba_counts.append(int(aba_count.group(1)))
        if dqc_rate:
            dqc_rates.append(float(dqc_rate.group(1)))
        if committed:
            committed_counts.append(int(committed.group(1)))
        if 'Octopus protocol completed.' in text:
            completed_nodes.append(node_id)
        if aba_count or dqc_rate or committed:
            root_false_counts.append(text.count('root ABA decided false'))
            row_false_counts.append(text.count('ABA decided false for block:'))

    committed_min = min(committed_counts, default=0)
    committed_max = max(committed_counts, default=0)
    return {
        'completed_correct_nodes': len(completed_nodes),
        'correct_committed_min': committed_min,
        'correct_committed_max': committed_max,
        'correct_committed_spread': committed_max - committed_min,
        'avg_aba_instances': statistics.fmean(aba_counts) if aba_counts else 0,
        'avg_dqc_pct': statistics.fmean(dqc_rates) if dqc_rates else 0,
        'avg_root_false': (
            statistics.fmean(root_false_counts) if root_false_counts else 0
        ),
        'avg_row_false': (
            statistics.fmean(row_false_counts) if row_false_counts else 0
        ),
    }


def _resource_metrics(config_dir, faulty_nodes):
    path = config_dir / 'stats' / 'resource_usage.csv'
    empty = {
        'resource_samples': 0,
        'avg_cpu_pct': 0,
        'peak_cpu_pct': 0,
        'peak_mem_mib': 0,
        'avg_node_rx_mib': 0,
        'avg_node_tx_mib': 0,
    }
    if not path.exists():
        return empty

    cpu_values = []
    memory_values = []
    max_rx = {}
    max_tx = {}
    with path.open(newline='', encoding='utf-8-sig') as source:
        for row in csv.DictReader(source):
            node_match = re.search(r'-node(\d+)$', row.get('container', ''))
            if not node_match:
                continue
            node_id = int(node_match.group(1))
            if node_id in faulty_nodes:
                continue
            cpu_raw = row.get('cpu_percent', '').strip().rstrip('%')
            try:
                cpu_values.append(float(cpu_raw))
            except ValueError:
                pass
            memory_values.append(_size_mib(row.get('mem_usage', '')))
            net_parts = row.get('net_io', '').split('/')
            if len(net_parts) == 2:
                rx_mib = _size_mib(net_parts[0])
                tx_mib = _size_mib(net_parts[1])
                max_rx[node_id] = max(max_rx.get(node_id, 0), rx_mib)
                max_tx[node_id] = max(max_tx.get(node_id, 0), tx_mib)

    return {
        'resource_samples': len(cpu_values),
        'avg_cpu_pct': statistics.fmean(cpu_values) if cpu_values else 0,
        'peak_cpu_pct': max(cpu_values, default=0),
        'peak_mem_mib': max(memory_values, default=0),
        'avg_node_rx_mib': statistics.fmean(max_rx.values()) if max_rx else 0,
        'avg_node_tx_mib': statistics.fmean(max_tx.values()) if max_tx else 0,
    }


def collect(download_root):
    rows = []
    if not download_root.exists():
        return rows
    for config_dir in sorted(download_root.iterdir()):
        if not config_dir.is_dir() or RUN_LABEL not in config_dir.name:
            continue
        match = CONFIG_RE.match(config_dir.name)
        if not match:
            continue
        parsed = {key: int(value) for key, value in match.groupdict().items()}
        if parsed['n'] != 16 or parsed['batch_size'] != 200:
            continue
        result = _result_metrics(config_dir)
        if not result:
            continue
        faulty = _faulty_nodes(config_dir.name)
        protocol = _protocol_metrics(config_dir, faulty)
        expected_correct_nodes = parsed['n'] - parsed['faults']
        eligible_correct_blocks = 200 * expected_correct_nodes
        correct_inclusion_pct = (
            100 * result['committed_blocks'] / eligible_correct_blocks
            if eligible_correct_blocks
            else 0
        )
        valid = (
            protocol['completed_correct_nodes'] == expected_correct_nodes
            and protocol['correct_committed_spread'] == 0
            and protocol['correct_committed_min'] == result['committed_blocks']
            and 0 < result['committed_blocks'] <= eligible_correct_blocks
        )
        rows.append({
            'study': STUDY_NAME,
            'replicate': _replicate(config_dir.name),
            'rounds': 200,
            **parsed,
            'faulty_nodes': '_'.join(str(value) for value in sorted(faulty)),
            'expected_correct_nodes': expected_correct_nodes,
            'eligible_correct_blocks': eligible_correct_blocks,
            'correct_inclusion_pct': correct_inclusion_pct,
            **result,
            **protocol,
            **_resource_metrics(config_dir, faulty),
            'valid': str(valid).lower(),
            'config_dir': str(Path('download') / 'octopus' / config_dir.name),
        })
    return sorted(
        rows,
        key=lambda row: (
            row['faults'],
            row['aba_row_threshold'],
            row['producer_space'],
            row['replicate'],
        ),
    )


def _mean_std(values):
    values = [float(value) for value in values]
    mean = statistics.fmean(values) if values else math.nan
    std = statistics.stdev(values) if len(values) > 1 else 0.0
    return mean, std


def _obvious_outliers(rows, metric):
    if len(rows) != 3:
        return []
    values = [float(row[metric]) for row in rows]
    median = statistics.median(values)
    if median == 0:
        return []
    relative = [abs(value - median) / abs(median) for value in values]
    outlier_index = max(range(3), key=relative.__getitem__)
    other_indices = [index for index in range(3) if index != outlier_index]
    pair_denominator = max(abs(values[other_indices[0]]), abs(values[other_indices[1]]), 1)
    pair_difference = abs(
        values[other_indices[0]] - values[other_indices[1]]
    ) / pair_denominator
    if relative[outlier_index] > 0.20 and pair_difference <= 0.10:
        return [int(rows[outlier_index]['replicate'])]
    return []


def aggregate(rows):
    grouped = defaultdict(list)
    for row in rows:
        key = (
            row['faults'],
            row['aba_row_threshold'],
            row['producer_space'],
        )
        grouped[key].append(row)

    output = []
    for (faults, threshold, producer), items in sorted(grouped.items()):
        items.sort(key=lambda row: row['replicate'])
        outliers = []
        for metric in ('throughput_tps', 'latency_ms'):
            outliers.extend(
                f'{metric}:rep{replicate}'
                for replicate in _obvious_outliers(items, metric)
            )
        aggregate_row = {
            'study': STUDY_NAME,
            'faults': faults,
            'aba_row_threshold': threshold,
            'producer_space': producer,
            'producer_multiplier': producer / threshold,
            'run_count': len(items),
            'replicates': ','.join(str(item['replicate']) for item in items),
            'all_runs_valid': str(all(item['valid'] == 'true' for item in items)).lower(),
            'min_completed_correct_nodes': min(
                item['completed_correct_nodes'] for item in items
            ),
            'max_correct_committed_spread': max(
                item['correct_committed_spread'] for item in items
            ),
            'obvious_outlier_flags': ';'.join(sorted(set(outliers))),
        }
        for metric in AGGREGATE_METRICS:
            mean, std = _mean_std(item[metric] for item in items)
            aggregate_row[f'{metric}_mean'] = mean
            aggregate_row[f'{metric}_std'] = std
        output.append(aggregate_row)
    return output


def write_csv(rows, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError(f'cannot write an empty CSV: {path}')
    with path.open('w', newline='', encoding='utf-8') as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _plot_3d(rows, png_path, pdf_path):
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.patches import Patch
    from mpl_toolkits.mplot3d import proj3d

    thresholds = sorted({row['aba_row_threshold'] for row in rows})
    multipliers = sorted({int(row['producer_multiplier']) for row in rows})
    x_positions = {value: index for index, value in enumerate(thresholds)}
    y_positions = {value: index * 1.25 for index, value in enumerate(multipliers)}
    colors = {'throughput_tps': '#0072B2', 'latency_ms': '#D55E00'}
    labels = {'throughput_tps': 'Throughput (TPS)', 'latency_ms': 'Latency (ms)'}

    plt.rcParams.update({
        'font.family': 'serif',
        'font.size': 9,
        'axes.titlesize': 11,
        'axes.labelsize': 10,
    })
    figure = plt.figure(figsize=(14, 7.4))
    for subplot_index, faults in enumerate((0, 5), start=1):
        axis = figure.add_subplot(
            1, 2, subplot_index, projection='3d', computed_zorder=False,
        )
        subset = [row for row in rows if row['faults'] == faults]
        maxima = {
            metric: max(row[f'{metric}_mean'] for row in subset)
            for metric in colors
        }
        bar_groups = []
        for row in subset:
            x_center = x_positions[row['aba_row_threshold']]
            y_center = y_positions[int(row['producer_multiplier'])]
            pair_artists = {}
            for metric, x_offset in (
                ('throughput_tps', -0.25),
                ('latency_ms', 0.04),
            ):
                scale = maxima[metric] or 1
                height = row[f'{metric}_mean'] / scale
                error = row[f'{metric}_std'] / scale
                bar_x = x_center + x_offset
                bar_y = y_center - 0.18
                bar_artist = axis.bar3d(
                    bar_x, bar_y, 0, 0.19, 0.36, height,
                    color=colors[metric], alpha=1.0, shade=True,
                    edgecolor='black', linewidth=0.25,
                )
                error_x = bar_x + 0.095
                error_y = bar_y + 0.18
                lower = max(0, height - error)
                upper = height + error
                error_artists = []
                error_artists.extend(axis.plot(
                    [error_x, error_x], [error_y, error_y], [lower, upper],
                    color='black', linewidth=0.8,
                ))
                error_artists.extend(axis.plot(
                    [error_x - 0.05, error_x + 0.05],
                    [error_y, error_y], [lower, lower],
                    color='black', linewidth=0.8,
                ))
                error_artists.extend(axis.plot(
                    [error_x - 0.05, error_x + 0.05],
                    [error_y, error_y], [upper, upper],
                    color='black', linewidth=0.8,
                ))
                pair_artists[metric] = (bar_artist, error_artists)
            bar_groups.append((x_center, y_center, pair_artists))
        axis.set_title(f'f={faults} (three-run mean ± sample SD)')
        axis.set_xlabel('aba_row_threshold', labelpad=8)
        axis.set_ylabel('producer_space / threshold', labelpad=9)
        axis.set_zlabel('Within-mode normalized value', labelpad=6)
        axis.set_xticks(range(len(thresholds)), [str(value) for value in thresholds])
        axis.set_yticks(
            [y_positions[value] for value in multipliers],
            [f'{value}×' for value in multipliers],
        )
        axis.set_zticks(np.linspace(0, 1, 6), [f'{value:.1f}' for value in np.linspace(0, 1, 6)])
        axis.set_zlim(0, 1.16)
        axis.set_proj_type('ortho')
        axis.view_init(elev=39, azim=-58)
        axis.set_box_aspect((1.55, 0.95, 0.9))
        axis.grid(True, linewidth=0.4, alpha=0.5)

        projection = axis.get_proj()
        far_to_near = sorted(
            bar_groups,
            key=lambda group: proj3d.proj_transform(
                group[0], group[1], 0, projection,
            )[2],
            reverse=True,
        )
        for group_index, (_, _, pair_artists) in enumerate(far_to_near):
            base_zorder = 2 + group_index * 4
            throughput_bar, throughput_errors = pair_artists['throughput_tps']
            latency_bar, latency_errors = pair_artists['latency_ms']
            throughput_bar.set_zorder(base_zorder)
            for artist in throughput_errors:
                artist.set_zorder(base_zorder + 1)
            latency_bar.set_zorder(base_zorder + 2)
            for artist in latency_errors:
                artist.set_zorder(base_zorder + 3)

    figure.legend(
        handles=[Patch(facecolor=colors[key], label=labels[key]) for key in colors],
        loc='upper center', bbox_to_anchor=(0.5, 0.925), ncol=2, frameon=False,
    )
    figure.suptitle(
        'Octopus n=16 parameter sensitivity under WAN8 emulation',
        y=0.975, fontsize=13,
    )
    figure.subplots_adjust(left=0.01, right=0.99, bottom=0.02, top=0.84, wspace=0.0)
    figure.savefig(png_path, dpi=300, bbox_inches='tight')
    figure.savefig(pdf_path, bbox_inches='tight')
    plt.close(figure)


def _plot_heatmaps(rows, png_path, pdf_path):
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.colors import Normalize

    thresholds = sorted({row['aba_row_threshold'] for row in rows})
    multipliers = sorted({int(row['producer_multiplier']) for row in rows})
    metrics = (
        ('throughput_tps', 'Throughput (TPS)', 'Blues'),
        ('latency_ms', 'Latency (ms)', 'Oranges'),
    )
    norms = {}
    for metric, _, _ in metrics:
        values = [row[f'{metric}_mean'] for row in rows]
        norms[metric] = Normalize(vmin=min(values), vmax=max(values))

    plt.rcParams.update({
        'font.family': 'serif',
        'font.size': 9,
        'axes.titlesize': 11,
        'axes.labelsize': 10,
    })
    figure, axes = plt.subplots(2, 2, figsize=(14.8, 7.4), constrained_layout=True)
    images = {}
    for row_index, faults in enumerate((0, 5)):
        for column_index, (metric, metric_label, cmap) in enumerate(metrics):
            axis = axes[row_index, column_index]
            matrix = np.full((len(multipliers), len(thresholds)), np.nan)
            lookup = {}
            for row in rows:
                if row['faults'] != faults:
                    continue
                multiplier = int(row['producer_multiplier'])
                y = multipliers.index(multiplier)
                x = thresholds.index(row['aba_row_threshold'])
                matrix[y, x] = row[f'{metric}_mean']
                lookup[(y, x)] = row
            image = axis.imshow(
                matrix, aspect='auto', cmap=cmap, norm=norms[metric],
                interpolation='nearest',
            )
            images[metric] = image
            axis.set_title(f'f={faults}: {metric_label}')
            axis.set_xticks(range(len(thresholds)), [str(value) for value in thresholds])
            axis.set_yticks(
                range(len(multipliers)), [f'{value}× threshold' for value in multipliers]
            )
            axis.set_xlabel('aba_row_threshold')
            axis.set_ylabel('producer_space rule')
            for (y, x), row in lookup.items():
                mean = row[f'{metric}_mean']
                std = row[f'{metric}_std']
                fraction = norms[metric](mean)
                text_color = 'white' if fraction > 0.62 else 'black'
                mean_label = f'{mean / 1000:.1f}k' if mean >= 1000 else f'{mean:.0f}'
                std_label = f'{std / 1000:.1f}k' if std >= 1000 else f'{std:.0f}'
                axis.text(
                    x, y, f'{mean_label}±{std_label}\np={row["producer_space"]}',
                    ha='center', va='center', color=text_color, fontsize=7.5,
                )
    for column_index, (metric, metric_label, _) in enumerate(metrics):
        figure.colorbar(
            images[metric], ax=axes[:, column_index], shrink=0.82,
            label=metric_label,
        )
    figure.suptitle(
        'Octopus n=16, round=200, batch_size=200 (three-run mean ± sample SD)',
        fontsize=13,
    )
    figure.savefig(png_path, dpi=300, bbox_inches='tight')
    figure.savefig(pdf_path, bbox_inches='tight')
    plt.close(figure)


def _pareto_front(rows):
    frontier = []
    for candidate in rows:
        dominated = any(
            other['throughput_tps_mean'] >= candidate['throughput_tps_mean']
            and other['latency_ms_mean'] <= candidate['latency_ms_mean']
            and other['correct_inclusion_pct_mean']
            >= candidate['correct_inclusion_pct_mean']
            and (
                other['throughput_tps_mean'] > candidate['throughput_tps_mean']
                or other['latency_ms_mean'] < candidate['latency_ms_mean']
                or other['correct_inclusion_pct_mean']
                > candidate['correct_inclusion_pct_mean']
            )
            for other in rows
        )
        if not dominated:
            frontier.append(candidate)
    return sorted(
        frontier,
        key=lambda row: (row['latency_ms_mean'], -row['throughput_tps_mean']),
    )


def _near_peak_candidate(rows, min_inclusion_pct=99):
    inclusion_eligible = [
        row for row in rows
        if row['correct_inclusion_pct_mean'] >= min_inclusion_pct
    ]
    if not inclusion_eligible:
        best_inclusion = max(row['correct_inclusion_pct_mean'] for row in rows)
        inclusion_eligible = [
            row for row in rows
            if row['correct_inclusion_pct_mean'] == best_inclusion
        ]
    peak = max(row['throughput_tps_mean'] for row in inclusion_eligible)
    eligible = [
        row for row in inclusion_eligible
        if row['throughput_tps_mean'] >= 0.95 * peak
    ]
    return min(
        eligible,
        key=lambda row: (
            row['latency_ms_mean'],
            row['producer_space'],
            row['aba_row_threshold'],
        ),
    )


def _robust_candidate(rows):
    by_fault = {
        faults: [row for row in rows if row['faults'] == faults]
        for faults in (0, 5)
    }
    maxima = {
        faults: max(row['throughput_tps_mean'] for row in subset)
        for faults, subset in by_fault.items()
    }
    minima = {
        faults: min(row['latency_ms_mean'] for row in subset)
        for faults, subset in by_fault.items()
    }
    paired = defaultdict(dict)
    for row in rows:
        paired[(row['aba_row_threshold'], row['producer_space'])][row['faults']] = row
    candidates = []
    for key, fault_rows in paired.items():
        if set(fault_rows) != {0, 5}:
            continue
        utilities = []
        for faults, row in fault_rows.items():
            utilities.extend((
                row['throughput_tps_mean'] / maxima[faults],
                minima[faults] / row['latency_ms_mean'],
                row['correct_inclusion_pct_mean'] / 100,
            ))
        candidates.append((min(utilities), key, fault_rows))
    return max(
        candidates,
        key=lambda item: (item[0], -item[1][1], -item[1][0]),
    )


def _format_pair(row):
    return (
        f'`aba_row_threshold={row["aba_row_threshold"]}, '
        f'producer_space={row["producer_space"]}`'
    )


def write_readme(rows, manifest, path):
    environment = manifest.get('environment', {})
    parameter_design = manifest.get('parameter_design', {})
    thresholds = parameter_design.get('aba_row_thresholds', [])
    multipliers = parameter_design.get('producer_space_multipliers', [])
    parameter_cases = parameter_design.get('cases', [])
    host_memory_gib = environment.get('host_memory_bytes', 0) / (1024 ** 3)
    by_fault = {
        faults: [row for row in rows if row['faults'] == faults]
        for faults in (0, 5)
    }
    near_peak = {faults: _near_peak_candidate(subset) for faults, subset in by_fault.items()}
    robust_score, robust_key, _ = _robust_candidate(rows)
    outlier_rows = [row for row in rows if row['obvious_outlier_flags']]
    incomplete_rows = [
        row for row in rows
        if row['run_count'] != 3 or row['all_runs_valid'] != 'true'
    ]

    lines = [
        '# Octopus n=16 local WAN8 parameter study',
        '',
        '## Research question',
        '',
        'This experiment studies how `aba_row_threshold` and `producer_space` '
        'change Octopus throughput, end-to-end commit latency, ABA behavior, and '
        'resource use under a reproducible eight-region WAN approximation.',
        '',
        '## Fixed design',
        '',
        '- Protocol: Octopus with threshold cryptography enabled.',
        '- Committee: `n=16`; `round=200`; `batch_size=200`; transaction size 250 bytes.',
        '- Fault modes: `f=0` and maximum Byzantine bound `f=5`. The f=5 processes '
        '`node0,node1,node2,node4,node6` are silent and perform no protocol work.',
        '- Parameter grid: `aba_row_threshold ∈ {'
        + ','.join(str(value) for value in thresholds)
        + '}` and `producer_space ∈ {'
        + ','.join(str(value) for value in multipliers)
        + '} × aba_row_threshold` '
        f'({len(parameter_cases)} valid pairs).',
        '- Repetition: every pair/fault-mode combination is run independently three '
        'times. Tables report the arithmetic mean and sample standard deviation '
        '(`ddof=1`); error bars show mean ± one sample SD.',
        '- Order control: replicate 1 uses canonical order and replicates 2 and 3 '
        'use fixed permutations. The original phase uses seeds 20260804/20260805; '
        'the threshold-20/40 extension uses 20260806/20260807. Fault-mode order '
        'alternates, and both phases are recorded in the manifest.',
        '',
        'The constraint `producer_space >= 2 × aba_row_threshold` leaves room for '
        'both the current ABA batch and one look-ahead batch. Results outside this '
        'constraint are intentionally not generalized by this study.',
        '',
        '## Local Docker and WAN model',
        '',
        f'- Host: {environment.get("host_logical_cpus", "unknown")} logical CPUs, '
        f'{host_memory_gib:.1f} GiB RAM; Docker client/server '
        f'{environment.get("docker_client", "unknown")}/'
        f'{environment.get("docker_server", "unknown")} on WSL2 kernel '
        f'{environment.get("docker_kernel", "unknown")}.',
        f'- Toolchain: {environment.get("go", "unknown")}; Python '
        f'{environment.get("python", "unknown")}.',
        '- Each node is one Docker container limited with `--cpus=1`.',
        '- A root HTB qdisc caps the aggregate egress of each node at 100 Mbps. '
        'Destination-specific netem classes therefore share one 100 Mbps ceiling.',
        '- Nodes map to WAN regions by `node_id mod 8`; each region has two nodes.',
        '- Four Alibaba Cloud topology snapshots contribute 224 RTT observations '
        '(56 directed inter-region pairs). For a directed pair with K samples, '
        'one-way delay is `mean(RTT_i)/2`; one-way jitter is '
        '`sqrt(pstdev(RTT)^2 + mean(mdev_i^2))/2`. Netem uses a normal delay distribution.',
        '- Same-region traffic uses 1 ms RTT and 0.1 ms one-way jitter. Packet loss is zero.',
        '- Peers receive a 5 s startup interval. The protocol watchdog is 480 s and '
        'the outer per-case duration is 510 s.',
        '- Docker resource telemetry is sampled every 5 s. CPU and memory summaries '
        'exclude silent nodes; network values are final cumulative per-node I/O.',
        '',
        'Regions, in node-slot order: `us-east-1`, `us-west-1`, `eu-central-1`, '
        '`me-east-1`, `ap-northeast-1`, `cn-hongkong`, `ap-southeast-1`, '
        '`ap-southeast-5`.',
        '',
        '## Metric definitions and validity checks',
        '',
        '- TPS is committed transactions divided by the measured protocol run time.',
        '- Latency is the mean time from per-block broadcast start to final commit.',
        '- Correct-block inclusion is committed blocks divided by `200 × (n-f)`. '
        'It exposes correct rows that ABA decides false under an aggressive window; '
        'such rows reduce inclusion even when all nodes are non-faulty.',
        '- ABA instances and DQC rate are first averaged across correct nodes within '
        'one run, then aggregated across the three runs.',
        '- CPU is the mean/peak Docker CPU percentage over sampled correct-node rows. '
        'Memory is the largest correct-node working-set sample. RX/TX are the mean '
        'of final cumulative per-correct-node counters.',
        '- A run is valid only if every correct node reports protocol completion, '
        'all correct nodes report the same positive committed-block count, the parser '
        'reports that same count, and it does not exceed `200 × (n-f)` eligible '
        'correct blocks. A lower inclusion count is retained as protocol behavior, '
        'not mislabeled as an infrastructure failure.',
        '',
        '## Results',
        '',
        '| f | ABA rows | producer | TPS (mean ± SD) | latency ms (mean ± SD) | '
        'correct inclusion % | ABA instances | DQC % | avg CPU % | peak MiB |',
        '|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for row in rows:
        lines.append(
            f'| {row["faults"]} | {row["aba_row_threshold"]} | '
            f'{row["producer_space"]} | '
            f'{row["throughput_tps_mean"]:.1f} ± {row["throughput_tps_std"]:.1f} | '
            f'{row["latency_ms_mean"]:.1f} ± {row["latency_ms_std"]:.1f} | '
            f'{row["correct_inclusion_pct_mean"]:.2f} ± '
            f'{row["correct_inclusion_pct_std"]:.2f} | '
            f'{row["avg_aba_instances_mean"]:.1f} ± {row["avg_aba_instances_std"]:.1f} | '
            f'{row["avg_dqc_pct_mean"]:.2f} ± {row["avg_dqc_pct_std"]:.2f} | '
            f'{row["avg_cpu_pct_mean"]:.2f} ± {row["avg_cpu_pct_std"]:.2f} | '
            f'{row["peak_mem_mib_mean"]:.1f} ± {row["peak_mem_mib_std"]:.1f} |'
        )

    lines.extend(['', '## Observed trade-offs', ''])
    for faults in (0, 5):
        peak_tps = max(
            by_fault[faults], key=lambda row: row['throughput_tps_mean']
        )
        minimum_latency = min(
            by_fault[faults], key=lambda row: row['latency_ms_mean']
        )
        lines.append(
            f'- f={faults}: peak mean TPS is {peak_tps["throughput_tps_mean"]:.1f} '
            f'at {_format_pair(peak_tps)}; minimum mean latency is '
            f'{minimum_latency["latency_ms_mean"]:.1f} ms at '
            f'{_format_pair(minimum_latency)}.'
        )
    threshold_one = sorted(
        (
            row for row in by_fault[0]
            if row['aba_row_threshold'] == 1
        ),
        key=lambda row: row['producer_space'],
    )
    if len(threshold_one) >= 2:
        first = threshold_one[0]
        last = threshold_one[-1]
        lines.append(
            '- With f=0 and threshold=1, enlarging producer_space from '
            f'{first["producer_space"]} to {last["producer_space"]} changes mean '
            f'TPS from {first["throughput_tps_mean"]:.1f} to '
            f'{last["throughput_tps_mean"]:.1f}, latency from '
            f'{first["latency_ms_mean"]:.1f} to {last["latency_ms_mean"]:.1f} ms, '
            f'correct inclusion from {first["correct_inclusion_pct_mean"]:.2f}% '
            f'to {last["correct_inclusion_pct_mean"]:.2f}%, and row-false '
            f'decisions from {first["avg_row_false_mean"]:.1f} to '
            f'{last["avg_row_false_mean"]:.1f} per correct node. This is the '
            'measurement that distinguishes useful pipelining from prematurely '
            'starting false row ABAs.'
        )

    lines.extend([
        '',
        '## Parameter-selection reference',
        '',
        '- A 99% correct-block inclusion guardrail is applied before performance '
        'selection; this is a reporting policy, not a protocol safety threshold.',
        f'- For f=0, the lowest-latency point within 95% of peak mean TPS among '
        f'points satisfying that guardrail is '
        f'{_format_pair(near_peak[0])}.',
        f'- For f=5, the same inclusion-aware rule selects '
        f'{_format_pair(near_peak[5])}.',
        f'- A fault-robust maximin rule selects '
        f'`aba_row_threshold={robust_key[0]}, producer_space={robust_key[1]}` '
        f'(minimum normalized utility {robust_score:.3f}). The rule maximizes the '
        'worst of normalized TPS, inverse latency, and correct-block inclusion '
        'across both fault modes.',
        '',
        'These are references rather than universal constants: deployments should '
        'choose a Pareto point according to whether throughput, latency, or fault-mode '
        'robustness is primary.',
        '',
        'Pareto-front points (maximize TPS and correct inclusion; minimize latency):',
        '',
    ])
    for faults in (0, 5):
        formatted = ', '.join(_format_pair(row) for row in _pareto_front(by_fault[faults]))
        lines.append(f'- f={faults}: {formatted}.')

    lines.extend([
        '',
        '## Figures and files',
        '',
        '- `octopus-parameter-study-3d.*`: paired TPS/latency bars at every '
        'parameter point. Its y axis is the controlled ratio '
        '`producer_space / aba_row_threshold` (2×, 3×, or 4×), so the actual producer '
        'space is `aba_row_threshold × ratio`. Because the measures use different '
        'units, each measure is normalized by its maximum within its fault-mode panel; '
        'black whiskers are one sample SD. Use the CSV or heatmaps for raw units.',
        '- `octopus-parameter-study-heatmaps.*`: raw mean ± SD. The regular grid uses '
        '`producer_space / aba_row_threshold` as its row coordinate and writes the '
        'actual producer space (`p`) in each cell; values at or above 1000 use compact '
        '`k` notation for legibility.',
        '- `raw-runs.csv`: one row per independent run, including protocol and resource '
        'metrics plus validity fields.',
        '- `aggregated-results.csv`: one row per fault/parameter point with mean and '
        'sample SD columns.',
        '- `experiment-manifest.json`: immutable fixed settings, topology hashes, '
        'case order, and environment versions.',
        '',
        '## Quality status',
        '',
        f'- Incomplete or invalid aggregate points: {len(incomplete_rows)}.',
        f'- Automatically flagged obvious outlier points: {len(outlier_rows)}.',
    ])
    if outlier_rows:
        lines.append('')
        for row in outlier_rows:
            lines.append(
                f'- f={row["faults"]}, threshold={row["aba_row_threshold"]}, '
                f'producer={row["producer_space"]}: {row["obvious_outlier_flags"]}'
            )

    lines.extend([
        '',
        '## Limitations',
        '',
        '- All containers share one physical host, so Docker CPU limits do not '
        'reproduce independent machines or eliminate host-level scheduling interference.',
        '- Netem approximates delay distributions from ping summaries; it does not '
        'replay packet-level paths, congestion, loss bursts, or routing changes.',
        '- Three repetitions quantify gross run-to-run variation but provide limited '
        'power for confidence intervals or formal significance tests.',
        '- The conclusions apply to n=16, batch_size=200, 100 Mbps, and the measured '
        'WAN8 profile; other committee sizes and loads require separate validation.',
        '',
        f'Manifest study name: `{manifest.get("name", STUDY_NAME)}`.',
    ])
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--download-root', default='download/octopus')
    parser.add_argument(
        '--manifest',
        default='experiments/octopus-local-parameter-study-v1.json',
    )
    parser.add_argument(
        '--output-dir',
        default='plots/octopus-n16-parameter-study-v1',
    )
    parser.add_argument(
        '--allow-incomplete', action='store_true',
        help='write partial CSV files but skip figures and README completeness checks',
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    raw_rows = collect(Path(args.download_root))
    if not raw_rows:
        raise SystemExit('no completed parameter-study results found')
    aggregated_rows = aggregate(raw_rows)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(raw_rows, output_dir / 'raw-runs.csv')
    write_csv(aggregated_rows, output_dir / 'aggregated-results.csv')
    shutil.copy2(manifest_path, output_dir / 'experiment-manifest.json')

    parameter_cases = manifest['parameter_design']['cases']
    fault_modes = manifest['fault_modes']
    runs_per_configuration = manifest['fixed_parameters']['runs_per_configuration']
    expected_aggregate_keys = {
        (
            int(fault_mode['faults']),
            int(case['aba_row_threshold']),
            int(case['producer_space']),
        )
        for fault_mode in fault_modes
        for case in parameter_cases
    }
    actual_aggregate_keys = {
        (
            int(row['faults']),
            int(row['aba_row_threshold']),
            int(row['producer_space']),
        )
        for row in aggregated_rows
    }
    expected_aggregates = len(expected_aggregate_keys)
    expected_runs = expected_aggregates * runs_per_configuration
    complete = (
        len(raw_rows) == expected_runs
        and len(aggregated_rows) == expected_aggregates
        and actual_aggregate_keys == expected_aggregate_keys
        and all(
            row['run_count'] == runs_per_configuration
            for row in aggregated_rows
        )
        and all(row['all_runs_valid'] == 'true' for row in aggregated_rows)
    )
    if not complete:
        message = (
            f'parameter study incomplete or invalid: raw={len(raw_rows)}/{expected_runs}, '
            f'aggregate={len(aggregated_rows)}/{expected_aggregates}'
        )
        if args.allow_incomplete:
            print(message)
            print(f'wrote partial CSV files to {output_dir}')
            return
        raise SystemExit(message)

    _plot_3d(
        aggregated_rows,
        output_dir / 'octopus-parameter-study-3d.png',
        output_dir / 'octopus-parameter-study-3d.pdf',
    )
    _plot_heatmaps(
        aggregated_rows,
        output_dir / 'octopus-parameter-study-heatmaps.png',
        output_dir / 'octopus-parameter-study-heatmaps.pdf',
    )
    write_readme(aggregated_rows, manifest, output_dir / 'README.md')
    print(
        f'wrote {len(raw_rows)} raw runs and {expected_aggregates} '
        f'aggregate points to {output_dir}'
    )


if __name__ == '__main__':
    main()
