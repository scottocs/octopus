from re import search
from collections import defaultdict
from statistics import mean, median, stdev
from glob import glob
from copy import deepcopy
from os.path import join
import os

from benchmark.utils import PathMaker


class Setup:
    def __init__(self, nodes, rate, tx_size, faults):
        self.nodes = nodes
        self.rate = rate
        self.tx_size = tx_size
        self.faults = faults
        self.max_latency = 'any'

    def __str__(self):
        return (
            f' Committee size: {self.nodes} nodes\n'
            f' Input rate: {self.rate} tx/s\n'
            f' Transaction size: {self.tx_size} B\n'
            f' Faults: {self.faults} nodes\n'
            f' Max latency: {self.max_latency} ms\n'
        )

    def __eq__(self, other):
        return isinstance(other, Setup) and str(self) == str(other)

    def __hash__(self):
        return hash(str(self))

    @classmethod
    def from_str(cls, raw):
        nodes = int(search(r'.* Committee size: (\d+)', raw).group(1))
        rate_m = search(r'.* Input rate: (\d+)', raw)
        rate = int(rate_m.group(1)) if rate_m else 0
        tx_m = search(r'.* Transaction size: (\d+)', raw)
        tx_size = int(tx_m.group(1)) if tx_m else 0
        faults = int(search(r'.* Faults: (\d+)', raw).group(1))
        return cls(nodes, rate, tx_size, faults)


class Result:
    def __init__(self, mean_tps, mean_latency, std_tps=0, std_latency=0):
        self.mean_tps = mean_tps
        self.mean_latency = mean_latency
        self.std_tps = std_tps
        self.std_latency = std_latency

    def __str__(self):
        return(
            f' TPS: {self.mean_tps} +/- {self.std_tps} tx/s\n'
            f' Latency: {self.mean_latency} +/- {self.std_latency} ms\n'
        )

    @classmethod
    def from_str(cls, raw):
        tps_m = search(r'.* Throughput: ([\d,]+)', raw)
        if not tps_m:
            tps_m = search(r'.* End-to-end TPS: ([\d,]+)', raw)
        tps = int(tps_m.group(1).replace(',', '')) if tps_m else 0
        lat_m = search(r'.* Latency: ([\d,]+)', raw)
        if not lat_m:
            lat_m = search(r'.* End-to-end latency: ([\d,]+)', raw)
        latency = int(lat_m.group(1).replace(',', '')) if lat_m else 0
        return cls(tps, latency)

    @classmethod
    def _outlier_indices(cls, values, threshold=3.5):
        if len(values) < 3:
            return set()

        center = median(values)
        abs_deviations = [abs(x - center) for x in values]
        mad = median(abs_deviations)
        if mad == 0:
            return set()

        indices = set()
        for i, x in enumerate(values):
            modified_z = 0.6745 * (x - center) / mad
            if abs(modified_z) > threshold:
                indices.add(i)
        return indices

    @classmethod
    def aggregate(cls, results):
        if len(results) == 1:
            return results[0]

        tps_values = [x.mean_tps for x in results]
        latency_values = [x.mean_latency for x in results]

        # Use MAD-based robust z-score to drop obvious bad runs before averaging.
        outlier_indices = cls._outlier_indices(tps_values)
        outlier_indices |= cls._outlier_indices(latency_values)

        filtered = [x for i, x in enumerate(results) if i not in outlier_indices]
        if len(filtered) < 2:
            filtered = results

        mean_tps = round(mean([x.mean_tps for x in filtered]))
        mean_latency = round(mean([x.mean_latency for x in filtered]))
        std_tps = round(stdev([x.mean_tps for x in filtered])) if len(filtered) > 1 else 0
        std_latency = round(stdev([x.mean_latency for x in filtered])) if len(filtered) > 1 else 0
        return cls(mean_tps, mean_latency, std_tps, std_latency)


class LogAggregator:
    def __init__(self, max_latencies):
        assert isinstance(max_latencies, list)
        assert all(isinstance(x, int) for x in max_latencies)

        self.max_latencies = max_latencies

        data = ''
        pattern = join(PathMaker.download_path(), '*', '*', 'results', '*.txt')
        for filename in glob(pattern):
            with open(filename, 'r') as f:
                data += f.read()

        records = defaultdict(list)
        for chunk in data.replace(',', '').split('SUMMARY')[1:]:
            if chunk:
                records[Setup.from_str(chunk)] += [Result.from_str(chunk)]

        self.records = {k: Result.aggregate(v) for k, v in records.items()}

    def print(self):
        if not os.path.exists(PathMaker.plots_path()):
            os.makedirs(PathMaker.plots_path())

        results = [
            self._print_latency(), self._print_tps(), self._print_robustness()
        ]
        for name, records in results:
            for setup, values in records.items():
                data = '\n'.join(
                    f' Variable value: X={x}\n{y}' for x, y in values
                )
                string = (
                    '\n'
                    '-----------------------------------------\n'
                    ' RESULTS:\n'
                    '-----------------------------------------\n'
                    f'{setup}'
                    '\n'
                    f'{data}'
                    '-----------------------------------------\n'
                )
                filename = PathMaker.agg_file(
                    name,
                    setup.nodes, 
                    setup.rate, 
                    setup.tx_size, 
                    setup.faults,
                    max_latency=setup.max_latency
                )
                with open(filename, 'w') as f:
                    f.write(string)

    def _print_latency(self):
        records = deepcopy(self.records)
        organized = defaultdict(list)
        for setup, result in records.items():
            rate = setup.rate
            setup.rate = 'any'
            organized[setup] += [(result.mean_tps, result, rate)]

        for setup, results in list(organized.items()):
            results.sort(key=lambda x: x[2])
            organized[setup] = [(x, y) for x, y, _ in results]

        return 'latency', organized

    def _print_tps(self):
        records = deepcopy(self.records)
        organized = defaultdict(list)
        for max_latency in self.max_latencies:
            for setup, result in records.items():
                setup = deepcopy(setup)
                if result.mean_latency <= max_latency:
                    nodes = setup.nodes
                    setup.nodes = 'x'
                    setup.rate = 'any'
                    setup.max_latency = max_latency

                    new_point = all(nodes != x[0] for x in organized[setup])
                    highest_tps = False
                    for w, r in organized[setup]:
                        if result.mean_tps > r.mean_tps and nodes == w:
                            organized[setup].remove((w, r))
                            highest_tps = True
                    if new_point or highest_tps:
                        organized[setup] += [(nodes, result)]

        [v.sort(key=lambda x: x[0]) for v in organized.values()]
        return 'tps', organized

    def _print_robustness(self):
        records = deepcopy(self.records)
        organized = defaultdict(list)
        for setup, result in records.items():
            rate = setup.rate
            setup.rate = 'x'
            organized[setup] += [(rate, result)]

        [v.sort(key=lambda x: x[0]) for v in organized.values()]
        return 'robustness', organized
