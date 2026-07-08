from os.path import join


class BenchError(Exception):
    def __init__(self, message, error):
        assert isinstance(error, Exception)
        self.message = message
        self.cause = error
        super().__init__(message)


class PathMaker:
    SUPPORTED_PROTOCOLS = {'octopus', 'octopus-2', 'sdumbo', 'dumbong', 'aleabft'}

    @staticmethod
    def download_path():
        return 'download'

    @staticmethod
    def protocol_path(protocol):
        assert isinstance(protocol, str) and protocol in PathMaker.SUPPORTED_PROTOCOLS
        return join(PathMaker.download_path(), protocol)

    @staticmethod
    def benchmark_path(protocol, config_name):
        assert isinstance(config_name, str) and config_name
        return join(PathMaker.protocol_path(protocol), config_name)

    @staticmethod
    def binary_path():
        return join('..', 'octopus-node')

    @staticmethod
    def project_root():
        return '..'

    @staticmethod
    def config_gen_path():
        return join('..', 'config_gen')

    @staticmethod
    def config_path(protocol=None, config_name=None):
        base = 'config'
        if protocol and config_name:
            return join(PathMaker.benchmark_path(protocol, config_name), base)
        return join(PathMaker.protocol_path(protocol), base) if protocol else base

    @staticmethod
    def config_template_file(protocol=None, config_name=None):
        return join(PathMaker.config_path(protocol, config_name), '.config_template.yaml')

    @staticmethod
    def node_config_file(i, protocol=None, config_name=None):
        assert isinstance(i, int) and i >= 0
        return join(PathMaker.config_path(protocol, config_name), f'node{i}_0.yaml')

    @staticmethod
    def db_path(i):
        assert isinstance(i, int) and i >= 0
        return f'.db-{i}'

    @staticmethod
    def logs_path(protocol=None, config_name=None):
        base = 'logs'
        if protocol and config_name:
            return join(PathMaker.benchmark_path(protocol, config_name), base)
        return join(PathMaker.protocol_path(protocol), base) if protocol else base

    @staticmethod
    def stats_path(protocol=None, config_name=None):
        base = 'stats'
        if protocol and config_name:
            return join(PathMaker.benchmark_path(protocol, config_name), base)
        return join(PathMaker.protocol_path(protocol), base) if protocol else base

    @staticmethod
    def node_log_file(i, protocol=None, config_name=None):
        assert isinstance(i, int) and i >= 0
        return join(PathMaker.logs_path(protocol, config_name), f'node-{i}.log')

    @staticmethod
    def node_stats_csv(i, protocol=None, config_name=None):
        assert isinstance(i, int) and i >= 0
        return join(PathMaker.stats_path(protocol, config_name), f'node{i}_data.csv')

    @staticmethod
    def node_stats_log(i, protocol=None, config_name=None):
        assert isinstance(i, int) and i >= 0
        return join(PathMaker.stats_path(protocol, config_name), f'node{i}_metrics.log')

    @staticmethod
    def results_path(protocol=None, config_name=None):
        base = 'results'
        if protocol and config_name:
            return join(PathMaker.benchmark_path(protocol, config_name), base)
        return join(PathMaker.protocol_path(protocol), base) if protocol else base

    @staticmethod
    def result_file(nodes, rate, tx_size, faults, protocol=None, config_name=None):
        return join(
            PathMaker.results_path(protocol, config_name),
            f'bench-{nodes}-{rate}-{tx_size}-{faults}.txt'
        )

    @staticmethod
    def txs_file(nodes, rate, tx_size, faults, protocol=None, config_name=None):
        return join(
            PathMaker.results_path(protocol, config_name),
            f'txs-{nodes}-{rate}-{tx_size}-{faults}.txt'
        )

    @staticmethod
    def latency_file(nodes, rate, tx_size, faults, protocol=None, config_name=None):
        return join(
            PathMaker.results_path(protocol, config_name),
            f'latency-{nodes}-{rate}-{tx_size}-{faults}.txt'
        )

    @staticmethod
    def plots_path():
        return 'plots'

    @staticmethod
    def agg_file(type, nodes, rate, tx_size, faults, max_latency):
        return join(
            PathMaker.plots_path(),
            f'{type}-{nodes}-{rate}-{tx_size}-{faults}-{max_latency}.txt'
        )

    @staticmethod
    def plot_file(name, ext):
        return join(PathMaker.plots_path(), f'{name}.{ext}')


class Color:
    HEADER = '\033[95m'
    OK_BLUE = '\033[94m'
    OK_GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


class Print:
    @staticmethod
    def heading(message):
        assert isinstance(message, str)
        print(f'{Color.OK_GREEN}{message}{Color.END}')

    @staticmethod
    def info(message):
        assert isinstance(message, str)
        print(message)

    @staticmethod
    def warn(message):
        assert isinstance(message, str)
        print(f'{Color.BOLD}{Color.WARNING}WARN{Color.END}: {message}')

    @staticmethod
    def error(e):
        assert isinstance(e, BenchError)
        print(f'\n{Color.BOLD}{Color.FAIL}ERROR{Color.END}: {e}\n')
        causes, current_cause = [], e.cause
        while isinstance(current_cause, BenchError):
            causes += [f'  {len(causes)}: {e.cause}\n']
            current_cause = current_cause.cause
        causes += [f'  {len(causes)}: {type(current_cause)}\n']
        causes += [f'  {len(causes)}: {current_cause}\n']
        print(f'Caused by: \n{"".join(causes)}\n')


def progress_bar(iterable, prefix='', suffix='', decimals=1, length=30, fill='█', print_end='\r'):
    total = len(iterable)

    def printProgressBar(iteration):
        formatter = '{0:.'+str(decimals)+'f}'
        percent = formatter.format(100 * (iteration / float(total)))
        filledLength = int(length * iteration // total)
        bar = fill * filledLength + '-' * (length - filledLength)
        print(f'\r{prefix} |{bar}| {percent}% {suffix}', end=print_end)

    printProgressBar(0)
    for i, item in enumerate(iterable):
        yield item
        printProgressBar(i + 1)
    print()
