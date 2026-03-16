from benchmark.utils import PathMaker


class CommandMaker:

    @staticmethod
    def cleanup(protocol=None, config_name=None):
        config_dir = PathMaker.config_path(protocol, config_name).replace('\\', '/')
        results_dir = PathMaker.results_path(protocol, config_name).replace('\\', '/')
        stats_dir = PathMaker.stats_path(protocol, config_name).replace('\\', '/')
        return (
            f'rm -rf .db-* ; rm -f *.yaml ; rm -f .config_template.yaml ; '
            f'rm -rf {config_dir} ; mkdir -p {config_dir} ; '
            f'mkdir -p {results_dir} ; mkdir -p {stats_dir}'
        )

    @staticmethod
    def clean_logs(protocol=None, config_name=None):
        logs_dir = PathMaker.logs_path(protocol, config_name).replace('\\', '/')
        stats_dir = PathMaker.stats_path(protocol, config_name).replace('\\', '/')
        return (
            f'rm -rf {logs_dir} ; mkdir -p {logs_dir} ; '
            f'rm -rf {stats_dir} ; mkdir -p {stats_dir}'
        )

    @staticmethod
    def compile(repo_name='octopus'):
        return f'cd {repo_name} && go build -o octopus-node .'

    @staticmethod
    def generate_configs(config_gen_path, template_path, output_dir):
        """Run the Go config_gen tool to generate per-node YAML configs."""
        return (
            f'cd {config_gen_path} && '
            f'go run main.go --template {template_path} --output-dir {output_dir}'
        )

    @staticmethod
    def run_node(config_file, stats_dir='./stats', debug=False):
        assert isinstance(config_file, str)
        return f'./octopus-node --config {config_file} --stats-dir {stats_dir}'

    @staticmethod
    def kill():
        return 'tmux kill-server'

    @staticmethod
    def alias_binary(origin):
        assert isinstance(origin, str)
        return f'rm -f octopus-node ; ln -s {origin} octopus-node'
