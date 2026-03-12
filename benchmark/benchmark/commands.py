from benchmark.utils import PathMaker


class CommandMaker:

    @staticmethod
    def cleanup():
        return (
            f'rm -rf .db-* ; rm -f *.yaml ; rm -f .config_template.yaml ; '
            f'rm -rf {PathMaker.config_path()} ; mkdir -p {PathMaker.config_path()} ; '
            f'mkdir -p {PathMaker.results_path()} ; mkdir -p {PathMaker.stats_path()}'
        )

    @staticmethod
    def clean_logs():
        return (
            f'rm -rf {PathMaker.logs_path()} ; mkdir -p {PathMaker.logs_path()} ; '
            f'rm -rf {PathMaker.stats_path()} ; mkdir -p {PathMaker.stats_path()}'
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
