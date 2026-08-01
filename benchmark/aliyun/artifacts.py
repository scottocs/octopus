import hashlib
import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path


def sha256_file(filename):
    digest = hashlib.sha256()
    with open(filename, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(filename, value):
    filename = Path(filename)
    filename.parent.mkdir(parents=True, exist_ok=True)
    temporary = filename.with_suffix(filename.suffix + ".tmp")
    with open(temporary, "w", encoding="utf-8") as target:
        json.dump(value, target, ensure_ascii=False, indent=2, sort_keys=True)
        target.write("\n")
    os.replace(temporary, filename)


@dataclass(frozen=True)
class RunLayout:
    root: Path

    @property
    def config(self):
        return self.root / "config"

    @property
    def logs(self):
        return self.root / "logs"

    @property
    def stats(self):
        return self.root / "stats"

    @property
    def resources(self):
        return self.root / "resources"

    @property
    def results(self):
        return self.root / "results"

    @property
    def manifest(self):
        return self.root / "manifest.json"

    def prepare(self, clean=False):
        if clean and self.root.exists():
            shutil.rmtree(self.root)
        for directory in (
            self.config,
            self.logs,
            self.stats,
            self.resources,
            self.results,
        ):
            directory.mkdir(parents=True, exist_ok=True)


class ArtifactLayout:
    def __init__(self, output_root, campaign_id):
        self.campaign_root = Path(output_root) / campaign_id

    @property
    def campaign_manifest(self):
        return self.campaign_root / "campaign.json"

    def topology_file(self, phase):
        return self.campaign_root / f"topology-{phase}.csv"

    def run(self, protocol, config_name, run_index):
        return RunLayout(
            self.campaign_root
            / protocol
            / config_name
            / f"run-{int(run_index) + 1:03d}"
        )
