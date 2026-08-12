import json
import os
import random
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from benchmark.config import BenchParameters, ConfigError

from .models import CloudHost
from .runner import WanRunner
from .topology import (
    TopologyError,
    active_node_ids,
    balanced_faulty_nodes,
    maximum_faults,
    node_ids_by_region,
    validate_faulty_nodes,
    validate_node_count,
)


SUPPORTED_PROTOCOLS = ("octopus", "dumbong", "aleabft")


class MatrixError(ValueError):
    pass


@dataclass(frozen=True)
class MatrixCampaign:
    id: str
    stage: str
    replicate: int
    purpose: str
    requires: tuple
    order_seed: int
    cases: tuple
    node_count: int
    faulty_nodes: tuple

    @property
    def run_count(self):
        return sum(int(case["runs"]) for case in self.cases)

    @property
    def active_seconds(self):
        return sum(int(case["duration"]) * int(case["runs"]) for case in self.cases)

    @property
    def active_node_ids(self):
        return active_node_ids(self.node_count, self.faulty_nodes)

    @property
    def provisioned_instances(self):
        return len(self.active_node_ids)

    def allocation(self, region_count=8):
        return node_ids_by_region(
            self.node_count,
            self.faulty_nodes,
            region_count=region_count,
        )

    def estimate(self, bandwidth_mbps=100):
        instances = self.provisioned_instances
        return {
            "campaign": self.id,
            "stage": self.stage,
            "replicate": self.replicate,
            "logical_nodes": self.node_count,
            "faults": len(self.faulty_nodes),
            "instances": instances,
            "cases": len(self.cases),
            "runs": self.run_count,
            "active_seconds": self.active_seconds,
            "active_minutes": self.active_seconds / 60,
            "instance_hours": instances * self.active_seconds / 3600,
            "max_egress_gb": (
                instances
                * self.active_seconds
                * int(bandwidth_mbps)
                * 1_000_000
                / 8
                / 1_000_000_000
            ),
        }


@dataclass(frozen=True)
class ExperimentMatrix:
    name: str
    description: str
    fixed: dict
    campaigns: tuple
    source: str

    @classmethod
    def load(cls, filename):
        filename = os.path.abspath(os.path.expanduser(os.path.expandvars(str(filename))))
        try:
            with open(filename, "r", encoding="utf-8") as source:
                raw = json.load(source)
        except (OSError, json.JSONDecodeError) as error:
            raise MatrixError(f"cannot read experiment matrix {filename}: {error}") from error
        if raw.get("schema_version") not in {1, 2}:
            raise MatrixError("experiment matrix schema_version must be 1 or 2")
        fixed = dict(raw.get("fixed") or {})
        cls._validate_fixed(fixed)
        campaign_values = []
        seen_ids = set()
        for item in raw.get("campaigns") or []:
            campaign = cls._expand_campaign(fixed, item)
            if campaign.id in seen_ids:
                raise MatrixError(f"duplicate campaign id: {campaign.id}")
            seen_ids.add(campaign.id)
            missing = [value for value in campaign.requires if value not in seen_ids]
            if missing:
                raise MatrixError(
                    f"campaign {campaign.id} requires a later or unknown campaign: "
                    + ", ".join(missing)
                )
            campaign_values.append(campaign)
        if not campaign_values:
            raise MatrixError("experiment matrix must contain at least one campaign")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise MatrixError("experiment matrix name is required")
        return cls(
            name=name,
            description=str(raw.get("description") or "").strip(),
            fixed=fixed,
            campaigns=tuple(campaign_values),
            source=filename,
        )

    @staticmethod
    def _validate_fixed(fixed):
        if int(fixed.get("tx_size", 0)) <= 0:
            raise MatrixError("fixed.tx_size must be positive")
        if not bool(fixed.get("use_threshold_crypto", False)):
            raise MatrixError("paper matrix must use real threshold cryptography")
        if int(fixed.get("round", 0)) <= 0:
            raise MatrixError("fixed.round must be positive")

    @staticmethod
    def _group_nodes(fixed, group):
        raw = group.get("nodes", fixed.get("nodes"))
        raw = raw if isinstance(raw, list) else [raw]
        if not raw or raw == [None]:
            raise MatrixError("every matrix group must declare nodes")
        try:
            return [validate_node_count(value) for value in raw]
        except TopologyError as error:
            raise MatrixError(str(error)) from error

    @classmethod
    def _expand_campaign(cls, fixed, item):
        campaign_id = str(item.get("id") or "").strip()
        if not campaign_id:
            raise MatrixError("campaign id is required")
        stage = str(item.get("stage") or campaign_id)
        diagnostic_stage = stage.startswith("diagnostic")
        order_seed = int(item.get("order_seed", 0))
        cases = []
        seen_names = set()
        allocation_keys = set()
        groups = item.get("groups") or []
        if not groups:
            raise MatrixError(f"campaign {campaign_id} has no groups")
        for group in groups:
            group_id = str(group.get("id") or "").strip()
            protocols = [str(value).strip().lower() for value in group.get("protocols") or []]
            unknown = [value for value in protocols if value not in SUPPORTED_PROTOCOLS]
            if not protocols or unknown:
                raise MatrixError(
                    f"campaign {campaign_id}/{group_id} has invalid protocols: {unknown}"
                )
            batch_sizes = [int(value) for value in group.get("batch_sizes") or []]
            if not batch_sizes or any(value <= 0 for value in batch_sizes):
                raise MatrixError(
                    f"campaign {campaign_id}/{group_id} needs positive batch_sizes"
                )
            variants = group.get("octopus_variants") or [
                {"aba_row_threshold": 10, "producer_space": 30}
            ]
            root_only_best_case = bool(
                group.get("octopus_root_only_best_case", False)
            )
            if root_only_best_case and protocols != ["octopus"]:
                raise MatrixError(
                    f"campaign {campaign_id}/{group_id} root-only best case "
                    "requires protocols=[octopus]"
                )
            for variant in variants:
                threshold = int(variant.get("aba_row_threshold", 0))
                producer_space = int(variant.get("producer_space", 0))
                if not diagnostic_stage and (threshold != 10 or producer_space != 30):
                    raise MatrixError(
                        "paper matrix fixes Octopus aba_row_threshold=10 and producer_space=30"
                    )

            for node_count in cls._group_nodes(fixed, group):
                raw_faults = group.get("faults", 0)
                faults = (
                    maximum_faults(node_count)
                    if str(raw_faults).strip().lower() in {"max", "auto"}
                    else int(raw_faults)
                )
                raw_faulty = group.get("faulty_nodes")
                faulty_nodes = (
                    balanced_faulty_nodes(node_count, faults)
                    if raw_faulty is None
                    else validate_faulty_nodes(node_count, raw_faulty)
                )
                if len(faulty_nodes) != faults:
                    raise MatrixError(
                        f"campaign {campaign_id}/{group_id} must name exactly {faults} faults"
                    )
                if root_only_best_case and faults != 0:
                    raise MatrixError(
                        f"campaign {campaign_id}/{group_id} root-only best case "
                        "requires faults=0"
                    )
                allocation_keys.add((node_count, faulty_nodes))
                for protocol in protocols:
                    protocol_variants = variants if protocol == "octopus" else [
                        {"aba_row_threshold": 1, "producer_space": 51}
                    ]
                    for batch_size in batch_sizes:
                        for variant in protocol_variants:
                            raw_case = {
                                "nodes": [node_count],
                                "tx_size": int(group.get("tx_size", fixed["tx_size"])),
                                "faults": faults,
                                "faulty_nodes": list(faulty_nodes),
                                "duration": int(group["duration_seconds"]),
                                "runs": int(group.get("runs", 1)),
                                "protocol": protocol,
                                "batch_size": batch_size,
                                "round": int(group.get("round", fixed["round"])),
                                "log_level": int(group.get("log_level", fixed["log_level"])),
                                "use_threshold_crypto": bool(
                                    group.get(
                                        "use_threshold_crypto",
                                        fixed["use_threshold_crypto"],
                                    )
                                ),
                                "aba_row_threshold": int(variant["aba_row_threshold"]),
                                "producer_space": int(variant["producer_space"]),
                                "octopus_root_only_best_case": root_only_best_case,
                                "matrix_campaign": campaign_id,
                                "matrix_group": group_id,
                                "matrix_replicate": int(item.get("replicate", 0)),
                            }
                            if raw_case["round"] != int(fixed["round"]):
                                raise MatrixError(
                                    f"{campaign_id}/{group_id} overrides "
                                    f"fixed round={int(fixed['round'])}"
                                )
                            try:
                                parameters = BenchParameters(raw_case)
                            except ConfigError as error:
                                raise MatrixError(
                                    f"invalid case in {campaign_id}/{group_id}: {error}"
                                ) from error
                            config_name = f"{protocol}/{parameters.config_name(node_count)}"
                            if config_name in seen_names:
                                raise MatrixError(
                                    f"campaign {campaign_id} contains duplicate case {config_name}"
                                )
                            seen_names.add(config_name)
                            cases.append(raw_case)
        if len(allocation_keys) != 1:
            raise MatrixError(
                f"campaign {campaign_id} mixes node/fault allocations; split it into waves"
            )
        node_count, faulty_nodes = next(iter(allocation_keys))
        random.Random(order_seed).shuffle(cases)
        return MatrixCampaign(
            id=campaign_id,
            stage=stage,
            replicate=int(item.get("replicate", 0)),
            purpose=str(item.get("purpose") or ""),
            requires=tuple(str(value) for value in item.get("requires") or []),
            order_seed=order_seed,
            cases=tuple(cases),
            node_count=node_count,
            faulty_nodes=faulty_nodes,
        )

    def select(self, selector="all"):
        selector = str(selector).strip()
        if not selector or selector.lower() == "all":
            return self.campaigns
        wanted = {value.strip() for value in selector.split(",") if value.strip()}
        selected = tuple(campaign for campaign in self.campaigns if campaign.id in wanted)
        missing = wanted - {campaign.id for campaign in selected}
        if missing:
            raise MatrixError("unknown matrix campaign(s): " + ", ".join(sorted(missing)))
        return selected

    def estimate(self, selector="all", bandwidth_mbps=100):
        rows = [
            campaign.estimate(bandwidth_mbps=bandwidth_mbps)
            for campaign in self.select(selector)
        ]
        total = {
            "campaigns": len(rows),
            "cases": sum(row["cases"] for row in rows),
            "runs": sum(row["runs"] for row in rows),
            "active_seconds": sum(row["active_seconds"] for row in rows),
            "instance_hours": sum(row["instance_hours"] for row in rows),
            "max_egress_gb": sum(row["max_egress_gb"] for row in rows),
        }
        return rows, total

    def preflight(self, settings, selector="all"):
        output_root = Path(__file__).resolve().parents[1] / ".cache" / "aliyun" / "preflight"
        preflight_settings = replace(
            settings,
            runtime=replace(settings.runtime, output_root=str(output_root)),
        )
        builder = WanRunner(preflight_settings, "matrix-build", [])
        build = builder.build_before_instances()
        prepared_count = 0
        config_count = 0
        for campaign in self.select(selector):
            hosts = []
            for node_id in campaign.active_node_ids:
                region = settings.regions[node_id % len(settings.regions)]
                hosts.append(
                    CloudHost(
                        node_id=node_id,
                        region_id=region.id,
                        region_name=region.name,
                        zone_id=region.zone_id,
                        instance_id=f"preflight-{node_id}",
                        ssh_ip=f"198.51.100.{node_id + 1}",
                        p2p_ip=f"198.51.100.{node_id + 1}",
                    )
                )
            runner = WanRunner(preflight_settings, campaign.id, hosts)
            runner.config_gen_binary = builder.config_gen_binary
            prepared = runner.prepare_cases(campaign.cases)
            prepared_count += len(prepared)
            for case in prepared:
                config_files = sorted(case.layouts[0].config.glob("node*_0.yaml"))
                expected = max(case.parameters.nodes)
                if len(config_files) != expected:
                    raise MatrixError(
                        f"preflight generated {len(config_files)} configs for "
                        f"{campaign.id}/{case.config_name}; expected {expected}"
                    )
                actual_faulty = set()
                for filename in config_files:
                    with open(filename, "r", encoding="utf-8") as source:
                        config = yaml.safe_load(source)
                    node_id = int(str(config["name"])[4:])
                    if bool(config.get("is_faulty", False)):
                        actual_faulty.add(node_id)
                    if int(config.get("faulty_number", -1)) != case.parameters.faults:
                        raise MatrixError(f"fault count mismatch in {filename}")
                    if sorted(config.get("faulty_nodes") or []) != case.parameters.faulty_nodes:
                        raise MatrixError(f"fault list mismatch in {filename}")
                    if config.get("protocol") != case.parameters.protocol:
                        raise MatrixError(f"protocol mismatch in {filename}")
                    if int(config.get("batch_size", 0)) != case.parameters.batch_size:
                        raise MatrixError(f"batch_size mismatch in {filename}")
                    if int(config.get("round", 0)) != case.parameters.round:
                        raise MatrixError(
                            f"round mismatch in {filename}: "
                            f"got {config.get('round')}, expected {case.parameters.round}"
                        )
                if actual_faulty != set(case.parameters.faulty_nodes):
                    raise MatrixError(
                        f"fault assignment mismatch in {campaign.id}/{case.config_name}: "
                        f"got {sorted(actual_faulty)}, expected {case.parameters.faulty_nodes}"
                    )
                config_count += len(config_files)
        return {
            "matrix": self.name,
            "campaigns": len(self.select(selector)),
            "cases": prepared_count,
            "configs": config_count,
            "node_binary_sha256": build["node_binary_sha256"],
            "bundle_sha256": build["bundle_sha256"],
            "output_root": str(output_root),
        }
