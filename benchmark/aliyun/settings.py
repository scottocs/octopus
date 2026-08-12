import ipaddress
import json
import os
from dataclasses import dataclass


class SettingsError(ValueError):
    pass


WAN8_REGIONS = (
    ("us-east-1", "US (Virginia)"),
    ("us-west-1", "US (Silicon Valley)"),
    ("eu-central-1", "Germany (Frankfurt)"),
    ("me-east-1", "UAE (Dubai)"),
    ("ap-northeast-1", "Japan (Tokyo)"),
    ("cn-hongkong", "China (Hong Kong)"),
    ("ap-southeast-1", "Singapore"),
    ("ap-southeast-5", "Indonesia (Jakarta)"),
)


@dataclass(frozen=True)
class SshSettings:
    user: str
    key_name: str
    key_path: str
    controller_cidr: str
    port: int = 22
    connect_timeout_seconds: int = 30


@dataclass(frozen=True)
class RegionSettings:
    id: str
    name: str
    zone_id: str
    v_switch_id: str
    security_group_id: str
    vpc_id: str = ""
    image_id: str = ""


@dataclass(frozen=True)
class InstanceSettings:
    type: str
    charge_type: str
    internet_charge_type: str
    internet_max_bandwidth_out_mbps: int
    system_disk_category: str
    system_disk_gib: int
    image_name_pattern: str
    auto_release_minutes: int
    spot_strategy: str = "NoSpot"
    spot_duration: int = 0


@dataclass(frozen=True)
class RuntimeSettings:
    resource_sample_interval_seconds: float = 1.0
    synchronized_start_delay_seconds: int = 12
    max_parallelism: int = 16
    output_root: str = "download/aliyun"


@dataclass(frozen=True)
class AliyunSettings:
    ssh: SshSettings
    p2p_port: int
    regions: tuple
    instance: InstanceSettings
    runtime: RuntimeSettings
    credentials_file: str = ""
    project_tag: str = "octopus"

    @classmethod
    def load(
        cls,
        filename="settings.aliyun.json",
        require_complete=True,
        require_wan8=True,
    ):
        try:
            with open(filename, "r", encoding="utf-8") as source:
                raw = json.load(source)
        except (OSError, json.JSONDecodeError) as error:
            raise SettingsError(str(error)) from error

        try:
            ssh_raw = raw["ssh"]
            ssh = SshSettings(
                user=str(ssh_raw.get("user", "root")),
                key_name=str(ssh_raw["key_name"]),
                key_path=os.path.expandvars(os.path.expanduser(str(ssh_raw["key_path"]))),
                controller_cidr=str(ssh_raw["controller_cidr"]),
                port=int(ssh_raw.get("port", 22)),
                connect_timeout_seconds=int(ssh_raw.get("connect_timeout_seconds", 30)),
            )
            regions = tuple(
                RegionSettings(
                    id=str(item["id"]),
                    name=str(item.get("name", item["id"])),
                    zone_id=str(item.get("zone_id", "")),
                    v_switch_id=str(item.get("v_switch_id", "")),
                    security_group_id=str(item.get("security_group_id", "")),
                    vpc_id=str(item.get("vpc_id", "")),
                    image_id=str(item.get("image_id", "")),
                )
                for item in raw["regions"]
            )
            instance_raw = raw["instance"]
            instance = InstanceSettings(
                type=str(instance_raw["type"]),
                charge_type=str(instance_raw.get("charge_type", "PostPaid")),
                internet_charge_type=str(
                    instance_raw.get("internet_charge_type", "PayByTraffic")
                ),
                internet_max_bandwidth_out_mbps=int(
                    instance_raw.get("internet_max_bandwidth_out_mbps", 100)
                ),
                system_disk_category=str(
                    instance_raw.get("system_disk_category", "cloud_essd")
                ),
                system_disk_gib=int(instance_raw.get("system_disk_gib", 20)),
                image_name_pattern=str(
                    instance_raw.get("image_name_pattern", "ubuntu_22_04_x64*")
                ),
                auto_release_minutes=int(instance_raw.get("auto_release_minutes", 120)),
                spot_strategy=str(instance_raw.get("spot_strategy", "NoSpot")),
                spot_duration=int(instance_raw.get("spot_duration", 0)),
            )
            runtime_raw = raw.get("runtime", {})
            runtime = RuntimeSettings(
                resource_sample_interval_seconds=float(
                    runtime_raw.get("resource_sample_interval_seconds", 1.0)
                ),
                synchronized_start_delay_seconds=int(
                    runtime_raw.get("synchronized_start_delay_seconds", 12)
                ),
                max_parallelism=int(runtime_raw.get("max_parallelism", 16)),
                output_root=str(runtime_raw.get("output_root", "download/aliyun")),
            )
            settings = cls(
                ssh=ssh,
                p2p_port=int(raw.get("p2p_port", 9000)),
                regions=regions,
                instance=instance,
                runtime=runtime,
                credentials_file=os.path.expandvars(
                    os.path.expanduser(str(raw.get("credentials_file", "")))
                ),
                project_tag=str(raw.get("project_tag", "octopus")),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise SettingsError(f"Malformed Alibaba Cloud settings: {error}") from error

        settings.validate(
            require_complete=require_complete,
            require_wan8=require_wan8,
        )
        return settings

    def validate(self, require_complete=True, require_wan8=True):
        if not self.project_tag or not self.project_tag.replace("-", "").isalnum():
            raise SettingsError("project_tag must be a simple non-empty identifier")
        if not 1 <= self.p2p_port <= 65535:
            raise SettingsError("p2p_port must be between 1 and 65535")
        if not 1 <= self.ssh.port <= 65535:
            raise SettingsError("ssh.port must be between 1 and 65535")
        if self.ssh.port == self.p2p_port:
            raise SettingsError("ssh.port and p2p_port must be different")
        if not self.regions:
            raise SettingsError("at least one region is required")
        ids = [region.id for region in self.regions]
        if len(ids) != len(set(ids)):
            raise SettingsError("region IDs must be unique")
        if require_wan8:
            expected = [region_id for region_id, _ in WAN8_REGIONS]
            if ids != expected:
                raise SettingsError(
                    "WAN8 regions must appear exactly in node order: "
                    + ", ".join(expected)
                )
        if self.instance.internet_max_bandwidth_out_mbps != 100:
            raise SettingsError("WAN benchmark bandwidth must be exactly 100 Mbps")
        if self.instance.charge_type != "PostPaid":
            raise SettingsError("the active benchmark supports PostPaid instances only")
        if self.instance.internet_charge_type not in {"PayByTraffic", "PayByBandwidth"}:
            raise SettingsError("invalid internet_charge_type")
        if self.instance.system_disk_gib < 20:
            raise SettingsError("system disk must be at least 20 GiB")
        if not 30 <= self.instance.auto_release_minutes <= 1440:
            raise SettingsError("auto_release_minutes must be between 30 and 1440")
        if self.runtime.resource_sample_interval_seconds <= 0:
            raise SettingsError("resource sampling interval must be positive")
        if self.runtime.synchronized_start_delay_seconds < 5:
            raise SettingsError("synchronized start delay must be at least 5 seconds")
        if self.runtime.max_parallelism < 1:
            raise SettingsError("max_parallelism must be positive")
        try:
            network = ipaddress.ip_network(self.ssh.controller_cidr, strict=False)
            if network.version != 4 or network.prefixlen != 32:
                raise SettingsError("controller_cidr must identify one IPv4 address (/32)")
        except ValueError as error:
            raise SettingsError("controller_cidr must be a valid IPv4 CIDR") from error

        if require_complete:
            for region in self.regions:
                missing = [
                    name
                    for name in ("zone_id", "v_switch_id", "security_group_id")
                    if not getattr(region, name)
                ]
                if missing:
                    raise SettingsError(
                        f"region {region.id} is missing: {', '.join(missing)}"
                    )
            if not os.path.isfile(self.ssh.key_path):
                raise SettingsError(f"SSH private key not found: {self.ssh.key_path}")
            if self.credentials_file and not os.path.isfile(self.credentials_file):
                raise SettingsError(
                    f"Alibaba Cloud credentials file not found: {self.credentials_file}"
                )
