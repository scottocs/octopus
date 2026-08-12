import json
import os
import tempfile
import time
from dataclasses import dataclass

from .client import (
    CONTROL_PLANE_CONNECT_TIMEOUT_MS,
    CONTROL_PLANE_READ_TIMEOUT_MS,
    AliyunSdkError,
    RegionalEcsApi,
    _error_text,
)
from .credentials import load_access_key_file
from .parallel import parallel_map


@dataclass(frozen=True)
class FoundationResult:
    region_id: str
    zone_id: str
    vpc_id: str
    v_switch_id: str
    security_group_id: str
    key_pair_name: str


def _credential_client(credentials_file):
    try:
        from alibabacloud_credentials.client import Client as CredentialClient
        from alibabacloud_credentials import models as credential_models
    except ImportError as error:
        raise AliyunSdkError(
            "Alibaba Cloud SDK is not installed; run pip install -r requirements.txt"
        ) from error

    if not credentials_file:
        return CredentialClient()
    access_key_id, access_key_secret = load_access_key_file(credentials_file)
    return CredentialClient(
        credential_models.Config(
            type="access_key",
            access_key_id=access_key_id,
            access_key_secret=access_key_secret,
        )
    )


class RegionalFoundationApi:
    """Create or reuse the free, persistent resources required by one WAN node."""

    def __init__(
        self,
        region_id,
        credentials_file="",
        ecs_client=None,
        vpc_client=None,
    ):
        self.region_id = region_id
        if ecs_client is None or vpc_client is None:
            try:
                from alibabacloud_ecs20140526.client import Client as EcsClient
                from alibabacloud_vpc20160428.client import Client as VpcClient
                from alibabacloud_tea_openapi import models as open_api_models
            except ImportError as error:
                raise AliyunSdkError(
                    "Alibaba Cloud SDK is not installed; run pip install -r requirements.txt"
                ) from error

            credential = _credential_client(credentials_file)
            if ecs_client is None:
                ecs_client = EcsClient(
                    open_api_models.Config(
                        credential=credential,
                        region_id=region_id,
                        endpoint=f"ecs.{region_id}.aliyuncs.com",
                        connect_timeout=CONTROL_PLANE_CONNECT_TIMEOUT_MS,
                        read_timeout=CONTROL_PLANE_READ_TIMEOUT_MS,
                    )
                )
            if vpc_client is None:
                vpc_client = VpcClient(
                    open_api_models.Config(
                        credential=credential,
                        region_id=region_id,
                        endpoint=f"vpc.{region_id}.aliyuncs.com",
                        connect_timeout=CONTROL_PLANE_CONNECT_TIMEOUT_MS,
                        read_timeout=CONTROL_PLANE_READ_TIMEOUT_MS,
                    )
                )
        self.ecs_client = ecs_client
        self.vpc_client = vpc_client
        self.ecs_api = RegionalEcsApi(region_id, client=ecs_client)

    @staticmethod
    def _ecs_models():
        from alibabacloud_ecs20140526 import models

        return models

    @staticmethod
    def _vpc_models():
        from alibabacloud_vpc20160428 import models

        return models

    def ensure(
        self,
        project_tag,
        instance_settings,
        key_pair_name,
        public_key_body,
        controller_cidr,
        ssh_port,
        vpc_cidr,
        v_switch_cidr,
    ):
        prefix = f"{project_tag}-bench"
        tags = {"Project": project_tag, "ManagedBy": "octopus-benchmark"}
        zone_id = self._pick_zone(instance_settings)
        vpc_id = self._ensure_vpc(f"{prefix}-vpc", vpc_cidr, tags)
        v_switch_id, zone_id = self._ensure_vswitch(
            f"{prefix}-vsw", vpc_id, zone_id, v_switch_cidr, tags
        )
        security_group_id = self._ensure_security_group(
            f"{prefix}-sg", vpc_id, tags
        )
        self._ensure_ssh_rule(security_group_id, controller_cidr, ssh_port)
        self._ensure_key_pair(key_pair_name, public_key_body, tags)
        return FoundationResult(
            region_id=self.region_id,
            zone_id=zone_id,
            vpc_id=vpc_id,
            v_switch_id=v_switch_id,
            security_group_id=security_group_id,
            key_pair_name=key_pair_name,
        )

    def _pick_zone(self, settings):
        models = self._ecs_models()
        request = models.DescribeZonesRequest(
            region_id=self.region_id,
            instance_charge_type=settings.charge_type,
            spot_strategy=settings.spot_strategy,
            verbose=True,
        )
        try:
            response = self.ecs_client.describe_zones(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        zones = list(
            getattr(getattr(response.body, "zones", None), "zone", None) or []
        )
        candidates = []
        for zone in zones:
            instance_types = list(
                getattr(
                    getattr(zone, "available_instance_types", None),
                    "instance_types",
                    None,
                )
                or []
            )
            disk_categories = list(
                getattr(
                    getattr(zone, "available_disk_categories", None),
                    "disk_categories",
                    None,
                )
                or []
            )
            if settings.type in instance_types and (
                not disk_categories
                or settings.system_disk_category in disk_categories
            ):
                candidates.append(zone.zone_id)
        for zone_id in sorted(candidates):
            available, _ = self.ecs_api.check_instance_available(
                zone_id, settings.type, settings
            )
            if available:
                return zone_id
        raise AliyunSdkError(
            f"no zone currently offers {settings.type} with "
            f"{settings.system_disk_category} in {self.region_id}"
        )

    def _ensure_vpc(self, name, cidr, tags):
        models = self._vpc_models()
        query_tags = [
            models.DescribeVpcsRequestTag(key=key, value=value)
            for key, value in tags.items()
        ]
        try:
            response = self.vpc_client.describe_vpcs(
                models.DescribeVpcsRequest(
                    region_id=self.region_id,
                    vpc_name=name,
                    tag=query_tags,
                    page_size=50,
                )
            )
            vpcs = list(
                getattr(getattr(response.body, "vpcs", None), "vpc", None) or []
            )
            if vpcs:
                vpcs.sort(key=lambda item: item.vpc_id)
                return vpcs[0].vpc_id
            create_tags = [
                models.CreateVpcRequestTag(key=key, value=value)
                for key, value in tags.items()
            ]
            response = self.vpc_client.create_vpc(
                models.CreateVpcRequest(
                    region_id=self.region_id,
                    vpc_name=name,
                    cidr_block=cidr,
                    description="Persistent foundation for Octopus WAN benchmarks",
                    client_token=f"octopus-foundation-vpc-{self.region_id}",
                    tag=create_tags,
                )
            )
            vpc_id = response.body.vpc_id
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        self._wait_for_vpc(vpc_id)
        return vpc_id

    def _wait_for_vpc(self, vpc_id, timeout_seconds=60):
        models = self._vpc_models()
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                response = self.vpc_client.describe_vpcs(
                    models.DescribeVpcsRequest(
                        region_id=self.region_id,
                        vpc_id=vpc_id,
                        page_size=10,
                    )
                )
            except Exception as error:
                raise AliyunSdkError(_error_text(error)) from error
            vpcs = list(
                getattr(getattr(response.body, "vpcs", None), "vpc", None) or []
            )
            if vpcs and (getattr(vpcs[0], "status", "") or "").lower() == "available":
                return
            time.sleep(2)
        raise AliyunSdkError(f"VPC {vpc_id} did not become available within 60s")

    def _ensure_vswitch(self, name, vpc_id, zone_id, cidr, tags):
        models = self._vpc_models()
        query_tags = [
            models.DescribeVSwitchesRequestTag(key=key, value=value)
            for key, value in tags.items()
        ]
        try:
            response = self.vpc_client.describe_vswitches(
                models.DescribeVSwitchesRequest(
                    region_id=self.region_id,
                    vpc_id=vpc_id,
                    v_switch_name=name,
                    tag=query_tags,
                    page_size=50,
                )
            )
            switches = list(
                getattr(
                    getattr(response.body, "v_switches", None),
                    "v_switch",
                    None,
                )
                or []
            )
            if switches:
                switches.sort(key=lambda item: item.v_switch_id)
                return switches[0].v_switch_id, switches[0].zone_id
            create_tags = [
                models.CreateVSwitchRequestTag(key=key, value=value)
                for key, value in tags.items()
            ]
            response = self.vpc_client.create_vswitch(
                models.CreateVSwitchRequest(
                    region_id=self.region_id,
                    vpc_id=vpc_id,
                    zone_id=zone_id,
                    v_switch_name=name,
                    cidr_block=cidr,
                    description="Persistent foundation for Octopus WAN benchmarks",
                    client_token=f"octopus-foundation-vsw-{self.region_id}",
                    tag=create_tags,
                )
            )
            return response.body.v_switch_id, zone_id
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error

    def _ensure_security_group(self, name, vpc_id, tags):
        models = self._ecs_models()
        query_tags = [
            models.DescribeSecurityGroupsRequestTag(key=key, value=value)
            for key, value in tags.items()
        ]
        try:
            response = self.ecs_client.describe_security_groups(
                models.DescribeSecurityGroupsRequest(
                    region_id=self.region_id,
                    vpc_id=vpc_id,
                    security_group_name=name,
                    tag=query_tags,
                    page_size=50,
                )
            )
            groups = list(
                getattr(
                    getattr(response.body, "security_groups", None),
                    "security_group",
                    None,
                )
                or []
            )
            if groups:
                groups.sort(key=lambda item: item.security_group_id)
                return groups[0].security_group_id
            create_tags = [
                models.CreateSecurityGroupRequestTag(key=key, value=value)
                for key, value in tags.items()
            ]
            response = self.ecs_client.create_security_group(
                models.CreateSecurityGroupRequest(
                    region_id=self.region_id,
                    vpc_id=vpc_id,
                    security_group_name=name,
                    security_group_type="normal",
                    description="Dedicated Octopus WAN benchmark security group",
                    client_token=f"octopus-foundation-sg-{self.region_id}",
                    tag=create_tags,
                )
            )
            return response.body.security_group_id
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error

    def _ensure_ssh_rule(self, security_group_id, controller_cidr, ssh_port):
        models = self._ecs_models()
        request = models.AuthorizeSecurityGroupRequest(
            region_id=self.region_id,
            security_group_id=security_group_id,
            source_cidr_ip=controller_cidr,
            ip_protocol="tcp",
            port_range=f"{int(ssh_port)}/{int(ssh_port)}",
            policy="accept",
            priority="1",
            description=f"octopus:foundation:ssh:{int(ssh_port)}",
            client_token=f"octopus-foundation-ssh-{int(ssh_port)}-{self.region_id}",
        )
        try:
            self.ecs_client.authorize_security_group(request)
        except Exception as error:
            if getattr(error, "code", "") in {
                "InvalidPermission.Duplicate",
                "InvalidSecurityGroupRule.Duplicate",
            }:
                return
            raise AliyunSdkError(_error_text(error)) from error

    def _ensure_key_pair(self, name, public_key_body, tags):
        models = self._ecs_models()
        try:
            response = self.ecs_client.describe_key_pairs(
                models.DescribeKeyPairsRequest(
                    region_id=self.region_id,
                    key_pair_name=name,
                    include_public_key=True,
                    page_size=50,
                )
            )
            pairs = list(
                getattr(
                    getattr(response.body, "key_pairs", None),
                    "key_pair",
                    None,
                )
                or []
            )
            if pairs:
                return
            request_tags = [
                models.ImportKeyPairRequestTag(key=key, value=value)
                for key, value in tags.items()
            ]
            self.ecs_client.import_key_pair(
                models.ImportKeyPairRequest(
                    region_id=self.region_id,
                    key_pair_name=name,
                    public_key_body=public_key_body,
                    tag=request_tags,
                )
            )
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error


class AliyunFoundationManager:
    def __init__(self, settings, api_factory=RegionalFoundationApi):
        self.settings = settings
        self.api_factory = api_factory

    def bootstrap(self, settings_filename, public_key_path=""):
        public_key_path = public_key_path or f"{self.settings.ssh.key_path}.pub"
        public_key_path = os.path.expandvars(os.path.expanduser(public_key_path))
        try:
            with open(public_key_path, "r", encoding="utf-8") as source:
                public_key = source.read().strip()
        except OSError as error:
            raise ValueError(f"SSH public key not found: {public_key_path}") from error
        if not public_key.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
            raise ValueError(f"unsupported SSH public key: {public_key_path}")

        indexed_regions = list(enumerate(self.settings.regions))

        def worker(item):
            index, region = item
            second_octet = 80 + index
            api = self.api_factory(
                region.id,
                credentials_file=self.settings.credentials_file,
            )
            return api.ensure(
                project_tag=self.settings.project_tag,
                instance_settings=self.settings.instance,
                key_pair_name=self.settings.ssh.key_name,
                public_key_body=public_key,
                controller_cidr=self.settings.ssh.controller_cidr,
                ssh_port=self.settings.ssh.port,
                vpc_cidr=f"10.{second_octet}.0.0/16",
                v_switch_cidr=f"10.{second_octet}.0.0/24",
            )

        results = parallel_map(
            "bootstrap foundation",
            indexed_regions,
            worker,
            key=lambda item: item[1].id,
            max_workers=self.settings.runtime.max_parallelism,
        )
        self._write_settings(settings_filename, results)
        return results

    @staticmethod
    def _write_settings(filename, results):
        try:
            with open(filename, "r", encoding="utf-8") as source:
                raw = json.load(source)
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"cannot update settings: {filename}") from error
        by_region = {result.region_id: result for result in results}
        for region in raw.get("regions", []):
            result = by_region.get(region.get("id"))
            if result:
                region["zone_id"] = result.zone_id
                region["vpc_id"] = result.vpc_id
                region["v_switch_id"] = result.v_switch_id
                region["security_group_id"] = result.security_group_id

        directory = os.path.dirname(os.path.abspath(filename))
        handle, temporary = tempfile.mkstemp(
            prefix=".settings.aliyun.", suffix=".json", dir=directory, text=True
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as target:
                json.dump(raw, target, indent=2, ensure_ascii=False)
                target.write("\n")
            os.replace(temporary, filename)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
