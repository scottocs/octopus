import base64
import json
from datetime import datetime, timezone


CONTROL_PLANE_CONNECT_TIMEOUT_MS = 30_000
CONTROL_PLANE_READ_TIMEOUT_MS = 60_000


class AliyunSdkError(RuntimeError):
    pass


def _error_text(error):
    code = getattr(error, "code", "")
    message = getattr(error, "message", "") or str(error)
    return f"{code}: {message}" if code else message


class RegionalEcsApi:
    """Small typed wrapper around the Alibaba Cloud ECS 2014-05-26 SDK."""

    def __init__(self, region_id, client=None, credentials_file=""):
        self.region_id = region_id
        if client is None:
            try:
                from alibabacloud_credentials.client import Client as CredentialClient
                from alibabacloud_credentials import models as credential_models
                from alibabacloud_ecs20140526.client import Client as EcsClient
                from alibabacloud_tea_openapi import models as open_api_models
            except ImportError as error:
                raise AliyunSdkError(
                    "Alibaba Cloud SDK is not installed; run pip install -r requirements.txt"
                ) from error

            if credentials_file:
                from .credentials import load_access_key_file

                access_key_id, access_key_secret = load_access_key_file(
                    credentials_file
                )
                credential = CredentialClient(
                    credential_models.Config(
                        type="access_key",
                        access_key_id=access_key_id,
                        access_key_secret=access_key_secret,
                    )
                )
            else:
                credential = CredentialClient()
            config = open_api_models.Config(
                credential=credential,
                region_id=region_id,
                endpoint=f"ecs.{region_id}.aliyuncs.com",
                connect_timeout=CONTROL_PLANE_CONNECT_TIMEOUT_MS,
                read_timeout=CONTROL_PLANE_READ_TIMEOUT_MS,
            )
            client = EcsClient(config)
        self.client = client

    @staticmethod
    def _models():
        from alibabacloud_ecs20140526 import models

        return models

    def resolve_image(self, image_id, image_name_pattern, instance_type):
        if image_id:
            return image_id
        models = self._models()
        request = models.DescribeImagesRequest(
            region_id=self.region_id,
            image_name=image_name_pattern,
            image_owner_alias="system",
            architecture="x86_64",
            ostype="linux",
            status="Available",
            instance_type=instance_type,
            page_size=100,
        )
        try:
            response = self.client.describe_images(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        images = list(getattr(getattr(response.body, "images", None), "image", None) or [])
        images = [image for image in images if image.image_id and image.usable is not False]
        if not images:
            raise AliyunSdkError(
                f"no usable image matching {image_name_pattern!r} in {self.region_id}"
            )
        images.sort(key=lambda image: image.creation_time or "", reverse=True)
        return images[0].image_id

    def check_instance_available(self, zone_id, instance_type, settings):
        models = self._models()
        request = models.DescribeAvailableResourceRequest(
            region_id=self.region_id,
            zone_id=zone_id,
            destination_resource="InstanceType",
            resource_type="instance",
            instance_charge_type=settings.charge_type,
            instance_type=instance_type,
            spot_strategy=settings.spot_strategy,
            spot_duration=settings.spot_duration,
        )
        try:
            response = self.client.describe_available_resource(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        zones = list(
            getattr(getattr(response.body, "available_zones", None), "available_zone", None)
            or []
        )
        zone = next((item for item in zones if item.zone_id == zone_id), None)
        if zone is None:
            return False, "zone not returned by DescribeAvailableResource"
        if (zone.status or "").lower() not in {"available", "soldout"}:
            return False, zone.status or "unknown"
        resources = list(
            getattr(getattr(zone, "available_resources", None), "available_resource", None)
            or []
        )
        for resource in resources:
            supported = list(
                getattr(
                    getattr(resource, "supported_resources", None),
                    "supported_resource",
                    None,
                )
                or []
            )
            for item in supported:
                if item.value == instance_type:
                    status = item.status or item.status_category or "unknown"
                    return status.lower() not in {"soldout", "unavailable"}, status
        return False, "instance type not listed in requested zone"

    def run_instances(
        self,
        region,
        settings,
        ssh_key_name,
        campaign_id,
        tags,
        amount=1,
        ssh_port=22,
    ):
        models = self._models()
        image_id = self.resolve_image(
            region.image_id, settings.image_name_pattern, settings.type
        )
        request_tags = [
            models.RunInstancesRequestTag(key=str(key), value=str(value))
            for key, value in tags.items()
        ]
        system_disk = models.RunInstancesRequestSystemDisk(
            category=settings.system_disk_category,
            size=str(settings.system_disk_gib),
        )
        release_time = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() + settings.auto_release_minutes * 60,
            timezone.utc,
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        kwargs = dict(
            region_id=self.region_id,
            zone_id=region.zone_id,
            v_switch_id=region.v_switch_id,
            security_group_id=region.security_group_id,
            image_id=image_id,
            instance_type=settings.type,
            instance_charge_type=settings.charge_type,
            internet_charge_type=settings.internet_charge_type,
            internet_max_bandwidth_out=settings.internet_max_bandwidth_out_mbps,
            key_pair_name=ssh_key_name,
            io_optimized="optimized",
            amount=amount,
            min_amount=amount,
            auto_release_time=release_time,
            client_token=f"octopus-{campaign_id}-{self.region_id}",
            instance_name=f"octopus-{campaign_id}-{self.region_id}",
            unique_suffix=amount > 1,
            system_disk=system_disk,
            tag=request_tags,
            http_tokens="required",
        )
        if int(ssh_port) != 22:
            user_data = f"""#!/bin/sh
set -eu
install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-octopus-benchmark-port.conf <<'EOF'
Port 22
Port {int(ssh_port)}
EOF
/usr/sbin/sshd -t
systemctl restart ssh.service || systemctl restart sshd.service
"""
            kwargs["user_data"] = base64.b64encode(
                user_data.encode("utf-8")
            ).decode("ascii")
        if settings.spot_strategy and settings.spot_strategy != "NoSpot":
            kwargs["spot_strategy"] = settings.spot_strategy
            kwargs["spot_duration"] = settings.spot_duration
        request = models.RunInstancesRequest(**kwargs)
        try:
            response = self.client.run_instances(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        ids = list(
            getattr(getattr(response.body, "instance_id_sets", None), "instance_id_set", None)
            or []
        )
        if len(ids) != amount:
            raise AliyunSdkError(
                f"RunInstances returned {len(ids)} instance IDs, expected {amount}"
            )
        return ids, image_id, release_time

    def describe_instances(self, tags=None, instance_ids=None, status=None):
        models = self._models()
        request_tags = [
            models.DescribeInstancesRequestTag(key=str(key), value=str(value))
            for key, value in (tags or {}).items()
        ]
        request = models.DescribeInstancesRequest(
            region_id=self.region_id,
            instance_ids=json.dumps(list(instance_ids)) if instance_ids else None,
            status=status,
            tag=request_tags or None,
            page_size=100,
        )
        try:
            response = self.client.describe_instances(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error
        return list(
            getattr(getattr(response.body, "instances", None), "instance", None) or []
        )

    def delete_instances(self, instance_ids):
        if not instance_ids:
            return
        models = self._models()
        request = models.DeleteInstancesRequest(
            region_id=self.region_id,
            instance_id=list(instance_ids),
            force=True,
            force_stop=True,
        )
        try:
            self.client.delete_instances(request)
        except Exception as error:
            raise AliyunSdkError(_error_text(error)) from error

    def stop_instances(self, instance_ids):
        if not instance_ids:
            return
        models = self._models()
        request = models.StopInstancesRequest(
            region_id=self.region_id,
            instance_id=list(instance_ids),
            stopped_mode="StopCharging",
            force_stop=False,
        )
        self.client.stop_instances(request)

    def start_instances(self, instance_ids):
        if not instance_ids:
            return
        models = self._models()
        request = models.StartInstancesRequest(
            region_id=self.region_id,
            instance_id=list(instance_ids),
        )
        self.client.start_instances(request)

    def authorize_peer(self, security_group_id, source_ip, p2p_port, campaign_id):
        self.authorize_p2p(security_group_id, source_ip, p2p_port, campaign_id)
        self.authorize_probe(security_group_id, source_ip, campaign_id)

    def revoke_peer(self, security_group_id, source_ip, p2p_port, campaign_id):
        self.revoke_p2p(security_group_id, source_ip, p2p_port, campaign_id)
        self.revoke_probe(security_group_id, source_ip, campaign_id)

    def authorize_p2p(self, security_group_id, source_ip, p2p_port, campaign_id):
        self._change_peer_rule(
            "authorize", security_group_id, source_ip, "tcp",
            f"{p2p_port}/{p2p_port}", campaign_id, "p2p"
        )

    def revoke_p2p(self, security_group_id, source_ip, p2p_port, campaign_id):
        self._change_peer_rule(
            "revoke", security_group_id, source_ip, "tcp",
            f"{p2p_port}/{p2p_port}", campaign_id, "p2p"
        )

    def authorize_probe(self, security_group_id, source_ip, campaign_id):
        self._change_peer_rule(
            "authorize", security_group_id, source_ip, "icmp",
            "-1/-1", campaign_id, "probe"
        )

    def revoke_probe(self, security_group_id, source_ip, campaign_id):
        self._change_peer_rule(
            "revoke", security_group_id, source_ip, "icmp",
            "-1/-1", campaign_id, "probe"
        )

    def authorize_admin_ssh(
        self, security_group_id, source_ip, campaign_id, ssh_port=22
    ):
        self._change_peer_rule(
            "authorize", security_group_id, source_ip, "tcp",
            f"{int(ssh_port)}/{int(ssh_port)}", campaign_id, "admin-ssh"
        )

    def revoke_admin_ssh(
        self, security_group_id, source_ip, campaign_id, ssh_port=22
    ):
        self._change_peer_rule(
            "revoke", security_group_id, source_ip, "tcp",
            f"{int(ssh_port)}/{int(ssh_port)}", campaign_id, "admin-ssh"
        )

    def _change_peer_rule(
        self, action, security_group_id, source_ip, protocol, port_range,
        campaign_id, purpose,
    ):
        models = self._models()
        common = dict(
            region_id=self.region_id,
            security_group_id=security_group_id,
            source_cidr_ip=f"{source_ip}/32",
            ip_protocol=protocol,
            port_range=port_range,
            policy="accept",
            priority="1",
            description=f"octopus:{campaign_id}:{purpose}:{source_ip}",
        )
        request_cls = (
            models.AuthorizeSecurityGroupRequest
            if action == "authorize"
            else models.RevokeSecurityGroupRequest
        )
        method = (
            self.client.authorize_security_group
            if action == "authorize"
            else self.client.revoke_security_group
        )
        try:
            method(request_cls(**common))
        except Exception as error:
            code = getattr(error, "code", "")
            if action == "authorize" and code in {
                "InvalidPermission.Duplicate",
                "InvalidSecurityGroupRule.Duplicate",
            }:
                return
            if action == "revoke" and code in {
                "InvalidPermission.NotFound",
                "InvalidSecurityGroupRule.NotFound",
                "InvalidSecurityGroupRule.RuleNotExist",
            }:
                return
            raise AliyunSdkError(_error_text(error)) from error
