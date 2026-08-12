import base64
from types import SimpleNamespace

from aliyun.client import RegionalEcsApi
from aliyun.settings import InstanceSettings, RegionSettings


class FakeEcsClient:
    def __init__(self):
        self.run_request = None
        self.rules = []
        self.available_request = None

    def describe_images(self, request):
        image = SimpleNamespace(
            image_id="img-ubuntu",
            usable=True,
            creation_time="2026-01-01T00:00:00Z",
        )
        return SimpleNamespace(
            body=SimpleNamespace(images=SimpleNamespace(image=[image]))
        )

    def run_instances(self, request):
        self.run_request = request
        return SimpleNamespace(
            body=SimpleNamespace(
                instance_id_sets=SimpleNamespace(instance_id_set=["i-test"])
            )
        )

    def authorize_security_group(self, request):
        self.rules.append(("authorize", request))

    def revoke_security_group(self, request):
        self.rules.append(("revoke", request))

    def describe_available_resource(self, request):
        self.available_request = request
        supported = SimpleNamespace(
            value="ecs.c7.large",
            status="Available",
            status_category="WithStock",
        )
        resource = SimpleNamespace(
            supported_resources=SimpleNamespace(supported_resource=[supported])
        )
        zone = SimpleNamespace(
            zone_id="us-east-1a",
            status="Available",
            available_resources=SimpleNamespace(available_resource=[resource]),
        )
        return SimpleNamespace(
            body=SimpleNamespace(
                available_zones=SimpleNamespace(available_zone=[zone])
            )
        )


def _instance_settings():
    return InstanceSettings(
        type="ecs.c7.large",
        charge_type="PostPaid",
        internet_charge_type="PayByTraffic",
        internet_max_bandwidth_out_mbps=100,
        system_disk_category="cloud_essd_entry",
        system_disk_gib=20,
        image_name_pattern="ubuntu_22_04_x64*",
        auto_release_minutes=120,
    )


def test_run_instances_uses_postpaid_100_mbps_and_auto_release():
    fake = FakeEcsClient()
    api = RegionalEcsApi("us-east-1", client=fake)
    region = RegionSettings(
        id="us-east-1",
        name="Virginia",
        zone_id="us-east-1a",
        v_switch_id="vsw-test",
        security_group_id="sg-test",
    )

    ids, image_id, release_time = api.run_instances(
        region,
        _instance_settings(),
        "octopus-key",
        "campaign-1",
        {"Project": "octopus", "Campaign": "campaign-1"},
    )

    assert ids == ["i-test"]
    assert image_id == "img-ubuntu"
    assert release_time.endswith("Z")
    assert fake.run_request.instance_charge_type == "PostPaid"
    assert fake.run_request.internet_charge_type == "PayByTraffic"
    assert fake.run_request.internet_max_bandwidth_out == 100
    assert fake.run_request.system_disk.size == "20"
    assert fake.run_request.auto_release_time == release_time
    assert fake.run_request.user_data is None


def test_run_instances_bootstraps_nonstandard_ssh_port():
    fake = FakeEcsClient()
    api = RegionalEcsApi("us-east-1", client=fake)
    region = RegionSettings(
        id="us-east-1",
        name="Virginia",
        zone_id="us-east-1a",
        v_switch_id="vsw-test",
        security_group_id="sg-test",
    )

    api.run_instances(
        region,
        _instance_settings(),
        "octopus-key",
        "campaign-443",
        {"Project": "octopus", "Campaign": "campaign-443"},
        ssh_port=443,
    )

    user_data = base64.b64decode(fake.run_request.user_data).decode("utf-8")
    assert user_data.startswith("#!/bin/sh\n")
    assert "Port 22\nPort 443\n" in user_data
    assert "/usr/sbin/sshd -t" in user_data


def test_peer_rules_cover_tcp_and_icmp():
    fake = FakeEcsClient()
    api = RegionalEcsApi("us-east-1", client=fake)
    api.authorize_peer("sg-test", "198.51.100.9", 9000, "campaign-1")

    assert [(request.ip_protocol, request.port_range) for _, request in fake.rules] == [
        ("tcp", "9000/9000"),
        ("icmp", "-1/-1"),
    ]
    assert all(request.source_cidr_ip == "198.51.100.9/32" for _, request in fake.rules)


def test_admin_ssh_rule_uses_requested_port():
    fake = FakeEcsClient()
    api = RegionalEcsApi("us-east-1", client=fake)

    api.authorize_admin_ssh("sg-test", "198.51.100.9", "campaign-1", 443)

    assert fake.rules[0][1].port_range == "443/443"


def test_revoke_treats_rule_not_exist_as_idempotent_success():
    class MissingRuleClient(FakeEcsClient):
        def revoke_security_group(self, request):
            error = RuntimeError("missing")
            error.code = "InvalidSecurityGroupRule.RuleNotExist"
            raise error

    api = RegionalEcsApi("us-east-1", client=MissingRuleClient())

    api.revoke_peer("sg-test", "198.51.100.9", 9000, "campaign-1")


def test_stock_check_does_not_mix_system_disk_with_instance_type_query():
    fake = FakeEcsClient()
    api = RegionalEcsApi("us-east-1", client=fake)

    available, status = api.check_instance_available(
        "us-east-1a", "ecs.c7.large", _instance_settings()
    )

    assert available is True
    assert status == "Available"
    assert fake.available_request.destination_resource == "InstanceType"
    assert fake.available_request.system_disk_category is None
