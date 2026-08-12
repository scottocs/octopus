import json

from aliyun.foundation import (
    AliyunFoundationManager,
    FoundationResult,
    RegionalFoundationApi,
)
from aliyun.settings import AliyunSettings, WAN8_REGIONS


class FakeFoundationApi:
    calls = []

    def __init__(self, region_id, credentials_file=""):
        self.region_id = region_id
        self.credentials_file = credentials_file

    def ensure(self, **kwargs):
        self.calls.append((self.region_id, self.credentials_file, kwargs))
        index = [item[0] for item in WAN8_REGIONS].index(self.region_id)
        return FoundationResult(
            region_id=self.region_id,
            zone_id=f"{self.region_id}a",
            vpc_id=f"vpc-{index}",
            v_switch_id=f"vsw-{index}",
            security_group_id=f"sg-{index}",
            key_pair_name=kwargs["key_pair_name"],
        )


def test_foundation_ssh_rule_uses_requested_port():
    class FakeEcsClient:
        def __init__(self):
            self.request = None

        def authorize_security_group(self, request):
            self.request = request

    fake = FakeEcsClient()
    api = RegionalFoundationApi(
        "us-east-1", ecs_client=fake, vpc_client=object()
    )

    api._ensure_ssh_rule("sg-test", "203.0.113.10/32", 443)

    assert fake.request.port_range == "443/443"
    assert fake.request.description == "octopus:foundation:ssh:443"
    assert "443" in fake.request.client_token


def test_bootstrap_runs_all_regions_and_updates_settings(tmp_path):
    FakeFoundationApi.calls = []
    private_key = tmp_path / "id_ed25519"
    private_key.write_text("private-test-value", encoding="utf-8")
    public_key = tmp_path / "id_ed25519.pub"
    public_key.write_text("ssh-ed25519 AAAATEST test@example", encoding="utf-8")
    credentials = tmp_path / "credentials.txt"
    credentials.write_text("not-read-by-fake", encoding="utf-8")
    raw = {
        "project_tag": "octopus",
        "credentials_file": str(credentials),
        "p2p_port": 9000,
        "ssh": {
            "user": "root",
            "key_name": "octopus-bench",
            "key_path": str(private_key),
            "controller_cidr": "203.0.113.10/32",
            "port": 443,
        },
        "instance": {
            "type": "ecs.c7.large",
            "charge_type": "PostPaid",
            "internet_charge_type": "PayByTraffic",
            "internet_max_bandwidth_out_mbps": 100,
            "system_disk_category": "cloud_essd_entry",
            "system_disk_gib": 20,
            "image_name_pattern": "ubuntu_22_04_x64*",
            "auto_release_minutes": 120,
        },
        "regions": [
            {"id": region_id, "name": name}
            for region_id, name in WAN8_REGIONS
        ],
    }
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")
    settings = AliyunSettings.load(filename, require_complete=False)

    results = AliyunFoundationManager(
        settings, api_factory=FakeFoundationApi
    ).bootstrap(filename)

    assert len(results) == 8
    assert len(FakeFoundationApi.calls) == 8
    updated = json.loads(filename.read_text(encoding="utf-8"))
    assert updated["regions"][0]["vpc_id"] == "vpc-0"
    assert updated["regions"][7]["security_group_id"] == "sg-7"
    calls = {region_id: kwargs for region_id, _, kwargs in FakeFoundationApi.calls}
    assert calls["us-east-1"]["vpc_cidr"] == "10.80.0.0/16"
    assert calls["ap-southeast-5"]["vpc_cidr"] == "10.87.0.0/16"
    assert all(kwargs["ssh_port"] == 443 for kwargs in calls.values())
    AliyunSettings.load(filename, require_complete=True)
