import json
import time
from types import SimpleNamespace

from aliyun.instance import AliyunInstanceManager
from aliyun.settings import AliyunSettings


class FakeRegionalApi:
    def __init__(self, region_id):
        self.region_id = region_id
        self.instances = []
        self.deleted = []
        self.authorized = []
        self.revoked = []
        self.ssh_ports = []

    def run_instances(
        self, region, settings, ssh_key_name, campaign_id, tags, amount, ssh_port
    ):
        self.ssh_ports.append(ssh_port)
        if self.region_id == "region-a":
            time.sleep(0.03)
        self.instances = [f"i-{self.region_id}-{index}" for index in range(amount)]
        return self.instances, f"img-{self.region_id}", "2026-01-01T00:00:00Z"

    def describe_instances(self, tags=None, instance_ids=None, status=None):
        ids = list(instance_ids or self.instances)
        return [
            SimpleNamespace(
                instance_id=instance_id,
                status="Running",
                zone_id=f"{self.region_id}a",
                public_ip_address=SimpleNamespace(
                    ip_address=[f"198.51.100.{10 + index + (0 if self.region_id == 'region-a' else 10)}"]
                ),
                vpc_attributes=SimpleNamespace(
                    private_ip_address=SimpleNamespace(
                        ip_address=[f"10.0.0.{10 + index}"]
                    )
                ),
            )
            for index, instance_id in enumerate(ids)
        ]

    def delete_instances(self, ids):
        self.deleted.extend(ids)
        self.instances = [item for item in self.instances if item not in ids]

    def authorize_p2p(self, security_group_id, source_ip, p2p_port, campaign_id):
        self.authorized.append(("p2p", security_group_id, source_ip, p2p_port, campaign_id))

    def revoke_p2p(self, security_group_id, source_ip, p2p_port, campaign_id):
        self.revoked.append(("p2p", security_group_id, source_ip, p2p_port, campaign_id))

    def authorize_probe(self, security_group_id, source_ip, campaign_id):
        self.authorized.append(("probe", security_group_id, source_ip, campaign_id))

    def revoke_probe(self, security_group_id, source_ip, campaign_id):
        self.revoked.append(("probe", security_group_id, source_ip, campaign_id))

    def authorize_admin_ssh(self, security_group_id, source_ip, campaign_id, ssh_port):
        self.authorized.append(
            ("admin-ssh", security_group_id, source_ip, campaign_id, ssh_port)
        )

    def revoke_admin_ssh(self, security_group_id, source_ip, campaign_id, ssh_port):
        self.revoked.append(
            ("admin-ssh", security_group_id, source_ip, campaign_id, ssh_port)
        )


def _settings(tmp_path):
    key = tmp_path / "key"
    key.write_text("test", encoding="utf-8")
    raw = {
        "ssh": {
            "key_name": "key",
            "key_path": str(key),
            "controller_cidr": "203.0.113.1/32",
            "port": 443,
        },
        "instance": {
            "type": "ecs.c7.large",
            "internet_max_bandwidth_out_mbps": 100,
            "auto_release_minutes": 120,
        },
        "regions": [
            {
                "id": region,
                "zone_id": f"{region}a",
                "v_switch_id": f"vsw-{region}",
                "security_group_id": f"sg-{region}",
            }
            for region in ("region-a", "region-b")
        ],
    }
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")
    return AliyunSettings.load(filename, require_wan8=False)


def test_parallel_creation_keeps_configured_region_order(tmp_path):
    settings = _settings(tmp_path)
    apis = {region.id: FakeRegionalApi(region.id) for region in settings.regions}
    manager = AliyunInstanceManager(settings, api_factory=apis.__getitem__)

    hosts, creation = manager.create_campaign("campaign-1")

    assert [host.region_id for host in hosts] == ["region-a", "region-b"]
    assert [host.node_id for host in hosts] == [0, 1]
    assert [item["region_id"] for item in creation] == ["region-a", "region-b"]
    assert len(apis["region-a"].authorized) == 6
    assert len(apis["region-b"].authorized) == 6
    assert apis["region-a"].ssh_ports == [443]
    assert apis["region-b"].ssh_ports == [443]
    assert all(
        item[-1] == 443
        for api in apis.values()
        for item in api.authorized
        if item[0] == "admin-ssh"
    )


def test_sparse_creation_preserves_logical_node_ids(tmp_path):
    settings = _settings(tmp_path)
    apis = {region.id: FakeRegionalApi(region.id) for region in settings.regions}
    manager = AliyunInstanceManager(settings, api_factory=apis.__getitem__)

    hosts, creation = manager.create_campaign(
        "campaign-sparse",
        node_ids_by_region=((0, 8), (5,)),
    )

    assert [host.node_id for host in hosts] == [0, 5, 8]
    assert [item["node_ids"] for item in creation] == [[0, 8], [5]]


def test_termination_releases_tagged_instance_without_public_ip(tmp_path):
    settings = _settings(tmp_path)
    apis = {region.id: FakeRegionalApi(region.id) for region in settings.regions}
    manager = AliyunInstanceManager(settings, api_factory=apis.__getitem__)
    apis["region-a"].instances = ["i-region-a-stopped"]

    def stopped_instances(tags=None, instance_ids=None, status=None):
        return [
            SimpleNamespace(
                instance_id="i-region-a-stopped",
                status="Stopped",
                zone_id="region-aa",
                public_ip_address=SimpleNamespace(ip_address=[]),
                vpc_attributes=SimpleNamespace(
                    private_ip_address=SimpleNamespace(ip_address=["10.0.0.9"])
                ),
            )
        ]

    apis["region-a"].describe_instances = stopped_instances
    manager.terminate_campaign("campaign-1")

    assert apis["region-a"].deleted == ["i-region-a-stopped"]
