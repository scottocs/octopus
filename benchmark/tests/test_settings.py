import json

import pytest

from aliyun.settings import AliyunSettings, SettingsError, WAN8_REGIONS


def _settings(key_path):
    return {
        "project_tag": "octopus",
        "p2p_port": 9000,
        "ssh": {
            "user": "root",
            "key_name": "octopus-bench",
            "key_path": str(key_path),
            "controller_cidr": "203.0.113.10/32",
            "port": 443,
        },
        "instance": {
            "type": "ecs.c7.large",
            "charge_type": "PostPaid",
            "internet_charge_type": "PayByTraffic",
            "internet_max_bandwidth_out_mbps": 100,
            "system_disk_gib": 20,
            "auto_release_minutes": 120,
        },
        "regions": [
            {
                "id": region_id,
                "name": name,
                "zone_id": f"{region_id}a",
                "vpc_id": f"vpc-{index}",
                "v_switch_id": f"vsw-{index}",
                "security_group_id": f"sg-{index}",
            }
            for index, (region_id, name) in enumerate(WAN8_REGIONS)
        ],
    }


def test_load_complete_wan8_settings(tmp_path):
    key = tmp_path / "id_rsa"
    key.write_text("test-only", encoding="utf-8")
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(_settings(key)), encoding="utf-8")

    settings = AliyunSettings.load(filename)

    assert [region.id for region in settings.regions] == [item[0] for item in WAN8_REGIONS]
    assert settings.instance.internet_max_bandwidth_out_mbps == 100
    assert settings.instance.charge_type == "PostPaid"
    assert settings.ssh.port == 443


def test_rejects_100_megabytes_per_second_configuration(tmp_path):
    key = tmp_path / "id_rsa"
    key.write_text("test-only", encoding="utf-8")
    raw = _settings(key)
    raw["instance"]["internet_max_bandwidth_out_mbps"] = 800
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(SettingsError, match="exactly 100 Mbps"):
        AliyunSettings.load(filename)


def test_rejects_invalid_ssh_port(tmp_path):
    key = tmp_path / "id_rsa"
    key.write_text("test-only", encoding="utf-8")
    raw = _settings(key)
    raw["ssh"]["port"] = 0
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(SettingsError, match="ssh.port"):
        AliyunSettings.load(filename)


def test_rejects_ssh_port_conflicting_with_p2p_port(tmp_path):
    key = tmp_path / "id_rsa"
    key.write_text("test-only", encoding="utf-8")
    raw = _settings(key)
    raw["ssh"]["port"] = raw["p2p_port"]
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(SettingsError, match="must be different"):
        AliyunSettings.load(filename)


def test_example_is_structurally_valid_but_incomplete():
    with pytest.raises(SettingsError, match="missing"):
        AliyunSettings.load("settings.aliyun.example.json", require_complete=True)
    settings = AliyunSettings.load(
        "settings.aliyun.example.json", require_complete=False
    )
    assert len(settings.regions) == 8


def test_rejects_wrong_wan8_order(tmp_path):
    key = tmp_path / "id_rsa"
    key.write_text("test-only", encoding="utf-8")
    raw = _settings(key)
    raw["regions"][0], raw["regions"][1] = raw["regions"][1], raw["regions"][0]
    filename = tmp_path / "settings.json"
    filename.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(SettingsError, match="node order"):
        AliyunSettings.load(filename)
