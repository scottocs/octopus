import json

import pytest

from aliyun.credentials import CredentialFileError, load_access_key_file


def test_loads_whitespace_separated_access_key_file(tmp_path):
    filename = tmp_path / "credentials.txt"
    filename.write_text(
        "AccessKeyId TESTACCESSKEYID1234567890\n"
        "AccessKeySecret test-secret-value-1234567890\n",
        encoding="utf-8",
    )

    assert load_access_key_file(filename) == (
        "TESTACCESSKEYID1234567890",
        "test-secret-value-1234567890",
    )


def test_loads_json_access_key_file(tmp_path):
    filename = tmp_path / "credentials.json"
    filename.write_text(
        json.dumps(
            {
                "AccessKeyId": "TESTACCESSKEYID1234567890",
                "AccessKeySecret": "test-secret-value-1234567890",
            }
        ),
        encoding="utf-8",
    )

    access_key_id, access_key_secret = load_access_key_file(filename)
    assert access_key_id.startswith("TEST")
    assert access_key_secret.startswith("test-")


def test_loads_downloaded_access_key_csv(tmp_path):
    filename = tmp_path / "AccessKey.csv"
    filename.write_text(
        "AccessKey ID,AccessKey Secret\n"
        "TESTACCESSKEYID1234567890,test-secret-value-1234567890\n",
        encoding="utf-8-sig",
    )

    assert load_access_key_file(filename) == (
        "TESTACCESSKEYID1234567890",
        "test-secret-value-1234567890",
    )


def test_rejects_incomplete_credentials_file(tmp_path):
    filename = tmp_path / "credentials.txt"
    filename.write_text("AccessKeyId only-one-value\n", encoding="utf-8")

    with pytest.raises(CredentialFileError, match="must contain"):
        load_access_key_file(filename)
