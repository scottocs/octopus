import json
import os
import re


class CredentialFileError(ValueError):
    pass


def _normalized_key(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def load_access_key_file(filename):
    """Load an AccessKey pair without exposing it through logs or settings."""
    filename = os.path.expandvars(os.path.expanduser(str(filename)))
    try:
        with open(filename, "r", encoding="utf-8-sig") as source:
            raw = source.read()
    except OSError as error:
        raise CredentialFileError(f"cannot read credentials file: {filename}") from error

    values = {}
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(
                r"^([A-Za-z0-9 _-]+?)(?:\s*[:=]\s*|\s+)(\S+)\s*$",
                line,
            )
            if not match:
                raise CredentialFileError("unsupported credentials file format")
            values[_normalized_key(match.group(1))] = match.group(2)
    else:
        if not isinstance(document, dict):
            raise CredentialFileError("credentials JSON must be an object")
        values = {
            _normalized_key(key): str(value) for key, value in document.items()
        }

    access_key_id = values.get("accesskeyid") or values.get(
        "alibabacloudaccesskeyid"
    )
    access_key_secret = values.get("accesskeysecret") or values.get(
        "alibabacloudaccesskeysecret"
    )
    if not access_key_id or not access_key_secret:
        raise CredentialFileError(
            "credentials file must contain AccessKeyId and AccessKeySecret"
        )
    if any(character.isspace() for character in access_key_id + access_key_secret):
        raise CredentialFileError("AccessKey values must not contain whitespace")
    return access_key_id, access_key_secret
