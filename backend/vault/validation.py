import base64
import re
import uuid

from .http import InvalidPayload

MAX_REVISION = 2**53 - 1
MAX_CIPHERTEXT_BYTES = 16 * 1024
MAX_ENTRIES = 50
MAX_ENTRY_IDS = 500
ENVELOPE_FIELDS = {"version", "salt", "nonce", "ciphertext"}
ARGON2_PROFILE = {"memory_kib": 65536, "iterations": 3, "parallelism": 4}
ENTRY_FIELDS = {"version", "nonce", "ciphertext"}


def fields(data, keys):
    if not isinstance(data, dict) or data.keys() != keys:
        raise InvalidPayload


def public_id(value):
    if not isinstance(value, str) or len(value) != 36:
        raise InvalidPayload
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise InvalidPayload from None
    if str(parsed) != value:
        raise InvalidPayload
    return parsed


def revision(value):
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise InvalidPayload
    return value


def _encoding(value, minimum, maximum):
    if (
        not isinstance(value, str)
        or not (4 * minimum + 2) // 3 <= len(value) <= (4 * maximum + 2) // 3
        or not re.fullmatch(r"[A-Za-z0-9_-]+", value)
    ):
        raise InvalidPayload
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise InvalidPayload from None
    if not minimum <= len(raw) <= maximum or (
        base64.urlsafe_b64encode(raw).decode().rstrip("=") != value
    ):
        raise InvalidPayload


def _version(data):
    if type(data["version"]) is not int or data["version"] != 1:
        raise InvalidPayload


def _envelope(data, passphrase):
    fields(data, (ENVELOPE_FIELDS | ARGON2_PROFILE.keys()) if passphrase else ENVELOPE_FIELDS)
    _version(data)
    if passphrase and any(
        type(data[key]) is not int or data[key] != value for key, value in ARGON2_PROFILE.items()
    ):
        raise InvalidPayload
    salt_bytes = 16 if passphrase else 32
    _encoding(data["salt"], salt_bytes, salt_bytes)
    _encoding(data["nonce"], 12, 12)
    _encoding(data["ciphertext"], 48, 48)
    return data


def envelopes(data):
    return (
        _envelope(data["passphrase_envelope"], passphrase=True),
        _envelope(data["recovery_envelope"], passphrase=False),
    )


def entry_payload(data, extra_fields):
    fields(data, ENTRY_FIELDS | extra_fields)
    _version(data)
    _encoding(data["nonce"], 12, 12)
    _encoding(data["ciphertext"], 16, MAX_CIPHERTEXT_BYTES)
    return {key: data[key] for key in ENTRY_FIELDS}


def credentials(data):
    fields(data, {"username", "password"})
    name = data["username"]
    password = data["password"]
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,39}", name)
        or not isinstance(password, str)
        or not 1 <= len(password) <= 128
    ):
        raise InvalidPayload
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidPayload from None
    return name.lower(), password
