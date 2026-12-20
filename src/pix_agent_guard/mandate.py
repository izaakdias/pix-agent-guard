"""Mandates: what one agent may do with money_out tools, signed by whoever owns the risk.

A mandate is a JSON document (limits per call, day and month, allowed targets, a validity window)
signed with Ed25519 as a JWS in compact form. The guard holds only public keys. The private key stays
with the operator who issues mandates, never next to the agent, so neither the agent nor anyone who
can edit the agent's files can raise its own limits.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .config import ConfigError

MANDATE_VERSION = 1
# `typ` binds the signature to this kind of document: a signed object meant for another purpose,
# under the same key, cannot be passed off as a mandate.
JWS_TYP = "pix-agent-guard.mandate+json"
_HEADER_KEYS = {"alg", "kid", "typ"}
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")

_MANDATE_KEYS = {"version", "mandate_id", "agent_id", "issued_at", "not_before", "expires_at", "timezone", "tools"}
_RULE_KEYS = {
    "max_per_call_cents",
    "max_per_day_cents",
    "max_per_month_cents",
    "max_calls_per_day",
    "targets",
    "approval_above_cents",
}


class MandateError(ConfigError):
    """The mandate is missing, malformed, not signed by a trusted key, or not for this agent."""


@dataclass(frozen=True)
class ToolRule:
    max_per_call_cents: int
    max_per_day_cents: int
    targets: tuple[str, ...]  # fnmatch patterns; ("*",) allows any target
    max_per_month_cents: int | None = None
    max_calls_per_day: int | None = None
    # Calls above this amount wait for a person to approve them, outside the agent's reach.
    approval_above_cents: int | None = None

    @property
    def any_target(self) -> bool:
        return self.targets == ("*",)


@dataclass(frozen=True)
class Mandate:
    mandate_id: str
    agent_id: str
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    timezone: ZoneInfo  # day and month budgets reset at midnight here (Pix runs on Brasília time)
    tools: dict[str, ToolRule]
    key_id: str | None = None  # the key that signed it, once verified


# ----------------------------------------------------------------------------------------- content


def parse_mandate(data: Any) -> Mandate:
    """Validate a mandate's content. Used both before signing and after verifying."""
    if not isinstance(data, dict):
        raise MandateError("a mandate must be a JSON object")
    _no_unknown(data, _MANDATE_KEYS, "mandate")
    if data.get("version") != MANDATE_VERSION:
        raise MandateError(f"mandate version must be {MANDATE_VERSION}")
    mandate_id = _text(data.get("mandate_id"), "mandate_id")
    agent_id = _text(data.get("agent_id"), "agent_id")
    issued_at = _instant(data.get("issued_at"), "issued_at")
    not_before = _instant(data.get("not_before"), "not_before")
    expires_at = _instant(data.get("expires_at"), "expires_at")
    if expires_at <= not_before:
        raise MandateError("expires_at must be after not_before")
    tz_name = _text(data.get("timezone"), "timezone")
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as e:
        raise MandateError(f"unknown timezone {tz_name!r}") from e

    tools_data = data.get("tools")
    if not isinstance(tools_data, dict) or not tools_data:
        raise MandateError("mandate.tools must name at least one tool")
    tools = {_text(name, "tool name"): _rule(rule, name) for name, rule in tools_data.items()}
    return Mandate(mandate_id, agent_id, issued_at, not_before, expires_at, tz, tools)


def _rule(data: Any, tool: str) -> ToolRule:
    where = f"mandate.tools.{tool}"
    if not isinstance(data, dict):
        raise MandateError(f"{where} must be an object")
    _no_unknown(data, _RULE_KEYS, where)
    per_call = _cents(data.get("max_per_call_cents"), f"{where}.max_per_call_cents")
    per_day = _cents(data.get("max_per_day_cents"), f"{where}.max_per_day_cents")
    per_month = data.get("max_per_month_cents")
    per_month = None if per_month is None else _cents(per_month, f"{where}.max_per_month_cents")
    calls = data.get("max_calls_per_day")
    calls = None if calls is None else _cents(calls, f"{where}.max_calls_per_day")
    if per_call > per_day:
        raise MandateError(f"{where}: max_per_call_cents is above max_per_day_cents")
    if per_month is not None and per_day > per_month:
        raise MandateError(f"{where}: max_per_day_cents is above max_per_month_cents")
    targets = data.get("targets")
    # Required on purpose: allowing any target has to be written down as ["*"], never implied.
    if not isinstance(targets, list) or not targets or not all(isinstance(t, str) and t for t in targets):
        raise MandateError(f'{where}.targets must be a non-empty list of patterns; use ["*"] to allow any')
    if "*" in targets and len(targets) > 1:
        raise MandateError(f'{where}.targets: "*" already allows any target; list nothing else')
    approval = data.get("approval_above_cents")
    if approval is not None:
        approval = _cents(approval, f"{where}.approval_above_cents")
        if approval >= per_call:
            # Then no call could ever need approval: a threshold that does nothing is a mistake.
            raise MandateError(f"{where}: approval_above_cents must be below max_per_call_cents")
    return ToolRule(per_call, per_day, tuple(targets), per_month, calls, approval)


def _no_unknown(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise MandateError(f"unknown key(s) in {where}: {', '.join(unknown)}")


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise MandateError(f"{where} must be a non-empty string")
    return value


def _cents(value: Any, where: str) -> int:
    # bool is a subclass of int: `true` must not pass as 1 centavo.
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise MandateError(f"{where} must be a positive integer")
    return value


def _instant(value: Any, where: str) -> datetime:
    text = _text(value, where)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as e:
        raise MandateError(f"{where} is not an ISO 8601 date-time: {text!r}") from e
    if moment.tzinfo is None:
        # A time without an offset means something different on every machine.
        raise MandateError(f"{where} needs a UTC offset, such as -03:00 or Z")
    return moment


def loads_strict(text: str | bytes) -> Any:
    """json.loads, but a repeated key is an error instead of "the last one wins". Two parsers that
    disagree on duplicates is a classic way to make a signed document mean two things."""

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        dupes = sorted({k for k in keys if keys.count(k) > 1})
        if dupes:
            raise MandateError(f"duplicate key(s) in JSON: {', '.join(dupes)}")
        return dict(pairs)

    try:
        return json.loads(text, object_pairs_hook=no_duplicates)
    except json.JSONDecodeError as e:
        raise MandateError(f"invalid JSON: {e}") from e


# ----------------------------------------------------------------------------------------- JWS


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str, where: str) -> bytes:
    if not _B64URL.match(text):
        raise MandateError(f"{where} is not unpadded base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as e:
        raise MandateError(f"{where} is not valid base64url") from e


def sign_jws(payload: bytes, private_key: Ed25519PrivateKey, key_id: str, typ: str) -> str:
    """Sign the exact payload bytes. The verifier checks those bytes, so no JSON canonicalization is
    needed: what was signed is byte for byte what gets parsed."""
    header = json.dumps({"alg": "EdDSA", "kid": key_id, "typ": typ}, separators=(",", ":")).encode()
    signing_input = f"{_b64e(header)}.{_b64e(payload)}"
    return f"{signing_input}.{_b64e(private_key.sign(signing_input.encode('ascii')))}"


def verify_jws(
    token: str, trusted_keys: dict[str, Ed25519PublicKey], typ: str, what: str, keys_table: str
) -> tuple[str, Any]:
    """Check a compact JWS and return (key id, parsed payload). The payload is parsed only after the
    signature checks out."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise MandateError(f"{what} must be a JWS in compact form: header.payload.signature")
    header_b64, payload_b64, sig_b64 = parts
    header = loads_strict(_b64d(header_b64, "JWS header"))
    if not isinstance(header, dict):
        raise MandateError("JWS header must be a JSON object")
    # Only EdDSA. Reading `alg` from the token and obeying it is how "alg: none" and algorithm
    # confusion attacks work, so anything else is refused, and so is any extra header (e.g. `crit`).
    if header.get("alg") != "EdDSA":
        raise MandateError(f"JWS alg must be EdDSA, got {header.get('alg')!r}")
    if header.get("typ") != typ:
        raise MandateError(f"JWS typ must be {typ!r}")
    if set(header) != _HEADER_KEYS:
        raise MandateError(f"JWS header must have exactly {sorted(_HEADER_KEYS)}")
    key_id = header.get("kid")
    if not isinstance(key_id, str) or key_id not in trusted_keys:
        raise MandateError(f"{what} is signed with key {key_id!r}, which is not trusted in [{keys_table}]")
    try:
        trusted_keys[key_id].verify(_b64d(sig_b64, "JWS signature"), f"{header_b64}.{payload_b64}".encode("ascii"))
    except InvalidSignature as e:
        raise MandateError(f"{what}'s signature is not valid: it was changed after signing") from e
    return key_id, loads_strict(_b64d(payload_b64, "JWS payload"))


def sign_mandate(payload: bytes, private_key: Ed25519PrivateKey, key_id: str) -> str:
    parse_mandate(loads_strict(payload))  # never sign a mandate the guard would refuse
    return sign_jws(payload, private_key, key_id, JWS_TYP)


def verify_mandate(token: str, trusted_keys: dict[str, Ed25519PublicKey]) -> Mandate:
    key_id, data = verify_jws(token, trusted_keys, JWS_TYP, "the mandate", "mandate.keys")
    mandate = parse_mandate(data)
    return Mandate(**{**mandate.__dict__, "key_id": key_id})


# ----------------------------------------------------------------------------------------- keys


def public_key_from_text(text: str, where: str) -> Ed25519PublicKey:
    raw = _b64d(text, where)
    if len(raw) != 32:
        raise MandateError(f"{where} must be a 32-byte Ed25519 public key in base64url")
    return Ed25519PublicKey.from_public_bytes(raw)


def public_key_text(key: Ed25519PublicKey) -> str:
    return _b64e(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def generate_key(path: Path) -> Ed25519PrivateKey:
    """Write a new private key, readable only by its owner. Never overwrites an existing file."""
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as e:
        raise ConfigError(f"{path} already exists; refusing to overwrite a key") from e
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def load_private_key(path: Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError as e:
        raise ConfigError(f"key file not found: {path}") from e
    except ValueError as e:
        raise ConfigError(f"{path} is not a PEM private key") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError(f"{path} is not an Ed25519 key")
    return key


def load_mandate(path: Path, trusted_keys: dict[str, Ed25519PublicKey]) -> Mandate:
    try:
        token = path.read_text(encoding="ascii")
    except FileNotFoundError as e:
        raise MandateError(f"mandate file not found: {path}") from e
    except UnicodeDecodeError as e:
        raise MandateError(f"{path} is not a JWS") from e
    try:
        return verify_mandate(token, trusted_keys)
    except MandateError as e:
        raise MandateError(f"{path}: {e}") from e
