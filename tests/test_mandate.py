"""Mandate content, signatures and keys."""

from __future__ import annotations

import base64
import json
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pix_agent_guard.config import ConfigError, load_config
from pix_agent_guard.mandate import (
    JWS_TYP,
    MandateError,
    generate_key,
    load_mandate,
    load_private_key,
    loads_strict,
    parse_mandate,
    public_key_from_text,
    public_key_text,
    sign_mandate,
    verify_mandate,
)

from .conftest import EXAMPLES, mandate_data


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def payload(data: dict | None = None) -> bytes:
    return json.dumps(data or mandate_data()).encode()


@pytest.fixture
def issuer():
    key = Ed25519PrivateKey.generate()
    return key, {"ops": key.public_key()}


def test_sign_then_verify_round_trip(issuer):
    key, trusted = issuer
    mandate = verify_mandate(sign_mandate(payload(), key, "ops"), trusted)
    assert mandate.agent_id == "support-bot" and mandate.key_id == "ops"
    assert mandate.tools["create_refund"].max_per_day_cents == 5000


def test_changed_payload_is_refused(issuer):
    key, trusted = issuer
    header, _, sig = sign_mandate(payload(), key, "ops").split(".")
    richer = payload(mandate_data(max_per_day_cents=5_000_000, max_per_month_cents=5_000_000))
    with pytest.raises(MandateError, match="changed after signing"):
        verify_mandate(f"{header}.{b64(richer)}.{sig}", trusted)


def test_key_that_is_not_trusted_is_refused(issuer):
    _, trusted = issuer
    other = Ed25519PrivateKey.generate()
    with pytest.raises(MandateError, match="changed after signing"):  # right kid, wrong key
        verify_mandate(sign_mandate(payload(), other, "ops"), trusted)
    with pytest.raises(MandateError, match="key 'mine', which is not trusted"):
        verify_mandate(sign_mandate(payload(), other, "mine"), trusted)


def forge(header: dict, body: bytes, sig: bytes = b"") -> str:
    return f"{b64(json.dumps(header).encode())}.{b64(body)}.{b64(sig)}"


@pytest.mark.parametrize(
    ("header", "message"),
    [
        ({"alg": "none", "kid": "ops", "typ": JWS_TYP}, "alg must be EdDSA"),
        ({"alg": "HS256", "kid": "ops", "typ": JWS_TYP}, "alg must be EdDSA"),
        ({"alg": "EdDSA", "kid": "ops", "typ": "JWT"}, "typ must be"),
        ({"alg": "EdDSA", "kid": "ops", "typ": JWS_TYP, "crit": ["exp"]}, "exactly"),
    ],
)
def test_forged_headers_are_refused(issuer, header, message):
    _, trusted = issuer
    with pytest.raises(MandateError, match=message):
        verify_mandate(forge(header, payload()), trusted)


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "a+b.c.d", "a=.b.c"])
def test_malformed_tokens_are_refused(issuer, token):
    with pytest.raises(MandateError):
        verify_mandate(token, issuer[1])


def test_duplicate_json_keys_are_refused():
    with pytest.raises(MandateError, match="duplicate key"):
        loads_strict('{"agent_id": "support-bot", "agent_id": "admin-bot"}')


def test_signing_refuses_an_invalid_mandate(issuer):
    with pytest.raises(MandateError, match="max_per_call_cents is above max_per_day_cents"):
        sign_mandate(payload(mandate_data(max_per_call_cents=9000)), issuer[0], "ops")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"version": 2}, "version must be 1"),
        ({"agent_id": ""}, "agent_id must be"),
        ({"expires_at": "2026-12-19T00:00:00-03:00"}, "expires_at must be after not_before"),
        ({"not_before": "2026-12-20T00:00:00"}, "needs a UTC offset"),
        ({"issued_at": "yesterday"}, "not an ISO 8601"),
        ({"timezone": "Mars/Olympus"}, "unknown timezone"),
        ({"tools": {}}, "at least one tool"),
        ({"limits": {}}, "unknown key"),
    ],
)
def test_invalid_mandate_content(change, message):
    with pytest.raises(MandateError, match=message):
        parse_mandate({**mandate_data(), **change})


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"max_per_call_cents": True}, "positive integer"),
        ({"max_per_call_cents": 0}, "positive integer"),
        ({"max_per_call_cents": "3000"}, "positive integer"),
        ({"max_per_month_cents": 4000}, "max_per_day_cents is above max_per_month_cents"),
        ({"targets": None}, 'use \\["\\*"\\] to allow any'),
        ({"targets": []}, "non-empty list"),
        ({"targets": ["*", "order-*"]}, "already allows any"),
        ({"approve_above_cents": 100}, "unknown key"),
    ],
)
def test_invalid_rules(rule, message):
    with pytest.raises(MandateError, match=message):
        parse_mandate(mandate_data(**rule))


def test_optional_limits_may_be_left_out():
    rule = parse_mandate(mandate_data(max_per_month_cents=None, max_calls_per_day=None)).tools["create_refund"]
    assert rule.max_per_month_cents is None and rule.max_calls_per_day is None


def test_committed_example_is_signed_by_the_configured_key_and_matches_its_source():
    config = load_config(EXAMPLES / "woovi-mandate.toml")
    keys = {kid: public_key_from_text(pub, kid) for kid, pub in config.mandate.keys.items()}
    signed = load_mandate(config.mandate.path, keys)
    assert signed.__dict__ == {**parse_mandate(mandate_data()).__dict__, "key_id": "demo-issuer"}
    assert signed.agent_id == config.mandate.agent_id


def test_keygen_writes_an_owner_only_key_and_never_overwrites(tmp_path):
    path = tmp_path / "ops.key"
    key = generate_key(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert public_key_text(load_private_key(path).public_key()) == public_key_text(key.public_key())
    with pytest.raises(ConfigError, match="refusing to overwrite"):
        generate_key(path)


def test_public_key_must_be_32_bytes():
    with pytest.raises(MandateError, match="32-byte"):
        public_key_from_text(b64(b"short"), "mandate.keys.ops")
