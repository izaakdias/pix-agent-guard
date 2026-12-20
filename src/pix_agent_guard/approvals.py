"""Human approval for money_out calls above a mandate's `approval_above_cents`.

The call is held, not forwarded. A person runs `pix-agent-guard approve <id>` with their own Ed25519
key, which signs a decision bound to that one request: its id, agent, tool, arguments (by hash) and
amount. When the agent makes the same call again, the guard checks the signature and the budget again,
and forwards the call once.

A row in the database that says "approved" is not an approval: anyone with write access to the
database could write one. Only a signature from a key in [approvals.keys] is.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .mandate import MandateError, sign_jws, verify_jws

APPROVAL_TYP = "pix-agent-guard.approval+json"
APPROVAL_PREFIX = "apr-"

ApprovalState = Literal["pending", "approved", "denied", "used"]
Choice = Literal["approve", "deny"]


@dataclass(frozen=True)
class Approval:
    approval_id: str
    agent_id: str
    tool: str
    mandate_id: str
    args_hash: str
    amount: int
    key: str  # the idempotency key the call will be forwarded with
    arguments: dict[str, Any] | None  # kept only while a person may still need to read them
    state: ApprovalState
    requested_at: datetime
    expires_at: datetime
    decision: str | None = None  # the signed decision (compact JWS)
    decided_by: str | None = None  # the approver's key id
    decided_at: datetime | None = None


def new_approval_id() -> str:
    return APPROVAL_PREFIX + secrets.token_hex(8)


def args_hash(tool: str, arguments: Mapping[str, Any], key_arg: str | None) -> str:
    """What the approver sees and what gets forwarded must be the same call, so the approval is bound
    to a hash of the arguments. The idempotency key is left out: the agent repeating the call need not
    repeat the key the guard made up, and the approved request's key is the one forwarded."""
    body = {k: v for k, v in arguments.items() if k != key_arg}
    canonical = json.dumps([tool, body], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def decision_payload(approval: Approval, choice: Choice, decided_at: datetime) -> dict[str, Any]:
    return {
        "version": 1,
        "approval_id": approval.approval_id,
        "agent_id": approval.agent_id,
        "tool": approval.tool,
        "args_hash": approval.args_hash,
        "amount_cents": approval.amount,
        "decision": choice,
        "decided_at": decided_at.isoformat(),
    }


def sign_decision(
    approval: Approval, choice: Choice, decided_at: datetime, private_key: Ed25519PrivateKey, key_id: str
) -> str:
    payload = json.dumps(decision_payload(approval, choice, decided_at), separators=(",", ":")).encode()
    return sign_jws(payload, private_key, key_id, APPROVAL_TYP)


def verify_approval(approval: Approval, approver_keys: dict[str, Ed25519PublicKey]) -> str | None:
    """None if `approval` carries a valid signed "approve" for exactly this request, otherwise why not."""
    if approval.state != "approved" or approval.decision is None:
        return f"approval {approval.approval_id} is {approval.state}"
    try:
        key_id, payload = verify_jws(
            approval.decision, approver_keys, APPROVAL_TYP, f"approval {approval.approval_id}", "approvals.keys"
        )
    except MandateError as e:
        return str(e)
    if key_id != approval.decided_by:
        return f"approval {approval.approval_id} does not match the key that signed it"
    # decided_at is compared as an instant, not as text: a database may hand it back in another offset.
    expected = decision_payload(approval, "approve", approval.decided_at or datetime.min)
    signed_at = payload.pop("decided_at", None) if isinstance(payload, dict) else None
    expected.pop("decided_at")
    if payload != expected or not isinstance(signed_at, str) or _instant(signed_at) != approval.decided_at:
        # A valid signature over another request (or over a deny) must not unlock this one.
        return f"approval {approval.approval_id}'s signed decision is for a different request"
    return None


def _instant(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None
