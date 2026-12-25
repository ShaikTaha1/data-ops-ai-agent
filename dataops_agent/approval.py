"""Cryptographically signed HITL approval packets using stdlib HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any


def create_signed_approval_packet(
    tool_name: str,
    parameters: dict[str, Any],
    approver_id: str,
    secret_key: str,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    now = int(time.time())
    payload = {
        "tool": tool_name,
        "parameters": parameters,
        "approver_id": approver_id,
        "nonce": secrets.token_hex(8),
        "issued_at": now,
        "expires_at": now + ttl_seconds,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {**payload, "signature": sig}


def verify_signed_approval_packet(
    packet: dict[str, Any],
    secret_key: str,
    now_epoch: int | None = None,
) -> tuple[bool, str]:
    now = int(time.time()) if now_epoch is None else now_epoch
    sig = str(packet.get("signature", ""))
    payload = {k: v for k, v in packet.items() if k != "signature"}
    if int(payload.get("expires_at", 0)) < now:
        return False, "EXPIRED"
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "INVALID_SIGNATURE"
    return True, "VALID"
