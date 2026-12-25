"""Tests for HMAC-SHA256 signed HITL approval packets."""

from __future__ import annotations

import unittest

from dataops_agent.approval import create_signed_approval_packet, verify_signed_approval_packet


class TestSignedApprovals(unittest.TestCase):
    def test_valid_tampered_and_expired_packets(self) -> None:
        key = "test-signing-key-not-a-real-secret"
        pkt = create_signed_approval_packet("propose_sql_patch", {"sql_file": "a.sql"}, "taha", key, ttl_seconds=60)
        ok, reason = verify_signed_approval_packet(pkt, key, now_epoch=pkt["issued_at"] + 10)
        self.assertTrue(ok)
        self.assertEqual(reason, "VALID")

        tampered = {**pkt, "approver_id": "attacker"}
        ok_t, reason_t = verify_signed_approval_packet(tampered, key, now_epoch=pkt["issued_at"] + 10)
        self.assertFalse(ok_t)
        self.assertEqual(reason_t, "INVALID_SIGNATURE")

        ok_e, reason_e = verify_signed_approval_packet(pkt, key, now_epoch=pkt["expires_at"] + 5)
        self.assertFalse(ok_e)
        self.assertEqual(reason_e, "EXPIRED")


if __name__ == "__main__":
    unittest.main()
