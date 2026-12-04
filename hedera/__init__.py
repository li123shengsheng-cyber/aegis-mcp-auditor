"""Hedera Consensus Service audit trail (testnet-ready, local fallback)."""

from .hcs import AuditTrail, verify_chain

__all__ = ["AuditTrail", "verify_chain"]
