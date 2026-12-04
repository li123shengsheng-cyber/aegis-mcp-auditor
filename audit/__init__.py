"""Pre-execution audit layer for MCP-style tool calls.

Eleven per-call rules (NAME-01, RCE-01/03, SEC-02, PERM-02, PERM-05,
URL-01, INJ-01, SCHEMA-01, RISK-01, ENC-01) plus the plan-level
LOOP-01, aligned with the mcp-guard-cli static rule taxonomy.
Run `python3 -m audit.examples` for a rule-by-rule demonstration.
"""

from .auditor import audit_call, audit_plan
from .registry import ALLOWED_HOSTS, TOOLS

__all__ = ["audit_call", "audit_plan", "TOOLS", "ALLOWED_HOSTS"]
