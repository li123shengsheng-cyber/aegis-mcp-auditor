"""Aegis agent: gated decision loop for prediction markets."""

from .agent import adversarial_probes, decide, order_call

__all__ = ["decide", "order_call", "adversarial_probes"]
