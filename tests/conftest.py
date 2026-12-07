"""Shared helpers for the RMP tests."""

from __future__ import annotations

import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.transports import SimulatedMedium, TransportProfile

# Lossless Wi-Fi, so the routing tests are deterministic.
# Loss itself is tested separately, in test_transports.py.
WIFI_LOSSLESS = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)


def make_node(name: str, medium=None, profiles=None, **kwargs) -> Node:
    """Create a node with a fresh identity."""
    return Node(
        Identity.generate(name),
        medium=medium,
        profiles=list(profiles) if profiles is not None else [WIFI_LOSSLESS],
        **kwargs,
    )


def make_chain(seed: int = 1):
    """Three nodes in a line: A (0 m) — B (60 m) — C (120 m), range 100 m.

    A cannot reach C directly. Returns (medium, A, B, C).
    """
    medium = SimulatedMedium(seed=seed)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    return medium, a, b, c
