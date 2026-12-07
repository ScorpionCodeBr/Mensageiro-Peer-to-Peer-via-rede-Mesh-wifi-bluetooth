"""ResilientMesh Protocol (RMP) — reference implementation v0.2.

The RMP is an open hybrid mesh messaging protocol (Wi-Fi / Bluetooth /
LoRa) for emergencies. This is the proof of concept: the protocol core
(packets, identity, routing, cryptography and store-and-forward) works
for real, but the radio transports (BLE and LoRa) are SIMULATED — there
is no real radio in this version. See docs/SPEC.md for what is
implemented and what is not yet.
"""

__version__ = "0.2.0"

from rmp.identity import Identity
from rmp.packet import Packet, PacketType

__all__ = ["__version__", "Identity", "Packet", "PacketType"]
