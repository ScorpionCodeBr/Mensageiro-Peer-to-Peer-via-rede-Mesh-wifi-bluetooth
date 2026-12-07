"""RMP v0.5 mesh demo: 3 nodes, multi-hop, SOS, store-and-forward,
fragmentation over LoRa, reliable delivery with ACK and
retransmission, and presence beacons with automatic E2EE.

Scenario (positions in meters, simulated Wi-Fi Direct with 100 m range):

    A (0 m) -------- B (60 m) -------- C (120 m)

A does NOT reach C directly (120 m > 100 m). A's message only reaches C
through B. The demo proves this by showing the path taken, read from
the simulated medium's record — this is not a pretend simulation: the
packets really go through the router, with signature verification,
deduplication and TTL.

What the demo shows, in order:
  1. Text from A to C via B (multi-hop) — path A -> B -> C.
  2. SOS as broadcast — B and C receive it.
  3. C goes offline, A sends text to C, B stores it (store-and-forward);
     C comes back, B resends, C receives it.
  4. A 500-character text from A to C over simulated LoRa (200-byte
     frames): the packet is split into fragments, hops through B, and
     is reassembled at C — long texts now cross LoRa (SPEC 6.5).
  5. The same 500-character text over *lossy* simulated LoRa (10% of
     frames lost) with ACK and retransmission: the receiver ACKs the
     fragments it holds, the sender resends only the missing ones,
     and the message arrives complete (SPEC 6.6).
  6. Presence beacons (v0.5): the nodes discover each other without
     manual setup, and the first message from A to a newly discovered
     neighbor (B) is encrypted automatically — while A never discovers
     C, because beacons are one-hop only (SPEC 4.4).

Usage:
    python scripts/demo_mesh.py        (or: python -m rmp.cli demo)
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allows running as `python scripts/demo_mesh.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import PacketType
from rmp.transports import SimulatedMedium, TransportProfile


def _short(node_id: str) -> str:
    return node_id[:8]


def run_demo(real_time: bool = True, seed: int = 7) -> dict:
    """Run the demo and return a summary with the results.

    `seed` fixes the simulated medium's randomness so the result is
    reproducible. Loss is zeroed in the demo's profiles on purpose: here
    we want to demonstrate routing, not loss (loss is covered by the
    tests, in test_transports.py).
    """
    wifi = TransportProfile(
        name="wifi-direct", range_meters=100.0,
        latency_min_s=0.01, latency_max_s=0.05,
        loss_rate=0.0, max_payload_bytes=1_000_000,
    )
    medium = SimulatedMedium(seed=seed, real_time=real_time)

    node_a = Node(Identity.generate("A"), medium=medium, profiles=[wifi])
    node_b = Node(Identity.generate("B"), medium=medium, profiles=[wifi])
    node_c = Node(Identity.generate("C"), medium=medium, profiles=[wifi])
    medium.set_position(node_a.node_id, 0, 0)
    medium.set_position(node_b.node_id, 60, 0)
    medium.set_position(node_c.node_id, 120, 0)
    names = {node_a.node_id: "A", node_b.node_id: "B", node_c.node_id: "C"}

    def describe_path(packet_id: str) -> str:
        """The path the packet took, as a sequence of visited nodes.

        Since routing is by flooding, the packet may "visit" a node
        more than once (the second visit is discarded by deduplication).
        The sequence below shows ALL deliveries, to make the flooding
        visible — what matters is that C is in the sequence and that
        there is no direct A -> C delivery.
        """
        hops = medium.path_for(packet_id)
        nodes = ["A"] + [names.get(to, _short(to)) for _from, to, _t in hops]
        return " -> ".join(nodes)

    def reached_directly(from_name: str, to_name: str, packet_id: str) -> bool:
        """Was there a direct delivery from one node to another for this packet?"""
        from_id = {"A": node_a.node_id, "B": node_b.node_id, "C": node_c.node_id}[from_name]
        to_id = {"A": node_a.node_id, "B": node_b.node_id, "C": node_c.node_id}[to_name]
        return any(f == from_id and t == to_id for f, t, _ in medium.path_for(packet_id))

    ok = True
    print("=" * 64)
    print("ResilientMesh Protocol (RMP) v0.5 — mesh demo")
    print("=" * 64)
    print("Topology: A (0 m) --- B (60 m) --- C (120 m) | Wi-Fi range: 100 m")
    print("A does NOT reach C directly. The message must go through B.\n")

    # -- 1. Multi-hop ------------------------------------------------------
    print("[1] A sends text to C (multi-hop)")
    pkt1 = node_a.send_text(node_c.node_id, "Hi C, this is A — I got here via B!")
    path1 = describe_path(pkt1.packet_id)
    received1 = any(p.packet_id == pkt1.packet_id for p in node_c.inbox)
    # Proof of multi-hop: C received it, B relayed it to C, and A NEVER
    # delivered directly to C (out of range).
    multi_hop_ok = (
        received1
        and reached_directly("B", "C", pkt1.packet_id)
        and not reached_directly("A", "C", pkt1.packet_id)
    )
    print(f"    path taken: {path1}")
    print(f"    Did C receive it? {'YES' if received1 else 'NO'} — "
          f"text: {node_c.inbox[-1].payload.get('text') if received1 else '-'}")
    print(f"    Did B relay to C? {'YES' if reached_directly('B', 'C', pkt1.packet_id) else 'NO'} | "
          f"Did A deliver directly to C? {'YES (error!)' if reached_directly('A', 'C', pkt1.packet_id) else 'NO (correct — out of range)'}")
    ok &= multi_hop_ok
    print()

    # -- 2. SOS as broadcast -----------------------------------------------
    print("[2] A sends SOS as broadcast")
    pkt2 = node_a.send_sos("SOS! I need help at the central square.", -16.68, -49.25)
    sos_b = any(p.packet_id == pkt2.packet_id for p in node_b.inbox)
    sos_c = any(p.packet_id == pkt2.packet_id for p in node_c.inbox)
    print(f"    path taken: {describe_path(pkt2.packet_id)}")
    print(f"    Did B receive it? {'YES' if sos_b else 'NO'} | Did C receive it? {'YES' if sos_c else 'NO'}")
    ok &= sos_b and sos_c
    print()

    # -- 3. Store-and-forward ----------------------------------------------
    print("[3] C goes offline; A sends text to C; B stores it; C comes back")
    medium.set_online(node_c.node_id, False)
    pkt3 = node_a.send_text(node_c.node_id, "C, this message is waiting for you!")
    stored = pkt3.packet_id in node_b.store
    received_while_offline = any(p.packet_id == pkt3.packet_id for p in node_c.inbox)
    print(f"    C offline — did B store the packet? {'YES' if stored else 'NO'}")
    print(f"    Did C receive it while offline? {'YES (error!)' if received_while_offline else 'NO (correct)'}")
    ok &= stored and not received_while_offline

    medium.set_online(node_c.node_id, True)
    delivered = node_b.retry_pending()
    received_after = any(p.packet_id == pkt3.packet_id for p in node_c.inbox)
    print(f"    C is back — B resent {sum(len(v) for v in delivered.values())} stored packet(s)")
    print(f"    Did C receive it after returning? {'YES' if received_after else 'NO'} — "
          f"text: {node_c.inbox[-1].payload.get('text') if received_after else '-'}")
    ok &= received_after
    print()

    # -- 4. Fragmentation over LoRa ---------------------------------------
    print("[4] A sends a 500-character text to C over simulated LoRa (fragmented)")
    lora = TransportProfile(
        name="lora", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=0.0, max_payload_bytes=200,
    )
    lora_medium = SimulatedMedium(seed=seed, real_time=real_time)
    la = Node(Identity.generate("A"), medium=lora_medium, profiles=[lora])
    lb = Node(Identity.generate("B"), medium=lora_medium, profiles=[lora])
    lc = Node(Identity.generate("C"), medium=lora_medium, profiles=[lora])
    lora_medium.set_position(la.node_id, 0, 0)
    lora_medium.set_position(lb.node_id, 60, 0)
    lora_medium.set_position(lc.node_id, 120, 0)
    long_text = (
        "We are stranded at the central square, need water and shelter. "
        * 8
    )[:500]
    pkt4 = la.send_text(lc.node_id, long_text)
    from rmp.fragment import fragment_bytes as _fragment_bytes
    n_frags = len(_fragment_bytes(pkt4.to_cbor(), pkt4.packet_id))
    received4 = any(p.packet_id == pkt4.packet_id for p in lc.inbox)
    text4 = (
        next(p.payload.get("text", "") for p in lc.inbox if p.packet_id == pkt4.packet_id)
        if received4
        else ""
    )
    frag_ok = received4 and text4 == long_text
    print(f"    CBOR packet: {len(pkt4.to_cbor())} bytes -> {n_frags} fragments of at most 200 bytes")
    print(f"    Did C receive the full 500-character text? {'YES' if frag_ok else 'NO'}")
    ok &= frag_ok
    print()

    # -- 5. Reliable delivery over lossy LoRa (ACK + retransmission) -----
    print("[5] Same 500-character text over LOSSY LoRa (10% of frames lost), with ACK + retransmission")
    lora_lossy = TransportProfile(
        name="lora", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=0.10, max_payload_bytes=200,
    )
    lossy_medium = SimulatedMedium(seed=seed, real_time=real_time)
    ra = Node(Identity.generate("A"), medium=lossy_medium, profiles=[lora_lossy])
    rb = Node(Identity.generate("B"), medium=lossy_medium, profiles=[lora_lossy])
    rc = Node(Identity.generate("C"), medium=lossy_medium, profiles=[lora_lossy])
    lossy_medium.set_position(ra.node_id, 0, 0)
    lossy_medium.set_position(rb.node_id, 60, 0)
    lossy_medium.set_position(rc.node_id, 120, 0)
    # Best-effort first, for contrast: one transmission, no ACK, no resend.
    pkt5_plain = ra.send_text(rc.node_id, long_text)
    plain_ok = any(p.packet_id == pkt5_plain.packet_id for p in rc.inbox)
    print(f"    Best-effort (no ACK): did C receive it? {'YES' if plain_ok else 'NO — a fragment was lost'}")
    pkt5, result5 = ra.send_text_reliable(
        rc.node_id, long_text, max_attempts=4, ack_wait_s=0.05
    )
    received5 = any(p.packet_id == pkt5.packet_id for p in rc.inbox)
    text5 = (
        next(p.payload.get("text", "") for p in rc.inbox if p.packet_id == pkt5.packet_id)
        if received5
        else ""
    )
    reliable_ok = result5.delivered and received5 and text5 == long_text
    print(f"    Reliable (ACK + resend of missing fragments only): "
          f"attempts={result5.attempts}, fragments sent={result5.fragments_sent}")
    print(f"    Did C receive the full 500-character text? {'YES' if reliable_ok else 'NO'}")
    ok &= reliable_ok
    print()

    # -- 6. Presence beacons + automatic E2EE (v0.5) ----------------------
    print("[6] Presence beacons: nodes discover each other, and the first message to a discovered neighbor is encrypted automatically")
    node_a.send_beacon()
    node_b.send_beacon()
    node_c.send_beacon()
    discovered_by_b = {node_a.node_id, node_c.node_id} <= {
        info.node_id for info in node_b.presence.all()
    }
    a_knows_b = node_b.node_id in node_a.presence
    a_knows_c = node_c.node_id in node_a.presence  # must be False: 1-hop only
    pkt6 = node_a.send_text(node_b.node_id, "meet at the shelter, bring water")
    auto_encrypted = pkt6.payload.get("encrypted") is True
    received6 = next(
        (p for p in node_b.inbox if p.packet_id == pkt6.packet_id), None
    )
    decrypted6 = node_b.decrypt_text(received6) if received6 is not None else ""
    presence_ok = (
        discovered_by_b
        and a_knows_b
        and not a_knows_c
        and auto_encrypted
        and decrypted6 == "meet at the shelter, bring water"
    )
    print(f"    Did B discover A and C? {'YES' if discovered_by_b else 'NO'} | "
          f"Did A discover B? {'YES' if a_knows_b else 'NO'} | "
          f"Did A discover C? {'YES (error!)' if a_knows_c else 'NO (correct — beacons are 1-hop only)'}")
    print(f"    Was A -> B encrypted automatically? {'YES' if auto_encrypted else 'NO'} | "
          f"Did B read it? {'YES' if decrypted6 == 'meet at the shelter, bring water' else 'NO'} — "
          f"text: {decrypted6 or '-'}")
    ok &= presence_ok
    print()

    print("=" * 64)
    print(f"RESULT: {'ALL SCENARIOS PASSED' if ok else 'FAILURE — see above'}")
    print("=" * 64)
    return {
        "ok": ok,
        "path_a_to_c": path1,
        "sos_b": sos_b,
        "sos_c": sos_c,
        "stored_while_offline": stored,
        "received_after_return": received_after,
        "lora_fragments": n_frags,
        "lora_long_text_ok": frag_ok,
        "lora_lossy_best_effort_ok": plain_ok,
        "lora_reliable_ok": reliable_ok,
        "lora_reliable_attempts": result5.attempts,
        "lora_reliable_fragments_sent": result5.fragments_sent,
        "presence_ok": presence_ok,
        "auto_e2ee_ok": auto_encrypted
        and decrypted6 == "meet at the shelter, bring water",
    }


if __name__ == "__main__":
    summary = run_demo(real_time=True)
    sys.exit(0 if summary["ok"] else 1)
