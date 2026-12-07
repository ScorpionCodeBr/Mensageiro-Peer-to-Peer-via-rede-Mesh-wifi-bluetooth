"""Tests for ACK and retransmission of lost fragments (rmp/ack.py,
SPEC 6.6).

The point: with ~10% frame loss on simulated LoRa, a 6-fragment
message loses at least one fragment ~47% of the time. Before v0.4
that meant a lost message. Now the receiver ACKs the fragments it
holds (bitmap ACK) and the sender resends only the missing ones.
"""

import pytest

from rmp.ack import (
    DEFAULT_MAX_ATTEMPTS,
    Ack,
    AckTracker,
    bitmap_from_indices,
    decode_ack,
    encode_ack,
    indices_from_bitmap,
    is_ack,
)
from rmp.fragment import MAX_FRAGMENT_BYTES, is_fragment
from rmp.packet import PacketType
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import make_node

# LoRa-like profiles. The real LORA profile loses 10% of frames; the
# lossless one makes the no-loss tests deterministic.
LORA_LOSSY = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.10, max_payload_bytes=200,
)
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)
LORA_ALWAYS_LOST = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=1.0, max_payload_bytes=200,
)

TEXT_500 = "Emergency: we are stranded at the central square. " * 10


def _lora_nodes(seed=3, profile=LORA_LOSSLESS):
    """Two nodes 50 m apart, LoRa only. Returns (medium, a, b)."""
    medium = SimulatedMedium(seed=seed)
    a = make_node("A", medium=medium, profiles=[profile])
    b = make_node("B", medium=medium, profiles=[profile])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


class DroppingMedium(SimulatedMedium):
    """A medium that drops chosen transmissions once, deterministically.

    `drop_fragment_index`: the first transmission of that fragment
    index is dropped (for every target). `drop_first_acks`: the first
    that many ACK transmissions are dropped. Everything else behaves
    like the wrapped profile (loss comes from the profile).
    """

    def __init__(self, *args, drop_fragment_index=None, drop_first_acks=0, **kwargs):
        super().__init__(*args, **kwargs)
        self.drop_fragment_index = drop_fragment_index
        self.drop_first_acks = drop_first_acks
        self._fragment_dropped = False
        self._acks_dropped = 0

    def transmit(self, sender_id, profile, data, packet_id):
        from rmp.fragment import decode_fragment

        drop = False
        if is_fragment(data) and self.drop_fragment_index is not None:
            if not self._fragment_dropped:
                try:
                    if decode_fragment(data).index == self.drop_fragment_index:
                        drop = True
                        self._fragment_dropped = True
                except ValueError:
                    pass
        elif is_ack(data) and self._acks_dropped < self.drop_first_acks:
            drop = True
            self._acks_dropped += 1
        if drop:
            # Total loss for this transmission, on every target.
            lost = TransportProfile(
                name=profile.name, range_meters=profile.range_meters,
                latency_min_s=profile.latency_min_s,
                latency_max_s=profile.latency_max_s,
                loss_rate=1.0, max_payload_bytes=profile.max_payload_bytes,
            )
            return super().transmit(sender_id, lost, data, packet_id)
        return super().transmit(sender_id, profile, data, packet_id)


# ---------------------------------------------------------------------------
# Bitmap and ACK frame (pure unit tests)
# ---------------------------------------------------------------------------

def test_bitmap_round_trip():
    """Bitmaps encode and decode exactly, including edge cases."""
    assert bitmap_from_indices(set(), 6) == b"\x00"
    assert bitmap_from_indices({0, 2, 5}, 6) == bytes([0b00100101])
    assert indices_from_bitmap(bytes([0b00100101]), 6) == {0, 2, 5}
    assert indices_from_bitmap(bitmap_from_indices(set(range(128)), 128), 128) == set(range(128))
    assert len(bitmap_from_indices(set(range(128)), 128)) == 16  # 128 fragments -> 16 bytes


def test_bitmap_rejects_bad_input():
    """Out-of-range indices and malformed bitmaps are rejected."""
    with pytest.raises(ValueError):
        bitmap_from_indices({6}, 6)  # index 6 of 6 does not exist
    with pytest.raises(ValueError):
        bitmap_from_indices({0}, 0)  # no fragments at all
    with pytest.raises(ValueError):
        indices_from_bitmap(b"\x00\x00", 6)  # 2 bytes for 6 fragments
    with pytest.raises(ValueError):
        indices_from_bitmap(bytes([0b11000000]), 6)  # bits set past fragment 5


def test_ack_frame_round_trip_and_size():
    """An ACK frame encodes, decodes, and fits a LoRa frame — even
    for the maximum 128 fragments."""
    ack = Ack("ab" * 16, 128, frozenset(range(128)))
    raw = encode_ack(ack)
    assert len(raw) <= MAX_FRAGMENT_BYTES
    assert len(raw) == 51  # measured: marker + ids + 16-byte bitmap
    assert is_ack(raw)
    assert decode_ack(raw) == ack
    assert ack.is_complete()
    assert ack.missing() == []

    partial = Ack("ab" * 16, 6, frozenset({0, 1, 3, 4}))
    assert len(encode_ack(partial)) <= MAX_FRAGMENT_BYTES
    assert not partial.is_complete()
    assert partial.missing() == [2, 5]
    assert decode_ack(encode_ack(partial)) == partial


def test_ack_frame_rejects_bad_input():
    """A malformed ACK is rejected, never trusted."""
    ack = Ack("ab" * 16, 6, frozenset({0, 1}))
    raw = bytearray(encode_ack(ack))
    raw[-1] ^= 0xFF  # corrupt the TTL byte
    with pytest.raises(ValueError):
        decode_ack(bytes(raw))
    assert not is_ack(b"not cbor at all\xff\xfe")
    assert not is_ack(b'{"type": "TEXT"}')  # a JSON packet is not an ACK
    # A fragment is not an ACK either.
    from rmp.fragment import encode_fragment, Fragment

    frag = encode_fragment(Fragment("ab" * 16, 0, 2, b"data"))
    assert is_fragment(frag)
    assert not is_ack(frag)


def test_ack_tracker():
    """The sender-side tracker records ACKs and reports what is missing."""
    tracker = AckTracker()
    tracker.expect("aa" * 16, 4)
    assert tracker.missing("aa" * 16) == [0, 1, 2, 3]
    assert not tracker.is_complete("aa" * 16)
    assert tracker.record(Ack("aa" * 16, 4, frozenset({0, 2})))
    assert tracker.missing("aa" * 16) == [1, 3]
    assert tracker.record(Ack("aa" * 16, 4, frozenset({1, 3})))
    assert tracker.is_complete("aa" * 16)
    assert tracker.missing("aa" * 16) == []
    # An ACK for a packet nobody is tracking is ignored.
    assert not tracker.record(Ack("bb" * 16, 4, frozenset({0})))
    # An ACK with a wrong fragment count is ignored.
    assert not tracker.record(Ack("aa" * 16, 9, frozenset({0})))
    tracker.forget("aa" * 16)
    assert tracker.missing("aa" * 16) == []


# ---------------------------------------------------------------------------
# End-to-end over simulated LoRa
# ---------------------------------------------------------------------------

def test_entrega_sem_perda_funciona():
    """Without loss, a reliable send arrives in one attempt, and the
    ACKs never pollute the inbox (ACKs are frames, not packets)."""
    assert len(TEXT_500) == 500
    _medium, a, b = _lora_nodes(profile=LORA_LOSSLESS)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 1
    assert result.fragments_sent == 6  # 676 bytes as CBOR / 118 per fragment
    assert result.missing == []
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    assert len(b.inbox) == 1  # no ACK in the inbox


def test_fragmento_perdido_e_reenviado():
    """One lost fragment is resent — and only that one.

    The medium drops fragment 2 on its first transmission. The
    receiver ACKs the other five, the sender resends only fragment 2,
    and the message arrives complete in 2 attempts (7 fragments sent
    in total, not 12).
    """
    medium = DroppingMedium(seed=3, drop_fragment_index=2)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert result.fragments_sent == 7  # 6 first + only fragment 2 resent
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500


def test_ack_perdido_nao_quebra_entrega():
    """A lost ACK does not break delivery.

    All ACKs of the first round are dropped (5 partial ACKs, one per
    fragment received, plus the full ACK on completion = 6), so the
    sender hears nothing and resends every fragment. The receiver
    already has the whole message: it answers each duplicate fragment
    with a full ACK, the sender stops, and the message is delivered
    exactly once (the router's deduplication discards the reassembled
    duplicate).
    """
    medium = DroppingMedium(seed=3, drop_first_acks=6)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert result.fragments_sent == 12  # 6 + 6 resent (no ACK arrived)
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500


def test_limite_de_tentativas_respeitado():
    """When nothing gets through, the sender gives up after 3 attempts
    and says so — with the missing fragments listed and the packet
    kept in store-and-forward for a later retry."""
    _medium, a, b = _lora_nodes(profile=LORA_ALWAYS_LOST)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert not result.delivered
    assert result.attempts == DEFAULT_MAX_ATTEMPTS == 3
    assert result.fragments_sent == 18  # 6 fragments x 3 attempts
    assert result.missing == [0, 1, 2, 3, 4, 5]
    assert result.stored  # kept for a later retry_pending()
    assert pkt.packet_id in a.store
    assert b.inbox == []


def test_mensagem_500_caracteres_com_perda_10_porcento():
    """A 500-character text over lossy LoRa (10% frame loss) arrives
    complete with retransmission — measured over 10 seeds, against
    the same seeds sent best-effort (no retransmission) for comparison.
    """
    trials = list(range(10))
    reliable_ok = 0
    best_effort_ok = 0
    for seed in trials:
        # Reliable arm.
        medium, a, b = _lora_nodes(seed=seed, profile=LORA_LOSSY)
        pkt, result = a.send_text_reliable(
            b.node_id, TEXT_500, max_attempts=4, ack_wait_s=0.01
        )
        if result.delivered and any(
            p.packet_id == pkt.packet_id for p in b.inbox
        ):
            reliable_ok += 1
        # Best-effort arm, same seed: one transmission, no ACK, no resend.
        medium, a, b = _lora_nodes(seed=seed, profile=LORA_LOSSY)
        pkt2 = a.send_text(b.node_id, TEXT_500)
        if any(p.packet_id == pkt2.packet_id for p in b.inbox):
            best_effort_ok += 1
    # Measured with this code: reliable 10/10, best-effort 6/10. The
    # assertion leaves margin (8/10) so a future RNG change does not
    # turn the test into a coin flip — the gap is what matters.
    assert reliable_ok >= 8, f"reliable delivered only {reliable_ok}/10"
    assert reliable_ok > best_effort_ok, (
        f"retransmission did not help: reliable {reliable_ok}/10, "
        f"best-effort {best_effort_ok}/10"
    )


def test_texto_longo_multihop_lora_com_perda():
    """A long text crosses LoRa multi-hop with loss: A -> B -> C.

    Fragments hop through B (reassembled and re-fragmented at each
    hop) and the ACKs flood back from C through B to A. The range is
    100 m and the nodes are 60 m apart, so A cannot reach C directly.
    """
    medium = SimulatedMedium(seed=11)
    lora = LORA_LOSSY
    a = make_node("A", medium=medium, profiles=[lora])
    b = make_node("B", medium=medium, profiles=[lora])
    c = make_node("C", medium=medium, profiles=[lora])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    pkt, result = a.send_text_reliable(
        c.node_id, TEXT_500, max_attempts=4, ack_wait_s=0.01
    )
    assert result.delivered
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    ), "A must not deliver directly to C (out of range)"


def test_pacote_curto_e_broadcast_sem_retransmissao():
    """Small packets and broadcasts keep the best-effort path: they
    are sent once, unfragmented, and the result says delivery is
    unknown (there is nothing to retransmit)."""
    _medium, a, b = _lora_nodes(profile=LORA_LOSSLESS)
    pkt, result = a.send_text_reliable(b.node_id, "hi", ack_wait_s=0.01)
    assert not result.delivered  # unknown, not failed
    assert result.attempts == 0
    assert result.fragments_sent == 0
    assert "best-effort" in result.note
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == "hi"


def test_ack_forjado_nao_confirma_entrega():
    """A forged ACK (wrong bitmap, not from the receiver) cannot fake
    delivery: the tracker only accepts ACKs for packets it tracks,
    and the sender keeps retransmitting until a real ACK arrives.
    With total loss, a forged 'complete' ACK for an unknown packet
    changes nothing — the send still fails after 3 attempts."""
    _medium, a, b = _lora_nodes(profile=LORA_ALWAYS_LOST)
    forged = Ack("ff" * 16, 6, frozenset(range(6)))
    assert not a._ack_tracker.record(forged)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert not result.delivered
    assert result.attempts == 3
