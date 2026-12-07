"""Tests for the simulated transports and the medium (rmp/transports.py)."""

from rmp.transports import BLE, LORA, WIFI_DIRECT, SimulatedMedium, TransportProfile
from tests.conftest import make_node


def test_fora_de_alcance_nao_entrega():
    """A node out of radio range receives nothing."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 500, 0)  # 500 m > 100 m Wi-Fi range
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_perda_total_nada_chega():
    """With 100% loss, no packet arrives (bad-radio simulation)."""
    medium = SimulatedMedium(seed=1)
    ruim = TransportProfile(
        name="bad", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=1.0, max_payload_bytes=1_000_000,
    )
    a = make_node("A", medium=medium, profiles=[ruim])
    b = make_node("B", medium=medium, profiles=[ruim])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_lora_rejeita_pacote_grande():
    """LoRa only accepts small packets: long text doesn't get through."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[LORA])
    b = make_node("B", medium=medium, profiles=[LORA])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    texto_longo = "x" * 500
    pkt = a.send_text(b.node_id, texto_longo)
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(
        rec.packet_id == pkt.packet_id and "too large" in rec.reason
        for rec in medium.deliveries
    )


def test_lora_pacote_json_nao_cabe_na_v01():
    """HONEST LIMITATION of v0.1: an RMP packet in JSON with an Ed25519
    signature is ~350 bytes — it doesn't fit in a 200-byte LoRa frame, even
    with short text. The simulated LoRa rejects the packet and records why.
    Fixing this (compact binary encoding or fragmentation) is v0.2 work
    — see SPEC, section 6.3, and ROADMAP.md."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[LORA])
    b = make_node("B", medium=medium, profiles=[LORA])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    pkt = a.send_text(b.node_id, "hi")
    assert len(pkt.to_bytes()) > LORA.max_payload_bytes
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(
        rec.packet_id == pkt.packet_id and "too large" in rec.reason
        for rec in medium.deliveries
    )


def test_ble_alcance_curto():
    """BLE (30 m) doesn't reach a node 50 m away; Wi-Fi (100 m) does."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[BLE])
    b = make_node("B", medium=medium, profiles=[BLE])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)

    # Same scenario, with Wi-Fi: it arrives.
    medium2 = SimulatedMedium(seed=1)
    a2 = make_node("A", medium=medium2, profiles=[WIFI_DIRECT])
    b2 = make_node("B", medium=medium2, profiles=[WIFI_DIRECT])
    medium2.set_position(a2.node_id, 0, 0)
    medium2.set_position(b2.node_id, 50, 0)
    pkt2 = a2.send_text(b2.node_id, "hi")
    assert any(p.packet_id == pkt2.packet_id for p in b2.inbox)


def test_no_offline_nao_recebe():
    """An offline node doesn't receive; when it returns, it still lacks the message
    (delivery is the store-and-forward's job, tested in test_store.py)."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    medium.set_online(b.node_id, False)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    medium.set_online(b.node_id, True)
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_medium_deterministico_mesma_seed():
    """The same seed produces the same result (reproducibility)."""
    resultados = []
    for _ in range(2):
        medium = SimulatedMedium(seed=42)
        meio_ruim = TransportProfile(
            name="medium", range_meters=100.0,
            latency_min_s=0.0, latency_max_s=0.0,
            loss_rate=0.5, max_payload_bytes=1_000_000,
        )
        a = make_node("A", medium=medium, profiles=[meio_ruim])
        b = make_node("B", medium=medium, profiles=[meio_ruim])
        medium.set_position(a.node_id, 0, 0)
        medium.set_position(b.node_id, 10, 0)
        entregues = 0
        for _i in range(10):
            pkt = a.send_text(b.node_id, "hi")
            if any(p.packet_id == pkt.packet_id for p in b.inbox):
                entregues += 1
        resultados.append(entregues)
    assert resultados[0] == resultados[1]
