"""Store-and-forward tests (rmp/store.py + node integration)."""

import json
import time

from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.store import PacketStore
from tests.conftest import make_chain, make_node


def _packet(ident, dest):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": "stored"},
    )
    pkt.sign(ident.sign)
    return pkt


def test_store_guarda_e_lista_por_destino():
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    assert store.add(pkt) is True
    assert store.add(pkt) is False  # duplicate doesn't go in twice
    assert len(store) == 1
    assert store.pending_for(b.node_id)[0].packet_id == pkt.packet_id
    assert store.pending_for(a.node_id) == []


def test_store_remove_apos_entrega():
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    store.add(pkt)
    assert store.remove(pkt.packet_id) is True
    assert len(store) == 0
    assert store.remove(pkt.packet_id) is False


def test_store_descarta_expirado():
    """A stored packet past its deadline disappears on its own."""
    store = PacketStore(max_age_seconds=0.05)
    a = Identity.generate("A")
    b = Identity.generate("B")
    store.add(_packet(a, b.node_id))
    assert len(store) == 1
    time.sleep(0.1)
    assert len(store) == 0


def test_store_persiste_em_arquivo(tmp_path):
    """Storage survives restarting the process (JSON file)."""
    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    PacketStore(path=path).add(pkt)
    carregado = PacketStore(path=path)
    assert len(carregado) == 1
    assert carregado.pending_for(b.node_id)[0].packet_id == pkt.packet_id


def test_store_limite_descarta_mais_antigo():
    """With storage full, the oldest packet leaves (FIFO)."""
    store = PacketStore(max_packets=2)
    a = Identity.generate("A")
    b = Identity.generate("B")
    p1, p2, p3 = (_packet(a, b.node_id) for _ in range(3))
    store.add(p1)
    store.add(p2)
    store.add(p3)
    assert len(store) == 2
    assert p1.packet_id not in store
    assert p3.packet_id in store


def test_store_and_forward_offline_e_retorno():
    """Full scenario: C offline, B stores; C returns, B resends, C receives."""
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    pkt = a.send_text(c.node_id, "I'll wait for you")
    # B stored the packet (unreachable destination).
    assert pkt.packet_id in b.store
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)
    # C returns: B tries again and delivers.
    medium.set_online(c.node_id, True)
    entregues = b.retry_pending()
    assert pkt.packet_id in entregues.get(c.node_id, [])
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # Once delivered, the packet leaves storage.
    assert pkt.packet_id not in b.store


def test_retry_automatico_quando_vizinho_reaparece():
    """When a new neighbor appears (sends something), the stored packets
    for them are resent automatically."""
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    pkt = a.send_text(c.node_id, "I'll wait for you")
    assert pkt.packet_id in b.store
    medium.set_online(c.node_id, True)
    # C "shows up" by sending a message to B (neighbor discovery).
    c.send_text(b.node_id, "I'm back!")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    assert pkt.packet_id not in b.store
