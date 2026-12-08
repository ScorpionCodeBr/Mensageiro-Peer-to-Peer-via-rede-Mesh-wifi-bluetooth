package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// In-memory transports for node tests: a FakeMedium delivers frames
// synchronously to linked peers only, so multi-hop routing can be
// tested without a radio. A broadcast returns false when the frame is
// larger than the transport's maxPayloadBytes.
// ---------------------------------------------------------------------------

class FakeMedium {
    private val transports = HashMap<String, FakeTransport>()
    private val links = HashMap<String, MutableSet<String>>()

    fun register(name: String, transport: FakeTransport) {
        transports[name] = transport
    }

    /** A bidirectional link between two nodes (no link = no delivery). */
    fun link(a: String, b: String) {
        links.getOrPut(a) { HashSet() }.add(b)
        links.getOrPut(b) { HashSet() }.add(a)
    }

    fun deliver(from: String, data: ByteArray) {
        val targets = links[from] ?: (transports.keys - from)
        for (name in targets) {
            transports[name]?.deliver(data)
        }
    }
}

class FakeTransport(
    override val name: String,
    override val maxPayloadBytes: Int,
    val medium: FakeMedium,
    val nodeName: String,
) : RmpTransport {
    private var onReceive: ((ByteArray) -> Unit)? = null
    var started = false
        private set
    var stopped = false
        private set

    override fun start(onReceive: (ByteArray) -> Unit) {
        this.onReceive = onReceive
        started = true
        stopped = false
        medium.register(nodeName, this)
    }

    override fun stop() {
        stopped = true
        started = false
        onReceive = null
    }

    override fun broadcast(data: ByteArray): Boolean {
        if (data.size > maxPayloadBytes) return false
        if (!started) return false
        medium.deliver(nodeName, data)
        return true
    }

    fun deliver(data: ByteArray) {
        onReceive?.invoke(data)
    }
}

class MeshNodeTest {

    private fun wifiNode(name: String, medium: FakeMedium, vararg links: String): MeshNode {
        val node = MeshNode(
            identity = Identity.generate(name),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, name)),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    private fun loraNode(name: String, medium: FakeMedium, vararg links: String): MeshNode {
        val node = MeshNode(
            identity = Identity.generate(name),
            transports = listOf(FakeTransport("lora", 200, medium, name)),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    @Test
    fun `transport is wired to receive on construction`() {
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("A"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "a")),
        )
        val transport = node.transports[0] as FakeTransport
        assertTrue(transport.started)
        node.stop()
        assertTrue(transport.stopped)
    }

    @Test
    fun `text travels between two nodes`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Hello, Bob!")
        assertEquals(1, bob.inbox.size)
        assertEquals("Hello, Bob!", bob.inbox[0].payload["text"])
        assertEquals(PacketType.TEXT, bob.inbox[0].type)
        assertEquals(0, alice.inbox.size)
        // Bob learned about Alice from her packet; Alice has not heard
        // from Bob yet, so she does not list him.
        assertTrue(alice.nodeId in bob.neighbors)
        assertFalse(bob.nodeId in alice.neighbors)
    }

    @Test
    fun `location travels`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendLocation(bob.nodeId, -15.7801, -47.9292, "Goiânia")
        assertEquals(1, bob.inbox.size)
        assertEquals(-15.7801, bob.inbox[0].payload["latitude"])
        assertEquals(-47.9292, bob.inbox[0].payload["longitude"])
        assertEquals("Goiânia", bob.inbox[0].payload["note"])
    }

    @Test
    fun `sos broadcast reaches every node`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob", "carol")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "alice", "bob")
        alice.sendSos("Help! Flood at the bridge.", -15.7801, -47.9292)
        assertEquals(1, bob.inbox.size)
        assertEquals(1, carol.inbox.size)
        assertEquals(PacketType.SOS, bob.inbox[0].type)
        assertEquals(-15.7801, carol.inbox[0].payload["latitude"])
        // The sender does not deliver its own broadcast to itself.
        assertEquals(0, alice.inbox.size)
    }

    @Test
    fun `multi-hop delivery through a relay`() {
        val medium = FakeMedium()
        // Chain: alice <-> bob <-> carol (alice cannot reach carol directly).
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        // Beacons first, so bob knows both neighbors are in range.
        alice.sendBeacon()
        bob.sendBeacon()
        carol.sendBeacon()
        assertEquals(setOf(bob.nodeId), alice.neighbors)
        assertEquals(setOf(alice.nodeId, carol.nodeId), bob.neighbors)
        alice.sendText(carol.nodeId, "Hello via relay!")
        assertEquals(1, carol.inbox.size)
        assertEquals("Hello via relay!", carol.inbox[0].payload["text"])
        assertEquals(0, alice.inbox.size)
        assertEquals(0, bob.inbox.size) // bob relayed, did not deliver
        // The relay decreased the TTL by one hop.
        assertEquals(4, carol.inbox[0].ttl)
    }

    @Test
    fun `duplicate packets are delivered once`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = alice.sendText(bob.nodeId, "Hello!")
        // Deliver the same bytes again: duplicate, ignored.
        assertEquals("duplicate", bob.receive(packet.toJsonBytes()))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `tampered packet is rejected`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Hello!")
        assertEquals(1, bob.inbox.size)
        // A fresh packet Bob has never seen, with a flipped signature byte.
        val fresh = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Second!"),
        ).sign { alice.identity.sign(it) }
        val raw = fresh.toCbor().copyOf()
        raw[raw.size - 10] = (raw[raw.size - 10].toInt() xor 1).toByte()
        assertEquals("invalid", bob.receive(raw))
        assertEquals(1, bob.inbox.size)
        assertEquals("invalid", bob.receive("garbage".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `beacon discovery enables automatic e2ee`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        // Alice announces herself; Bob learns her X25519 key.
        alice.sendBeacon()
        assertEquals(alice.nodeId, bob.neighbors.first())
        assertNotNull(bob.knownEncryptionKey(alice.nodeId))
        // Bob's first message to Alice is already encrypted, with no manual step.
        val packet = bob.sendText(alice.nodeId, "Secret for Alice.")
        assertEquals(true, packet.payload["encrypted"])
        assertEquals(1, alice.inbox.size)
        assertEquals("Secret for Alice.", alice.decryptText(alice.inbox[0]))
        // A message to a node whose key was never learned travels
        // readable (signed, but not confidential).
        val carol = wifiNode("carol", medium, "bob")
        val plain = bob.sendText(carol.nodeId, "Plain hello.")
        assertEquals(false, plain.payload["encrypted"])
        assertEquals(1, carol.inbox.size)
        assertEquals("Plain hello.", carol.decryptText(carol.inbox[0]))
    }

    @Test
    fun `manual out-of-band key still works`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = bob.sendText(alice.nodeId, "Secret.", encryptTo = alice.identity.encryptionPublicKeyBytes)
        assertEquals(true, packet.payload["encrypted"])
        assertEquals("Secret.", alice.decryptText(alice.inbox[0]))
    }

    @Test
    fun `decryptText returns plain text unchanged`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Readable.")
        assertEquals("Readable.", bob.decryptText(bob.inbox[0]))
    }

    @Test
    fun `reliable long text over lora delivers in one attempt`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val text = "abcdefghij".repeat(50) // 500 chars
        val (packet, result) = alice.sendTextReliable(bob.nodeId, text)
        assertTrue(result.delivered)
        assertEquals(1, result.attempts)
        assertEquals(6, result.fragmentsSent) // 676 bytes as CBOR / 118 per fragment
        assertEquals(emptyList<Int>(), result.missing)
        assertEquals(1, bob.inbox.size)
        assertEquals(text, bob.inbox[0].payload["text"])
        assertEquals(packet.packetId, bob.inbox[0].packetId)
    }

    @Test
    fun `reliable short text falls back to best effort`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val (_, result) = alice.sendTextReliable(bob.nodeId, "Hi")
        assertFalse(result.delivered)
        assertEquals(0, result.attempts)
        assertTrue(result.note.contains("fits one LoRa frame"))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `reliable send without lora falls back to best effort`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val (_, result) = alice.sendTextReliable(bob.nodeId, "abcdefghij".repeat(50))
        assertFalse(result.delivered)
        assertTrue(result.note.contains("no LoRa transport"))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `long text travels multi-hop over lora fragmented`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice", "carol")
        val carol = loraNode("carol", medium, "bob")
        alice.sendBeacon()
        bob.sendBeacon()
        carol.sendBeacon()
        val text = "abcdefghij".repeat(50)
        alice.sendText(carol.nodeId, text)
        assertEquals(1, carol.inbox.size)
        assertEquals(text, carol.inbox[0].payload["text"])
        assertEquals(0, bob.inbox.size)
    }

    @Test
    fun `long text over lora is fragmented by the sender`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        // The reassembler on Bob's side is fed through receive(); the
        // packet arrives whole in the inbox despite the fragmentation.
        alice.sendText(bob.nodeId, "abcdefghij".repeat(50))
        assertEquals(1, bob.inbox.size)
        assertEquals(500, (bob.inbox[0].payload["text"] as String).length)
    }

    @Test
    fun `beaconing in the background discovers neighbors`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        try {
            alice.startBeaconing(intervalS = 0.05)
            bob.startBeaconing(intervalS = 0.05)
            Thread.sleep(300)
            assertTrue(alice.nodeId in bob.neighbors)
            assertTrue(bob.nodeId in alice.neighbors)
            assertNotNull(alice.knownEncryptionKey(bob.nodeId))
        } finally {
            alice.stopBeaconing()
            bob.stopBeaconing()
        }
    }

    @Test
    fun `node without transports does not break`() {
        val node = MeshNode(identity = Identity.generate("Solo"))
        node.sendText("bb".repeat(32), "Hello?")
        assertEquals(0, node.inbox.size)
        // A packet from elsewhere, addressed to this node, is delivered.
        val alice = Identity.generate("Alice")
        val incoming = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, node.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hi Solo"),
        ).sign { alice.sign(it) }
        assertEquals("delivered", node.receive(incoming.toJsonBytes()))
        assertEquals(1, node.inbox.size)
        node.stop()
    }

    @Test
    fun `store and forward retries when the destination reappears`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium) // no link to bob yet
        val bob = wifiNode("bob", medium)
        // Alice hears nothing from Bob, so the relayed packet is stored.
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "For Bob, later."),
        ).sign { alice.identity.sign(it) }
        // Simulate Bob's packet arriving at Alice through a relay that
        // could not reach Bob: Alice stores it.
        assertEquals("stored", alice.receive(packet.toJsonBytes()))
        assertEquals(1, alice.store.size())
        // Bob appears (link + beacon): Alice retries the stored packet
        // for him as soon as his beacon is accepted.
        medium.link("alice", "bob")
        bob.sendBeacon()
        assertEquals(1, bob.inbox.size)
        assertEquals("For Bob, later.", bob.inbox[0].payload["text"])
        assertEquals(0, alice.store.size())
        // Nothing is left to retry.
        assertEquals(emptyMap<String, List<String>>(), alice.retryPending())
    }

    @Test
    fun `onMessage callback fires on delivery`() {
        val medium = FakeMedium()
        val received = ArrayList<RmpPacket>()
        val alice = wifiNode("alice", medium, "bob")
        val bob = MeshNode(
            identity = Identity.generate("Bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            onMessage = { received.add(it) },
        )
        medium.link("bob", "alice")
        alice.sendText(bob.nodeId, "Callback!")
        assertEquals(1, received.size)
        assertEquals("Callback!", received[0].payload["text"])
    }

    @Test
    fun `pruneNeighbors drops expired neighbors and their keys`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendBeacon()
        assertTrue(alice.nodeId in bob.neighbors)
        assertNotNull(bob.knownEncryptionKey(alice.nodeId))
        // Expire the neighbor by pruning with a far-future clock.
        val removed = bob.pruneNeighbors(now = System.nanoTime() / 1_000_000L + 10_000_000L)
        assertEquals(listOf(alice.nodeId), removed)
        assertFalse(alice.nodeId in bob.neighbors)
        assertNull(bob.knownEncryptionKey(alice.nodeId))
    }
}
