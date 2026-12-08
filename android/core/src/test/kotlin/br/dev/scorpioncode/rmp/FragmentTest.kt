package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class FragmentTest {

    private val packetId = "aa".repeat(16)
    private val destination = "bb".repeat(32)

    private fun longCbor(): ByteArray {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "abcdefghij".repeat(50)),
            packetId = packetId,
        ).sign { alice.sign(it) }
        return packet.toCbor()
    }

    @Test
    fun `a 500-char text splits into 6 fragments`() {
        val data = longCbor()
        assertEquals(676, data.size)
        assertTrue(needsFragmentation(data))
        val fragments = fragmentBytes(data, packetId, destination = destination)
        assertEquals(6, fragments.size)
        assertTrue(fragments.all { it.size <= MAX_FRAGMENT_BYTES })
    }

    @Test
    fun `short data does not need fragmentation`() {
        val alice = Identity.generate("Alice")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, "bb".repeat(32),
            linkedMapOf("encrypted" to false, "text" to "Hi"),
        ).sign { alice.sign(it) }
        assertFalse(needsFragmentation(packet.toCbor()))
    }

    @Test
    fun `fragment encode decode round trip`() {
        val fragment = Fragment(packetId, 2, 6, "chunk-data".toByteArray(Charsets.UTF_8), destination)
        val raw = encodeFragment(fragment)
        assertTrue(isFragment(raw))
        assertTrue(raw.size <= MAX_FRAGMENT_BYTES)
        assertEquals(fragment, decodeFragment(raw))
    }

    @Test
    fun `broadcast fragment omits the destination`() {
        val fragment = Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8), null)
        assertNull(decodeFragment(encodeFragment(fragment)).destination)
        // A "*" destination is also omitted on the wire.
        val broadcast = Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8), BROADCAST_DESTINATION)
        assertNull(decodeFragment(encodeFragment(broadcast)).destination)
    }

    @Test
    fun `out-of-order fragments reassemble`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // Reverse order, plus a duplicate of fragment 0.
        val shuffled = fragments.reversed() + fragments[0]
        var completed: ByteArray? = null
        for (raw in shuffled) {
            val result = reassembler.add(raw)
            if (result != null) completed = result
        }
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
    }

    @Test
    fun `duplicate fragment does not break reassembly`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // A duplicate mid-reassembly is ignored: the reassembly still
        // completes exactly once from the first set.
        assertNull(reassembler.add(fragments[0]))
        assertNull(reassembler.add(fragments[1]))
        assertNull(reassembler.add(fragments[0])) // duplicate: ignored
        assertEquals(1, reassembler.pendingCount())
        var completed: ByteArray? = null
        for (raw in fragments.drop(2)) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
        assertEquals(0, reassembler.pendingCount())
        // Like the Python reassembler, a full second set starts a fresh
        // reassembly and completes again (remembering completions is
        // the node's job, see MeshNode._completed_fragments).
        var second: ByteArray? = null
        for (raw in fragments) second = reassembler.add(raw) ?: second
        assertNotNull(second)
        assertArrayEquals(data, second!!)
    }

    @Test
    fun `corrupt fragment is discarded`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // Flip a byte in the middle of the frame: it lands inside the
        // 118-byte chunk, so the CRC no longer matches. (isFragment
        // only checks the marker, not the CRC — a corrupt fragment
        // still "looks like" a fragment, it just fails validation.)
        val corrupt = fragments[0].copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0xFF).toByte() }
        assertThrows(IllegalArgumentException::class.java) { decodeFragment(corrupt) }
        assertNull(reassembler.add(corrupt))
        assertEquals(0, reassembler.pendingCount())
        // The good fragments still reassemble afterwards.
        var completed: ByteArray? = null
        for (raw in fragments) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
    }

    @Test
    fun `fragment with a bad index or total is rejected`() {
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 5, 3, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 0, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 129, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 1, ByteArray(119) { 1 })))
        }
    }

    @Test
    fun `isFragment distinguishes frames`() {
        val data = longCbor()
        val frag = fragmentBytes(data, packetId)[0]
        assertTrue(isFragment(frag))
        assertFalse(isFragment(data))
        assertFalse(isFragment("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
        assertFalse(isFragment("not cbor at all".toByteArray(Charsets.UTF_8)))
        assertFalse(isFragment(ByteArray(0)))
    }

    @Test
    fun `incomplete reassembly expires`() {
        var now = 1000L
        val reassembler = FragmentReassembler(clock = { now })
        val fragments = fragmentBytes(longCbor(), packetId, destination = destination)
        assertNull(reassembler.add(fragments[0]))
        assertEquals(1, reassembler.pendingCount())
        now += 61_000L
        assertEquals(1, reassembler.expire())
        assertEquals(0, reassembler.pendingCount())
        // After expiry, the same first fragment starts a fresh reassembly.
        assertNull(reassembler.add(fragments[0]))
        assertEquals(1, reassembler.pendingCount())
    }

    @Test
    fun `snapshot reports what has arrived`() {
        val fragments = fragmentBytes(longCbor(), packetId, destination = destination)
        val reassembler = FragmentReassembler()
        assertNull(reassembler.snapshot(packetId))
        reassembler.add(fragments[2])
        reassembler.add(fragments[0])
        assertEquals(6 to setOf(0, 2), reassembler.snapshot(packetId))
    }

    @Test
    fun `concurrent reassembly cap drops new packets`() {
        val reassembler = FragmentReassembler(maxConcurrent = 2)
        val ids = listOf("aa".repeat(16), "bb".repeat(16), "cc".repeat(16))
        for (id in ids) {
            val frag = encodeFragment(Fragment(id, 0, 2, "x".toByteArray(Charsets.UTF_8)))
            reassembler.add(frag)
        }
        assertEquals(2, reassembler.pendingCount())
        assertNull(reassembler.snapshot(ids[2]))
        assertNotNull(reassembler.snapshot(ids[0]))
    }

    @Test
    fun `total bytes cap drops fragments that would overflow it`() {
        val reassembler = FragmentReassembler(maxTotalBytes = 100)
        val frag = encodeFragment(Fragment(packetId, 0, 2, ByteArray(60) { 1 }))
        assertNull(reassembler.add(frag)) // 60 bytes held
        assertEquals(1, reassembler.pendingCount())
        val frag2 = encodeFragment(Fragment(packetId, 1, 2, ByteArray(60) { 2 }))
        assertNull(reassembler.add(frag2)) // 120 > 100: ignored
        assertEquals(1, reassembler.pendingCount())
    }

    @Test
    fun `fragmenting empty data fails`() {
        assertThrows(IllegalArgumentException::class.java) {
            fragmentBytes(ByteArray(0), packetId)
        }
    }

    @Test
    fun `a 5000-char text needs many fragments but stays under the cap`() {
        val alice = Identity.generate("Alice")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, "bb".repeat(32),
            linkedMapOf("encrypted" to false, "text" to "x".repeat(5000)),
        ).sign { alice.sign(it) }
        val fragments = fragmentBytes(packet.toCbor(), packet.packetId)
        assertTrue(fragments.size > 6)
        assertTrue(fragments.size <= MAX_FRAGMENTS_PER_PACKET)
        val reassembler = FragmentReassembler()
        var completed: ByteArray? = null
        for (raw in fragments) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertEquals(packet, RmpPacket.fromBytes(completed!!))
    }
}
