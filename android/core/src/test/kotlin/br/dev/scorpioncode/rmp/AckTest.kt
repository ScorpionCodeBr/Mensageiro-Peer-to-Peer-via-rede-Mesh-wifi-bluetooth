package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AckTest {

    private val packetId = "aa".repeat(16)

    @Test
    fun `bitmap from indices is lsb-first per byte`() {
        assertArrayEquals(byteArrayOf(0), bitmapFromIndices(emptySet(), 6))
        assertArrayEquals(byteArrayOf(0b00100101), bitmapFromIndices(setOf(0, 2, 5), 6))
        assertEquals(16, bitmapFromIndices((0 until 128).toSet(), 128).size)
        assertEquals((0 until 128).toSet(), indicesFromBitmap(bitmapFromIndices((0 until 128).toSet(), 128), 128))
    }

    @Test
    fun `bitmap round trip`() {
        for (total in listOf(1, 6, 8, 9, 16, 128)) {
            val indices = (0 until total).filter { it % 3 == 0 }.toSet()
            assertEquals(indices, indicesFromBitmap(bitmapFromIndices(indices, total), total))
        }
    }

    @Test
    fun `bitmap rejects out-of-range indices and totals`() {
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(setOf(6), 6) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(setOf(-1), 6) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(emptySet(), 0) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(emptySet(), 129) }
        assertThrows(IllegalArgumentException::class.java) { indicesFromBitmap(byteArrayOf(0, 0), 6) }
    }

    @Test
    fun `bitmap with bits past total is rejected`() {
        // Total 6 needs 1 byte; bit 6 set claims a fragment that does not exist.
        assertThrows(IllegalArgumentException::class.java) { indicesFromBitmap(byteArrayOf(0b01000000), 6) }
        assertEquals(setOf(0, 2, 5), indicesFromBitmap(byteArrayOf(0b00100101), 6))
    }

    @Test
    fun `ack encode decode round trip`() {
        val ack = Ack(packetId, 6, setOf(0, 2, 5))
        val raw = encodeAck(ack)
        assertTrue(isAck(raw))
        assertTrue(raw.size <= MAX_ACK_BYTES)
        assertEquals(ack, decodeAck(raw))
        assertFalse(ack.isComplete())
        assertEquals(listOf(1, 3, 4), ack.missing())
        assertEquals(ack.copy(ttl = ack.ttl - 1), ack.forwarded())
    }

    @Test
    fun `full ack for 128 fragments is 51 bytes`() {
        val ack = Ack(packetId, 128, (0 until 128).toSet())
        val raw = encodeAck(ack)
        assertEquals(51, raw.size)
        assertTrue(ack.isComplete())
        assertEquals(emptyList<Int>(), ack.missing())
        assertEquals(ack, decodeAck(raw))
    }

    @Test
    fun `isAck distinguishes frames`() {
        val ack = encodeAck(Ack(packetId, 4, setOf(0)))
        assertTrue(isAck(ack))
        assertFalse(isAck("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
        assertFalse(isAck("not cbor at all".toByteArray(Charsets.UTF_8)))
        assertFalse(isAck(ByteArray(0)))
        val fragment = encodeFragment(Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8)))
        assertTrue(isFragment(fragment))
        assertFalse(isAck(fragment))
    }

    @Test
    fun `decodeAck rejects bad ttl and bad packet id`() {
        val badTtl = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
            CborValue.IntVal(3) to CborValue.IntVal(4),
            CborValue.IntVal(4) to CborValue.Bytes(byteArrayOf(0)),
            CborValue.IntVal(5) to CborValue.IntVal(99),
        )
        assertThrows(IllegalArgumentException::class.java) { decodeAck(Cbor.encode(badTtl)) }
        val badId = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(ByteArray(15)),
            CborValue.IntVal(3) to CborValue.IntVal(4),
            CborValue.IntVal(4) to CborValue.Bytes(byteArrayOf(0)),
            CborValue.IntVal(5) to CborValue.IntVal(5),
        )
        assertThrows(IllegalArgumentException::class.java) { decodeAck(Cbor.encode(badId)) }
    }

    @Test
    fun `ack tracker records and completes`() {
        val tracker = AckTracker()
        tracker.expect(packetId, 4)
        assertEquals(listOf(0, 1, 2, 3), tracker.missing(packetId))
        assertFalse(tracker.isComplete(packetId))
        assertTrue(tracker.record(Ack(packetId, 4, setOf(0, 2))))
        assertEquals(listOf(1, 3), tracker.missing(packetId))
        assertTrue(tracker.record(Ack(packetId, 4, setOf(1, 3))))
        assertTrue(tracker.isComplete(packetId))
        assertEquals(emptyList<Int>(), tracker.missing(packetId))
        // ACKs for other packets, or with a wrong total, are ignored.
        assertFalse(tracker.record(Ack("bb".repeat(16), 4, setOf(0))))
        assertFalse(tracker.record(Ack(packetId, 9, setOf(0))))
        tracker.forget(packetId)
        assertFalse(packetId in tracker)
        assertEquals(emptyList<Int>(), tracker.missing(packetId))
    }

    @Test
    fun `ack tracker evicts the oldest entry when full`() {
        val tracker = AckTracker(maxTracked = 2)
        tracker.expect("aa".repeat(16), 1)
        tracker.expect("bb".repeat(16), 1)
        tracker.expect("cc".repeat(16), 1)
        assertFalse("aa".repeat(16) in tracker)
        assertTrue("bb".repeat(16) in tracker)
        assertTrue("cc".repeat(16) in tracker)
    }
}
