package br.dev.scorpioncode.rmp

import java.nio.file.Files
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Cross-language vectors, generated from the REAL Python implementation
 * by `android/scripts/gen_vectors.py` (fixed keys, ids and timestamps).
 *
 * Every vector must decode and verify here, and every packet must
 * re-encode to byte-identical CBOR (and JSON). If a vector fails, the
 * port is wrong, not the vector.
 */
class VectorsTest {

    private val vectors: Map<String, JsonValue> by lazy {
        val stream = javaClass.getResourceAsStream("/vectors.json")
            ?: throw IllegalStateException("vectors.json not on the test classpath")
        @Suppress("UNCHECKED_CAST")
        JsonParser.parse(stream.bufferedReader(Charsets.UTF_8).readText()) as Map<String, JsonValue>
    }

    @Suppress("UNCHECKED_CAST")
    private fun packetVectors(): List<Map<String, JsonValue>> =
        vectors["packets"] as List<Map<String, JsonValue>>

    private fun hex(map: Map<String, JsonValue>, key: String): ByteArray =
        (map[key] as String).hexToBytes()

    @Test
    fun `vectors file loads`() {
        assertEquals(1L, vectors["version"])
        assertEquals(10, packetVectors().size)
        assertEquals(2, (vectors["acks"] as List<*>).size)
        assertEquals(2, (vectors["beacons"] as List<*>).size)
    }

    @Test
    fun `every vector packet decodes verifies and re-encodes byte-identically`() {
        for (vector in packetVectors()) {
            val name = vector["name"] as String
            val cbor = hex(vector, "cbor_hex")
            val packet = RmpPacket.fromBytes(cbor)
            assertEquals(vector["type"] as String, packet.type.wireName, "$name: type")
            assertEquals(vector["packet_id"] as String, packet.packetId, "$name: packet_id")
            assertEquals(vector["origin"] as String, packet.origin, "$name: origin")
            assertEquals(vector["destination"] as String, packet.destination, "$name: destination")
            assertEquals((vector["ttl"] as Long).toInt(), packet.ttl, "$name: ttl")
            assertEquals(vector["timestamp"] as String, packet.timestamp, "$name: timestamp")
            assertEquals(vector["payload"] as Map<String, JsonValue>, packet.payload, "$name: payload")
            assertArrayEquals(hex(vector, "signature_hex"), packet.signature, "$name: signature")
            assertTrue(packet.verify(), "$name: signature must verify")
            // The exact bytes the signature covers.
            assertEquals(
                vector["canonical_signing_bytes"] as String,
                packet.canonicalSigningBytes().toString(Charsets.UTF_8),
                "$name: canonical signing bytes",
            )
            // Byte-identical re-encoding, both encodings.
            assertArrayEquals(cbor, packet.toCbor(), "$name: CBOR re-encode")
            assertEquals(vector["json"] as String, packet.toJsonBytes().toString(Charsets.UTF_8), "$name: JSON re-encode")
            // And the JSON form decodes to the same packet.
            assertEquals(packet, RmpPacket.fromBytes(packet.toJsonBytes()), "$name: JSON decode")
        }
    }

    @Test
    fun `vector encrypted text decrypts with bobs key`() {
        val vector = packetVectors().first { it["name"] == "text_encrypted" }
        val packet = RmpPacket.fromBytes(hex(vector, "cbor_hex"))
        assertTrue(packet.verify())
        // Bob's encryption key is rebuilt from the fixed seed in the vectors.
        val bobKeys = Crypto.x25519KeyPairFromSeed("44".repeat(32).hexToBytes())
        val envelope = Envelope(
            (packet.payload["ephemeral_pubkey"] as String).base64ToBytes(),
            (packet.payload["nonce"] as String).base64ToBytes(),
            (packet.payload["ciphertext"] as String).base64ToBytes(),
        )
        val plaintext = Crypto.decryptWith(bobKeys.private, envelope).toString(Charsets.UTF_8)
        assertEquals("Secret for Bob only.", plaintext)
    }

    @Test
    fun `vector keys match the fixed seeds`() {
        @Suppress("UNCHECKED_CAST")
        val keys = vectors["keys"] as Map<String, JsonValue>
        val aliceSigning = Crypto.ed25519KeyPairFromSeed("11".repeat(32).hexToBytes())
        assertEquals(keys["alice_signing_pubkey_hex"], Crypto.publicKeyBytes(aliceSigning).toHex())
        assertEquals(keys["alice_node_id"], Crypto.nodeIdFromPublicKey(Crypto.publicKeyBytes(aliceSigning)))
        val aliceEncryption = Crypto.x25519KeyPairFromSeed("22".repeat(32).hexToBytes())
        assertEquals(keys["alice_encryption_pubkey_hex"], Crypto.encryptionPublicKeyBytes(aliceEncryption).toHex())
        val bobSigning = Crypto.ed25519KeyPairFromSeed("33".repeat(32).hexToBytes())
        assertEquals(keys["bob_signing_pubkey_hex"], Crypto.publicKeyBytes(bobSigning).toHex())
        val bobEncryption = Crypto.x25519KeyPairFromSeed("44".repeat(32).hexToBytes())
        assertEquals(keys["bob_encryption_pubkey_hex"], Crypto.encryptionPublicKeyBytes(bobEncryption).toHex())
    }

    @Test
    fun `vector identity pem loads in kotlin`() {
        val pem = vectors["identity_pem_alice"] as String
        val dir = Files.createTempDirectory("rmp-vector-identity")
        val path = dir.resolve("alice.pem")
        Files.writeString(path, pem)
        val identity = Identity.load(path, "Alice")
        @Suppress("UNCHECKED_CAST")
        val keys = vectors["keys"] as Map<String, JsonValue>
        assertEquals(keys["alice_node_id"], identity.nodeId)
        assertArrayEquals(
            (keys["alice_signing_pubkey_hex"] as String).hexToBytes(),
            identity.publicKeyBytes,
        )
        assertArrayEquals(
            (keys["alice_encryption_pubkey_hex"] as String).hexToBytes(),
            identity.encryptionPublicKeyBytes,
        )
    }

    @Test
    fun `vector fragments reassemble to the original packet`() {
        @Suppress("UNCHECKED_CAST")
        val fragSection = vectors["fragments"] as Map<String, JsonValue>
        @Suppress("UNCHECKED_CAST")
        val fragVectors = fragSection["fragments"] as List<Map<String, JsonValue>>
        assertEquals(6, fragVectors.size)
        assertEquals(676L, fragSection["cbor_len"])
        val reassembler = FragmentReassembler()
        var completed: ByteArray? = null
        // Feed them out of order (reversed).
        for (fragVector in fragVectors.reversed()) {
            val raw = hex(fragVector, "hex")
            assertTrue(isFragment(raw))
            val fragment = decodeFragment(raw)
            assertEquals((fragVector["index"] as Long).toInt(), fragment.index)
            assertEquals((fragVector["total"] as Long).toInt(), fragment.total)
            assertEquals(fragVector["destination"] as String, fragment.destination)
            completed = reassembler.add(raw) ?: completed
        }
        assertNotNull(completed)
        assertArrayEquals(hex(fragSection, "cbor_hex"), completed!!)
        val packet = RmpPacket.fromBytes(completed)
        assertTrue(packet.verify())
        assertEquals("abcdefghij".repeat(50), packet.payload["text"])
        // The signing bytes of the reassembled packet match the vector.
        assertEquals(
            fragSection["canonical_signing_bytes"] as String,
            packet.canonicalSigningBytes().toString(Charsets.UTF_8),
        )
    }

    @Test
    fun `vector acks decode and re-encode byte-identically`() {
        @Suppress("UNCHECKED_CAST")
        val ackVectors = vectors["acks"] as List<Map<String, JsonValue>>
        for (ackVector in ackVectors) {
            val raw = hex(ackVector, "hex")
            assertTrue(isAck(raw))
            val ack = decodeAck(raw)
            assertEquals(ackVector["packet_id"] as String, ack.packetId)
            assertEquals((ackVector["total"] as Long).toInt(), ack.total)
            @Suppress("UNCHECKED_CAST")
            val received = (ackVector["received"] as List<Long>).map { it.toInt() }.toSet()
            assertEquals(received, ack.received)
            assertEquals((ackVector["ttl"] as Long).toInt(), ack.ttl)
            assertArrayEquals(hex(ackVector, "bitmap_hex"), ack.bitmap())
            assertArrayEquals(raw, encodeAck(ack))
        }
        val full = decodeAck(hex(ackVectors[0], "hex"))
        assertTrue(full.isComplete())
        val partial = decodeAck(hex(ackVectors[1], "hex"))
        assertEquals(listOf(1, 3, 4), partial.missing())
    }

    @Test
    fun `vector beacons decode verify and re-encode byte-identically`() {
        @Suppress("UNCHECKED_CAST")
        val beaconVectors = vectors["beacons"] as List<Map<String, JsonValue>>
        for (beaconVector in beaconVectors) {
            val raw = hex(beaconVector, "hex")
            assertTrue(isBeacon(raw))
            val beacon = Beacon.fromBytes(raw)
            assertTrue(beacon.verify())
            assertEquals(beaconVector["node_id"] as String, beacon.nodeId)
            assertArrayEquals(hex(beaconVector, "signing_pubkey_hex"), beacon.signingPubkey)
            assertArrayEquals(hex(beaconVector, "encryption_pubkey_hex"), beacon.encryptionPubkey)
            assertEquals((beaconVector["counter"] as Long).toInt(), beacon.counter)
            assertEquals(beaconVector["timestamp_us"] as Long, beacon.timestampUs)
            assertEquals(beaconVector["name_field"] as String, beacon.name)
            assertArrayEquals(hex(beaconVector, "signature_hex"), beacon.signature)
            assertArrayEquals(hex(beaconVector, "signing_bytes_hex"), beacon.signingBytes())
            assertArrayEquals(raw, beacon.toBytes())
        }
        // The two beacons form a valid counter sequence in a neighbor table.
        var now = 1_000_000L
        val table = NeighborTable(
            clock = { now },
            wallClockMs = { 1_796_000_000_000L },
        )
        assertEquals("accepted", table.update(Beacon.fromBytes(hex(beaconVectors[0], "hex"))))
        now += 1_000L // past the 0.5 s rate-limit gap
        assertEquals("accepted", table.update(Beacon.fromBytes(hex(beaconVectors[1], "hex"))))
    }

    @Test
    fun `vector packets cross-check sizes`() {
        // Short TEXT and SOS fit a LoRa frame as CBOR.
        val short = packetVectors().first { it["name"] == "text_plain_short" }
        assertTrue(hex(short, "cbor_hex").size < 200)
        val sos = packetVectors().first { it["name"] == "sos_plain" }
        assertTrue(hex(sos, "cbor_hex").size < 200)
        // Beacons fit a LoRa frame.
        @Suppress("UNCHECKED_CAST")
        val beaconVectors = vectors["beacons"] as List<Map<String, JsonValue>>
        for (beaconVector in beaconVectors) {
            assertTrue(hex(beaconVector, "hex").size < MAX_BEACON_BYTES)
        }
        // The vector ACKs describe 6 fragments, so the bitmap is 1 byte.
        val ack = decodeAck(hex((vectors["acks"] as List<Map<String, JsonValue>>)[0], "hex"))
        assertEquals(35, encodeAck(ack).size)
    }
}
