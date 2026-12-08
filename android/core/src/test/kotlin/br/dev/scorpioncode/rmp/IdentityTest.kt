package br.dev.scorpioncode.rmp

import java.nio.file.Files
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IdentityTest {

    @Test
    fun `generate gives two distinct keys and a stable node id`() {
        val identity = Identity.generate("Ana")
        assertEquals(32, identity.publicKeyBytes.size)
        assertEquals(32, identity.encryptionPublicKeyBytes.size)
        assertEquals(64, identity.nodeId.length)
        assertEquals(identity.nodeId.substring(0, 8), identity.shortId)
        assertEquals(Crypto.nodeIdFromPublicKey(identity.publicKeyBytes), identity.nodeId)
        assertNotEquals(
            identity.publicKeyBytes.toHex(),
            identity.encryptionPublicKeyBytes.toHex(),
        )
        assertEquals("Ana", identity.name)
    }

    @Test
    fun `sign and verify through the identity`() {
        val identity = Identity.generate()
        val data = "sign me".toByteArray(Charsets.UTF_8)
        val signature = identity.sign(data)
        assertTrue(Crypto.verifySignatureQuiet(identity.publicKeyBytes, signature, data))
    }

    @Test
    fun `save and load round trip`() {
        val identity = Identity.generate("Bob")
        val dir = Files.createTempDirectory("rmp-identity-test")
        val path = dir.resolve("identity.pem")
        identity.save(path)
        assertTrue(Files.exists(path))
        // Permissions are 0600 on POSIX filesystems.
        val perms = Files.getPosixFilePermissions(path)
        assertEquals(setOf(java.nio.file.attribute.PosixFilePermission.OWNER_READ, java.nio.file.attribute.PosixFilePermission.OWNER_WRITE), perms)
        val loaded = Identity.load(path, "Bob")
        assertEquals(identity.nodeId, loaded.nodeId)
        assertArrayEquals(identity.publicKeyBytes, loaded.publicKeyBytes)
        assertArrayEquals(identity.encryptionPublicKeyBytes, loaded.encryptionPublicKeyBytes)
        // The loaded identity signs verifiably under the same node id.
        val data = "after reload".toByteArray(Charsets.UTF_8)
        val signature = loaded.sign(data)
        assertTrue(Crypto.verifySignatureQuiet(identity.publicKeyBytes, signature, data))
        // And it can decrypt what the original encrypted for it.
        val envelope = Crypto.encryptFor(identity.encryptionPublicKeyBytes, "hi".toByteArray(Charsets.UTF_8))
        assertEquals("hi", Crypto.decryptWith(loaded.encryptionKeyPair.private, envelope).toString(Charsets.UTF_8))
    }

    @Test
    fun `save writes two pkcs8 pem blocks, signing first`() {
        val identity = Identity.generate()
        val dir = Files.createTempDirectory("rmp-identity-pem")
        val path = dir.resolve("id.pem")
        identity.save(path)
        val text = Files.readString(path)
        assertEquals(2, text.split("-----BEGIN PRIVATE KEY-----").size - 1)
        assertEquals(2, text.split("-----END PRIVATE KEY-----").size - 1)
        assertTrue(text.startsWith("-----BEGIN PRIVATE KEY-----\n"))
    }

    @Test
    fun `load rejects a file without two keys`() {
        val dir = Files.createTempDirectory("rmp-identity-bad")
        val path = dir.resolve("bad.pem")
        Files.writeString(path, "not a key file")
        assertThrows(IllegalArgumentException::class.java) { Identity.load(path) }
        val empty = dir.resolve("empty.pem")
        Files.writeString(empty, "")
        assertThrows(IllegalArgumentException::class.java) { Identity.load(empty) }
    }

    @Test
    fun `fixed seeds rebuild the same identity`() {
        val seed = "11".repeat(32).hexToBytes()
        val a = Crypto.ed25519KeyPairFromSeed(seed)
        val b = Crypto.ed25519KeyPairFromSeed(seed)
        assertArrayEquals(Crypto.publicKeyBytes(a), Crypto.publicKeyBytes(b))
    }
}
