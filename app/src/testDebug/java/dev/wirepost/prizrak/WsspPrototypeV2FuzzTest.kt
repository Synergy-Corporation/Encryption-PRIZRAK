package dev.wirepost.prizrak

import java.util.Random
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspPrototypeV2FuzzTest {
    @Test
    fun nonceDerivationDoesNotCollideAcrossSampledEpochsAndSequences() {
        val iv = "b2d9b53a1633520309446fac".hexToBytes()
        val seen = HashSet<String>()

        for (epoch in 0..3) {
            for (seq in 1L..5_000L) {
                val nonce = WsspPrototypeV2.aesGcmNonce(iv, epoch, seq).toHex()
                assertTrue("nonce repeated for epoch=$epoch seq=$seq", seen.add(nonce))
            }
        }
    }

    @Test
    fun randomizedAeadRoundTripsAndRejectsSingleBitTampering() {
        val random = Random(0x5eed5eedL)

        repeat(200) { index ->
            val key = random.nextBytes(32)
            val nonce = random.nextBytes(12)
            val aad = random.nextBytes(random.nextInt(96))
            val plaintext = random.nextBytes(random.nextInt(256))

            val sealed = WsspPrototypeV2.aesGcmEncrypt(key, nonce, aad, plaintext)
            assertArrayEquals(
                "round trip failed at sample $index",
                plaintext,
                WsspPrototypeV2.aesGcmDecrypt(key, nonce, aad, sealed.ciphertext, sealed.tag),
            )

            val tamperedCiphertext = sealed.ciphertext
            if (tamperedCiphertext.isNotEmpty()) {
                tamperedCiphertext[0] = (tamperedCiphertext[0].toInt() xor 0x01).toByte()
                assertThrows(AEADBadTagException::class.java) {
                    WsspPrototypeV2.aesGcmDecrypt(key, nonce, aad, tamperedCiphertext, sealed.tag)
                }
            }

            val tamperedAad = aad.copyOf().also {
                if (it.isNotEmpty()) it[0] = (it[0].toInt() xor 0x01).toByte()
            }
            if (tamperedAad.isNotEmpty()) {
                assertThrows(AEADBadTagException::class.java) {
                    WsspPrototypeV2.aesGcmDecrypt(key, nonce, tamperedAad, sealed.ciphertext, sealed.tag)
                }
            }
        }
    }

    @Test
    fun replayWindowAllowsOutOfOrderWithinWindowAndRejectsDuplicates() {
        val replayWindow = WsspReplayWindowV2(windowSize = 8, maxForwardGap = 8)

        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(3))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(1))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(2))
        assertEquals(WsspReplayDecisionV2.Replay, replayWindow.recordValidated(2))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(10))
        assertEquals(WsspReplayDecisionV2.TooOld, replayWindow.recordValidated(1))
    }

    private fun Random.nextBytes(size: Int): ByteArray =
        ByteArray(size).also { nextBytes(it) }

    private fun String.hexToBytes(): ByteArray {
        val clean = replace(Regex("\\s"), "").lowercase()
        require(clean.length % 2 == 0) { "hex string must have an even length" }
        return ByteArray(clean.length / 2) { index ->
            clean.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private fun ByteArray.toHex(): String =
        joinToString(separator = "") { byte -> "%02x".format(byte) }
}
