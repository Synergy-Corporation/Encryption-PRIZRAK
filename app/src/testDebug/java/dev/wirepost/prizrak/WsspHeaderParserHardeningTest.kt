package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

private fun String.hexToBytes(): ByteArray {
    val clean = replace(Regex("\\s"), "").lowercase()
    require(clean.length % 2 == 0) { "hex string must have an even length" }
    return ByteArray(clean.length / 2) { index ->
        clean.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}

@OptIn(WsspPrototypeV2Only::class)
class WsspHeaderParserHardeningTest {
    @Test
    fun parserAcceptsOnlyCanonicalFixedLengthHeader() {
        val headerBytes = validEnvelope().header
        val header = DecodedHeader.parse(headerBytes)

        assertEquals(WsspPrototypeV2.VERSION, header.version)
        assertEquals(WsspPrototypeV2.CIPHER_SUITE_AES_256_GCM, header.cipherSuite)
        assertEquals(WsspDirectionV2.ClientToServer, header.direction)
        assertEquals(WsspContentTypeV2.Request, header.contentType)
        assertArrayEquals(sessionId, header.sessionId)
        assertEquals(0, header.epoch)
        assertEquals(1L, header.seq)
        assertEquals(1_700_000_000_500, header.timestampMs)

        assertThrows(IllegalArgumentException::class.java) {
            DecodedHeader.parse(headerBytes.copyOf(WsspPrototypeV2.HEADER_SIZE_BYTES - 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DecodedHeader.parse(headerBytes + 0x00)
        }
    }

    @Test
    fun parserRejectsMalformedHeaderFieldsBeforeDecrypt() {
        val headerBytes = validEnvelope().header
        val malformedHeaders = listOf(
            headerBytes.copyOf().also { it[0] = 0x00 },
            headerBytes.copyOf().also { it[6] = 0x7f },
            headerBytes.copyOf().also { it[7] = 0x7f },
            headerBytes.copyOf().also { it[28] = 0x80.toByte() },
            headerBytes.copyOf().also { putLong(it, offset = 32, value = 0L) },
            headerBytes.copyOf().also { it[40] = 0x80.toByte() },
        )

        malformedHeaders.forEach { malformed ->
            assertThrows(IllegalArgumentException::class.java) {
                DecodedHeader.parse(malformed)
            }
        }
    }

    @Test
    fun backendRejectsUnsupportedHeaderValuesWithoutConsumingSequence() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val valid = validEnvelope(keys)
        val versionTampered = valid.withHeaderByte(offset = 4, value = 0x02)
        val cipherTampered = valid.withHeaderByte(offset = 5, value = 0x7f)
        val directionTampered = valid.withHeaderByte(
            offset = 6,
            value = WsspDirectionV2.ServerToClient.wireValue,
        )
        val contentTypeTampered = valid.withHeaderByte(
            offset = 7,
            value = WsspContentTypeV2.SyncDelta.wireValue,
        )

        assertThrows(BackendReject.UnsupportedVersion::class.java) {
            backend.handleSecureRpc(versionTampered) { "never".toByteArray(StandardCharsets.UTF_8) }
        }
        assertThrows(BackendReject.UnsupportedCipherSuite::class.java) {
            backend.handleSecureRpc(cipherTampered) { "never".toByteArray(StandardCharsets.UTF_8) }
        }
        assertThrows(BackendReject.WrongDirection::class.java) {
            backend.handleSecureRpc(directionTampered) { "never".toByteArray(StandardCharsets.UTF_8) }
        }
        assertThrows(BackendReject.UnsupportedContentType::class.java) {
            backend.handleSecureRpc(contentTypeTampered) { "never".toByteArray(StandardCharsets.UTF_8) }
        }

        val response = backend.handleSecureRpc(valid) {
            "ok".toByteArray(StandardCharsets.UTF_8)
        }
        assertArrayEquals("ok".toByteArray(StandardCharsets.UTF_8), decryptServerEnvelope(response, keys))
    }

    private fun validEnvelope(keys: WsspSessionKeysV2 = sessionKeys()): TestEnvelope =
        createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = ByteArray(16) { index -> index.toByte() },
            plaintext = """{"op":"audit.header"}""".toByteArray(StandardCharsets.UTF_8),
        )

    private fun TestEnvelope.withHeaderByte(offset: Int, value: Int): TestEnvelope =
        TestEnvelope(
            header = header.also { it[offset] = value.toByte() },
            ciphertext = ciphertext,
            tag = tag,
        )

    private fun putLong(bytes: ByteArray, offset: Int, value: Long) {
        ByteBuffer.wrap(bytes)
            .order(ByteOrder.BIG_ENDIAN)
            .putLong(offset, value)
    }

    private fun sessionKeys(): WsspSessionKeysV2 = WsspReviewTestVectors.sessionKeys(sessionId)

    private companion object {
        val sessionId = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff".hexToBytes()
    }
}
