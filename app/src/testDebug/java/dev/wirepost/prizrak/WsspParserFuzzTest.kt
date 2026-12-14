package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspParserFuzzTest {
    @Test
    fun randomHeaderBytesEitherParseCanonicallyOrFailClosed() {
        val random = Random(0x5153505f46555a5aL)

        repeat(1_000) {
            val candidate = random.nextBytes(random.nextInt(96))

            runCatching {
                val parsed = DecodedHeader.parse(candidate)
                val reencoded = WsspHeaderV2(
                    direction = parsed.direction,
                    contentType = parsed.contentType,
                    sessionId = parsed.sessionId,
                    epoch = parsed.epoch,
                    seq = parsed.seq,
                    timestampMs = parsed.timestampMs,
                    msgId = parsed.msgId,
                    version = parsed.version,
                    cipherSuite = parsed.cipherSuite,
                    flags = parsed.flags,
                ).encode()
                assertArrayEquals(candidate, reencoded)
            }.onFailure { failure ->
                require(
                    failure is IllegalArgumentException ||
                        failure is NegativeArraySizeException ||
                        failure is java.nio.BufferUnderflowException,
                ) {
                    "header parser leaked unexpected exception type ${failure::class.java.name}"
                }
            }
        }
    }

    @Test
    fun transportBindingCanonicalizerRejectsAmbiguousFuzzInputs() {
        val invalidTriples = listOf(
            Triple("POST\nGET", "/v1/secure-rpc", "api.wirepost.example"),
            Triple("POST", "v1/secure-rpc", "api.wirepost.example"),
            Triple("POST", "/v1/secure-rpc", "api.wirepost.example:443"),
            Triple("POST", "/v1/secure-rpc", "api.wirepost.example/path"),
            Triple("POST", "/v1/secure-rpc", "api.wirepost.example path"),
            Triple("POST ", "/v1/secure-rpc", "api.wirepost.example"),
            Triple("POST", "/v1/secure-rpc", " api.wirepost.example"),
            Triple("PO ST", "/v1/secure-rpc", "api.wirepost.example"),
        )

        invalidTriples.forEach { (method, path, host) ->
            assertThrows(IllegalArgumentException::class.java) {
                WsspPrototypeV2.canonicalTransportBindingBytes(method, path, host)
            }
        }
    }

    @Test
    fun clientFinishParserFuzzFailsClosedOrRoundTrips() {
        val random = Random(0x4346494eL)

        repeat(1_000) {
            val candidate = random.nextBytes(random.nextInt(1_256))
            runCatching {
                val parsed = WsspClientFinishV2.parse(candidate)
                assertArrayEquals(candidate, parsed.encode())
            }.onFailure(::assertParserFailure)
        }
    }

    @Test
    fun handshakeParserFuzzFailsClosed() {
        val random = Random(0x48414e445348L)

        val now = 1_700_000_000_000L
        val client = WsspReviewHandshake.clientHello(random.nextBytes(32), random.nextBytes(32), now, random.nextBytes(16))
        repeat(1_000) {
            assertThrows(IllegalArgumentException::class.java) {
                WsspReviewHandshake.validateClientHello(random.nextBytes(random.nextInt(160)), now)
            }
            assertThrows(IllegalArgumentException::class.java) {
                WsspReviewHandshake.verifyServerHello(client, random.nextBytes(random.nextInt(240)), ByteArray(32), now)
            }
        }
    }

    @Test
    fun keyUpdateParserFuzzFailsClosed() {
        val random = Random(0x4b555044L)

        val request = WsspReviewHandshake.updateRequest(random.nextBytes(32), random.nextBytes(32), 0)
        repeat(1_000) {
            assertThrows(IllegalArgumentException::class.java) {
                WsspReviewHandshake.verifyUpdate(
                    ByteArray(16), ByteArray(16), request, random.nextBytes(random.nextInt(192)), 0, 0, ByteArray(32),
                )
            }
        }
    }

    @Test
    fun backendEnvelopeParserFuzzFailsClosed() {
        val random = Random(0x454e56454c4f5045L)

        repeat(1_000) {
            runCatching { parseEnvelopeForFuzz(random.nextBytes(random.nextInt(192))) }
                .onFailure(::assertParserFailure)
        }
    }

    @Test
    fun canonicalPayloadParserFuzzFailsClosedOrRoundTrips() {
        val random = Random(0x5041594c4f4144L)

        repeat(1_000) {
            val candidate = random.nextBytes(random.nextInt(256))
            runCatching {
                val parsed = parseCanonicalPayloadForFuzz(candidate)
                assertArrayEquals(candidate, encodeCanonicalPayloadForFuzz(parsed))
            }.onFailure(::assertParserFailure)
        }
    }

    private fun Random.nextBytes(size: Int): ByteArray =
        ByteArray(size).also { nextBytes(it) }

    private fun assertParserFailure(failure: Throwable) {
        require(
            failure is IllegalArgumentException ||
                failure is IllegalStateException ||
                failure is NegativeArraySizeException ||
                failure is java.nio.BufferUnderflowException,
        ) {
            "parser leaked unexpected exception type ${failure::class.java.name}"
        }
    }

    private fun parseEnvelopeForFuzz(bytes: ByteArray) {
        require(bytes.size >= WsspPrototypeV2.HEADER_SIZE_BYTES + WsspPrototypeV2.AES_GCM_TAG_SIZE_BYTES) {
            "short envelope"
        }
        DecodedHeader.parse(bytes.copyOfRange(0, WsspPrototypeV2.HEADER_SIZE_BYTES))
        bytes.copyOfRange(bytes.size - WsspPrototypeV2.AES_GCM_TAG_SIZE_BYTES, bytes.size)
    }

    private fun parseCanonicalPayloadForFuzz(bytes: ByteArray): Pair<ByteArray, ByteArray> {
        require(bytes.size >= 8) { "payload too short" }
        val buffer = ByteBuffer.wrap(bytes.copyOf()).order(ByteOrder.BIG_ENDIAN)
        val opLength = buffer.int
        require(opLength in 1..64) { "bad op length" }
        require(buffer.remaining() >= opLength + 4) { "truncated op" }
        val op = ByteArray(opLength).also(buffer::get)
        require(op.all { it.toInt().toChar().isLetterOrDigit() || it == '.'.code.toByte() }) { "bad op byte" }
        val bodyLength = buffer.int
        require(bodyLength in 0..128) { "bad body length" }
        require(buffer.remaining() == bodyLength) { "non-canonical payload length" }
        val body = ByteArray(bodyLength).also(buffer::get)
        return op to body
    }

    private fun encodeCanonicalPayloadForFuzz(parsed: Pair<ByteArray, ByteArray>): ByteArray =
        ByteBuffer.allocate(8 + parsed.first.size + parsed.second.size)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(parsed.first.size)
            .put(parsed.first)
            .putInt(parsed.second.size)
            .put(parsed.second)
            .array()
}
