@file:OptIn(WsspPrototypeV2Only::class)

package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import javax.crypto.AEADBadTagException

/**
 * Test-only backend counterpart for WSSP-v1 envelope audits.
 *
 * This is deliberately not a network server and deliberately not in production
 * sources. It models the server-side order of operations reviewers asked to see:
 * header validation, route-bound AAD, AEAD decrypt, timestamp checks, replay
 * checks, idempotency, revocation, and encrypted response generation.
 */
internal class WsspBackendCounterpartHarness(
    private val session: TestBackendSession,
    private val httpMethod: String = "POST",
    private val httpPath: String = "/v1/secure-rpc",
    private val canonicalHost: String = "api.wirepost.example",
    private val nowMs: Long = 1_700_000_000_500,
    private val maxClockSkewMs: Long = 300_000,
) {
    private val replayWindow = WsspReplayWindowV2(windowSize = 128, maxForwardGap = 128)
    private val idempotencyCache = LinkedHashMap<String, IdempotencyEntry>()
    private var nextServerSeq = 1L

    fun replayDecision(seq: Long) = replayWindow.decisionFor(seq)

    @Synchronized
    fun handleSecureRpc(
        envelope: TestEnvelope,
        validatePlaintext: (ByteArray) -> Boolean = { true },
        operation: (ByteArray) -> ByteArray,
    ): TestEnvelope {
        if (session.revoked) throw BackendReject.RevokedSession()

        val header = DecodedHeader.parse(envelope.header)
        validateHeader(header)

        val aad = WsspPrototypeV2.buildAad(
            headerBytes = envelope.header,
            transportBindingHash = WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = httpMethod,
                httpPath = httpPath,
                canonicalHost = canonicalHost,
            ),
        )

        val plaintext = try {
            WsspPrototypeV2.aesGcmDecrypt(
                key = session.keys.clientWriteKey(),
                nonce = WsspPrototypeV2.aesGcmNonce(session.keys.clientWriteIv(), header.epoch, header.seq),
                aad = aad,
                ciphertext = envelope.ciphertext,
                tag = envelope.tag,
            )
        } catch (badTag: AEADBadTagException) {
            throw BackendReject.InvalidAead()
        }

        if (!validatePlaintext(plaintext.copyOf())) throw BackendReject.InvalidPlaintextSchema()
        validateTimestamp(header.timestampMs)

        when (replayWindow.decisionFor(header.seq)) {
            WsspReplayDecisionV2.Accepted -> Unit
            WsspReplayDecisionV2.Replay -> throw BackendReject.Replay()
            WsspReplayDecisionV2.TooOld -> throw BackendReject.ReplayTooOld()
            WsspReplayDecisionV2.TooFarAhead -> throw BackendReject.SequenceGap()
        }

        val msgIdKey = header.msgId.toHex()
        val payloadHash = WsspPrototypeV2.sha256(plaintext)
        val cached = idempotencyCache[msgIdKey]
        val responsePlaintext = if (cached != null) {
            if (!cached.payloadHash.contentEquals(payloadHash)) {
                throw BackendReject.IdempotencyMismatch()
            }
            cached.responsePlaintext.copyOf()
        } else {
            operation(plaintext.copyOf()).copyOf().also { response ->
                idempotencyCache[msgIdKey] = IdempotencyEntry(
                    payloadHash = payloadHash,
                    responsePlaintext = response.copyOf(),
                )
            }
        }

        check(replayWindow.recordValidated(header.seq) == WsspReplayDecisionV2.Accepted) {
            "replay state changed during synchronized backend receive"
        }
        return encryptServerResponse(responsePlaintext, timestampMs = nowMs + nextServerSeq)
    }

    fun revoke() {
        session.revoked = true
    }

    private fun validateHeader(header: DecodedHeader) {
        if (!header.sessionId.contentEquals(session.sessionId)) throw BackendReject.UnknownSession()
        if (nowMs >= session.expiresAtMs) throw BackendReject.ExpiredSession()
        if (header.version != WsspPrototypeV2.VERSION) throw BackendReject.UnsupportedVersion()
        if (header.cipherSuite != WsspPrototypeV2.CIPHER_SUITE_AES_256_GCM) {
            throw BackendReject.UnsupportedCipherSuite()
        }
        if (header.direction != WsspDirectionV2.ClientToServer) throw BackendReject.WrongDirection()
        if (header.contentType != WsspContentTypeV2.Request) throw BackendReject.UnsupportedContentType()
        if (header.epoch != session.epoch) throw BackendReject.WrongEpoch()
    }

    private fun validateTimestamp(timestampMs: Long) {
        if (timestampMs < session.createdAtMs) throw BackendReject.TimestampOutOfRange()
        if (timestampMs < nowMs - maxClockSkewMs) throw BackendReject.TimestampOutOfRange()
        if (timestampMs > nowMs + maxClockSkewMs) throw BackendReject.TimestampOutOfRange()
    }

    private fun encryptServerResponse(plaintext: ByteArray, timestampMs: Long): TestEnvelope {
        val seq = nextServerSeq++
        val header = WsspHeaderV2(
            direction = WsspDirectionV2.ServerToClient,
            contentType = WsspContentTypeV2.Response,
            sessionId = session.sessionId,
            epoch = session.epoch,
            seq = seq,
            timestampMs = timestampMs,
            msgId = UUID.nameUUIDFromBytes(plaintext + seq.toString().toByteArray()).toByteArray16(),
        ).encode()
        val aad = WsspPrototypeV2.buildAad(
            headerBytes = header,
            transportBindingHash = WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = httpMethod,
                httpPath = httpPath,
                canonicalHost = canonicalHost,
            ),
        )
        val sealed = WsspPrototypeV2.aesGcmEncrypt(
            key = session.keys.serverWriteKey(),
            nonce = WsspPrototypeV2.aesGcmNonce(session.keys.serverWriteIv(), session.epoch, seq),
            aad = aad,
            plaintext = plaintext,
        )
        return TestEnvelope(header = header, ciphertext = sealed.ciphertext, tag = sealed.tag)
    }
}

internal class TestBackendSession(
    val sessionId: ByteArray,
    val keys: WsspSessionKeysV2,
    val epoch: Int = 0,
    val createdAtMs: Long = 1_700_000_000_000,
    val expiresAtMs: Long = 1_700_000_100_000,
    var revoked: Boolean = false,
)

internal class TestEnvelope(
    header: ByteArray,
    ciphertext: ByteArray,
    tag: ByteArray,
) {
    private val headerBytes: ByteArray = header.copyOf()
    private val ciphertextBytes: ByteArray = ciphertext.copyOf()
    private val tagBytes: ByteArray = tag.copyOf()

    val header: ByteArray
        get() = headerBytes.copyOf()

    val ciphertext: ByteArray
        get() = ciphertextBytes.copyOf()

    val tag: ByteArray
        get() = tagBytes.copyOf()
}

internal sealed class BackendReject(message: String) : RuntimeException(message) {
    class UnknownSession : BackendReject("unknown session")
    class RevokedSession : BackendReject("revoked session")
    class ExpiredSession : BackendReject("expired session")
    class UnsupportedVersion : BackendReject("unsupported version")
    class UnsupportedCipherSuite : BackendReject("unsupported cipher suite")
    class WrongDirection : BackendReject("wrong direction")
    class UnsupportedContentType : BackendReject("unsupported content type")
    class WrongEpoch : BackendReject("wrong epoch")
    class InvalidAead : BackendReject("invalid AEAD tag")
    class InvalidPlaintextSchema : BackendReject("invalid plaintext schema")
    class TimestampOutOfRange : BackendReject("timestamp out of range")
    class Replay : BackendReject("replay")
    class ReplayTooOld : BackendReject("replay too old")
    class SequenceGap : BackendReject("sequence gap")
    class IdempotencyMismatch : BackendReject("idempotency mismatch")
}

private class IdempotencyEntry(
    payloadHash: ByteArray,
    responsePlaintext: ByteArray,
) {
    private val payloadHashBytes = payloadHash.copyOf()
    private val responsePlaintextBytes = responsePlaintext.copyOf()

    val payloadHash: ByteArray
        get() = payloadHashBytes.copyOf()

    val responsePlaintext: ByteArray
        get() = responsePlaintextBytes.copyOf()
}

internal class DecodedHeader(
    val version: Int,
    val cipherSuite: Int,
    val direction: WsspDirectionV2,
    val contentType: WsspContentTypeV2,
    val flags: Int,
    val sessionId: ByteArray,
    val epoch: Int,
    val seq: Long,
    val timestampMs: Long,
    val msgId: ByteArray,
) {
    companion object {
        fun parse(header: ByteArray): DecodedHeader {
            require(header.size == WsspPrototypeV2.HEADER_SIZE_BYTES) {
                "header must be ${WsspPrototypeV2.HEADER_SIZE_BYTES} bytes"
            }
            require(header.copyOfRange(0, 4).contentEquals(WsspPrototypeV2.MAGIC)) {
                "bad WSSP magic"
            }

            val buffer = ByteBuffer.wrap(header.copyOf()).order(ByteOrder.BIG_ENDIAN)
            buffer.position(4)
            val version = buffer.get().toInt() and 0xff
            val cipherSuite = buffer.get().toInt() and 0xff
            val direction = when (val raw = buffer.get().toInt() and 0xff) {
                WsspDirectionV2.ClientToServer.wireValue -> WsspDirectionV2.ClientToServer
                WsspDirectionV2.ServerToClient.wireValue -> WsspDirectionV2.ServerToClient
                else -> throw IllegalArgumentException("bad direction $raw")
            }
            val contentType = when (val raw = buffer.get().toInt() and 0xff) {
                WsspContentTypeV2.Request.wireValue -> WsspContentTypeV2.Request
                WsspContentTypeV2.Response.wireValue -> WsspContentTypeV2.Response
                WsspContentTypeV2.SyncDelta.wireValue -> WsspContentTypeV2.SyncDelta
                WsspContentTypeV2.KeyUpdate.wireValue -> WsspContentTypeV2.KeyUpdate
                else -> throw IllegalArgumentException("bad content type $raw")
            }
            val flags = buffer.int
            val sessionId = ByteArray(WsspPrototypeV2.SESSION_ID_SIZE_BYTES).also(buffer::get)
            val epoch = buffer.int
            val seq = buffer.long
            val timestampMs = buffer.long
            val msgId = ByteArray(WsspPrototypeV2.MESSAGE_ID_SIZE_BYTES).also(buffer::get)

            require(epoch >= 0) { "epoch must be non-negative" }
            require(seq > 0) { "seq must start at 1" }
            require(timestampMs >= 0) { "timestampMs must be non-negative" }

            return DecodedHeader(
                version = version,
                cipherSuite = cipherSuite,
                direction = direction,
                contentType = contentType,
                flags = flags,
                sessionId = sessionId,
                epoch = epoch,
                seq = seq,
                timestampMs = timestampMs,
                msgId = msgId,
            )
        }
    }
}

internal fun createClientEnvelope(
    sessionId: ByteArray,
    keys: WsspSessionKeysV2,
    seq: Long,
    timestampMs: Long,
    msgId: ByteArray,
    plaintext: ByteArray,
    httpMethod: String = "POST",
    httpPath: String = "/v1/secure-rpc",
    canonicalHost: String = "api.wirepost.example",
): TestEnvelope {
    val header = WsspHeaderV2(
        direction = WsspDirectionV2.ClientToServer,
        contentType = WsspContentTypeV2.Request,
        sessionId = sessionId,
        epoch = 0,
        seq = seq,
        timestampMs = timestampMs,
        msgId = msgId,
    ).encode()
    val aad = WsspPrototypeV2.buildAad(
        headerBytes = header,
        transportBindingHash = WsspPrototypeV2.canonicalTransportBindingHash(
            httpMethod = httpMethod,
            httpPath = httpPath,
            canonicalHost = canonicalHost,
        ),
    )
    val sealed = WsspPrototypeV2.aesGcmEncrypt(
        key = keys.clientWriteKey(),
        nonce = WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch = 0, seq = seq),
        aad = aad,
        plaintext = plaintext,
    )
    return TestEnvelope(header = header, ciphertext = sealed.ciphertext, tag = sealed.tag)
}

internal fun decryptServerEnvelope(
    envelope: TestEnvelope,
    keys: WsspSessionKeysV2,
    httpMethod: String = "POST",
    httpPath: String = "/v1/secure-rpc",
    canonicalHost: String = "api.wirepost.example",
): ByteArray {
    val header = DecodedHeader.parse(envelope.header)
    val aad = WsspPrototypeV2.buildAad(
        headerBytes = envelope.header,
        transportBindingHash = WsspPrototypeV2.canonicalTransportBindingHash(
            httpMethod = httpMethod,
            httpPath = httpPath,
            canonicalHost = canonicalHost,
        ),
    )
    return WsspPrototypeV2.aesGcmDecrypt(
        key = keys.serverWriteKey(),
        nonce = WsspPrototypeV2.aesGcmNonce(keys.serverWriteIv(), header.epoch, header.seq),
        aad = aad,
        ciphertext = envelope.ciphertext,
        tag = envelope.tag,
    )
}

private fun ByteArray.toHex(): String =
    joinToString(separator = "") { byte -> "%02x".format(byte) }

private fun UUID.toByteArray16(): ByteArray =
    ByteBuffer.allocate(16)
        .order(ByteOrder.BIG_ENDIAN)
        .putLong(mostSignificantBits)
        .putLong(leastSignificantBits)
        .array()
