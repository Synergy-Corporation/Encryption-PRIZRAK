package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.security.Provider
import java.security.SecureRandom

/** Per-run synthetic credentials. Never received from the server's HTTP connection. */
@WsspPrototypeV2Only
class ReviewIdentity(bytes: ByteArray, val edProvider: Provider? = null) : AutoCloseable {
    init { require(bytes.size == 144) }
    val pin = bytes.copyOfRange(0, 32)
    val deviceId = bytes.copyOfRange(32, 48)
    val devicePublic = bytes.copyOfRange(48, 80)
    private val seed = bytes.copyOfRange(80, 112)
    private val proofKey = bytes.copyOfRange(112, 144)
    private var closed = false

    internal fun authenticatedHello(hello: ByteArray): ByteArray {
        check(!closed && hello.size == 94)
        return hello + WsspPrototypeV2.hmac(proofKey, "WIREPOST-ADMISSION-v1".toByteArray() + hello)
    }

    fun clientFinish(hash: ByteArray, scopes: Int = WsspPrototypeV2.CLIENT_FINISH_SCOPE_SYNC): ByteArray {
        check(!closed)
        val proof = WsspReviewHandshake.accountProof(proofKey, hash, deviceId, devicePublic, scopes)
        val fields = WsspClientFinishV2(
            WsspAccountProofTypeV2.TestProof, proof, deviceId, WsspDeviceKeyAlgorithmV2.Ed25519,
            devicePublic, ByteArray(64), scopes, WsspPrototypeV2.CLIENT_FINISH_CAP_NATIVE_ANDROID, 1,
        )
        val signature = WsspPrototypeV2.signTestProof(seed, WsspReviewHandshake.deviceInput(hash, fields), edProvider)
        return WsspClientFinishV2(
            fields.accountProofType, proof, deviceId, fields.deviceKeyAlgorithm,
            devicePublic, signature, scopes, fields.capabilities, fields.localDbKeyVersion,
        ).encode()
    }

    override fun close() {
        closed = true
        seed.fill(0)
        proofKey.fill(0)
    }
}

@WsspPrototypeV2Only
object WsspReviewHandshake {
    const val HELLO = "/v1/wssp/handshake/client-hello"
    const val FINISH = "/v1/wssp/handshake/client-finish"
    const val RPC = "/v1/wssp/secure-rpc-test"
    const val UPDATE = "/v1/wssp/key-update-test"
    const val HELLO_TTL = 120_000L
    const val SESSION_TTL = 86_400_000L
    private val secureRandom = SecureRandom()
    private val suite = byteArrayOf(WsspPrototypeV2.VERSION.toByte(), WsspPrototypeV2.CIPHER_SUITE_AES_256_GCM.toByte())
    private val chlo = "CHLO".toByteArray() + suite
    private val shlo = "SHLO".toByteArray() + suite
    private val kupd = "KUPD".toByteArray()

    fun random(length: Int) = ByteArray(length).also(secureRandom::nextBytes)
    private fun int(n: Int) = ByteBuffer.allocate(4).putInt(n).array()
    private fun long(n: Long) = ByteBuffer.allocate(8).putLong(n).array()
    fun timely(time: Long, now: Long, skew: Long = 300_000L): Boolean =
        time >= 0 && now >= 0 && time - now in -skew..skew

    class Hello(
        val sessionId: ByteArray, val publicKey: ByteArray, val nonce: ByteArray,
        val hash: ByteArray, val expiry: Long,
    )

    fun clientHello(publicKey: ByteArray, nonce: ByteArray, time: Long, deviceId: ByteArray): ByteArray {
        require(publicKey.size == 32 && nonce.size == 32 && deviceId.size == 16)
        return chlo + publicKey + nonce + long(time) + deviceId
    }

    fun validateClientHello(bytes: ByteArray, now: Long) {
        require(bytes.size == 94 && bytes.copyOf(6).contentEquals(chlo))
        require(timely(ByteBuffer.wrap(bytes).getLong(70), now, HELLO_TTL))
        require(bytes.copyOfRange(6, 38).any { it != 0.toByte() })
        require(bytes.copyOfRange(38, 70).any { it != 0.toByte() })
    }

    fun helloTranscript(client: ByteArray, server: ByteArray): ByteArray {
        require(client.size == 94 && server.size == 174)
        return "WIREPOST-SERVERHELLO-v1".toByteArray() + client + server.copyOf(110)
    }

    fun verifyServerHello(client: ByteArray, server: ByteArray, pin: ByteArray, now: Long, edProvider: Provider? = null): Hello {
        validateClientHello(client, now)
        require(server.size == 174 && server.copyOf(6).contentEquals(shlo))
        val data = ByteBuffer.wrap(server)
        val time = data.getLong(86)
        val expiry = data.getLong(102)
        require(data.getInt(94) == 4096 && data.getInt(98) == 1)
        require(timely(time, now, HELLO_TTL) && expiry == time + HELLO_TTL && now < expiry)
        val signed = helloTranscript(client, server)
        require(WsspPrototypeV2.verifyEd25519Signature(pin, signed, server.copyOfRange(110, 174), edProvider)) {
            "Invalid ServerHello signature"
        }
        val peer = server.copyOfRange(22, 54)
        val nonce = server.copyOfRange(54, 86)
        require(peer.any { it != 0.toByte() } && nonce.any { it != 0.toByte() })
        return Hello(server.copyOfRange(6, 22), peer, nonce, WsspPrototypeV2.sha256(signed), expiry)
    }

    fun accountProof(key: ByteArray, hash: ByteArray, device: ByteArray, publicKey: ByteArray, scopes: Int): ByteArray =
        WsspPrototypeV2.hmac(key, "WIREPOST-ACCOUNT-v1".toByteArray() + hash + device + publicKey + int(scopes))

    fun deviceInput(hash: ByteArray, fields: WsspClientFinishV2): ByteArray {
        val unsigned = WsspClientFinishV2(
            fields.accountProofType, fields.accountProof, fields.deviceId, fields.deviceKeyAlgorithm,
            fields.devicePublicKey, ByteArray(64), fields.requestedScopes, fields.capabilities, fields.localDbKeyVersion,
        )
        return "WIREPOST-DEVICE-v1".toByteArray() + hash + unsigned.encode()
    }

    fun verifyServerFinish(hello: Hello, clientFinish: ByteArray, reply: ByteArray, now: Long): Long {
        require(reply.size == 64)
        val expiry = ByteBuffer.wrap(reply).getLong(24)
        require(expiry > now && timely(expiry - SESSION_TTL, now))
        val expected = "SFIN".toByteArray() + hello.sessionId + int(WsspPrototypeV2.CLIENT_FINISH_SCOPE_SYNC) +
            long(expiry) + WsspPrototypeV2.sha256(hello.hash + clientFinish)
        require(reply.contentEquals(expected))
        return expiry
    }

    fun updateRequest(publicKey: ByteArray, nonce: ByteArray, epoch: Int): ByteArray {
        require(publicKey.size == 32 && nonce.size == 32 && epoch in 0 until Int.MAX_VALUE)
        return kupd + publicKey + nonce + int(epoch) + int(epoch + 1)
    }

    fun verifyUpdate(
        sessionId: ByteArray, msgId: ByteArray, request: ByteArray,
        reply: ByteArray, epoch: Int, now: Long, pin: ByteArray,
        edProvider: Provider? = null,
    ): ByteArray {
        require(sessionId.size == 16 && msgId.size == 16 && epoch in 0 until Int.MAX_VALUE)
        require(request.size == 76 && reply.size == 144 && reply.copyOf(4).contentEquals(kupd))
        val data = ByteBuffer.wrap(reply)
        require(data.getInt(68) == epoch + 1 && timely(data.getLong(72), now, HELLO_TTL))
        require(reply.copyOfRange(4, 36).any { it != 0.toByte() })
        require(reply.copyOfRange(36, 68).any { it != 0.toByte() })
        val signed = "WIREPOST-REKEY-v1".toByteArray() + sessionId + msgId + request + reply.copyOf(80)
        require(WsspPrototypeV2.verifyEd25519Signature(pin, signed, reply.copyOfRange(80, 144), edProvider))
        return signed
    }
}
