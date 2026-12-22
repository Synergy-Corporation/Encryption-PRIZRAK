package dev.wirepost.prizrak

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.nio.ByteBuffer
import java.security.Provider

/** A serial, memory-only client for the local test service. Never resumes an uncertain session. */
@WsspPrototypeV2Only
class WsspReviewClient private constructor(
    private val deviceId: ByteArray,
    private val pin: ByteArray,
    private val edProvider: Provider?,
    private val sessionId: ByteArray,
    private var keys: WsspSessionKeysV2,
    private var expiry: Long,
    private val post: (String, ByteArray) -> ByteArray,
) : AutoCloseable {
    var epoch = 0
        private set
    private var nextSend = 1L
    private var nextReceive = 1L
    private var closed = false

    internal fun route(): ByteArray = deviceId.copyOf()

    @Synchronized
    internal fun privateFrame(frame: ByteArray): ByteArray =
        exchange("/v1/wssp/private-sync", frame, WsspReviewHandshake.random(16)) { it }

    @Synchronized
    internal fun diagnosticEcho(data: ByteArray, msgId: ByteArray = WsspReviewHandshake.random(16)): ByteArray =
        exchange(WsspReviewHandshake.RPC, data, msgId) { reply ->
            require(reply.contentEquals("ECHO".toByteArray() + data))
            reply.copyOfRange(4, reply.size)
        }

    @Synchronized
    fun rotate() {
        val fresh = WsspPrototypeV2.freshX25519()
        val request = WsspReviewHandshake.updateRequest(
            WsspPrototypeV2.rawX25519(fresh), WsspReviewHandshake.random(32), epoch,
        )
        val id = WsspReviewHandshake.random(16)
        exchange(WsspReviewHandshake.UPDATE, request, id) { reply ->
            val signed = WsspReviewHandshake.verifyUpdate(
                sessionId, id, request, reply, epoch, System.currentTimeMillis(), pin, edProvider,
            )
            val shared = WsspPrototypeV2.x25519SharedSecret(fresh.private, reply.copyOfRange(4, 36))
            val previous = keys.rekeySecret()
            val next = try {
                WsspPrototypeV2.deriveUpdatedKeys(shared, previous, signed)
            } finally {
                previous.fill(0)
                shared.fill(0)
            }
            keys.close()
            keys = next
            epoch++
            nextSend = 1
            nextReceive = 1
        }
    }

    private fun <T> exchange(
        path: String,
        plaintext: ByteArray,
        msgId: ByteArray,
        validate: (ByteArray) -> T,
    ): T {
        check(!closed) { "Session closed, start a new handshake" }
        try {
            val now = System.currentTimeMillis()
            check(now < expiry && nextSend <= 100_000)
            val type = if (path == WsspReviewHandshake.UPDATE) WsspContentTypeV2.KeyUpdate else WsspContentTypeV2.Request
            val seq = nextSend++ // Reserve before encryption, including failed sends.
            val header = WsspHeaderV2(
                WsspDirectionV2.ClientToServer, type, sessionId, epoch, seq, now, msgId,
            ).encode()
            val binding = WsspPrototypeV2.canonicalTransportBindingHash("POST", path, "127.0.0.1")
            val sealed = WsspPrototypeV2.aesGcmEncrypt(
                keys.clientWriteKey(), WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch, seq),
                WsspPrototypeV2.buildAad(header, binding), plaintext,
            )
            val response = post(path, header + sealed.ciphertext + sealed.tag)
            require(response.size in 80..MAX_REPLY)
            val responseTime = ByteBuffer.wrap(response).getLong(40)
            val received = System.currentTimeMillis()
            require(received < expiry && WsspReviewHandshake.timely(responseTime, received))
            // Re-encoding the expected header checks every field including the request ID.
            val expected = WsspHeaderV2(
                WsspDirectionV2.ServerToClient, WsspContentTypeV2.Response, sessionId,
                epoch, nextReceive, responseTime, msgId,
            ).encode()
            require(response.copyOf(64).contentEquals(expected))
            val reply = WsspPrototypeV2.aesGcmDecrypt(
                keys.serverWriteKey(), WsspPrototypeV2.aesGcmNonce(keys.serverWriteIv(), epoch, nextReceive),
                WsspPrototypeV2.buildAad(expected, binding), response.copyOfRange(64, response.size - 16),
                response.copyOfRange(response.size - 16, response.size),
            )
            nextReceive++
            return validate(reply)
        } catch (failure: Exception) {
            close()
            throw failure
        }
    }

    @Synchronized
    override fun close() {
        closed = true
        keys.close()
    }

    companion object {
        private const val MAX_REPLY = 65_540

        fun connect(identity: ReviewIdentity, post: (String, ByteArray) -> ByteArray): WsspReviewClient {
            val pair = WsspPrototypeV2.freshX25519()
            val publicKey = WsspPrototypeV2.rawX25519(pair)
            val nonce = WsspReviewHandshake.random(32)
            val client = WsspReviewHandshake.clientHello(publicKey, nonce, System.currentTimeMillis(), identity.deviceId)
            val pin = identity.pin.copyOf()
            val response = post(WsspReviewHandshake.HELLO, identity.authenticatedHello(client))
            val server = WsspReviewHandshake.verifyServerHello(client, response, pin, System.currentTimeMillis(), identity.edProvider)
            val shared = WsspPrototypeV2.x25519SharedSecret(pair.private, server.publicKey)
            val keys = try {
                WsspPrototypeV2.deriveSessionKeys(shared, publicKey, server.publicKey, nonce, server.nonce, server.sessionId)
            } finally {
                shared.fill(0)
            }
            val session = WsspReviewClient(identity.deviceId.copyOf(), pin, identity.edProvider, server.sessionId, keys, server.expiry, post)
            try {
                val proof = identity.clientFinish(server.hash)
                session.exchange(WsspReviewHandshake.FINISH, proof, WsspReviewHandshake.random(16)) { reply ->
                    session.expiry = WsspReviewHandshake.verifyServerFinish(server, proof, reply, System.currentTimeMillis())
                }
                return session
            } catch (failure: Exception) {
                session.close()
                throw failure
            }
        }

        fun loopback(port: Int): (String, ByteArray) -> ByteArray {
            require(port in 1..65535)
            val host = "127.0.0.1"
            return { path, body ->
                require(body.size <= 65_536)
                val url = URL("http", host, port, path)
                val connection = url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
                try {
                    connection.requestMethod = "POST"
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 5_000
                    connection.readTimeout = 5_000
                    connection.doOutput = true
                    connection.setFixedLengthStreamingMode(body.size)
                    connection.setRequestProperty("Content-Type", "application/octet-stream")
                    connection.outputStream.use { it.write(body) }
                    check(connection.responseCode == 200) { "Test service rejected request (HTTP " + connection.responseCode + ")" }
                    check(connection.contentType == "application/octet-stream")
                    connection.inputStream.use { input ->
                        val result = ByteArrayOutputStream()
                        val chunk = ByteArray(4096)
                        while (true) {
                            val count = input.read(chunk)
                            if (count < 0) break
                            require(result.size() + count <= MAX_REPLY)
                            result.write(chunk, 0, count)
                        }
                        result.toByteArray()
                    }
                } finally {
                    connection.disconnect()
                }
            }
        }
    }
}
