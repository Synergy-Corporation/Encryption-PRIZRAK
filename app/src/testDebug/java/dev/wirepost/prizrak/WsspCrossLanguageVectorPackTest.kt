package dev.wirepost.prizrak

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspCrossLanguageVectorPackTest {
    @Test
    fun androidConsumesFormalVectorPackDirectly() {
        val vectors = loadVectorPack()
        assertEquals("WSSP-v1", vectors.stringAt("protocol"))
        assertEquals("WsspPrototypeV2", vectors.stringAt("prototype_revision"))

        val transport = vectors.objAt("transport_binding")
        assertEquals(
            transport.stringAt("bytes"),
            WsspPrototypeV2.canonicalTransportBindingBytes(
                httpMethod = transport.stringAt("method"),
                httpPath = transport.stringAt("path"),
                canonicalHost = transport.stringAt("host"),
            ).toHex(),
        )
        assertEquals(
            transport.stringAt("sha256"),
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = transport.stringAt("method"),
                httpPath = transport.stringAt("path"),
                canonicalHost = transport.stringAt("host"),
            ).toHex(),
        )

        val x25519 = vectors.objAt("x25519")
        val sharedSecret = WsspPrototypeV2.x25519SharedSecret(
            privateScalar = x25519.stringAt("client_private").hexToBytes(),
            peerPublicKey = x25519.stringAt("server_public").hexToBytes(),
        )
        assertEquals(x25519.stringAt("shared_secret"), sharedSecret.toHex())

        val hkdf = vectors.objAt("hkdf")
        val context = WsspPrototypeV2.buildHandshakeContext(
            clientEphemeralPublicKey = x25519.stringAt("client_public").hexToBytes(),
            serverEphemeralPublicKey = x25519.stringAt("server_public").hexToBytes(),
            clientNonce = hkdf.stringAt("client_nonce").hexToBytes(),
            serverNonce = hkdf.stringAt("server_nonce").hexToBytes(),
            sessionId = hkdf.stringAt("session_id").hexToBytes(),
        )
        assertEquals(hkdf.stringAt("handshake_context"), context.toHex())
        assertEquals(hkdf.stringAt("salt"), WsspPrototypeV2.sha256(context).toHex())
        val keys = WsspPrototypeV2.deriveSessionKeys(
            sharedSecret = sharedSecret,
            clientEphemeralPublicKey = x25519.stringAt("client_public").hexToBytes(),
            serverEphemeralPublicKey = x25519.stringAt("server_public").hexToBytes(),
            clientNonce = hkdf.stringAt("client_nonce").hexToBytes(),
            serverNonce = hkdf.stringAt("server_nonce").hexToBytes(),
            sessionId = hkdf.stringAt("session_id").hexToBytes(),
        )
        assertEquals(hkdf.stringAt("client_write_key"), keys.clientWriteKey().toHex())
        assertEquals(hkdf.stringAt("server_write_key"), keys.serverWriteKey().toHex())
        assertEquals(hkdf.stringAt("client_write_iv"), keys.clientWriteIv().toHex())
        assertEquals(hkdf.stringAt("server_write_iv"), keys.serverWriteIv().toHex())
        assertEquals(hkdf.stringAt("rekey_secret"), keys.rekeySecret().toHex())

        val clientFinish = vectors.objAt("client_finish")
        val encodedClientFinish = WsspClientFinishV2(
            accountProofType = when (clientFinish.intAt("account_proof_type")) {
                WsspAccountProofTypeV2.RefreshProof.wireValue -> WsspAccountProofTypeV2.RefreshProof
                WsspAccountProofTypeV2.TestProof.wireValue -> WsspAccountProofTypeV2.TestProof
                else -> error("unsupported vector proof type")
            },
            accountProof = clientFinish.stringAt("account_proof").hexToBytes(),
            deviceId = clientFinish.stringAt("device_id").hexToBytes(),
            deviceKeyAlgorithm = WsspDeviceKeyAlgorithmV2.Ed25519,
            devicePublicKey = clientFinish.stringAt("device_public_key").hexToBytes(),
            deviceSignature = clientFinish.stringAt("device_signature").hexToBytes(),
            requestedScopes = clientFinish.intAt("requested_scopes"),
            capabilities = clientFinish.intAt("capabilities"),
            localDbKeyVersion = clientFinish.intAt("local_db_key_version"),
        ).encode()
        assertEquals(clientFinish.stringAt("encoded"), encodedClientFinish.toHex())
        assertEquals(clientFinish.intAt("local_db_key_version"), WsspClientFinishV2.parse(clientFinish.stringAt("encoded").hexToBytes()).localDbKeyVersion)

        val request = vectors.objAt("client_request")
        val header = WsspHeaderV2(
            direction = WsspDirectionV2.ClientToServer,
            contentType = WsspContentTypeV2.Request,
            sessionId = hkdf.stringAt("session_id").hexToBytes(),
            epoch = 0,
            seq = 1,
            timestampMs = 1_700_000_000_123,
            msgId = "00112233445566778899aabbccddeeff".hexToBytes(),
        ).encode()
        assertEquals(request.stringAt("header"), header.toHex())
        val requestAad = WsspPrototypeV2.buildAad(header, transport.stringAt("sha256").hexToBytes())
        assertEquals(request.stringAt("aad"), requestAad.toHex())
        val requestNonce = WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch = 0, seq = 1)
        assertEquals(request.stringAt("nonce"), requestNonce.toHex())
        val requestSealed = WsspPrototypeV2.aesGcmEncrypt(
            key = keys.clientWriteKey(),
            nonce = requestNonce,
            aad = requestAad,
            plaintext = request.stringAt("plaintext_utf8").toByteArray(StandardCharsets.UTF_8),
        )
        assertEquals(request.stringAt("ciphertext"), requestSealed.ciphertext.toHex())
        assertEquals(request.stringAt("tag"), requestSealed.tag.toHex())
    }

    @Test
    fun authenticatedTranscriptAccountProofAndRotationMatchNode() {
        val vectors = loadVectorPack()
        val ed = vectors.objAt("ed25519_server_hello")
        val ch = ed.bytes("client_hello")
        val sh = ed.bytes("server_hello")
        val trusted = ed.bytes("server_signing_public_key")
        val now = ed.stringAt("time_ms").toLong()
        val hello = WsspReviewHandshake.verifyServerHello(ch, sh, trusted, now)
        assertEquals(ed.stringAt("signed_bytes"), WsspReviewHandshake.helloTranscript(ch, sh).toHex())
        assertEquals(ed.stringAt("transcript_hash"), hello.hash.toHex())
        assertEquals(vectors.objAt("hkdf").stringAt("session_id"), hello.sessionId.toHex())
        assertThrows(IllegalArgumentException::class.java) {
            WsspReviewHandshake.verifyServerHello(ch, sh, trusted, now + 120_000)
        }
        val f = vectors.objAt("client_finish")
        val bytes = f.bytes("encoded")
        val fields = WsspClientFinishV2.parse(bytes)
        assertEquals(f.stringAt("account_proof"), WsspReviewHandshake.accountProof(
            f.bytes("public_test_proof_key"), hello.hash, fields.deviceId, fields.devicePublicKey, fields.requestedScopes,
        ).toHex())
        assertTrue(WsspPrototypeV2.verifyEd25519Signature(
            fields.devicePublicKey, WsspReviewHandshake.deviceInput(hello.hash, fields), fields.deviceSignature,
        ))
        val reply = f.bytes("server_finish")
        assertEquals(now + WsspReviewHandshake.SESSION_TTL, WsspReviewHandshake.verifyServerFinish(hello, bytes, reply, now))
        assertThrows(IllegalArgumentException::class.java) {
            WsspReviewHandshake.verifyServerFinish(hello, bytes, reply.copyOf().also { it[4] = 0 }, now)
        }
        val u = vectors.objAt("key_update")
        val response = u.bytes("reply")
        val signed = WsspReviewHandshake.verifyUpdate(
            hello.sessionId, u.bytes("msg_id"), u.bytes("request"), response, 0, now, trusted,
        )
        assertEquals(u.stringAt("signed_bytes"), signed.toHex())
        val keys = WsspPrototypeV2.deriveUpdatedKeys(u.bytes("shared_secret"), vectors.objAt("hkdf").bytes("rekey_secret"), signed)
        keys.use {
            val material = it.clientWriteKey() + it.serverWriteKey() + it.clientWriteIv() + it.serverWriteIv() + it.rekeySecret()
            assertEquals(u.stringAt("okm"), material.toHex())
        }
        response[12] = (response[12].toInt() xor 1).toByte()
        assertThrows(IllegalArgumentException::class.java) {
            WsspReviewHandshake.verifyUpdate(hello.sessionId, u.bytes("msg_id"), u.bytes("request"), response, 0, now, trusted)
        }
    }

    @Test
    fun responseKeyAndTagMatchSharedPack() {
        val v = loadVectorPack()
        val response = v.objAt("server_response")
        val keys = v.objAt("hkdf")
        val header = response.bytes("header")
        val aad = WsspPrototypeV2.buildAad(header, v.objAt("transport_binding").bytes("sha256"))
        val nonce = WsspPrototypeV2.aesGcmNonce(keys.bytes("server_write_iv"), 0, 1)
        assertEquals(response.stringAt("nonce"), nonce.toHex())
        assertEquals(response.stringAt("aad"), aad.toHex())
        val plaintext = WsspPrototypeV2.aesGcmDecrypt(
            keys.bytes("server_write_key"), nonce, aad, response.bytes("ciphertext"), response.bytes("tag"),
        )
        assertEquals(response.stringAt("plaintext_utf8"), String(plaintext, StandardCharsets.UTF_8))
    }

    private fun JsonObject.bytes(name: String) = stringAt(name).hexToBytes()

    private fun JsonObject.objAt(name: String): JsonObject =
        getValue(name).jsonObject

    private fun JsonObject.stringAt(name: String): String =
        getValue(name).jsonPrimitive.contentOrNull ?: error("missing string vector $name")

    private fun JsonObject.intAt(name: String): Int =
        getValue(name).jsonPrimitive.int

    private fun ByteArray.toHex(): String =
        joinToString(separator = "") { byte -> "%02x".format(byte) }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0) { "hex string must have even length" }
        return ByteArray(length / 2) { index ->
            substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}

internal fun loadVectorPack(): JsonObject {
    val candidates = listOf(
        Path.of(System.getProperty("user.dir"), "docs", "security", "wssp-cross-language-vectors-v2.json"),
        Path.of(System.getProperty("user.dir"), "..", "docs", "security", "wssp-cross-language-vectors-v2.json"),
    )
    val path = candidates.firstOrNull(Files::exists)
        ?: error("cannot find docs/security/wssp-cross-language-vectors-v2.json from ${System.getProperty("user.dir")}")
    return Json.parseToJsonElement(String(Files.readAllBytes(path), StandardCharsets.UTF_8)).jsonObject
}
