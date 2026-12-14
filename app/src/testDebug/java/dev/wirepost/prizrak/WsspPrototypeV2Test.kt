package dev.wirepost.prizrak

import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private fun assertHexEquals(expectedHex: String, actual: ByteArray) {
    assertEquals(expectedHex.cleanHex(), actual.toHex())
}

private fun ByteArray.toHex(): String =
    joinToString(separator = "") { byte -> "%02x".format(byte) }

private fun String.hexToBytes(): ByteArray {
    val clean = cleanHex()
    require(clean.length % 2 == 0) { "hex string must have an even length" }
    return ByteArray(clean.length / 2) { index ->
        clean.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}

private fun String.cleanHex(): String =
    replace(Regex("\\s"), "").lowercase()

@OptIn(WsspPrototypeV2Only::class)
class WsspPrototypeV2Test {
    @Test
    fun runtimeSupportReportsRequiredJbrAlgorithms() {
        val support = WsspPrototypeV2.runtimeSupport()

        assertTrue("JVM conformance runtime must support draft WSSP primitives", support.isFullySupported)
    }

    @Test
    fun x25519SharedSecretMatchesSpecVector() {
        val sharedSecret = WsspPrototypeV2.x25519SharedSecret(
            privateScalar = Vectors.clientX25519Private,
            peerPublicKey = Vectors.serverX25519Public,
        )

        assertHexEquals(Vectors.sharedSecretHex, sharedSecret)
    }

    @Test
    fun serverHelloEd25519SignatureMatchesSpecVector() {
        assertTrue(
            WsspPrototypeV2.verifyEd25519Signature(
                publicKey = Vectors.serverSigningPublicKey,
                message = Vectors.serverHelloSignedBytes,
                signature = Vectors.serverHelloSignature,
            ),
        )

        val tamperedMessage = Vectors.serverHelloSignedBytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        assertFalse(
            WsspPrototypeV2.verifyEd25519Signature(
                publicKey = Vectors.serverSigningPublicKey,
                message = tamperedMessage,
                signature = Vectors.serverHelloSignature,
            ),
        )
    }

    @Test
    fun serverHelloSignatureRejectsEachSignedFieldMutation() {
        for (offset in Vectors.serverHelloSignedBytes.indices) {
            val tampered = Vectors.serverHelloSignedBytes.copyOf()
            tampered[offset] = (tampered[offset].toInt() xor 0x01).toByte()

            assertFalse(
                "ServerHello signature accepted tampered byte $offset",
                WsspPrototypeV2.verifyEd25519Signature(
                    publicKey = Vectors.serverSigningPublicKey,
                    message = tampered,
                    signature = Vectors.serverHelloSignature,
                ),
            )
        }
    }

    @Test
    fun hkdfDerivesSessionKeyVector() {
        val context = WsspPrototypeV2.buildHandshakeContext(
            clientEphemeralPublicKey = Vectors.clientX25519Public,
            serverEphemeralPublicKey = Vectors.serverX25519Public,
            clientNonce = Vectors.clientNonce,
            serverNonce = Vectors.serverNonce,
            sessionId = Vectors.sessionId,
        )
        val salt = WsspPrototypeV2.sha256(context)
        val okm = WsspPrototypeV2.hkdfSha256(
            ikm = Vectors.sharedSecret,
            salt = salt,
            info = "WIREPOST session keys v1".toByteArray(StandardCharsets.UTF_8),
            length = 120,
        )
        val keys = WsspPrototypeV2.deriveSessionKeys(
            sharedSecret = Vectors.sharedSecret,
            clientEphemeralPublicKey = Vectors.clientX25519Public,
            serverEphemeralPublicKey = Vectors.serverX25519Public,
            clientNonce = Vectors.clientNonce,
            serverNonce = Vectors.serverNonce,
            sessionId = Vectors.sessionId,
        )

        assertHexEquals(Vectors.handshakeContextHex, context)
        assertHexEquals(Vectors.saltHex, salt)
        assertHexEquals(Vectors.okmHex, okm)
        assertHexEquals(Vectors.clientWriteKeyHex, keys.clientWriteKey())
        assertHexEquals(Vectors.serverWriteKeyHex, keys.serverWriteKey())
        assertHexEquals(Vectors.clientWriteIvHex, keys.clientWriteIv())
        assertHexEquals(Vectors.serverWriteIvHex, keys.serverWriteIv())
        assertHexEquals(Vectors.rekeySecretHex, keys.rekeySecret())
    }

    @Test
    fun hkdfOutputChangesWhenAnyTranscriptInputChanges() {
        val baseline = Vectors.sessionKeys().materialFingerprint()
        val cases = mapOf<String, MutatedHandshakeInput>(
            "shared secret" to MutatedHandshakeInput(sharedSecret = Vectors.sharedSecret.flipFirstBit()),
            "client ephemeral public key" to MutatedHandshakeInput(clientPublic = Vectors.clientX25519Public.flipFirstBit()),
            "server ephemeral public key" to MutatedHandshakeInput(serverPublic = Vectors.serverX25519Public.flipFirstBit()),
            "client nonce" to MutatedHandshakeInput(clientNonce = Vectors.clientNonce.flipFirstBit()),
            "server nonce" to MutatedHandshakeInput(serverNonce = Vectors.serverNonce.flipFirstBit()),
            "session id" to MutatedHandshakeInput(sessionId = Vectors.sessionId.flipFirstBit()),
        )

        cases.forEach { (field, mutation) ->
            val keys = WsspPrototypeV2.deriveSessionKeys(
                sharedSecret = mutation.sharedSecret,
                clientEphemeralPublicKey = mutation.clientPublic,
                serverEphemeralPublicKey = mutation.serverPublic,
                clientNonce = mutation.clientNonce,
                serverNonce = mutation.serverNonce,
                sessionId = mutation.sessionId,
            )

            assertNotEquals("HKDF output did not change after mutating $field", baseline, keys.materialFingerprint())
        }
    }

    @Test
    fun derivedDirectionalKeyMaterialDoesNotOverlap() {
        val keys = Vectors.sessionKeys()
        val materials = listOf(
            keys.clientWriteKey().toHex(),
            keys.serverWriteKey().toHex(),
            keys.clientWriteIv().toHex(),
            keys.serverWriteIv().toHex(),
            keys.rekeySecret().toHex(),
        )

        assertEquals("derived key/IV/rekey components must be distinct", materials.size, materials.toSet().size)
    }

    @Test
    fun clientRequestEncryptionMatchesSpecVector() {
        val keys = Vectors.sessionKeys()
        val header = WsspHeaderV2(
            direction = WsspDirectionV2.ClientToServer,
            contentType = WsspContentTypeV2.Request,
            sessionId = Vectors.sessionId,
            epoch = 0,
            seq = 1,
            timestampMs = 1_700_000_000_123,
            msgId = Vectors.clientMessageId,
        ).encode()
        val aad = WsspPrototypeV2.buildAad(header, Vectors.transportBindingHash)
        val nonce = WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch = 0, seq = 1)
        val sealed = WsspPrototypeV2.aesGcmEncrypt(
            key = keys.clientWriteKey(),
            nonce = nonce,
            aad = aad,
            plaintext = Vectors.clientPlaintext,
        )
        val decrypted = WsspPrototypeV2.aesGcmDecrypt(
            key = keys.clientWriteKey(),
            nonce = nonce,
            aad = aad,
            ciphertext = sealed.ciphertext,
            tag = sealed.tag,
        )

        assertHexEquals(Vectors.clientHeaderHex, header)
        assertHexEquals(Vectors.transportBindingHashHex, Vectors.transportBindingHash)
        assertHexEquals(Vectors.clientAadHex, aad)
        assertHexEquals(Vectors.clientNonceHex, nonce)
        assertHexEquals(Vectors.clientCiphertextHex, sealed.ciphertext)
        assertHexEquals(Vectors.clientTagHex, sealed.tag)
        assertArrayEquals(Vectors.clientPlaintext, decrypted)
    }

    @Test
    fun serverResponseEncryptionMatchesSpecVector() {
        val keys = Vectors.sessionKeys()
        val header = WsspHeaderV2(
            direction = WsspDirectionV2.ServerToClient,
            contentType = WsspContentTypeV2.Response,
            sessionId = Vectors.sessionId,
            epoch = 0,
            seq = 1,
            timestampMs = 1_700_000_000_223,
            msgId = Vectors.serverMessageId,
        ).encode()
        val aad = WsspPrototypeV2.buildAad(header, Vectors.transportBindingHash)
        val nonce = WsspPrototypeV2.aesGcmNonce(keys.serverWriteIv(), epoch = 0, seq = 1)
        val sealed = WsspPrototypeV2.aesGcmEncrypt(
            key = keys.serverWriteKey(),
            nonce = nonce,
            aad = aad,
            plaintext = Vectors.serverPlaintext,
        )
        val decrypted = WsspPrototypeV2.aesGcmDecrypt(
            key = keys.serverWriteKey(),
            nonce = nonce,
            aad = aad,
            ciphertext = sealed.ciphertext,
            tag = sealed.tag,
        )

        assertHexEquals(Vectors.serverHeaderHex, header)
        assertHexEquals(Vectors.serverAadHex, aad)
        assertHexEquals(Vectors.serverNonceHex, nonce)
        assertHexEquals(Vectors.serverCiphertextHex, sealed.ciphertext)
        assertHexEquals(Vectors.serverTagHex, sealed.tag)
        assertArrayEquals(Vectors.serverPlaintext, decrypted)
    }

    @Test
    fun transportBindingRejectsAmbiguousControlCharacters() {
        assertArrayEquals(
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example",
            ),
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "post",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "API.WIREPOST.EXAMPLE",
            ),
        )
        assertHexEquals(
            "57495245504f53542d54422d76312d4c5000000004504f53540000000e2f76312f7365637572652d727063000000146170692e77697265706f73742e6578616d706c65",
            WsspPrototypeV2.canonicalTransportBindingBytes(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example",
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST\nGET",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc\napi.wirepost.example",
                canonicalHost = "api.wirepost.example",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example\rattacker.example",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST /v1/secure-rpc",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "v1/secure-rpc",
                canonicalHost = "api.wirepost.example",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example/evil",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example evil",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/secure-rpc",
                canonicalHost = "api.wirepost.example:443",
            )
        }
    }

    @Test
    fun aesGcmRejectsTamperedCiphertextAndRouteBinding() {
        val keys = Vectors.sessionKeys()
        val header = Vectors.clientHeaderHex.hexToBytes()
        val aad = WsspPrototypeV2.buildAad(header, Vectors.transportBindingHash)
        val nonce = Vectors.clientNonceHex.hexToBytes()

        val tamperedCiphertext = Vectors.clientCiphertextHex.hexToBytes()
            .also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey(),
                nonce = nonce,
                aad = aad,
                ciphertext = tamperedCiphertext,
                tag = Vectors.clientTagHex.hexToBytes(),
            )
        }

        val wrongRouteAad = WsspPrototypeV2.buildAad(
            header,
            WsspPrototypeV2.canonicalTransportBindingHash(
                httpMethod = "POST",
                httpPath = "/v1/wrong-route",
                canonicalHost = "api.wirepost.example",
            ),
        )
        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey(),
                nonce = nonce,
                aad = wrongRouteAad,
                ciphertext = Vectors.clientCiphertextHex.hexToBytes(),
                tag = Vectors.clientTagHex.hexToBytes(),
            )
        }
    }

    @Test
    fun aesGcmRejectsWrongKeyNonceTagAndHeaderAad() {
        val keys = Vectors.sessionKeys()
        val header = Vectors.clientHeaderHex.hexToBytes()
        val aad = WsspPrototypeV2.buildAad(header, Vectors.transportBindingHash)
        val nonce = Vectors.clientNonceHex.hexToBytes()

        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey().flipFirstBit(),
                nonce = nonce,
                aad = aad,
                ciphertext = Vectors.clientCiphertextHex.hexToBytes(),
                tag = Vectors.clientTagHex.hexToBytes(),
            )
        }
        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey(),
                nonce = nonce.flipFirstBit(),
                aad = aad,
                ciphertext = Vectors.clientCiphertextHex.hexToBytes(),
                tag = Vectors.clientTagHex.hexToBytes(),
            )
        }
        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey(),
                nonce = nonce,
                aad = aad,
                ciphertext = Vectors.clientCiphertextHex.hexToBytes(),
                tag = Vectors.clientTagHex.hexToBytes().flipFirstBit(),
            )
        }
        assertThrows(AEADBadTagException::class.java) {
            WsspPrototypeV2.aesGcmDecrypt(
                key = keys.clientWriteKey(),
                nonce = nonce,
                aad = aad.flipFirstBit(),
                ciphertext = Vectors.clientCiphertextHex.hexToBytes(),
                tag = Vectors.clientTagHex.hexToBytes(),
            )
        }
    }

    @Test
    fun x25519RejectsAllZeroSharedSecret() {
        assertThrows(Exception::class.java) {
            WsspPrototypeV2.x25519SharedSecret(
                privateScalar = Vectors.clientX25519Private,
                peerPublicKey = ByteArray(WsspPrototypeV2.X25519_KEY_SIZE_BYTES),
            )
        }
    }

    @Test
    fun replayWindowRejectsDuplicateOldAndFarAheadSequences() {
        val replayWindow = WsspReplayWindowV2(windowSize = 4, maxForwardGap = 4)

        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(1))
        assertEquals(WsspReplayDecisionV2.Replay, replayWindow.recordValidated(1))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(2))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(3))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(4))
        assertEquals(WsspReplayDecisionV2.Accepted, replayWindow.recordValidated(5))
        assertEquals(WsspReplayDecisionV2.TooOld, replayWindow.recordValidated(1))
        assertEquals(WsspReplayDecisionV2.TooFarAhead, replayWindow.recordValidated(10))
    }

    @Test
    fun sessionKeysReturnDefensiveCopiesAndDestroyOnClose() {
        val keys = Vectors.sessionKeys()
        val firstCopy = keys.clientWriteKey()
        firstCopy.fill(0)

        assertHexEquals(Vectors.clientWriteKeyHex, keys.clientWriteKey())

        keys.close()
        assertThrows(IllegalStateException::class.java) {
            keys.clientWriteKey()
        }
    }

    private object Vectors {
        const val sharedSecretHex =
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        const val handshakeContextHex =
            "57495245504f53542d48532d76318520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6ade9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3ff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        const val saltHex =
            "307055385f05cb3671e5aec2e15f1b1966d996f55c63b548e1d05ecfdba3733c"
        const val okmHex =
            "4a4765167c518527042327a07a806af7191f395f4f84e1d141830ffaf0e121a1960030c7aa5f6fc07c76df7120ffe65e291f691bb264a91966ffbb301a93f4d8b2d9b53a1633520309446fac37932f0e6a38358443c042c4722e8ded7e6379afe941019a30afc28fa7a631564f7b0cc4f7c01b0ac5ede10f"
        const val clientWriteKeyHex =
            "4a4765167c518527042327a07a806af7191f395f4f84e1d141830ffaf0e121a1"
        const val serverWriteKeyHex =
            "960030c7aa5f6fc07c76df7120ffe65e291f691bb264a91966ffbb301a93f4d8"
        const val clientWriteIvHex = "b2d9b53a1633520309446fac"
        const val serverWriteIvHex = "37932f0e6a38358443c042c4"
        const val rekeySecretHex =
            "722e8ded7e6379afe941019a30afc28fa7a631564f7b0cc4f7c01b0ac5ede10f"

        const val transportBindingHashHex =
            "aeb44542239713ddedbdad5ee1b5206c067ce50db840d8db692f25067096b270"
        const val clientHeaderHex =
            "575054310101000100000000f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0000000000000000000000010000018bcfe5687b00112233445566778899aabbccddeeff"
        const val clientAadHex =
            "575054310101000100000000f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0000000000000000000000010000018bcfe5687b00112233445566778899aabbccddeeffaeb44542239713ddedbdad5ee1b5206c067ce50db840d8db692f25067096b270"
        const val clientNonceHex = "b2d9b53a1633520309446fad"
        const val clientCiphertextHex =
            "150ed459f2e02d5dec5fc40b08f45564e641b44027aca91fa77a7eaf63113ff5708381e26e4f733c895846a48ba60ea984e6b432299beb41204792e67cead828f75f0e1ef6b060a7aed7476197c3de5d29a3c1d85dc7eb2f1507c6d1f6d6a4059eefde7c4eb0eca4eb035821bf81254967a44a2f9f496a967fb92754a7e8a1cef695da3fd0af"
        const val clientTagHex = "0657f63bd9c84e6d7e9712aa7f5538b9"

        const val serverHeaderHex =
            "575054310101010200000000f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0000000000000000000000010000018bcfe568dfffeeddccbbaa99887766554433221100"
        const val serverAadHex =
            "575054310101010200000000f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0000000000000000000000010000018bcfe568dfffeeddccbbaa99887766554433221100aeb44542239713ddedbdad5ee1b5206c067ce50db840d8db692f25067096b270"
        const val serverNonceHex = "37932f0e6a38358443c042c5"
        const val serverCiphertextHex =
            "57f28be1d8129680233a7eb52ea28fccfee8f3d0fd17178b81292cffcb807fdc5d10e35f666a95450e5ba43d771218d61cedd356bcba5309529373c088803573ba4ec12f74f2bfafcd252269d03c2a42f60921fdf8cdb27119d250577c22c4"
        const val serverTagHex = "573eaa063c7ea48fea689227bf350b5a"

        val clientX25519Private =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes()
        val clientX25519Public =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".hexToBytes()
        val serverX25519Public =
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexToBytes()
        val sharedSecret = sharedSecretHex.hexToBytes()
        private val hello = loadVectorPack().getValue("ed25519_server_hello").jsonObject
        val serverSigningPublicKey = hello.getValue("server_signing_public_key").jsonPrimitive.content.hexToBytes()
        val serverHelloSignedBytes = hello.getValue("signed_bytes").jsonPrimitive.content.hexToBytes()
        val serverHelloSignature = hello.getValue("signature").jsonPrimitive.content.hexToBytes()
        val sessionId = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff".hexToBytes()
        val clientNonce =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToBytes()
        val serverNonce =
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f".hexToBytes()
        val transportBindingHash = WsspPrototypeV2.canonicalTransportBindingHash(
            httpMethod = "POST",
            httpPath = "/v1/secure-rpc",
            canonicalHost = "api.wirepost.example",
        )
        val clientMessageId = "00112233445566778899aabbccddeeff".hexToBytes()
        val serverMessageId = "ffeeddccbbaa99887766554433221100".hexToBytes()
        val clientPlaintext =
            """{"body":{"chat_id":"example-chat","text":"hello Wirepost"},"client_msg_id":"00112233445566778899aabbccddeeff","op":"sync.sendMessage"}"""
                .toByteArray(StandardCharsets.UTF_8)
        val serverPlaintext =
            """{"ok":true,"server_msg_id":"ffeeddccbbaa99887766554433221100","sync_cursor":"0000000000000001"}"""
                .toByteArray(StandardCharsets.UTF_8)

        fun sessionKeys(): WsspSessionKeysV2 =
            WsspSessionKeysV2(
                clientWriteKey = clientWriteKeyHex.hexToBytes(),
                serverWriteKey = serverWriteKeyHex.hexToBytes(),
                clientWriteIv = clientWriteIvHex.hexToBytes(),
                serverWriteIv = serverWriteIvHex.hexToBytes(),
                rekeySecret = rekeySecretHex.hexToBytes(),
            )
    }

    private class MutatedHandshakeInput(
        val sharedSecret: ByteArray = Vectors.sharedSecret,
        val clientPublic: ByteArray = Vectors.clientX25519Public,
        val serverPublic: ByteArray = Vectors.serverX25519Public,
        val clientNonce: ByteArray = Vectors.clientNonce,
        val serverNonce: ByteArray = Vectors.serverNonce,
        val sessionId: ByteArray = Vectors.sessionId,
    )

    private fun WsspSessionKeysV2.materialFingerprint(): String =
        listOf(
            clientWriteKey(),
            serverWriteKey(),
            clientWriteIv(),
            serverWriteIv(),
            rekeySecret(),
        ).joinToString(separator = ":") { it.toHex() }

    private fun ByteArray.flipFirstBit(): ByteArray =
        copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
}
