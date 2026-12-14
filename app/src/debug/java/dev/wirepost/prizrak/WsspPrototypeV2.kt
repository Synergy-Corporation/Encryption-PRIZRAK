package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.Provider
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Marks WSSP helpers as prototype-only. This v2 prototype is intentionally in
 * the debug source set so release builds cannot import it by accident.
 *
 * TODO(security-review): do not move this into main sources until the protocol,
 * Android provider strategy, storage model, replay semantics, and failure modes
 * have had independent cryptography/security review.
 */
@RequiresOptIn(
    level = RequiresOptIn.Level.ERROR,
    message = "WSSP prototype v2 is debug-only and requires security review before production use.",
)
@Retention(AnnotationRetention.BINARY)
annotation class WsspPrototypeV2Only

@WsspPrototypeV2Only
enum class WsspDirectionV2(val wireValue: Int) {
    ClientToServer(0),
    ServerToClient(1),
}

@WsspPrototypeV2Only
enum class WsspContentTypeV2(val wireValue: Int) {
    Request(1),
    Response(2),
    SyncDelta(3),
    KeyUpdate(4),
}

@WsspPrototypeV2Only
enum class WsspAccountProofTypeV2(val wireValue: Int) {
    RefreshProof(1),
    TestProof(255),
}

@WsspPrototypeV2Only
enum class WsspDeviceKeyAlgorithmV2(val wireValue: Int) {
    Ed25519(1),
}

@WsspPrototypeV2Only
class WsspClientFinishV2(
    val accountProofType: WsspAccountProofTypeV2,
    accountProof: ByteArray,
    deviceId: ByteArray,
    val deviceKeyAlgorithm: WsspDeviceKeyAlgorithmV2,
    devicePublicKey: ByteArray,
    deviceSignature: ByteArray,
    val requestedScopes: Int,
    val capabilities: Int,
    val localDbKeyVersion: Int,
) {
    private val accountProofBytes = accountProof.copyOf()
    private val deviceIdBytes = deviceId.copyOf()
    private val devicePublicKeyBytes = devicePublicKey.copyOf()
    private val deviceSignatureBytes = deviceSignature.copyOf()

    val accountProof: ByteArray
        get() = accountProofBytes.copyOf()

    val deviceId: ByteArray
        get() = deviceIdBytes.copyOf()

    val devicePublicKey: ByteArray
        get() = devicePublicKeyBytes.copyOf()

    val deviceSignature: ByteArray
        get() = deviceSignatureBytes.copyOf()

    fun encode(): ByteArray {
        require(accountProofBytes.size in 1..MAX_ACCOUNT_PROOF_BYTES) {
            "accountProof must be 1..$MAX_ACCOUNT_PROOF_BYTES bytes"
        }
        WsspPrototypeV2.requireSize(deviceIdBytes, WsspPrototypeV2.DEVICE_ID_SIZE_BYTES, "deviceId")
        WsspPrototypeV2.requireSize(devicePublicKeyBytes, WsspPrototypeV2.ED25519_PUBLIC_KEY_SIZE_BYTES, "devicePublicKey")
        WsspPrototypeV2.requireSize(deviceSignatureBytes, WsspPrototypeV2.ED25519_SIGNATURE_SIZE_BYTES, "deviceSignature")
        require(requestedScopes != 0) { "requestedScopes must not be empty" }
        require(requestedScopes and WsspPrototypeV2.CLIENT_FINISH_ALLOWED_SCOPE_MASK == requestedScopes) {
            "requestedScopes contains unsupported bits"
        }
        require(capabilities and WsspPrototypeV2.CLIENT_FINISH_ALLOWED_CAPABILITY_MASK == capabilities) {
            "capabilities contains unsupported bits"
        }
        require(localDbKeyVersion >= 0) { "localDbKeyVersion must be non-negative" }

        return ByteBuffer.allocate(
            CLIENT_FINISH_FIXED_BYTES +
                accountProofBytes.size +
                devicePublicKeyBytes.size +
                deviceSignatureBytes.size,
        )
            .order(ByteOrder.BIG_ENDIAN)
            .put(CLIENT_FINISH_MAGIC.copyOf())
            .put(WsspPrototypeV2.VERSION.toByte())
            .put(accountProofType.wireValue.toByte())
            .putShort(accountProofBytes.size.toShort())
            .put(accountProofBytes.copyOf())
            .put(deviceIdBytes.copyOf())
            .put(deviceKeyAlgorithm.wireValue.toByte())
            .putShort(devicePublicKeyBytes.size.toShort())
            .put(devicePublicKeyBytes.copyOf())
            .putShort(deviceSignatureBytes.size.toShort())
            .put(deviceSignatureBytes.copyOf())
            .putInt(requestedScopes)
            .putInt(capabilities)
            .putInt(localDbKeyVersion)
            .array()
    }

    companion object {
        val CLIENT_FINISH_MAGIC: ByteArray = "CFIN".toByteArray(StandardCharsets.UTF_8)
        const val MAX_ACCOUNT_PROOF_BYTES = 1024
        private const val CLIENT_FINISH_FIXED_BYTES = 4 + 1 + 1 + 2 + 16 + 1 + 2 + 2 + 4 + 4 + 4

        fun parse(bytes: ByteArray): WsspClientFinishV2 {
            require(bytes.size >= CLIENT_FINISH_FIXED_BYTES + 1 + 32 + 64) {
                "ClientFinish is too short"
            }

            val buffer = ByteBuffer.wrap(bytes.copyOf()).order(ByteOrder.BIG_ENDIAN)
            val magic = ByteArray(CLIENT_FINISH_MAGIC.size).also(buffer::get)
            require(magic.contentEquals(CLIENT_FINISH_MAGIC)) { "bad ClientFinish magic" }
            val version = buffer.get().toInt() and 0xff
            require(version == WsspPrototypeV2.VERSION) { "bad ClientFinish version" }
            val proofType = when (val raw = buffer.get().toInt() and 0xff) {
                WsspAccountProofTypeV2.RefreshProof.wireValue -> WsspAccountProofTypeV2.RefreshProof
                WsspAccountProofTypeV2.TestProof.wireValue -> WsspAccountProofTypeV2.TestProof
                else -> throw IllegalArgumentException("bad account proof type $raw")
            }
            val proofLength = buffer.short.toInt() and 0xffff
            require(proofLength in 1..MAX_ACCOUNT_PROOF_BYTES) { "bad account proof length" }
            require(buffer.remaining() >= proofLength + 16 + 1 + 2 + 32 + 2 + 64 + 12) {
                "ClientFinish truncated"
            }
            val accountProof = ByteArray(proofLength).also(buffer::get)
            val deviceId = ByteArray(WsspPrototypeV2.DEVICE_ID_SIZE_BYTES).also(buffer::get)
            val keyAlgorithm = when (val raw = buffer.get().toInt() and 0xff) {
                WsspDeviceKeyAlgorithmV2.Ed25519.wireValue -> WsspDeviceKeyAlgorithmV2.Ed25519
                else -> throw IllegalArgumentException("bad device key algorithm $raw")
            }
            val publicKeyLength = buffer.short.toInt() and 0xffff
            require(publicKeyLength == WsspPrototypeV2.ED25519_PUBLIC_KEY_SIZE_BYTES) {
                "bad device public key length"
            }
            val publicKey = ByteArray(publicKeyLength).also(buffer::get)
            val signatureLength = buffer.short.toInt() and 0xffff
            require(signatureLength == WsspPrototypeV2.ED25519_SIGNATURE_SIZE_BYTES) {
                "bad device signature length"
            }
            val signature = ByteArray(signatureLength).also(buffer::get)
            val requestedScopes = buffer.int
            val capabilities = buffer.int
            val localDbKeyVersion = buffer.int
            require(!buffer.hasRemaining()) { "ClientFinish has trailing bytes" }
            require(requestedScopes != 0) { "requestedScopes must not be empty" }
            require(requestedScopes and WsspPrototypeV2.CLIENT_FINISH_ALLOWED_SCOPE_MASK == requestedScopes) {
                "requestedScopes contains unsupported bits"
            }
            require(capabilities and WsspPrototypeV2.CLIENT_FINISH_ALLOWED_CAPABILITY_MASK == capabilities) {
                "capabilities contains unsupported bits"
            }
            require(localDbKeyVersion >= 0) { "localDbKeyVersion must be non-negative" }

            return WsspClientFinishV2(
                accountProofType = proofType,
                accountProof = accountProof,
                deviceId = deviceId,
                deviceKeyAlgorithm = keyAlgorithm,
                devicePublicKey = publicKey,
                deviceSignature = signature,
                requestedScopes = requestedScopes,
                capabilities = capabilities,
                localDbKeyVersion = localDbKeyVersion,
            )
        }
    }
}

@WsspPrototypeV2Only
class WsspHeaderV2(
    val direction: WsspDirectionV2,
    val contentType: WsspContentTypeV2,
    sessionId: ByteArray,
    val epoch: Int,
    val seq: Long,
    val timestampMs: Long,
    msgId: ByteArray,
    val version: Int = WsspPrototypeV2.VERSION,
    val cipherSuite: Int = WsspPrototypeV2.CIPHER_SUITE_AES_256_GCM,
    val flags: Int = 0,
) {
    private val sessionIdBytes = sessionId.copyOf()
    private val msgIdBytes = msgId.copyOf()

    /**
     * Encodes the authenticated, unencrypted WSSP header using deterministic
     * network byte order. The result is AEAD AAD, so every field is validated.
     */
    fun encode(): ByteArray {
        require(version in 0..U_BYTE_MAX) { "version must fit in uint8" }
        require(cipherSuite in 0..U_BYTE_MAX) { "cipherSuite must fit in uint8" }
        require(sessionIdBytes.size == WsspPrototypeV2.SESSION_ID_SIZE_BYTES) {
            "sessionId must be ${WsspPrototypeV2.SESSION_ID_SIZE_BYTES} bytes"
        }
        require(msgIdBytes.size == WsspPrototypeV2.MESSAGE_ID_SIZE_BYTES) {
            "msgId must be ${WsspPrototypeV2.MESSAGE_ID_SIZE_BYTES} bytes"
        }
        require(epoch >= 0) { "epoch must be non-negative" }
        require(seq > 0) { "seq must start at 1" }
        require(timestampMs >= 0) { "timestampMs must be non-negative" }

        return ByteBuffer.allocate(WsspPrototypeV2.HEADER_SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .put(WsspPrototypeV2.MAGIC.copyOf())
            .put(version.toByte())
            .put(cipherSuite.toByte())
            .put(direction.wireValue.toByte())
            .put(contentType.wireValue.toByte())
            .putInt(flags)
            .put(sessionIdBytes.copyOf())
            .putInt(epoch)
            .putLong(seq)
            .putLong(timestampMs)
            .put(msgIdBytes.copyOf())
            .array()
    }

    private companion object {
        const val U_BYTE_MAX = 0xff
    }
}

@WsspPrototypeV2Only
class WsspSessionKeysV2(
    clientWriteKey: ByteArray,
    serverWriteKey: ByteArray,
    clientWriteIv: ByteArray,
    serverWriteIv: ByteArray,
    rekeySecret: ByteArray,
) : AutoCloseable {
    private val clientWriteKeyBytes = clientWriteKey.copyOf()
    private val serverWriteKeyBytes = serverWriteKey.copyOf()
    private val clientWriteIvBytes = clientWriteIv.copyOf()
    private val serverWriteIvBytes = serverWriteIv.copyOf()
    private val rekeySecretBytes = rekeySecret.copyOf()
    private var destroyed = false

    init {
        WsspPrototypeV2.requireSize(clientWriteKeyBytes, WsspPrototypeV2.AES_256_KEY_SIZE_BYTES, "clientWriteKey")
        WsspPrototypeV2.requireSize(serverWriteKeyBytes, WsspPrototypeV2.AES_256_KEY_SIZE_BYTES, "serverWriteKey")
        WsspPrototypeV2.requireSize(clientWriteIvBytes, WsspPrototypeV2.AES_GCM_IV_SIZE_BYTES, "clientWriteIv")
        WsspPrototypeV2.requireSize(serverWriteIvBytes, WsspPrototypeV2.AES_GCM_IV_SIZE_BYTES, "serverWriteIv")
        WsspPrototypeV2.requireSize(rekeySecretBytes, WsspPrototypeV2.AES_256_KEY_SIZE_BYTES, "rekeySecret")
    }

    fun clientWriteKey(): ByteArray = copyLive(clientWriteKeyBytes)
    fun serverWriteKey(): ByteArray = copyLive(serverWriteKeyBytes)
    fun clientWriteIv(): ByteArray = copyLive(clientWriteIvBytes)
    fun serverWriteIv(): ByteArray = copyLive(serverWriteIvBytes)
    fun rekeySecret(): ByteArray = copyLive(rekeySecretBytes)

    /**
     * Best-effort heap wipe for prototype hygiene. Production must use a
     * reviewed key-lifecycle design and should not rely on JVM array wiping
     * alone for strong memory-erasure guarantees.
     */
    override fun close() {
        clientWriteKeyBytes.fill(0)
        serverWriteKeyBytes.fill(0)
        clientWriteIvBytes.fill(0)
        serverWriteIvBytes.fill(0)
        rekeySecretBytes.fill(0)
        destroyed = true
    }

    private fun copyLive(bytes: ByteArray): ByteArray {
        check(!destroyed) { "session keys have been destroyed" }
        return bytes.copyOf()
    }
}

@WsspPrototypeV2Only
class WsspAeadResultV2(ciphertext: ByteArray, tag: ByteArray) {
    private val ciphertextBytes = ciphertext.copyOf()
    private val tagBytes = tag.copyOf()

    val ciphertext: ByteArray
        get() = ciphertextBytes.copyOf()

    val tag: ByteArray
        get() = tagBytes.copyOf()
}

@WsspPrototypeV2Only
enum class WsspReplayDecisionV2 {
    Accepted,
    Replay,
    TooOld,
    TooFarAhead,
}

/**
 * Prototype replay window for conformance tests. Call recordValidated() only
 * after AEAD authentication, schema validation, and idempotency checks succeed.
 */
@WsspPrototypeV2Only
class WsspReplayWindowV2(
    private val windowSize: Long = DEFAULT_WINDOW_SIZE,
    private val maxForwardGap: Long = DEFAULT_FORWARD_GAP,
) {
    private var highestSeqSeen: Long = 0
    private val seenSeqs = LinkedHashSet<Long>()

    init {
        require(windowSize > 0) { "windowSize must be positive" }
        require(maxForwardGap > 0) { "maxForwardGap must be positive" }
    }

    @Synchronized
    fun decisionFor(seq: Long): WsspReplayDecisionV2 {
        require(seq > 0) { "seq must start at 1" }

        if (seenSeqs.contains(seq)) return WsspReplayDecisionV2.Replay

        if (highestSeqSeen > 0) {
            val floor = (highestSeqSeen - windowSize + 1).coerceAtLeast(1)
            if (seq < floor) return WsspReplayDecisionV2.TooOld
            if (seq - highestSeqSeen > maxForwardGap) return WsspReplayDecisionV2.TooFarAhead
        } else if (seq > maxForwardGap) {
            return WsspReplayDecisionV2.TooFarAhead
        }

        return WsspReplayDecisionV2.Accepted
    }

    @Synchronized
    fun recordValidated(seq: Long): WsspReplayDecisionV2 {
        val decision = decisionFor(seq)
        if (decision != WsspReplayDecisionV2.Accepted) return decision

        seenSeqs += seq
        if (seq > highestSeqSeen) highestSeqSeen = seq
        pruneOldEntries()
        return WsspReplayDecisionV2.Accepted
    }

    private fun pruneOldEntries() {
        val floor = (highestSeqSeen - windowSize + 1).coerceAtLeast(1)
        val iterator = seenSeqs.iterator()
        while (iterator.hasNext()) {
            if (iterator.next() < floor) iterator.remove()
        }
    }

    private companion object {
        const val DEFAULT_WINDOW_SIZE = 4096L
        const val DEFAULT_FORWARD_GAP = 4096L
    }
}

@WsspPrototypeV2Only
data class WsspRuntimeSupportV2(
    val aesGcm: Boolean,
    val hmacSha256: Boolean,
    val x25519KeyFactory: Boolean,
    val x25519KeyAgreement: Boolean,
    val ed25519KeyFactory: Boolean,
    val ed25519Signature: Boolean,
    val instrumentedEd25519: Boolean = false,
) {
    val isFullySupported: Boolean =
        aesGcm &&
            hmacSha256 &&
            x25519KeyFactory &&
            x25519KeyAgreement &&
            ed25519KeyFactory &&
            ed25519Signature
}

@WsspPrototypeV2Only
enum class WsspProviderGateDecisionV2 {
    PlatformProviderAllowed,
    InstrumentationProviderAllowed,
    FailClosedUnsupportedApi,
    FailClosedMissingPrimitive,
}

@WsspPrototypeV2Only
data class WsspProviderGateResultV2(
    val decision: WsspProviderGateDecisionV2,
    val reason: String,
) {
    val isAllowed: Boolean =
        decision == WsspProviderGateDecisionV2.PlatformProviderAllowed ||
            decision == WsspProviderGateDecisionV2.InstrumentationProviderAllowed
}

/**
 * Debug-only provider policy for the prototype path.
 *
 * API 26-32 remain blocked. The instrumentation APK explicitly selects its
 * own test provider for Ed25519 and reports that result separately.
 */
@WsspPrototypeV2Only
object WsspProviderPolicyV2 {
    const val MIN_PLATFORM_PROVIDER_API = 33

    fun evaluate(
        sdkInt: Int,
        support: WsspRuntimeSupportV2,
    ): WsspProviderGateResultV2 {
        require(sdkInt > 0) { "sdkInt must be positive" }

        if (sdkInt < MIN_PLATFORM_PROVIDER_API) {
            return WsspProviderGateResultV2(
                decision = WsspProviderGateDecisionV2.FailClosedUnsupportedApi,
                reason = "Platform-provider WSSP is disabled below API $MIN_PLATFORM_PROVIDER_API pending reviewed provider strategy.",
            )
        }

        if (!support.isFullySupported) {
            return WsspProviderGateResultV2(
                decision = WsspProviderGateDecisionV2.FailClosedMissingPrimitive,
                reason = "Platform provider is missing one or more WSSP primitives.",
            )
        }

        if (support.instrumentedEd25519) return WsspProviderGateResultV2(
            WsspProviderGateDecisionV2.InstrumentationProviderAllowed,
            "Test-only Ed25519 provider on API $sdkInt.",
        )
        return WsspProviderGateResultV2(
            decision = WsspProviderGateDecisionV2.PlatformProviderAllowed,
            reason = "Platform provider exposes all draft WSSP primitives on API $sdkInt.",
        )
    }
}

/**
 * WSSP-v1 crypto conformance prototype, revision 2.
 *
 * WARNING: debug-only, prototype-only, and not connected to real Wirepost messages,
 * accounts, local storage or push notifications. This file exists
 * to exercise draft vectors and sharpen the implementation shape before review.
 */
@WsspPrototypeV2Only
object WsspPrototypeV2 {
    val MAGIC: ByteArray = byteArrayOf(0x57, 0x50, 0x54, 0x31) // "WPT1"

    const val VERSION = 1
    const val CIPHER_SUITE_AES_256_GCM = 1
    const val HEADER_SIZE_BYTES = 64
    const val SESSION_ID_SIZE_BYTES = 16
    const val MESSAGE_ID_SIZE_BYTES = 16
    const val DEVICE_ID_SIZE_BYTES = 16
    const val X25519_KEY_SIZE_BYTES = 32
    const val ED25519_PUBLIC_KEY_SIZE_BYTES = 32
    const val ED25519_SIGNATURE_SIZE_BYTES = 64
    const val AES_256_KEY_SIZE_BYTES = 32
    const val AES_GCM_IV_SIZE_BYTES = 12
    const val AES_GCM_TAG_SIZE_BYTES = 16
    const val NONCE_SIZE_BYTES = 12
    const val CLIENT_FINISH_SCOPE_SYNC = 0x0000_0001
    const val CLIENT_FINISH_SCOPE_SEARCH = 0x0000_0002
    const val CLIENT_FINISH_SCOPE_RECOVERY = 0x0000_0004
    const val CLIENT_FINISH_CAP_NATIVE_ANDROID = 0x0000_0001
    const val CLIENT_FINISH_CAP_OFFLINE_QUEUE = 0x0000_0002
    const val CLIENT_FINISH_ALLOWED_SCOPE_MASK =
        CLIENT_FINISH_SCOPE_SYNC or CLIENT_FINISH_SCOPE_SEARCH or CLIENT_FINISH_SCOPE_RECOVERY
    const val CLIENT_FINISH_ALLOWED_CAPABILITY_MASK =
        CLIENT_FINISH_CAP_NATIVE_ANDROID or CLIENT_FINISH_CAP_OFFLINE_QUEUE

    private const val AES_GCM_TAG_SIZE_BITS = AES_GCM_TAG_SIZE_BYTES * 8
    private const val SHA_256_SIZE_BYTES = 32
    private const val SESSION_OKM_SIZE_BYTES = 120
    private const val MAX_TRANSPORT_COMPONENT_BYTES = 2_048
    private val HANDSHAKE_LABEL = "WIREPOST-HS-v1".toByteArray(StandardCharsets.UTF_8)
    private val SESSION_KEY_INFO = "WIREPOST session keys v1".toByteArray(StandardCharsets.UTF_8)
    private val TRANSPORT_BINDING_LABEL = "WIREPOST-TB-v1-LP".toByteArray(StandardCharsets.UTF_8)
    private val X25519_ALGORITHMS = listOf("X25519", "XDH")

    fun runtimeSupport(edProvider: Provider? = null): WsspRuntimeSupportV2 =
        WsspRuntimeSupportV2(
            aesGcm = canCreateCipher("AES/GCM/NoPadding"),
            hmacSha256 = canCreateMac("HmacSHA256"),
            x25519KeyFactory = firstAvailableKeyFactoryOrNull(X25519_ALGORITHMS) != null,
            x25519KeyAgreement = firstAvailableKeyAgreementOrNull(X25519_ALGORITHMS) != null,
            // AndroidKeyStore can advertise Ed25519 yet reject imported keys.
            ed25519KeyFactory = runCatching {
                val factory = edFactory(edProvider)
                factory.generatePrivate(PKCS8EncodedKeySpec(pkcs8(0x70) + ByteArray(32)))
                factory.generatePublic(X509EncodedKeySpec(spki(0x70) + ED_TEST_POINT))
            }.isSuccess,
            ed25519Signature = runCatching { edSignature(edProvider) }.isSuccess,
            instrumentedEd25519 = edProvider != null,
        )

    fun sha256(input: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(input.copyOf())

    fun canonicalTransportBindingHash(
        httpMethod: String,
        httpPath: String,
        canonicalHost: String,
    ): ByteArray =
        sha256(canonicalTransportBindingBytes(httpMethod, httpPath, canonicalHost))

    fun canonicalTransportBindingBytes(
        httpMethod: String,
        httpPath: String,
        canonicalHost: String,
    ): ByteArray {
        requireNoCrLf(httpMethod, "httpMethod")
        requireNoCrLf(httpPath, "httpPath")
        requireNoCrLf(canonicalHost, "canonicalHost")
        require(httpMethod.isNotBlank()) { "httpMethod must not be blank" }
        require(httpMethod == httpMethod.trim()) { "httpMethod must already be trimmed" }
        require(httpPath.startsWith("/")) { "httpPath must be absolute" }
        require(canonicalHost.isNotBlank()) { "canonicalHost must not be blank" }
        require(canonicalHost == canonicalHost.trim()) { "canonicalHost must already be trimmed" }
        require(!canonicalHost.any { it == '/' || it == '\\' || it == ':' || it.isWhitespace() }) {
            "canonicalHost must not contain port, path separators, or whitespace"
        }

        val method = httpMethod.uppercase(Locale.US)
        require(method.all { it in 'A'..'Z' }) { "httpMethod must contain letters only" }

        val methodBytes = method.toByteArray(StandardCharsets.UTF_8)
        val pathBytes = httpPath.toByteArray(StandardCharsets.UTF_8)
        val hostBytes = canonicalHost.lowercase(Locale.US).toByteArray(StandardCharsets.UTF_8)
        listOf(
            "httpMethod" to methodBytes,
            "httpPath" to pathBytes,
            "canonicalHost" to hostBytes,
        ).forEach { (name, bytes) ->
            require(bytes.size <= MAX_TRANSPORT_COMPONENT_BYTES) {
                "$name must not exceed $MAX_TRANSPORT_COMPONENT_BYTES UTF-8 bytes"
            }
        }

        return ByteBuffer.allocate(
            TRANSPORT_BINDING_LABEL.size +
                Int.SIZE_BYTES + methodBytes.size +
                Int.SIZE_BYTES + pathBytes.size +
                Int.SIZE_BYTES + hostBytes.size,
        )
            .order(ByteOrder.BIG_ENDIAN)
            .put(TRANSPORT_BINDING_LABEL.copyOf())
            .putLengthPrefixed(methodBytes)
            .putLengthPrefixed(pathBytes)
            .putLengthPrefixed(hostBytes)
            .array()
    }

    fun buildAad(headerBytes: ByteArray, transportBindingHash: ByteArray): ByteArray {
        require(headerBytes.size == HEADER_SIZE_BYTES) { "headerBytes must be $HEADER_SIZE_BYTES bytes" }
        require(transportBindingHash.size == SHA_256_SIZE_BYTES) {
            "transportBindingHash must be $SHA_256_SIZE_BYTES bytes"
        }
        return headerBytes.copyOf() + transportBindingHash.copyOf()
    }

    fun buildHandshakeContext(
        clientEphemeralPublicKey: ByteArray,
        serverEphemeralPublicKey: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        sessionId: ByteArray,
    ): ByteArray {
        requireSize(clientEphemeralPublicKey, X25519_KEY_SIZE_BYTES, "clientEphemeralPublicKey")
        requireSize(serverEphemeralPublicKey, X25519_KEY_SIZE_BYTES, "serverEphemeralPublicKey")
        requireSize(clientNonce, 32, "clientNonce")
        requireSize(serverNonce, 32, "serverNonce")
        requireSize(sessionId, SESSION_ID_SIZE_BYTES, "sessionId")

        return HANDSHAKE_LABEL.copyOf() +
            clientEphemeralPublicKey.copyOf() +
            serverEphemeralPublicKey.copyOf() +
            clientNonce.copyOf() +
            serverNonce.copyOf() +
            sessionId.copyOf()
    }

    fun deriveSessionKeys(
        sharedSecret: ByteArray,
        clientEphemeralPublicKey: ByteArray,
        serverEphemeralPublicKey: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        sessionId: ByteArray,
    ): WsspSessionKeysV2 {
        requireSize(sharedSecret, X25519_KEY_SIZE_BYTES, "sharedSecret")
        require(!sharedSecret.isAllZero()) { "X25519 shared secret must not be all zero" }

        val handshakeContext = buildHandshakeContext(
            clientEphemeralPublicKey = clientEphemeralPublicKey,
            serverEphemeralPublicKey = serverEphemeralPublicKey,
            clientNonce = clientNonce,
            serverNonce = serverNonce,
            sessionId = sessionId,
        )
        return expandKeys(sharedSecret, sha256(handshakeContext), SESSION_KEY_INFO)
    }

    fun deriveUpdatedKeys(sharedSecret: ByteArray, previousSecret: ByteArray, signedUpdate: ByteArray): WsspSessionKeysV2 {
        require(sharedSecret.size == 32 && !sharedSecret.isAllZero() && previousSecret.size == 32)
        val salt = hmac(previousSecret, sha256(signedUpdate))
        return expandKeys(sharedSecret, salt, "WIREPOST update keys v1".toByteArray())
    }

    fun hmac(key: ByteArray, message: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(message)
        }

    private fun expandKeys(secret: ByteArray, salt: ByteArray, info: ByteArray): WsspSessionKeysV2 {
        val okm = hkdfSha256(secret, salt, info, SESSION_OKM_SIZE_BYTES)
        return try {
            WsspSessionKeysV2(
                clientWriteKey = okm.copyOfRange(0, 32),
                serverWriteKey = okm.copyOfRange(32, 64),
                clientWriteIv = okm.copyOfRange(64, 76),
                serverWriteIv = okm.copyOfRange(76, 88),
                rekeySecret = okm.copyOfRange(88, 120),
            )
        } finally {
            okm.fill(0)
        }
    }

    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length > 0) { "length must be positive" }
        require(length <= 255 * SHA_256_SIZE_BYTES) { "HKDF length is too large for SHA-256" }

        val extractMac = Mac.getInstance("HmacSHA256")
        extractMac.init(SecretKeySpec(salt.copyOf(), "HmacSHA256"))
        val prk = extractMac.doFinal(ikm.copyOf())

        return try {
            val expandMac = Mac.getInstance("HmacSHA256")
            expandMac.init(SecretKeySpec(prk, "HmacSHA256"))

            val output = ByteArray(length)
            var previous = ByteArray(0)
            var copied = 0
            var counter = 1

            while (copied < length) {
                expandMac.reset()
                expandMac.update(previous)
                expandMac.update(info.copyOf())
                expandMac.update(counter.toByte())
                previous = expandMac.doFinal()

                val toCopy = minOf(previous.size, length - copied)
                previous.copyInto(output, destinationOffset = copied, endIndex = toCopy)
                copied += toCopy
                counter += 1
            }

            previous.fill(0)
            output
        } finally {
            prk.fill(0)
        }
    }

    fun aesGcmEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): WsspAeadResultV2 {
        requireSize(key, AES_256_KEY_SIZE_BYTES, "key")
        requireSize(nonce, NONCE_SIZE_BYTES, "nonce")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key.copyOf(), "AES"),
            GCMParameterSpec(AES_GCM_TAG_SIZE_BITS, nonce.copyOf()),
        )
        cipher.updateAAD(aad.copyOf())

        val sealed = cipher.doFinal(plaintext.copyOf())
        return try {
            WsspAeadResultV2(
                ciphertext = sealed.copyOfRange(0, sealed.size - AES_GCM_TAG_SIZE_BYTES),
                tag = sealed.copyOfRange(sealed.size - AES_GCM_TAG_SIZE_BYTES, sealed.size),
            )
        } finally {
            sealed.fill(0)
        }
    }

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray,
    ): ByteArray {
        requireSize(key, AES_256_KEY_SIZE_BYTES, "key")
        requireSize(nonce, NONCE_SIZE_BYTES, "nonce")
        requireSize(tag, AES_GCM_TAG_SIZE_BYTES, "tag")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key.copyOf(), "AES"),
            GCMParameterSpec(AES_GCM_TAG_SIZE_BITS, nonce.copyOf()),
        )
        cipher.updateAAD(aad.copyOf())
        return cipher.doFinal(ciphertext.copyOf() + tag.copyOf())
    }

    fun aesGcmNonce(writeIv: ByteArray, epoch: Int, seq: Long): ByteArray {
        requireSize(writeIv, AES_GCM_IV_SIZE_BYTES, "writeIv")
        require(epoch >= 0) { "epoch must be non-negative" }
        require(seq > 0) { "seq must start at 1" }

        val counterBlock = ByteBuffer.allocate(NONCE_SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(epoch)
            .putLong(seq)
            .array()

        return ByteArray(NONCE_SIZE_BYTES) { index ->
            (writeIv[index].toInt() xor counterBlock[index].toInt()).toByte()
        }
    }

    // RFC 8410 wrappers let Android and the JVM use the same raw 32-byte keys.
    private fun spki(oid: Byte) = byteArrayOf(0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, oid, 3, 0x21, 0)
    private fun pkcs8(oid: Byte) = byteArrayOf(0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, oid, 4, 0x22, 4, 0x20)

    fun freshX25519(): KeyPair {
        val generator = X25519_ALGORITHMS.firstNotNullOfOrNull { name ->
            runCatching { KeyPairGenerator.getInstance(name) }.getOrNull()
        } ?: throw NoSuchAlgorithmException("No X25519 key generator")
        return generator.generateKeyPair()
    }

    fun rawX25519(pair: KeyPair): ByteArray {
        val publicKey = pair.public.encoded
        val prefix = spki(0x6e)
        require(publicKey.size == prefix.size + 32 && publicKey.copyOf(prefix.size).contentEquals(prefix))
        return publicKey.copyOfRange(prefix.size, publicKey.size)
    }

    fun x25519SharedSecret(privateScalar: ByteArray, peerPublicKey: ByteArray): ByteArray {
        requireSize(privateScalar, X25519_KEY_SIZE_BYTES, "privateScalar")
        val privateKey = firstAvailableKeyFactory(X25519_ALGORITHMS)
            .generatePrivate(PKCS8EncodedKeySpec(pkcs8(0x6e) + privateScalar))
        return x25519SharedSecret(privateKey, peerPublicKey)
    }

    fun x25519SharedSecret(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
        requireSize(peerPublicKey, X25519_KEY_SIZE_BYTES, "peerPublicKey")
        val publicKey = firstAvailableKeyFactory(X25519_ALGORITHMS).generatePublic(
            X509EncodedKeySpec(spki(0x6e) + peerPublicKey),
        )

        val agreement = firstAvailableKeyAgreement(X25519_ALGORITHMS)
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)

        return agreement.generateSecret().also { sharedSecret ->
            require(!sharedSecret.isAllZero()) { "X25519 shared secret must not be all zero" }
        }
    }

    // Standard compressed Ed25519 base point for a public-key import probe.
    private val ED_TEST_POINT = ByteArray(32) { if (it == 0) 0x58 else 0x66 }

    private fun edFactory(provider: Provider?) =
        if (provider == null) KeyFactory.getInstance("Ed25519") else KeyFactory.getInstance("Ed25519", provider)

    private fun edSignature(provider: Provider?) =
        if (provider == null) Signature.getInstance("Ed25519") else Signature.getInstance("Ed25519", provider)

    fun signTestProof(seed: ByteArray, message: ByteArray, edProvider: Provider? = null): ByteArray {
        require(seed.size == 32)
        val key = edFactory(edProvider).generatePrivate(PKCS8EncodedKeySpec(pkcs8(0x70) + seed))
        return edSignature(edProvider).run {
            initSign(key)
            update(message)
            sign()
        }
    }

    fun verifyEd25519Signature(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        edProvider: Provider? = null,
    ): Boolean {
        requireSize(publicKey, ED25519_PUBLIC_KEY_SIZE_BYTES, "publicKey")
        requireSize(signature, ED25519_SIGNATURE_SIZE_BYTES, "signature")

        val publicKeySpec = X509EncodedKeySpec(spki(0x70) + publicKey)
        val verifier = edSignature(edProvider)
        verifier.initVerify(edFactory(edProvider).generatePublic(publicKeySpec))
        verifier.update(message.copyOf())
        return verifier.verify(signature.copyOf())
    }

    internal fun requireSize(bytes: ByteArray, expectedSize: Int, name: String) {
        require(bytes.size == expectedSize) { "$name must be $expectedSize bytes" }
    }

    private fun requireNoCrLf(value: String, name: String) {
        require(value.none { it == '\r' || it == '\n' }) {
            "$name must not contain CR or LF"
        }
    }

    private fun ByteBuffer.putLengthPrefixed(bytes: ByteArray): ByteBuffer =
        putInt(bytes.size).put(bytes.copyOf())

    private fun canCreateCipher(transformation: String): Boolean =
        runCatching { Cipher.getInstance(transformation) }.isSuccess

    private fun canCreateMac(algorithm: String): Boolean =
        runCatching { Mac.getInstance(algorithm) }.isSuccess

    private fun firstAvailableKeyFactory(algorithms: List<String>): KeyFactory =
        firstAvailableKeyFactoryOrNull(algorithms)
            ?: throw NoSuchAlgorithmException("No X25519/XDH KeyFactory provider is available")

    private fun firstAvailableKeyFactoryOrNull(algorithms: List<String>): KeyFactory? =
        algorithms.firstNotNullOfOrNull { algorithm ->
            runCatching { KeyFactory.getInstance(algorithm) }.getOrNull()
        }

    private fun firstAvailableKeyAgreement(algorithms: List<String>): KeyAgreement =
        firstAvailableKeyAgreementOrNull(algorithms)
            ?: throw NoSuchAlgorithmException("No X25519/XDH KeyAgreement provider is available")

    private fun firstAvailableKeyAgreementOrNull(algorithms: List<String>): KeyAgreement? =
        algorithms.firstNotNullOfOrNull { algorithm ->
            runCatching { KeyAgreement.getInstance(algorithm) }.getOrNull()
        }

    private fun ByteArray.isAllZero(): Boolean {
        var accumulator = 0
        for (byte in this) accumulator = accumulator or byte.toInt()
        return accumulator == 0
    }

}
