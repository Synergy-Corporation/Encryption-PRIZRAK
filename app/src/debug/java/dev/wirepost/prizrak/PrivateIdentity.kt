package dev.wirepost.prizrak

import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner

/** RFC 10073 §§2–4, ML-DSA-65 followed by Ed25519. The protocol never selects a component by itself. */
internal object CompositeIdentity {
    const val ML_PUBLIC = 1952
    const val ML_SIGNATURE = 3309
    const val PUBLIC = ML_PUBLIC + 32
    const val SIGNATURE = ML_SIGNATURE + 64
    val parameters = MLDSAParameters.ml_dsa_65
    private val prefix = "CompositeAlgorithmSignatures2025".toByteArray()
    private val label = "COMPSIG-MLDSA65-Ed25519-SHA512".toByteArray()
    private val application = "PRIZRAK private signatures v3".toByteArray()

    fun representative(message: ByteArray, context: ByteArray = application): ByteArray {
        require(context.size <= 255)
        return prefix + label + context.size.toByte() + context + MessageDigest.getInstance("SHA-512").digest(message)
    }

    fun sign(privateKey: MLDSAPrivateKeyParameters, representative: ByteArray): ByteArray = MLDSASigner().run {
        init(true, ParametersWithContext(ParametersWithRandom(privateKey, SecureRandom()), label))
        update(representative, 0, representative.size)
        generateSignature().also { check(it.size == ML_SIGNATURE) }
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray, context: ByteArray = application): Boolean {
        if (publicKey.size != PUBLIC || signature.size != SIGNATURE || context.size > 255) return false
        val input = representative(message, context)
        return validEd(publicKey, input, signature) && validMl(publicKey, input, signature)
    }

    private fun validMl(publicKey: ByteArray, representative: ByteArray, signature: ByteArray): Boolean = MLDSASigner().run {
        val key = MLDSAPublicKeyParameters(parameters, publicKey.copyOf(ML_PUBLIC))
        init(false, ParametersWithContext(key, label))
        update(representative, 0, representative.size)
        verifySignature(signature.copyOf(ML_SIGNATURE))
    }
}

/** Fresh unrelated seeds for every role. A composite key has no standalone Ed25519 signing path. */
internal class LocalSigner private constructor(
    private val ed: Ed25519PrivateKeyParameters,
    private val ml: MLDSAPrivateKeyParameters?,
) {
    constructor(profile: MessageProfile = MessageProfile.CLASSIC) : this(
        Ed25519PrivateKeyParameters(SecureRandom()),
        if (profile.composite) newMlKey() else null,
    )

    val publicCode = ((ml?.publicKey ?: ByteArray(0)) + ed.generatePublicKey().encoded).code()
    val accountCode = if (ml == null) publicCode else compositeAccount(publicCode)

    fun save(output: DataOutputStream) {
        val seed = ml?.seed
        val traditional = ed.encoded
        try {
            if (ml != null) output.write(checkNotNull(seed).also { check(it.size == 32) })
            output.write(traditional)
        } finally {
            seed?.fill(0)
            traditional.fill(0)
        }
    }

    companion object {
        // BC 1.87 retains this input as its seed. Do not reuse or zero it until destroy().
        private fun newMlKey(input: DataInputStream? = null): MLDSAPrivateKeyParameters {
            val owned = ByteArray(32)
            try {
                if (input == null) SecureRandom().nextBytes(owned) else input.readFully(owned)
                return MLDSAPrivateKeyParameters(CompositeIdentity.parameters, owned)
            } catch (failure: Throwable) {
                owned.fill(0)
                throw failure
            }
        }

        fun load(input: DataInputStream, profile: MessageProfile): LocalSigner {
            val ml = if (profile.composite) newMlKey(input) else null
            val seed = ByteArray(32)
            try {
                input.readFully(seed)
                return LocalSigner(Ed25519PrivateKeyParameters(seed, 0), ml)
            } catch (failure: Throwable) {
                ml?.destroy()
                throw failure
            } finally { seed.fill(0) }
        }
    }

    fun sign(data: ByteArray): ByteArray {
        val input = if (ml == null) data else CompositeIdentity.representative(data)
        val signature = Ed25519Signer().run {
            init(true, ed)
            update(input, 0, input.size)
            generateSignature()
        }
        return if (ml == null) signature else CompositeIdentity.sign(ml, input) + signature
    }

    fun signed(data: ByteArray): ByteArray = data + sign(data)
    fun discard() { ml?.destroy() }
}

internal fun compositeAccount(publicCode: String): String =
    digest("PZA3".toByteArray() + publicCode.raw(CompositeIdentity.PUBLIC)).code()

// Reject recycling either component under another identity in the same account.
internal fun requireIndependentKeys(authority: ByteArray, members: List<DeviceCard>) {
    val keys = listOf(authority) + members.map { it.signing.raw(CompositeIdentity.PUBLIC) }
    val split = CompositeIdentity.ML_PUBLIC
    require(keys.distinctBy { ByteBuffer.wrap(it, 0, split) }.size == keys.size)
    require(keys.distinctBy { ByteBuffer.wrap(it, split, 32) }.size == keys.size)
}

private fun validEd(publicKey: ByteArray, input: ByteArray, signature: ByteArray): Boolean {
    val key = try {
        Ed25519PublicKeyParameters(publicKey, publicKey.size - 32)
    } catch (_: IllegalArgumentException) {
        return false // A malformed point is an invalid signature, even if its length was right.
    }
    return Ed25519Signer().run {
        init(false, key)
        update(input, 0, input.size)
        verifySignature(signature.copyOfRange(signature.size - 64, signature.size))
    }
}

internal fun verified(bytes: ByteArray, publicCode: String, profile: MessageProfile): ByteArray {
    val end = bytes.size - profile.signatureBytes
    require(end > 0)
    val unsigned = bytes.copyOf(end)
    val publicKey = publicCode.raw(profile.signingBytes)
    val signature = bytes.copyOfRange(end, bytes.size)
    val valid = if (profile.composite) CompositeIdentity.verify(publicKey, unsigned, signature)
        else validEd(publicKey, unsigned, signature)
    require(valid) { "Invalid end-device signature" }
    return unsigned
}

/** PZR3 and PZI3 include the full verification key immediately after the independently pinned account code. */
internal fun readAccountSignature(bytes: ByteArray, root: String, profile: MessageProfile): PrivateReader {
    val key = if (profile.composite) {
        require(bytes.size >= 36 + profile.authorityBytes + profile.signatureBytes)
        bytes.copyOfRange(36, 36 + profile.authorityBytes).code().also { require(compositeAccount(it) == root) }
    } else root
    return PrivateReader(verified(bytes, key, profile))
}
