package dev.wirepost.prizrak

import java.util.HexFormat
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Baseline sizing with full v2 routing keys. CompositeDeliveryTest measures compact v3 packets. */
class SignatureCandidateTest {
    @Test
    fun publicNistKeyGenerationExamplesAndAdditionalSignatureBudgets() {
        // usnistgov/ACVP-Server, ML-DSA-keyGen-FIPS204, c719d09ba78c58c8a2083f0967c23fafb2e088bc
        checkCandidate(MLDSAParameters.ml_dsa_44, // public tcId 1
            "0b12fa1c4d28bc2ee27d7973ae400991b26c7d97497b4f4eef66d2d945bdd22b",
            "a7c7d2055af14cf83f371b775bdc826a1f4c06ff753a141a9e99d15ddf27086b",
            1312, 2420, 64625, 17)
        checkCandidate(MLDSAParameters.ml_dsa_65, // public tcId 26
            "89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7",
            "2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7",
            1952, 3309, 72626, 14)
        checkCandidate(MLDSAParameters.ml_dsa_87, // public tcId 51
            "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8",
            "50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef",
            2592, 4627, 84488, 11)
    }

    private fun checkCandidate(
        parameters: MLDSAParameters, testInput: String, publicHash: String,
        publicSize: Int, signatureSize: Int, batchSize: Int, uploadLimit: Int,
    ) {
        val hex = HexFormat.of()
        val privateKey = MLDSAPrivateKeyParameters(parameters, hex.parseHex(testInput))
        try {
            val publicKey = privateKey.publicKeyParameters
            assertEquals(publicSize, publicKey.encoded.size)
            assertArrayEquals(hex.parseHex(publicHash), digest(publicKey.encoded))
            val data = "PRIZRAK synthetic signature sizing trial".toByteArray()
            val signature = MLDSASigner().run {
                init(true, privateKey)
                update(data, 0, data.size)
                generateSignature()
            }
            assertEquals(signatureSize, signature.size)
            fun verifies() = MLDSASigner().run {
                init(false, publicKey)
                update(data, 0, data.size)
                verifySignature(signature)
            }
            assertTrue(verifies())
            data[0] = (data[0].toInt() xor 1).toByte()
            assertFalse(verifies())

            // Add a second signature per copy or per offer. Exclude any future key/certificate fields.
            val profile = MessageProfile.HYBRID
            val overhead = 80 + 5 // WSSP header and tag, then private operation
            val perCopy = 2 + profile.copyOverhead + 2304 + signature.size
            assertEquals(batchSize, overhead + BatchHeader.SIZE + 1 + 9 * perCopy)
            assertEquals(uploadLimit, (65536 - overhead - 1) / (profile.keyBytes + 64 + signature.size))
        } finally {
            privateKey.destroy()
        }
    }
}
