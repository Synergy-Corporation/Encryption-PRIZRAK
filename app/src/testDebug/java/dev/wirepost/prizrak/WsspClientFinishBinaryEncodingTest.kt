package dev.wirepost.prizrak

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspClientFinishBinaryEncodingTest {
    @Test
    fun validClientFinishRoundTripsWithBoundedFields() {
        val finish = sampleClientFinish(accountProof = ByteArray(32) { 0x41 })

        val parsed = WsspClientFinishV2.parse(finish.encode())

        assertEquals(WsspAccountProofTypeV2.RefreshProof, parsed.accountProofType)
        assertArrayEquals(ByteArray(32) { 0x41 }, parsed.accountProof)
        assertArrayEquals(deviceId(), parsed.deviceId)
        assertEquals(WsspDeviceKeyAlgorithmV2.Ed25519, parsed.deviceKeyAlgorithm)
        assertEquals(WsspPrototypeV2.CLIENT_FINISH_SCOPE_SYNC, parsed.requestedScopes)
        assertEquals(
            WsspPrototypeV2.CLIENT_FINISH_CAP_NATIVE_ANDROID or WsspPrototypeV2.CLIENT_FINISH_CAP_OFFLINE_QUEUE,
            parsed.capabilities,
        )
        assertEquals(7, parsed.localDbKeyVersion)
    }

    @Test
    fun maxLengthAccountProofIsAcceptedAndOversizedProofFailsClosed() {
        WsspClientFinishV2.parse(
            sampleClientFinish(
                accountProof = ByteArray(WsspClientFinishV2.MAX_ACCOUNT_PROOF_BYTES) { 0x22 },
            ).encode(),
        )

        assertThrows(IllegalArgumentException::class.java) {
            sampleClientFinish(
                accountProof = ByteArray(WsspClientFinishV2.MAX_ACCOUNT_PROOF_BYTES + 1),
            ).encode()
        }
    }

    @Test
    fun oneFieldMutationsFailClosed() {
        val encoded = sampleClientFinish().encode()
        val proofLength = 16
        val algorithmOffset = 8 + proofLength + WsspPrototypeV2.DEVICE_ID_SIZE_BYTES
        val publicKeyLengthOffset = algorithmOffset + 1
        val signatureLengthOffset = publicKeyLengthOffset + 2 + WsspPrototypeV2.ED25519_PUBLIC_KEY_SIZE_BYTES
        val scopesOffset = signatureLengthOffset + 2 + WsspPrototypeV2.ED25519_SIGNATURE_SIZE_BYTES
        val capabilitiesOffset = scopesOffset + 4
        val mutations = listOf(
            encoded.copyOf().also { it[0] = 0 },
            encoded.copyOf().also { it[4] = 2 },
            encoded.copyOf().also { it[5] = 0x7e },
            encoded.copyOf().also { it[6] = 0x04; it[7] = 0x01 },
            encoded.copyOf().also { it[algorithmOffset] = 0x7e },
            encoded.copyOf().also { it[publicKeyLengthOffset] = 0; it[publicKeyLengthOffset + 1] = 31 },
            encoded.copyOf().also { it[signatureLengthOffset] = 0; it[signatureLengthOffset + 1] = 63 },
            encoded.copyOf().also { it[scopesOffset + 3] = 0 },
            encoded.copyOf().also { it[scopesOffset] = 0x10 },
            encoded.copyOf().also { it[capabilitiesOffset] = 0x10 },
            encoded + 0x00,
        )

        mutations.forEach { mutation ->
            assertThrows(IllegalArgumentException::class.java) {
                WsspClientFinishV2.parse(mutation)
            }
        }
    }

    @Test
    fun databaseKeyVersionUsesTheSameNonNegativeRangeAsNode() {
        val max = sampleClientFinish().encode()
        java.nio.ByteBuffer.wrap(max).putInt(max.size - 4, Int.MAX_VALUE)
        assertEquals(Int.MAX_VALUE, WsspClientFinishV2.parse(max).localDbKeyVersion)
        max[max.size - 4] = 0x80.toByte()
        assertThrows(IllegalArgumentException::class.java) { WsspClientFinishV2.parse(max) }
    }

    @Test
    fun unsupportedScopesAndCapabilitiesFailClosed() {
        assertThrows(IllegalArgumentException::class.java) {
            sampleClientFinish(requestedScopes = 0).encode()
        }
        assertThrows(IllegalArgumentException::class.java) {
            sampleClientFinish(requestedScopes = 0x1000_0000).encode()
        }
        assertThrows(IllegalArgumentException::class.java) {
            sampleClientFinish(capabilities = 0x1000_0000).encode()
        }
    }

    private fun sampleClientFinish(
        accountProof: ByteArray = ByteArray(16) { 0x44 },
        requestedScopes: Int = WsspPrototypeV2.CLIENT_FINISH_SCOPE_SYNC,
        capabilities: Int =
            WsspPrototypeV2.CLIENT_FINISH_CAP_NATIVE_ANDROID or WsspPrototypeV2.CLIENT_FINISH_CAP_OFFLINE_QUEUE,
    ): WsspClientFinishV2 =
        WsspClientFinishV2(
            accountProofType = WsspAccountProofTypeV2.RefreshProof,
            accountProof = accountProof,
            deviceId = deviceId(),
            deviceKeyAlgorithm = WsspDeviceKeyAlgorithmV2.Ed25519,
            devicePublicKey = ByteArray(WsspPrototypeV2.ED25519_PUBLIC_KEY_SIZE_BYTES) { index -> (0x20 + index).toByte() },
            deviceSignature = ByteArray(WsspPrototypeV2.ED25519_SIGNATURE_SIZE_BYTES) { index -> (0x60 + index).toByte() },
            requestedScopes = requestedScopes,
            capabilities = capabilities,
            localDbKeyVersion = 7,
        )

    private fun deviceId(): ByteArray =
        ByteArray(WsspPrototypeV2.DEVICE_ID_SIZE_BYTES) { index -> (0xa0 + index).toByte() }
}
