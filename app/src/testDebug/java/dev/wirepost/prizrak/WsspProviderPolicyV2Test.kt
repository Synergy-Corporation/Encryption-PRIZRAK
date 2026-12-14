package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspProviderPolicyV2Test {
    @Test
    fun api26To32FailClosedEvenIfRuntimeAppearsToExposePrimitives() {
        val support = fullSupport()

        listOf(26, 29, 32).forEach { sdkInt ->
            val gate = WsspProviderPolicyV2.evaluate(sdkInt = sdkInt, support = support)

            assertEquals(
                "API $sdkInt must stay blocked until a reviewed provider strategy exists",
                WsspProviderGateDecisionV2.FailClosedUnsupportedApi,
                gate.decision,
            )
            assertFalse(gate.isAllowed)
        }
    }

    @Test
    fun explicitTestProviderDoesNotOverrideApiOrMissingPrimitiveChecks() {
        val support = fullSupport().copy(instrumentedEd25519 = true)
        assertFalse(WsspProviderPolicyV2.evaluate(32, support).isAllowed)
        assertFalse(WsspProviderPolicyV2.evaluate(36, support.copy(ed25519KeyFactory = false)).isAllowed)
        assertEquals(
            WsspProviderGateDecisionV2.InstrumentationProviderAllowed,
            WsspProviderPolicyV2.evaluate(36, support).decision,
        )
    }

    @Test
    fun api33PlusAllowsOnlyWhenEveryPrimitiveIsPresent() {
        val gate = WsspProviderPolicyV2.evaluate(sdkInt = 33, support = fullSupport())

        assertEquals(WsspProviderGateDecisionV2.PlatformProviderAllowed, gate.decision)
        assertTrue(gate.isAllowed)
    }

    @Test
    fun api33PlusFailsClosedWhenAnyPrimitiveIsMissing() {
        val cases = mapOf(
            "AES-GCM" to fullSupport().copy(aesGcm = false),
            "HMAC-SHA-256" to fullSupport().copy(hmacSha256 = false),
            "X25519/XDH KeyFactory" to fullSupport().copy(x25519KeyFactory = false),
            "X25519/XDH KeyAgreement" to fullSupport().copy(x25519KeyAgreement = false),
            "Ed25519 KeyFactory" to fullSupport().copy(ed25519KeyFactory = false),
            "Ed25519 Signature" to fullSupport().copy(ed25519Signature = false),
        )

        cases.forEach { (primitive, support) ->
            val gate = WsspProviderPolicyV2.evaluate(sdkInt = 35, support = support)

            assertEquals("missing $primitive must fail closed", WsspProviderGateDecisionV2.FailClosedMissingPrimitive, gate.decision)
            assertFalse(gate.isAllowed)
        }
    }

    private fun fullSupport(): WsspRuntimeSupportV2 =
        WsspRuntimeSupportV2(
            aesGcm = true,
            hmacSha256 = true,
            x25519KeyFactory = true,
            x25519KeyAgreement = true,
            ed25519KeyFactory = true,
            ed25519Signature = true,
        )
}
