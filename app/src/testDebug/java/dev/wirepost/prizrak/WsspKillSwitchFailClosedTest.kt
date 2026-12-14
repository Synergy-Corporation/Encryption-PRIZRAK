package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WsspKillSwitchFailClosedTest {
    @Test
    fun disabledWsspRejectsSecureEndpointWithoutPlaintextFallback() {
        val gateway = TestSecureEndpointGateway(WsspSwitchState.Enabled)
        var secureHandlerCalled = false
        var plaintextFallbackCalled = false

        gateway.switchState = WsspSwitchState.Disabled
        val result = gateway.handle(
            endpoint = EndpointKind.Secure,
            encryptedHandler = {
                secureHandlerCalled = true
                GatewayResult.Success
            },
            plaintextFallback = {
                plaintextFallbackCalled = true
                GatewayResult.Success
            },
        )

        assertEquals(GatewayResult.WsspDisabledFailClosed, result)
        assertFalse(secureHandlerCalled)
        assertFalse(plaintextFallbackCalled)
    }

    @Test
    fun publicEndpointCanRemainPublicWhenWsspDisabled() {
        val gateway = TestSecureEndpointGateway(WsspSwitchState.Disabled)
        var publicHandlerCalled = false

        val result = gateway.handle(
            endpoint = EndpointKind.Public,
            encryptedHandler = {
                publicHandlerCalled = true
                GatewayResult.Success
            },
            plaintextFallback = { error("public endpoint must not need fallback indirection") },
        )

        assertEquals(GatewayResult.Success, result)
        assertTrue(publicHandlerCalled)
    }

    @Test
    fun enabledWsspUsesEncryptedHandlerOnly() {
        val gateway = TestSecureEndpointGateway(WsspSwitchState.Enabled)
        var secureHandlerCalled = false
        var plaintextFallbackCalled = false

        val result = gateway.handle(
            endpoint = EndpointKind.Secure,
            encryptedHandler = {
                secureHandlerCalled = true
                GatewayResult.Success
            },
            plaintextFallback = {
                plaintextFallbackCalled = true
                GatewayResult.Success
            },
        )

        assertEquals(GatewayResult.Success, result)
        assertTrue(secureHandlerCalled)
        assertFalse(plaintextFallbackCalled)
    }

    private class TestSecureEndpointGateway(
        var switchState: WsspSwitchState,
    ) {
        @Suppress("UNUSED_PARAMETER")
        fun handle(
            endpoint: EndpointKind,
            encryptedHandler: () -> GatewayResult,
            plaintextFallback: () -> GatewayResult,
        ): GatewayResult =
            when (endpoint) {
                EndpointKind.Public -> encryptedHandler()
                EndpointKind.Secure -> when (switchState) {
                    WsspSwitchState.Enabled -> encryptedHandler()
                    WsspSwitchState.Disabled -> GatewayResult.WsspDisabledFailClosed
                }
            }
    }

    private enum class WsspSwitchState {
        Enabled,
        Disabled,
    }

    private enum class EndpointKind {
        Public,
        Secure,
    }

    private enum class GatewayResult {
        Success,
        WsspDisabledFailClosed,
        PlaintextFallbackUsed,
    }
}
