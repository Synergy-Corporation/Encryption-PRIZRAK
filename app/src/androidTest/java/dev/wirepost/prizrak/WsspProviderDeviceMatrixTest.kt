package dev.wirepost.prizrak

import android.os.Build
import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

// Confined to this APK. Never register globally or retry a failed signature on another provider.
internal val instrumentedEd25519 by lazy { BouncyCastleProvider() }

@OptIn(WsspPrototypeV2Only::class)
@RunWith(AndroidJUnit4::class)
class WsspProviderDeviceMatrixTest {
    @Test
    fun debugPrototypeProviderGateMatchesCurrentDeviceApi() {
        val platform = WsspProviderPolicyV2.evaluate(Build.VERSION.SDK_INT, WsspPrototypeV2.runtimeSupport())
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("wsspPlatformOnly", platform.decision.name)
        })
        val support = WsspPrototypeV2.runtimeSupport(instrumentedEd25519)
        val gate = WsspProviderPolicyV2.evaluate(
            sdkInt = Build.VERSION.SDK_INT,
            support = support,
        )

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            assertTrue(
                "API ${Build.VERSION.SDK_INT} must fail closed for platform-provider WSSP",
                gate.decision == WsspProviderGateDecisionV2.FailClosedUnsupportedApi,
            )
            return
        }

        assertTrue(
            "API ${Build.VERSION.SDK_INT} must pass provider gate before WSSP trials: ${gate.reason}",
            gate.decision == WsspProviderGateDecisionV2.InstrumentationProviderAllowed,
        )
        // A provider can advertise an algorithm but reject the actual key encoding.
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val pack = assets.open("wssp-cross-language-vectors-v2.json").bufferedReader().use { JSONObject(it.readText()) }
        val x = pack.getJSONObject("x25519")
        val shared = WsspPrototypeV2.x25519SharedSecret(x.bytes("client_private"), x.bytes("server_public"))
        assertArrayEquals(x.bytes("shared_secret"), shared)
        val ed = pack.getJSONObject("ed25519_server_hello")
        val hello = WsspReviewHandshake.verifyServerHello(
            ed.bytes("client_hello"), ed.bytes("server_hello"), ed.bytes("server_signing_public_key"), ed.getLong("time_ms"),
            instrumentedEd25519,
        )
        assertArrayEquals(ed.bytes("transcript_hash"), hello.hash)
        val hkdf = pack.getJSONObject("hkdf")
        WsspPrototypeV2.deriveSessionKeys(
            shared, x.bytes("client_public"), x.bytes("server_public"),
            hkdf.bytes("client_nonce"), hkdf.bytes("server_nonce"), hello.sessionId,
        ).use { keys ->
            assertArrayEquals(hkdf.bytes("client_write_key"), keys.clientWriteKey())
            val request = pack.getJSONObject("client_request")
            val plaintext = WsspPrototypeV2.aesGcmDecrypt(
                keys.clientWriteKey(), WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), 0, 1),
                request.bytes("aad"), request.bytes("ciphertext"), request.bytes("tag"),
            )
            assertArrayEquals(request.getString("plaintext_utf8").toByteArray(), plaintext)
        }
    }

    private fun JSONObject.bytes(name: String): ByteArray {
        val hex = getString(name)
        return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
