package dev.wirepost.prizrak

/** Live simulations must never share the known-answer pack's traffic keys. */
@OptIn(WsspPrototypeV2Only::class)
internal object WsspReviewTestVectors {
    val sessionId: ByteArray = WsspReviewHandshake.random(16)

    fun sessionKeys(id: ByteArray = sessionId): WsspSessionKeysV2 {
        val client = WsspPrototypeV2.freshX25519()
        val server = WsspPrototypeV2.freshX25519()
        val peer = WsspPrototypeV2.rawX25519(server)
        val shared = WsspPrototypeV2.x25519SharedSecret(client.private, peer)
        return try {
            WsspPrototypeV2.deriveSessionKeys(
                shared, WsspPrototypeV2.rawX25519(client), peer,
                WsspReviewHandshake.random(32), WsspReviewHandshake.random(32), id,
            )
        } finally {
            shared.fill(0)
        }
    }
}
