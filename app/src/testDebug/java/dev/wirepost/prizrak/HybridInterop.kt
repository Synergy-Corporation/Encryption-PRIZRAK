package dev.wirepost.prizrak

import java.io.DataInputStream
import java.security.SecureRandom
import java.util.HexFormat
import java.util.concurrent.TimeUnit

/** Standalone check against the Go standard library. Only signed public offers and ciphertext cross the pipe. */
object HybridInterop {
    private fun field(value: Int, length: Int) = ByteArray(length) { value.toByte() }.code()

    @JvmStatic
    fun main(args: Array<String>) {
        val profile = MessageProfile.HYBRID
        val from = field(2, 32)
        val to = field(4, 32)
        val local = DeviceKeys(field(3, 16), profile)
        val target = field(5, 16)
        val child = ProcessBuilder(args.single()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        try {
            DataInputStream(child.inputStream).use { input ->
                fun read(n: Int) = ByteArray(n).also { input.readFully(it) }
                val peer = DeviceCard(target, read(32).code())
                val publicKey = read(profile.keyBytes)
                verified(keyInput(profile, to, target, publicKey) + read(64), peer.signing)
                val offers = PrivateReader(local.newOffers(from))
                check(offers.byte() == profile.uploadLimit)
                val mine = offers.take(profile.keyBytes + 64)
                val challenge = ByteArray(32).also(SecureRandom()::nextBytes).code()
                val head = BatchHeader(false, field(1, 16), from, local.route, 1, to, 1, profile)
                val message = PrivateMessage(head.id, from, to, local.route, 1_700_000_000_000L, challenge)
                val padded = PrivateHistory.encode(listOf(message))
                val packet = head.bytes() + local.seal(head, target, publicKey, padded)
                child.outputStream.use {
                    it.write(local.signer.publicCode.raw(32) + mine)
                    it.write(packet)
                }
                val response = read(packet.size)
                check(child.waitFor(10, TimeUnit.SECONDS) && child.exitValue() == 0 && input.read() == -1)
                val reply = BatchHeader.parse(response.copyOf(BatchHeader.SIZE), profile)
                check(reply == BatchHeader(false, field(6, 16), to, target, 1, from, 1, profile))
                val (key, plaintext) = local.open(response, peer)
                val record = PrivateHistory.decode(plaintext, reply).single()
                check(record.text == HexFormat.of().formatHex(digest(padded)))
                local.consume(key)
                println("Hybrid interoperability passed. Kotlin and Go verified both signed offers and encrypted copies.")
            }
        } finally {
            local.discard()
            if (child.isAlive) child.destroyForcibly()
        }
    }
}
