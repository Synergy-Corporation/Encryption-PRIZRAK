package dev.wirepost.prizrak

import java.io.DataInputStream
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse

@OptIn(WsspPrototypeV2Only::class)
internal fun withReviewService(privateMode: Boolean = false, run: (ByteArray, (String, ByteArray) -> ByteArray) -> Unit) {
    withReviewPort(privateMode) { profile, port -> run(profile, WsspReviewClient.loopback(port)) }
}

/** The temporary transport pin and credentials travel on a private child pipe, never over HTTP. */
internal fun withReviewPort(privateMode: Boolean, fullRoster: Boolean = false, run: (ByteArray, Int) -> Unit) {
    val script = "tools/wssp-backend-test-service/support/run.mjs"
    val entry = listOf(File(script), File("../" + script)).first { it.isFile }
    require(!fullRoster || privateMode)
    val mode = when {
        fullRoster -> "--roster-pipe"
        privateMode -> "--private-pipe"
        else -> "--jvm-pipe"
    }
    val process = ProcessBuilder("node", entry.canonicalPath, mode)
        .redirectError(ProcessBuilder.Redirect.INHERIT).start()
    val profile = ByteArray(144 * (if (fullRoster) 10 else if (privateMode) 4 else 1))
    try {
        process.outputStream.apply { write("WSSP-TEST\n".toByteArray()); flush() }
        val port = CompletableFuture.supplyAsync {
            val input = DataInputStream(process.inputStream)
            val selectedPort = input.readUnsignedShort()
            input.readFully(profile)
            selectedPort
        }.get(15, TimeUnit.SECONDS)
        run(profile, port)
    } finally {
        profile.fill(0)
        process.outputStream.close()
        if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly().waitFor()
        assertFalse(process.isAlive)
        assertEquals(0, process.exitValue())
    }
}
