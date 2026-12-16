package dev.wirepost.prizrak

import java.io.File
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** Synthetic endpoints only. The Node child receives no contact or message private keys. */
@OptIn(WsspPrototypeV2Only::class)
object PrivateDemo {
    @JvmStatic
    fun main(args: Array<String>) {
        val mode = args.firstOrNull()?.lowercase() ?: "off"
        require(mode in listOf("off", "future", "recent", "android"))
        val profile = when (args.getOrNull(if (mode == "android") 2 else 1)) {
            null, "v2" -> MessageProfile.HYBRID
            "v3" -> MessageProfile.COMPOSITE
            else -> error("Use v2 or v3")
        }
        withReviewPort(true) { profiles, port ->
            fun connect(index: Int) = ReviewIdentity(profiles.copyOfRange(index * 144, (index + 1) * 144)).use {
                WsspReviewClient.connect(it, WsspReviewClient.loopback(port))
            }
            connect(0).use { phoneSession ->
                connect(1).use { contactSession ->
                    val phone = PrivateMessenger.primary(phoneSession, profile)
                    val friend = PrivateMessenger.primary(contactSession, profile)
                    val signatures = if (profile.composite) "ML-DSA-65 and Ed25519" else "Ed25519"
                    println("Message keys    Hybrid ML-KEM-768 + X25519, with $signatures signatures.")
                    // Simulate a direct exchange of verified account codes.
                    phone.trustContact(friend.accountCode)
                    friend.trustContact(phone.accountCode)
                    val old = WsspReviewHandshake.random(24).code()
                    friend.send(phone.accountCode, old)
                    check(phone.sync() == 1 && phone.messages().single().text == old)
                    println("Private chat    One encrypted message reached the phone.")
                    when (mode) {
                        "off" -> {
                            check(!phone.syncEnabled && phone.linkedDevices.isEmpty())
                            println("Device sync     Off. No companion received a copy.")
                        }
                        "android" -> android(args[1], port, profiles.copyOfRange(288, 432), phoneSession, phone, friend, old)
                        else -> connect(2).use { session ->
                            val linked = PrivateMessenger.companionDevice(session, profile)
                            val share = mode == "recent"
                            val invite = phone.createInvitationQr()
                            val scan = ReviewQrFrame.scan(linked, ReviewQrFrame.pack(invite))
                            val response = linked.replyToInvitation(scan, invite.displayCode, share)
                            val review = ReviewQrFrame.scan(phone, ReviewQrFrame.pack(response))
                            val id = phone.approveScannedDevice(review, response.displayCode, share)
                            println("Device pairing  Both QR proofs verified (${invite.frameCount} frames each) with simulated user confirmation.")
                            linked.finishLink()
                            linked.trustContact(friend.accountCode)
                            if (share) check(phone.transferApprovedHistory(id) == 1)
                            friend.send(phone.accountCode, "new test message")
                            check(linked.sync() == if (share) 2 else 1)
                            check(linked.messages().any { it.text == old } == share)
                            check(linked.messages().any { it.text == "new test message" })
                            println("Device sync     On. The approved laptop received the new message.")
                            println("Past messages   " + if (share) "One earlier message transferred." else "Kept on the phone.")
                            linked.send(friend.accountCode, "reply from laptop")
                            check(friend.sync() == 1 && phone.sync() == 2)
                            println("Reply           Delivered to the contact and synced to the phone.")
                            phone.disableSync()
                            friend.send(phone.accountCode, "phone only")
                            check(phone.sync() == 1 && runCatching { linked.sync() }.isFailure)
                            println("Device sync     Off again. The unlinked laptop was denied access.")
                            linked.close()
                        }
                    }
                    phone.close()
                    friend.close()
                }
            }
        }
    }

    // ADB simulates the user's trusted QR exchange. Only public pairing values
    // and synthetic outer transport credentials cross that control channel.
    private fun android(
        serial: String, port: Int, provision: ByteArray, phoneSession: WsspReviewClient,
        phone: PrivateMessenger, friend: PrivateMessenger, old: String,
    ) {
        require(Regex("emulator-[0-9]+").matches(serial))
        val sdk = checkNotNull(System.getenv("ANDROID_HOME"))
        val adb = File(sdk, "platform-tools/" + if (File.separatorChar == '\\') "adb.exe" else "adb")
        fun start(vararg command: String): Process =
            ProcessBuilder(adb.path, "-s", serial, *command).redirectErrorStream(true).start()
        fun command(vararg command: String): String {
            val process = start(*command)
            val result = process.inputStream.bufferedReader().readText().trim()
            check(process.waitFor() == 0) { "ADB operation failed" }
            return result
        }
        check(command("shell", "getprop", "ro.kernel.qemu") == "1")
        val endpoint = "tcp:$port"
        check(endpoint !in command("reverse", "--list").split(Regex("\\s+")))
        command("reverse", endpoint, endpoint)
        try {
            val invite = phone.createInvitationQr()
            val live = WsspReviewHandshake.random(24).code()
            val script = "am instrument -w -r -e class dev.wirepost.prizrak.PrivateDeviceLinkInstrumentedTest" +
                " -e wsspTestPort $port -e wsspTestProfile " + Base64.getEncoder().encodeToString(provision) +
                " -e messageVersion " + phone.profile.version + " -e pairing " + ReviewQrFrame.pack(invite) + " -e primaryCode " + invite.comparison +
                " -e verifiedContact " + friend.accountCode +
                " dev.prizrak.wssp.review.test/androidx.test.runner.AndroidJUnitRunner\n"
            provision.fill(0)
            val run = start("shell", "-T", "sh")
            try {
                run.outputStream.bufferedWriter().use { it.write(script) }
                CompletableFuture.runAsync {
                    var approved: String? = null
                    var transferred = false
                    var passed = false
                    run.inputStream.bufferedReader().useLines { lines ->
                        for (line in lines) {
                            when {
                                line.startsWith("INSTRUMENTATION_STATUS: linkRequest=") -> {
                                    val parts = line.substringAfter('=').trim().split('.')
                                    require(parts.size == 2 && approved == null)
                                    val scanned = ReviewQrFrame.scan(phone, parts[0])
                                    approved = phone.approveScannedDevice(scanned, parts[1], shareHistory = true)
                                    println("Device sync     Android device approved by the primary.")
                                }
                                line.startsWith("INSTRUMENTATION_STATUS: linkReady=yes") -> {
                                    check(!transferred && phone.transferApprovedHistory(checkNotNull(approved)) == 1)
                                    phoneSession.close()
                                    friend.send(phone.accountCode, live)
                                    transferred = true
                                    println("Device sync     Sent new message with primary transport offline.")
                                }
                                line.startsWith("INSTRUMENTATION_STATUS: stack=") ->
                                    println("Android test exception " + line.substringAfter('=').substringBefore(':').take(100))
                                line.startsWith("INSTRUMENTATION_STATUS_CODE: -") -> error("Android test failed or skipped")
                                line.startsWith("OK (1 test)") -> passed = true
                            }
                        }
                    }
                    check(transferred && passed && run.waitFor() == 0)
                }.get(150, TimeUnit.SECONDS)
            } finally {
                if (run.isAlive) run.destroyForcibly().waitFor()
            }
            val expected = digest((old + live).toByteArray()).code()
            check(friend.sync() == 1 && friend.messages().last { it.from == phone.accountCode }.text == expected)
            println("Verified        Android decrypted both random messages and returned the correct encrypted receipt.")
        } finally {
            command("reverse", "--remove", endpoint)
        }
    }
}
