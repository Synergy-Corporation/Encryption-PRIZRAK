# Encryption PRIZRAK

PRIZRAK is an experimental end-to-end encryption protocol for **Wirepost
Messenger** by **Synergy Corporation**. This repository contains the protocol
specification, Kotlin reference client, local Node.js relay and reproducible
tests with synthetic accounts.

> [!WARNING]
> This is a research prototype. Use invented messages only. There has been no
> independent security audit. The demos use synthetic identities, simulate
> human verification and have no connection to a live messaging service.

The default v2 message profile combines **ML-KEM-768 and X25519** for
each device and signs with Ed25519. The optional [v3 experiment](docs/security/composite-authentication.md)
adds **ML-DSA-65** and requires both signatures on device lists, pairing
proofs, key offers and message copies. Each profile protects new messages
and approved history. The outer WSSP connection remains classical. A
post-quantum ratchet, identity migration and independent review remain open.

## Delivery and recovery update · 23 December 2026

**Use matching clients and relay.** Update every device before pausing
one. Older clients reject a list containing the new pause flag. The
encrypted device state now writes format 4 and reads formats 2–4.
Older builds cannot reopen a vault once the new client saves it. Use a
fresh disposable test slot. A copy of the vault file alone cannot restore
the Android Keystore key. The message profiles remain unchanged.

- A contact's invalid directory can wait while other chats sync. A
  companion rechecks new contact approvals before discarding a copy.
- A device can keep a pending send for each of up to eight conversations
  or history transfers. Other conversations can continue. A history import
  keeps the existing live record on conflict and imports unrelated records.
- The primary can pause and resume a companion. A paused device misses
  new messages. Its previously queued copies are still available.
- The relay limits each enrolled device to two active sessions. A new
  authenticated connection replaces the oldest one for that device.

See the [local delivery retest](docs/security/private-sync-results.md#delivery-retest)
and [recovery instructions](docs/security/device-storage.md#android-lifecycle).

## Security update · 22 December 2026

This update addresses 13 findings in message delivery, device linking and
recovery. **Update the client and relay together.** The handshake, device
approval and signed key formats have changed. V2 remains the default and
v3 remains opt-in.

- **Inbox delivery.** An unreadable signed message no longer blocks later
  messages. If a sender's device list expires, their message waits encrypted
  while other conversations continue.
- **Access and capacity.** Both accounts must approve each other. The relay
  checks enrolment before reserving handshake space, limits each sender's
  queue usage and accepts fresh one-use keys beyond the old lifetime limit.
- **Device linking.** A new device proves it controls its address. The primary
  can recover from a refused link or an interrupted list update. Removed
  devices retire their keys when they verify the signed removal.
- **History and retries.** Message 8,193 no longer locks the vault. History
  stays on the device by default, and recent transfers use local arrival
  order. A rejected send keeps its original ID so retrying can avoid duplicates.

See [the fixes and test results](docs/security/private-sync-results.md#delivery-and-recovery-verification)
and [how to reopen an older test vault](docs/security/device-storage.md#android-lifecycle).

## How messages reach your devices

The sender encrypts each message separately for every active approved device except itself.
The relay authenticates the outer connection and queues the encrypted copies.
Each recipient verifies the sender's device signature before decrypting
its own copy. The account signing key stays on the primary device.

| Sync choice | What a newly linked device receives |
| --- | --- |
| **Off** (default) | No copies. Only the primary device is registered. |
| **Future** | New incoming and outgoing messages after the owner approves the link. |
| **Recent** | Future messages plus a one-time encrypted transfer of up to 16 earlier messages, with consent on both devices. |

A primary can approve up to four companions. A linked device can send and
receive while the primary is offline and its signed device list is current.
Both primaries must verify the other account before a message can use delivery
keys. Companions check a signed set of approved account codes. One sender
can occupy up to 64 of a device's 128 queue slots. A missing key or full
queue on a required device pauses the whole batch.

On the primary, call `refreshApprovedDevices()` to see which device needs
to sync. After confirming with the owner, `setDevicePaused(route, true)`
allows the remaining devices to continue. Paused devices cannot send
new messages. Sync the companion to refresh its keys, then call
`setDevicePaused(route, false)` on the primary. Messages sent during the
pause are not copied to that device later. **Unlink a lost device.**
Unlinking stops new and queued deliveries.
The removed device retires its local keys when it sees the signed removal.
Previously read messages can still be read offline.

## What stays private

| Item | Who can read it in the prototype |
| --- | --- |
| Message text, original timestamps and history contents | Authorised sender and recipient devices |
| Private identity keys and unused decryption keys | The device that generated them |
| Approved contact codes, device lists, history permissions, pause status, routing, timing and approximate sizes | The relay sees these. Approved contacts receiving a device list also see history permissions and pause status. Local address-book names stay on the device. |

PRIZRAK uses hybrid HPKE with HKDF-SHA-256 and AES-256-GCM for each copy,
plus the selected signatures. The [wire specification](docs/security/private-sync.md)
describes v1 compatibility tests, v2 and the opt-in v3 changes.
An incompatible device blocks the entire send. Contacts must verify account
codes through a separate trusted channel.

Pairing exchanges two signed proofs. Each fits one QR code on v2 and
uses eight QR frames on v3. Both devices display a comparison
code and require a separate decision about earlier messages. The invitation
expires in two minutes. The [Android views](app/src/debug/java/dev/wirepost/prizrak/PairingPanel.kt)
are reusable review components. A host app must supply camera frames and
connect the views to its own screens.

The optional [encrypted Android vault](docs/security/device-storage.md)
keeps identities and chat history across restarts. The test relay can also
keep an encrypted delivery queue across restarts. The standalone desktop
demos still use temporary in-memory clients and a disposable relay.
There is no automatic deletion of chat history by default. A full history
budget pauses new storage and leaves the device open for local cleanup.
For an uncertain submission, use `unconfirmedIds` and `retryPending(id)`.
Automatic retries keep the original encrypted bytes. If a key was spent,
check with the recipient independently before authorising a fresh attempt.
See [pending sends and recovery](docs/security/device-storage.md#android-lifecycle).

Signed device lists expire after 24 hours. Active primaries renew them
in the last six hours. A receiver holds ciphertext from an expired list
until it can verify the sender again. Other contacts can still deliver.
A relay can withhold an update from a sender who has yet to learn about
a removal. That sender could keep
encrypting to a removed device until the old list expires. A compromised
endpoint can also expose its own messages. See the [trust model and limits](docs/security/private-sync.md#limits-and-next-review).

## Try the demo

From PowerShell, open the repository root containing `check.ps1`. The demo
uses Node.js 24.8 or newer in the 24.x line, JDK 21, Android SDK Platform 35 and Build Tools 35.0.0.
Install the Android components with Android Studio's SDK Manager. The script
detects the bundled JDK and the default Windows SDK. For custom locations,
set `JAVA_HOME` and `ANDROID_HOME`. The first build may download dependencies
from Gradle, Google and Maven Central. No npm install is required.

```powershell
.\check.ps1 -Demo Off
.\check.ps1 -Demo Future
.\check.ps1 -Demo Recent
.\check.ps1 -Demo Recent -Composite
```

Each run creates fresh synthetic identities. `-Composite` selects v3
for the demo. The linked demos scan both QR proofs, send a reply from
the companion, unlink it and check subsequent delivery. There is no
automatic upgrade of existing identities.

## Run the checks

```powershell
.\check.ps1
.\check.ps1 -Offline
```

Use `-Offline` once Gradle and the dependencies are cached. The script runs
the Node.js and Kotlin/JVM suites and checks the unsigned release APK. The
release is an empty shell. The protocol, Bouncy Castle, ZXing, test vectors and
internet permission are confined to debug or test builds. The Windows
runner prints the location of its per-checkout build cache.

The default checks run v2 and v3 tests without Go. For an independent
test of both profiles, use Go 1.27 or newer with
`.\check.ps1 -Offline -GoInterop`. A standalone [Go peer](tools/interop/hybrid.go)
uses [crypto/hpke](https://pkg.go.dev/crypto/hpke) and
[crypto/mldsa](https://pkg.go.dev/crypto/mldsa) to open a random
challenge from Kotlin and return an encrypted digest. Both sides verify
signed public offers and addressed ciphertexts. No private key is exchanged.

For a quick relay-only check with Node.js 24, run the following from the
repository root on Windows, macOS or Linux.

```sh
node --test "tools/wssp-backend-test-service/test/*.test.mjs"
```

### Android interoperability

Start a dedicated Android 13 or newer test emulator in Android Studio.
Use its serial number from `adb devices` in the following command.

```powershell
.\check.ps1 -Offline -Emulator emulator-5584
.\check.ps1 -Offline -Emulator emulator-5584 -Composite
```

Choose one command. The second selects v3 for the device tests. The
runner installs the isolated debug and test APKs. It exercises the
transport, QR controls, sequence journal and encrypted vault. It deliberately
stops the test process before and after acknowledgement and restarts the
test relay twice. Android then decrypts an approved history transfer and
a live message with the primary disconnected. A desktop client verifies the
encrypted receipt. ADB carries the test pairing exchange and forwards
loopback traffic. Never supply real credentials. The Android checks use
Bouncy Castle 1.87 for HPKE and signing. API levels 26–32 remain blocked.

## Review the protocol

| Start here | What to look for |
| --- | --- |
| [End-to-end protocol](docs/security/private-sync.md) | Device approval, key ownership, message format and failure cases |
| [Composite authentication](docs/security/composite-authentication.md) | V3 identity verification, signing rules and QR framing |
| [Encrypted storage](docs/security/device-storage.md) | Keystore, recovery after interruption, delivery retention and test instructions |
| [Kotlin client](app/src/debug/java/dev/wirepost/prizrak/PrivateMessenger.kt) and [Node.js relay](tools/wssp-backend-test-service/src/private-relay.mjs) | Where encryption takes place and what the relay receives |
| [Outer transport](docs/security/wssp-binary-encoding-v2.md) and [public test vectors](docs/security/wssp-cross-language-vectors-v2.json) | WSSP-v1 encoding, authentication and key rotation |
| [Verification record](docs/security/private-sync-results.md) and [Android restart checks](docs/security/wssp-sequence-reboot-test.md) | Tests run, results and remaining gaps |
| [Roadmap](ROADMAP.md) and [security policy](SECURITY.md) | Open work and how to report concerns privately |

## Licences

Original code, scripts, executable examples and project-authored test fixtures
use the [Apache License 2.0](LICENSE). Original Markdown documentation and
protocol specifications, including this README, use
[Creative Commons Attribution 4.0 International](docs/LICENSE). For documentation
attribution, credit the PRIZRAK contributors, identify the document, link to
the licence and indicate changes. Third-party material retains its own terms.
See [sources and notices](THIRD_PARTY.md).
