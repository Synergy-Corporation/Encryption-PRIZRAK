# Private messaging verification

## Hybrid profile and encrypted restart tests

15 December 2026 · Local development build · Synthetic accounts only

The current implementation defaults to hybrid ML-KEM-768 and X25519 for
every addressed copy. The profile is pinned across restarts. Account and
device signatures are still Ed25519. The outer WSSP-v1 handshake and key
updates are still classical. These results do not establish production
readiness, full post-quantum security or protection of a compromised device.

| Suite | Passed | Scope |
| --- | ---: | --- |
| Node.js | 31 | Transport, vectors, delivery, SQLite restart, concurrent writers and rollback on failed commits |
| Kotlin/JVM | 111 | Existing v1 checks, QR pairing, hybrid keys, message and receipt recovery, pinning and signature sizing |
| Android | 20 | Provider, three QR panel checks, three transport tests, nine journal checks, three vault phases and one Android-to-desktop exchange |

All 162 checks passed with no skips. The two deliberate Android process
exits, full reboot check and Go exchanges are outside those totals.
The test host used Node.js 24.15.0, JDK 21,
Gradle 8.13, Bouncy Castle 1.87, ZXing 3.5.4 and an isolated Android 16
API 36.1 x86-64 emulator. One intermediate Node run ended at the service
test file without an assertion or diagnostic. The file passed in isolation
and the complete Node suite passed three consecutive runs, followed by the
full build. The cause of that interruption remains unknown.

An Android run also stopped when the emulator timed out starting the
review app for a journal test. The complete rerun passed the same checks
with no skips, including the separate process that reserved sequence 2.

### Recovery checks

- Two synthetic Android identities were provisioned once. The receiver
  process stopped after saving the first message and before sending its
  receipt. The second process stopped after the relay acknowledged the
  next message. The controller reopened the encrypted relay database
  between processes. Each subsequent connection used a fresh handshake.
- Both endpoints reopened offline with two messages apiece. After a reply
  and a full emulator reboot the endpoints agreed on three unique messages.
  The receiver had retired two one-use keys. Modified ciphertext, an earlier
  vault image and a missing wrapping key all stopped the restore.
- The JVM tests interrupted key uploads and writes on either side of an
  atomic replacement. They rejected a second writer, a different route,
  changed contact keys, an older signed list and an incompatible profile.
  A pending submission survived restart. A new roster forced a digest
  check instead of retransmission to an old device list.
- Two independent SQLite workers competed for one recipient offer. Only one
  succeeded. A forced failure at the final retry-record write left neither
  partial deliveries nor consumed offers. A removed device stayed removed
  after reopening. No test gave the relay a private message key.

See [storage and reproduction instructions](device-storage.md). The desktop
demo uses disposable clients. The persistent Android tests use a device
vault under the app's no-backup directory. These checks cover the review
harness on one emulator. Physical cameras, human verification, background
delivery and recovery on a replacement phone remain untested.

### Pairing and interoperability

An intermittent Android scan failure was reproduced in a local experiment.
The default QR detector missed 14 of 1,024 unscaled images. A second pass
that reads square QR images without perspective detection recovered all 14. The panel
now renders full modules at the display size. The JVM regression test checks
four problem inputs at four sizes and all four orientations. The signature
check rejects an unsigned code even when its pixels are readable.

The Android decoder read signed invitations and replies at 320 and 720 dp.
The review controls blocked approval until the comparison was checked,
left history off by default, and prevented repeat approval after a tap
or cancellation. A companion requesting history could still be granted
future messages only. Denying history survived restart.

The desktop and Android tests passed actual QR pixel data over a trusted
test channel. The Android companion received one authorised earlier
message and a new message with the primary disconnected. It reopened
its encrypted vault offline, checked the two messages and the contact
key, then reconnected and rotated its transport keys before replying.
The desktop verified the encrypted reply against the two random inputs.
This exercises hybrid HPKE with AES-256-GCM in both directions.

The separate `.\check.ps1 -Offline -GoInterop` run used a clean source
copy. [Kotlin](../../app/src/testDebug/java/dev/wirepost/prizrak/HybridInterop.kt)
and the [Go test peer](../../tools/interop/hybrid.go) independently
verified public offer signatures and opened each other's signed packets
with fresh keys. Go rejected a changed associated-data field. Kotlin
verified a digest returned inside the encrypted reply. The check used
the Go 1.27.5 standard library and passed five more times with new
key pairs. It covers the inner message format, without a relay or the
outer handshake.

The desktop demos also passed with sync off, future messages only and
recent history enabled. The release APK contained no protocol code, QR
library, review provider, test vectors or internet permission.

### Cryptographic checks and size limits

[PrivateHpkeTest.kt](../../app/src/testDebug/java/dev/wirepost/prizrak/PrivateHpkeTest.kt)
matched the public key, encapsulation and first ciphertext in
[IETF draft 05, Appendix A.5](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05#appendix-A.5).
That example uses ChaCha20-Poly1305. For the Wirepost AES-256-GCM case
we also computed the expected hashes independently using Node's HMAC
and AES-GCM APIs. See the [reproduction inputs](private-sync.md#v2-known-answer-example).
The size test encrypted a maximum-size message for nine devices, opened each copy independently
and checked that its consumed key could never be used again. The complete
request was 42,845 bytes. Each hybrid offer upload is at most 41,046 bytes.

[SignatureCandidateTest.kt](../../app/src/testDebug/java/dev/wirepost/prizrak/SignatureCandidateTest.kt)
reproduced public key hashes from three NIST ACVP key-generation examples,
signed synthetic data and rejected a modified message. These are sizing
experiments. No ML-DSA signature is sent by the app. The estimates assume
one additional signature per copy and per offer, leaving all other fields
unchanged. Future key, certificate or proof fields would add overhead.

| Candidate | Signature bytes | Nine-copy request bytes | Maximum offers per 64 KiB request |
| --- | ---: | ---: | ---: |
| Current Ed25519 only | 64 | 42,845 | 51 by size, capped at 32 |
| Additional ML-DSA-44 | 2,420 | 64,625 | 17 |
| Additional ML-DSA-65 | 3,309 | 72,626 | 14 |
| Additional ML-DSA-87 | 4,627 | 84,488 | 11 |

The smallest candidate leaves just 911 bytes for further changes. The
other two exceed the request limit. A reviewed identity and signature
design must preserve all-or-nothing delivery and resist downgrade before
any new signature profile can be enabled. See the [roadmap](../../ROADMAP.md).

## Earlier v1 verification

The remainder of this file records the initial v1 release. Its limitations
and test counts apply to that revision.

14 December 2026 · Windows host and Android 16 emulator · Synthetic data

**Android decrypted an approved history transfer and a new message with
the primary disconnected.** It rotated its transport keys and returned an
encrypted receipt that the independent desktop client verified. The test
controller transferred public pairing information and fake transport
credentials. The inner decryption keys were generated separately on the
desktop and Android runtimes.

### Checks on the Wirepost reference implementation

The command was `.\check.ps1 -Offline -Emulator emulator-5584`. It used Node
24.15.0, JDK 21, Gradle 8.13, Bouncy Castle 1.87 and an isolated API 36.1
x86-64 emulator. The full run completed with no failed or skipped tests.

| Suite | Passed | What it exercised |
| --- | ---: | --- |
| Node | 27 | Relay, transport, datastore and public test vector checks, including key reproducibility |
| Kotlin/JVM | 93 | 20 suites including 13 private messaging scenarios, a published HPKE vector and five transport integration checks |
| Android | 14 | One provider test, three transport exchanges, seven journal checks, two process-restart phases and one real Android-to-JVM private sync exchange |

The unsigned release APK contained no protocol code, Bouncy Castle classes,
test vectors or internet permission. The Android platform-only Ed25519 probe
reported `FailClosedMissingPrimitive`. The debug client explicitly uses
Bouncy Castle for HPKE and Ed25519.

Separately, all three demo modes passed. A [full emulator reboot](wssp-sequence-reboot-test.md)
between reservations 1 and 2 also passed. This checks only the encrypted
sequence journal. Identity keys and messages remain in memory.

### Checks on the content boundary

- The in-process simulation used four independent transport enrolments,
  two accounts and two companions. A linked client sent a message with
  the primary disconnected. On reconnect the primary received the missing
  messages. The three addressed copies had different recipient keys,
  encapsulations and ciphertexts.
- Tests inspected the application frames between the client and WSSP
  transport, the bytes visible to the relay after transport decryption.
  Neither the live test marker nor the history marker appeared. The
  end-to-end profile rejected the legacy echo route.
- The separate Android test used fresh random messages generated on the
  desktop. The host first linked the Android companion using the trusted
  test controller. It sent one item of authorised history, disconnected
  the primary session, then sent a new item from the contact. Android
  returned an encrypted digest of both random values. The contact checked
  the result.
- A separate WebCrypto check reproduced the 227-byte signed handshake,
  verified the signatures and account proof, decrypted both transport
  examples and matched all 120 bytes of the updated key material.
- The HPKE test opens the published base-mode X25519, HKDF-SHA-256,
  AES-256-GCM example and rejects changed additional data or context.
  The source is the [CFRG test set referenced by RFC 9180](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json).

### Consent and failure cases

| Scenario | Observed behaviour |
| --- | --- |
| Default and future-only | No companion is active initially. Linking alone never transfers an earlier message. |
| History approval | Both devices must agree. Of 18 older records, the approved companion received the newest 16 once. A second companion received only the new message. |
| Pairing errors | Wrong comparison, expired, cancelled and repeated requests were rejected. A companion could not authorise a new link. |
| Directory tampering | Modified signing keys, substituted one-use keys, unapproved device lists and a previously observed rollback were rejected before sending. |
| Wrong recipient or altered copy | The local history stayed unchanged. The original valid copy remained readable. |
| Unlinking | The removed route lost queued and future access. Previously read local text remained. Old queued messages from a removed sender did not block later legitimate traffic. |
| Lost acknowledgements | The exact sealed batch could be retried after transport rotation. An interrupted receipt did not duplicate the local record. |
| Offline capacity | An offline companion accumulated 128 copies. The next send stopped for every destination, then resumed once the companion drained and replenished its pool. |

### Limits

These results cover the [review profile](private-sync.md). Independent
cryptographic review is still outstanding. The relay sees metadata and can suppress deliveries.
An unseen removal may be delayed by a malicious relay until the signed list
expires. The project has no durable device vault, trusted contact directory,
real QR interface, recovery flow or protection against a compromised device.
Message keys and chat history do not survive process loss. All messaging
tests used synthetic accounts and loopback traffic.
