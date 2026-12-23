# Private messaging verification

## Delivery retest

23 December 2026 · Review branch based on `5fc8b6a` · Synthetic accounts only

The client, relay and test fixtures ran on loopback. The new checks assert
successful recovery and verify that earlier safeguards still apply.

| Area | Observed result |
| --- | --- |
| Contact directory | A future list, a future offer and a truncated directory delayed only the affected sender. Other messages arrived. The waiting copy survived restart and arrived once. Transport and vault failures prevented acknowledgement. |
| Dormant device | An expired offer did not hide a later valid offer on either relay store. A primary-signed pause allowed phone delivery, preserved older queued copies and blocked new submissions to and from the companion. Resume required a fresh key. |
| Concurrent sends | Two overlapping senders delivered once each. A forced offer collision preserved the draft and allowed another conversation to continue. The outbox survived restart with eight entries. An earlier receipt confirmed an interrupted replacement. |
| Contact approval | Approvals changing during polling preserved both incoming and sent copies. A failed contact refresh retained the key and the original delivery. |
| Transport sessions | A phone connected and immediately reconnected three times without closing any session. All four handshakes succeeded. The newest two sessions remained usable and the oldest two were retired. A failed finish evicted no session. A separate 130-reconnect run left another device connected. |
| History | A live record won a conflict. Five unrelated entries imported once, the conflict remained visible after restart and a second transfer was refused. |

The local Windows runner used `./check.ps1 -Offline -GoInterop -Composite`.
Node.js 24.15.0 passed 48 checks including the additional reconnect case.
JDK 21 passed 150 JVM checks in 24 suites
with no failures or skips. The release APK boundary check passed.
The Kotlin and Go 1.27.5 peers exchanged v2 and v3 messages in both
directions. The desktop Off, Future and Recent demos passed on both
profiles. Separate supplied regression suites passed 12 Kotlin and three
Node checks covering the earlier 13 cases. They remain outside this repository.

The [reconnect test](../../tools/wssp-backend-test-service/test/service.test.mjs)
keeps the clock fixed throughout. The 30-minute idle timeout is for cleanup.
There is no waiting period after a successful reconnect. The separate
admission limits and 24-hour session lifetime still apply.

On a dedicated Android 16 emulator (API 36), each profile passed 22
component checks. These included device management at 320 and 720 dp,
recovery of a pending send after a lost reply, app interruptions on
either side of acknowledgement, two relay restarts and signed device
removal. The two deliberate process exits are excluded from the count.
Both profiles also passed the desktop-to-Android message exchange and
offline vault and sequence journal checks across a full emulator reboot.
The boot counter advanced from 16 to 17 for v2 and 17 to 18 for v3.

The emulator's platform-only provider check returned
`FailClosedMissingPrimitive`. The debug build used its explicitly selected
Bouncy Castle provider. Android debug lint completed with zero errors and
eight warnings for SDK versions, backup rules, the harness icon and QR text.
No physical device or live account was involved.

These are local implementation tests. They do not establish production
readiness or replace an independent security review. Earlier results below
describe earlier builds.

## Delivery and recovery verification

22 December 2026 · Local reference builds · Synthetic identities and messages

The [client](../../app/src/debug/java/dev/wirepost/prizrak/PrivateMessenger.kt)
and [relay](../../tools/wssp-backend-test-service/src/private-relay.mjs)
were checked together. Earlier measurements below describe older builds.
The admission tag and signed key metadata require matching versions.

| Checks | Result |
| --- | --- |
| Node.js 24.15.0 | 41 passed, including memory and encrypted SQLite relay tests |
| Kotlin/JVM on JDK 21 | 137 passed in 24 suites, with no failures or skips |
| Go 1.27.5 and Kotlin | Both directions passed with v2 and v3 signed offers and encrypted copies |
| Desktop sync | Off, Future and Recent passed for both profiles |
| Android API 36 emulator | Both profiles passed 21 component checks, the desktop exchange and a separate offline reboot check |
| Release APK | The release boundary check found no review code, test assets or internet permission |

The Windows command was `./check.ps1 -Offline -GoInterop -Composite`.
The remaining desktop modes ran through `PrivateDemo`. Android used
the [isolated test bridge](../../tools/wssp-backend-test-service/support/android.mjs)
with `--prepare-reboot` for each profile and the [offline vault check](device-storage.md#reproduce-the-android-restart-checks).
The Android count excludes the deliberate exits on either side of receipt
acknowledgement. Each profile recovered after both exits and two relay restarts.

### Regression coverage

| Finding | Observed behaviour |
| --- | --- |
| V1 and V6 | Unapproved accounts could neither claim offers nor submit a batch. Companions verified the primary's contact list. A second sender could deliver after the first reached its 64-copy quota. |
| V2 | A signed unreadable delivery and a conflicting ID left history intact. The next valid copy arrived. An altered outer signature preserved the genuine copy and key for retry. |
| V3 | Waiting ciphertext survived restart and key renewal. Other contacts delivered while the sender list was expired. A full deferral buffer postponed the extra copy without losing it. |
| V4 and V5 | Retired or superseded pairings left the primary usable. An expired publication recovered at a higher revision. A format 2 vault could remove an unfinished link and receive again. |
| V7 | Record 8,193 survived restart with every earlier record. At the byte limit the device stayed open and retained the waiting delivery until space was freed. |
| V8 | A new route required its own authenticated transport and matching device-signed claim. A different account or expired claim was rejected. |
| V9 | After 8,193 deliveries, the relay accepted fresh offers and a different sender. Old signed offers and old ciphertext remained unusable after receipt eviction. |
| V10 | Unauthenticated and repeated hellos failed admission. Filling the per-device pending allowance left an active session usable. |
| V11 | Future sender timestamps could not displace newer local arrivals from the 16-record transfer. |
| V12 | Signed removal survived restart. The Android vault held no enrolment, signing key or unused recipient keys for the removed device. |
| V13 | A false rejection survived restart as an unconfirmed send. Retrying preserved the original ID and ciphertext. The recipient saw one message. |

See the [vault tests](../../app/src/testDebug/java/dev/wirepost/prizrak/DeviceVaultTest.kt),
[queue tests](../../app/src/testDebug/java/dev/wirepost/prizrak/PrivateMessengerTest.kt),
[relay tests](../../tools/wssp-backend-test-service/test/private-relay.test.mjs)
and [transport tests](../../tools/wssp-backend-test-service/test/service.test.mjs).
A full v3 upload now uses 64,556 of 65,536 HTTP bytes. A nine-copy
submission still uses 62,114 bytes.

These tests do not establish production readiness. A relay can withhold
delivery or a removal notice. The vault still rewrites a complete image.
Physical devices, human verification and an independent cryptographic
review remain outstanding. See the [trust model](private-sync.md#limits-and-next-review).

## Composite authentication verification

16 December 2026 · V3 experiment · Synthetic accounts on loopback only

The opt-in [v3 profile](composite-authentication.md) uses ML-DSA-65 and
Ed25519 together. The default remains v2. Both use ML-KEM-768 with X25519
for message encryption. The outer transport is classical and neither
profile provides continuous post-quantum recovery after compromise.

| Suite | Passed | What was checked |
| --- | ---: | --- |
| Node.js | 34 | RFC vectors, composite signatures, key reuse rejection, atomic submissions and service regression tests |
| Kotlin/JVM | 123 | 24 suites covering all three message profiles, encrypted storage, paired devices, interoperation and recovery |
| Android | 21 | One provider check, four QR panel checks, three transport exchanges, nine journal checks, three vault phases and one Android-to-desktop exchange |

All 178 checks passed without skips. The Android count includes one run
of each test. The second run with v2, deliberate test process exits,
separate offline reboot and Go exchanges are outside that count.
The release APK check found no protocol code, crypto provider, QR library,
review network configuration or internet permission.

### Verification details

- Both Kotlin and Node accepted the two [RFC 10073 verification examples](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E)
  for the selected algorithm. They refused the wrong signing context.
  A changed signing key, a missing signature or an incorrect half of the
  signature failed validation. The v3 roster checks reject reusing either
  component in the same account, even on a correctly signed list.
- The [independent Go peer](../../tools/interop/hybrid.go) and Kotlin
  verified one another's signed offers and encrypted packets in both
  v2 and v3. Each run used new keys. A changed HPKE associated-data input
  was rejected. The verified reply contained a digest of the random
  challenge, with no signing or decryption keys sent across the pipe.
- The [ten-device test](../../app/src/testDebug/java/dev/wirepost/prizrak/CompositeDeliveryTest.kt)
  used two full device lists and an encrypted SQLite relay. A maximum
  message to nine devices used 62,114 bytes. A 14-offer upload used
  64,332 bytes. The maximum 16-record history response used 54,748 bytes.
  Corrupting the ML-DSA or Ed25519 signature on the last addressed copy
  caused rejection. Resubmitting the intact batch delivered once to each
  device. Repeating an approved history transfer was refused.
- Tests interrupted the second key upload, roster publication and message
  submission. Restarting retained the exact signed bytes. An older list,
  older profile or changed contact did not cause a weaker send.
- Android displayed and decoded every frame of both pairing proofs at
  320 and 720 dp. The JVM rejected mixed and altered sequences. An exact
  duplicate did not count twice. The companion reopened its vault and
  verified an approved history record and a new message with the primary
  offline. The desktop verified the composite-signed encrypted reply.
- The device test process stopped before and after receipt acknowledgement.
  The encrypted relay database reopened twice. After a full Android reboot
  without the relay, the two v3 identities agreed on three unique messages.
  Two used recipient keys remained retired. A separate v2 run passed
  on the same APKs.

### Issues found during development

The first seed round trip changed the ML-DSA identity. Bouncy Castle 1.87
retained the input array, which the initial implementation wiped too
early. The key now owns that array until destruction. Five successive
save, load and signing cycles preserved the original key. Another
test found that a malformed Ed25519 point raised an exception during
parsing. The verifier now returns a rejection for that input.

### Reproduction and limits

The test host used Node.js 24.15.0, JDK 21, Gradle 8.13, Bouncy Castle
1.87, ZXing 3.5.4, Go 1.27.5 and an Android 16 API 36.1 x86-64 emulator.
With the build dependencies cached, run the following from the root.

```powershell
.\check.ps1 -Offline -Composite -GoInterop
.\check.ps1 -Offline -Demo Recent -Composite
```

See [Android restart instructions](device-storage.md#reproduce-the-android-restart-checks)
for the isolated emulator tests. The review harness simulates camera
capture, comparison and enrolment. Physical pairing, human verification,
lost-device recovery, migration of existing identities and production
deployment remain untested. Interoperability testing does not replace
an independent cryptographic audit.

## Earlier v2 verification

The next section records [the original v2 reference build](https://github.com/Synergy-Corporation/Encryption-PRIZRAK/commit/1e077c5011df46d7692e29d4fcdb7d4abbf3f74f).
Its test counts and signature limitations apply to that revision.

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
experiments. V2 sends no ML-DSA signatures. The estimates assume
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
