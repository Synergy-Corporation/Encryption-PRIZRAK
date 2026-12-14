# Private messaging verification

14 December 2026 · Windows host and Android 16 emulator · Synthetic data

**Android decrypted an approved history transfer and a new message with
the primary disconnected.** It rotated its transport keys and returned an
encrypted receipt that the independent desktop client verified. The test
controller transferred public pairing information and fake transport
credentials. The inner decryption keys were generated separately on the
desktop and Android runtimes.

## Checks on the Wirepost reference implementation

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

## Checks on the content boundary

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

## Consent and failure cases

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

## Limits

These results cover the [review profile](private-sync.md). Independent
cryptographic review is still outstanding. The relay sees metadata and can suppress deliveries.
An unseen removal may be delayed by a malicious relay until the signed list
expires. The project has no durable device vault, trusted contact directory,
real QR interface, recovery flow or protection against a compromised device.
Message keys and chat history do not survive process loss. All messaging
tests used synthetic accounts and loopback traffic.
