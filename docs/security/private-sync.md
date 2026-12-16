# PRIZRAK private sync protocol

16 December 2026 · Experimental message profiles

PRIZRAK is the experimental end-to-end encryption protocol for Wirepost Messenger.
An outer Wirepost Secure Sync Protocol (WSSP-v1) session authenticates each
device to the relay. The client encrypts each message for each approved
device before the message enters this session. Compromising the transport
keys alone does not reveal the inner message keys.

## Selecting a message profile

This page specifies the v1 and v2 formats. The [v3 addendum](composite-authentication.md)
defines the complete changes to identity codes, signatures, QR pairing,
key references and storage. The two signature components of a v3 identity
are always checked together.

New endpoints default to **v2**. The [IETF hybrid HPKE draft 05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)
defines the combination of ML-KEM-768 and X25519 used here. An explicit
`MessageProfile.CLASSIC` selection keeps v1 available for compatibility
testing. The relay cannot negotiate a change. Every required device on
both accounts must use the same profile. A missing or incompatible key
blocks the whole send.

| Field | v1 | v2 |
| --- | ---: | ---: |
| HPKE KEM | X25519 (0x0020) | MLKEM768-X25519 (0x647a) |
| Raw recipient public key | 32 bytes | 1,216 bytes |
| Encapsulation | 32 bytes | 1,120 bytes |
| Signed public offer | 96 bytes | 1,280 bytes |
| Maximum offers per upload | 128 | 32 |
| Copy overhead including tag and signature | 160 bytes | 2,432 bytes |

V2 targets the risk of future decryption of traffic recorded today. The
draft can change. Account and device signatures remain Ed25519 and the
outer WSSP-v1 session still uses X25519. This change cannot protect
previously recorded v1 ciphertext.

## Who controls the keys

Each primary generates a local Ed25519 account signing key. Its public key is
the account code. Each device, including the primary, independently generates
an Ed25519 signing key and a pool of one-use HPKE key pairs. The relay gets
the public halves. The primary signs its device list. It never sends its
account private key to a companion.

The account code must come from a trusted exchange outside the relay.
`trustContact` requires an explicit code. No server-provided name, password
reset, first lookup or key change can automatically establish trust. The
tests simulate the separate trusted exchange. The test harness also issues
temporary WSSP transport credentials. None of those credentials can be used
as an inner message signing or decryption key.

For address-book sends, pass a stable local reference to `trustContact`.
The client keeps its hash locally. `contactKeyStatus` distinguishes unseen,
verified and changed keys. `sendVerified` checks the reference before sending
anything. A changed key blocks sending through that reference and cannot
silently replace the old one. The lower-level `send` method addresses an
already trusted account directly.

The product pattern follows [WhatsApp's multi-device design](https://engineering.fb.com/2021/07/14/security/whatsapp-multi-device/).
PRIZRAK implements its own review profile for separately encrypted copies and
optional history transfer. It does not implement Signal sessions or interoperate
with WhatsApp.

## Pairing and consent

1. The primary creates a signed invitation valid for two minutes. It contains
   the verified account code, a fresh random challenge and the current list
   version. A new invitation replaces any pending one. The companion can
   scan when its clock is up to two minutes behind the primary. Only the
   primary approves, checking both its own clock and elapsed time.
2. The companion scans that invitation through a trusted channel. It signs
   the invitation hash, its own transport address, its public signing key and
   whether it requests history.
3. The owner checks the comparison value on the actual companion. The
   primary consumes its invitation on the first approval attempt. It checks
   the response signature, challenge, account, version, expiry, comparison
   value, distinct device keys and history consent.
4. The primary signs an updated list with the new device. A companion cannot
   approve another device. The companion verifies this list before publishing
   its own signed one-use public keys.
5. Future messages now include the companion. Only when both devices have
   explicitly agreed can the primary send one separate encrypted snapshot
   containing up to 16 recent messages from before linking. The companion
   labels these as imported. The primary attests the snapshot. A historical
   sender has not freshly signed the imported record for this new device.

QR text starts with `WIREPOST-LINK:` followed by the canonical base64url
encoding of a signed invitation or reply. The invitation comparison is
the first 16 bytes of SHA-256 over the complete signed invitation. The
response comparison is defined below. Both devices display eight groups
of four hexadecimal digits. Approval times stay on the primary.

The [Android views](../../app/src/debug/java/dev/wirepost/prizrak/PairingPanel.kt)
and [QR decoder](../../app/src/debug/java/dev/wirepost/prizrak/PairingQr.kt)
do not request camera permission. The integration test simulates scanning
and comparing the two screens over ADB. In a live client, obtain the
comparison directly from the other device. A relay must never supply both
the response and its comparison value.

## Delivery

The sender fetches both signed device lists and verifies every available
public key offer. It constructs exactly one copy for every device on both
lists except itself. The relay validates the whole batch, including destination
membership, signatures, current list versions and unused keys, before queuing
anything. A companion can send independently when the primary is offline.

The inner encryption uses [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
base mode with the selected KEM, HKDF-SHA256 (0x0001) and AES-256-GCM
(0x0002). Every recipient copy has a new HPKE encapsulation.
The sender signs the entire addressed ciphertext with its device Ed25519
key. The receiver verifies the signature against the account-signed device
key, then authenticates and decrypts the payload using its own unpublished
private key. The implementation uses Bouncy Castle 1.87 via its
[HPKE API](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/hpke/HPKE.html).

The relay consumes the public offer only when the whole batch commits.
Concurrent senders competing for an offer cannot both commit. A rejected
send can be attempted again with the current list and fresh offers. If a
reply is lost, the client retains the exact sealed batch. `retryPending`
checks both signed device lists again. With unchanged lists it resubmits
those bytes without re-encrypting. The relay returns the prior result for
the same batch and rejects a changed batch carrying the same ID.

If either list has changed, the client requests only the previous batch
digest. A match confirms the relay accepted the original submission.
Otherwise the client pauses. The user can explicitly dismiss that pending
ID after checking with the recipient. This cannot recall a prior submission.
A relay receipt does not prove a device has read a message.

The receiver validates the sender, destination, list versions, signature,
HPKE tag, encoding and duplicate IDs before merging local history and
retiring the device key. A delivery includes the signed sender list from
submission. An older list can authenticate an old packet for disposal only
when a newer verified list has removed its sender. That queued text is
discarded, and newer deliveries can proceed. The receiver acknowledges
the digest of the exact delivery. A lost acknowledgement does not add
the message a second time.
Untrusted ciphertext never falls back to the old echo service.

## Binary layout

The layout below shows v1. For v2 change the final digit in `PZR1`,
`PZI1`, `PZL1`, `PZK1`, `PZB1`, `PZP1` and `PZ-PAIR-1` to 2.
Use `PRIZRAK private message v2` for HPKE info. In the offer, its signature
input and the routing field, use the profile's full public key width.
Apply the corresponding encapsulation width to each copy. All other
fields retain their original widths. Mixing tags or sizes is an error.

All integers below are unsigned big-endian. Positive 64-bit fields stop at
2^63 - 1. Times are Unix milliseconds. Literal labels are ASCII without a
terminator. IDs and public keys are raw bytes. Public codes shown to a user
are canonical base64url without padding. `sized(X)` means a two-byte length
followed by X. All fixed signatures below are 64-byte Ed25519 signatures over
the preceding bytes of that structure unless stated otherwise.

```text
card        = route[16] || device_signing_public[32] || history_permission[1]
roster      = "PZR1" || account_public[32] || version[8] || expiry[8]
              || count[1] || card[count] || account_signature
invitation  = "PZI1" || account_public[32] || challenge[16]
              || current_version[8] || expiry[8] || account_signature
response    = "PZL1" || SHA256(invitation) || requested_card || device_signature
comparison  = first_16_bytes(SHA256("PZ-PAIR-1" || response))
offer       = prekey_public[32] || device_signature_over(
                "PZK1" || account_public[32] || route[16] || prekey_public[32])

header      = "PZB1" || kind[1] || batch_id[16] || sender_account[32]
              || sender_route[16] || sender_version[8]
              || destination_account[32] || destination_version[8]
routing     = destination_route[16] || prekey_public[32]
info        = "PRIZRAK private message v1"
aad         = header || routing
copy        = routing || encapsulation[32] || ciphertext_with_tag
              || device_signature_over(aad || encapsulation || ciphertext_with_tag)
batch       = header || count[1] || sized(copy) repeated count times
delivery    = sized(sender_roster_at_submission) || header || copy

record      = message_id[16] || sender_account[32] || destination_account[32]
              || sender_route[16] || original_time[8] || sized(utf8_text)
plaintext   = sized(count[1] || record[count]) || zero_padding_to_multiple_of_256
```

Kind 1 carries one live record with the same ID as the batch. Kind 2 carries a
snapshot between the primary and a single approved companion of the same
account. Only the primary can send this snapshot. Text is 1–2048 UTF-8 bytes.
Original timestamps and archived conversation details are inside encryption.
The transmitted 117-byte header describes the delivery, not the record text.

## V2 known-answer example

Use the public `ikmR` and `ikmE` inputs from
[draft 05, Appendix A.5](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05#appendix-A.5)
in a **test only**. Keep its KEM and KDF, choose AES-256-GCM (0x0002) and
use the v2 HPKE info above. For an independent check, start from the
draft's shared secret and apply the [RFC 9180 base-mode key schedule](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1)
with this new suite ID. Use sequence zero and no PSK.

Use one live record, both list versions equal to 1 and Unix time
1,700,000,000,000 ms. Fill each field with repetitions of a single byte.
Use 0x01 for the message and batch ID, 0x02 for the sender account, 0x03
for the sender route, 0x04 for the destination account and 0x05 for the
destination route. These synthetic account bytes are placeholders used
only when encoding the example. Use the draft's recipient public key in
routing. Encode the literal UTF-8 text `Wirepost public v2 example`.

[PrivateHpkeTest.kt](../../app/src/testDebug/java/dev/wirepost/prizrak/PrivateHpkeTest.kt)
checks the 1,349-byte associated data, 256-byte padded plaintext and
272-byte ciphertext with tag against independently generated SHA-256
digests. It also checks the draft encapsulation and opens the ciphertext.
Live tests always generate new randomness.

For a two-way check of v2 and v3, run `.\check.ps1 -Offline -GoInterop`
with Go 1.27 or newer. The [Kotlin endpoint](../../app/src/testDebug/java/dev/wirepost/prizrak/HybridInterop.kt)
and the [Go test peer](../../tools/interop/hybrid.go) each generate new
signing and HPKE keys. They exchange only signed public offers, public
verification keys and encrypted packets over local pipes. The account and
route placeholders match the example above. The challenge replaces the
example text with a random value. The reply uses ID bytes 0x06 and the
lowercase hexadecimal SHA-256 digest of the padded challenge as its text.
This check isolates the message format and signatures from pairing,
account verification, storage and relay behaviour.

## Relay calls

Each request goes to `POST /v1/wssp/private-sync` inside an authenticated
[WSSP-v1 envelope](wssp-binary-encoding-v2.md). Its body starts with `PZP1` or `PZP2`
and one operation byte. An inner result starts with byte 0 for success or
byte 1 for rejection. Errors contain no message text.

| Operation | Payload | Successful return |
| --- | --- | --- |
| 1 | Signed roster from the original primary | Empty |
| 2 | Pinned account public key | Sized signed roster, then a presence byte and optional signed offer per listed device |
| 3 | One-byte count and signed offers from this device | Empty |
| 4 | Complete encrypted batch | Batch ID |
| 5 | Empty | First addressed delivery or empty |
| 6 | SHA-256 of the entire delivery | Empty |
| 7 | Empty | SHA-256 of the last accepted key upload payload, or empty |
| 8 | 16-byte batch ID scoped to the authenticated sender device | SHA-256 of the previously accepted batch, or empty |

The upload digest covers the count byte and all signed offers. A client
recovering an interrupted upload first asks for the last digest. If it
matches, it continues with the next chunk. Otherwise it retries the same
signed offers. The relay refuses to republish a retired key.

The relay stores opaque copies until acknowledged. It cannot
reconstruct history on demand. It retains a digest of ciphertext batches
for retry handling. The test profile caps a list at five devices, one mailbox
at 128 pending copies, the total at 8,192 committed batches and a device at
8,192 used or available prekeys. Clients replenish their pool of 128 keys
when at most 64 remain after sync. No reusable fallback key exists.

## Limits and next review

- **Device removal.** Unlinking changes the signed list and blocks the removed
  route on the test relay. It cannot erase earlier copies already received.
  Cached versions reject known rollbacks. A dishonest relay can still show
  a previously valid list to a sender who has never seen the removal, until
  expiry. The primary renews a list at least once a day for continued use.
  A production service needs a reviewed freshness and key transparency design.
- **Availability.** A relay can delay, drop or reorder packets, lie about
  delivery and exhaust queues. Authentication failures stop processing.
  The [optional SQLite store](device-storage.md) serialises transactions on
  one host. It cannot guarantee availability or detect a complete database rollback.
- **Key lifetime.** One-use recipient keys limit reuse. The code drops
  references after successful processing. It does not guarantee secure RAM
  erasure or implement Signal's Double Ratchet. [HPKE's forward secrecy
  limits](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7.4) apply
  to retained recipient keys.
- **Local privacy.** Plaintext exists on authorised devices. Android can
  [checkpoint encrypted device state](device-storage.md). The temporary
  desktop demos lose local state when closed. There is no cloud restore.
  Compromised endpoints and copies saved by recipients are out of scope.
- **Metadata.** The service sees account and device public identifiers,
  membership, history permissions, traffic timing, approximate sizes and
  delivery relationships. This design provides no anonymity.
- **Deployment.** Only synthetic loopback traffic is supported. Keep TLS,
  real enrolment, storage review, independent cryptographic review
  and physical-device interoperability as separate production requirements.
