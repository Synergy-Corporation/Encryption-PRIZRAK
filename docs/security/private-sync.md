# PRIZRAK private sync protocol

23 December 2026 · Experimental message profiles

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
| Signed public offer | 112 bytes | 1,296 bytes |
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

Both primary devices approve the other account. Each primary publishes a
signed, versioned set of approved account codes. The relay sees these codes
even before a message is sent. It releases offers only to the owner or an
approved peer and checks both approvals again when queuing a live batch.
There is no unverified first-message allowance. Companions verify the
primary's signature, reject rollback and use these codes for incoming
and outgoing copies. They cannot add contacts on the primary's behalf.
When a live delivery refers to an unknown contact, a companion fetches
and verifies the signed set again before rejecting it. An interrupted or
invalid refresh leaves the copy and its key available for another sync.
An interrupted change is retried from the encrypted vault.

For address-book sends, pass a stable local reference to `trustContact`.
The client keeps its hash locally. `contactKeyStatus` distinguishes unseen,
verified and changed keys. `sendVerified` checks the reference before sending
anything. A changed key blocks sending through that reference and cannot
silently replace the old one. The lower-level `send` method addresses an
already trusted account directly. `removeContact(accountCode)` revokes the
grant and removes its local aliases on the primary. Verify the replacement
independently before pinning it. A pending send must be resolved first.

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
   whether it requests history. It separately signs a short-lived claim
   binding the chosen account, list version, route, key and history request.
   Only the authenticated transport for this exact route may submit the
   claim. It carries neither the QR challenge nor the response.
3. The owner checks the comparison value on the actual companion. The
   primary consumes its invitation on the first approval attempt. It checks
   the response signature, challenge, account, version, expiry, comparison
   value, distinct device keys and history consent.
4. The primary signs an updated list with the new device. A companion cannot
   approve another device. The companion verifies this list before publishing
   its own signed one-use public keys. The relay checks the still-live
   claim against the added card. It accepts a lower history permission
   when the primary declined the companion's request. A previously
   removed route requires a fresh transport enrolment.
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
public key offer. It constructs exactly one copy for every active device on
both lists except itself. The relay validates the whole batch, including destination
membership, signatures, current list versions and unused keys, before queuing
anything. A companion can send independently when the primary is offline.

Only the primary can sign a newer list that pauses an existing companion.
A missing offer or a full queue cannot change membership. A paused device
cannot send new messages or receive new live or history submissions. It
can still drain previously queued copies, refresh its offers and learn
about removal. Resume requires an available offer and a new signed list.
There is no automatic backfill. Unlinking remains the control for a lost
or untrusted device. A pause does not revoke its identity or erase data.

The inner encryption uses [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
base mode with the selected KEM, HKDF-SHA256 (0x0001) and AES-256-GCM
(0x0002). Every recipient copy has a new HPKE encapsulation.
The sender signs the entire addressed ciphertext with its device Ed25519
key. The receiver verifies the signature against the account-signed device
key, then authenticates and decrypts the payload using its own unpublished
private key. The implementation uses Bouncy Castle 1.87 via its
[HPKE API](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/hpke/HPKE.html).

The relay skips expired offers and rotates available offers between
lookups by other devices. A lookup never consumes a live key. Only one
batch can commit against a given offer. The relay consumes the offer
when the whole batch commits. A rejection can falsely report failure
after delivery. Rejection and lost replies therefore retain the original
ID and sealed batch, unless a matching receipt confirms acceptance.
Each device can keep eight pending submissions, one per conversation
or approved history destination. `retryPending(id)` checks both signed
device lists and current approval. With unchanged lists it resubmits
the same bytes. The relay acknowledges an exact retry and rejects a
changed batch for an ID with a stored receipt.

If a list has changed, the client requests only a batch digest. It never
retransmits copies for the old list. A spent or expired offer also
triggers a receipt check. A matching digest confirms relay acceptance
of a known attempt. A missing receipt proves nothing about delivery.
Only after the user independently checks non-delivery may the caller use
`retryAfterConfirmedNonDelivery(id)`. It tries the original bytes first.
A replacement needs an unavailable offer, an empty receipt lookup, the
same signed list versions and current approval. It preserves the original
ID, timestamp, message or approved snapshot and recipient set. Up to four
earlier batch digests remain eligible for confirmation. An incorrect
manual decision can duplicate an already delivered message if both the
receipt and the receiver's local record are gone. A relay receipt does
not prove a device has read a message.

The receiver validates the signed sender list from submission, the
destination, the device signature and the local key reference. It checks
current membership, the HPKE tag, encoding and duplicate IDs before
displaying text. Local acceptance order selects the latest 16 records.
An imported pre-link snapshot precedes live traffic. An original timestamp
over a day away from local receipt is flagged by `timestampSkewed`.

- A signed, correctly addressed but unreadable copy, a conflicting live ID or
  a copy from a removed or unapproved sender retires its key. The last
  32 reject records contain only a delivery digest and reason. No text
  enters history. `recentDeliveryIssues` exposes the reasons.
- For a fully authenticated and decoded history snapshot, the receiver
  keeps its existing record on a sender-account and message-ID conflict,
  records `HISTORY_CONFLICT` and imports the other valid entries together.
  Exact duplicates are ignored. Consent still applies once. Insufficient
  space leaves the transfer unacknowledged for retry.
- A contact's expired, out-of-window, malformed or stale directory holds
  the authenticated ciphertext and key in the local vault. Neither the
  signature rules nor the two-minute future clock tolerance are relaxed.
  `deferredCount` reports these copies. Later syncs require
  fresh authorisation. When 64 deferred slots are occupied, operation 13
  moves additional waiting copies to the end of the relay queue. A poll
  cycle visits a parked delivery at most once.
- The device commits the outcome and SHA-256 receipt together before
  acknowledging the exact delivery. An interrupted acknowledgement
  cannot duplicate the record. A transport or storage failure does not
  authorise skipping a packet. An invalid outer proof or wrong address
  leaves the real delivery and its key intact.

Untrusted ciphertext never falls back to the old echo service.

## Binary layout

The layout below shows v1. For v2 change the final digit in `PZR1`,
`PZI1`, `PZL1`, `PZJ1`, `PZC1`, `PZK1`, `PZB1`, `PZP1` and `PZ-PAIR-1` to 2.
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
card        = route[16] || device_signing_public[32] || device_flags[1]
roster      = "PZR1" || account_public[32] || version[8] || expiry[8]
              || count[1] || card[count] || account_signature
invitation  = "PZI1" || account_public[32] || challenge[16]
              || current_version[8] || expiry[8] || account_signature
response    = "PZL1" || SHA256(invitation) || requested_card || device_signature
claim       = "PZJ1" || account_public[32] || current_version[8] || expiry[8]
              || requested_card || device_signature
contacts    = "PZC1" || account_public[32] || revision[8] || count[2]
              || approved_account_code[32] repeated count times || account_signature
comparison  = first_16_bytes(SHA256("PZ-PAIR-1" || response))
offer_data  = prekey_public[32] || serial[8] || expiry[8]
offer       = offer_data || device_signature_over(
                "PZK1" || account_public[32] || route[16] || offer_data)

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

Device flag bit 0 is history consent. Bit 1 pauses delivery. All other bits
must be zero. A primary card has zero flags. A pairing request or claim
can set only bit 0. Updating a linked device may change bit 1 but must
preserve the route, signing identity and history consent. Clients predating
pause support reject lists with bit 1 set. Update all clients and the relay
before using this flag.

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
byte 1 for rejection. An optional second error byte identifies an expired
or out-of-window list or offer (1), an unavailable device route (2),
missing approval (3), a busy queue (4), or an unavailable one-use key (5).
Errors contain no message text.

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
| 9 | Short-lived device-signed route claim on its own transport | Empty |
| 10 | Primary-signed contact approval set | Empty |
| 11 | Empty | Signed approval set for the caller's own account |
| 12 | Empty | Retire unused offers only while the queue is empty |
| 13 | SHA-256 of the first delivery | Move that delivery to the end without freeing its quota or consuming another offer |

Operation 1 accepts an identical retry or a strictly higher version from
the original primary. After an expiry refusal, the primary signs a higher
revision. A refused pending addition is excluded from the replacement.
An uncertain reply leaves the original signed bytes pending. A removed
route can use operation 2 only for its own account's signed exclusion
with no offers. Even an expired notice can confirm a newer removal.
It cannot authorise a message. The relay never reactivates a retired route.

The upload digest covers the count byte and all signed offers. A client
recovering an interrupted upload first asks for the last digest. If it
matches, it continues with the next chunk. Otherwise it retries the same
signed offers. Device offer serials increase across all uploads and pool
renewals. The relay keeps the highest committed serial per device.
Each offer expires after seven days. A sync after six days refreshes
unused offers once queued copies have been drained. Reserved keys for
deferred ciphertext stay local across that refresh.

The relay stores opaque copies until acknowledged. It cannot
reconstruct history on demand. It retains a digest of ciphertext batches
for the last 256 submissions per sending route. A missing old receipt is
inconclusive. The test profile caps a list at five devices and a mailbox
at 128 pending copies. Each other account can occupy at most 64 per
destination device. Clients replenish their pool of 128 keys when at most
64 available keys remain after sync. No reusable fallback key exists.

## Limits and next review

- **Device removal.** Unlinking changes the signed list and blocks the removed
  route on the test relay. It cannot erase earlier copies already received.
  Cached versions reject known rollbacks. A dishonest relay can still show
  a previously valid list to a sender who has never seen the removal, until
  expiry. A primary renews during sync, sending or invitation creation
  when at most six hours remain. An offline primary cannot renew.
  A production service needs a reviewed freshness and key transparency design.
- **Availability.** A relay can delay, drop or reorder packets, lie about
  delivery and exhaust queues. Transport and outer authentication failures
  stop processing. The limits above bound local buffers and relay queues.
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
  membership, history permissions, approved contact codes, traffic timing,
  approximate sizes and delivery relationships. Approved contacts also see
  the history and pause flags on a signed device list. This design provides no anonymity.
- **Deployment.** Only synthetic loopback traffic is supported. Keep TLS,
  real enrolment, storage review, independent cryptographic review
  and physical-device interoperability as separate production requirements.
