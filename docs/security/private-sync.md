# PRIZRAK private sync protocol

14 December 2026 · Experimental binary profile, revision 1

PRIZRAK is the experimental end-to-end encryption protocol for Wirepost Messenger.
An outer Wirepost Secure Sync Protocol (WSSP-v1) session authenticates each
device to the relay. The client encrypts each message for each approved
device before the message enters this session. Compromising the transport
keys alone does not reveal the inner message keys.

## Who controls the keys

Each primary generates a local Ed25519 account signing key. Its public key is
the account code. Each device, including the primary, independently generates
an Ed25519 signing key and a pool of one-use X25519 key pairs. The relay gets
the public halves. The primary signs its device list. It never sends its
account private key to a companion.

The account code must come from a trusted exchange outside the relay.
`trustContact` requires an explicit code. No server-provided name, password
reset, first lookup or key change can automatically establish trust. The
tests simulate the separate trusted exchange. The test harness also issues
temporary WSSP transport credentials. None of those credentials can be used
as an inner message signing or decryption key.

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

The QR step is an API boundary. There is no camera or production verification
screen. In the Android integration check the test controller carries the
public invitation and response over ADB. A real implementation must never
trust a relay to deliver both the response and its comparison value.

## Delivery

The sender fetches both signed device lists and verifies every available
public key offer. It constructs exactly one copy for every device on both
lists except itself. The relay validates the whole batch, including destination
membership, signatures, current list versions and unused keys, before queuing
anything. A companion can send independently when the primary is offline.

The inner encryption uses [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM
(0x0020, 0x0001, 0x0002). Every recipient copy has a new HPKE encapsulation.
The sender signs the entire addressed ciphertext with its device Ed25519
key. The receiver verifies the signature against the account-signed device
key, then authenticates and decrypts the payload using its own unpublished
private key. The implementation uses Bouncy Castle 1.87 via its
[HPKE API](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/hpke/HPKE.html).

The relay consumes the public offer only when the whole batch commits.
Concurrent senders competing for an offer cannot both commit. A rejected
send can be attempted again with the current list and fresh offers. If a
reply is lost, the client retains the exact sealed batch. `retryPending`
resubmits those bytes without re-encrypting. The relay returns the prior
result for the same batch and rejects a changed batch carrying the same ID.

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

## Relay calls

Each request goes to `POST /v1/wssp/private-sync` inside an authenticated
[WSSP-v1 envelope](wssp-binary-encoding-v2.md). Its body starts with `PZP1`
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

The relay stores opaque copies in memory until acknowledged. It cannot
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
  The prototype does not provide a durable multi-worker transaction log.
- **Key lifetime.** One-use recipient keys limit reuse. The code drops
  references after successful processing. It does not guarantee secure RAM
  erasure or implement Signal's Double Ratchet. [HPKE's forward secrecy
  limits](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7.4) apply
  to retained recipient keys.
- **Local privacy.** Plaintext exists on authorised devices. The prototype
  stores keys and local history only in process memory. There is no recovery,
  durable encrypted vault or backup. Losing the process loses those keys.
  Compromised endpoints and copies saved by recipients are out of scope.
- **Metadata.** The service sees account and device public identifiers,
  membership, history permissions, traffic timing, approximate sizes and
  delivery relationships. This design provides no anonymity.
- **Deployment.** Only synthetic loopback traffic is supported. Keep TLS,
  real enrolment, encrypted device storage, independent security review
  and physical-device interoperability as separate production requirements.
