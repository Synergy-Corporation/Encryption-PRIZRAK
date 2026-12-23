# Composite authentication for Wirepost messages

23 December 2026 · Experimental profile v3 · Synthetic endpoints only

V3 requires both ML-DSA-65 and Ed25519 signatures. Each message and history
copy still uses ML-KEM-768 with X25519, HKDF-SHA-256 and AES-256-GCM. The
outer WSSP connection still has classical authentication and key exchange.
This experiment has no continuous post-quantum ratchet or independent audit.

## Choosing an identity

Select `MessageProfile.COMPOSITE` at creation on **every device** in both
accounts. V2 stays the default. The encrypted vault records the exact
profile. A caller must request that same profile when restoring it.
A v2 device cannot join a v3 account. Pairing, directory lookup and
sending have no automatic fallback. A new v3 account requires a fresh
verification by each contact. Existing keys and contact pins are never
silently upgraded.

The primary generates an account signing key. Each device, including
the primary, generates a separate device signing key. Each key consists
of two independent fresh seeds, 32 bytes each. An account code is the
32-byte SHA-256 digest of the ASCII label `PZA3` and the full composite
account public key, in that order. Compare the entire code over a trusted
channel. A self-signed list alone cannot establish a contact's identity.

Every signed list carries the full account key. Its fingerprint must equal
the pinned code. The list identifies each device's verification key,
routing ID, history permission and delivery pause status. Either signing component repeated
within the list, including the account key, invalidates the list.
The primary signs the device list, contact approvals and invitation.
Device keys sign link replies, route claims, numbered recipient key offers
and addressed message copies.

## Signing rules

Use the algorithm `id-MLDSA65-Ed25519-SHA512` from
[RFC 10073, sections 2–4](https://www.rfc-editor.org/rfc/rfc10073.html#section-2)
with [ML-DSA-65](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf). The envelope below
uses raw fixed-size fields. There are no X.509 certificates in this protocol.

| Value | First component | Second component | Total |
| --- | ---: | ---: | ---: |
| Public key | ML-DSA-65, 1,952 B | Ed25519, 32 B | 1,984 B |
| Private seeds in the encrypted vault | ML-DSA-65, 32 B | Ed25519, 32 B | 64 B |
| Signature | ML-DSA-65, 3,309 B | Ed25519, 64 B | 3,373 B |

The application context is the ASCII string `PRIZRAK private signatures v3`.
The RFC algorithm label is `COMPSIG-MLDSA65-Ed25519-SHA512`. The two
components sign the same RFC-defined representative of the complete
protocol input. The label is also the context for pure ML-DSA. Ed25519
uses its ordinary signing operation on that representative. Both checks
must succeed with the exact key and lengths. Verifying one component
alone never authorises a message.

The [client](../../app/src/debug/java/dev/wirepost/prizrak/PrivateIdentity.kt)
uses Bouncy Castle's lightweight APIs. The [relay](../../tools/wssp-backend-test-service/src/composite.mjs)
uses Node's [signature verification API](https://nodejs.org/docs/latest-v24.x/api/crypto.html#cryptoverifyalgorithm-data-key-signature-callback)
with the [RFC 9881 public-key encoding](https://www.rfc-editor.org/rfc/rfc9881.html).
Only endpoints hold signing or decryption secrets. The encrypted
[vault](device-storage.md) includes a device's own signing pair and,
on a primary, its account pair. Bouncy Castle 1.87 retains the ML-DSA
seed supplied at construction. The client gives it a dedicated array,
wipes exported copies and destroys the ML-DSA key when closing. These
steps cannot guarantee erasure of all managed memory.

## Changes to the private wire format

Use the [base layout](private-sync.md#binary-layout) with the following
replacements. All labels are ASCII and all counters are big-endian.
Signatures cover the exact preceding bytes except where explicitly shown.

```text
card       = route[16] || device_public[1984] || device_flags[1]
roster     = "PZR3" || account_code[32] || account_public[1984]
             || version[8] || expiry[8] || count[1] || card[count] || account_signature
invitation = "PZI3" || account_code[32] || account_public[1984]
             || challenge[16] || version[8] || expiry[8] || account_signature
response   = "PZL3" || SHA256(invitation) || requested_card || device_signature
claim      = "PZJ3" || account_code[32] || current_version[8] || expiry[8]
             || requested_card || device_signature
contacts   = "PZC3" || account_code[32] || account_public[1984] || revision[8]
             || count[2] || approved_account_code[32] repeated count times || account_signature
offer_data = hpke_public[1216] || serial[8] || expiry[8]
offer      = offer_data || device_signature_over(
               "PZK3" || account_code[32] || route[16] || offer_data)
reference  = SHA384("PZF3" || hpke_public[1216])
routing    = destination_route[16] || reference[48]
aad        = header || routing
copy       = routing || encapsulation[1120] || ciphertext_with_tag
             || device_signature_over(aad || encapsulation || ciphertext_with_tag)
```

Device flags use the [base layout](private-sync.md#binary-layout). Only
the primary may pause an existing companion in a signed device list.
The 117-byte batch header uses `PZB3`. Relay calls use `PZP3` and the
same [13 operations](private-sync.md#relay-calls). HPKE info is `PRIZRAK private message v3`.
The sender checks the signature on the **full** offer before using that
key for HPKE. Only the routing field uses the compact reference. Both
the HPKE associated data and device signature bind it. The receiver
looks up the corresponding local one-use secret. An authenticated but
unreadable copy retires the key in the same checkpoint as a rejection
record. A reference cannot supply or replace a missing public key.

## Pairing without uploading QR proofs

The 5,425-byte invitation and 5,410-byte reply each exceed one QR symbol.
Encode each complete signed proof as unpadded base64url text. Split the
text into eight consecutive pieces of 920 characters except the shorter
last piece. Encode each QR frame as follows.

```text
WIREPOST-LINK:3/<id>/<index>/<piece>
```

The ID is unpadded base64url of SHA-256 over the complete base64url text.
The index is one digit from 0 to 7. Use one `pairingScan()` collector per
proof. Frames can arrive in any order. An exact repeat adds no progress.
Mixed IDs, changed duplicates and invalid lengths are rejected. After
reassembly, check the ID, signature, profile and applicable challenge
or expiry before showing a confirmation. A checksum alone grants nothing.

Compare all 16 groups of four hexadecimal digits on both screens. For the
invitation, display SHA-256 of the signed binary invitation. For the reply,
display SHA-256 of `PZ-PAIR-3` followed by the signed binary response.
The invitation still expires in two minutes. History needs explicit
consent on both devices. The debug panel advances manually. The Android
bridge passes rendered QR pixels and simulates the human check. Physical
camera performance and human comparison accuracy remain unmeasured.
The companion also submits a separate signed `PZJ3` claim over its own
authenticated connection. The primary still has to approve the QR reply.

## Size budget

The limit is 65,536 bytes per HTTP body. Sizes include the 80-byte outer
WSSP overhead. A complete key pool needs nine uploads of 14 offers and one
of two. An interrupted upload or submission resumes with the stored signed
bytes so a retry cannot generate a different signature for the same batch.

| Operation | Body bytes | Spare bytes |
| --- | ---: | ---: |
| Upload 14 signed offers | 64,556 | 980 |
| Send a 2,048-byte message to nine other devices | 62,114 | 3,422 |
| Return five devices and five offers | 38,528 | 27,008 |
| Return 16 maximum-length history records with a five-device sender list | 54,748 | 10,788 |

The [ten-device test](../../app/src/testDebug/java/dev/wirepost/prizrak/CompositeDeliveryTest.kt)
measures real loopback traffic through the encrypted SQLite fixture.
No message-size reduction or partial fan-out is needed. The relay still
sees identifiers, device relationships, approximate sizes and timing.
Freshness depends on signed list expiry and the newest version already
observed. A relay can withhold a removal from someone who has yet to see it.
A compromised endpoint or copied history still exposes its contents.

See the [verification record](private-sync-results.md) and the
[remaining review work](../../ROADMAP.md).
