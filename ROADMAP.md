# PRIZRAK roadmap

**Wirepost's goal is post-quantum end-to-end encryption.** The local
[review build](docs/security/private-sync.md) now uses hybrid ML-KEM-768
and X25519 by default for each encrypted copy. An opt-in [v3 profile](docs/security/composite-authentication.md)
also requires ML-DSA-65 and Ed25519. The outer transport and
post-compromise recovery still need separate work. See the
[verification record](docs/security/private-sync-results.md) for scope.

Next, design how existing contacts can verify a new composite identity
without trusting a relay or accepting an automatic fallback. Test a
lost primary, an offline companion and a withheld removal. A live
rollout requires independent review.

## 1. Keep device identity and messages across restarts

**Implemented in the Android prototype.** The [device vault](docs/security/device-storage.md)
persists identities, an exact message profile, trusted contacts, unused
keys, approvals, messages and retry state. History has a byte budget and
optional retention. Profile storage costs on hardware, evaluate encrypted
per-record storage and review the lost-device policy.

[Android Keystore](https://developer.android.com/privacy-and-security/keystore)
protects each snapshot key. The receipt and retirement of the message key
commit together. Each reconnection starts a fresh transport session.

**Acceptance test** — Kill the app before and after receipt acknowledgement,
then reboot. The verified identity survives. Each message appears once.
Corrupt or missing keys must stop a restore. No plaintext backup is created.

## 2. Let people verify and remove devices

**Partly implemented.** Signed QR frames, reusable Android review panels,
contact key checks, local approval times and unlinking are available. The
emulator simulates the camera and human decisions. The next step is wiring
the panels to a real camera and testing two physical devices.

Require the user to compare both screens. Keep history opt-in and show a
clear warning when a contact key changes. Plan a separate, trusted process
for replacing a lost identity.

**Acceptance test** — Two physical devices link, catch up and unlink.
A substituted key, replayed invitation or stale device list must never
silently authorise a new recipient.

## 3. Keep encrypted deliveries across relay failures

**Implemented for a single-host test relay.** The optional encrypted
SQLite store handles atomic submissions, linked-device removal and
retries across restarts. Review production key custody, retention,
missing records, complete database rollback and multi-host failover.

Review how clients learn of removals when a relay withholds a newer signed
list. The relay keeps 256 recent receipts per sender route. Define a
retention policy for unacknowledged copies and removal notices.

**Acceptance test** — Restart the relay during a multi-device send and race
two workers for one public offer. No partial delivery, duplicate message or
key reuse is accepted. Removed devices stay removed after restart.

## 4. Protect messages against future quantum attacks

**Hybrid message encryption is in the prototype.** The device profile is
pinned in encrypted storage and signed device lists. V2 uses four chunks
of 32 offers for an empty key pool. V1 remains an explicit compatibility
choice. There is no automatic downgrade or migration of old identities.
V3 signs each proof and encrypted copy using the composite algorithm
from [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html). It uses
new identities and ten upload chunks. Account migration, WSSP upgrades
and ratcheting remain open.

Prioritise the risk that someone records encrypted traffic now and decrypts
it later. Protect every copy, including messages synced to the sender's own
devices and history transfers approved by both devices. An upgrade cannot
protect copies an observer has already recorded.

- **Message encryption.** Track revisions to the [IETF hybrid HPKE draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)
  combining X25519 with [ML-KEM-768](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf).
  Keep the [two-way Go interoperability check](tools/interop/hybrid.go)
  passing as the draft evolves. Review the outer WSSP handshake and key
  rotation separately.
- **Device trust.** Authenticate each device's supported algorithms and the
  chosen version. Preserve the agreed minimum protection across restarts.
  If any required device lacks a valid hybrid key, pause the whole send and
  identify the device that needs attention. Never silently downgrade.
- **Signatures.** Review the [ML-DSA](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf)
  integration, key custody and contact verification. Test the eight-frame
  QR exchange on two physical devices and measure the cost of signing 128
  offers. Define a separate approval process for replacing an identity.
- **Key renewal.** Compare the current one-use key design with
  [Signal's Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/).
  Test how past messages stay protected and when a conversation regains
  confidentiality after an attacker loses access to a device.

**Sync constraint** — With the draft's 1,216-byte public keys, the current
128-key pool needs 152 KiB before signatures. V2 uploads use 41,558 bytes.
V3 uploads use up to 64,556 bytes. A 48-byte reference to the already
verified recipient key keeps a nine-copy v3 message at 62,114 bytes
including WSSP overhead. Profile latency and memory on physical devices
and desktop before setting production limits.

**Acceptance test** — Publish interoperable test vectors. Verify live and
offline delivery, history consent and unlinking across Android and desktop.
Simulate an older companion, stripped capabilities, a replayed device list
after restart and an interrupted key upload. Verify no weaker copy is sent
and no one-use key is reused.

## 5. Review before handling live messages

Keep the published specification, reference code, test inputs and known
limitations in sync. Seek independent cryptographic review of pairing,
revocation, recovery and the post-quantum migration. Document the guarantees
for message confidentiality, authentication and key renewal separately.
Record findings and fixes, test physical devices and verify the production
TLS boundary before considering any real accounts.
