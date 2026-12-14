# PRIZRAK roadmap

The current [private sync prototype](docs/security/private-sync.md) keeps
keys, messages and the relay queue in memory. The following milestones are
planned work. The [test record](docs/security/private-sync-results.md)
describes the build that exists today.

## 1. Keep device identity and messages across restarts

Protect a local database key with [Android Keystore](https://developer.android.com/privacy-and-security/keystore).
Encrypt identities, unused recipient keys, verified contacts, device list
versions, messages and pending sends. Commit receipt state and key retirement
together so a crash cannot reuse a consumed key. Re-establish transport
sessions after uncertain shutdowns.

**Acceptance test** — Kill the app before and after receipt acknowledgement,
then reboot. The verified identity survives. Each message appears once.
Corrupt or missing keys must stop a restore. No plaintext backup is created.

## 2. Let people verify and remove devices

Replace simulated pairing with a QR scan and an explicit comparison on both
screens. Show each linked device, its approval time and the history choice.
Keep history opt-in. Make a changed contact key visible before sending.

**Acceptance test** — Two physical devices link, catch up and unlink.
A substituted key, replayed invitation or stale device list must never
silently authorise a new recipient.

## 3. Keep encrypted deliveries across relay failures

Persist encrypted copies, public offers, revocations and retry records with
atomic updates. Review how clients learn of device removals even when a relay
withholds the newest signed list. Document retention and metadata exposure.

**Acceptance test** — Restart the relay during a multi-device send and race
two workers for one public offer. No partial delivery, duplicate message or
key reuse is accepted. Removed devices stay removed after restart.

## 4. Review before handling live messages

Keep the published specification, reference code, test inputs and known
limitations in sync. Seek independent cryptographic review of the key
lifecycle, pairing, revocation and recovery model.
Compare the prototype with established ratcheting protocols. Record findings
and fixes, test physical devices and verify the production TLS boundary
before considering any real accounts.
