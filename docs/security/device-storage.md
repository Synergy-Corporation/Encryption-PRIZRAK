# Device and relay storage

23 December 2026 · Experimental Wirepost review build

## Where data lives

| Component | Saved state | Purpose |
| --- | --- | --- |
| Android Keystore | One active AES-256 wrapping key per vault, with a second slot during a save | Keep the vault's data key bound to the app installation |
| Android app's no-backup directory | One encrypted device image and an empty writer lock | Read local history offline and resume after a crash |
| Optional SQLite relay | Encrypted records and keyed indexes | Retain signed lists, public offers, opaque deliveries, revocations and retry results |
| Test controller | Synthetic enrolments, relay signing key and optional storage key in memory | Restart the test service with the same identity |
| Desktop demo | Disposable in-memory clients and relay | Exercise the protocol without creating a persistent account |

The relay has no message private keys. It can access routing metadata while
running. Knowing its storage key would expose that metadata and the queued
inner ciphertexts. Independently compromised devices, already saved copies
and a malicious operating system are outside these guarantees.

## Android lifecycle

Use [AndroidPrivateDevice](../../app/src/debug/java/dev/wirepost/prizrak/AndroidPrivateDevice.kt)
from a worker thread. Each slot is an app-local name. Use a random identifier,
never a phone number or email address.

1. Create an endpoint with a fresh slot and a disposable test enrolment.
   Creation refuses an existing file, staging file or wrapping key.
2. Compare account codes over a trusted channel. Both primaries call
   `trustContact` while connected. Use a stable local reference and
   `sendVerified` for address-book sends. Companions verify the primary's
   approved account codes and can assign their own local aliases.
3. Close the endpoint to release the writer lock. After a restart,
   `restore` checks the stored profile and opens the history offline.
   A missing key or invalid image is a hard error. Never replace a failed
   restore with a new identity.
4. Call `reconnect` with the test port. WSSP starts a new handshake. No
   transport session keys, counters or live primary invitations are saved.
   Call `sync` for pending deliveries and key replenishment.
5. Read `unconfirmedIds` and use `unconfirmedMessage(id)` to recover a
   draft locally. A history transfer returns no single message. The outbox
   holds up to eight submissions, one per contact or history destination.
   `retryPending(id)` checks current membership and retries the same bytes.
   The no-argument call selects the oldest item. A changed list allows
   only a receipt lookup. A missing digest leaves delivery uncertain.
6. If an `OfferUnavailableException` persists, check with the recipient
   independently. Use `retryAfterConfirmedNonDelivery(id)` only after that
   check. Never call it automatically. It requires unchanged membership,
   retains the original ID and keeps up to four earlier attempt digests.
   Alternatively, `dismissUnconfirmed(id)` removes just that item and
   returns its draft, if any. This cannot recall an accepted batch.

For device management, fetch `refreshApprovedDevices()` on a worker thread.
The primary reports the latest observed key status, including a warning
in the final day before expiry. A fresh offline restore starts with
unknown status. `PairingPanel.devices` accepts a review callback for pausing
or resuming a device. Ask the owner to confirm before calling
`setDevicePaused(route, paused)`. A pause prevents new sends and deliveries
for that device. It preserves queued copies and does not backfill the gap.
Use `unlink` to retire a device.

The [state codec](../../app/src/debug/java/dev/wirepost/prizrak/DeviceState.kt)
includes the account and device signing keys, unused recipient seeds,
the test enrolment, current message profile, verified contacts, signed lists,
approval times, pending companion request, consent and frozen history
snapshot, ordered message history, local receipt times, last receipt,
deferred encrypted copies, rejection digests, offer serial, pending
publications and bounded outbox. A companion never stores the primary signing key.
The [v3 profile](composite-authentication.md) adds one 32-byte ML-DSA
seed to each local signing identity. Every restore checks the expected
message profile. Internal state format 4 reads formats 2 and 3, treating
the old pending flag as zero or one saved submissions. The next save
writes format 4. Older builds cannot reopen this image. The profile stays fixed. Update both clients
and the relay together. Allow primaries to publish their contact approvals
and each device to sync before sending. Older offers lack signed serials
and cannot receive new traffic. Queued deliveries are processed before
the old pool is replaced. Format 2 records remain readable. They lack
trusted local receipt times and are excluded from new automatic history
selections. An old unresolved pairing proposal has no pending-route field.
The primary can supersede it with `unlink(route)` or `disableSync()`.

The review image has a 36 MiB maximum including space for 1,024 contact
references, signed composite device lists and bounded recovery state.
History uses an 18 MiB byte budget. The default keeps all saved chat
records. If a message would exceed that budget, `HistoryFullException`
leaves the device open and the incoming copy unacknowledged. Free space
with `deleteMessage(senderAccount, messageId)` and sync again. The local
delete cannot recall previously shared messages. An explicit
`setMessageRetention(n)` keeps the latest 1 to 8,192 records and immediately
trims older ones. Passing `null` disables further trimming. The vault still
rewrites the complete snapshot on changes and needs physical-device profiling.

After a verified removal the companion can read saved messages offline.
The next committed image omits its signing key, enrolment, pending sends
and recipient seeds. Previously copied data and a device that never sees
the removal are outside this guarantee.

### Committing an image

[DeviceVault](../../app/src/debug/java/dev/wirepost/prizrak/DeviceVault.kt)
holds a file lock for the lifetime of a writer. A save generates a random
32-byte data key and a new wrapping key in the inactive [Android Keystore](https://developer.android.com/privacy-and-security/keystore)
slot. Both encryptions use AES-256-GCM with separate keys, provider-generated
12-byte IVs, 16-byte tags and the same authenticated five-byte header.

```text
header = "PZV1" || slot[1]
file   = header || wrap_iv[12] || wrapped_data_key[32] || wrap_tag[16]
         || image_iv[12] || encrypted_state || image_tag[16]
```

The endpoint syncs a ciphertext-only staging file, atomically replaces the
image, syncs its directory and retires the previous wrapping key. A failed
write closes the endpoint. The next open authenticates the selected slot
and discards an unused key left by an interrupted save. It never falls back
to a different slot. Replacing the image with an older one after a completed
save fails because its wrapping key has been retired.

An interruption during the replacement can leave either generation before the
caller learns that the operation completed. The protocol orders network actions
around this boundary. This is not a guarantee against rollback of an entire
system, including Keystore state. Keystore hardware protection varies by device.
The [no-backup directory](https://developer.android.com/identity/data/autobackup)
is excluded from Android Auto Backup. Loss of the installation or its keys
can permanently lose the local history. There is no cloud recovery mechanism.

### Interruption rules

| Interruption | Recovery behaviour |
| --- | --- |
| Before an outgoing submission | Save the complete encrypted batch and its local record before sending. |
| After a rejection or lost send reply | Keep the original ID. With unchanged lists, retry the sealed bytes. With changed lists, query only the digest of the original batch. |
| After receiving a message but before acknowledgement | Commit the message, receipt digest and consumed key together. Redelivery repeats the receipt without decrypting twice. |
| After the acknowledgement reaches the relay | The local record already exists. The next sync can continue with the next packet. |
| Partway through a key upload | Query the last upload digest before repeating the saved chunk. Never regenerate a key that the relay may already hold. |
| Lost roster reply | Republish the exact signed device list. The original history choice and snapshot remain bound to the device. |
| Expired pending list or refused new route | Sign a higher version. Exclude an unavailable pending addition and never restore a removed device. |
| A contact directory fails validation | Hold the authenticated ciphertext and reserve its key. Recheck current authorisation on later syncs. |

## Relay recovery

The default Node relay is memory-only. The [optional store](../../tools/wssp-backend-test-service/src/relay-store.mjs)
uses [Node SQLite](https://nodejs.org/api/sqlite.html). A test controller
supplies an absolute database path, an independent random 32-byte key and
an explicit creation flag on first use. Creation uses exclusive file access.
Opening an existing database checks the storage key and never silently
creates a replacement. The controller keeps the key outside the database.
There is no production key manager or persistent transport enrolment service.

HKDF-SHA-256 separates the index and encryption keys with a per-database
salt. HMAC-SHA-256 derives indexes for identifiers. AES-256-GCM encrypts
record values with a fresh random IV and authenticates the record kind and
keyed indexes. Row counts, record kinds, lengths, access patterns and order
can still be visible. Retry digests are limited to 256 per sending route.
Signed removal notices remain available to their specific retired routes.
An acknowledgement removes the delivery from the logical
queue. It cannot guarantee erasure from storage media or prior copies.

A [SQLite transaction](https://www.sqlite.org/lang_transaction.html) takes
the writer lock before validating a submission. All destinations, offer
retirements, history permissions and the retry record commit together.
The relay uses WAL and full synchronisation. A database error aborts the
request so the client retains its pending send. Complete snapshot rollback,
deletion of database records, replication and multi-host failover require
separate controls.

## Reproduce the Android restart checks

Run `.\check.ps1 -Offline -Emulator emulator-5584` on a dedicated emulator
after caching dependencies. Replace the serial with the isolated test AVD's
serial. The test runner deliberately stops its own review app process
at the two receipt boundaries. The controller restarts the private relay
after each stop. It supplies the synthetic enrolment only to the first
Android process. The second send loses its confirmation after the relay
queues it. The sender restores the pending draft and retries the sealed
batch after both restarts. Both accounts must restore, deliver each
message once and exchange a reply. On success the normal run cleans up the disposable test
vaults. The separate reboot run keeps its pair until offline verification.
Test cleanup is confined to the isolated review package.

For a separate full reboot check, repeat the Android tests with the
following command after installing both APKs. This step keeps the disposable
vault for offline verification.

```powershell
$serial = 'emulator-5584'
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$adb = "$env:ANDROID_HOME\platform-tools\adb.exe"
& $adb -s $serial emu avd name
node .\tools\wssp-backend-test-service\support\android.mjs $serial --prepare-reboot --composite
```

Omit `--composite` to test v2. Keep the three flags printed after
`Vault reboot flags`. Restart only the
dedicated emulator without restoring a snapshot or wiping data. After
boot, use the same shell and substitute the printed slot, previous boot
count and profile version. The final test does not need a running relay.

```powershell
$case = 'dev.wirepost.prizrak.AndroidVaultInstrumentedTest#deviceVaultLifecycle'
$runner = 'dev.prizrak.wssp.review.test/androidx.test.runner.AndroidJUnitRunner'
& $adb -s $serial shell am instrument -w -r -e class $case -e vaultPhase reboot -e vaultSlot 'SLOT' -e previousBoot 'COUNT' -e messageVersion 'VERSION' $runner
```

A passing test requires a higher boot count, the original two identities,
three unique messages and exactly two retired recipient keys on the receiver.
