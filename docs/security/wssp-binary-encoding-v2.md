# WSSP-v1 binary encoding for the authenticated review build

This describes the **outer transport**. The [private message protocol](private-sync.md)
encrypts message text before it enters these frames. The diagnostic echo
fixture remains separate from the private messaging service.

14 December 2026. The Wirepost Secure Sync Protocol (WSSP) uses version byte 1.
Only the format below is accepted in this experimental build. Both runtimes
use the [same public examples](wssp-cross-language-vectors-v2.json). The JSON
request and response plaintexts in those examples are synthetic inputs to
test the outer codec in isolation. Live private messaging tests use the
binary end-to-end frames and never send those plaintexts to the relay.

WSSP signed, authenticated, and key-schedule inputs must use canonical binary
encoding. Temporary JSON is not allowed for these structures.

## Integer Rules

- All integers are unsigned unless explicitly stated otherwise.
- All multi-byte integers are big-endian.
- Transport component lengths use `uint32_be`. The three CFIN lengths use `uint16_be`.
- Timestamps are Unix epoch milliseconds encoded as `uint64_be`.
- Epochs and local DB key versions stop at 2^31 - 1. Sequences and timestamps stop
  at 2^63 - 1 so Kotlin and Node accept the same nonnegative values. Never wrap.
- All labels and magic values are literal ASCII bytes without a terminator.

## Envelope Header

```text
magic        4 bytes  "WPT1"
version      uint8
cipher_suite uint8
direction    uint8   0=client_to_server, 1=server_to_client
content_type uint8   1=request, 2=response, 3=sync_delta, 4=key_update
flags        uint32_be
session_id   16 bytes
epoch        uint32_be
seq          uint64_be, must be > 0
timestamp_ms uint64_be
msg_id       16 bytes
```

The header occupies 64 bytes.

Flags must be zero. A 16-byte AES-GCM tag follows the ciphertext.
The authenticated data is the exact header followed by SHA-256 of the transport
binding. The nonce is the directional IV XOR the 12-byte epoch and sequence
encoding. Reserve the next sequence before encryption. A rejection does not
authorise the sender to reuse a sequence number. A retry with changed input
needs a new sequence, even when it retains the original message ID.

The loopback profile accepts one outstanding request per client. Replies use
type 2 and echo the request message ID. Requests use type 1 except update
requests, which use type 4. Send and receive counters start at 1 in each epoch.
The server tracks a 4096-entry replay window and maximum forward gap. The client
requires the next response in order. Both reject messages outside 300 seconds.

## Transport Binding

```text
"WIREPOST-TB-v1-LP"
uint32_be(len(method)) || method
uint32_be(len(path))   || path
uint32_be(len(host))   || host
```

Apply these rules before encoding the binding.

- Method is uppercase ASCII letters.
- Path is absolute and is not case-normalized.
- Host is lowercased ASCII/punycode and must not include a port, slash,
  backslash, whitespace, CR, or LF.
- Each component is at most 2048 UTF-8 bytes. The emulator uses a temporary
  ADB reverse tunnel. Both sides use `127.0.0.1` for this test only.

## ClientHello

The canonical client hello is 94 bytes. The HTTP request appends a
mandatory 32-byte admission tag for a total of 126 bytes.

```text
"CHLO"                 4 bytes
version                uint8
cipher_suite           uint8
client_x25519_public   32 bytes
client_nonce           32 bytes
client_time_ms         uint64_be
device_id              16 bytes
```

The synthetic enrolment supplies a random 32-byte proof key outside the
HTTP connection. Before allocating a session, the server matches the
device ID and checks this tag in constant time.

```text
admission = HMAC-SHA256(proof_key, "WIREPOST-ADMISSION-v1" || ClientHello[0:94])
request   = ClientHello[0:94] || admission
```

An untagged hello is rejected. The service remembers an accepted tag
through the end of its timestamp window. Each enrolment has its own
limit of 16 pending handshakes and 64 recent admissions. Only an
authenticated ClientFinish can use one of the 128 active slots.
ClientFinish still requires the registered device key and account proof.
The public transcript vectors cover the canonical hello. The admission
tag is checked separately by the loopback tests.

## ServerHello

```text
"SHLO"                 4 bytes
version                uint8
cipher_suite           uint8
session_id             16 bytes
server_x25519_public   32 bytes
server_nonce           32 bytes
server_time_ms         uint64_be
replay_window_size     uint32_be
server_signing_key_id  uint32_be
hello_expiry_ms        uint64_be
signature              64 bytes
```

The server samples its clock once. The signed and transmitted timestamps must
be identical. The single accepted key ID is 1, pre-provisioned with its
Ed25519 public key by the test runner. The window is 4096. Both client and
server check 120 seconds of handshake clock skew. The pending session expires
120 seconds after the server timestamp. Verify it before sending ClientFinish.

```text
signed = "WIREPOST-SERVERHELLO-v1" || ClientHello[0:94] || ServerHello[0:110]
signature = Ed25519.Sign(server_signing_key, signed)
T = SHA-256(signed)
```

Ranges exclude the end offset. The signed input is exactly 227 bytes including
both magic values, both versions and suites, both times, device ID, session ID,
key shares, nonces, window, key ID and expiry. ServerHello totals 174 bytes.

Both sides use fresh X25519 keys and 32 random nonce bytes. Reject all-zero
agreement results. The proofs below bind the keys to the rest of the handshake.

## Directional key schedule

Concatenate the raw fields in this order. Ranges exclude the end offset.
These keys protect the outer connection only. No message private key is an
input to this calculation.

```text
context = "WIREPOST-HS-v1" || client_x25519_public || server_x25519_public
          || client_nonce || server_nonce || session_id
salt = SHA-256(context)
okm = HKDF-SHA-256(X25519_shared_secret, salt, "WIREPOST session keys v1", 120)
client_write_key = okm[0:32]
server_write_key = okm[32:64]
client_write_iv  = okm[64:76]
server_write_iv  = okm[76:88]
rekey_secret     = okm[88:120]
```

## ClientFinish Plaintext

```text
"CFIN"                     4 bytes
version                    uint8
account_proof_type         uint8      1=refresh_proof, 255=test_only_proof
account_proof_len          uint16_be  1..1024
account_proof              bytes
device_id                  16 bytes
device_key_algorithm       uint8      1=Ed25519
device_public_key_len      uint16_be  must be 32 for Ed25519
device_public_key          32 bytes
device_signature_len       uint16_be  must be 64 for Ed25519
device_signature           64 bytes
requested_scopes           uint32_be  nonzero bitmask
capabilities               uint32_be
local_db_key_version       uint32_be
```

The codec defines the following scope bits.

```text
0x00000001 sync
0x00000002 search
0x00000004 recovery
```

The codec defines the following capability bits.

```text
0x00000001 native_android
0x00000002 offline_queue
```

ClientFinish parsing must reject unknown proof types, unknown device key
algorithms, zero scopes, unsupported scope/capability bits, malformed lengths,
truncated payloads, and trailing bytes. The `255=test_only_proof` value is for
test harnesses only and must not be accepted by production authentication.

The codec can represent proof types 1 and 255. The review server only accepts
type 255, with a pre-registered device and sync scope 1. The runner
creates new test proof keys and key pairs for each transport device.
An HTTP peer cannot register a key. Compare the supplied ID to both the
ClientHello and the enrolment and use the registered public key for verification.

```text
account_proof = HMAC-SHA-256(test_account_key,
    "WIREPOST-ACCOUNT-v1" || T || device_id || device_public_key || uint32_be(requested_scopes))
device_signature = Ed25519.Sign(device_private_key,
    "WIREPOST-DEVICE-v1" || T || CFIN_with_64_zero_signature_bytes)
```

The signature field keeps its length prefix and position. All other bytes
including the account proof, capabilities and local DB version stay unchanged.
The service only activates after all checks pass. A second finish for an active
session fails even with a fresh sequence.

## ServerFinish plaintext

```text
"SFIN" || session_id || uint32_be(granted_scopes) || uint64_be(session_expiry_ms)
       || SHA-256(T || exact_ClientFinish_plaintext)
```

The client checks the whole 64-byte value and the authenticated response header
before exposing a session. The signed expiry is 24 hours after activation.
The relay also retires a session after 30 minutes without a successful
authenticated exchange. Rotation refreshes only the idle timer.
The relay allows 128 active sessions overall and two per enrolled device.
Only a successful finish can replace the oldest active session of that same
device. For example, a phone can reconnect three times immediately after
its initial connection without closing any sessions. The two latest sessions
remain usable. The 30-minute idle timeout imposes no reconnect delay.
A stale client needs a fresh handshake. The separate limits on pending
handshakes and recent admissions still apply.
The server limits traffic per direction to 100,000 envelopes and 1 GiB per epoch.
The in-memory echo harness caps sessions and distinct message IDs. It does
not provide persistent storage or account recovery.

## KeyUpdate plaintext

```text
"KUPD"
new_client_x25519_public 32 bytes
client_nonce             32 bytes
current_epoch            uint32_be
requested_epoch          uint32_be   current_epoch + 1
```

The 76-byte request is followed by a 144-byte response on the same logical
route. The response body and key derivation are defined below.

```text
body = "KUPD" || new_server_x25519_public[32] || server_nonce[32]
       || uint32_be(next_epoch) || uint64_be(server_time_ms)
U = "WIREPOST-REKEY-v1" || session_id || request_msg_id || request || body
reply = body || Ed25519.Sign(server_signing_key, U)
salt = HMAC-SHA-256(previous_rekey_secret, SHA-256(U))
okm = HKDF-SHA-256(new_X25519_shared_secret, salt, "WIREPOST update keys v1", 120)
```

Split the 120 bytes exactly as for the initial handshake. The update request
and response use the **current** directional keys and sequences. The server
seals the response before committing the next epoch and returning the bytes.
It accepts no old traffic after commit. The client allows no concurrent sends
and verifies the response header, tag, exact next epoch, timestamp, server
signature and shared secret before switching. Only fresh keys reset counters.
Loss or any uncertainty closes the client. Start a full new handshake without
an old-key grace period. This custom exchange requires independent review.
