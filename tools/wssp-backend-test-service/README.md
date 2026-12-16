# PRIZRAK loopback relay

This test server delivers independently encrypted copies. Kotlin clients
generate the account, signing and one-use decryption keys. Node only receives
public keys, signed metadata and ciphertext for the private conversation.
The outer WSSP-v1 session terminates here and is separate from the inner keys.

## Commands

From this directory, use Node 24 for the relay tests. The demo also needs
the JDK and Android build tools described in the [workspace guide](../../README.md).

```powershell
npm test
npm start
npm start -- Future
npm start -- Recent
```

No npm install is needed. The demo uses a local JVM to run the clients and
a separate Node child for relay traffic. Each run uses fresh synthetic
credentials and an ephemeral loopback port. No public listener is created.

| Binary POST path | Behaviour |
| --- | --- |
| `/v1/wssp/handshake/client-hello` | Checks the hello and signs both messages. |
| `/v1/wssp/handshake/client-finish` | Authenticates the synthetic transport enrolment. |
| `/v1/wssp/private-sync` | Processes signed device lists, public key offers, opaque copies and receipts. |
| `/v1/wssp/key-update-test` | Rotates transport keys. No private message material is transferred. |

The old `/v1/wssp/secure-rpc-test` echo is restricted to a separate
`diagnosticEcho: true` fixture for transport tests. The private relay and
the echo handler cannot be active on the same instance. Private errors never
retry through the echo path. A private request is at most 64 KiB including
its outer header and tag.

The default queue is disposable. For a restart test, the fixture can open a
dedicated encrypted SQLite database with Node 24. Each transaction checks
the sender and every destination before committing the encrypted copies,
retiring their offers and recording the batch digest. The server never has
the inner decryption keys. The controller holds the database key and
synthetic transport enrolments outside the database.

See the [private protocol](../../docs/security/private-sync.md), the
[storage and recovery rules](../../docs/security/device-storage.md)
and the [outer wire format](../../docs/security/wssp-binary-encoding-v2.md).
