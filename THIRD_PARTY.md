# Sources and notices

The project licences cover original PRIZRAK material. Third-party code,
specifications and published test data retain their respective terms.

## Included build tooling

The Gradle 8.13 wrapper consists of `gradlew`, `gradlew.bat` and
`gradle/wrapper/gradle-wrapper.jar`. The scripts retain their copyright
notices. The JAR contains its licence at `META-INF/LICENSE`. Gradle uses
the [Apache License 2.0](LICENSE). Check the wrapper and distribution against
[Gradle's published checksums](https://gradle.org/release-checksums/).

## Dependencies retrieved by the build

[app/build.gradle](app/build.gradle) declares the Android and Kotlin plugins,
JUnit, AndroidX Test, Kotlin serialization and Bouncy Castle. Dependency
archives, SDKs and APKs are excluded from this repository. Anyone preparing
a binary distribution should review its complete dependency notices.
The debug client uses [Bouncy Castle](https://www.bouncycastle.org/licence.html)
for HPKE and Ed25519. [ZXing Core 3.5.4](https://github.com/zxing/zxing/releases/tag/zxing-3.5.4)
handles QR encoding and scanning in debug builds under its
[Apache 2.0 licence](https://github.com/zxing/zxing/blob/zxing-3.5.4/LICENSE).
Node uses its built-in crypto and SQLite APIs.
The optional [interoperability peer](tools/interop/hybrid.go) uses the Go
standard library, including [crypto/hpke](https://pkg.go.dev/crypto/hpke)
and [crypto/mldsa](https://pkg.go.dev/crypto/mldsa).
Neither the Go toolchain nor the compiled test peer ships with the source.

## Public test data

- The [composite verification fixture](tools/wssp-backend-test-service/test/data/rfc10073-ml-dsa-65-ed25519.json)
  contains the message, context, public key and two public signatures
  for `id-MLDSA65-Ed25519-SHA512` from [RFC 10073, Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E).
  Copyright © 2026 IETF Trust and the persons identified as the document
  authors. See the [Revised BSD licence](tools/wssp-backend-test-service/test/data/LICENSE)
  and [IETF terms](https://trustee.ietf.org/license-info/).
  The original certificate and all private-key fields are omitted.

- The initial X25519 scalars and shared secret in the [transport examples](docs/security/wssp-cross-language-vectors-v2.json)
  come from [RFC 7748, section 6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1).
  These include the values named `client_private` and `server_private`.
- [PrivateHpkeTest.kt](app/src/testDebug/java/dev/wirepost/prizrak/PrivateHpkeTest.kt)
  uses a published [CFRG test vector](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json)
  referenced by [RFC 9180, Appendix A](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A).
  The selected identifiers are mode 0, KEM 32, KDF 1 and AEAD 2.
- The transport example's write keys, IVs and rekey secret follow the
  [documented key schedule](docs/security/wssp-binary-encoding-v2.md#directional-key-schedule)
  from the public RFC 7748 inputs. Its proof key is the SHA-256 digest of the
  ASCII text `WSSP public fixture only`.
- The hybrid check in [PrivateHpkeTest.kt](app/src/testDebug/java/dev/wirepost/prizrak/PrivateHpkeTest.kt)
  uses public derivation inputs and SHA-256 digests of the recipient key,
  encapsulation and first ciphertext in [IETF HPKE PQ draft 05, Appendix A.5](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05#appendix-A.5).
  The draft example uses ChaCha20-Poly1305. Wirepost exercises AES-256-GCM
  separately in the endpoint and interoperability tests.
- [SignatureCandidateTest.kt](app/src/testDebug/java/dev/wirepost/prizrak/SignatureCandidateTest.kt)
  checks public [NIST ACVP key-generation inputs and outputs](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204)
  for test cases 1, 26 and 51. Only public test inputs and hashes of public
  outputs appear in the code. These examples are confined to a JVM test.
- The signing and rotation examples use predictable test inputs. The
  [vector tests](tools/wssp-backend-test-service/test/vectors.test.mjs)
  reconstruct the key pairs and the rotation shared secret from public
  labels, using [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html)
  key encodings. No account credentials are required to reproduce them.

**All of these values are public.** Never use them in a live application.
The demo creates fresh random keys separately from the examples.

The [private sync specification](docs/security/private-sync.md) credits
the multi-device design reference and identifies the wire format used here.
