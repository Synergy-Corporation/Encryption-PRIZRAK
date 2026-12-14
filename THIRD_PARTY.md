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
for HPKE and Ed25519. Node uses its built-in crypto APIs.

## Public test data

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
- The signing and rotation examples use predictable test inputs. The
  [vector tests](tools/wssp-backend-test-service/test/vectors.test.mjs)
  reconstruct the key pairs and the rotation shared secret from public
  labels, using [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html)
  key encodings. No account credentials are required to reproduce them.

**All of these values are public.** Never use them in a live application.
The demo creates fresh random keys separately from the examples.

The [private sync specification](docs/security/private-sync.md) credits
the multi-device design reference and identifies the wire format used here.
