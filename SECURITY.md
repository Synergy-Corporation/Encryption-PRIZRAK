# Reporting security concerns

PRIZRAK is experimental. No version is approved for production messages.
Read the [threat model and limits](docs/security/private-sync.md#limits-and-next-review)
and [verification record](docs/security/private-sync-results.md).

## Report privately

Use [GitHub's private reporting form](https://github.com/Synergy-Corporation/Encryption-PRIZRAK/security/advisories/new)
under **Security → Report a vulnerability**. If the form is unavailable,
ask for a private contact without sharing details of the issue. Keep
vulnerability details out of public issues, pull requests and comments.

Use synthetic data and an isolated test device. Include the commit ID,
runtime and Android API level, what you expected, what you observed and a
minimal reproduction. Explain whether the concern affects confidentiality,
device approval, revocation, duplicate delivery or availability.

Leave out real conversations, credentials, private keys, account codes,
device identifiers and unredacted logs, even in private reports.

## Reproducing the checks

Run `.\check.ps1` from the project root. See the
[setup guide](README.md#run-the-checks) for the optional emulator checks.
The relay and diagnostic echo use separate test configurations.
List any skipped tests. A passing test suite cannot substitute for an
independent security review.
