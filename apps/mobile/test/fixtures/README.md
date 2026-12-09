# TLS test fixture

These files are a **throw-away test certificate and test private key** for the
local TLS server in `../pinned_tls_test.dart`.

- They are not used by the Flutter application.
- They are not used by the Rust service.
- They are not an Apple signing certificate or a production secret.
- Do not reuse this key for any service or real deployment.

The test uses the certificate only to prove that the Dart client accepts the
correct SHA-256 certificate pin and refuses a different pin.
