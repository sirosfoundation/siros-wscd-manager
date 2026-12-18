# Apple Secure Enclave keys with App Attest assertions

`apple-se` still has no per-key attestation API. Issue #140 instead ports the
assertion pattern proven by go-wallet-backend's WIA instance-key path: an
existing, once-per-install `DCAppAttestService` key asserts over a separately
generated Secure Enclave key's RFC 7638 thumbprint. This is **binding
evidence**, not a claim that App Attest attested that key.

## Availability and assurance

The Secure Enclave key remains usable when App Attest is unavailable, WIA is
disabled, or no App Attest key has been provisioned. The host reports that
expected condition as `Unsupported`, and `attestation_chain()` returns
`Ok(None)`. Other assertion errors remain errors.

App Attest verification is a relying-party/backend operation, just like X.509
chain-to-root validation. This crate produces the evidence but does not claim
to have verified Apple's App Attest environment. Since the assertion does not
prove the Secure Enclave key's hardware residence,
`security_properties().certification` deliberately remains `Unattested`; it
must not be reported as TEE or dedicated-hardware attestation.

## Wire format

For each evidence request the plugin creates a random 32-byte challenge and
computes:

```text
clientDataHash = SHA-256("siros-wscd-apple-se-v1" || challenge || jkt)
```

`jkt` is the generated key's RFC 7638 thumbprint (also its `kid`). The domain
is intentionally distinct from WIA's `siros-instance-key-v1`, preventing an
assertion for one protocol from being replayed as the other. The host calls
`DCAppAttestService.generateAssertion(keyID, clientDataHash)` and returns the
raw assertion and `keyID`.

`AttestationChain` uses `format: Opaque`, an empty `certificates` list, and
`client_data_hash` above. `opaque_attestation` is a UTF-8 JSON envelope:

```json
{
  "type": "apple_app_attest_assertion",
  "version": 1,
  "domain": "base64url(siros-wscd-apple-se-v1)",
  "app_attest_key_id": "base64url(keyID)",
  "assertion": "base64url(raw assertion)",
  "challenge": "base64url(challenge)",
  "key_jwk_thumbprint": "jkt"
}
```

A verifier checks the envelope's type/version/domain, recomputes `jkt` from
the WSCD public JWK, recomputes `clientDataHash`, and verifies the assertion
against the App Attest public key recorded for `app_attest_key_id` at WIA.
Backend assurance policy should use a sibling `kind`/`home` for this WSCD-key
assertion rather than silently treating it as WIA's instance-key assertion.

## Swift host integration

The UniFFI callback gained `assert_key`, so this is a real callable path, not
a placeholder attestation chain. `SystemSecureEnclaveKeyStore` /
`SecureEnclaveWscdCallbackBridge` in siros-sdk-swift must implement it by:

1. loading the installation's existing App Attest `keyID` (or returning
   `Unsupported` if none exists),
2. calling `DCAppAttestService.shared.generateAssertion(keyID,
   clientDataHash: Data(client_data_hash))`,
3. returning `FfiAppAttestAssertion(keyId: keyID, assertion: assertion)`.

That SDK-side implementation and a real-device App Attest/Secure Enclave run
are deployment follow-ups; a Linux CI fake verifies the complete Rust
protocol and evidence construction, not Apple hardware. Empty key IDs or
assertions fail closed.
