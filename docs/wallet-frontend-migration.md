# wallet-frontend → siros-wscd-manager (WASM): migration status

Status verified 2026-12-18. This is the status overview and task disposition for
siros-wscd-manager#66; it supersedes the issue's Part A and the older,
unmerged consolidated plan. The issue's Part B remains the task identifier
source (`W-1`…`W-8`).

## Current state

- **Softkey migration is running.** `wallet-frontend` depends on
  `@sirosfoundation/wscd-manager-wasm` `^0.15.1` and uses the WASM softkey
  implementation. The next integration step is hardware FIDO2 enrolment and
  restore, using `registerFido2` / `registerFido2WithState(state, stateKey)`
  and `exportFido2State(stateKey)`.
- **The extension-state prerequisite landed.** privatedata-spec#1 is merged;
  normative `S.extensions` is present in its published `SPEC.md`. Unknown
  namespaces must still be preserved by every client's merge path.
- **Execution context:** the running integration is in-page. This shares key
  management code; it does **not** isolate keys from same-origin JavaScript.
  A future wallet-companion service-worker deployment would provide that
  isolation but is a separate integration, not a claim about the current one.
- **Container direction:** no standalone V3→V4 key-blob split is scheduled.
  The agreed destination is Automerge across clients; any key/document layout
  separation rides with that single migration rather than adding another
  non-derivable per-account conversion.
- wallet-frontend#183 and #164 are closed. wallet-frontend#22 (ARKG) remains
  open; its long-lived previewSign wire work is already reflected in the Rust
  browser transport.

## This repository's W-task disposition

| Task | Status on 2026-12-18 | Evidence / remaining action |
|---|---|---|
| W-1 FIDO2 registration | **Done previously; covered again** | `registerFido2`, restored-state registration, browser reachability and `hardware` property tests |
| W-2 Algorithms | **Done previously; covered again** | strict algorithm parsing; sign uses the key's recorded algorithm; ES256/ES384/Ed25519 browser tests |
| W-3 `KeyInfo[]` | **Done in #66 remediation** | plain objects carry `kid`, `algorithm`, `plugin_id`, `created_at`; mixed-plugin test |
| W-4 JS `AuthCallback` | **Done in #66 remediation** | `setAuthCallback`; both Promise results are awaited and rejection maps to `AuthCancelled` |
| W-5 R2PS WASM | **Held back, not started here** | requires the separate R2PS client transport and belongs to the operator's R2PS holdback |
| W-6 Lifecycle | **Done in #66 remediation** | native-shaped register/activate/rotate/destroy/status requests and outcomes |
| W-7 API decision | **Done in #66 remediation** | surface table below; ARKG decision is explicitly **no new public API yet** |
| W-8 TypeScript wrapper | **Done in #66 remediation** | `WscdManager.create`, typed interfaces, strict compile-only consumer, packaged exports |

## Native versus web surface: deliberate, not accidental

Both surfaces share key generation, signing, metadata, public-key export,
security properties, softkey persistence and lifecycle requests/outcomes.
The web additionally has browser-specific FIDO2 registration and state
persistence. Native additionally has plugin-specific Android Keystore and
Apple Secure Enclave registration, raw CTAP2 transport callbacks, remote R2PS
configuration, migration and authenticator-management operations. Those need
host platform objects or policy that do not exist in the browser and are
therefore intentionally native-only.

**ARKG is not exposed as a standalone WASM or UniFFI API.** It remains an
internal part of previewSign key derivation, where its inputs and outputs are
bound to the actual ceremony. wallet-frontend#22 can consume the working
FIDO2 path; a separate low-level ARKG API needs a concrete protocol contract
and its own issue before it is exported.

## Remaining migration work outside this repository

1. Add wallet-frontend's FIDO2 enrolment/restore UI and persist both softkey
   and FIDO2 state in the encrypted private-data container.
2. Keep `S.extensions` and unknown event content lossless on merge; retain
   conformance vectors for that behavior.
3. Continue the cross-client Automerge migration. Do not introduce a second,
   independent V3→V4 key-blob conversion first.
4. Native StrongBox/Secure Enclave browser support is not a WASM goal: those
   plugins use their native SDK callbacks and stay on their respective
   platforms.
