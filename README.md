# siros-wscd-manager

[![CI](https://github.com/sirosfoundation/siros-wscd-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/siros-wscd-manager/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/siros-wscd-manager/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/siros-wscd-manager)
[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](LICENSE)

Pluggable WSCD (Wallet Secure Cryptographic Device) manager for the SIROS EUDI wallet.

## Architecture

```text
┌─────────────────────────────────────────────────────┐
│  Mobile SDK (Kotlin/Swift via UniFFI)                │
│  ┌──────────────────────────────────────────┐       │
│  │         WscdManager                       │       │
│  │  ┌──────────┬──────────┬──────────┐      │       │
│  │  │ SoftkeyP │ R2psP    │ FIDO2P   │      │       │
│  │  │ (JWE)    │ (HSM)    │ (rawSign)│      │       │
│  │  └──────────┴──────────┴──────────┘      │       │
│  └──────────────────────────────────────────┘       │
│        ▲             ▲             ▲                 │
│   AuthCallback  ProgressCallback  Ctap2Transport    │
│   (PIN/WebAuthn)  (UI spinners)   (BLE/NFC relay)   │
└─────────────────────────────────────────────────────┘
```

### Plugins

| Plugin | Backend | Auth | Status |
| ------ | ------- | ---- | ------ |
| `softkey` | Software P-256/P-384/Ed25519 container (export + caller-side privatedata/JWE wrapping is the production persistence contract) | None | ✅ Implemented |
| `r2ps` | Remote PKCS#11 HSM via R2PS | OPAQUE / WebAuthn | ✅ Implemented (feature-gated) |
| `fido2` | Yubico previewSign (CTAP2 rawSign) | FIDO2 | ✅ Implemented |

### Key Features

- **Plugin resolution**: per-key binding → per-operation default → global default
- **Auth callbacks**: PIN entry (OPAQUE), WebAuthn assertion — host provides UI
- **Progress callbacks**: async state pushed to SDK for spinner/progress UI
- **Key migration**: move keys between plugins, with re-enrollment signaling
- **Lifecycle API**: explicit register/activate/rotate/destroy operations for
    plugin-bound trust contexts
- **Zeroize**: private key material zeroized on drop

## Lifecycle API

The manager now exposes a lifecycle surface in addition to key operations,
so plugin registration and teardown are explicit and testable.

Lifecycle operations:

- `register_lifecycle` - establish registration bindings for a context
- `activate_lifecycle` - authenticate/activate a registered context
- `rotate_lifecycle` - rotate bound registration material
- `destroy_lifecycle` - destroy local bindings and optionally attempt remote revoke
- `lifecycle_status` - inspect current lifecycle state per context

Key lifecycle concepts:

- `FactorKind`: `Opaque`, `WebAuthn`, `RawSign`
- `LifecycleState`: `Uninitialized`, `Registered`, `Active`, `Suspended`, `Destroyed`
- `DestroyMode`: `LocalOnly`, `RemoteRevokeIfSupported`, `Strict`

### Current lifecycle support

- `r2ps`: lifecycle implemented (register = OPAQUE/WebAuthn, activate = OPAQUE/WebAuthn auth, rotate = re-registration, destroy = local + optional remote revoke by `DestroyMode`)
- `fido2` (`preview_sign`): lifecycle implemented for `RawSign` (register/rotate provision bound keys, activate marks context active, destroy performs local key-binding teardown)
- `softkey`: lifecycle implemented (register/rotate provision keys, rotation returns to `Registered`, activate marks active, destroy performs local teardown)

## Usage

```rust
use siros_wscd_manager::*;
use siros_wscd_manager::plugins::softkey::SoftkeyPlugin;
use std::sync::Arc;

let mut manager = WscdManager::new(WscdConfig::default());
manager.register_plugin(Arc::new(SoftkeyPlugin::new()));

// Generate and sign (requires AuthCallback + ProgressCallback impls)
let key = manager.generate_key(Algorithm::ES256, &auth, &progress).await?;
let sig = manager.sign(&key.kid, b"data", Algorithm::ES256, &auth, &progress).await?;
```

### From JavaScript (WASM)

`wasm-pack build --target web --no-default-features --features wasm` produces
`WscdManagerJs`. It starts with the softkey plugin; hardware authenticators
come in through the FIDO2 previewSign plugin over the browser's WebAuthn API:

```js
const mgr = new WscdManagerJs();                 // plugins: ["softkey"]
const stateKey = /* 32-byte key supplied by the caller's protected state layer */;
mgr.registerFido2();                             // or registerFido2WithState(savedBlob, stateKey)
mgr.pluginIds();                                 // ["fido2", "softkey"]

const swKid = await mgr.generateKey("ES384");    // softkey (the default): "ES256", "ES384", "Ed25519" or the legacy "EdDSA"
const hwKid = await mgr.generateKeyWithPlugin("fido2", "ES256"); // WebAuthn create(), needs a user gesture
await mgr.keyAlgorithm(swKid);                   // "ES384"
await mgr.sign(hwKid, data);                     // routed to the plugin that made the key, with its algorithm
await mgr.listKeys();                            // KeyInfo[]: kid, algorithm, plugin_id, created_at
mgr.securityProperties(hwKid).key_storage;       // "hardware"

// Optional JS auth bridge (Promise-based; rejection means AuthCancelled):
mgr.setAuthCallback({
  requestPin: async (pluginId) => new Uint8Array([/* user-entered PIN */]),
  requestWebauthnAssertion: async (pluginId, challenge, rpId, allowed) => assertionBytes,
});

// Native-shaped lifecycle requests/outcomes are also exposed:
await mgr.registerLifecycle({plugin_id: "softkey", context_id: "ctx", factor_kind: "Opaque", algorithm: "ES256"});
await mgr.activateLifecycle({plugin_id: "softkey", context_id: "ctx"});
await mgr.lifecycleStatus("softkey", "ctx");

// Production persistence: export the plaintext ONLY into the caller's
// privatedata-spec/JWE wrapping layer, sealed with passkey-PRF-derived keys.
// wscd-manager deliberately does not add a second JWE layer.
const softkeyContainer = mgr.exportContainer();
const fido2State = mgr.exportFido2State(stateKey); // AEAD-sealed handles + public keys
```

The npm package also exports a hand-written `WscdManager` TypeScript wrapper.
`WscdManager.create(container?, module?)` performs wasm-bindgen `init()`
internally and provides typed `GeneratedKey`, `KeyInfo`, `SecurityProperties`,
`AuthCallback` and lifecycle types; the raw bindings remain available under
`@sirosfoundation/wscd-manager-wasm/raw`.

The native-only surface consists of platform registration (Android Keystore,
Apple Secure Enclave, R2PS), raw CTAP2 transports, migration and authenticator
management. The browser surface deliberately adds WebAuthn FIDO2 persistence.
ARKG is **not** a standalone public API on either surface: it is internal to
previewSign and needs a separate protocol contract before any export. See
[`docs/wallet-frontend-migration.md`](docs/wallet-frontend-migration.md) for
the migration status and task disposition (#66, including W-7).

The legacy `plugins.softkey.keys_file` plaintext path is unavailable in normal
builds. It exists only for development/tests with BOTH the non-default
`dev-plaintext-softkey-file` feature and the explicit
`allow_plaintext_softkey_file` config opt-in; enabling it emits a loud security
warning. It is not a production alternative to export+wrap.

## Building

```bash
cargo build                          # default (softkey only)
cargo build --features plugin-r2ps   # with R2PS support
cargo test
```

## Development

```bash
cargo fmt --all -- --check           # check formatting
cargo clippy --all-features -- -D warnings  # lint
cargo test                           # run tests
cargo test --features plugin-r2ps    # test with R2PS plugin
```

## Crate Structure

```text
src/
├── lib.rs           # Public re-exports
├── error.rs         # WscdError enum
├── types.rs         # Key/lifecycle domain types and operation results
├── traits.rs        # WscdPlugin trait (+ lifecycle defaults)
├── callbacks.rs     # AuthCallback, ProgressCallback, Ctap2Transport traits
├── config.rs        # WscdConfig, R2psConfig
├── manager.rs       # WscdManager (key and lifecycle routing)
└── plugins/
    ├── mod.rs
    ├── softkey.rs   # SoftkeyPlugin (JWE container, P-256/P-384 ECDSA, Ed25519)
    └── r2ps.rs      # R2psPlugin (remote PKCS#11 HSM via R2PS protocol)
    └── preview_sign.rs  # PreviewSignPlugin (FIDO2 rawSign / Yubico previewSign)
```

## Features

| Feature | Default | Description |
| ------- | :-----: | ----------- |
| `plugin-softkey` | ✅ | Software key store (P-256/P-384/Ed25519; caller seals the exported container) |
| `plugin-r2ps` | | Remote PKCS#11 HSM signing via [r2ps-client](https://github.com/sirosfoundation/r2ps-client) |
| `plugin-fido2` | | Yubico previewSign / CTAP2 rawSign |

## License

BSD-2-Clause
