# Agent guide: siros-wscd-manager

Read `/home/leifj/work/siros.org/AGENTS.md` first — its cross-repo rules
bind this repo hardest:

## This repo IS the sole host interface to key management

The host never touches keys. Every key operation — generation, signing,
attestation, export/import of plugin state — happens here, driven through
plugin contracts. Hosts supply only what a plugin's contract demands from
them: ceremony callbacks (PIN prompts, `UserAuthenticator`-class biometric
ceremonies, `LAContext`-class user presence), storage interfaces (the
softkey container, the android-keystore alias↔kid state), and transports
(CTAP2, R2PS HTTP).

## NEVER hard-code policy here

No key policy (user-authentication methods, validity windows, unlocked-device
requirements, assurance shapes) is invented or defaulted inside this crate.
Policy is an explicit, REQUIRED parameter on every interface call that needs
one, supplied by the host; the SDKs expose it as settings; the sample apps
expose it in their settings UI. The historical hard-coded WIA key policy in
`plugins/android_keystore.rs` (`best_effort_generate`) is the canonical
violation and its externalization is the rule's origin.

The one thing this repo DOES own: refusing a policy the platform cannot
enforce (e.g. an authentication validity window with `biometric`/STRONG
methods on Android) — fail at the boundary with a clear error, never
silently downgrade.

## Build, test, release

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

Releases are cut in-repo (see the v0.16.0 release commits): bump
Cargo.toml + Cargo.lock, tag `v*`, publish the bindings.zip and the
per-platform artifacts. SDKs re-pin only released tags.
