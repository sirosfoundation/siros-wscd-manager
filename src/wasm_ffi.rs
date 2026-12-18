//! WASM bridge — exposes the WSCD manager to JavaScript via wasm-bindgen.
//!
//! Compile with: `wasm-pack build --target web --no-default-features --features wasm`
//!
//! Architecture: Uses RefCell (not Mutex) because WASM is single-threaded.
//! RefCell provides runtime borrow checking without the risk of blocking the
//! JS event loop. A panic on double-borrow is preferred over a deadlock.

#![cfg(feature = "wasm")]

use js_sys::{Array, Function, Promise, Reflect, Uint8Array};
use send_wrapper::SendWrapper;
use serde::Serialize;
use std::cell::RefCell;
use std::sync::Arc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::callbacks::{AuthCallback, NoopProgress};
use crate::config::WscdConfig;
use crate::error::Result as WscdResult;
use crate::manager::WscdManager;
use crate::plugins::fido2_sign::Fido2SignPlugin;
use crate::plugins::softkey::SoftkeyPlugin;
use crate::types::{
    ActivateLifecycleRequest, Algorithm, DestroyLifecycleRequest, KeyId, RegisterLifecycleRequest,
    RotateLifecycleRequest, Secret,
};
use crate::wasm_fido2::WasmFido2Transport;

/// Serialize a value to a plain JS object (not an ES2015 `Map`) — the shape
/// a JS/TS caller actually wants for a JWK or SecurityProperties object
/// (`obj.kty`, `JSON.stringify(obj)`), matching `serde_wasm_bindgen::to_value`'s
/// default `Map`-producing behavior would silently break both.
fn to_plain_js_object<T: Serialize + ?Sized>(value: &T) -> Result<JsValue, JsError> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsError::new(&e.to_string()))
}

/// No-op auth callback for WASM.
/// In the browser, authentication (biometrics/PIN) is handled at the application
/// layer before calling into WSCD. The WSCD layer itself doesn\'t need to prompt.
/// The [`Algorithm`] a JS caller named (`"ES256"`, `"ES384"`, `"Ed25519"`,
/// `"Ed448"`, or the legacy `"EdDSA"`). An unknown name is an error, never a
/// default.
fn parse_algorithm(name: &str) -> Result<Algorithm, JsError> {
    Algorithm::from_name(name).ok_or_else(|| JsError::new(&format!("unknown algorithm: {name}")))
}

struct WasmNoopAuth;

#[async_trait::async_trait]
impl AuthCallback for WasmNoopAuth {
    async fn request_pin(&self, _plugin_id: &str) -> WscdResult<Secret> {
        Err(crate::error::WscdError::AuthCancelled)
    }

    async fn request_webauthn_assertion(
        &self,
        _plugin_id: &str,
        _challenge: &[u8],
        _rp_id: &str,
        _allowed_credentials: &[Vec<u8>],
    ) -> WscdResult<Vec<u8>> {
        Err(crate::error::WscdError::AuthCancelled)
    }
}

/// A JavaScript object implementing `requestPin` and
/// `requestWebauthnAssertion`. Each method returns a Promise; rejection is
/// user cancellation and never unwinds into Rust.
#[derive(Clone)]
struct WasmJsAuth {
    callback: SendWrapper<JsValue>,
}

impl WasmJsAuth {
    fn callback_error(message: impl Into<String>) -> crate::error::WscdError {
        crate::error::WscdError::Callback(message.into())
    }

    fn bytes(value: JsValue, method: &str) -> WscdResult<Vec<u8>> {
        if value.is_instance_of::<Uint8Array>() {
            Ok(Uint8Array::new(&value).to_vec())
        } else {
            Err(Self::callback_error(format!(
                "{method} must resolve to a Uint8Array"
            )))
        }
    }
}

#[async_trait::async_trait]
impl AuthCallback for WasmJsAuth {
    async fn request_pin(&self, plugin_id: &str) -> WscdResult<Secret> {
        let callback = self.callback.clone();
        let plugin_id = plugin_id.to_string();
        SendWrapper::new(async move {
            let method = Reflect::get(callback.as_ref(), &JsValue::from_str("requestPin"))
                .map_err(|_| WasmJsAuth::callback_error("auth callback has no requestPin"))?
                .dyn_into::<Function>()
                .map_err(|_| WasmJsAuth::callback_error("requestPin is not a function"))?;
            let returned = method
                .call1(callback.as_ref(), &JsValue::from_str(&plugin_id))
                .map_err(|_| crate::error::WscdError::AuthCancelled)?;
            let value = JsFuture::from(Promise::from(returned))
                .await
                .map_err(|_| crate::error::WscdError::AuthCancelled)?;
            if let Some(pin) = value.as_string() {
                return Ok(Secret(pin.into_bytes()));
            }
            WasmJsAuth::bytes(value, "requestPin").map(Secret)
        })
        .await
    }

    async fn request_webauthn_assertion(
        &self,
        plugin_id: &str,
        challenge: &[u8],
        rp_id: &str,
        allowed_credentials: &[Vec<u8>],
    ) -> WscdResult<Vec<u8>> {
        let callback = self.callback.clone();
        let plugin_id = plugin_id.to_string();
        let challenge = challenge.to_vec();
        let rp_id = rp_id.to_string();
        let allowed_credentials = allowed_credentials.to_vec();
        SendWrapper::new(async move {
            let method = Reflect::get(
                callback.as_ref(),
                &JsValue::from_str("requestWebauthnAssertion"),
            )
            .map_err(|_| {
                WasmJsAuth::callback_error("auth callback has no requestWebauthnAssertion")
            })?
            .dyn_into::<Function>()
            .map_err(|_| {
                WasmJsAuth::callback_error("requestWebauthnAssertion is not a function")
            })?;
            let allowed = Array::new();
            for credential in allowed_credentials {
                allowed.push(&Uint8Array::from(credential.as_slice()));
            }
            let returned = method
                .call4(
                    callback.as_ref(),
                    &JsValue::from_str(&plugin_id),
                    &Uint8Array::from(challenge.as_slice()),
                    &JsValue::from_str(&rp_id),
                    &allowed,
                )
                .map_err(|_| crate::error::WscdError::AuthCancelled)?;
            let value = JsFuture::from(Promise::from(returned))
                .await
                .map_err(|_| crate::error::WscdError::AuthCancelled)?;
            WasmJsAuth::bytes(value, "requestWebauthnAssertion")
        })
        .await
    }
}

/// JavaScript-facing WSCD Manager.
///
/// Uses `RefCell` for interior mutability (WASM is single-threaded).
/// wasm_bindgen requires `!Send` types to be used in a single-threaded context.
#[wasm_bindgen]
pub struct WscdManagerJs {
    manager: RefCell<WscdManager>,
    auth_callback: RefCell<Option<JsValue>>,
}

#[wasm_bindgen]
#[allow(clippy::await_holding_refcell_ref)]
impl WscdManagerJs {
    /// Create a new WSCD manager with the softkey plugin.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WscdManagerJs, JsError> {
        let config = WscdConfig::default();
        let mut manager = WscdManager::new(config);
        let softkey = SoftkeyPlugin::new();
        manager.register_plugin(Arc::new(softkey));
        Ok(WscdManagerJs {
            manager: RefCell::new(manager),
            auth_callback: RefCell::new(None),
        })
    }

    /// Install the JavaScript authentication callback. Passing `null` or
    /// `undefined` restores the default callback, which cancels every
    /// authentication request.
    #[wasm_bindgen(js_name = "setAuthCallback")]
    pub fn set_auth_callback(&self, callback: JsValue) {
        *self.auth_callback.borrow_mut() =
            (!callback.is_null() && !callback.is_undefined()).then_some(callback);
    }

    fn auth(&self) -> Box<dyn AuthCallback> {
        match self.auth_callback.borrow().clone() {
            Some(callback) => Box::new(WasmJsAuth {
                callback: SendWrapper::new(callback),
            }),
            None => Box::new(WasmNoopAuth),
        }
    }

    /// Generate a new key pair for `algorithm` (a JOSE name: `"ES256"`,
    /// `"ES384"`, `"Ed25519"`, `"Ed448"`, or the legacy `"EdDSA"`) on the
    /// default plugin (softkey). Returns the key ID. An unknown name, or one
    /// the plugin cannot serve (e.g. `"Ed448"`, which has no
    /// implementation), is an error.
    #[wasm_bindgen(js_name = "generateKey")]
    pub async fn generate_key(&self, algorithm: &str) -> Result<String, JsError> {
        let algorithm = parse_algorithm(algorithm)?;
        let auth = self.auth();
        let progress = NoopProgress;
        let result = self
            .manager
            .borrow_mut()
            .generate_key(algorithm, auth.as_ref(), &progress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(result.kid.0)
    }

    /// Generate a new key pair for `algorithm` (see
    /// [`generate_key`](Self::generate_key)) on a specific plugin
    /// (`"softkey"` or, after [`register_fido2`](Self::register_fido2),
    /// `"fido2"`, which makes `"ES256"` keys only). Returns the key ID; the
    /// manager remembers which plugin backs it, so `sign`, `exportPublicKey`
    /// and `securityProperties` need only the key ID.
    ///
    /// On `"fido2"` this runs a WebAuthn `navigator.credentials.create()`
    /// ceremony with the previewSign extension, so it must be called from a
    /// user gesture, on a page whose origin the browser accepts as the
    /// relying party.
    #[wasm_bindgen(js_name = "generateKeyWithPlugin")]
    pub async fn generate_key_with_plugin(
        &self,
        plugin_id: &str,
        algorithm: &str,
    ) -> Result<String, JsError> {
        let algorithm = parse_algorithm(algorithm)?;
        let auth = self.auth();
        let progress = NoopProgress;
        let result = self
            .manager
            .borrow_mut()
            .generate_key_with_plugin(plugin_id, algorithm, auth.as_ref(), &progress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(result.kid.0)
    }

    /// Ids of the plugins registered on this manager, e.g. `["softkey"]` or
    /// `["softkey", "fido2"]`.
    #[wasm_bindgen(js_name = "pluginIds")]
    pub fn plugin_ids(&self) -> Result<JsValue, JsError> {
        let mgr = self.manager.borrow();
        let mut ids: Vec<&str> = mgr.plugin_ids();
        ids.sort_unstable();
        to_plain_js_object(&ids)
    }

    /// Sign data with the specified key, using the algorithm the key was
    /// made for. Returns raw signature bytes (`r || s` for ECDSA).
    #[wasm_bindgen(js_name = "sign")]
    pub async fn sign(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, JsError> {
        let auth = self.auth();
        let progress = NoopProgress;
        let kid = KeyId(key_id.to_string());
        let algorithm = self.key_algorithm(&kid).await?;
        let sig = self
            .manager
            .borrow()
            .sign(&kid, data, algorithm, auth.as_ref(), &progress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(sig.0)
    }

    /// The algorithm the key `key_id` was made for, as a JOSE name.
    #[wasm_bindgen(js_name = "keyAlgorithm")]
    pub async fn key_algorithm_name(&self, key_id: &str) -> Result<String, JsError> {
        let algorithm = self.key_algorithm(&KeyId(key_id.to_string())).await?;
        Ok(algorithm.as_str().to_string())
    }

    async fn key_algorithm(&self, kid: &KeyId) -> Result<Algorithm, JsError> {
        let keys = self
            .manager
            .borrow()
            .list_keys()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        keys.into_iter()
            .find(|k| &k.kid == kid)
            .map(|k| k.algorithm)
            .ok_or_else(|| JsError::new(&format!("key not found: {kid}")))
    }

    /// List key metadata (`kid`, `algorithm`, `plugin_id`, `created_at`) as
    /// plain JavaScript objects. Plugin attribution is required by the web
    /// wallet's persisted key metadata (#66 W-3).
    #[wasm_bindgen(js_name = "listKeys")]
    pub async fn list_keys(&self) -> Result<JsValue, JsError> {
        let keys = self
            .manager
            .borrow()
            .list_keys()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&keys)
    }

    /// Delete a key by ID.
    #[wasm_bindgen(js_name = "deleteKey")]
    pub async fn delete_key(&self, key_id: &str) -> Result<(), JsError> {
        let kid = KeyId(key_id.to_string());
        self.manager
            .borrow_mut()
            .delete_key(&kid)
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Export the public key (JWK) for a key.
    #[wasm_bindgen(js_name = "exportPublicKey")]
    pub async fn export_public_key(&self, key_id: &str) -> Result<JsValue, JsError> {
        let kid = KeyId(key_id.to_string());
        let jwk = self
            .manager
            .borrow()
            .export_public_key(&kid)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&jwk)
    }

    /// Get the security properties for a key (CS-04 §7.1.3): key_storage,
    /// user_authentication, certification, amr. Values use the same
    /// lowercase snake_case vocabulary as the native SDKs
    /// (`"software"`/`"hardware"`/`"remote_hsm"`/`"trusted_execution"`),
    /// not the raw Rust enum variant names.
    #[wasm_bindgen(js_name = "securityProperties")]
    pub fn security_properties(&self, key_id: &str) -> Result<JsValue, JsError> {
        let kid = KeyId(key_id.to_string());
        let props = self
            .manager
            .borrow()
            .security_properties(&kid)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let json = serde_json::json!({
            "key_storage": props.key_storage.as_str(),
            "user_authentication": props.user_authentication,
            "certification": props.certification.as_str(),
            "amr": props.amr,
        });
        to_plain_js_object(&json)
    }

    /// Export the softkey plugin's container as JSON bytes (caller wraps in
    /// a JWE before persisting). Mirrors the native SDKs'
    /// `export_softkey_container` FFI method.
    #[wasm_bindgen(js_name = "exportContainer")]
    pub fn export_container(&self) -> Result<Vec<u8>, JsError> {
        let mgr = self.manager.borrow();
        let plugin = mgr
            .get_plugin_by_id("softkey")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let softkey = plugin
            .as_any()
            .downcast_ref::<SoftkeyPlugin>()
            .ok_or_else(|| JsError::new("softkey plugin is not a SoftkeyPlugin"))?;
        softkey
            .export_container()
            .map(|bytes| bytes.to_vec())
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Import a softkey container (JSON bytes previously produced by
    /// `exportContainer`), replacing the current softkey plugin state.
    /// Mirrors the native SDKs' `import_softkey_container` FFI method.
    #[wasm_bindgen(js_name = "importContainer")]
    pub fn import_container(&self, container: &[u8]) -> Result<(), JsError> {
        let plugin =
            SoftkeyPlugin::from_container(container).map_err(|e| JsError::new(&e.to_string()))?;
        let kids = plugin.key_ids();
        let mut mgr = self.manager.borrow_mut();
        mgr.register_plugin(Arc::new(plugin));
        mgr.bind_keys("softkey", kids)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(())
    }

    // ─── Lifecycle (the same request/outcome shapes as native FFI) ───

    #[wasm_bindgen(js_name = "registerLifecycle")]
    pub async fn register_lifecycle(&self, request: JsValue) -> Result<JsValue, JsError> {
        let request: RegisterLifecycleRequest =
            serde_wasm_bindgen::from_value(request).map_err(|e| JsError::new(&e.to_string()))?;
        let auth = self.auth();
        let outcome = self
            .manager
            .borrow()
            .register_lifecycle(&request, auth.as_ref(), &NoopProgress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&outcome)
    }

    #[wasm_bindgen(js_name = "activateLifecycle")]
    pub async fn activate_lifecycle(&self, request: JsValue) -> Result<JsValue, JsError> {
        let request: ActivateLifecycleRequest =
            serde_wasm_bindgen::from_value(request).map_err(|e| JsError::new(&e.to_string()))?;
        let auth = self.auth();
        let outcome = self
            .manager
            .borrow()
            .activate_lifecycle(&request, auth.as_ref(), &NoopProgress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&outcome)
    }

    #[wasm_bindgen(js_name = "rotateLifecycle")]
    pub async fn rotate_lifecycle(&self, request: JsValue) -> Result<JsValue, JsError> {
        let request: RotateLifecycleRequest =
            serde_wasm_bindgen::from_value(request).map_err(|e| JsError::new(&e.to_string()))?;
        let auth = self.auth();
        let outcome = self
            .manager
            .borrow()
            .rotate_lifecycle(&request, auth.as_ref(), &NoopProgress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&outcome)
    }

    #[wasm_bindgen(js_name = "destroyLifecycle")]
    pub async fn destroy_lifecycle(&self, request: JsValue) -> Result<JsValue, JsError> {
        let request: DestroyLifecycleRequest =
            serde_wasm_bindgen::from_value(request).map_err(|e| JsError::new(&e.to_string()))?;
        let auth = self.auth();
        let outcome = self
            .manager
            .borrow_mut()
            .destroy_lifecycle(&request, auth.as_ref(), &NoopProgress)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&outcome)
    }

    #[wasm_bindgen(js_name = "lifecycleStatus")]
    pub async fn lifecycle_status(
        &self,
        plugin_id: &str,
        context_id: &str,
    ) -> Result<JsValue, JsError> {
        let status = self
            .manager
            .borrow()
            .lifecycle_status(plugin_id, context_id)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        to_plain_js_object(&status)
    }

    // ─── FIDO2 previewSign plugin (hardware authenticators over WebAuthn) ───

    /// Register the FIDO2 previewSign plugin over the browser's WebAuthn API
    /// (`navigator.credentials` with the previewSign extension), so that
    /// security keys and platform authenticators back keys alongside the
    /// softkey plugin. The plugin id is `"fido2"`; generate keys on it with
    /// [`generate_key_with_plugin`](Self::generate_key_with_plugin).
    ///
    /// Starts with no keys. On the next page load, restore the previously
    /// enrolled credentials with
    /// [`register_fido2_with_state`](Self::register_fido2_with_state)
    /// instead, or every enrolled FIDO2 key becomes unreachable.
    #[wasm_bindgen(js_name = "registerFido2")]
    pub fn register_fido2(&self) -> Result<(), JsError> {
        let plugin = Fido2SignPlugin::new(Box::new(WasmFido2Transport));
        self.manager.borrow_mut().register_plugin(Arc::new(plugin));
        Ok(())
    }

    /// Register the FIDO2 previewSign plugin restored from a blob previously
    /// produced by [`export_fido2_state`](Self::export_fido2_state):
    /// credential handles and public keys only, never private material,
    /// which stays in the authenticator. The caller persists that blob
    /// (inside the PRF-sealed private-data container, like the softkey
    /// container) and passes it back here after each page load.
    #[wasm_bindgen(js_name = "registerFido2WithState")]
    pub fn register_fido2_with_state(&self, state: &[u8], state_key: &[u8]) -> Result<(), JsError> {
        let plugin = Fido2SignPlugin::from_state(Box::new(WasmFido2Transport), state, state_key)
            .map_err(|e| JsError::new(&e.to_string()))?;
        // Bindings are recorded at generate time only; a restored plugin's
        // keys would otherwise route to the default (softkey) plugin.
        let kids = plugin.key_ids();
        let mut mgr = self.manager.borrow_mut();
        mgr.register_plugin(Arc::new(plugin));
        mgr.bind_keys("fido2", kids)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(())
    }

    /// Export the FIDO2 plugin's key state (credential handles + public
    /// keys) for the caller to persist and later restore with
    /// [`register_fido2_with_state`](Self::register_fido2_with_state).
    /// Errors if [`register_fido2`](Self::register_fido2) has not been called.
    #[wasm_bindgen(js_name = "exportFido2State")]
    pub fn export_fido2_state(&self, state_key: &[u8]) -> Result<Vec<u8>, JsError> {
        let mgr = self.manager.borrow();
        let plugin = mgr
            .get_plugin_by_id("fido2")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let fido2 = plugin
            .as_any()
            .downcast_ref::<Fido2SignPlugin>()
            .ok_or_else(|| JsError::new("fido2 plugin is not a Fido2SignPlugin"))?;
        fido2
            .export_state(state_key)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    // Debug-only browser-test hooks: no plugin in the current non-R2PS WASM
    // build asks for a PIN, so these are the only way to exercise the actual
    // JS AuthCallback bridge in tests/. They disappear from release builds.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[wasm_bindgen(js_name = "__testRequestPin")]
    pub async fn test_request_pin(&self, plugin_id: &str) -> Result<Vec<u8>, JsError> {
        self.auth()
            .request_pin(plugin_id)
            .await
            .map(|pin| pin.0.clone())
            .map_err(|e| JsError::new(&e.to_string()))
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[wasm_bindgen(js_name = "__testRequestWebauthnAssertion")]
    pub async fn test_request_webauthn_assertion(&self) -> Result<Vec<u8>, JsError> {
        self.auth()
            .request_webauthn_assertion("test", b"challenge", "example.org", &[vec![1, 2]])
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }
}
