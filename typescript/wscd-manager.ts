import init, { WscdManagerJs } from "../pkg/siros_wscd_manager.js";
import type { InitInput } from "../pkg/siros_wscd_manager.js";

export type Algorithm = "ES256" | "ES384" | "EdDSA" | "Ed25519" | "Ed448";

export interface GeneratedKey {
  kid: string;
  publicKeyJwk: JsonWebKey;
}

export interface KeyInfo {
  kid: string;
  algorithm: Algorithm;
  plugin_id: string;
  created_at: number;
}

export interface SecurityProperties {
  key_storage: "software" | "hardware" | "remote_hsm" | "trusted_execution";
  user_authentication: string[];
  certification: "unattested" | "attested_shared_environment" | "attested_dedicated_hardware";
  amr: string[];
}

/** Reserved for the R2PS WASM transport; intentionally not registered by this build. */
export interface R2psConfig {
  serviceUrl: string;
  clientId: string;
}

export interface AuthCallback {
  requestPin(pluginId: string): Promise<Uint8Array | string>;
  requestWebauthnAssertion(
    pluginId: string,
    challenge: Uint8Array,
    rpId: string,
    allowedCredentials: Uint8Array[],
  ): Promise<Uint8Array>;
}

export type FactorKind = "Opaque" | "WebAuthn" | "RawSign";
export type LifecycleState = "Uninitialized" | "Registered" | "Active" | "Suspended" | "Destroyed";
export interface LifecycleOutcome { context_id: string; state: LifecycleState }
export interface RegisterLifecycleRequest {
  plugin_id: string;
  context_id: string;
  factor_kind: FactorKind;
  algorithm: Algorithm;
}
export interface LifecycleRequest { plugin_id: string; context_id: string }
export interface RotateLifecycleRequest extends LifecycleRequest { algorithm: Algorithm }
export interface DestroyLifecycleRequest extends LifecycleRequest {
  mode: "LocalOnly" | "RemoteRevokeIfSupported" | "Strict";
  reason: string | null;
}
export interface LifecycleStatus extends LifecycleOutcome {
  plugin_id: string;
  factor_kind: FactorKind;
  updated_at: number;
}

export class WscdManager {
  private constructor(private readonly inner: WscdManagerJs) {}

  static async create(container?: Uint8Array, module?: InitInput): Promise<WscdManager> {
    await init(module);
    const manager = new WscdManager(new WscdManagerJs());
    if (container !== undefined) manager.registerSoftkey(container);
    return manager;
  }

  setAuthCallback(callback: AuthCallback | null): void {
    this.inner.setAuthCallback(callback);
  }

  registerSoftkey(container?: Uint8Array): void {
    if (container !== undefined) this.inner.importContainer(container);
  }

  registerFido2(): void;
  registerFido2(state: Uint8Array, stateKey: Uint8Array): void;
  registerFido2(state?: Uint8Array, stateKey?: Uint8Array): void {
    if (state === undefined) this.inner.registerFido2();
    else if (stateKey !== undefined) this.inner.registerFido2WithState(state, stateKey);
    else throw new Error("stateKey is required when restoring FIDO2 state");
  }

  private async generated(kid: string): Promise<GeneratedKey> {
    return { kid, publicKeyJwk: await this.inner.exportPublicKey(kid) as JsonWebKey };
  }

  async generateKey(algorithm: Algorithm): Promise<GeneratedKey> {
    return this.generated(await this.inner.generateKey(algorithm));
  }

  async generateKeyWithPlugin(pluginId: string, algorithm: Algorithm): Promise<GeneratedKey> {
    return this.generated(await this.inner.generateKeyWithPlugin(pluginId, algorithm));
  }

  async sign(kid: string, data: Uint8Array): Promise<Uint8Array> {
    return this.inner.sign(kid, data);
  }

  async listKeys(): Promise<KeyInfo[]> {
    return await this.inner.listKeys() as KeyInfo[];
  }

  async deleteKey(kid: string): Promise<void> { return this.inner.deleteKey(kid); }
  async exportPublicKey(kid: string): Promise<JsonWebKey> {
    return await this.inner.exportPublicKey(kid) as JsonWebKey;
  }
  securityProperties(kid: string): SecurityProperties {
    return this.inner.securityProperties(kid) as SecurityProperties;
  }
  exportContainer(): Uint8Array { return this.inner.exportContainer(); }
  exportFido2State(stateKey: Uint8Array): Uint8Array { return this.inner.exportFido2State(stateKey); }

  async registerLifecycle(request: RegisterLifecycleRequest): Promise<LifecycleOutcome> {
    return await this.inner.registerLifecycle(request) as LifecycleOutcome;
  }
  async activateLifecycle(request: LifecycleRequest): Promise<LifecycleOutcome> {
    return await this.inner.activateLifecycle(request) as LifecycleOutcome;
  }
  async rotateLifecycle(request: RotateLifecycleRequest): Promise<LifecycleOutcome> {
    return await this.inner.rotateLifecycle(request) as LifecycleOutcome;
  }
  async destroyLifecycle(request: DestroyLifecycleRequest): Promise<LifecycleOutcome> {
    return await this.inner.destroyLifecycle(request) as LifecycleOutcome;
  }
  async lifecycleStatus(pluginId: string, contextId: string): Promise<LifecycleStatus> {
    return await this.inner.lifecycleStatus(pluginId, contextId) as LifecycleStatus;
  }
}
