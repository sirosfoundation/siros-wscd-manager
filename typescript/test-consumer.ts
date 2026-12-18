import { WscdManager } from "./wscd-manager.js";
import type { GeneratedKey, KeyInfo, SecurityProperties } from "./wscd-manager.js";

// Compile-only consumer: proves the public wrapper needs no `any` at call sites.
export async function consume(module?: WebAssembly.Module): Promise<void> {
  const manager = await WscdManager.create(undefined, module);
  manager.setAuthCallback({
    requestPin: async (_pluginId) => "123456",
    requestWebauthnAssertion: async () => new Uint8Array([1]),
  });
  const generated: GeneratedKey = await manager.generateKey("Ed25519");
  const keys: KeyInfo[] = await manager.listKeys();
  const properties: SecurityProperties = manager.securityProperties(generated.kid);
  const signature: Uint8Array = await manager.sign(generated.kid, new Uint8Array([1, 2]));
  if (keys.length === 0 || properties.amr.length === 0 || signature.length === 0) {
    throw new Error("unreachable compile-only consumer");
  }
}
