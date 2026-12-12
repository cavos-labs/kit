import { Cavos as CoreCavos, type CavosWallet, type ConnectOptions } from "../Cavos";
import type { CavosSolana, RecoverSolanaOptions } from "../chains/solana/CavosSolana";
import { NativeDeviceUnwrapKey, type MinimumKeySecurity } from "./NativeDeviceUnwrapKey";
import { nativeModule } from "./NativeModule";
import { nativeWrapStore } from "./NativeWrapStore";

export interface NativeConnectOptions extends ConnectOptions {
  minimumKeySecurity?: MinimumKeySecurity;
}

/** This device's ECDH key for the account of `keyId` (`<userId>:<appSalt>`); it unwraps the account key on every chain. */
export function nativeDeviceUnwrapKey(
  keyId: string,
  minimumKeySecurity: MinimumKeySecurity = "os-protected",
): Promise<NativeDeviceUnwrapKey> {
  return NativeDeviceUnwrapKey.loadOrCreate({ keyId: `${keyId}:stellar-unwrap`, minimumKeySecurity });
}

function nativeFactories(minimumKeySecurity: MinimumKeySecurity = "os-protected") {
  return {
    createStellarDeviceKey: (keyId: string) => nativeDeviceUnwrapKey(keyId, minimumKeySecurity),
  };
}

/** React Native facade with platform keys injected for every chain. */
export const Cavos = {
  connect(opts: NativeConnectOptions): Promise<CavosWallet> {
    const factories = nativeFactories(opts.minimumKeySecurity);
    return CoreCavos.connect({
      ...opts,
      createStellarDeviceKey: opts.createStellarDeviceKey ?? factories.createStellarDeviceKey,
      wrapStore: opts.wrapStore ?? nativeWrapStore(),
    });
  },

  recoverSolana(opts: RecoverSolanaOptions & { minimumKeySecurity?: MinimumKeySecurity }) {
    return Cavos.connect({
      chain: "solana",
      network: opts.network === "solana-mainnet" ? "mainnet" : "testnet",
      appSalt: opts.appSalt,
      ...(opts.identity ? { identity: opts.identity } : {}),
      ...(opts.auth ? { auth: opts.auth } : {}),
      ...(opts.appId ? { appId: opts.appId } : {}),
      ...(opts.environment ? { environment: opts.environment } : {}),
      ...(opts.backendUrl ? { backendUrl: opts.backendUrl } : {}),
      ...(opts.rpcUrl ? { rpcUrl: opts.rpcUrl } : {}),
      ...(opts.relayer ? { relayer: opts.relayer } : {}),
      ...(opts.registry ? { registry: opts.registry } : {}),
      ...(opts.socialRecovery ? { socialRecovery: opts.socialRecovery } : {}),
      ...(opts.credential ? { socialRecoveryCredential: opts.credential } : {}),
      ...(opts.passkey ? { passkeyPrf: opts.passkey } : {}),
      minimumKeySecurity: opts.minimumKeySecurity,
    }) as Promise<CavosSolana>;
  },
};

export async function deleteDeviceKeys(keyId: string): Promise<void> {
  await nativeModule().deleteKeys(keyId);
  await nativeModule().deleteKeys(`${keyId}:stellar-unwrap`);
}
