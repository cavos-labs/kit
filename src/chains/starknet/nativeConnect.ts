import { resolveNative, type ResolveNativeInput } from "../../secret/nativeAccount";
import type { Ed25519Seed } from "../../secret/dek";
import { loadFromSharedWrap, loadFromWraps } from "../../secret/persistedWrap";
import { starkKeyFromSeed, starkPublicKey, starknetAddressFromPublicKey } from "./keys";

/** The in-memory Stark key. WebCrypto cannot hold one, so it is re-derived from the DEK whenever it is needed. */
export interface StarknetSpend {
  address(): string;
  publicKey(): string;
  privateKey(): string;
}

export type ResolveNativeStarknetInput = Omit<ResolveNativeInput<StarknetSpend>, "chain">;

export async function resolveNativeStarknet(
  input: ResolveNativeStarknetInput,
): Promise<{ address: string; spend: StarknetSpend | null; isNewAccount: boolean }> {
  return resolveNative<StarknetSpend>({
    ...input,
    chain: "starknet",
    loadPersisted: input.loadPersisted ?? ((_keyId, claim) => loadFromWraps("starknet", input, starknetSpendFromSeed, claim)),
    loadUnregistered: () => loadFromSharedWrap("starknet", input, starknetSpendFromSeed),
    importSpend: input.importSpend ?? (async (seed) => starknetSpendFromSeed(seed)),
  });
}

export function starknetSpendFromSeed(seed: Ed25519Seed): StarknetSpend {
  const privateKey = starkKeyFromSeed(seed);
  const publicKey = starkPublicKey(privateKey);
  const address = starknetAddressFromPublicKey(publicKey);
  return { address: () => address, publicKey: () => publicKey, privateKey: () => privateKey };
}
