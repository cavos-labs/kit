import { resolveNative, type ResolveNativeInput } from "../../secret/nativeAccount";
import { zeroize, type Ed25519Seed } from "../../secret/dek";
import { deriveSeed, parseAppSalt } from "../../secret/derive";
import { deviceFactorFromUnwrapKey } from "../../secret/factor";
import { idbWrapStore } from "../../secret/idbWrapStore";
import { chainSlot, holdsAnyWrap, openSlot, sharedSlot } from "../../secret/localWraps";
import { WebCryptoDeviceUnwrapKey } from "../stellar/WebCryptoDeviceUnwrapKey";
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
    loadPersisted: input.loadPersisted ?? (() => loadPersistedStarknet(input)),
    importSpend: input.importSpend ?? (async (seed) => starknetSpendFromSeed(seed)),
  });
}

export function starknetSpendFromSeed(seed: Ed25519Seed): StarknetSpend {
  const privateKey = starkKeyFromSeed(seed);
  const publicKey = starkPublicKey(privateKey);
  const address = starknetAddressFromPublicKey(publicKey);
  return { address: () => address, publicKey: () => publicKey, privateKey: () => privateKey };
}

/**
 * Older versions could store another chain's DEK in the shared slot, and any DEK
 * derives some valid address. So the registry's address decides, and null sends
 * the caller to recovery rather than to a wrong, empty account.
 */
async function loadPersistedStarknet(input: ResolveNativeStarknetInput): Promise<StarknetSpend | null> {
  const { userId } = input.identity;
  const scoped = (id: string) => (input.keyScope ? `${input.keyScope}|${id}` : id);
  const store = input.store ?? idbWrapStore(input.keyScope);
  if (!(await holdsAnyWrap(store, userId))) return null;

  let factor = input.factor;
  if (!factor) {
    const key = await WebCryptoDeviceUnwrapKey.load({ keyId: scoped(`${userId}:${input.appSalt}`) }).catch(() => null);
    if (!key) return null;
    factor = deviceFactorFromUnwrapKey(key);
  }
  const open = async (slot: string): Promise<StarknetSpend | null> => {
    const held = await openSlot(store, slot, factor.unwrap);
    if (!held) return null;
    const seed = deriveSeed(held.dek, "starknet", parseAppSalt(input.appSalt));
    zeroize(held.dek);
    try {
      return starknetSpendFromSeed(seed);
    } finally {
      zeroize(seed);
    }
  };
  const own = await open(chainSlot(userId, "starknet"));
  const shared = await open(sharedSlot(userId));

  let registered;
  try {
    registered = await input.registry.lookup(userId);
  } catch {
    // Signing must keep working with Cavos unreachable.
    return own ?? shared;
  }
  if (!registered) return shared ?? own;
  return [own, shared].find((spend) => spend?.address() === registered.address) ?? null;
}
