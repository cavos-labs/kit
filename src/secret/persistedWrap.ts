import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { zeroize, type Ed25519Seed } from "./dek";
import { deriveSeed, parseAppSalt, type NativeChain } from "./derive";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { chainSlot, holdsAnyWrap, openSlot, sharedSlot } from "./localWraps";
import type { ResolveNativeInput } from "./nativeAccount";

/**
 * Re-derive a chain's key from the DEK this device holds, for chains whose
 * curve WebCrypto cannot store a key for.
 *
 * Older versions could store another chain's DEK in the shared slot, and any DEK
 * derives some valid address. So the registry's address decides, and null sends
 * the caller to recovery rather than to a wrong, empty account.
 */
export async function loadFromWraps<S extends { address(): string }>(
  chain: NativeChain,
  input: Omit<ResolveNativeInput<S>, "chain">,
  fromSeed: (seed: Ed25519Seed) => S,
): Promise<S | null> {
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
  const { unwrap } = factor;
  const open = async (slot: string): Promise<S | null> => {
    const held = await openSlot(store, slot, unwrap);
    if (!held) return null;
    const seed = deriveSeed(held.dek, chain, parseAppSalt(input.appSalt));
    zeroize(held.dek);
    try {
      return fromSeed(seed);
    } finally {
      zeroize(seed);
    }
  };
  const own = await open(chainSlot(userId, chain));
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
