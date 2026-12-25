import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { zeroize, type Ed25519Seed, type MasterDEK } from "./dek";
import { deriveSeed, nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { chainSlot, findDek, holdsAnyWrap, sharedSlot } from "./localWraps";
import type { ResolveNativeInput } from "./nativeAccount";

/**
 * Re-derive a chain's key from the DEK this device holds, for chains whose
 * curve WebCrypto cannot store a key for.
 *
 * Any DEK derives some valid address, so the registry's decides, and null sends
 * the caller to recovery. An address nobody registered is never returned as it
 * is: another device could register a different one and lock this one out. With
 * `claim`, which needs the account lock, it is registered first.
 */
export async function loadFromWraps<S extends { address(): string }>(
  chain: NativeChain,
  input: Omit<ResolveNativeInput<S>, "chain">,
  fromSeed: (seed: Ed25519Seed) => S,
  claim: boolean,
): Promise<S | null> {
  const { userId } = input.identity;
  const scoped = (id: string) => (input.keyScope ? `${input.keyScope}|${id}` : id);
  const appSalt = parseAppSalt(input.appSalt);
  const wraps = { store: input.store ?? idbWrapStore(input.keyScope), userId, appSalt };
  if (!(await holdsAnyWrap(wraps))) return null;

  let factor = input.factor;
  if (!factor) {
    const key = await WebCryptoDeviceUnwrapKey.load({ keyId: scoped(`${userId}:${input.appSalt}`) }).catch(() => null);
    if (!key) return null;
    factor = deviceFactorFromUnwrapKey(key);
  }
  const { unwrap } = factor;
  const ownSlot = chainSlot(userId, chain, appSalt);
  const spendFrom = (dek: MasterDEK): S => {
    const seed = deriveSeed(dek, chain, appSalt);
    zeroize(dek);
    try {
      return fromSeed(seed);
    } finally {
      zeroize(seed);
    }
  };

  let registered;
  try {
    registered = await input.registry.lookup(userId);
  } catch {
    // Signing must keep working with Cavos unreachable. The chain's own slot
    // was checked when it was written. Starknet wallets from older versions
    // only have the shared one; EVM has no older versions.
    const held = await findDek(wraps, chain, unwrap, () => true);
    if (!held) return null;
    if (held.slot === ownSlot || (held.slot === sharedSlot(userId) && chain !== "evm")) return spendFrom(held.dek);
    zeroize(held.dek);
    return null;
  }

  if (!registered && !claim) return null;
  const held = await findDek(
    wraps,
    chain,
    unwrap,
    (dek) => !registered || nativeAddress(dek, chain, appSalt) === registered.address,
  );
  if (!held) return null;
  const spend = spendFrom(held.dek);
  if (!registered) {
    const claimed = await input.registry.register({
      userId,
      address: spend.address(),
      initialSigner: { x: 0n, y: 0n },
    });
    if (claimed.address !== spend.address()) return null;
  }
  if (held.slot !== ownSlot) await wraps.store.put(ownSlot, held.wrap);
  return spend;
}
