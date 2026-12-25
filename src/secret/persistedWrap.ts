import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { zeroize, type Ed25519Seed, type MasterDEK } from "./dek";
import { deriveSeed, nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { chainSlot, findDek, holdsAnyWrap, sharedOriginSlot, sharedSlot } from "./localWraps";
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
  const wraps = await openWraps(chain, input, fromSeed);
  if (!wraps) return null;
  const { find, spendFrom, ownSlot, appSalt } = wraps;
  const { userId } = input.identity;

  let registered;
  try {
    registered = await input.registry.lookup(userId);
  } catch {
    // Signing must keep working with Cavos unreachable. The chain's own slot
    // was checked when it was written. Starknet wallets from older versions
    // only have the shared one; EVM has no older versions.
    const held = await find(() => true);
    if (!held) return null;
    if (held.slot === ownSlot || (held.slot === sharedSlot(userId) && chain !== "evm")) return spendFrom(held.dek);
    zeroize(held.dek);
    return null;
  }

  if (!registered && !claim) return null;
  const held = await find((dek) => !registered || nativeAddress(dek, chain, appSalt) === registered.address);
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

/**
 * Versions before 0.8 could create two DEKs for a user who connected several
 * chains at once and keep only the last. Starknet then registered an address
 * from the lost one, and from the next visit on opened the one derived from the
 * kept DEK. The user's funds are in the latter. A shared DEK this version wrote
 * never opened such an account, so it is not used.
 */
export async function loadFromSharedWrap<S extends { address(): string }>(
  chain: NativeChain,
  input: Omit<ResolveNativeInput<S>, "chain">,
  fromSeed: (seed: Ed25519Seed) => S,
): Promise<S | null> {
  const { userId } = input.identity;
  const wraps = await openWraps(chain, input, fromSeed);
  const wrap = await wraps?.store.get(sharedSlot(userId));
  if (!wraps || !wrap) return null;
  const ours = await wraps.store.get(sharedOriginSlot(userId));
  if (ours && Buffer.from(ours).equals(Buffer.from(wrap))) return null;
  const dek = await wraps.unwrap(wrap).catch(() => null);
  return dek ? wraps.spendFrom(dek) : null;
}

/** What this device holds of the user, or null when it cannot open any of it. */
async function openWraps<S extends { address(): string }>(
  chain: NativeChain,
  input: Omit<ResolveNativeInput<S>, "chain">,
  fromSeed: (seed: Ed25519Seed) => S,
) {
  const { userId } = input.identity;
  const scoped = (id: string) => (input.keyScope ? `${input.keyScope}|${id}` : id);
  const appSalt = parseAppSalt(input.appSalt);
  const store = input.store ?? idbWrapStore(input.keyScope);
  const wraps = { store, userId, appSalt };
  if (!(await holdsAnyWrap(wraps))) return null;

  let factor = input.factor;
  if (!factor) {
    const key = await WebCryptoDeviceUnwrapKey.load({ keyId: scoped(`${userId}:${input.appSalt}`) }).catch(() => null);
    if (!key) return null;
    factor = deviceFactorFromUnwrapKey(key);
  }
  const { unwrap } = factor;
  return {
    store,
    appSalt,
    unwrap,
    ownSlot: chainSlot(userId, chain, appSalt),
    find: (accept: (dek: MasterDEK) => boolean) => findDek(wraps, chain, unwrap, accept),
    spendFrom(dek: MasterDEK): S {
      const seed = deriveSeed(dek, chain, appSalt);
      zeroize(dek);
      try {
        return fromSeed(seed);
      } finally {
        zeroize(seed);
      }
    },
  };
}
