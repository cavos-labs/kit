import { zeroize, type MasterDEK } from "./dek";
import { NATIVE_CHAINS, type AppSalt, type NativeChain } from "./derive";
import type { DeviceFactor, WrapStore } from "./DeviceSecret";
import type { WrappedDEK } from "./wrap";

/**
 * Where this device keeps a user's wrapped DEK.
 *
 * Every chain derives from one DEK, kept in the shared slot, which is also the
 * only slot older versions know. Those versions could create two DEKs for one
 * user, so each chain also keeps the wrap that opens its own address. The app
 * salt is part of that slot because each salt has its own device key.
 */
export const sharedSlot = (userId: string): string => userId;
export const chainSlot = (userId: string, chain: NativeChain, appSalt: AppSalt): string =>
  `${chain}|${Buffer.from(appSalt.subarray(0, 8)).toString("hex")}|${userId}`;

/** A copy of the shared wrap when this version wrote it: what an older one left there has none. */
export const sharedOriginSlot = (userId: string): string => `shared-origin|${userId}`;

export interface LocalWraps {
  store: WrapStore;
  userId: string;
  appSalt: AppSalt;
}

export interface HeldDek {
  slot: string;
  wrap: WrappedDEK;
  dek: MasterDEK;
}

/** `first`'s own slot, then the shared one, then the other chains'. */
function slotsOf({ userId, appSalt }: LocalWraps, first?: NativeChain): string[] {
  const chains = first ? [first, ...NATIVE_CHAINS.filter((chain) => chain !== first)] : [...NATIVE_CHAINS];
  const [own, ...others] = chains.map((chain) => chainSlot(userId, chain, appSalt));
  return [own, sharedSlot(userId), ...others];
}

/** The first DEK held here that `accept` takes. The caller zeroizes it. */
export async function findDek(
  wraps: LocalWraps,
  chain: NativeChain,
  unwrap: DeviceFactor["unwrap"],
  accept: (dek: MasterDEK) => boolean,
): Promise<HeldDek | null> {
  for (const slot of slotsOf(wraps, chain)) {
    const wrap = await wraps.store.get(slot);
    const dek = wrap && (await unwrap(wrap).catch(() => null));
    if (!wrap || !dek) continue;
    if (accept(dek)) return { slot, wrap, dek };
    zeroize(dek);
  }
  return null;
}

export async function holdsAnyWrap(wraps: LocalWraps): Promise<boolean> {
  for (const slot of slotsOf(wraps)) {
    if (await wraps.store.get(slot)) return true;
  }
  return false;
}

export async function clearAllWraps(wraps: LocalWraps): Promise<void> {
  for (const slot of [...slotsOf(wraps), sharedOriginSlot(wraps.userId)]) await wraps.store.clear(slot);
}
