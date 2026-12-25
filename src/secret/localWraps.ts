import type { MasterDEK } from "./dek";
import type { NativeChain } from "./derive";
import type { DeviceFactor, WrapStore } from "./DeviceSecret";
import type { WrappedDEK } from "./wrap";

/**
 * Where this device keeps a user's wrapped DEK.
 *
 * Every chain derives from one DEK, kept in the shared slot, which is also the
 * only slot older versions know. Those versions could create two DEKs for one
 * user, so each chain also keeps the wrap that opens its own address. Writing
 * one chain's wrap can then never destroy another's.
 */
const CHAINS: Record<NativeChain, true> = { solana: true, stellar: true, starknet: true, evm: true };

export const sharedSlot = (userId: string): string => userId;
export const chainSlot = (userId: string, chain: NativeChain): string => `${chain}|${userId}`;

const allSlots = (userId: string): string[] => [
  sharedSlot(userId),
  ...(Object.keys(CHAINS) as NativeChain[]).map((chain) => chainSlot(userId, chain)),
];

export interface OpenedWrap {
  wrap: WrappedDEK;
  dek: MasterDEK;
}

/** A slot's wrap, opened. Null when it is empty or this device's key does not open it. */
export async function openSlot(
  store: WrapStore,
  slot: string,
  unwrap: DeviceFactor["unwrap"],
): Promise<OpenedWrap | null> {
  const wrap = await store.get(slot);
  if (!wrap) return null;
  try {
    return { wrap, dek: await unwrap(wrap) };
  } catch {
    return null;
  }
}

export async function holdsAnyWrap(store: WrapStore, userId: string): Promise<boolean> {
  for (const slot of allSlots(userId)) {
    if (await store.get(slot)) return true;
  }
  return false;
}

export async function clearAllWraps(store: WrapStore, userId: string): Promise<void> {
  for (const slot of allSlots(userId)) await store.clear(slot);
}
