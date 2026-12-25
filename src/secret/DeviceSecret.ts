import type { SocialRecoveryCredential } from "../recovery/SocialRecoveryCredential";
import { generateMasterDEK, zeroize, type MasterDEK } from "./dek";
import {
  nativeAddress,
  type AppSalt,
  type NativeChain,
} from "./derive";
import { chainSlot, openSlot, sharedSlot } from "./localWraps";
import { parseWrappedDEK, type WrappedDEK } from "./wrap";

/** New device, no local wrap, and nothing that can restore one. */
export const NO_WRAP_SOURCE = "kit/secret: this device has no local key and no recovery wrap";

export interface DeviceFactor {
  publicKeySec1(): Uint8Array;
  unwrap(blob: WrappedDEK): Promise<MasterDEK>;
  wrap(dek: MasterDEK): WrappedDEK;
}

/** Keyed by slot (see localWraps), an opaque string that contains the user id. */
export interface WrapStore {
  get(slot: string): Promise<WrappedDEK | null>;
  put(slot: string, wrap: WrappedDEK): Promise<void>;
  clear(slot: string): Promise<void>;
}

export interface AddressIndex {
  lookup(userId: string, chain: NativeChain): Promise<string | null>;
  claim(
    userId: string,
    chain: NativeChain,
    address: string,
  ): Promise<{ address: string; existing: boolean }>;
}

export interface EnclaveDekPort {
  lookupDek(params: {
    credential: SocialRecoveryCredential;
  }): Promise<{ address: string } | null>;
  enrollDek(params: {
    address: string;
    credential: SocialRecoveryCredential;
    dek: MasterDEK;
  }): Promise<
    | { kind: "enrolled" }
    | { kind: "already-enrolled"; address: string }
    | { kind: "opted-out" }
    /** Not sealed now; the next login seals it. */
    | { kind: "deferred" }
  >;
  wrapDekToFactor(params: {
    address: string;
    credential: SocialRecoveryCredential;
    recipientSec1: Uint8Array;
  }): Promise<WrappedDEK>;
  /**
   * Passkey path: the DEK is HKDF of the PRF, not a random secret stored on
   * the server. When this returns a DEK, ensure derives the address from it.
   */
  mintDek?(params: {
    credential: SocialRecoveryCredential;
  }): Promise<MasterDEK | null>;
  /**
   * Restore the DEK of an account that already exists, from a factor that
   * holds a copy (a passkey). Ensure still checks it derives the address.
   */
  restoreDek?(params: {
    credential: SocialRecoveryCredential;
  }): Promise<MasterDEK>;
}

export type ReadySecret = {
  kind: "ready";
  wrap: WrappedDEK;
  addresses: Partial<Record<NativeChain, string>>;
};

export type EnclaveEnsureInput = {
  userId: string;
  appSalt: AppSalt;
  chains: readonly NativeChain[];
  factor: DeviceFactor;
  recovery: EnclaveDekPort;
  registry: AddressIndex;
  store: WrapStore;
  credential: SocialRecoveryCredential;
};

function isMissingEnrollment(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return (
    message.includes("not_enrolled") ||
    message.includes("nothing to recover")
  );
}

function isRecoveryRevoked(error: unknown): boolean {
  return (error instanceof Error ? error.message : String(error)).includes("recovery_revoked");
}

const RECOVERY_OFF =
  "kit/secret: recovery by sign-in is turned off for this wallet. Restore it with a passkey or from a device that already has it.";

/** Callers hold the account lock: two of these at once could each create a DEK. */
export async function ensureEnclave(input: EnclaveEnsureInput): Promise<ReadySecret> {
  const { userId, appSalt, chains, factor, recovery, registry, store, credential } = input;
  if (chains.length === 0) throw new Error("kit/secret: ensure needs a chain");
  const primary = chains[0];
  const ownSlot = chainSlot(userId, primary);

  const registered = await lookupAny(registry, userId, chains);
  const own = await openSlot(store, ownSlot, factor.unwrap);
  const shared = await openSlot(store, sharedSlot(userId), factor.unwrap);
  // A shared wrap that opens may be the only way into another chain's address,
  // so it is never replaced, even when it is not this chain's.
  let sharedInUse = shared !== null;

  const local = registered
    ? [own, shared].find((held) => held && nativeAddress(held.dek, registered.chain, appSalt) === registered.address)
    : (shared ?? own);
  for (const held of [own, shared]) {
    if (held && held !== local) zeroize(held.dek);
  }
  let wrap: WrappedDEK | null = local?.wrap ?? null;
  let dek: MasterDEK | null = local?.dek ?? null;

  if (dek && registered) {
    // A previous connect may have claimed the address and then failed to
    // seal. This device still spends from IndexedDB; a new phone cannot,
    // because recover finds nothing in the enclave. Seal every time we have
    // the DEK — enroll is idempotent once the wrap is there.
    return sealLocalDek(dek);
  }

  if (!dek && registered) {
    const minted = recovery.restoreDek
      ? await recovery.restoreDek({ credential })
      : await recovery.mintDek?.({ credential });
    if (minted) {
      const derived = nativeAddress(minted, registered.chain, appSalt);
      if (derived === registered.address) {
        wrap = factor.wrap(minted);
        await store.put(ownSlot, wrap);
        return sealLocalDek(minted);
      }
      zeroize(minted);
    }
    try {
      return await recoverAt(registered.address, false);
    } catch (error) {
      if (isRecoveryRevoked(error)) throw new Error(RECOVERY_OFF);
      if (isMissingEnrollment(error)) {
        throw new Error(
          "kit/secret: this wallet has no sealed recovery. Open it once on the device that created it.",
        );
      }
      throw error;
    }
  }

  if (!dek) {
    const found = await recovery.lookupDek({ credential });
    if (found) return recoverAt(found.address, true);
    dek = (await recovery.mintDek?.({ credential })) ?? generateMasterDEK();
    wrap = factor.wrap(dek);
    // Kept before the claim, so a crash cannot leave a claimed address without
    // its key. Shared only after it, so no other chain adopts a DEK that lost.
    await store.put(ownSlot, wrap);
  }

  const address = nativeAddress(dek, primary, appSalt);
  const claimed = await registry.claim(userId, primary, address);
  if (claimed.address !== address) {
    zeroize(dek);
    return recoverAt(claimed.address, false);
  }
  // Before sealing: if that fails, the next chain must still find this DEK.
  await share(wrap ?? factor.wrap(dek));

  const enrolled = await recovery.enrollDek({ address, credential, dek });
  if (enrolled.kind === "already-enrolled") {
    if (enrolled.address !== address) {
      zeroize(dek);
      return recoverAt(enrolled.address, true);
    }
    await claimAll(registry, userId, chains, dek, appSalt);
    return finish(wrap ?? factor.wrap(dek), dek);
  }

  await claimAll(registry, userId, chains, dek, appSalt);
  return finish(wrap ?? factor.wrap(dek), dek);

  async function sealLocalDek(current: MasterDEK): Promise<ReadySecret> {
    const local = nativeAddress(current, primary, appSalt);
    const sealed = await recovery.enrollDek({
      address: local,
      credential,
      dek: current,
    });
    if (sealed.kind === "already-enrolled" && sealed.address !== local) {
      zeroize(current);
      return recoverAt(sealed.address, true);
    }
    await claimAll(registry, userId, chains, current, appSalt);
    return finish(wrap ?? factor.wrap(current), current);
  }

  async function recoverAt(target: string, sealThisChain: boolean): Promise<ReadySecret> {
    wrap = await recovery.wrapDekToFactor({
      address: target,
      credential,
      recipientSec1: factor.publicKeySec1(),
    });
    await store.put(ownSlot, wrap);
    dek = await factor.unwrap(wrap);
    await claimAll(registry, userId, chains, dek, appSalt);
    if (sealThisChain) {
      // The record just opened is this chain's when the addresses match, and
      // a second session for that wallet would be refused as a replay.
      const local = nativeAddress(dek, primary, appSalt);
      if (local !== target) await recovery.enrollDek({ address: local, credential, dek });
    }
    return finish(wrap, dek);
  }

  async function share(current: WrappedDEK): Promise<void> {
    if (sharedInUse) return;
    await store.put(sharedSlot(userId), current);
    sharedInUse = true;
  }

  async function finish(current: WrappedDEK, opened: MasterDEK): Promise<ReadySecret> {
    const addresses: ReadySecret["addresses"] = {};
    for (const chain of chains) addresses[chain] = nativeAddress(opened, chain, appSalt);
    zeroize(opened);
    await store.put(ownSlot, current);
    await share(current);
    return { kind: "ready", wrap: parseWrappedDEK(current), addresses };
  }
}

async function lookupAny(
  registry: AddressIndex,
  userId: string,
  chains: readonly NativeChain[],
): Promise<{ chain: NativeChain; address: string } | null> {
  for (const chain of chains) {
    const address = await registry.lookup(userId, chain);
    if (address) return { chain, address };
  }
  return null;
}

async function claimAll(
  registry: AddressIndex,
  userId: string,
  chains: readonly NativeChain[],
  dek: MasterDEK,
  appSalt: AppSalt,
): Promise<void> {
  for (const chain of chains) {
    const address = nativeAddress(dek, chain, appSalt);
    const claimed = await registry.claim(userId, chain, address);
    if (claimed.address !== address) {
      throw new Error("kit/secret: registry already holds a different address");
    }
  }
}
