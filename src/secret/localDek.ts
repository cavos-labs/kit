import type { DeviceUnwrapKey } from "../chains/stellar/DeviceUnwrapKey";
import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { zeroize, type MasterDEK } from "./dek";
import { nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import type { WrapStore } from "./DeviceSecret";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { chainSlot, holdsAnyWrap, openSlot, sharedSlot } from "./localWraps";

export interface LocalDekInput {
  chain: NativeChain;
  userId: string;
  appSalt: string;
  /** The account's address. The DEK is refused unless it derives it. */
  address: string;
  /** The same scope connect used; the vault passes the app id. */
  keyScope?: string;
  store?: WrapStore;
  unwrapKey?: DeviceUnwrapKey;
}

/** Open this device's wrap of the account's DEK. Throws if this device holds none, or holds another account's. */
export async function readLocalDek(input: LocalDekInput): Promise<MasterDEK> {
  const scoped = (id: string) => (input.keyScope ? `${input.keyScope}|${id}` : id);
  const store = input.store ?? idbWrapStore(input.keyScope);
  const unwrapKey =
    input.unwrapKey ??
    (await WebCryptoDeviceUnwrapKey.load({ keyId: scoped(`${input.userId}:${input.appSalt}`) }));
  if (!unwrapKey || !(await holdsAnyWrap(store, input.userId))) {
    throw new Error("kit/secret: this device does not hold the wallet key. Add the passkey on the device you use to sign.");
  }
  const { unwrap } = deviceFactorFromUnwrapKey(unwrapKey);
  for (const slot of [chainSlot(input.userId, input.chain), sharedSlot(input.userId)]) {
    const held = await openSlot(store, slot, unwrap);
    if (!held) continue;
    if (nativeAddress(held.dek, input.chain, parseAppSalt(input.appSalt)) === input.address) return held.dek;
    zeroize(held.dek);
  }
  throw new Error("kit/secret: the key on this device does not open this wallet");
}
