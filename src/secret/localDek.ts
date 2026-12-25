import type { DeviceUnwrapKey } from "../chains/stellar/DeviceUnwrapKey";
import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import type { MasterDEK } from "./dek";
import { nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import type { WrapStore } from "./DeviceSecret";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { findDek, holdsAnyWrap } from "./localWraps";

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
  const appSalt = parseAppSalt(input.appSalt);
  const wraps = { store: input.store ?? idbWrapStore(input.keyScope), userId: input.userId, appSalt };
  const unwrapKey =
    input.unwrapKey ??
    (await WebCryptoDeviceUnwrapKey.load({ keyId: scoped(`${input.userId}:${input.appSalt}`) }));
  if (!unwrapKey || !(await holdsAnyWrap(wraps))) {
    throw new Error("kit/secret: this device does not hold the wallet key. Add the passkey on the device you use to sign.");
  }
  const { unwrap } = deviceFactorFromUnwrapKey(unwrapKey);
  const held = await findDek(
    wraps,
    input.chain,
    unwrap,
    (dek) => nativeAddress(dek, input.chain, appSalt) === input.address,
  );
  if (held) return held.dek;
  throw new Error("kit/secret: the key on this device does not open this wallet");
}
