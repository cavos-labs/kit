import { WebCryptoControlKey } from "../chains/stellar/WebCryptoControlKey";
import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { idbWrapStore } from "./idbWrapStore";
import { parseAppSalt } from "./derive";
import { clearAllWraps } from "./localWraps";

export interface EraseLocalAccountInput {
  userId: string;
  appSalt: string;
  /** The same scope connect used; the vault passes the app id. */
  keyScope?: string;
}

/** Removes this browser's copy of an account: its wraps, its device unwrap key and its stored control keys. Callers hold the account lock. */
export async function eraseLocalAccount(input: EraseLocalAccountInput): Promise<void> {
  const scoped = (id: string) => (input.keyScope ? `${input.keyScope}|${id}` : id);
  await clearAllWraps({ store: idbWrapStore(input.keyScope), userId: input.userId, appSalt: parseAppSalt(input.appSalt) });
  await WebCryptoDeviceUnwrapKey.remove(scoped(`${input.userId}:${input.appSalt}`));
  for (const chain of ["solana", "stellar"]) {
    await WebCryptoControlKey.remove(scoped(`${chain}:${input.userId}:${input.appSalt}`));
  }
}
