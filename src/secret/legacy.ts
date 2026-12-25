import { WebCryptoControlKey } from "../chains/stellar/WebCryptoControlKey";
import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { zeroize } from "./dek";
import { PublicKey } from "@solana/web3.js";
import { StrKey } from "@stellar/stellar-sdk";
import { nativeAddress, parseAppSalt, unknownChain, type NativeChain } from "./derive";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { chainSlot, holdsAnyWrap, openSlot, sharedSlot } from "./localWraps";

/**
 * Before the vault, the kit kept the spend key, the device unwrap key and the
 * wrapped DEK in the app's own storage, where any script on the page can use
 * them. Once the vault holds the same account, those copies are only risk.
 * Each is deleted only when it provably opens the address the vault returned;
 * a copy for any other address may be the only way into funds, so it stays.
 */
export async function dropLegacyCopies(
  chain: NativeChain,
  userId: string,
  appSalt: string,
  vaultAddress: string,
): Promise<void> {
  if (typeof indexedDB === "undefined") return;

  const keyId = `${chain}:${userId}:${appSalt}`;
  const control = await WebCryptoControlKey.load({ keyId });
  if (control && addressOf(chain, control.publicKeyRaw()) === vaultAddress) {
    await WebCryptoControlKey.remove(keyId);
  }

  const unwrapKeyId = `${userId}:${appSalt}`;
  const unwrap = await WebCryptoDeviceUnwrapKey.load({ keyId: unwrapKeyId });
  if (!unwrap) return;
  const store = idbWrapStore();
  const factor = deviceFactorFromUnwrapKey(unwrap);
  for (const slot of [chainSlot(userId, chain), sharedSlot(userId)]) {
    const held = await openSlot(store, slot, factor.unwrap);
    if (!held) continue;
    const opensVaultAccount = nativeAddress(held.dek, chain, parseAppSalt(appSalt)) === vaultAddress;
    zeroize(held.dek);
    if (opensVaultAccount) await store.clear(slot);
  }
  // The device key goes last: any wrap still here needs it.
  if (!(await holdsAnyWrap(store, userId))) await WebCryptoDeviceUnwrapKey.remove(unwrapKeyId);
}

/** The address a stored Ed25519 control key opens; null on a chain that never stored one. */
function addressOf(chain: NativeChain, publicKey: Uint8Array): string | null {
  switch (chain) {
    case "solana":
      return new PublicKey(publicKey).toBase58();
    case "stellar":
      return StrKey.encodeEd25519PublicKey(Buffer.from(publicKey));
    case "starknet":
    case "evm":
      return null;
    default:
      return unknownChain(chain);
  }
}
