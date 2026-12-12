import { ed25519 } from "@noble/curves/ed25519";
import { StrKey } from "@stellar/stellar-sdk";
import { starkKeyFromSeed } from "../chains/starknet/keys";
import { zeroize, type MasterDEK } from "./dek";
import { deriveSeed, nativeAddress, parseAppSalt, type NativeChain } from "./derive";

/**
 * A wallet's private key in the form its chain's wallets import:
 * - `starknet`: the stark private key, 0x-prefixed hex, for an OpenZeppelin account at `address`.
 * - `solana`: the 64-byte secret key (seed then public key) in base58, as Phantom and Solflare import it.
 * - `stellar`: the secret seed, `S…`.
 */
export interface ExportedKey {
  chain: NativeChain;
  address: string;
  privateKey: string;
}

/** The private key of one chain's wallet. Zeroizes the DEK. */
export function exportChainKey(dek: MasterDEK, chain: NativeChain, appSalt: string): ExportedKey {
  const salt = parseAppSalt(appSalt);
  const seed = deriveSeed(dek, chain, salt);
  try {
    const address = nativeAddress(dek, chain, salt);
    if (chain === "starknet") {
      return { chain, address, privateKey: `0x${starkKeyFromSeed(seed).slice(2).padStart(64, "0")}` };
    }
    if (chain === "solana") {
      const secret = new Uint8Array(64);
      secret.set(seed, 0);
      secret.set(ed25519.getPublicKey(seed), 32);
      try {
        return { chain, address, privateKey: base58(secret) };
      } finally {
        zeroize(secret);
      }
    }
    return { chain, address, privateKey: StrKey.encodeEd25519SecretSeed(Buffer.from(seed)) };
  } finally {
    zeroize(seed);
    zeroize(dek);
  }
}

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58(bytes: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i] << 8;
      digits[i] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "";
  for (const byte of bytes) {
    if (byte !== 0) break;
    out += "1";
  }
  for (let i = digits.length - 1; i >= 0; i--) out += ALPHABET[digits[i]];
  return out;
}
