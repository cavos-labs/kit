import { mapHashToField } from "@noble/curves/abstract/modular";
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8ToBytes } from "../../crypto/encoding";
import type { MasterDEK } from "../../secret/dek";
import type { AppSalt } from "../../secret/derive";

declare const evmKeyBrand: unique symbol;

/** 32-byte secp256k1 private key. Bytes only, since a string cannot be erased. Use, then zeroize. */
export type EvmPrivateKey = Uint8Array & { readonly [evmKeyBrand]: "EvmPrivateKey" };

/** Permanent: changing it, or the reduction below, gives every user another address. */
export const HKDF_EVM = "cavos-secp256k1-evm-v1";

/**
 * The user's key on every EVM network.
 *
 * 48 bytes are reduced into the curve order rather than 32 taken as they come,
 * so every key is valid and none is measurably likelier than another
 * (FIPS 186-5, A.2.1).
 */
export function evmKeyFromDek(dek: MasterDEK, appSalt: AppSalt): EvmPrivateKey {
  const material = hkdf(sha256, dek, appSalt, HKDF_EVM, 48);
  try {
    return mapHashToField(material, secp256k1.CURVE.n) as EvmPrivateKey;
  } finally {
    material.fill(0);
  }
}

/** A seed from `deriveSeed(dek, "evm", ...)` as the key it is. The same bytes, not a copy. */
export function evmKeyFromSeed(seed: Uint8Array): EvmPrivateKey {
  if (!secp256k1.utils.isValidPrivateKey(seed)) throw new Error("kit/evm: not a valid private key");
  return seed as EvmPrivateKey;
}

/** The account of `key`, checksummed (EIP-55). The same on every EVM network. */
export function evmAddress(key: EvmPrivateKey): string {
  // The first byte only says the point is uncompressed.
  const publicKey = secp256k1.getPublicKey(key, false).subarray(1);
  return checksumAddress(bytesToHex(keccak_256(publicKey).subarray(12)));
}

/** Address with EIP-55 checksum. Throws for anything but 20 hex bytes, or for a checksum that does not match. */
export function checksumAddress(address: string): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new Error("kit/evm: not an EVM address");
  const given = address.slice(2);
  const lower = given.toLowerCase();
  const digest = keccak_256(utf8ToBytes(lower));
  let out = "0x";
  for (let i = 0; i < lower.length; i++) {
    const nibble = i % 2 === 0 ? digest[i >> 1] >> 4 : digest[i >> 1] & 0x0f;
    out += nibble >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  const unchecked = given === lower || given === given.toUpperCase();
  if (!unchecked && out !== address) throw new Error("kit/evm: the address checksum does not match");
  return out;
}
