import { Keypair as SolanaKeypair } from "@solana/web3.js";
import { Keypair as StellarKeypair } from "@stellar/stellar-sdk";
import bs58 from "bs58";
import { starknetAddressFromPublicKey, starkPublicKey } from "../chains/starknet/keys";
import { generateMasterDEK, parseMasterDEK } from "./dek";
import { deriveSeed, nativeAddress, parseAppSalt } from "./derive";
import { exportChainKey } from "./exportKey";

const appSalt = "starkovia";

describe("exportChainKey", () => {
  it("exports a Starknet key that controls the wallet's address", () => {
    const dek = generateMasterDEK();
    const expected = nativeAddress(dek, "starknet", parseAppSalt(appSalt));
    const exported = exportChainKey(dek.slice() as typeof dek, "starknet", appSalt);
    expect(exported.address).toBe(expected);
    expect(exported.privateKey).toMatch(/^0x[0-9a-f]{64}$/);
    expect(starknetAddressFromPublicKey(starkPublicKey(exported.privateKey))).toBe(expected);
  });

  it("exports a Solana secret key wallets import", () => {
    const dek = generateMasterDEK();
    const expected = nativeAddress(dek, "solana", parseAppSalt(appSalt));
    const exported = exportChainKey(dek.slice() as typeof dek, "solana", appSalt);
    expect(exported.address).toBe(expected);
    expect(SolanaKeypair.fromSecretKey(bs58.decode(exported.privateKey)).publicKey.toBase58()).toBe(expected);
  });

  it("exports a Stellar secret seed", () => {
    const dek = generateMasterDEK();
    const expected = nativeAddress(dek, "stellar", parseAppSalt(appSalt));
    const exported = exportChainKey(dek.slice() as typeof dek, "stellar", appSalt);
    expect(exported.address).toBe(expected);
    expect(StellarKeypair.fromSecret(exported.privateKey).publicKey()).toBe(expected);
  });

  it("keeps a secret key that starts with a zero byte", () => {
    // base58 writes each leading zero byte as "1"; find a DEK whose Solana seed starts with one.
    let dek: ReturnType<typeof parseMasterDEK> | undefined;
    for (let i = 0; i < 10_000 && !dek; i++) {
      const candidate = parseMasterDEK(new Uint8Array(32).map((_, j) => (i >> (8 * (j % 2))) & 0xff));
      if (deriveSeed(candidate, "solana", parseAppSalt(appSalt))[0] === 0) dek = candidate;
    }
    if (!dek) throw new Error("no such DEK in range");
    const expected = nativeAddress(dek, "solana", parseAppSalt(appSalt));
    const exported = exportChainKey(dek, "solana", appSalt);
    expect(exported.privateKey.startsWith("1")).toBe(true);
    expect(SolanaKeypair.fromSecretKey(bs58.decode(exported.privateKey)).publicKey.toBase58()).toBe(expected);
  });

  it("zeroizes the DEK it is given", () => {
    const dek = generateMasterDEK();
    exportChainKey(dek, "starknet", appSalt);
    expect(dek.every((byte) => byte === 0)).toBe(true);
  });
});
