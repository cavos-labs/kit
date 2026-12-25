import { createECDH, hkdfSync } from "node:crypto";
import { bytesToHex as nobleHex } from "@noble/hashes/utils";
import { getAddress } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { generateMasterDEK, parseMasterDEK } from "../../secret/dek";
import { NATIVE_CHAINS, deriveSeed, nativeAddress, parseAppSalt } from "../../secret/derive";
import { checksumAddress, evmAddress, evmKeyFromDek, evmKeyFromSeed, HKDF_EVM } from "./keys";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

// Printed by scripts/evm_vectors.py, which shares no code with the kit.
// Changing any of these would move every user to an empty wallet.
const VECTORS = [
  [new Uint8Array(32).fill(0x11), "app-salt", "9493b1728bb1cb6defb8b17725425d22a0fb11f6eecea791675c11b95c12fc0f", "0x4abE0e76D4F1602a77b13CF63C5A9b9ffD12406E"],
  [new Uint8Array(32).fill(0x11), "other-app", "0afc62b83fc702adf7a76622589f1dcc857d606ceb305c8dd2a671b267104910", "0x4c463AFcaB07d83aC76bB8928C4bcFDfF738d2af"],
  [Uint8Array.from({ length: 32 }, (_, i) => i), "app-salt", "e7db5056276ccbadf60fce28106860d90557d20965a648c943cd57e9c65d30e0", "0xaFd65DeB744f84451aa4DdBDF980eaEDaeCc4B69"],
  [new Uint8Array(32).fill(0xff), "ñandú-🔑", "c79917edd8abfd8af47cab61f69dd0fd04eb03ae7f9bb8d9c47154608a8b7b83", "0x3E31EB1A90e9B5EAE1c76A1C108DFd762a6b2dD9"],
] as const;

describe("EVM key", () => {
  it.each(VECTORS)("matches the independent implementation (%#)", (dek, salt, key, address) => {
    const derived = evmKeyFromDek(parseMasterDEK(dek), parseAppSalt(salt));
    expect(nobleHex(derived)).toBe(key);
    expect(evmAddress(derived)).toBe(address);
  });

  it("agrees with OpenSSL and viem on random secrets", () => {
    for (let i = 0; i < 50; i++) {
      const dek = generateMasterDEK();
      const salt = parseAppSalt(`app-${i}`);
      const key = evmKeyFromDek(dek, salt);

      const okm = Buffer.from(hkdfSync("sha256", dek, salt, HKDF_EVM, 48)).toString("hex");
      const expected = ((BigInt(`0x${okm}`) % (N - 1n)) + 1n).toString(16).padStart(64, "0");
      expect(nobleHex(key)).toBe(expected);

      // OpenSSL refuses a key outside the curve order.
      createECDH("secp256k1").setPrivateKey(key);
      expect(evmAddress(key)).toBe(privateKeyToAddress(`0x${expected}`));
    }
  });

  it("shares nothing with the user's keys on other chains", () => {
    const dek = parseMasterDEK(new Uint8Array(32).fill(0x11));
    const salt = parseAppSalt("app-salt");
    const key = nobleHex(evmKeyFromDek(dek, salt));
    for (const chain of NATIVE_CHAINS.filter((c) => c !== "evm")) expect(nobleHex(deriveSeed(dek, chain, salt))).not.toBe(key);
  });
});

describe("EVM key as a chain seed", () => {
  it("is the same key and address the rest of the kit derives", () => {
    const [dek, salt, key, address] = VECTORS[0];
    const seed = deriveSeed(parseMasterDEK(dek), "evm", parseAppSalt(salt));
    expect(nobleHex(seed)).toBe(key);
    expect(nativeAddress(parseMasterDEK(dek), "evm", parseAppSalt(salt))).toBe(address);
    expect(() => evmKeyFromSeed(new Uint8Array(32))).toThrow("not a valid private key");
  });
});

describe("EVM address", () => {
  // From EIP-55.
  it.each([
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0xde709f2102306220921060314715629080e2fb77",
  ])("checksums %s", (address) => {
    expect(checksumAddress(address)).toBe(address);
    expect(checksumAddress(address.toLowerCase())).toBe(getAddress(address));
  });

  it("refuses a mistyped or malformed address", () => {
    expect(() => checksumAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")).toThrow("checksum");
    for (const bad of ["", "0x", "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", `0x${"a".repeat(41)}`, `0x${"g".repeat(40)}`, `0x${"a".repeat(40)}\n`]) {
      expect(() => checksumAddress(bad)).toThrow("not an EVM address");
    }
  });
});
