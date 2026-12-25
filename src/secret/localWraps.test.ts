import "fake-indexeddb/auto";
import { WebCryptoDeviceUnwrapKey } from "../chains/stellar/WebCryptoDeviceUnwrapKey";
import { generateMasterDEK } from "./dek";
import { nativeAddress, parseAppSalt } from "./derive";
import { eraseLocalAccount } from "./erase";
import { deviceFactorFromUnwrapKey } from "./factor";
import { idbWrapStore } from "./idbWrapStore";
import { dropLegacyCopies } from "./legacy";
import { readLocalDek } from "./localDek";
import { chainSlot, holdsAnyWrap, sharedSlot } from "./localWraps";

const appSalt = "app-salt";
const salt = parseAppSalt(appSalt);
const store = idbWrapStore();

async function deviceWithTwoSecrets(userId: string) {
  const keyId = `${userId}:${appSalt}`;
  const factor = deviceFactorFromUnwrapKey(await WebCryptoDeviceUnwrapKey.loadOrCreate({ keyId }));
  const solana = generateMasterDEK();
  const starknet = generateMasterDEK();
  await store.put(sharedSlot(userId), factor.wrap(solana));
  await store.put(chainSlot(userId, "starknet", salt), factor.wrap(starknet));
  return {
    keyId,
    solana: { dek: solana, address: nativeAddress(solana, "solana", salt) },
    starknet: { dek: starknet, address: nativeAddress(starknet, "starknet", salt) },
  };
}

describe("wraps on this device", () => {
  it("reads the secret that opens each chain, and no other", async () => {
    const held = await deviceWithTwoSecrets("read");
    const read = (chain: "solana" | "starknet", address: string) => readLocalDek({ chain, userId: "read", appSalt, address });
    expect(await read("solana", held.solana.address)).toEqual(held.solana.dek);
    expect(await read("starknet", held.starknet.address)).toEqual(held.starknet.dek);
    await expect(read("starknet", "0x1")).rejects.toThrow("does not open this wallet");
  });

  it("keeps the device key while another chain's wrap still needs it", async () => {
    const held = await deviceWithTwoSecrets("legacy");
    await dropLegacyCopies("solana", "legacy", appSalt, held.solana.address);
    expect(await store.get(sharedSlot("legacy"))).toBeNull();
    expect(
      await readLocalDek({ chain: "starknet", userId: "legacy", appSalt, address: held.starknet.address }),
    ).toEqual(held.starknet.dek);

    await dropLegacyCopies("starknet", "legacy", appSalt, held.starknet.address);
    expect(await holdsAnyWrap({ store, userId: "legacy", appSalt: salt })).toBe(false);
    expect(await WebCryptoDeviceUnwrapKey.load({ keyId: held.keyId })).toBeNull();
  });

  it("keeps a wrap for an address the vault did not return", async () => {
    await deviceWithTwoSecrets("foreign");
    await dropLegacyCopies("starknet", "foreign", appSalt, "0x1");
    expect(await store.get(sharedSlot("foreign"))).not.toBeNull();
    expect(await store.get(chainSlot("foreign", "starknet", salt))).not.toBeNull();
  });

  it("erases every wrap", async () => {
    const held = await deviceWithTwoSecrets("erase");
    await eraseLocalAccount({ userId: "erase", appSalt });
    expect(await holdsAnyWrap({ store, userId: "erase", appSalt: salt })).toBe(false);
    expect(await WebCryptoDeviceUnwrapKey.load({ keyId: held.keyId })).toBeNull();
  });

  it("gives two tabs creating the device key at once the same one", async () => {
    const [a, b] = await Promise.all([1, 2].map(() => WebCryptoDeviceUnwrapKey.loadOrCreate({ keyId: "race" })));
    const stored = await WebCryptoDeviceUnwrapKey.load({ keyId: "race" });
    expect(a.publicKeySec1()).toEqual(stored!.publicKeySec1());
    expect(b.publicKeySec1()).toEqual(stored!.publicKeySec1());
  });
});
