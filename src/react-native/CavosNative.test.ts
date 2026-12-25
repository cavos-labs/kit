import { p256 } from "@noble/curves/p256";
import { RpcProvider } from "starknet";
import { InMemoryWalletRegistry } from "../registry/WalletRegistry";
import { Cavos } from "./CavosNative";
import { fromBase64, toBase64 } from "./encoding";
import { nativeWrapStore } from "./NativeWrapStore";

const unwrapPrivate = new Uint8Array(32).fill(9);
const storage = new Map<string, string>();

const bridge = {
  getOrCreateUnwrapKey: jest.fn(async () => ({
    publicKey: toBase64(p256.getPublicKey(unwrapPrivate, false)),
    securityLevel: "secure-enclave",
  })),
  deriveSharedSecret: jest.fn(async (_alias: string, peer: string) =>
    toBase64(p256.getSharedSecret(unwrapPrivate, fromBase64(peer), false).subarray(1, 33)),
  ),
  getStoredValue: jest.fn(async (key: string) => storage.get(key) ?? null),
  setStoredValue: jest.fn(async (key: string, value: string | null) => {
    if (value === null) storage.delete(key);
    else storage.set(key, value);
  }),
};

jest.mock("expo-modules-core", () => ({ requireNativeModule: () => bridge }), { virtual: true });

const connect = () =>
  Cavos.connect({
    chain: "starknet",
    network: "testnet",
    identity: { userId: "user-1" },
    appSalt: "starkovia",
    paymasterApiKey: "key",
    // A fresh registry each time: the app was closed, nothing survives in memory.
    registry: new InMemoryWalletRegistry(),
  });

beforeEach(() => {
  storage.clear();
  jest.spyOn(RpcProvider.prototype, "getClassHashAt").mockRejectedValue(new Error("Contract not found"));
});

afterEach(() => jest.restoreAllMocks());

describe("Cavos.connect on React Native, Starknet", () => {
  it("keeps the account key in native storage, so a relaunch opens the same account", async () => {
    const first = await connect();
    expect(first.status).toBe("undeployed");
    expect(storage.has("cavos-kit:dek-wrap:user-1")).toBe(true);

    const relaunched = await connect();
    expect(relaunched.address).toBe(first.address);
    expect(relaunched.status).toBe("undeployed");
    expect(relaunched.isNewAccount).toBe(false);
  });

  it("starts over when the stored wrap is unreadable instead of failing to connect", async () => {
    storage.set("cavos-kit:dek-wrap:user-1", toBase64(new Uint8Array(8)));
    await expect(nativeWrapStore().get("user-1")).resolves.toBeNull();
    await expect(connect()).resolves.toMatchObject({ status: "undeployed" });
  });
});

describe("Cavos.connect on React Native, EVM", () => {
  const connectEvm = () =>
    Cavos.connect({
      chain: "evm",
      network: "testnet",
      identity: { userId: "user-1" },
      appSalt: "starkovia",
      registry: new InMemoryWalletRegistry(),
    });

  it("opens the same account after a relaunch, from the key the other chains use", async () => {
    await connect();
    const wrap = storage.get("cavos-kit:dek-wrap:user-1");
    const first = await connectEvm();
    expect(first).toMatchObject({ chain: "evm", status: "ready", address: expect.stringMatching(/^0x[0-9a-fA-F]{40}$/) });
    expect((await connectEvm()).address).toBe(first.address);
    expect(storage.get("cavos-kit:dek-wrap:user-1")).toBe(wrap);
  });
});
