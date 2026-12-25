import "fake-indexeddb/auto";
import { LocalDeviceUnwrapKey } from "../chains/stellar/DeviceUnwrapKey";
import { resolveNativeEvm } from "../chains/evm/nativeConnect";
import { resolveNativeSolana } from "../chains/solana/nativeConnect";
import { resolveNativeStarknet } from "../chains/starknet/nativeConnect";
import { resolveNativeStellar } from "../chains/stellar/nativeConnect";
import type { SocialRecoveryCredential } from "../recovery/SocialRecoveryCredential";
import { InMemoryWalletRegistry } from "../registry/WalletRegistry";
import { generateMasterDEK, parseMasterDEK, type MasterDEK } from "./dek";
import { nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import type { DeviceFactor, EnclaveDekPort, WrapStore } from "./DeviceSecret";
import type { ResolveNativeInput } from "./nativeAccount";
import { chainSlot } from "./localWraps";
import { wrapDek } from "./passkeyWrap";
import { deviceFactorFromUnwrapKey } from "./factor";
import { wrapDekToSec1, type WrappedDEK } from "./wrap";

const appSalt = "app-salt";
const salt = parseAppSalt(appSalt);
const credential: SocialRecoveryCredential = { idToken: "a.b.c", tokenFingerprint: "fp", provider: "google" };
const later = () => new Promise((resolve) => setTimeout(resolve, 1));

class MemoryStore implements WrapStore {
  readonly rows = new Map<string, WrappedDEK>();
  async get(slot: string) {
    await later();
    return this.rows.get(slot) ?? null;
  }
  async put(slot: string, wrap: WrappedDEK) {
    await later();
    this.rows.set(slot, wrap);
  }
  async clear(slot: string) {
    this.rows.delete(slot);
  }
}

/** Like the real one: a record per wallet address, found again by identity. */
class Enclave implements EnclaveDekPort {
  readonly records = new Map<string, MasterDEK>();
  down = false;
  async lookupDek() {
    await later();
    const [address] = this.records.keys();
    return address ? { address } : null;
  }
  async enrollDek({ address, dek }: { address: string; dek: MasterDEK }) {
    await later();
    if (this.down) throw new Error("enclave down");
    if (this.records.has(address)) return { kind: "already-enrolled" as const, address };
    this.records.set(address, parseMasterDEK(Uint8Array.from(dek)));
    return { kind: "enrolled" as const };
  }
  async wrapDekToFactor({ address, recipientSec1 }: { address: string; recipientSec1: Uint8Array }) {
    const dek = this.records.get(address);
    if (!dek) throw new Error("not_enrolled");
    return wrapDekToSec1(dek, recipientSec1);
  }
}

class User {
  readonly enclave = new Enclave();
  readonly registries: Record<NativeChain, InMemoryWalletRegistry> = {
    solana: new InMemoryWalletRegistry(),
    stellar: new InMemoryWalletRegistry(),
    starknet: new InMemoryWalletRegistry(),
    evm: new InMemoryWalletRegistry(),
  };
  constructor(readonly id: string) {}

  async register(chain: NativeChain, address: string) {
    await this.registries[chain].register({ userId: this.id, address, initialSigner: { x: 0n, y: 0n } });
  }
  async registered(chain: NativeChain) {
    return (await this.registries[chain].lookup(this.id))?.address;
  }
}

class Device {
  readonly store = new MemoryStore();
  readonly factor: DeviceFactor = deviceFactorFromUnwrapKey(LocalDeviceUnwrapKey.generate());

  connect(user: User, chain: NativeChain, more: Partial<ResolveNativeInput> = {}) {
    const input = {
      identity: { userId: user.id },
      appSalt,
      registry: user.registries[chain],
      credential,
      recovery: user.enclave,
      factor: this.factor,
      store: this.store,
      // Control keys persist per browser, so each device needs its own scope.
      keyScope: this.scope,
      ...more,
    } as Parameters<typeof resolveNativeSolana>[0];
    if (chain === "solana") return resolveNativeSolana(input);
    if (chain === "stellar") return resolveNativeStellar(input);
    if (chain === "evm") return resolveNativeEvm(input as Parameters<typeof resolveNativeEvm>[0]);
    return resolveNativeStarknet(input as Parameters<typeof resolveNativeStarknet>[0]);
  }
  private readonly scope = `device-${Math.random()}`;

  async sharedDek(user: User) {
    return this.factor.unwrap(this.store.rows.get(user.id)!);
  }
}

const CHAINS: NativeChain[] = ["solana", "stellar", "starknet", "evm"];
let nextUser = 0;
const newUser = () => new User(`user-${nextUser++}`);
const addresses = (wallets: { address: string }[]) => wallets.map((wallet) => wallet.address);

describe("one master secret per user", () => {
  it("derives every chain from one secret when they connect together", async () => {
    const user = newUser();
    const device = new Device();
    const wallets = await Promise.all(CHAINS.map((chain) => device.connect(user, chain)));

    const dek = await device.sharedDek(user);
    expect(addresses(wallets)).toEqual(CHAINS.map((chain) => nativeAddress(dek, chain, salt)));
    expect(wallets.map((wallet) => wallet.isNewAccount)).toEqual([true, true, true, true]);
    for (const sealed of user.enclave.records.values()) expect(sealed).toEqual(dek);
  });

  it("opens the same addresses on a new device, and again after a reload", async () => {
    const user = newUser();
    const first = new Device();
    const created = addresses(await Promise.all(CHAINS.map((chain) => first.connect(user, chain))));

    const second = new Device();
    for (let visit = 0; visit < 2; visit++) {
      expect(addresses(await Promise.all(CHAINS.map((chain) => second.connect(user, chain))))).toEqual(created);
    }
  });

  it("reports a new account to both of two identical connects", async () => {
    const user = newUser();
    const device = new Device();
    const [a, b] = await Promise.all([device.connect(user, "starknet"), device.connect(user, "starknet")]);
    expect(a.address).toBe(b.address);
    expect([a.isNewAccount, b.isNewAccount]).toEqual([true, true]);
  });

  it("reuses the secret on the next chain when sealing the first one failed", async () => {
    const user = newUser();
    const device = new Device();
    user.enclave.down = true;
    await expect(device.connect(user, "solana")).rejects.toThrow("enclave down");
    user.enclave.down = false;

    const starknet = await device.connect(user, "starknet");
    const solana = await device.connect(user, "solana");
    const dek = await device.sharedDek(user);
    expect(starknet.address).toBe(nativeAddress(dek, "starknet", salt));
    expect(solana.address).toBe(nativeAddress(dek, "solana", salt));
    expect(solana.address).toBe(await user.registered("solana"));
  });

  it("does not hand the next chain a secret that lost the address to another device", async () => {
    const user = newUser();
    const winner = generateMasterDEK();
    const winnerAddress = nativeAddress(winner, "solana", salt);
    const device = new Device();
    const registry = user.registries.solana;
    const register = registry.register.bind(registry);
    registry.register = async (params) => {
      // The other device registers between this one's lookup and its claim.
      await register({ ...params, address: winnerAddress });
      user.enclave.records.set(winnerAddress, winner);
      return register(params);
    };

    const [solana, starknet] = await Promise.all([device.connect(user, "solana"), device.connect(user, "starknet")]);
    expect(solana.address).toBe(winnerAddress);
    expect(starknet.address).toBe(nativeAddress(winner, "starknet", salt));
  });
});

describe("users who already have two secrets", () => {
  async function twoSecrets() {
    const user = newUser();
    const secrets = { solana: generateMasterDEK(), starknet: generateMasterDEK() };
    const registered = {
      solana: nativeAddress(secrets.solana, "solana", salt),
      starknet: nativeAddress(secrets.starknet, "starknet", salt),
    };
    for (const chain of ["solana", "starknet"] as const) {
      await user.register(chain, registered[chain]);
      user.enclave.records.set(registered[chain], parseMasterDEK(Uint8Array.from(secrets[chain])));
    }
    return { user, secrets, registered };
  }

  it("opens Starknet at its registered address when the device holds the other chain's secret", async () => {
    const { user, secrets, registered } = await twoSecrets();
    const device = new Device();
    device.store.rows.set(user.id, device.factor.wrap(secrets.solana));

    expect((await device.connect(user, "starknet")).address).toBe(registered.starknet);
    expect(await device.sharedDek(user)).toEqual(secrets.solana);
  });

  it("keeps both accounts on a new device, across reloads and with the registry unreachable", async () => {
    const { user, registered } = await twoSecrets();
    const device = new Device();
    for (let visit = 0; visit < 2; visit++) {
      const [solana, starknet] = await Promise.all([device.connect(user, "solana"), device.connect(user, "starknet")]);
      expect(solana.address).toBe(registered.solana);
      expect(starknet.address).toBe(registered.starknet);
    }
    user.registries.starknet.lookup = async () => {
      throw new Error("offline");
    };
    expect((await device.connect(user, "starknet")).address).toBe(registered.starknet);
  });

  it("keeps opening it after a passkey seals its secret, and does not fail on another device", async () => {
    const { user, secrets, registered } = await twoSecrets();
    const prf = new Uint8Array(32).fill(7);
    const wraps = [{ credentialId: new Uint8Array([1]), wrap: wrapDek(secrets.solana, prf, { appId: "app", userId: user.id }) }];
    let prompts = 0;
    const passkey = {
      recovery: undefined,
      credential: undefined,
      appId: "app",
      passkeyWraps: { list: async () => wraps, save: async () => undefined },
      passkey: {
        enroll: async () => ({ credentialId: new Uint8Array([1]) }),
        getSecret: async () => (prompts++, prf.slice()),
      },
    } as Partial<ResolveNativeInput>;
    const device = new Device();
    device.store.rows.set(user.id, device.factor.wrap(secrets.solana));
    expect((await device.connect(user, "starknet", passkey)).address).toBe(nativeAddress(secrets.solana, "starknet", salt));
    expect(prompts).toBe(0);
    expect(await new Device().connect(user, "starknet", passkey)).toEqual({ address: registered.starknet, spend: null, isNewAccount: false });
  });

  it("keeps the Starknet account older versions opened when nothing can open the registered one", async () => {
    const { user, secrets, registered } = await twoSecrets();
    const device = new Device();
    const alone = { recovery: undefined, credential: undefined };
    expect(await device.connect(user, "starknet", alone)).toEqual({ address: registered.starknet, spend: null, isNewAccount: false });

    device.store.rows.set(user.id, device.factor.wrap(secrets.solana));
    const opened = nativeAddress(secrets.solana, "starknet", salt);
    for (let visit = 0; visit < 2; visit++) {
      const [starknet, evm] = await Promise.all([device.connect(user, "starknet", alone), device.connect(user, "evm", alone)]);
      expect(starknet.address).toBe(opened);
      expect((starknet as { spend: { address(): string } }).spend.address()).toBe(opened);
      expect(evm.address).toBe(nativeAddress(secrets.solana, "evm", salt));
    }
  });
});

describe("a device that never opened the user's Starknet account", () => {
  it("shows its registered address without a key, also after creating another chain here", async () => {
    const user = newUser();
    const registered = nativeAddress(generateMasterDEK(), "starknet", salt);
    await user.register("starknet", registered);
    const device = new Device();
    const alone = { recovery: undefined, credential: undefined };
    await device.connect(user, "evm", alone);
    expect(await device.connect(user, "starknet", alone)).toEqual({ address: registered, spend: null, isNewAccount: false });

    user.registries.starknet.lookup = async () => {
      throw new Error("no login token");
    };
    await expect(device.connect(user, "starknet", alone)).rejects.toThrow("no login token");
  });
});

/** An app that recovers with a passkey, or with nothing at all. */
describe("a chain added without the enclave", () => {
  const without = { recovery: undefined, credential: undefined };

  function passkeyOf(user: User) {
    const prf = new Uint8Array(32).fill(7);
    const wraps: { credentialId: Uint8Array; wrap: ReturnType<typeof wrapDek> }[] = [];
    let declined = false;
    return {
      backUp: (dek: MasterDEK) => wraps.push({ credentialId: new Uint8Array([1]), wrap: wrapDek(dek, prf, { appId: "app", userId: user.id }) }),
      decline: () => (declined = true),
      input: {
        ...without,
        appId: "app",
        passkeyWraps: { list: async () => wraps, save: async () => undefined },
        passkey: {
          enroll: async () => ({ credentialId: new Uint8Array([1]) }),
          getSecret: async () => {
            if (declined) throw new Error("cancelled");
            return prf.slice();
          },
        },
      } as Partial<ResolveNativeInput>,
    };
  }

  it.each(["evm", "starknet"] as const)("registers the %s address before showing it, so no other device can take its place", async (chain) => {
    const user = newUser();
    const first = new Device();
    await first.connect(user, "solana", without);
    const opened = await first.connect(user, chain, without);
    expect(opened).toMatchObject({ address: await user.registered(chain), isNewAccount: true });

    const second = await new Device().connect(user, chain, without);
    expect(second).toEqual({ address: opened.address, spend: null, isNewAccount: false });
    expect(await first.connect(user, chain, without)).toMatchObject({ address: opened.address, isNewAccount: false });
  });

  it("shows no address when it cannot be registered", async () => {
    const user = newUser();
    const device = new Device();
    await device.connect(user, "solana", without);
    user.registries.evm.register = async () => {
      throw new Error("offline");
    };
    await expect(device.connect(user, "evm", without)).rejects.toThrow("offline");
  });

  it("opens a chain first used on a new device with the secret the passkey backs up", async () => {
    const user = newUser();
    const passkey = passkeyOf(user);
    const first = new Device();
    await first.connect(user, "solana", passkey.input);
    const dek = await first.sharedDek(user);
    passkey.backUp(dek);

    const evm = await new Device().connect(user, "evm", passkey.input);
    expect(evm.address).toBe(nativeAddress(dek, "evm", salt));
    expect((await new Device().connect(user, "evm", passkey.input)).spend?.address()).toBe(evm.address);
  });

  it("creates no second secret when the user declines the passkey", async () => {
    const user = newUser();
    const passkey = passkeyOf(user);
    const first = new Device();
    await first.connect(user, "solana", passkey.input);
    passkey.backUp(await first.sharedDek(user));
    passkey.decline();
    await expect(new Device().connect(user, "evm", passkey.input)).rejects.toThrow("confirm with your passkey");
    expect(await user.registered("evm")).toBeUndefined();
  });

  it("never replaces a stored secret it could not open", async () => {
    const user = newUser();
    const device = new Device();
    const starknet = await device.connect(user, "starknet", without);
    const busy: DeviceFactor = {
      ...device.factor,
      unwrap: async () => {
        throw new Error("keystore busy");
      },
    };
    await expect(device.connect(user, "evm", { ...without, factor: busy })).rejects.toThrow("keystore busy");
    expect((await device.connect(user, "starknet", without)).spend?.address()).toBe(starknet.address);
    expect((await device.connect(user, "evm", without)).spend?.address()).toBe(await user.registered("evm"));
  });

  it("keeps the secrets of two app salts apart", async () => {
    const user = newUser();
    const device = new Device();
    const mine = await device.connect(user, "starknet", without);
    const elsewhere = { registry: new InMemoryWalletRegistry(), appSalt: "other", factor: deviceFactorFromUnwrapKey(LocalDeviceUnwrapKey.generate()) };
    for (let visit = 0; visit < 2; visit++) await device.connect(user, "starknet", { ...without, ...elsewhere });
    expect((await device.connect(user, "starknet", without)).spend?.address()).toBe(mine.address);
  });

  it("drops the secret that lost its address, so it is not shown with Cavos unreachable", async () => {
    const user = newUser();
    const device = new Device();
    const winner = nativeAddress(generateMasterDEK(), "evm", salt);
    const registry = user.registries.evm;
    const register = registry.register.bind(registry);
    registry.register = async (params) => {
      await register({ ...params, address: winner });
      return register(params);
    };
    expect(await device.connect(user, "evm", without)).toMatchObject({ address: winner, spend: null });
    expect(device.store.rows.has(chainSlot(user.id, "evm", salt))).toBe(false);
  });

  it("finds a secret that is only in another chain's slot", async () => {
    const user = newUser();
    const device = new Device();
    const [a, b] = [generateMasterDEK(), generateMasterDEK()];
    await user.register("starknet", nativeAddress(a, "starknet", salt));
    device.store.rows.set(chainSlot(user.id, "solana", salt), device.factor.wrap(a));
    device.store.rows.set(user.id, device.factor.wrap(b));
    expect((await device.connect(user, "starknet", without)).spend?.address()).toBe(nativeAddress(a, "starknet", salt));
  });
});
