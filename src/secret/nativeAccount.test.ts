import "fake-indexeddb/auto";
import { LocalDeviceUnwrapKey } from "../chains/stellar/DeviceUnwrapKey";
import { resolveNativeSolana } from "../chains/solana/nativeConnect";
import { resolveNativeStarknet } from "../chains/starknet/nativeConnect";
import { resolveNativeStellar } from "../chains/stellar/nativeConnect";
import type { SocialRecoveryCredential } from "../recovery/SocialRecoveryCredential";
import { InMemoryWalletRegistry } from "../registry/WalletRegistry";
import { generateMasterDEK, parseMasterDEK, type MasterDEK } from "./dek";
import { nativeAddress, parseAppSalt, type NativeChain } from "./derive";
import type { DeviceFactor, EnclaveDekPort, WrapStore } from "./DeviceSecret";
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

  connect(user: User, chain: NativeChain) {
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
    };
    if (chain === "solana") return resolveNativeSolana(input);
    if (chain === "stellar") return resolveNativeStellar(input);
    return resolveNativeStarknet(input);
  }
  private readonly scope = `device-${Math.random()}`;

  async sharedDek(user: User) {
    return this.factor.unwrap(this.store.rows.get(user.id)!);
  }
}

const CHAINS: NativeChain[] = ["solana", "stellar", "starknet"];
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
    expect(wallets.map((wallet) => wallet.isNewAccount)).toEqual([true, true, true]);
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

  it("shows the registered address without a key, never another address, when nothing can recover it", async () => {
    const { user, secrets, registered } = await twoSecrets();
    const device = new Device();
    device.store.rows.set(user.id, device.factor.wrap(secrets.solana));
    const native = await resolveNativeStarknet({
      identity: { userId: user.id },
      appSalt,
      registry: user.registries.starknet,
      factor: device.factor,
      store: device.store,
    });
    expect(native).toEqual({ address: registered.starknet, spend: null, isNewAccount: false });
  });
});
