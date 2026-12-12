import { p256 } from "@noble/curves/p256";
import { ec, hash } from "starknet";
import * as WebBrowser from "expo-web-browser";
import { consentMessage } from "../account/consent";
import { loginNonceOf } from "../auth/loginBinding";
import { starknetAddressFromPublicKey, starkPublicKey } from "../chains/starknet/keys";
import { generateMasterDEK } from "../secret/dek";
import { nativeAddress, parseAppSalt } from "../secret/derive";
import { wrapDekToSec1 } from "../secret/wrap";
import { CavosClient } from "./CavosClient";
import { Cavos } from "./CavosNative";
import { fromBase64, toBase64 } from "./encoding";

const unwrapPrivate = new Uint8Array(32).fill(9);
const unwrapPublic = p256.getPublicKey(unwrapPrivate, false);
const storage = new Map<string, string>();

const bridge = {
  getOrCreateUnwrapKey: jest.fn(async () => ({ publicKey: toBase64(unwrapPublic), securityLevel: "secure-enclave" })),
  deriveSharedSecret: jest.fn(async (_alias: string, peer: string) =>
    toBase64(p256.getSharedSecret(unwrapPrivate, fromBase64(peer), false).subarray(1, 33)),
  ),
  getStoredValue: jest.fn(async (key: string) => storage.get(key) ?? null),
  setStoredValue: jest.fn(async (key: string, value: string | null) => {
    if (value === null) storage.delete(key);
    else storage.set(key, value);
  }),
  deleteKeys: jest.fn(async () => undefined),
  authenticateUser: jest.fn(async (_reason: string) => "authenticated"),
};

jest.mock("expo-modules-core", () => ({ requireNativeModule: () => bridge }), { virtual: true });
jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn() }), { virtual: true });

const APP_ID = "0f9d5a1c-3b2e-4c5a-8d7f-1a2b3c4d5e6f";
const APP_SALT = "starkovia";
const IDENTITY_KEY = `cavos-kit:identity:${APP_ID}`;

const client = (overrides: Partial<ConstructorParameters<typeof CavosClient>[0]> = {}) =>
  new CavosClient({
    appId: APP_ID,
    network: "mainnet",
    appSalt: APP_SALT,
    paymasterApiKey: "key",
    redirectUri: "fun.etpay.app://cavos",
    socialRecovery: true,
    ...overrides,
  });

const jwt = (claims: Record<string, unknown>) =>
  `x.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.x`;

/** A Google sign-in on the Cavos page that returns to the app. */
function googleSignIn(sub = "user-1") {
  const token = jwt({ iss: "https://accounts.google.com", sub, nonce: `${APP_ID}.${loginNonceOf(unwrapPublic)}` });
  const answers = (body: unknown) => ({ ok: true, json: async () => body }) as Response;
  jest
    .spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(answers({ url: "https://accounts.google.com/o/oauth2/auth" }))
    .mockResolvedValueOnce(answers({ jwt: token }));
  (WebBrowser.openAuthSessionAsync as jest.Mock).mockResolvedValue({
    type: "success",
    url: `fun.etpay.app://cavos?cavos_auth_code=${"c".repeat(43)}`,
  });
  return token;
}

/** This device holding the key of an account. */
function deviceHoldsAccount(userId: string) {
  const dek = generateMasterDEK();
  storage.set(`cavos-kit:dek-wrap:${userId}`, toBase64(wrapDekToSec1(dek, unwrapPublic)));
  return nativeAddress(dek, "starknet", parseAppSalt(APP_SALT));
}

let connect: jest.SpyInstance;

beforeEach(() => {
  storage.clear();
  connect = jest
    .spyOn(Cavos, "connect")
    .mockImplementation(async (opts) => ({ chain: "starknet", address: opts.identity!.userId, status: "ready" }) as never);
});

afterEach(() => jest.restoreAllMocks());

describe("CavosClient.restore", () => {
  it("is null when nobody signed in on this device", async () => {
    await expect(client().restore()).resolves.toBeNull();
    expect(connect).not.toHaveBeenCalled();
  });

  it("is null when this device no longer holds the account key, so the user signs in", async () => {
    storage.set(IDENTITY_KEY, JSON.stringify({ userId: "user-1" }));
    await expect(client().restore()).resolves.toBeNull();
    expect(connect).not.toHaveBeenCalled();
  });

  it("reopens the account without a sign-in or a recovery credential", async () => {
    storage.set(IDENTITY_KEY, JSON.stringify({ userId: "user-1" }));
    deviceHoldsAccount("user-1");
    const restored = client();
    await expect(restored.restore()).resolves.toMatchObject({ address: "user-1" });
    expect(restored.wallet()).toMatchObject({ address: "user-1" });
    const opts = connect.mock.calls[0][0];
    expect(opts).toMatchObject({ chain: "starknet", network: "mainnet", appSalt: APP_SALT, appId: APP_ID });
    expect(opts.socialRecovery).toBeDefined();
    expect(opts.socialRecoveryCredential).toBeUndefined();
  });
});

describe("CavosClient.signIn", () => {
  it("connects with the fresh login's recovery credential and token", async () => {
    const token = googleSignIn();
    const signedIn = client();
    await expect(signedIn.signIn("google")).resolves.toMatchObject({ address: "user-1" });
    const opts = connect.mock.calls[0][0];
    expect(opts.socialRecoveryCredential).toMatchObject({ idToken: token, provider: "google" });
    expect(opts.auth.getAuthToken()).toBe(token);
    expect(JSON.parse(storage.get(IDENTITY_KEY)!)).toMatchObject({ userId: "user-1" });
  });

  it("leaves recovery out when the app turned it off", async () => {
    googleSignIn();
    await client({ socialRecovery: false }).signIn("google");
    const opts = connect.mock.calls[0][0];
    expect(opts.socialRecovery).toBeUndefined();
    expect(opts.socialRecoveryCredential).toBeUndefined();
  });
});

describe("CavosClient.deleteAccount", () => {
  it("needs a sign-in in this launch", async () => {
    storage.set(IDENTITY_KEY, JSON.stringify({ userId: "user-1" }));
    deviceHoldsAccount("user-1");
    const restored = client();
    await restored.restore();
    await expect(restored.deleteAccount()).rejects.toMatchObject({ code: "not-authenticated" });
  });

  it("confirms with this device's key, then forgets the account here", async () => {
    const address = deviceHoldsAccount("user-1");
    connect.mockImplementation(async () => ({ chain: "starknet", address, status: "ready" }) as never);
    const token = googleSignIn();
    const signedIn = client();
    await signedIn.signIn("google");

    const requests: [string, string, any, string | null][] = [];
    jest.spyOn(globalThis, "fetch").mockImplementation((async (url: URL, init: RequestInit) => {
      const headers = init.headers as Record<string, string>;
      requests.push([String(url), init.method!, JSON.parse(String(init.body)), headers.Authorization ?? null]);
      return { ok: true, json: async () => (init.method === "POST" ? { challenge: "v1.challenge.sig" } : {}) };
    }) as unknown as typeof fetch);

    await signedIn.deleteAccount();

    expect(requests.map(([url, method, , authorization]) => [url, method, authorization])).toEqual([
      ["https://cavos.xyz/api/end-users/me/challenge", "POST", `Bearer ${token}`],
      ["https://cavos.xyz/api/end-users/me", "DELETE", `Bearer ${token}`],
    ]);
    const { proof, challenge } = requests[1][2];
    expect(challenge).toBe("v1.challenge.sig");
    expect(proof.chain).toBe("starknet");
    const digest = hash.starknetKeccak(consentMessage(challenge)).toString(16).padStart(64, "0");
    const [r, s] = proof.signature.map(BigInt);
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(r, s), digest, proof.public_key)).toBe(true);

    expect(signedIn.wallet()).toBeNull();
    expect(storage.has("cavos-kit:dek-wrap:user-1")).toBe(false);
    expect(storage.has(IDENTITY_KEY)).toBe(false);
    expect(bridge.deleteKeys).toHaveBeenCalledWith(`user-1:${APP_SALT}`);
  });

  it("sends no proof from a device that does not hold the key", async () => {
    googleSignIn();
    const signedIn = client();
    await signedIn.signIn("google");
    const bodies: any[] = [];
    jest.spyOn(globalThis, "fetch").mockImplementation((async (_url: URL, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)));
      return { ok: true, json: async () => ({ challenge: "v1.challenge.sig" }) };
    }) as unknown as typeof fetch);
    await signedIn.deleteAccount();
    expect(bodies[1]).not.toHaveProperty("proof");
  });
});

describe("CavosClient.exportPrivateKey", () => {
  /** A Google sign-in in this launch, on a device that holds the account's key. */
  async function signedInHolder() {
    const address = deviceHoldsAccount("user-1");
    connect.mockImplementation(async () => ({ chain: "starknet", address, status: "ready" }) as never);
    const token = googleSignIn();
    const signedIn = client();
    await signedIn.signIn("google");
    return { address, token, signedIn };
  }

  function backend(refuse = false) {
    const requests: [string, any, string | null][] = [];
    jest.spyOn(globalThis, "fetch").mockImplementation((async (url: URL, init: RequestInit) => {
      const headers = init.headers as Record<string, string>;
      requests.push([String(url), JSON.parse(String(init.body)), headers.Authorization ?? null]);
      if (String(url).endsWith("/challenge")) return { ok: true, json: async () => ({ challenge: "v1.challenge.sig" }) };
      if (refuse) return { ok: false, status: 403, text: async () => '{"error":"fresh_sign_in_required"}' };
      return { ok: true, json: async () => ({ recorded: true }) };
    }) as unknown as typeof fetch);
    return requests;
  }

  beforeEach(() => bridge.authenticateUser.mockResolvedValue("authenticated"));

  it("needs a sign-in in this launch", async () => {
    storage.set(IDENTITY_KEY, JSON.stringify({ userId: "user-1" }));
    deviceHoldsAccount("user-1");
    const restored = client();
    await restored.restore();
    bridge.authenticateUser.mockClear();
    await expect(restored.exportPrivateKey()).rejects.toMatchObject({ code: "not-authenticated" });
    expect(bridge.authenticateUser).not.toHaveBeenCalled();
  });

  it("returns the key once the device owner authenticates and Cavos records the export", async () => {
    const { address, token, signedIn } = await signedInHolder();
    const requests = backend();

    const exported = await signedIn.exportPrivateKey("Show your ETP key");

    expect(bridge.authenticateUser).toHaveBeenCalledWith("Show your ETP key");
    expect(requests.map(([url, , authorization]) => [url, authorization])).toEqual([
      ["https://cavos.xyz/api/end-users/me/challenge", `Bearer ${token}`],
      ["https://cavos.xyz/api/end-users/me/key-export", `Bearer ${token}`],
    ]);
    expect(requests[0][1].action).toBe("export_key");
    const { challenge, proof } = requests[1][1];
    const digest = hash.starknetKeccak(consentMessage(challenge)).toString(16).padStart(64, "0");
    const [r, s] = proof.signature.map(BigInt);
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(r, s), digest, proof.public_key)).toBe(true);

    expect(exported).toMatchObject({ chain: "starknet", address });
    expect(starknetAddressFromPublicKey(starkPublicKey(exported.privateKey))).toBe(address);
  });

  it("asks Cavos for nothing when the device owner cancels", async () => {
    const { signedIn } = await signedInHolder();
    const requests = backend();
    bridge.authenticateUser.mockResolvedValue("cancelled");
    await expect(signedIn.exportPrivateKey()).rejects.toMatchObject({ code: "cancelled" });
    expect(requests).toHaveLength(0);
  });

  it("refuses on a device with no screen lock", async () => {
    const { signedIn } = await signedInHolder();
    const requests = backend();
    bridge.authenticateUser.mockResolvedValue("unavailable");
    await expect(signedIn.exportPrivateKey()).rejects.toMatchObject({ code: "unavailable" });
    expect(requests).toHaveLength(0);
  });

  it("asks for a new sign-in when Cavos finds the last one too old", async () => {
    const { signedIn } = await signedInHolder();
    backend(true);
    await expect(signedIn.exportPrivateKey()).rejects.toMatchObject({ code: "not-authenticated" });
  });
});
