import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { NativeDeviceUnwrapKey } from "./NativeDeviceUnwrapKey";
import { NativeCavosAuth } from "./NativeCavosAuth";
import { eciesWrapDEK } from "../chains/stellar/envelope";
import { fromBase64, toBase64 } from "./encoding";
import { loginNonceOf } from "../auth/loginBinding";
import * as WebBrowser from "expo-web-browser";
import { verifyNitroAttestation } from "../recovery/nitro/attestation";

const signingPrivate = new Uint8Array(32).fill(7);
const unwrapPrivate = new Uint8Array(32).fill(9);
const signingPublic = p256.getPublicKey(signingPrivate, false);
const unwrapPublic = p256.getPublicKey(unwrapPrivate, false);
const storage = new Map<string, string>();

const bridge = {
  getOrCreateSigningKey: jest.fn(async () => ({ publicKey: toBase64(signingPublic), securityLevel: "tee" })),
  sign: jest.fn(async (_alias: string, payload: string) =>
    toBase64(p256.sign(sha256(fromBase64(payload)), signingPrivate).toDERRawBytes())),
  getOrCreateUnwrapKey: jest.fn(async () => ({ publicKey: toBase64(unwrapPublic), securityLevel: "tee" })),
  deriveSharedSecret: jest.fn(async (_alias: string, peer: string) => {
    const shared = p256.getSharedSecret(unwrapPrivate, fromBase64(peer), false);
    return toBase64(shared.subarray(1, 33));
  }),
  randomBytes: jest.fn(async (length: number) => toBase64(new Uint8Array(length).fill(13))),
  getStoredValue: jest.fn(async (key: string) => storage.get(key) ?? null),
  setStoredValue: jest.fn(async (key: string, value: string | null) => {
    if (value === null) storage.delete(key);
    else storage.set(key, value);
  }),
  deleteKeys: jest.fn(async () => undefined),
};

jest.mock("expo-modules-core", () => ({ requireNativeModule: () => bridge }), { virtual: true });
jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn() }), { virtual: true });
jest.mock("../recovery/nitro/attestation", () => ({ verifyNitroAttestation: jest.fn() }));

const APP_ID = "0f9d5a1c-3b2e-4c5a-8d7f-1a2b3c4d5e6f";
const SESSION_ID = "7ee71f25-9f59-43f6-8091-317a94074209";
const text = (value: string) => new TextEncoder().encode(value);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const unb64 = (value: string) => new Uint8Array(Buffer.from(value, "base64url"));

let emailFetch: jest.SpyInstance | undefined;
afterEach(() => emailFetch?.mockRestore());

/** The backend and the enclave of an email sign-in, the enclave's side on Node's WebCrypto. */
async function fakeEmailEnclave(options: { nonce?: string } = {}) {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const binding = new Uint8Array(await crypto.subtle.digest("SHA-256", text(SESSION_ID)));
  (verifyNitroAttestation as jest.Mock).mockResolvedValue({ publicKey: publicRaw, userData: binding });
  const requests: [string, unknown][] = [];
  let job: unknown;
  let token = "";
  emailFetch = jest.spyOn(globalThis, "fetch").mockImplementation((async (url: string, init: { body: string }) => {
    const body = JSON.parse(init.body);
    const path = new URL(url).pathname;
    requests.push([path, body]);
    if (path === "/api/oauth/email/code") return { ok: true, json: async () => ({ status: "sent" }) };
    if (path === "/api/oauth/email/session") {
      return { ok: true, json: async () => ({ session_id: SESSION_ID, attestation_document_b64: "AAAA" }) };
    }
    const clientRaw = unb64(body.job.client_public_key_b64);
    const client = await crypto.subtle.importKey("raw", clientRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: client }, pair.privateKey, 256);
    const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const key = (info: string) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: text(SESSION_ID), info: text(info) },
      hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
    job = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(body.job.nonce_b64), additionalData: text(SESSION_ID) },
      await key("cavos-confidential-channel-v1"),
      unb64(body.job.ciphertext_b64),
    )));
    const claims = {
      iss: "https://enclave.cavos.xyz",
      aud: "cavos-email",
      sub: "a".repeat(64),
      email: (job as { email: string }).email,
      nonce: options.nonce ?? `${APP_ID}.${loginNonceOf(clientRaw)}`,
    };
    token = `${b64(text('{"alg":"ES256"}'))}.${b64(text(JSON.stringify(claims)))}.sig`;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: text(SESSION_ID) },
      await key("cavos-confidential-channel-v1/response"),
      text(JSON.stringify({ result: "email_verified", id_token: token })),
    );
    return { ok: true, json: async () => ({ sealed_result: { nonce_b64: b64(iv), ciphertext_b64: b64(new Uint8Array(sealed)) } }) };
  }) as unknown as typeof fetch);
  return { requests: () => requests, job: () => job, token: () => token };
}

describe("React Native key adapters", () => {
  test("native ECDH opens the same Stellar ECIES envelope", async () => {
    const key = await NativeDeviceUnwrapKey.loadOrCreate({ keyId: "user:app:stellar" });
    const dek = new Uint8Array(32).fill(11);
    const wrapped = eciesWrapDEK(dek, key.publicKeySec1());
    await expect(key.unwrap(wrapped)).resolves.toEqual(dek);
  });

  test("hardware-only policy rejects an OS-protected fallback", async () => {
    bridge.getOrCreateUnwrapKey.mockResolvedValueOnce({ publicKey: toBase64(unwrapPublic), securityLevel: "os-protected" });
    await expect(NativeDeviceUnwrapKey.loadOrCreate({ keyId: "fallback", minimumKeySecurity: "hardware" }))
      .rejects.toThrow("hardware-backed key required");
  });
});

describe("NativeCavosAuth", () => {
  beforeEach(() => storage.clear());

  test("persists callback identity, restores it, and logout keeps device keys", async () => {
    const auth = new NativeCavosAuth({ appId: "app", redirectUri: "cavos://auth" });
    const nonce = loginNonceOf(unwrapPublic);
    const payload = toBase64(new TextEncoder().encode(JSON.stringify({
      iss: "https://accounts.google.com",
      sub: "user-1",
      email: "a@b.test",
      nonce: `0f9d5a1c-3b2e-4c5a-8d7f-1a2b3c4d5e6f.${nonce}`,
      iat: 1_700_000_000,
    })))
      .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    const token = `x.${payload}.x`;
    const callback = `cavos://auth?cavos_auth_code=${"c".repeat(43)}`;
    const answers = (body: unknown) => ({ ok: true, json: async () => body }) as Response;

    // A token is never read from the callback URL.
    await expect(auth.handleCallback(`cavos://auth?auth_data=${token}`)).rejects.toThrow("no sign-in code");

    // A callback this app did not ask for is refused before anything is kept.
    const exchange = jest.spyOn(globalThis, "fetch").mockResolvedValue(answers({ jwt: token }));
    await expect(auth.handleCallback(callback)).rejects.toThrow("did not start here");
    expect(() => auth.getSocialRecoveryCredential()).toThrow("fresh social login");
    exchange.mockRestore();

    const fetchMock = jest
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(answers({ url: "https://provider.test/authorize" }))
      .mockResolvedValueOnce(answers({ jwt: token }));
    (WebBrowser.openAuthSessionAsync as jest.Mock).mockResolvedValue({ type: "success", url: callback });
    const identity = await auth.login("google");
    expect(String(fetchMock.mock.calls[0][0])).toContain(`nonce=${nonce}`);
    fetchMock.mockRestore();

    expect(identity).toMatchObject({ userId: "user-1", email: "a@b.test" });
    expect(auth.getSocialRecoveryCredential()).toMatchObject({
      idToken: token,
      tokenFingerprint: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    });
    expect(auth.getLoginKey()?.publicKeyRaw()).toEqual(unwrapPublic);

    const restored = await new NativeCavosAuth({ appId: "app", redirectUri: "cavos://auth" }).restoreIdentity();
    expect(restored).toEqual(identity);
    await auth.clearStoredIdentity();
    expect(await auth.restoreIdentity()).toBeNull();
    expect(() => auth.getSocialRecoveryCredential()).toThrow("fresh social login");
    expect(auth.getLoginKey()).toBeNull();
    expect(bridge.deleteKeys.mock.calls).toEqual([["cavos-login:app"], ["cavos-login:app"]]);
  });

  test("signs in by email through the attested enclave with the native login key", async () => {
    const enclave = await fakeEmailEnclave();
    const auth = new NativeCavosAuth({ appId: APP_ID, redirectUri: "myapp://cb", backendUrl: "https://cavos.test" });

    await expect(auth.verifyOtp("ada@example.com", "qpzry9x8g")).rejects.toMatchObject({ code: "not-authenticated" });

    await auth.sendOtp("  Ada@Example.COM ");
    const identity = await auth.verifyOtp("ada@example.com", "QPZ-RY9 X8G");

    expect(enclave.requests()).toEqual([
      ["/api/oauth/email/code", { app_id: APP_ID, email: "ada@example.com", login_binding: loginNonceOf(unwrapPublic) }],
      ["/api/oauth/email/session", { app_id: APP_ID }],
      ["/api/oauth/email/verify", expect.objectContaining({ session_id: SESSION_ID })],
    ]);
    expect(enclave.job()).toEqual({ action: "verify_email", email: "ada@example.com", code: "qpzry9x8g" });
    expect(identity).toMatchObject({ userId: "a".repeat(64), email: "ada@example.com", provider: "email" });
    expect(auth.getAuthToken()).toBe(enclave.token());
    expect(auth.getSocialRecoveryCredential().idToken).toBe(enclave.token());

    await auth.clearStoredIdentity();
    expect(auth.getAuthToken()).toBeNull();
  });

  test("refuses an email token bound to another login", async () => {
    await fakeEmailEnclave({ nonce: `${APP_ID}.${"x".repeat(43)}` });
    const auth = new NativeCavosAuth({ appId: APP_ID, redirectUri: "myapp://cb", backendUrl: "https://cavos.test" });
    await auth.sendOtp("ada@example.com");
    await expect(auth.verifyOtp("ada@example.com", "qpzry9x8g")).rejects.toMatchObject({ code: "callback-invalid" });
    expect(auth.getAuthToken()).toBeNull();
  });
});
