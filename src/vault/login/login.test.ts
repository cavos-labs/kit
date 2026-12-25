import "fake-indexeddb/auto";
import { loginNonceOf } from "../../auth/loginBinding";
import { WebCryptoLoginKey } from "../../auth/loginKey";
import { base64UrlToBytes, bytesToBase64Url, utf8ToBytes } from "../../crypto/encoding";
import { createVaultHandler } from "../host";
import { memoryLedger } from "../ledger";
import { STRICT_POLICY } from "../limits";
import type { ConnectParams, VaultProfile } from "../protocol";
import { memorySessions } from "../session";
import { createFrameLogin, type FrameLogin } from "./frame";
import { newMailbox, openLoginResult, sealLoginResult, type LoginResult } from "./mailbox";
import { LOGIN_HELLO, type LoginOffer } from "./offer";
import { rememberPending, takePending } from "./pending";

const APP_ID = "0f9d5a1c-3b2e-4c5a-8d7f-1a2b3c4d5e6f";
const VAULT = "https://vault.cavos.xyz";
const GOOGLE_CLIENT = "cavos-google";

class MemoryStorage {
  [key: string]: unknown;
  getItem(key: string) {
    return Object.prototype.hasOwnProperty.call(this, key) ? (this[key] as string) : null;
  }
  setItem(key: string, value: string) {
    this[key] = value;
  }
  removeItem(key: string) {
    delete this[key];
  }
}

async function googleSigner() {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k" };
  const part = (value: unknown) => bytesToBase64Url(utf8ToBytes(JSON.stringify(value)));
  return {
    keys: async () => [jwk],
    async token(claims: Record<string, unknown>) {
      const exp = Math.floor(Date.now() / 1000) + 3600;
      const body = `${part({ alg: "RS256", kid: "k" })}.${part({ iss: "https://accounts.google.com", aud: GOOGLE_CLIENT, exp, ...claims })}`;
      const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, utf8ToBytes(body) as BufferSource);
      return `${body}.${bytesToBase64Url(new Uint8Array(signature))}`;
    },
  };
}

/** A frame whose window is played by the test. */
function frame() {
  const boxes = new Map<string, string>();
  const login = createFrameLogin({
    appId: APP_ID,
    origin: VAULT,
    collect: async (mailbox) => {
      const sealed = boxes.get(mailbox) ?? null;
      boxes.delete(mailbox);
      return sealed;
    },
    wait: () => new Promise((resolve) => setTimeout(resolve, 1)),
  });
  /** What a window at `origin` hears back when it says hello for `request`. */
  const hello = (request: string, origin = VAULT): LoginOffer | null => {
    let heard: LoginOffer | null = null;
    const source = { postMessage: (offer: LoginOffer, target: string) => (heard = target === VAULT ? offer : null) };
    login.onMessage({ origin, source: source as unknown as Window, data: { type: LOGIN_HELLO, request } });
    return heard;
  };
  const meet = async (request: string): Promise<LoginOffer> => {
    for (;;) {
      const offer = hello(request);
      if (offer) return offer;
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
  };
  const deliver = async (offer: LoginOffer, result: LoginResult) => {
    boxes.set(offer.mailbox, await sealLoginResult(base64UrlToBytes(offer.publicKey), offer.mailbox, result));
  };
  return { login, hello, meet, deliver, boxes };
}

describe("the sign-in mailbox", () => {
  it("opens only with the login key and only in its own mailbox", async () => {
    const key = await WebCryptoLoginKey.create("seal");
    const other = await WebCryptoLoginKey.create("other");
    const mailbox = newMailbox();
    const result: LoginResult = { kind: "token", token: "a.b.c" };
    const sealed = await sealLoginResult(key.publicKeyRaw(), mailbox, result);

    expect(await openLoginResult(key, mailbox, sealed)).toEqual(result);
    expect(sealed).not.toContain(bytesToBase64Url(utf8ToBytes("a.b.c")));
    await expect(openLoginResult(other, mailbox, sealed)).rejects.toThrow();
    await expect(openLoginResult(key, newMailbox(), sealed)).rejects.toThrow();
    const flipped = sealed.slice(0, -2) + (sealed.endsWith("AA") ? "BB" : "AA");
    await expect(openLoginResult(key, mailbox, flipped)).rejects.toThrow();
  });
});

describe("the frame's half", () => {
  it("answers only the vault's origin, and only for the sign-in the page asked for", async () => {
    const { login, hello, meet, deliver } = frame();
    expect(hello("one")).toBeNull();
    const running = login.run("google", "one");
    const offer = await meet("one");
    expect(hello("one", "https://app.example")).toBeNull();
    expect(hello("two")).toBeNull();
    await deliver(offer, { kind: "refused" });
    expect((await running).result).toEqual({ kind: "refused" });
    expect(hello("one")).toBeNull();
  });

  it("drops a sign-in when a new one starts", async () => {
    const { login, hello, meet, deliver } = frame();
    const first = login.run("google", "one");
    const dropped = expect(first).rejects.toThrow("replaced");
    await meet("one");
    const second = login.run("github", "two");
    const offer = await meet("two");
    await dropped;
    expect(hello("one")).toBeNull();
    await deliver(offer, { kind: "refused" });
    await second;
  });

  it("gives up when nobody finishes", async () => {
    let now = 0;
    const login = createFrameLogin({
      appId: APP_ID,
      origin: VAULT,
      collect: async () => {
        throw new Error("offline");
      },
      wait: async () => void (now += 60_000),
      now: () => now,
    });
    await expect(login.run("google", "one")).rejects.toThrow("not finished in time");
  });
});

describe("the window's record of its sign-ins", () => {
  const offer = (nonce: string) => ({ nonce, provider: "google", publicKey: "p", mailbox: `m-${nonce}` }) as LoginOffer;
  beforeEach(() => Object.assign(globalThis, { localStorage: new MemoryStorage(), sessionStorage: new MemoryStorage() }));

  it("knows only the logins it took to a provider, once each and not for ever", () => {
    rememberPending(offer("mine"), 0);
    expect(takePending("script", 1)).toBeNull();
    expect(takePending("mine", 1)?.mailbox).toBe("m-mine");
    expect(takePending("mine", 1)).toBeNull();
    rememberPending(offer("old"), 0);
    expect(takePending("old", 11 * 60_000)).toBeNull();
  });

  it("falls back to this window's own login when the answer names none", () => {
    expect(takePending(null, 0)).toBeNull();
    rememberPending(offer("other-tab"), 0);
    rememberPending(offer("mine"), 0);
    expect(takePending(null, 1)?.mailbox).toBe("m-mine");
  });
});

describe("signing in through the vault", () => {
  async function vault() {
    const google = await googleSigner();
    const { login, meet, deliver } = frame();
    const connects: { token: string | null; credential?: string }[] = [];
    const handle = createVaultHandler({
      appId: APP_ID,
      backendUrl: "https://cavos.test",
      policy: STRICT_POLICY,
      identity: { google: [GOOGLE_CLIENT], apple: [] },
      sessions: memorySessions(),
      loadKeys: google.keys,
      ledger: memoryLedger(),
      confirm: async () => true,
      consent: async () => true,
      passkey: () => {
        throw new Error("unused");
      },
      windowLogin: login as FrameLogin,
      resolveSolana: async (input) => {
        const seen = (input.registry as unknown as { opts: { authToken(): string | null } }).opts.authToken();
        connects.push({ token: seen, credential: input.credential?.idToken });
        return { address: "address", spend: null, isNewAccount: true };
      },
    });
    const signIn = (provider: "google" | "github" = "google") =>
      handle({ id: 1, method: "signIn", params: { provider, request: "r" } }) as Promise<VaultProfile>;
    const connect = (userId: string) =>
      handle({
        id: 2,
        method: "connect",
        params: { chain: "solana", network: "devnet", appSalt: "s", userId, recovery: "enclave" } as ConnectParams,
      });
    const forget = (userId: string) => handle({ id: 3, method: "forget", params: { userId, appSalt: "s" } });
    return { google, meet, deliver, signIn, connect, forget, connects };
  }

  it("returns who signed in, never the token, and opens the wallet with the token it kept", async () => {
    const { google, meet, deliver, signIn, connect, forget, connects } = await vault();
    const signing = signIn();
    const offer = await meet("r");
    const token = await google.token({ sub: "u1", email: "a@b.co", name: "Ana", nonce: `${APP_ID}.${offer.nonce}` });
    await deliver(offer, { kind: "token", token });

    const profile = await signing;
    expect(profile).toEqual({ userId: "u1", email: "a@b.co", name: "Ana", provider: "google" });
    const reply = JSON.stringify(await connect("u1"));
    expect(reply).not.toContain(token);
    expect(connects).toEqual([{ token, credential: token }]);

    await forget("u1");
    await expect(connect("u1")).rejects.toThrow("sign in to open this wallet");
  });

  it("opens nobody else's wallet", async () => {
    const { google, meet, deliver, signIn, connect } = await vault();
    const signing = signIn();
    const offer = await meet("r");
    await deliver(offer, { kind: "token", token: await google.token({ sub: "u1", nonce: `${APP_ID}.${offer.nonce}` }) });
    await signing;
    await expect(connect("u2")).rejects.toThrow("sign in to open this wallet");
  });

  it.each([
    ["a token for another login", { nonce: `${APP_ID}.${loginNonceOf(new Uint8Array(65))}` }],
    ["a token without a nonce", {}],
    ["a token for another client", { aud: "someone-else", nonce: null }],
    ["an expired token", { exp: 1, nonce: null }],
  ])("refuses %s", async (_name, claims) => {
    const { google, meet, deliver, signIn, connect } = await vault();
    const signing = signIn();
    const refused = expect(signing).rejects.toThrow();
    const offer = await meet("r");
    const nonce = "nonce" in claims && claims.nonce === null ? `${APP_ID}.${offer.nonce}` : undefined;
    await deliver(offer, { kind: "token", token: await google.token({ sub: "u1", ...claims, ...(nonce ? { nonce } : {}) }) });
    await refused;
    await expect(connect("u1")).rejects.toThrow("sign in to open this wallet");
  });

  it("says so when the user cancels at the provider", async () => {
    const { meet, deliver, signIn } = await vault();
    const signing = signIn("github");
    const cancelled = expect(signing).rejects.toThrow("cancelled");
    await deliver(await meet("r"), { kind: "refused" });
    await cancelled;
  });
});
