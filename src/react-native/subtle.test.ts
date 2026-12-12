import { readFileSync } from "fs";
import { join } from "path";
import { SigstoreVerifier } from "@freedomofpress/sigstore-browser";
import { p256 } from "@noble/curves/nist";
import { installSubtle } from "./subtle";
import { encryptForEnclave } from "../recovery/enclaveChannel";
import type { ChannelClientKey } from "../recovery/enclaveChannel";
import { verifyNitroAttestation } from "../recovery/nitro/attestation";
import { REAL_ATTESTATION_B64, REAL_ATTESTATION_TIMESTAMP } from "../recovery/nitro/fixtures/realAttestation";
import { verifyEnclaveRelease, verifyReleaseSignature } from "../recovery/nitro/release";
import trustedRoot from "../recovery/nitro/sigstoreTrustedRoot.json";
import { DEFAULT_SOCIAL_RECOVERY_ATTESTATION } from "../recovery/attestationDefaults";

/**
 * Hermes has no `crypto.subtle`, so React Native runs the kit's enclave,
 * attestation and Sigstore code on `createSubtle`. These run that same code on
 * it, against the real fixtures the WebCrypto suites use, with Node's
 * WebCrypto as the other side and as the reference.
 */

const node = globalThis.crypto;
const shimmed: { getRandomValues: Crypto["getRandomValues"]; subtle?: SubtleCrypto } = {
  getRandomValues: node.getRandomValues.bind(node),
};
installSubtle(shimmed);
const subtle = shimmed.subtle!;

async function onShim<T>(run: () => Promise<T>): Promise<T> {
  const original = Object.getOwnPropertyDescriptor(globalThis, "crypto")!;
  Object.defineProperty(globalThis, "crypto", { value: shimmed, configurable: true });
  try {
    return await run();
  } finally {
    Object.defineProperty(globalThis, "crypto", original);
  }
}

const fixture = (name: string) =>
  JSON.parse(readFileSync(join(__dirname, "../recovery/nitro/fixtures", name), "utf8"));
const realDocument = () => Uint8Array.from(Buffer.from(REAL_ATTESTATION_B64, "base64"));
const text = (value: string) => new TextEncoder().encode(value);

describe("installSubtle", () => {
  it("never replaces a platform implementation", () => {
    const platform = { subtle: node.subtle };
    installSubtle(platform);
    expect(platform.subtle).toBe(node.subtle);
  });
});

describe("the Nitro attestation check on the React Native subtle", () => {
  const policy = { pcr0: "4b8d4cf2a99e05ce1b5bddaf9d21cb446eb0e606c5bebd1ebf02b473a22165f7b68b0bb0d1ac5a90f0311e493522cfab" };
  const now = new Date(REAL_ATTESTATION_TIMESTAMP);

  it("accepts the real AWS-signed document", async () => {
    const attestation = await onShim(() => verifyNitroAttestation(realDocument(), policy, { now }));
    expect(attestation.moduleId).toBe("i-0368fa67e156d6d23-enc019b8596b1a9dad6");
  });

  it("rejects it with one bit of the signature flipped", async () => {
    const document = realDocument();
    document[document.length - 1] ^= 0x01;
    await expect(onShim(() => verifyNitroAttestation(document, policy, { now }))).rejects.toThrow(
      /attestation signature is invalid/,
    );
  });
});

describe("the Sigstore release check on the React Native subtle", () => {
  let tufRefresh: jest.SpyInstance;
  beforeEach(() => {
    tufRefresh = jest
      .spyOn(SigstoreVerifier.prototype, "loadSigstoreRootWithTUF")
      .mockImplementation(function (this: SigstoreVerifier) {
        return this.loadSigstoreRoot(trustedRoot as any);
      });
  });
  afterEach(() => tufRefresh.mockRestore());

  const hex = (value: string) => Uint8Array.from(Buffer.from(value, "hex"));
  const cavosPcrs = new Map([
    [0, hex("ffd75c7ff201cbc75f0ba3c44bdc14341f0878512606cf7ae470d733eadf968766e46279f638efc804b7f1c3376f093e")],
    [1, hex("3b4a7e1b5f13c5a1000b3ed32ef8995ee13e9876329f9bc72650b918329ef9cf4e2e4d1e1e37375dab0ba56ba0974d03")],
    [2, hex("f7560239f44454a81ea3b89643953eb3152d498de372a8835cb2e569cdf78965608103b4a3f426c851ddc65cd530a66f")],
  ]);
  const cavosPolicy = DEFAULT_SOCIAL_RECOVERY_ATTESTATION.release!;
  const cavosNow = new Date("2026-11-20T00:00:00Z");

  it("accepts the real Cavos v3 release for its own measurements", async () => {
    await expect(
      onShim(() => verifyEnclaveRelease(fixture("cavosReleaseV3Bundle.json"), cavosPcrs, cavosPolicy, cavosNow)),
    ).resolves.toBe(3);
  });

  it("refuses a release whose signed statement was altered", async () => {
    const bundle = fixture("cavosReleaseV3Bundle.json");
    const payload = Buffer.from(bundle.dsseEnvelope.payload, "base64");
    payload[payload.length - 2] ^= 0x01;
    bundle.dsseEnvelope.payload = payload.toString("base64");
    await expect(
      onShim(() => verifyEnclaveRelease(bundle, cavosPcrs, cavosPolicy, cavosNow)),
    ).rejects.toThrow();
  });

  it("verifies a real public-good bundle under its own workflow identity", async () => {
    const { ref } = await onShim(() =>
      verifyReleaseSignature(fixture("uvReleaseBundle.json"), {
        repository: "astral-sh/uv",
        repositoryId: "699532645",
        ownerId: "115962839",
        workflow: ".github/workflows/release.yml",
        environment: "release",
        trigger: "workflow_dispatch",
        ref: /^refs\/heads\/main$/,
      }),
    );
    expect(ref).toBe("refs/heads/main");
  });
});

describe("the enclave channel on the React Native subtle", () => {
  const sessionId = "7ee71f25-9f59-43f6-8091-317a94074209";

  /** A login key the way NativeLoginKey behaves: ECDH P-256, x coordinate out. */
  function clientKey(): ChannelClientKey {
    const secret = p256.utils.randomPrivateKey();
    return {
      publicKeyRaw: () => p256.getPublicKey(secret, false),
      deriveSharedSecret: async (peer) => p256.getSharedSecret(secret, peer, true).slice(1),
    };
  }

  /** The enclave's side, on Node's WebCrypto. */
  async function enclaveKeys(enclavePrivate: CryptoKey, clientPublicRaw: Uint8Array) {
    const clientPublic = await node.subtle.importKey("raw", clientPublicRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await node.subtle.deriveBits({ name: "ECDH", public: clientPublic }, enclavePrivate, 256);
    const hkdf = await node.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const key = (info: string) =>
      node.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: text(sessionId), info: text(info) },
        hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
      );
    return { request: await key("cavos-confidential-channel-v1"), response: await key("cavos-confidential-channel-v1/response") };
  }

  it("seals a job the enclave opens, and opens the answer it seals", async () => {
    const enclave = await node.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const enclavePublic = new Uint8Array(await node.subtle.exportKey("raw", enclave.publicKey));
    const { encrypted, openResult } = await onShim(() =>
      encryptForEnclave(sessionId, enclavePublic, clientKey(), text('{"action":"enroll"}')),
    );
    const keys = await enclaveKeys(enclave.privateKey, new Uint8Array(Buffer.from(encrypted.client_public_key_b64, "base64url")));
    const job = await node.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(encrypted.nonce_b64, "base64url"), additionalData: text(sessionId) },
      keys.request,
      Buffer.from(encrypted.ciphertext_b64, "base64url"),
    );
    expect(new TextDecoder().decode(job)).toBe('{"action":"enroll"}');

    const iv = node.getRandomValues(new Uint8Array(12));
    const sealed = async (key: CryptoKey) => ({
      nonce_b64: Buffer.from(iv).toString("base64url"),
      ciphertext_b64: Buffer.from(
        await node.subtle.encrypt({ name: "AES-GCM", iv, additionalData: text(sessionId) }, key, text('{"ok":true}')),
      ).toString("base64url"),
    });
    await expect(onShim(async () => openResult(await sealed(keys.response)))).resolves.toEqual({ ok: true });
    await expect(onShim(async () => openResult(await sealed(keys.request)))).rejects.toThrow(/failed authentication/);
  });
});

describe("createSubtle against Node's WebCrypto", () => {
  it("digests the same", async () => {
    const data = node.getRandomValues(new Uint8Array(1000));
    for (const hash of ["SHA-256", "SHA-384", "SHA-512"]) {
      expect(Buffer.from(await subtle.digest(hash, data))).toEqual(Buffer.from(await node.subtle.digest(hash, data)));
    }
  });

  it("derives the same HKDF key and seals the same AES-GCM ciphertext", async () => {
    const ikm = node.getRandomValues(new Uint8Array(32));
    const params = { name: "HKDF", hash: "SHA-256", salt: text("salt"), info: text("info") };
    const iv = node.getRandomValues(new Uint8Array(12));
    const seal = async (impl: SubtleCrypto) => {
      const base = await impl.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
      const key = await impl.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      return { key, ciphertext: Buffer.from(await impl.encrypt({ name: "AES-GCM", iv, additionalData: text("aad") }, key, text("hello"))) };
    };
    const ours = await seal(subtle);
    const reference = await seal(node.subtle);
    expect(ours.ciphertext).toEqual(reference.ciphertext);
    const tampered = Buffer.from(ours.ciphertext);
    tampered[0] ^= 1;
    await expect(subtle.decrypt({ name: "AES-GCM", iv, additionalData: text("aad") }, ours.key, tampered)).rejects.toMatchObject({
      name: "OperationError",
    });
  });

  it.each([["P-256", "SHA-256"], ["P-384", "SHA-384"], ["P-384", "SHA-256"]])(
    "agrees on ECDSA %s with %s, high-S signatures included",
    async (namedCurve, hash) => {
      const pair = await node.subtle.generateKey({ name: "ECDSA", namedCurve }, true, ["sign", "verify"]);
      const spki = await node.subtle.exportKey("spki", pair.publicKey);
      const key = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve }, true, ["verify"]);
      const data = text("signed");
      const signature = new Uint8Array(await node.subtle.sign({ name: "ECDSA", hash }, pair.privateKey, data));
      const size = signature.length / 2;
      const order = namedCurve === "P-256" ? p256.CURVE.n : BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
      const s = BigInt(`0x${Buffer.from(signature.subarray(size)).toString("hex")}`);
      const flipped = new Uint8Array(signature);
      flipped.set(Buffer.from((order - s).toString(16).padStart(size * 2, "0"), "hex"), size);
      const forged = new Uint8Array(signature);
      forged[0] ^= 1;
      for (const candidate of [signature, flipped, forged, signature.subarray(1)]) {
        expect(await subtle.verify({ name: "ECDSA", hash }, key, candidate, data)).toBe(
          await node.subtle.verify({ name: "ECDSA", hash }, pair.publicKey, candidate, data),
        );
      }
      const jwk = await subtle.exportKey("jwk", key);
      const reference = await node.subtle.exportKey("jwk", pair.publicKey);
      expect([jwk.x, jwk.y, jwk.crv]).toEqual([reference.x, reference.y, reference.crv]);
    },
  );

  it("refuses what it does not implement", async () => {
    const pair = await node.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const spki = new Uint8Array(await node.subtle.exportKey("spki", pair.publicKey));
    await expect(subtle.digest("SHA-1", text("x"))).rejects.toMatchObject({ name: "NotSupportedError" });
    await expect(subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-521" }, true, ["verify"])).rejects.toMatchObject({ name: "NotSupportedError" });
    await expect(subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"])).rejects.toMatchObject({ name: "DataError" });
    await expect(subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])).rejects.toMatchObject({ name: "SyntaxError" });
    const offCurve = new Uint8Array(spki);
    offCurve[offCurve.length - 1] ^= 1;
    await expect(subtle.importKey("spki", offCurve, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"])).rejects.toMatchObject({ name: "DataError" });
    await expect(subtle.importKey("raw", text("k"), "HKDF", true, ["deriveKey"])).rejects.toMatchObject({ name: "SyntaxError" });
    const base = await subtle.importKey("raw", text("k"), "HKDF", false, ["deriveKey"]);
    const params = { name: "HKDF", hash: "SHA-256", salt: text(""), info: text("") };
    const encryptOnly = await subtle.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    await expect(subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, encryptOnly, new Uint8Array(16))).rejects.toMatchObject({ name: "InvalidAccessError" });
    await expect(subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(16) }, encryptOnly, text("x"))).rejects.toMatchObject({ name: "NotSupportedError" });
    expect((subtle as unknown as Record<string, unknown>).generateKey).toBeUndefined();
    expect((subtle as unknown as Record<string, unknown>).sign).toBeUndefined();
    const foreign = await node.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    await expect(subtle.verify({ name: "ECDSA", hash: "SHA-256" }, foreign, new Uint8Array(64), text("x"))).rejects.toMatchObject({ name: "InvalidAccessError" });
  });
});
