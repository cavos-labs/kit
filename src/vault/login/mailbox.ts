import { base64UrlToBytes, bytesToBase64Url, bytesToUtf8, secureRandomBytes, utf8ToBytes } from "../../crypto/encoding";

/**
 * How the sign-in window hands its result to the vault frame that asked for it.
 *
 * A provider may sever the link between the two windows, so the result goes
 * through a mailbox on the Cavos backend, encrypted to the login key only that
 * frame holds. The mailbox id is authenticated with it, so a result cannot be
 * moved to another mailbox.
 */

/** What the provider answered: a token, or a grant only the enclave can redeem. */
export type LoginResult =
  | { kind: "token"; token: string }
  | { kind: "grant"; provider: "github" | "telegram"; grant: string }
  | { kind: "refused" };

/** The half of `ChannelClientKey` that opens a result. */
interface OpeningKey {
  publicKeyRaw(): Uint8Array;
  deriveSharedSecret(peerPublicRaw: Uint8Array): Promise<Uint8Array>;
}

const INFO = "cavos-vault-login-v1";

export function newMailbox(): string {
  return bytesToBase64Url(secureRandomBytes(32));
}

export async function sealLoginResult(recipientRaw: Uint8Array, mailbox: string, result: LoginResult): Promise<string> {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const recipient = await crypto.subtle.importKey("raw", recipientRaw as BufferSource, curve, false, []);
  const ephemeral = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const ephemeralRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: recipient }, ephemeral.privateKey, 256));
  const key = await mailboxKey(shared, ephemeralRaw, recipientRaw, "encrypt");
  // The key is used once, so a fixed nonce would do; a random one needs no argument.
  const iv = secureRandomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: utf8ToBytes(mailbox) as BufferSource },
    key,
    utf8ToBytes(JSON.stringify(result)) as BufferSource,
  );
  return [ephemeralRaw, iv, new Uint8Array(ciphertext)].map(bytesToBase64Url).join(".");
}

export async function openLoginResult(key: OpeningKey, mailbox: string, sealed: string): Promise<LoginResult> {
  const parts = sealed.split(".");
  if (parts.length !== 3) throw new Error("kit/vault: the sign-in result is malformed");
  const [ephemeralRaw, iv, ciphertext] = parts.map(base64UrlToBytes);
  const shared = await key.deriveSharedSecret(ephemeralRaw);
  const opened = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: utf8ToBytes(mailbox) as BufferSource },
    await mailboxKey(shared, ephemeralRaw, key.publicKeyRaw(), "decrypt"),
    ciphertext as BufferSource,
  );
  return JSON.parse(bytesToUtf8(new Uint8Array(opened))) as LoginResult;
}

async function mailboxKey(shared: Uint8Array, ephemeralRaw: Uint8Array, recipientRaw: Uint8Array, use: "encrypt" | "decrypt") {
  const salt = new Uint8Array(ephemeralRaw.length + recipientRaw.length);
  salt.set(ephemeralRaw);
  salt.set(recipientRaw, ephemeralRaw.length);
  const secret = await crypto.subtle.importKey("raw", shared as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: utf8ToBytes(INFO) as BufferSource },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    [use],
  );
}
