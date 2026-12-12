import { gcm } from "@noble/ciphers/aes";
import { p256, p384 } from "@noble/curves/nist";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2";
import { bytesToBase64Url } from "../crypto/encoding";

/**
 * The part of WebCrypto that `@cavos/kit` and Sigstore verification use, for
 * runtimes without `crypto.subtle` (Hermes). The enclave channel, the Nitro
 * attestation check and the Sigstore release check then run the same code as
 * in the browser instead of a second implementation of each.
 *
 * Supported: SHA-256/384/512 digests; ECDSA P-256 and P-384 public keys
 * imported from SPKI, verified, and exported as JWK; HKDF-SHA-256 deriving an
 * AES-GCM key; AES-GCM with a 96-bit IV and a 128-bit tag. Any other
 * algorithm, format or usage is refused, and the other methods are absent, so
 * a caller fails closed instead of running something this file does not
 * implement.
 */

type Hash = typeof sha256;
type Curve = typeof p256;
type Usage = "verify" | "deriveKey" | "encrypt" | "decrypt";

const HASHES: Record<string, Hash> = { "SHA-256": sha256, "SHA-384": sha384, "SHA-512": sha512 };

/** DER of the SubjectPublicKeyInfo header for an uncompressed point on each curve; the point follows. */
const EC_CURVES: Record<string, { curve: Curve; spkiPrefix: Uint8Array; pointLength: number }> = {
  "P-256": {
    curve: p256,
    spkiPrefix: hex("3059301306072a8648ce3d020106082a8648ce3d030107034200"),
    pointLength: 65,
  },
  "P-384": {
    curve: p384 as unknown as Curve,
    spkiPrefix: hex("3076301006072a8648ce3d020106052b81040022036200"),
    pointLength: 97,
  },
};

type Material =
  | { kind: "ecdsa-public"; namedCurve: string; point: Uint8Array }
  | { kind: "hkdf"; secret: Uint8Array }
  | { kind: "aes-gcm"; secret: Uint8Array };

interface Key {
  readonly type: "public" | "secret";
  readonly extractable: boolean;
  readonly algorithm: { name: string; namedCurve?: string; length?: number };
  readonly usages: Usage[];
}

const materials = new WeakMap<Key, Material>();

export function createSubtle(): SubtleCrypto {
  const subtle = {
    async digest(algorithm: AlgorithmIdentifier, data: BufferSource) {
      return arrayBuffer(hashOf(algorithm)(bytes(data)));
    },

    async importKey(
      format: string,
      keyData: BufferSource,
      algorithm: AlgorithmIdentifier | EcKeyImportParams,
      extractable: boolean,
      usages: Usage[],
    ) {
      const name = nameOf(algorithm);
      if (name === "ECDSA" && format === "spki") {
        const namedCurve = (algorithm as EcKeyImportParams).namedCurve;
        const spec = EC_CURVES[namedCurve];
        if (!spec) throw notSupported(`ECDSA curve ${namedCurve}`);
        requireUsages(usages, ["verify"]);
        const der = bytes(keyData);
        const { spkiPrefix, pointLength } = spec;
        if (der.length !== spkiPrefix.length + pointLength || !startsWith(der, spkiPrefix)) {
          throw dataError("not an uncompressed SubjectPublicKeyInfo for this curve");
        }
        const point = der.slice(spkiPrefix.length);
        try {
          spec.curve.ProjectivePoint.fromHex(point).assertValidity();
        } catch {
          throw dataError("the public key is not a point on the curve");
        }
        return newKey("public", extractable, { name, namedCurve }, usages, { kind: "ecdsa-public", namedCurve, point });
      }
      if (name === "HKDF" && format === "raw") {
        if (extractable) throw syntaxError("HKDF keys cannot be extractable");
        requireUsages(usages, ["deriveKey"]);
        return newKey("secret", false, { name }, usages, { kind: "hkdf", secret: bytes(keyData).slice() });
      }
      throw notSupported(`importKey ${format} ${name}`);
    },

    async exportKey(format: string, key: Key) {
      const material = materialOf(key);
      if (format !== "jwk" || material.kind !== "ecdsa-public") throw notSupported(`exportKey ${format}`);
      const size = (material.point.length - 1) / 2;
      return {
        kty: "EC",
        crv: material.namedCurve,
        x: bytesToBase64Url(material.point.subarray(1, 1 + size)),
        y: bytesToBase64Url(material.point.subarray(1 + size)),
        ext: true,
        key_ops: [...key.usages],
      };
    },

    async verify(algorithm: EcdsaParams, key: Key, signature: BufferSource, data: BufferSource) {
      if (nameOf(algorithm) !== "ECDSA") throw notSupported(`verify ${nameOf(algorithm)}`);
      const material = materialOf(key, "verify");
      if (material.kind !== "ecdsa-public") throw invalidAccess("the key is not an ECDSA public key");
      const { curve, pointLength } = EC_CURVES[material.namedCurve];
      const raw = bytes(signature);
      if (raw.length !== pointLength - 1) return false;
      try {
        return curve.verify(raw, hashOf(algorithm.hash)(bytes(data)), material.point, {
          prehash: false,
          lowS: false,
          format: "compact",
        });
      } catch {
        return false;
      }
    },

    async deriveKey(
      algorithm: HkdfParams,
      baseKey: Key,
      derivedKeyType: AesKeyGenParams,
      extractable: boolean,
      usages: Usage[],
    ) {
      if (nameOf(algorithm) !== "HKDF") throw notSupported(`deriveKey ${nameOf(algorithm)}`);
      const material = materialOf(baseKey, "deriveKey");
      if (material.kind !== "hkdf") throw invalidAccess("the base key is not an HKDF key");
      if (nameOf(derivedKeyType) !== "AES-GCM" || ![128, 192, 256].includes(derivedKeyType.length)) {
        throw notSupported(`deriving ${nameOf(derivedKeyType)}`);
      }
      if (!usages.length) throw syntaxError("a derived key needs a usage");
      requireUsages(usages, ["encrypt", "decrypt"]);
      const secret = hkdf(
        hashOf(algorithm.hash),
        material.secret,
        bytes(algorithm.salt),
        bytes(algorithm.info),
        derivedKeyType.length / 8,
      );
      return newKey("secret", extractable, { name: "AES-GCM", length: derivedKeyType.length }, usages, {
        kind: "aes-gcm",
        secret,
      });
    },

    async encrypt(algorithm: AesGcmParams, key: Key, data: BufferSource) {
      return arrayBuffer(aesGcm(algorithm, key, "encrypt").encrypt(bytes(data)));
    },

    async decrypt(algorithm: AesGcmParams, key: Key, data: BufferSource) {
      const cipher = aesGcm(algorithm, key, "decrypt");
      try {
        return arrayBuffer(cipher.decrypt(bytes(data)));
      } catch {
        throw domError("OperationError", "the ciphertext failed authentication");
      }
    },
  };
  return subtle as unknown as SubtleCrypto;
}

/**
 * Give `target` a `subtle` when it has none. A platform implementation is
 * always preferred, so this never replaces one.
 */
export function installSubtle(target: { subtle?: SubtleCrypto }): void {
  if (target.subtle) return;
  Object.defineProperty(target, "subtle", { value: createSubtle(), enumerable: true, configurable: true });
}

function aesGcm(algorithm: AesGcmParams, key: Key, usage: "encrypt" | "decrypt") {
  if (nameOf(algorithm) !== "AES-GCM") throw notSupported(`${usage} ${nameOf(algorithm)}`);
  const material = materialOf(key, usage);
  if (material.kind !== "aes-gcm") throw invalidAccess("the key is not an AES-GCM key");
  const iv = bytes(algorithm.iv);
  if (iv.length !== 12) throw notSupported("an AES-GCM IV other than 96 bits");
  if (algorithm.tagLength !== undefined && algorithm.tagLength !== 128) throw notSupported("an AES-GCM tag other than 128 bits");
  return gcm(material.secret, iv, algorithm.additionalData ? bytes(algorithm.additionalData) : undefined);
}

function newKey(
  type: Key["type"],
  extractable: boolean,
  algorithm: Key["algorithm"],
  usages: Usage[],
  material: Material,
): Key {
  const key: Key = Object.freeze({ type, extractable, algorithm: Object.freeze(algorithm), usages: [...usages] });
  materials.set(key, material);
  return key;
}

function materialOf(key: Key, usage?: Usage): Material {
  const material = materials.get(key);
  if (!material) throw invalidAccess("the key was not created by this implementation");
  if (usage && !key.usages.includes(usage)) throw invalidAccess(`the key does not allow ${usage}`);
  return material;
}

function requireUsages(usages: Usage[], allowed: Usage[]): void {
  for (const usage of usages) if (!allowed.includes(usage)) throw syntaxError(`usage ${usage} is not valid for this key`);
}

function nameOf(algorithm: AlgorithmIdentifier | Algorithm | undefined): string {
  const name = typeof algorithm === "string" ? algorithm : algorithm?.name;
  if (typeof name !== "string") throw syntaxError("missing algorithm name");
  return name.toUpperCase();
}

function hashOf(algorithm: AlgorithmIdentifier | undefined): Hash {
  const hash = HASHES[nameOf(algorithm)];
  if (!hash) throw notSupported(`hash ${nameOf(algorithm)}`);
  return hash;
}

function bytes(data: BufferSource | undefined): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  throw domError("TypeError", "expected a BufferSource");
}

function arrayBuffer(data: Uint8Array): ArrayBuffer {
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  for (let i = 0; i < prefix.length; i += 1) if (data[i] !== prefix[i]) return false;
  return true;
}

function hex(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g)!, (pair) => parseInt(pair, 16));
}

function domError(name: string, message: string): Error {
  const error = new Error(`kit/subtle: ${message}`);
  error.name = name;
  return error;
}

const notSupported = (what: string) => domError("NotSupportedError", `${what} is not supported`);
const dataError = (message: string) => domError("DataError", message);
const syntaxError = (message: string) => domError("SyntaxError", message);
const invalidAccess = (message: string) => domError("InvalidAccessError", message);
