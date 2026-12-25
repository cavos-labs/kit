import { secp256k1 } from "@noble/curves/secp256k1";
import { hashMessage, hashTypedData, hexToBytes, keccak256, serializeTransaction, type Hex, type TypedDataDefinition } from "viem";
import type { EvmTransactionRequest } from "../../vault/parseEvm";
import type { EvmTypedData } from "../../vault/parseEvmTypedData";
import { evmAddress, type EvmPrivateKey } from "./keys";

/**
 * Signs whole transactions, typed data and prefixed messages, never a hash
 * from outside, so a signer behind a policy can see what it is signing.
 */
export interface EvmSigner {
  address(): string;
  /** The signed EIP-1559 transaction, serialized. */
  signTransaction(request: EvmTransactionRequest): Promise<string>;
  /** EIP-712. */
  signTypedData(data: EvmTypedData): Promise<string>;
  /** EIP-191 `personal_sign`. */
  signMessage(message: Uint8Array): Promise<string>;
}

export interface EvmSpend extends EvmSigner {
  publicKeyRaw(): Uint8Array;
}

/** Takes its own copy of `key`; the caller zeroizes the one it passed. */
export function evmSpendFromKey(key: EvmPrivateKey): EvmSpend {
  const secret = Uint8Array.from(key) as EvmPrivateKey;
  const publicKey = secp256k1.getPublicKey(secret, false);
  const address = evmAddress(secret);

  const sign = (hash: Hex) => {
    const { r, s, recovery } = secp256k1.sign(hexToBytes(hash), secret, { lowS: true });
    return { r: word(r), s: word(s), yParity: recovery };
  };
  /** r, s and v (27 or 28), as wallets return it. */
  const join = ({ r, s, yParity }: ReturnType<typeof sign>) => `${r}${s.slice(2)}${yParity === 0 ? "1b" : "1c"}`;

  return {
    address: () => address,
    publicKeyRaw: () => publicKey.slice(),
    async signTransaction({ to, data, ...request }) {
      const transaction = { ...request, type: "eip1559" as const, to: to as Hex, data: data as Hex };
      return serializeTransaction(transaction, sign(keccak256(serializeTransaction(transaction))));
    },
    async signTypedData(data) {
      return join(sign(hashTypedData(data as unknown as TypedDataDefinition)));
    },
    async signMessage(message) {
      return join(sign(hashMessage({ raw: message })));
    },
  };
}

function word(value: bigint): Hex {
  return `0x${value.toString(16).padStart(64, "0")}`;
}
