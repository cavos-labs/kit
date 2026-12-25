import { bytesToHex, hexToBytes, utf8ToBytes } from "../../crypto/encoding";
import type { EvmTypedData } from "../../vault/parseEvmTypedData";
import type { CavosEvm, EvmCall, EvmExecuteOptions } from "./CavosEvm";
import { EVM_NETWORKS } from "./networks";
import { EvmRpcError } from "./rpc";

type Listener = (payload: unknown) => void;

export interface EvmProvider {
  request(args: { method: string; params?: unknown }): Promise<unknown>;
  on(event: string, listener: Listener): EvmProvider;
  removeListener(event: string, listener: Listener): EvmProvider;
}

/** An error with the code EIP-1193 gives it, such as 4001 when the user says no. */
export class EvmProviderError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = "EvmProviderError";
  }
}

const REJECTED = 4001;
const UNAUTHORIZED = 4100;
const UNSUPPORTED = 4200;
const UNKNOWN_CHAIN = 4902;
const INVALID_PARAMS = -32602;

export function createEvmProvider(wallet: CavosEvm, initialChainId: number): EvmProvider {
  let chainId = initialChainId;
  const listeners = new Map<string, Set<Listener>>();
  const hexChain = () => `0x${chainId.toString(16)}`;

  const own = (address: unknown) => {
    if (typeof address !== "string" || address.toLowerCase() !== wallet.address.toLowerCase()) {
      throw new EvmProviderError(UNAUTHORIZED, "kit/evm: this wallet does not hold that account");
    }
  };

  const switchTo = (requested: unknown) => {
    const id = Number((requested as { chainId?: unknown } | undefined)?.chainId);
    const network = EVM_NETWORKS.find((n) => n.id === id);
    if (!network || (network.testnet === true) !== (wallet.network === "evm-testnet")) {
      throw new EvmProviderError(UNKNOWN_CHAIN, `kit/evm: this wallet cannot use chain ${id}`);
    }
    if (id !== chainId) {
      chainId = id;
      for (const listener of listeners.get("chainChanged") ?? []) listener(hexChain());
    }
    return null;
  };

  async function handle(method: string, params: unknown[]): Promise<unknown> {
    switch (method) {
      case "eth_requestAccounts":
      case "eth_accounts":
        return [wallet.address];
      case "eth_chainId":
        return hexChain();
      case "net_version":
        return String(chainId);
      case "wallet_switchEthereumChain":
      case "wallet_addEthereumChain":
        // Adding only switches: a page cannot describe a network to this wallet.
        return switchTo(params[0]);
      case "wallet_requestPermissions":
      case "wallet_getPermissions":
        return [{ parentCapability: "eth_accounts" }];
      case "personal_sign": {
        // Some pages send the account first.
        const swapped = typeof params[0] === "string" && params[0].toLowerCase() === wallet.address.toLowerCase();
        const [message, account] = swapped ? [params[1], params[0]] : params;
        own(account);
        const { signature } = await wallet.signMessage(messageBytes(message));
        return bytesToHex(signature);
      }
      case "eth_signTypedData_v4": {
        own(params[0]);
        const data = typedData(params[1]);
        if (Number(data.domain?.chainId) !== chainId) {
          throw new EvmProviderError(INVALID_PARAMS, `kit/evm: the typed data is not for chain ${chainId}`);
        }
        return wallet.signTypedData(data);
      }
      case "eth_sendTransaction":
        return wallet.execute(...transaction(params[0]));
      case "eth_signTransaction":
        return (await wallet.signTransaction(...transaction(params[0]))).raw;
      default:
        // `eth_sign` and the older typed data methods sign what nobody can read.
        if (/^(eth|personal)_.*(sign|account)/i.test(method) || !/^(eth|net|web3)_/.test(method)) {
          throw new EvmProviderError(UNSUPPORTED, `kit/evm: ${method} is not supported`);
        }
        return wallet.request(chainId, method, params);
    }
  }

  function transaction(raw: unknown): [EvmCall, EvmExecuteOptions] {
    const tx = (raw ?? {}) as Record<string, unknown>;
    if (tx.from !== undefined) own(tx.from);
    if (tx.chainId !== undefined && Number(tx.chainId) !== chainId) {
      throw new EvmProviderError(INVALID_PARAMS, `kit/evm: the transaction is for chain ${Number(tx.chainId)}, not ${chainId}`);
    }
    if (tx.authorizationList !== undefined || tx.blobVersionedHashes !== undefined) {
      throw new EvmProviderError(UNSUPPORTED, "kit/evm: delegations and blobs are not supported");
    }
    if (typeof tx.to !== "string") throw new EvmProviderError(UNSUPPORTED, "kit/evm: creating a contract is not supported");
    if (tx.data !== undefined && tx.input !== undefined && tx.data !== tx.input) {
      throw new EvmProviderError(INVALID_PARAMS, "kit/evm: the transaction has two different call data");
    }
    const number = (field: string) => (tx[field] === undefined || tx[field] === null ? undefined : quantity(tx[field], field));
    const data = tx.data ?? tx.input;
    // Older pages set one price for everything, which caps the tip too.
    const gasPrice = number("gasPrice");
    const [value, gas, maxFeePerGas = gasPrice, maxPriorityFeePerGas = gasPrice, nonce] = ["value", "gas", "maxFeePerGas", "maxPriorityFeePerGas", "nonce"].map(number);
    return [
      { chainId, to: tx.to, ...(value === undefined ? {} : { value }), ...(data ? { data: data as string } : {}) },
      {
        ...(gas === undefined ? {} : { gas }),
        ...(maxFeePerGas === undefined ? {} : { maxFeePerGas }),
        ...(maxPriorityFeePerGas === undefined ? {} : { maxPriorityFeePerGas }),
        ...(nonce === undefined ? {} : { nonce: Number(nonce) }),
      },
    ];
  }

  const provider: EvmProvider = {
    async request({ method, params }) {
      try {
        return await handle(method, Array.isArray(params) ? params : params === undefined ? [] : [params]);
      } catch (error) {
        if (error instanceof EvmProviderError || error instanceof EvmRpcError) throw error;
        if (error instanceof Error && /user rejected/.test(error.message)) throw new EvmProviderError(REJECTED, error.message);
        throw error;
      }
    },
    on(event, listener) {
      listeners.set(event, (listeners.get(event) ?? new Set()).add(listener));
      return provider;
    },
    removeListener(event, listener) {
      listeners.get(event)?.delete(listener);
      return provider;
    },
  };
  return provider;
}

function quantity(value: unknown, field: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === "string" && /^(0x[0-9a-fA-F]+|\d+)$/.test(value)) return BigInt(value);
  throw new EvmProviderError(INVALID_PARAMS, `kit/evm: ${field} is not a number`);
}

function messageBytes(message: unknown): Uint8Array {
  if (typeof message !== "string") throw new EvmProviderError(INVALID_PARAMS, "kit/evm: the message must be text");
  return /^0x([0-9a-fA-F]{2})*$/.test(message) ? hexToBytes(message) : utf8ToBytes(message);
}

function typedData(raw: unknown): EvmTypedData {
  try {
    return (typeof raw === "string" ? JSON.parse(raw) : raw) as EvmTypedData;
  } catch {
    throw new EvmProviderError(INVALID_PARAMS, "kit/evm: the typed data is not valid JSON");
  }
}
