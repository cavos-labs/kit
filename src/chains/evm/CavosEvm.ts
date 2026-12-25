import { decodeFunctionResult, encodeFunctionData, erc20Abi, hexToBytes, keccak256, toHex, type Hex } from "viem";
import type { AuthProvider, Identity } from "../../auth/AuthProvider";
import { utf8ToBytes } from "../../crypto/encoding";
import type { SocialRecoveryClient } from "../../recovery/SocialRecoveryClient";
import type { SocialRecoveryCredential } from "../../recovery/SocialRecoveryCredential";
import { HttpWalletRegistry } from "../../registry/HttpWalletRegistry";
import { InMemoryWalletRegistry, type WalletRegistry } from "../../registry/WalletRegistry";
import type { DeviceFactor, EnclaveDekPort, WrapStore } from "../../secret/DeviceSecret";
import { passkeyRestoreInput } from "../../secret/nativeAccount";
import type { PasskeyPrfProvider } from "../../signer/PasskeyProvider";
import type { EvmSignedTransaction, MessageSignature } from "../../signing";
import { readEvmTransaction, type EvmTransactionRequest } from "../../vault/parseEvm";
import { readEvmTypedData, type EvmTypedData } from "../../vault/parseEvmTypedData";
import { formatUnits } from "../../vault/policy";
import { connectThroughVault, vaultConnectParams, type VaultClient } from "../../vault/VaultClient";
import { resolveNativeEvm } from "./nativeConnect";
import { EVM_NATIVE_DECIMALS, evmNetwork, type EvmEnvironment } from "./networks";
import { createEvmProvider, type EvmProvider } from "./provider";
import { EvmRpc, EvmRpcError } from "./rpc";
import type { EvmSigner } from "./spend";

export interface ConnectEvmOptions {
  network: EvmEnvironment;
  auth?: AuthProvider;
  identity?: Identity;
  appSalt: string;
  appId?: string;
  environment?: "development" | "production";
  backendUrl?: string;
  registry?: WalletRegistry;
  rpcUrls?: Readonly<Record<number, string>>;
  credential?: SocialRecoveryCredential;
  socialRecovery?: SocialRecoveryClient;
  recovery?: EnclaveDekPort;
  factor?: DeviceFactor;
  wrapStore?: WrapStore;
  passkey?: PasskeyPrfProvider;
  /** Keep the key in the Cavos vault instead of this page's storage. */
  vault?: VaultClient;
}

export interface EvmCall {
  chainId: number;
  to: string;
  /** Native asset to send along, in wei. */
  value?: bigint;
  data?: string;
}

/** Chosen by the wallet unless set. */
export interface EvmExecuteOptions {
  gas?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
  /** Only to replace or order transactions by hand. */
  nonce?: number;
}

export interface EvmFee {
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  /** The most the network can charge for gas, in wei of its native asset. Rollups add a small data fee of their own. */
  max: bigint;
}

export interface EvmReceipt {
  hash: string;
  status: "success" | "reverted";
  blockNumber: bigint;
}

export type ConnectStatus = "ready" | "needs-device-approval";

/** The account cannot pay for the transaction. Nothing was signed or sent. */
export class EvmInsufficientFundsError extends Error {
  constructor(
    readonly chainId: number,
    readonly symbol: string,
    readonly balance: bigint,
    /** What the transaction needs, or null when the network only said it was not enough. */
    readonly required: bigint | null,
  ) {
    const { name } = evmNetwork(chainId);
    const amount = (wei: bigint) => `${formatUnits(wei, EVM_NATIVE_DECIMALS)} ${symbol}`;
    super(
      `kit/evm: not enough ${symbol} on ${name}: the account has ${amount(balance)}` +
        (required === null ? " and the network fee needs more" : ` and this needs up to ${amount(required)}`),
    );
    this.name = "EvmInsufficientFundsError";
  }
}

/**
 * The transaction was signed, but the network did not say clearly whether it
 * took it, so it may have been sent. Look `hash` up before trying again, or the user could pay twice.
 */
export class EvmBroadcastUnknownError extends Error {
  constructor(
    readonly chainId: number,
    readonly hash: string,
    readonly raw: string,
    readonly cause: unknown,
  ) {
    super(`kit/evm: ${evmNetwork(chainId).name} did not confirm it received ${hash}; it may have been sent`);
    this.name = "EvmBroadcastUnknownError";
  }
}

/** Public endpoints spread requests over nodes that take a moment to agree. */
const NONCE_MEMORY_MS = 60_000;
const RECEIPT_POLL_MS = 1_500;

/**
 * The tip is always paid in full and an endpoint suggests it, so a dishonest
 * one could spend the balance on it. An app that needs more sets it itself.
 */
function highestTip(chainId: number): bigint {
  return (/^(ETH|BNB|.*BTC.*)$/i.test(evmNetwork(chainId).symbol) ? 30n : 10_000n) * 10n ** 9n;
}

const min = (a: bigint, b: bigint): bigint => (a < b ? a : b);

/**
 * The user's account on every EVM network: one key and one address, with no
 * contract to deploy. It pays its own fees in each network's native asset.
 */
export class CavosEvm {
  readonly chain = "evm" as const;
  readonly identity: Identity;
  readonly address: string;
  readonly network: EvmEnvironment;
  isNewAccount = false;
  readonly isDeployed = true;
  onAuthorizationNeeded?: () => Promise<void>;
  readonly status: ConnectStatus;
  private readonly signer?: EvmSigner;
  private readonly rpcUrls: Readonly<Record<number, string>>;
  private readonly passkeyRestore: boolean;
  private readonly rpcs = new Map<number, EvmRpc>();
  private readonly queues = new Map<number, Promise<unknown>>();
  private readonly sent = new Map<number, { nonce: number; at: number }>();

  private constructor(init: {
    identity: Identity;
    address: string;
    network: EvmEnvironment;
    signer?: EvmSigner;
    rpcUrls?: Readonly<Record<number, string>>;
    restoredWithPasskey: boolean;
  }) {
    this.identity = init.identity;
    this.address = init.address;
    this.network = init.network;
    this.signer = init.signer;
    this.status = init.signer ? "ready" : "needs-device-approval";
    this.rpcUrls = init.rpcUrls ?? {};
    this.passkeyRestore = init.restoredWithPasskey;
  }

  static async connect(opts: ConnectEvmOptions): Promise<CavosEvm> {
    const identity = opts.identity ?? (await opts.auth?.authenticate());
    if (!identity) throw new Error("kit/evm: connect requires `identity` or `auth`");
    const backendUrl = opts.backendUrl ?? "https://cavos.xyz";
    const authToken = () => opts.auth?.getAuthToken?.() ?? null;

    const native = opts.vault
      ? await connectThroughVault("evm", identity, opts.appSalt, () =>
          opts.vault!.connectEvm(vaultConnectParams({ ...opts, identity })),
        )
      : await resolveNativeEvm({
          identity,
          network: opts.network,
          appSalt: opts.appSalt,
          registry:
            opts.registry ??
            (opts.appId
              ? new HttpWalletRegistry({
                  baseUrl: backendUrl,
                  appId: opts.appId,
                  network: opts.network,
                  environment: opts.environment,
                  authToken,
                })
              : defaultRegistry),
          credential: opts.credential,
          socialRecovery: opts.socialRecovery,
          recovery: opts.recovery,
          factor: opts.factor,
          store: opts.wrapStore,
          ...passkeyRestoreInput({
            passkey: opts.passkey,
            appId: opts.appId,
            backendUrl,
            environment: opts.environment,
            authToken,
          }),
        });

    const wallet = new CavosEvm({
      identity,
      address: native.address,
      network: opts.network,
      signer: native.spend ?? undefined,
      rpcUrls: opts.rpcUrls,
      // In the vault, `passkey` only lets it ask; whether one holds the key is its answer.
      restoredWithPasskey: "passkey" in native ? native.passkey === true : Boolean(opts.passkey),
    });
    wallet.isNewAccount = native.isNewAccount;
    return wallet;
  }

  async hasPasskey(): Promise<boolean> {
    return this.passkeyRestore;
  }

  /** Ready means this device holds the key. It never changes after connect. */
  async isReady(): Promise<boolean> {
    return this.signer !== undefined;
  }

  /** The status is settled by connect, so the listener is never called. Here for the shared wallet shape. */
  onStatusChange(_listener: () => void): () => void {
    return () => undefined;
  }

  /** Balance of the native asset, or of an ERC-20 token, in its smallest unit. */
  async balance(chainId: number, token?: string): Promise<bigint> {
    const rpc = this.rpc(chainId);
    if (!token) return BigInt(await rpc.request<Hex>("eth_getBalance", [this.address, "latest"]));
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "balanceOf", args: [this.address as Hex] });
    const result = await rpc.request<Hex>("eth_call", [{ to: token, data }, "latest"]);
    if (result === "0x") throw new Error(`kit/evm: ${token} is not a token on ${evmNetwork(chainId).name}`);
    return decodeFunctionResult({ abi: erc20Abi, functionName: "balanceOf", data: result });
  }

  /** Send the native asset, or an ERC-20 `token`. `amount` is in its smallest unit. Returns the transaction's hash. */
  async transfer(
    params: { chainId: number; to: string; amount: bigint; token?: string },
    opts?: EvmExecuteOptions,
  ): Promise<string> {
    const { chainId, to, amount, token } = params;
    if (typeof amount !== "bigint") throw new Error("kit/evm: amount must be a bigint, in the asset's smallest unit");
    if (!token) return this.execute({ chainId, to, value: amount }, opts);
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [to as Hex, amount] });
    await this.assertTokenMoves(chainId, token, data);
    return this.execute({ chainId, to: token, data }, opts);
  }

  /**
   * Sign and send. Resolves with the transaction's hash once the network has
   * it; `waitForReceipt` tells when it is included and whether it worked.
   */
  async execute(call: EvmCall, opts?: EvmExecuteOptions): Promise<string> {
    return this.inOrder(call.chainId, async () => {
      const signed = await this.prepare(call, opts);
      await this.broadcast(signed);
      return signed.hash;
    });
  }

  async signTransaction(call: EvmCall, opts?: EvmExecuteOptions): Promise<EvmSignedTransaction> {
    return this.inOrder(call.chainId, async () => {
      const { nonce: _nonce, ...signed } = await this.prepare(call, opts);
      return signed;
    });
  }

  /** The fee limit `execute` would set. */
  async estimateFee(call: EvmCall, opts: EvmExecuteOptions = {}): Promise<EvmFee> {
    const rpc = this.rpc(call.chainId);
    const [{ maxFeePerGas, maxPriorityFeePerGas }, gas] = await Promise.all([this.feePerGas(rpc, opts), opts.gas ?? this.estimateGas(rpc, call)]);
    return { gas, maxFeePerGas, maxPriorityFeePerGas, max: gas * maxFeePerGas };
  }

  async signMessage(message: string | Uint8Array): Promise<MessageSignature> {
    const bytes = typeof message === "string" ? utf8ToBytes(message) : message;
    const signature = await this.requireSigner().signMessage(bytes);
    return { signature: hexToBytes(signature as Hex), publicKey: this.address, curve: "secp256k1" };
  }

  /** EIP-712. The data must name the network it is for in its domain. */
  async signTypedData(typedData: EvmTypedData): Promise<string> {
    const signer = this.requireSigner();
    const chainId = Number(typedData?.domain?.chainId);
    this.assertEnvironment(chainId);
    return signer.signTypedData(readEvmTypedData(typedData, chainId));
  }

  /**
   * Wait until the transaction is in a block. Throws if that takes longer than
   * `timeoutMs`, which does not mean it failed: it can still go through, so
   * sending another one could pay twice.
   */
  async waitForReceipt(chainId: number, hash: string, { timeoutMs = 120_000 } = {}): Promise<EvmReceipt> {
    const rpc = this.rpc(chainId);
    const deadline = Date.now() + timeoutMs;
    const { name } = evmNetwork(chainId);
    for (;;) {
      let failure: unknown;
      const receipt = await rpc
        .request<{ status?: Hex; blockNumber: Hex } | null>("eth_getTransactionReceipt", [hash])
        .catch((error: unknown) => {
          failure = error;
          return null;
        });
      if (receipt) {
        const status = Number(receipt.status);
        if (status !== 0 && status !== 1) throw new Error(`kit/evm: ${name} did not say whether ${hash} worked`);
        return { hash, status: status === 1 ? "success" : "reverted", blockNumber: BigInt(receipt.blockNumber) };
      }
      if (Date.now() >= deadline) {
        if (failure === undefined) throw new Error(`kit/evm: ${hash} is not in a block on ${name} yet; it may still go through`);
        throw new Error(`kit/evm: could not check ${hash} on ${name}: ${failure instanceof Error ? failure.message : String(failure)}`);
      }
      await new Promise((resolve) => setTimeout(resolve, RECEIPT_POLL_MS));
    }
  }

  /** A standard EIP-1193 provider for wagmi, viem or ethers, starting on `chainId`. */
  provider(chainId: number): EvmProvider {
    this.assertEnvironment(chainId);
    return createEvmProvider(this, chainId);
  }

  request<T>(chainId: number, method: string, params?: readonly unknown[]): Promise<T> {
    return this.rpc(chainId).request<T>(method, params);
  }

  private async prepare(call: EvmCall, opts: EvmExecuteOptions = {}): Promise<EvmSignedTransaction & { nonce: number }> {
    const signer = this.requireSigner();
    const { chainId } = call;
    const rpc = this.rpc(chainId);
    const { symbol } = evmNetwork(chainId);
    const value = call.value ?? 0n;

    const [balance, nonce, perGas] = await Promise.all([
      this.balance(chainId),
      opts.nonce ?? this.nextNonce(rpc, chainId),
      this.feePerGas(rpc, opts),
    ]);
    // Before the gas estimate, which fails without saying why when the balance is short.
    if (balance < value) throw new EvmInsufficientFundsError(chainId, symbol, balance, value);
    const gas = opts.gas ?? (await this.estimateGas(rpc, call).catch((error) => this.explain(error, chainId, balance)));
    const required = value + gas * perGas.maxFeePerGas;
    if (balance < required) throw new EvmInsufficientFundsError(chainId, symbol, balance, required);

    const request: EvmTransactionRequest = readEvmTransaction({
      chainId,
      nonce,
      to: call.to,
      value,
      data: call.data ?? "0x",
      gas,
      ...perGas,
    });
    const raw = await signer.signTransaction(request);
    return { chain: "evm", chainId, raw, hash: keccak256(raw as Hex), nonce };
  }

  private async broadcast({ chainId, raw, hash, nonce }: EvmSignedTransaction & { nonce: number }): Promise<void> {
    const rpc = this.rpc(chainId);
    const send = async (): Promise<unknown> => {
      try {
        await rpc.request("eth_sendRawTransaction", [raw]);
        return undefined;
      } catch (error) {
        return error instanceof EvmRpcError && ALREADY_SENT.test(error.message) ? undefined : error;
      }
    };
    const first = await send();
    if (first !== undefined && !(await this.known(rpc, hash))) {
      if (first instanceof EvmRpcError && NOT_TAKEN.test(first.message)) return this.explain(first, chainId, await this.balance(chainId));
      // Any other error can come after the node took it. The same bytes can only ever count once, so send them again.
      const second = await send();
      if (second !== undefined && !(await this.known(rpc, hash))) throw new EvmBroadcastUnknownError(chainId, hash, raw, second);
    }
    this.sent.set(chainId, { nonce, at: Date.now() });
  }

  /** A call to an address with no contract succeeds and moves nothing, and some tokens answer `false` instead of failing. */
  private async assertTokenMoves(chainId: number, token: string, data: Hex): Promise<void> {
    const rpc = this.rpc(chainId);
    const result = await rpc.request<Hex>("eth_call", [{ from: this.address, to: token, data }, "latest"]);
    if (result === "0x") {
      if ((await rpc.request<Hex>("eth_getCode", [token, "latest"])) === "0x") {
        throw new Error(`kit/evm: ${token} is not a token on ${evmNetwork(chainId).name}`);
      }
    } else if (BigInt(result) === 0n) {
      throw new Error(`kit/evm: the token ${token} refuses this transfer`);
    }
  }

  private async known(rpc: EvmRpc, hash: string): Promise<boolean> {
    try {
      return Boolean((await rpc.request<{ hash?: string } | null>("eth_getTransactionByHash", [hash]))?.hash);
    } catch {
      return false;
    }
  }

  private async nextNonce(rpc: EvmRpc, chainId: number): Promise<number> {
    const pending = Number(await rpc.request<Hex>("eth_getTransactionCount", [this.address, "pending"]));
    const last = this.sent.get(chainId);
    return last && Date.now() - last.at < NONCE_MEMORY_MS ? Math.max(pending, last.nonce + 1) : pending;
  }

  private async feePerGas(
    rpc: EvmRpc,
    opts: EvmExecuteOptions,
  ): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }> {
    const { maxFeePerGas, maxPriorityFeePerGas } = opts;
    if (maxFeePerGas !== undefined && maxPriorityFeePerGas !== undefined) return { maxFeePerGas, maxPriorityFeePerGas };
    const block = await rpc.request<{ baseFeePerGas?: Hex }>("eth_getBlockByNumber", ["latest", false]);
    const baseFee = BigInt(block.baseFeePerGas ?? "0x0");
    const suggested = maxPriorityFeePerGas ?? min(await this.suggestedTip(rpc, baseFee), highestTip(rpc.chainId));
    // Twice the base fee outlasts six full blocks. Only what is used is paid.
    const max = maxFeePerGas ?? baseFee * 2n + suggested;
    return { maxFeePerGas: max, maxPriorityFeePerGas: suggested > max ? max : suggested };
  }

  private async suggestedTip(rpc: EvmRpc, baseFee: bigint): Promise<bigint> {
    try {
      return BigInt(await rpc.request<Hex>("eth_maxPriorityFeePerGas"));
    } catch (error) {
      if (!(error instanceof EvmRpcError)) throw error;
      const gasPrice = BigInt(await rpc.request<Hex>("eth_gasPrice"));
      return gasPrice > baseFee ? gasPrice - baseFee : 0n;
    }
  }

  private async estimateGas(rpc: EvmRpc, { to, value = 0n, data = "0x" }: EvmCall): Promise<bigint> {
    const estimate = BigInt(await rpc.request<Hex>("eth_estimateGas", [{ from: this.address, to, value: toHex(value), data }]));
    // A contract may need a little more by the time it runs. Unused gas is not charged, except on Monad.
    return estimate === 21_000n ? estimate : (estimate * 12n) / 10n;
  }

  private explain(error: unknown, chainId: number, balance: bigint): never {
    if (error instanceof EvmRpcError && /insufficient (funds|balance)|exceeds? (the )?(balance|allowance)/i.test(error.message) && !/revert|ERC20/i.test(error.message)) {
      throw new EvmInsufficientFundsError(chainId, evmNetwork(chainId).symbol, balance, null);
    }
    throw error;
  }

  /** One transaction per network at a time, so two never take the same nonce. */
  private inOrder<T>(chainId: number, run: () => Promise<T>): Promise<T> {
    const next = (this.queues.get(chainId) ?? Promise.resolve()).then(run, run);
    this.queues.set(chainId, next.catch(() => undefined));
    return next;
  }

  private rpc(chainId: number): EvmRpc {
    this.assertEnvironment(chainId);
    let rpc = this.rpcs.get(chainId);
    if (!rpc) {
      rpc = new EvmRpc(chainId, this.rpcUrls[chainId] ?? evmNetwork(chainId).rpcUrl);
      this.rpcs.set(chainId, rpc);
    }
    return rpc;
  }

  private assertEnvironment(chainId: number): void {
    const { name, testnet } = evmNetwork(chainId);
    if ((testnet === true) !== (this.network === "evm-testnet")) {
      throw new Error(`kit/evm: ${name} needs a wallet connected with network "${testnet ? "testnet" : "mainnet"}"`);
    }
  }

  private requireSigner(): EvmSigner {
    if (!this.signer) throw new Error("kit/evm: this device does not hold the wallet key");
    return this.signer;
  }
}

/**
 * How nodes say they did not take a transaction. A message that is not here
 * counts as unclear, "nonce too low" included: it is also the answer when an
 * endpoint tries twice and the first one arrived.
 */
const NOT_TAKEN =
  /insufficient (funds|balance)|underpriced|intrinsic gas|less than block base fee|exceeds block gas limit|exceeds the configured cap|exceeds? (the )?(balance|allowance)/i;

/** How nodes say they already have this exact transaction. */
const ALREADY_SENT = /already known|already imported|known transaction|already in mempool|tx already in/i;

const defaultRegistry = new InMemoryWalletRegistry();
