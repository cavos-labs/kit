import { encodeAbiParameters, parseTransaction, recoverMessageAddress, recoverTransactionAddress, toHex, type Hex } from "viem";
import { InMemoryWalletRegistry } from "../../registry/WalletRegistry";
import type { WrapStore } from "../../secret/DeviceSecret";
import { deviceFactorFromUnwrapKey } from "../../secret/factor";
import type { WrappedDEK } from "../../secret/wrap";
import { LocalDeviceUnwrapKey } from "../stellar/DeviceUnwrapKey";
import { CavosEvm, EvmBroadcastUnknownError, EvmInsufficientFundsError } from "./CavosEvm";

const BOB = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const ETHER = 10n ** 18n;

function memoryStore(): WrapStore {
  const rows = new Map<string, WrappedDEK>();
  return {
    get: async (slot) => rows.get(slot) ?? null,
    put: async (slot, wrap) => void rows.set(slot, wrap),
    clear: async (slot) => void rows.delete(slot),
  };
}

type Handler = (params: unknown[]) => unknown;
class RpcRefusal {
  constructor(readonly message: string) {}
}

/** A node that answers what each test sets, and remembers what it was sent. */
function node(overrides: Record<string, Handler> = {}) {
  const sent: Hex[] = [];
  const handlers: Record<string, Handler> = {
    eth_chainId: () => toHex(8453),
    eth_getBalance: () => toHex(ETHER),
    eth_getTransactionCount: () => toHex(sent.length),
    eth_getBlockByNumber: () => ({ baseFeePerGas: toHex(1_000n) }),
    eth_maxPriorityFeePerGas: () => toHex(10n),
    eth_estimateGas: () => toHex(21_000n),
    eth_sendRawTransaction: ([raw]) => {
      sent.push(raw as Hex);
      return "0x";
    },
    eth_getTransactionByHash: () => null,
    eth_getTransactionReceipt: () => ({ status: "0x1", blockNumber: "0x10" }),
    ...overrides,
  };
  const calls: string[] = [];
  jest.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
    const { method, params } = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
    calls.push(method);
    const handler = handlers[method];
    if (!handler) throw new Error(`unexpected ${method}`);
    const result = handler(params);
    const body = result instanceof RpcRefusal ? { error: { code: -32000, message: result.message } } : { result };
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, ...body }));
  });
  return { sent, calls };
}

afterEach(() => jest.restoreAllMocks());

const device = () => ({
  identity: { userId: "u1" },
  appSalt: "salt",
  registry: new InMemoryWalletRegistry(),
  factor: deviceFactorFromUnwrapKey(LocalDeviceUnwrapKey.generate()),
  wrapStore: memoryStore(),
});
const connect = () => CavosEvm.connect({ network: "evm-mainnet", ...device() });

describe("CavosEvm", () => {
  it("opens the same account again on the same device, and on testnets", async () => {
    const opts = device();
    const first = await CavosEvm.connect({ network: "evm-mainnet", ...opts });
    expect(first.isNewAccount).toBe(true);
    const again = await CavosEvm.connect({ network: "evm-mainnet", ...opts });
    expect(again).toMatchObject({ address: first.address, isNewAccount: false, status: "ready" });
    const testnet = await CavosEvm.connect({ network: "evm-testnet", ...opts });
    expect(testnet.address).toBe(first.address);
  });

  it("sends a transfer that pays its own fee, and reports the hash", async () => {
    const { sent } = node();
    const wallet = await connect();
    const hash = await wallet.transfer({ chainId: 8453, to: BOB, amount: 5n });
    const raw = sent[0] as `0x02${string}`;
    expect(await recoverTransactionAddress({ serializedTransaction: raw })).toBe(wallet.address);
    expect(parseTransaction(raw)).toMatchObject({ chainId: 8453, to: BOB.toLowerCase(), value: 5n, gas: 21_000n, maxFeePerGas: 2_010n, maxPriorityFeePerGas: 10n });
    expect(await wallet.waitForReceipt(8453, hash)).toEqual({ hash, status: "success", blockNumber: 16n });
  });

  it("gives transactions sent together different nonces, even if the node lags", async () => {
    const { sent } = node({ eth_getTransactionCount: () => "0x7" });
    const wallet = await connect();
    await Promise.all([1n, 2n, 3n].map((amount) => wallet.transfer({ chainId: 8453, to: BOB, amount })));
    expect(sent.map((raw) => parseTransaction(raw).nonce)).toEqual([7, 8, 9]);
  });

  it("says what is missing when the balance does not cover the amount or the fee", async () => {
    const { sent } = node({ eth_getBalance: () => toHex(1_000n) });
    const wallet = await connect();
    await expect(wallet.transfer({ chainId: 8453, to: BOB, amount: ETHER })).rejects.toThrow("not enough ETH on Base");
    const error = await wallet.transfer({ chainId: 8453, to: BOB, amount: 1n }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(EvmInsufficientFundsError);
    expect(error).toMatchObject({ balance: 1_000n, required: 1n + 21_000n * 2_010n, symbol: "ETH" });
    expect(sent).toHaveLength(0);
  });

  it("explains a refusal for funds, and passes on any other one", async () => {
    let message = "insufficient funds for gas * price + value";
    node({ eth_sendRawTransaction: () => new RpcRefusal(message) });
    const wallet = await connect();
    await expect(wallet.transfer({ chainId: 8453, to: BOB, amount: 1n })).rejects.toBeInstanceOf(EvmInsufficientFundsError);
    message = "transaction underpriced";
    await expect(wallet.transfer({ chainId: 8453, to: BOB, amount: 1n })).rejects.toThrow("transaction underpriced");
    node({ eth_call: () => toHex(1n, { size: 32 }), eth_estimateGas: () => new RpcRefusal("execution reverted: ERC20: transfer amount exceeds balance") });
    await expect(wallet.transfer({ chainId: 8453, to: BOB, amount: 1n, token: BOB })).rejects.toThrow("execution reverted");
  });

  it("sends the same bytes again when no answer comes, never a second payment", async () => {
    const attempts: unknown[] = [];
    node({
      eth_sendRawTransaction: ([raw]) => {
        attempts.push(raw);
        if (attempts.length === 1) throw new Error("network down");
        return new RpcRefusal("already known");
      },
    });
    const wallet = await connect();
    await wallet.transfer({ chainId: 8453, to: BOB, amount: 1n });
    expect(attempts).toHaveLength(2);
    expect(attempts[0]).toBe(attempts[1]);
  });

  it.each(["request timed out", "Internal error", "nonce too low"])(
    "does not report a failure when the node took the transaction and answered: %s",
    async (message) => {
      const taken = new Set<string>();
      node({
        eth_sendRawTransaction: ([raw]) => {
          taken.add(raw as string);
          return new RpcRefusal(message);
        },
        eth_getTransactionByHash: ([hash]) => (taken.size ? { hash } : null),
      });
      const wallet = await connect();
      expect(await wallet.transfer({ chainId: 8453, to: BOB, amount: 1n })).toMatch(/^0x/);
      expect(taken.size).toBe(1);

      node({ eth_sendRawTransaction: () => new RpcRefusal(message) });
      await expect(wallet.transfer({ chainId: 8453, to: BOB, amount: 1n })).rejects.toBeInstanceOf(EvmBroadcastUnknownError);
    },
  );

  it("sends no token transfer that would move nothing", async () => {
    let answer = "0x";
    let code = "0x";
    const { sent } = node({ eth_call: () => answer, eth_getCode: () => code });
    const wallet = await connect();
    const pay = () => wallet.transfer({ chainId: 8453, to: BOB, amount: 1n, token: BOB });
    await expect(pay()).rejects.toThrow("is not a token on Base");
    answer = toHex(0n, { size: 32 });
    await expect(pay()).rejects.toThrow("refuses this transfer");
    expect(sent).toHaveLength(0);
    answer = "0x"; // Tokens such as USDT on Ethereum return nothing.
    code = "0x60";
    await pay();
    answer = toHex(1n, { size: 32 });
    await pay();
    expect(sent).toHaveLength(2);
  });

  it("tells a receipt it could not read from one that is not there", async () => {
    const wallet = await connect();
    const wait = () => wallet.waitForReceipt(8453, "0xabc", { timeoutMs: 0 });
    node({ eth_getTransactionReceipt: () => null });
    await expect(wait()).rejects.toThrow("may still go through");
    node({ eth_getTransactionReceipt: () => new RpcRefusal("invalid api key") });
    await expect(wait()).rejects.toThrow("could not check 0xabc on Base: invalid api key");
    node({ eth_getTransactionReceipt: () => ({ status: "0x00", blockNumber: "0x1" }) });
    expect((await wait()).status).toBe("reverted");
    node({ eth_getTransactionReceipt: () => ({ blockNumber: "0x1" }) });
    await expect(wait()).rejects.toThrow("did not say whether");
  });

  it("says the transaction may have been sent when it cannot tell", async () => {
    node({
      eth_sendRawTransaction: () => {
        throw new Error("network down");
      },
    });
    const wallet = await connect();
    const error = await wallet.transfer({ chainId: 8453, to: BOB, amount: 1n }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(EvmBroadcastUnknownError);
    expect((error as EvmBroadcastUnknownError).hash).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("refuses an endpoint that serves another network, and networks outside its environment", async () => {
    node({ eth_chainId: () => "0x1" });
    const wallet = await connect();
    await expect(wallet.balance(8453)).rejects.toThrow("the RPC endpoint set for Base (8453) serves chain 1");
    await expect(wallet.balance(84532)).rejects.toThrow('needs a wallet connected with network "testnet"');
    await expect(wallet.balance(31337)).rejects.toThrow("not a supported network");
  });

  it("reads token balances and works where the node suggests no tip", async () => {
    node({
      eth_call: () => encodeAbiParameters([{ type: "uint256" }], [42n]),
      eth_maxPriorityFeePerGas: () => new RpcRefusal("method not found"),
      eth_gasPrice: () => toHex(1_500n),
    });
    const wallet = await connect();
    expect(await wallet.balance(8453, BOB)).toBe(42n);
    expect(await wallet.estimateFee({ chainId: 8453, to: BOB })).toEqual({ gas: 21_000n, maxFeePerGas: 2_500n, maxPriorityFeePerGas: 500n, max: 21_000n * 2_500n });
  });

  it("does not sign without the key", async () => {
    const opts = device();
    await CavosEvm.connect({ network: "evm-mainnet", ...opts });
    const other = await CavosEvm.connect({ network: "evm-mainnet", ...opts, wrapStore: memoryStore() });
    expect(other.status).toBe("needs-device-approval");
    await expect(other.signMessage("hi")).rejects.toThrow("does not hold the wallet key");
  });
});

describe("EIP-1193 provider", () => {
  const typed = (chainId: number) =>
    JSON.stringify({
      types: { EIP712Domain: [{ name: "chainId", type: "uint256" }], Note: [{ name: "text", type: "string" }] },
      primaryType: "Note",
      domain: { chainId },
      message: { text: "hi" },
    });

  it("sends, signs and switches networks", async () => {
    const { sent } = node();
    const wallet = await connect();
    const provider = wallet.provider(8453);
    expect(await provider.request({ method: "eth_requestAccounts" })).toEqual([wallet.address]);
    expect(await provider.request({ method: "eth_chainId" })).toBe("0x2105");
    await provider.request({ method: "eth_sendTransaction", params: [{ from: wallet.address.toLowerCase(), to: BOB, value: "0x5", gasPrice: "0x1" }] });
    expect(parseTransaction(sent[0])).toMatchObject({ to: BOB.toLowerCase(), value: 5n });

    for (const params of [["0x6869", wallet.address], [wallet.address, "0x6869"]]) {
      const signature = (await provider.request({ method: "personal_sign", params })) as Hex;
      expect(await recoverMessageAddress({ message: "hi", signature })).toBe(wallet.address);
    }
    expect(await provider.request({ method: "eth_signTypedData_v4", params: [wallet.address, typed(8453)] })).toMatch(/^0x[0-9a-f]{130}$/);

    const changes: unknown[] = [];
    provider.on("chainChanged", (id) => changes.push(id));
    await provider.request({ method: "wallet_switchEthereumChain", params: [{ chainId: "0xa" }] });
    expect(changes).toEqual(["0xa"]);
    expect(await provider.request({ method: "eth_chainId" })).toBe("0xa");
  });

  it.each([
    ["eth_sign", [BOB, "0x00"], 4200],
    ["eth_signTypedData", [[], BOB], 4200],
    ["eth_signTypedData_v3", [BOB, "{}"], 4200],
    ["personal_unlockAccount", [], 4200],
    ["wallet_sendCalls", [], 4200],
    ["personal_sign", ["0x00", BOB], 4100],
    ["eth_sendTransaction", [{ from: BOB, to: BOB }], 4100],
    ["eth_sendTransaction", [{ data: "0x00" }], 4200],
    ["eth_sendTransaction", [{ to: BOB, authorizationList: [] }], 4200],
    ["eth_sendTransaction", [{ to: BOB, chainId: "0x1" }], -32602],
    ["eth_sendTransaction", [{ to: BOB, data: "0x01", input: "0x02" }], -32602],
    ["wallet_switchEthereumChain", [{ chainId: "0x14a34" }], 4902],
    ["wallet_addEthereumChain", [{ chainId: "0x7a69", rpcUrls: ["https://evil.example"] }], 4902],
  ])("refuses %s %j", async (method, params, code) => {
    node();
    const wallet = await connect();
    await expect(wallet.provider(8453).request({ method, params })).rejects.toMatchObject({ code });
  });

  it("refuses typed data for another network", async () => {
    node();
    const wallet = await connect();
    await expect(
      wallet.provider(8453).request({ method: "eth_signTypedData_v4", params: [wallet.address, typed(1)] }),
    ).rejects.toMatchObject({ code: -32602 });
  });
});
