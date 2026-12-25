import { encodeFunctionData, erc20Abi, parseTransaction, recoverMessageAddress, recoverTransactionAddress, recoverTypedDataAddress, type Hex } from "viem";
import { randomBytes } from "@noble/hashes/utils";
import { evmSpendFromKey } from "../chains/evm/spend";
import { evmKeyFromSeed } from "../chains/evm/keys";
import { everyoneSignedIn } from "./fixtures";
import { createVaultHandler, serveVault } from "./host";
import { NO_IDENTITY } from "./identity";
import { memoryLedger, type SpendLedger } from "./ledger";
import type { OverLimit } from "./limits";
import type { EvmTransactionRequest } from "./parseEvm";
import type { Line } from "./policy";
import type { ReviewContext } from "./review";
import { VaultClient } from "./VaultClient";

const BOB = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const transfer: EvmTransactionRequest = {
  chainId: 8453,
  nonce: 0,
  to: BOB,
  value: 1_000_000_000_000_000n,
  data: "0x",
  gas: 21_000n,
  maxFeePerGas: 1_000_000_000n,
  maxPriorityFeePerGas: 0n,
};
const usdc = (amount: bigint, chainId = 8453, to = USDC): EvmTransactionRequest => ({
  ...transfer,
  chainId,
  to,
  value: 0n,
  data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [BOB, amount] }),
});
const permit = {
  types: { Permit: ["owner:address", "spender:address", "value:uint256", "nonce:uint256", "deadline:uint256"].map((f) => ({ name: f.split(":")[0], type: f.split(":")[1] })) },
  primaryType: "Permit",
  domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC },
  message: { owner: BOB, spender: BOB, value: 1n, nonce: 0n, deadline: 1n },
};

const channels: MessageChannel[] = [];
afterEach(() => {
  for (const { port1, port2 } of channels.splice(0)) [port1, port2].forEach((port) => port.close());
});

async function open({
  answer = true,
  overLimit = "ask" as OverLimit,
  network = "evm-mainnet",
  ledger = memoryLedger() as SpendLedger,
} = {}) {
  const spend = evmSpendFromKey(evmKeyFromSeed(randomBytes(32)));
  const asked: { lines: Line[]; context: ReviewContext }[] = [];
  const handle = createVaultHandler({
    appId: "app",
    origin: "https://app.example",
    backendUrl: "https://cavos.test",
    policy: {
      overLimit,
      limits: [
        { chain: "evm", asset: "ETH", perTx: "0.01", perDay: "0.02" },
        { chain: "evm", asset: "USDC", perTx: "25", perDay: "40" },
      ],
    },
    ledger,
    identity: NO_IDENTITY,
    sessions: everyoneSignedIn,
    confirm: async (lines, context) => {
      asked.push({ lines, context });
      return answer;
    },
    consent: async () => true,
    passkey: () => ({ enroll: async () => Promise.reject(), getSecret: async () => Promise.reject() }),
    resolveEvm: async () => ({ address: spend.address(), spend, isNewAccount: true }),
  });
  const channel = new MessageChannel();
  channels.push(channel);
  serveVault(channel.port2, handle);
  const client = VaultClient.fromPort(channel.port1);
  const wallet = await client.connectEvm({ network, appSalt: "salt", userId: "u1", recovery: "none" });
  return { asked, address: spend.address(), signer: wallet.spend!, ledger };
}

describe("EVM in the vault", () => {
  it("signs a small transfer without asking, for the account and the request it was given", async () => {
    const { signer, address, asked } = await open();
    const raw = (await signer.signTransaction(transfer)) as `0x02${string}`;
    expect(asked).toHaveLength(0);
    expect(await recoverTransactionAddress({ serializedTransaction: raw })).toBe(address);
    expect(parseTransaction(raw)).toMatchObject({ type: "eip1559", chainId: 8453, to: BOB.toLowerCase(), value: transfer.value, gas: 21_000n });
  });

  it("asks over the limit, showing the network and the highest fee", async () => {
    const { signer, asked } = await open({ answer: false });
    await expect(signer.signTransaction({ ...transfer, value: 10n ** 18n })).rejects.toThrow("the user rejected");
    expect(asked[0]).toEqual({
      lines: [{ kind: "send", amount: "1", asset: "ETH", to: BOB }],
      context: { network: "Base", fee: { amount: "0.000021", asset: "ETH" } },
    });
  });

  it("follows the app's setting: sign without asking, or block", async () => {
    const silent = await open({ overLimit: "sign", answer: false });
    await silent.signer.signTransaction({ ...transfer, value: 10n ** 18n });
    await silent.signer.signTypedData(permit);
    await silent.signer.signMessage(new Uint8Array([1]));
    expect(silent.asked).toHaveLength(0);
    const strict = await open({ overLimit: "block" });
    await expect(strict.signer.signTypedData(permit)).rejects.toThrow("policy does not allow");
  });

  it("adds up one daily limit across networks", async () => {
    const { signer, asked } = await open();
    await signer.signTransaction(usdc(20_000_000n));
    const optimism = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85";
    await signer.signTransaction(usdc(20_000_000n, 10, optimism));
    expect(asked).toHaveLength(0);
    await signer.signTransaction(usdc(1n, 10, optimism));
    expect(asked).toHaveLength(1);
  });

  it("does not mix its totals with a chain that counts the same asset in other units", async () => {
    const ledger = memoryLedger();
    await ledger.record("app|u1", [{ asset: "USDC", amount: 39_000_000n, decimals: 6 }]);
    const { signer, asked } = await open({ ledger });
    await signer.signTransaction(usdc(25_000_000n));
    expect(asked).toHaveLength(0);
    // Starknet's total is untouched, and EVM's is its own.
    expect(await ledger.spentToday("app|u1", "USDC")).toBe(39_000_000n);
    expect(await ledger.spentToday("app|u1", "evm:USDC")).toBe(25n * 10n ** 18n);
  });

  it("refuses to sign for mainnet from a wallet opened for testnets, and the reverse", async () => {
    const testnet = await open({ network: "evm-testnet" });
    await expect(testnet.signer.signTransaction(transfer)).rejects.toThrow("Base is not a testnet network");
    const mainnet = await open();
    await expect(mainnet.signer.signTransaction({ ...transfer, chainId: 84532 })).rejects.toThrow("Base Sepolia is not a mainnet network");
  });

  it("signs messages and typed data anyone can verify, after asking", async () => {
    const { signer, address, asked } = await open();
    const signature = (await signer.signMessage(new TextEncoder().encode("hello"))) as Hex;
    expect(await recoverMessageAddress({ message: "hello", signature })).toBe(address);
    const permitted = (await signer.signTypedData(permit)) as Hex;
    expect(await recoverTypedDataAddress({ ...permit, signature: permitted } as never)).toBe(address);
    expect(asked.map(({ context }) => context.network)).toEqual(["Any EVM network", "Base"]);
  });

  it("refuses a sign-in for another site even when the app signs without asking", async () => {
    const { signer, address } = await open({ overLimit: "sign" });
    const text = (site: string) => new TextEncoder().encode(`${site} wants you to sign in with your Ethereum account:\n${address}\n\nNonce: 1`);
    await expect(signer.signMessage(text("bank.example"))).rejects.toThrow("another site");
    await expect(signer.signMessage(text("app.example"))).resolves.toMatch(/^0x[0-9a-f]{130}$/);
  });

  it("signs nothing for a request it cannot read", async () => {
    const { signer, asked } = await open({ overLimit: "sign" });
    for (const bad of [{ ...transfer, authorizationList: [] }, { ...transfer, chainId: 31337 }, { ...transfer, to: undefined }, null]) {
      await expect(signer.signTransaction(bad as never)).rejects.toThrow(/^kit\//);
    }
    expect(asked).toHaveLength(0);
  });
});
