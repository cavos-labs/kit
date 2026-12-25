import { ec, hash, num, transaction, typedData as typed, type Call, type InvocationsSignerDetails, type TypedData } from "starknet";
import { starknetSpendFromSeed } from "../chains/starknet/nativeConnect";
import { parseEd25519Seed } from "../secret/dek";
import { everyoneSignedIn, outsideExecution } from "./fixtures";
import { createVaultHandler } from "./host";
import { NO_IDENTITY } from "./identity";
import { memoryLedger } from "./ledger";
import { STRICT_POLICY, type VaultPolicy } from "./limits";
import type { Line } from "./policy";

const ETH = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
const TRANSFER = hash.getSelectorFromName("transfer");
const spend = starknetSpendFromSeed(parseEd25519Seed(new Uint8Array(32).fill(7)));
const me = spend.address();

async function vault(policy: VaultPolicy = STRICT_POLICY, ledger = memoryLedger()) {
  const asked: { lines: Line[]; fee?: { amount: string; asset: string } }[] = [];
  const handle = createVaultHandler({
    appId: "app",
    origin: "https://app.example",
    backendUrl: "https://cavos.test",
    policy,
    ledger,
    identity: NO_IDENTITY,
    sessions: everyoneSignedIn,
    confirm: async (lines, { fee }) => {
      asked.push({ lines, ...(fee ? { fee } : {}) });
      return false;
    },
    consent: async () => true,
    passkey: () => {
      throw new Error("unused");
    },
    resolveStarknet: async () => ({ address: me, spend, isNewAccount: true }),
  });
  const connected = await handle({
    id: 1,
    method: "connect",
    params: { chain: "starknet", network: "sepolia", appSalt: "salt", userId: "u1", recovery: "none" },
  });
  const account = (connected as { handle: string }).handle;
  return {
    asked,
    sign: (typedData: TypedData) =>
      handle({ id: 2, method: "signStarknetTypedData", params: { handle: account, typedData, accountAddress: me } }) as Promise<string[]>,
    invoke: (calls: Call[], details: InvocationsSignerDetails) =>
      handle({ id: 3, method: "signStarknetInvoke", params: { handle: account, calls, details } }) as Promise<string[]>,
  };
}

const limits: VaultPolicy = {
  overLimit: "ask",
  limits: [
    { chain: "starknet", asset: "ETH", perTx: "0.01", perDay: "0.01" },
    { chain: "starknet", asset: "STRK", perTx: "1", perDay: "10" },
  ],
};
const transfer = (amount: string) => outsideExecution([{ To: ETH, Selector: TRANSFER, Calldata: ["0x666", amount, "0x0"] }]);

describe("Starknet sponsored transactions", () => {
  it("signs the hash the paymaster computes, however its numbers are written", async () => {
    const { sign } = await vault(limits);
    const data = transfer("10000000000000000");
    (data.message as Record<string, unknown>).Nonce = 5;
    const [r, s] = await sign(data);
    const key = ec.starkCurve.getPublicKey(spend.privateKey(), false);
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(BigInt(r), BigInt(s)), typed.getMessageHash(data, me), key)).toBe(true);
  });

  it("ignores the page's types and signs what it showed", async () => {
    const data = transfer("0x1");
    data.types = { ...data.types, Call: [{ name: "To", type: "felt" }] };
    const { sign } = await vault(limits);
    const [r, s] = await sign(data);
    const key = ec.starkCurve.getPublicKey(spend.privateKey(), false);
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(BigInt(r), BigInt(s)), typed.getMessageHash(transfer("0x1"), me), key)).toBe(true);
  });

  it.each([
    ["the older version, with calls the parser would not read", { domain: { name: "Account.execute_from_outside", version: "1", chainId: "SN_SEPOLIA" } }],
    ["another domain", { domain: { name: "Mail", version: "2", chainId: "SN_SEPOLIA", revision: "1" } }],
    ["no calls", { message: { Caller: "0x1", Nonce: "0x1", "Execute After": "0", "Execute Before": "1" } }],
    ["nested arguments", { message: { ...transfer("0x1").message, Calls: [{ To: ETH, Selector: TRANSFER, Calldata: [["0x1"], "0", "0"] }] } }],
  ])("refuses %s", async (_name, over) => {
    const { sign, asked } = await vault();
    await expect(sign({ ...transfer("0x1"), ...over } as TypedData)).rejects.toThrow(/^kit\/vault: /);
    expect(asked).toHaveLength(0);
  });

  it("does not take a boxed or listed type name for another message", async () => {
    const { sign, asked } = await vault();
    for (const primaryType of [new String("OutsideExecution"), ["OutsideExecution"]]) {
      await expect(sign({ ...transfer("0x1"), primaryType } as unknown as TypedData)).rejects.toThrow("malformed");
    }
    expect(asked).toHaveLength(0);
  });

  it("shows a typed message whole, without fields the signature leaves out", async () => {
    const { sign, asked } = await vault();
    const data = {
      types: { StarknetDomain: [{ name: "name", type: "shortstring" }, { name: "chainId", type: "shortstring" }], Order: [{ name: "sell", type: "felt" }] },
      primaryType: "Order",
      domain: { name: "Market", chainId: "SN_SEPOLIA", revision: "1", note: "unsigned" },
      message: { sell: "0x5", note: "unsigned" },
    };
    await expect(sign(data as unknown as TypedData)).rejects.toThrow("rejected");
    const [line] = asked[0].lines as { kind: string; text: string }[];
    expect(line.kind).toBe("message");
    expect(JSON.parse(line.text)).toEqual({ domain: { name: "Market", chainId: "SN_SEPOLIA" }, type: "Order", message: { sell: "0x5" } });
  });

  it("holds the daily limit when the page opens the vault many times", async () => {
    const ledger = memoryLedger();
    const vaults = await Promise.all(Array.from({ length: 10 }, () => vault({ ...limits, overLimit: "block" }, ledger)));
    const results = await Promise.allSettled(vaults.map(({ sign }) => sign(transfer("10000000000000000"))));
    expect(results.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
  });
});

describe("Starknet transactions the account pays for", () => {
  const bound = (amount: bigint, price: bigint) => ({ max_amount: amount, max_price_per_unit: price });
  const details = (l2Price: bigint, tip = 0n) =>
    ({
      walletAddress: me,
      nonce: 0n,
      version: "0x3",
      chainId: "0x534e5f5345504f4c4941",
      cairoVersion: "1",
      tip,
      paymasterData: [],
      accountDeploymentData: [],
      nonceDataAvailabilityMode: "L1",
      feeDataAvailabilityMode: "L1",
      resourceBounds: { l1_gas: bound(0n, 0n), l2_gas: bound(10n ** 9n, l2Price), l1_data_gas: bound(1_000n, 1n) },
    }) as unknown as InvocationsSignerDetails;
  const send = (calldata: unknown): Call => ({ contractAddress: ETH, entrypoint: "transfer", calldata: calldata as string[] });

  it("counts the highest fee and tip as spent", async () => {
    const { invoke, asked } = await vault(limits);
    await expect(invoke([send(["0x666", "0x1", "0x0"])], details(10n ** 8n))).resolves.toHaveLength(2);
    expect(asked).toHaveLength(0);
    await expect(invoke([], details(10n ** 15n))).rejects.toThrow("rejected");
    await expect(invoke([], details(0n, 10n ** 12n))).rejects.toThrow("rejected");
    expect(asked[0].fee).toEqual({ amount: "1000000.000000000000001", asset: "STRK" });
  });

  it("signs the transaction the network checks", async () => {
    const { invoke } = await vault(limits);
    const calls = [send(["0x666", "0x1", "0x0"])];
    const signed = details(1n);
    const [r, s] = await invoke(calls, signed);
    const expected = hash.calculateInvokeTransactionHash({
      ...signed,
      senderAddress: me,
      compiledCalldata: transaction.getExecuteCalldata(calls, "1"),
      nonceDataAvailabilityMode: 0,
      feeDataAvailabilityMode: 0,
    } as unknown as Parameters<typeof hash.calculateInvokeTransactionHash>[0]);
    const key = ec.starkCurve.getPublicKey(spend.privateKey(), false);
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(BigInt(r), BigInt(s)), BigInt(expected).toString(16).padStart(64, "0"), key)).toBe(true);
  });

  it("refuses numbers that would be signed as another field, and calls named by selector", async () => {
    const { invoke, asked } = await vault(limits);
    const hidden = details(1n) as unknown as { resourceBounds: Record<string, unknown> };
    hidden.resourceBounds.l2_gas = bound(0n, (10n ** 9n << 128n) + 10n ** 13n);
    await expect(invoke([], hidden as never)).rejects.toThrow("malformed");
    await expect(invoke([], details(1n, 1n << 64n))).rejects.toThrow("malformed");
    await expect(invoke([{ ...send([]), entrypoint: TRANSFER }], details(1n))).rejects.toThrow("malformed");
    expect(asked).toHaveLength(0);
  });

  it("reads nested arguments as the network will", async () => {
    const { invoke, asked } = await vault();
    await expect(invoke([send([["1000000000000000000"], "0", "0"])], details(1n))).rejects.toThrow("rejected");
    // The list's length comes first, so it is the recipient.
    expect(asked[0].lines[0]).toMatchObject({ kind: "send", amount: "1", to: `0x${"1".padStart(64, "0")}` });
  });

  it("always encodes calls the way Cavos accounts read them", async () => {
    const { invoke } = await vault({ ...limits });
    const calls = [send(["0x666", "0x1", "0x0"])];
    const old = { ...details(1n), cairoVersion: "0" } as InvocationsSignerDetails;
    expect((await invoke(calls, old)).map(num.toHex)).toEqual((await invoke(calls, details(1n))).map(num.toHex));
  });
});
