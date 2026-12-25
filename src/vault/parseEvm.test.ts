import { randomBytes } from "node:crypto";
import { encodeFunctionData, hashTypedData, parseAbi, type TypedDataDefinition } from "viem";
import { EVM_NETWORKS } from "../chains/evm/networks";
import { knownEvmToken } from "../chains/evm/tokens";
import type { VaultPolicy } from "./limits";
import { parseEvmTransaction, readEvmTransaction, type EvmTransactionRequest } from "./parseEvm";
import { parseEvmMessage } from "./parseEvmMessage";
import { parseEvmTypedData, readEvmTypedData } from "./parseEvmTypedData";
import { evaluate } from "./policy";

const ME = "0x4abE0e76D4F1602a77b13CF63C5A9b9ffD12406E";
const BOB = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SCAM = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
const PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
const abi = parseAbi([
  "function transfer(address,uint256)",
  "function transferFrom(address,address,uint256)",
  "function approve(address,uint256)",
  "function increaseAllowance(address,uint256)",
  "function approve2(address,address,uint160,uint48)",
  "function setApprovalForAll(address,bool)",
]);
const call = (functionName: string, args: unknown[]) =>
  // viem cannot tell the two `approve` apart by name; Permit2's selector is 0x87517c45.
  encodeFunctionData({ abi, functionName, args } as never).replace(/^0x[0-9a-f]{8}/, (own) => (functionName === "approve2" ? "0x87517c45" : own));

const base: EvmTransactionRequest = {
  chainId: 8453,
  nonce: 3,
  to: BOB,
  value: 0n,
  data: "0x",
  gas: 21_000n,
  maxFeePerGas: 1_000_000_000n,
  maxPriorityFeePerGas: 1n,
};
const parse = (over: Partial<EvmTransactionRequest>) => parseEvmTransaction(readEvmTransaction({ ...base, ...over }));
const none = new Map<string, bigint>();
const limits: VaultPolicy = {
  overLimit: "ask",
  limits: [
    { chain: "evm", asset: "ETH", perTx: "0.01", perDay: "0.05" },
    { chain: "evm", asset: "USDC", perTx: "25", perDay: "100" },
  ],
};
const decide = (over: Partial<EvmTransactionRequest>, spent = none) => evaluate(parse(over), spent, limits);

describe("EVM transactions", () => {
  it("reads a native transfer and counts its highest fee", () => {
    const tx = parse({ value: 5_000_000_000_000_000n });
    expect(tx.lines).toEqual([{ kind: "send", amount: "0.005", asset: "ETH", to: BOB }]);
    expect(tx.fee).toEqual({ amount: "0.000021", asset: "ETH" });
    expect(tx.flagged).toBe(false);
    expect(decide({ value: 5_000_000_000_000_000n })).toBe("sign");
    expect(decide({ value: 10_000_000_000_000_000n })).toBe("confirm");
  });

  it("does not let fees drain the account inside a limit", () => {
    expect(decide({ value: 1n, maxFeePerGas: 1_000_000_000_000n })).toBe("confirm");
    expect(decide({ to: USDC, data: call("transfer", [BOB, 1n]), gas: 10_000_000n, maxFeePerGas: 10_000_000_000n })).toBe("confirm");
  });

  it("reads a transfer of a known token", () => {
    const tx = parse({ to: USDC, data: call("transfer", [BOB, 12_500_000n]) });
    expect(tx.lines).toEqual([{ kind: "send", amount: "12.5", asset: "USDC", to: BOB }]);
    expect(decide({ to: USDC, data: call("transfer", [BOB, 25_000_000n]) })).toBe("sign");
    expect(decide({ to: USDC, data: call("transfer", [BOB, 25_000_001n]) })).toBe("confirm");
  });

  it("shares one daily limit between all networks, whatever the decimals", () => {
    const spent = new Map([["USDC", 90n * 10n ** 18n]]);
    expect(decide({ to: USDC, data: call("transfer", [BOB, 11_000_000n]) }, spent)).toBe("confirm");
    // Arc's native asset is USDC with 18 decimals; its token contract uses 6.
    const native = parse({ chainId: 5042, value: 2n * 10n ** 18n }).spends[0];
    const token = parse({ chainId: 5042, to: "0x3600000000000000000000000000000000000000", data: call("transfer", [BOB, 2_000_000n]) }).spends[0];
    expect(native).toEqual(token);
  });

  it("never recognises a token by its address on another network", () => {
    expect(knownEvmToken(8453, USDC)?.symbol).toBe("USDC");
    expect(knownEvmToken(10, USDC)).toBeUndefined();
    expect(parse({ chainId: 10, to: USDC, data: call("transfer", [BOB, 1n]) }).flagged).toBe(true);
  });

  it.each([
    ["an unknown token", { to: SCAM, data: call("transfer", [BOB, 1n]) }, "unknown token"],
    ["an approval", { to: USDC, data: call("approve", [BOB, 5_000_000n]) }, "Let another address spend up to 5 of your USDC"],
    ["an unlimited approval", { to: USDC, data: call("approve", [BOB, 2n ** 256n - 1n]) }, "ALL of your USDC, with no limit"],
    ["a revoked approval", { to: USDC, data: call("approve", [BOB, 0n]) }, "Stop letting another address spend your USDC"],
    ["a raised approval", { to: USDC, data: call("increaseAllowance", [BOB, 1n]) }, "Let another address spend 0.000001 more of your USDC"],
    ["an approval with bytes after it", { to: USDC, data: `${call("approve", [BOB, 2n ** 256n - 1n])}00` }, "ALL of your USDC, with no limit"],
    ["an approval with dirt in its address", { to: USDC, data: call("approve", [BOB, 5_000_000n]).replace("095ea7b300", "095ea7b301") }, "up to 5 of your USDC"],
    ["an approval of an NFT", { to: SCAM, data: call("approve", [BOB, 0n]) }, "Let another address move token or amount 0 of an unknown contract"],
    ["an approval through Permit2", { to: PERMIT2, data: call("approve2", [USDC, BOB, 5_000_000n, 1n]) }, "up to 5 of your USDC"],
    ["a transaction that costs nothing", { maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }, "send"],
    ["an approval of a whole collection", { to: SCAM, data: call("setApprovalForAll", [BOB, true]) }, "everything you hold"],
    ["a transfer on someone's behalf", { to: USDC, data: call("transferFrom", [ME, BOB, 1n]) }, "Move 0.000001 USDC"],
    ["a token call that carries money", { to: USDC, value: 1n, data: call("transfer", [BOB, 1n]) }, "Call a contract"],
    ["bytes after a transfer", { to: USDC, data: `${call("transfer", [BOB, 1n])}00` }, "Call a contract"],
    ["dirt in an address", { to: USDC, data: call("transfer", [BOB, 1n]).replace("a9059cbb00", "a9059cbb01") }, "Call a contract"],
    ["a call with no arguments", { to: USDC, data: "0xa9059cbb" }, "Call a contract"],
  ])("never fits %s inside a limit", (_name, over, text) => {
    const tx = parse(over);
    expect(JSON.stringify(tx.lines, (_k, v) => (typeof v === "bigint" ? `${v}` : v))).toContain(text);
    expect(evaluate(tx, none, limits)).toBe("confirm");
    expect(evaluate(tx, none, { ...limits, overLimit: "block" })).toBe("block");
    expect(evaluate(tx, none, { ...limits, overLimit: "sign" })).toBe("sign");
  });

  it("signs silently nothing but plain transfers, for any call data", () => {
    const selectors = ["a9059cbb", "095ea7b3", "39509351", "a22cb465", "23b872dd", "d505accf"];
    for (let i = 0; i < 5_000; i++) {
      const head = i % 2 ? selectors[i % selectors.length] : randomBytes(4).toString("hex");
      const zeros = i % 3 ? "0".repeat(24) : randomBytes(12).toString("hex");
      const tail = randomBytes([0, 20, 52, 52, 52, 84][i % 6]).toString("hex");
      const data = `0x${head}${zeros}${tail}`;
      const to = i % 5 ? USDC : SCAM;
      const tx = parse({ to, data });
      if (tx.flagged) continue;
      const amount = BigInt(`0x${data.slice(74)}`);
      expect(to).toBe(USDC);
      expect(data).toBe(call("transfer", [`0x${data.slice(34, 74)}`, amount]));
      expect(tx.spends[0]).toEqual({ asset: "USDC", amount: amount * 10n ** 12n, decimals: 18 });
    }
  });

  it.each([
    ["an authorization list", { authorizationList: [] }],
    ["another type", { type: "eip7702" }],
    ["a gas price", { gasPrice: 1n }],
    ["an unknown network", { chainId: 31337 }],
    ["a network given as text", { chainId: "8453" }],
    ["no recipient, which would create a contract", { to: undefined }],
    ["a null recipient", { to: null }],
    ["a mistyped recipient", { to: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD" }],
    ["a negative value", { value: -1n }],
    ["a value that is not a bigint", { value: 1 }],
    ["a value over 256 bits", { value: 2n ** 256n }],
    ["half a byte of data", { data: "0xabc" }],
    ["data with a line break", { data: "0xab\n" }],
    ["a fractional nonce", { nonce: 1.5 }],
    ["a tip above the maximum fee", { maxPriorityFeePerGas: 2_000_000_000n }],
    ["too much data", { data: `0x${"00".repeat(128 * 1024 + 1)}` }],
  ])("refuses %s", (_name, over) => {
    expect(() => readEvmTransaction({ ...base, ...over })).toThrow(/^kit\//);
  });

  it("reads every network's native transfer in its own asset", () => {
    for (const { id, symbol } of EVM_NETWORKS) {
      expect(parse({ chainId: id, value: 10n ** 18n }).lines).toEqual([{ kind: "send", amount: "1", asset: symbol, to: BOB }]);
    }
  });
});

describe("EVM messages", () => {
  const origin = "https://app.example";
  const read = (text: string) => parseEvmMessage(new TextEncoder().encode(text), ME, origin);
  const signIn = (domain: string, account = ME) =>
    `${domain} wants you to sign in with your Ethereum account:\n${account}\n\nHi\n\nURI: https://app.example\nVersion: 1\nChain ID: 1\nNonce: abcdefgh\nIssued At: 2026-01-01T00:00:00Z`;

  it("shows the message whole and never fits it in a limit", () => {
    const tx = read("hello\nworld");
    expect(tx.lines).toEqual([{ kind: "message", text: "hello\nworld" }]);
    expect(evaluate(tx, none, limits)).toBe("confirm");
    const [warning, hex] = parseEvmMessage(new Uint8Array([0xff, 0x01]), ME, origin).lines;
    expect(warning).toMatchObject({ kind: "action", text: expect.stringContaining("not text") });
    expect(hex).toEqual({ kind: "message", text: "0xff01" });
  });

  it("spells out characters that hide or reorder text", () => {
    expect(read("pay \u202e001 oh\u200bla\r").lines[0]).toMatchObject({ text: "pay \\u{202e}001 oh\\u{200b}la\\u{d}" });
    expect(read(`ok${"\n".repeat(500)}pay\u2800me${" ".repeat(300)}!`).lines[0]).toMatchObject({
      text: "ok\n[500 blank characters]\npay\\u{2800}me\n[300 blank characters]\n!",
    });
    expect(read("a\n\n  b").lines[0]).toMatchObject({ text: "a\n\n  b" });
    expect(read("ñandú 🔑 日本").lines[0]).toMatchObject({ text: "ñandú 🔑 日本" });
  });

  it("allows a sign-in to the page's own site", () => {
    for (const domain of ["app.example", "https://app.example", "APP.example"]) expect(read(signIn(domain)).flagged).toBe(true);
    expect(parseEvmMessage(new TextEncoder().encode(signIn("localhost:3000")), ME, "http://localhost:3000").flagged).toBe(true);
  });

  it.each([
    ["another site", signIn("bank.example")],
    ["another port", signIn("app.example:8443")],
    ["a site hidden behind a user name", signIn("app.example@bank.example")],
    ["another account", signIn("app.example", BOB)],
    ["a disguised heading", ` ${signIn("bank.example")}`],
    ["a heading further down", `Hello\n${signIn("bank.example")}`],
    ["a byte-order mark", `\ufeff${signIn("bank.example")}`],
  ])("refuses a sign-in for %s", (_name, text) => {
    expect(() => read(text)).toThrow(/^kit\/vault: this/);
  });
});

describe("EVM typed data", () => {
  const permit = {
    types: {
      Permit: [
        { name: "owner", type: "address" },
        { name: "spender", type: "address" },
        { name: "value", type: "uint256" },
        { name: "nonce", type: "uint256" },
        { name: "deadline", type: "uint256" },
      ],
    },
    primaryType: "Permit",
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC },
    message: { owner: ME, spender: BOB, value: "5000000", nonce: 0, deadline: 1_900_000_000 },
  };
  const read = (raw: unknown, chainId = 8453) => parseEvmTypedData(readEvmTypedData(raw, chainId));
  const actions = (raw: unknown) => read(raw).lines.flatMap((l) => (l.kind === "action" ? [l.text] : []));

  it("explains a permit and is never inside a limit", () => {
    const contract = "Contract that takes this signature";
    expect(actions(permit)).toEqual(["Let another address spend up to 5 of your USDC", "Valid until 2030-03-17 17:46 UTC", contract]);
    expect(JSON.stringify(read(permit).lines)).toContain("USD Coin");
    expect(evaluate(read(permit), none, limits)).toBe("confirm");
    expect(actions({ ...permit, message: { ...permit.message, value: 2n ** 256n - 1n, deadline: 2n ** 256n - 1n } })).toEqual([
      "Let another address spend ALL of your USDC, with no limit",
      "Valid for ever",
      contract,
    ]);
  });

  it("explains a Permit2 permit only for Permit2 itself", () => {
    const types = {
      PermitSingle: [{ name: "details", type: "PermitDetails" }, { name: "spender", type: "address" }, { name: "sigDeadline", type: "uint256" }],
      PermitDetails: [{ name: "token", type: "address" }, { name: "amount", type: "uint160" }, { name: "expiration", type: "uint48" }, { name: "nonce", type: "uint48" }],
    };
    const message = { details: { token: USDC, amount: 0, expiration: 0, nonce: 0 }, spender: BOB, sigDeadline: 1 };
    const from = (verifyingContract: string) => actions({ types, primaryType: "PermitSingle", domain: { chainId: 8453, verifyingContract }, message })[0];
    expect(from(PERMIT2)).toBe("Stop letting another address spend your USDC");
    expect(from(SCAM)).toBe("Sign data for a contract");
  });

  it("refuses a list with holes", () => {
    const sparse: unknown[] = [];
    sparse[1] = "7";
    const data = { types: { M: [{ name: "a", type: "uint256[]" }] }, primaryType: "M", domain: { chainId: 8453 }, message: { a: sparse } };
    expect(() => readEvmTypedData(data, 8453)).toThrow("a[0] is not a valid uint256");
  });

  it("explains DAI, Permit2 and ERC-3009 permits", () => {
    const field = (list: string) => list.split(",").map((f) => ({ type: f.split(" ")[0], name: f.split(" ")[1] }));
    expect(
      actions({
        types: { Permit: field("address holder,address spender,uint256 nonce,uint256 expiry,bool allowed") },
        primaryType: "Permit",
        domain: { chainId: 8453, verifyingContract: SCAM },
        message: { holder: ME, spender: BOB, nonce: 0, expiry: 0, allowed: true },
      }),
    ).toEqual(["Let another address spend ALL of an unknown token, with no limit", "Token contract", "Valid for ever", "Contract that takes this signature"]);
    const details = { token: USDC, amount: 7_000_000, expiration: 1_900_000_000, nonce: 0 };
    const permitDetails = field("address token,uint160 amount,uint48 expiration,uint48 nonce");
    expect(
      actions({
        types: { PermitBatch: field("PermitDetails[] details,address spender,uint256 sigDeadline"), PermitDetails: permitDetails },
        primaryType: "PermitBatch",
        domain: { name: "Permit2", chainId: 8453, verifyingContract: PERMIT2 },
        message: { details: [details, { ...details, token: SCAM }], spender: BOB, sigDeadline: 1 },
      }),
    ).toEqual([
      "Let another address spend up to 7 of your USDC",
      "Valid until 2030-03-17 17:46 UTC",
      "Let another address spend up to 7000000 (base units) of an unknown token",
      "Token contract",
      "Valid until 2030-03-17 17:46 UTC",
      "Contract that takes this signature",
    ]);
    expect(
      actions({
        types: {
          PermitWitnessTransferFrom: field("TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Order witness"),
          TokenPermissions: field("address token,uint256 amount"),
          Order: field("address maker"),
        },
        primaryType: "PermitWitnessTransferFrom",
        domain: { name: "Permit2", chainId: 8453, verifyingContract: PERMIT2 },
        message: { permitted: { token: USDC, amount: 1_000_000 }, spender: BOB, nonce: 1, deadline: 1_900_000_000, witness: { maker: ME } },
      })[0],
    ).toBe("Let another address spend up to 1 of your USDC");
    expect(
      read({
        types: { TransferWithAuthorization: field("address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce") },
        primaryType: "TransferWithAuthorization",
        domain: { chainId: 8453, verifyingContract: USDC },
        message: { from: ME, to: BOB, value: 3_000_000, validAfter: 0, validBefore: 1_900_000_000, nonce: `0x${"01".repeat(32)}` },
      }).lines[0],
    ).toEqual({ kind: "send", amount: "3", asset: "USDC", to: BOB });
  });

  it("changes nothing about what is hashed", () => {
    const mail = {
      types: {
        Person: [{ name: "name", type: "string" }, { name: "wallets", type: "address[]" }],
        Mail: [
          { name: "from", type: "Person" },
          { name: "to", type: "Person[2]" },
          { name: "delta", type: "int64" },
          { name: "blob", type: "bytes" },
          { name: "tag", type: "bytes4" },
          { name: "ok", type: "bool" },
        ],
      },
      primaryType: "Mail",
      domain: { name: "Mail", version: "1", chainId: 8453, salt: `0x${"ab".repeat(32)}` },
      message: {
        from: { name: "Ana", wallets: [ME.toLowerCase()] },
        to: [{ name: "Bob", wallets: [] }, { name: "ñ", wallets: [BOB, ME] }],
        delta: "-42",
        blob: "0xABCD",
        tag: "0x01020304",
        ok: true,
      },
    };
    for (const data of [permit, mail]) {
      const clean = readEvmTypedData(data, 8453);
      expect(hashTypedData(clean as unknown as TypedDataDefinition)).toBe(hashTypedData(data as unknown as TypedDataDefinition));
    }
  });

  it("leaves out what is not part of the signature, so the user never reads it", () => {
    const padded = {
      ...permit,
      types: { ...permit.types, Hidden: [{ name: "a", type: "string" }] },
      message: { ...permit.message, note: "free money" },
    };
    const clean = readEvmTypedData(padded, 8453);
    expect(Object.keys(clean.types).sort()).toEqual(["EIP712Domain", "Permit"]);
    expect(JSON.stringify(read(padded).lines)).not.toContain("free money");
    expect(hashTypedData(clean as unknown as TypedDataDefinition)).toBe(hashTypedData(permit as unknown as TypedDataDefinition));
    // The wallet reads it, then the vault reads the copy.
    expect(readEvmTypedData(clean, 8453)).toEqual(clean);
  });

  it.each([
    ["no network", { domain: { name: "x", verifyingContract: USDC } }],
    ["another network", { domain: { ...permit.domain, chainId: 1 } }],
    ["a missing value", { message: { owner: ME } }],
    ["an extra domain field", { domain: { ...permit.domain, note: 1 } }],
    ["a domain type that differs from the domain", { types: { ...permit.types, EIP712Domain: [{ name: "name", type: "string" }] } }],
    ["the domain as the message", { primaryType: "EIP712Domain" }],
    ["an undeclared message type", { primaryType: "toString" }],
    ["a number out of range", { message: { ...permit.message, value: 2n ** 256n } }],
    ["an inexact number", { message: { ...permit.message, value: 1e21 } }],
    ["a mistyped address", { message: { ...permit.message, spender: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD" } }],
    ["an unknown top-level field", { extra: 1 }],
  ])("refuses %s", (_name, over) => {
    expect(() => readEvmTypedData({ ...permit, ...over }, 8453)).toThrow(/^kit\//);
  });

  it("refuses data built to exhaust the vault", () => {
    const loop: Record<string, unknown> = {};
    loop.next = loop;
    const types = { Node: [{ name: "next", type: "Node" }] };
    expect(() => readEvmTypedData({ types, primaryType: "Node", domain: { chainId: 1 }, message: loop }, 1)).toThrow("too large");
  });
});
