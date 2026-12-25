import { CallData, hash, type Call, type TypedData, type V3InvocationsSignerDetails } from "starknet";
import { visible } from "./parseEvmMessage";
import { emptyParsed, flag, formatUnits, type ParsedTx } from "./policy";

export interface StarknetCall {
  to: string;
  selector: string;
  calldata: string[];
}

/** Mainnet and Sepolia share the ETH and STRK addresses. */
const TOKENS = new Map<bigint, { symbol: string; decimals: number }>([
  [BigInt("0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7"), { symbol: "ETH", decimals: 18 }],
  [BigInt("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"), { symbol: "STRK", decimals: 18 }],
  [BigInt("0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb"), { symbol: "USDC", decimals: 6 }],
  [BigInt("0x053c91253bc9682c04929ca02ed00b3e423f6710d2ee7e0d5ebb06f3ecf368a8"), { symbol: "USDC", decimals: 6 }],
]);

export function knownStarknetToken(address: string): { symbol: string; decimals: number } | undefined {
  return TOKENS.get(BigInt(address));
}

const TRANSFER = BigInt(hash.getSelectorFromName("transfer"));
const APPROVALS = new Set(["approve", "increase_allowance", "increaseAllowance"].map((name) => BigInt(hash.getSelectorFromName(name))));

export function selectorOf(entrypoint: string): string {
  return /^0x[0-9a-f]+$/i.test(entrypoint) ? entrypoint : hash.getSelectorFromName(entrypoint);
}

/**
 * Only transfers of known tokens become spends. Calls into the account itself
 * change who controls it, so they, like everything else, are never within a limit.
 */
export function parseStarknetCalls(calls: StarknetCall[], account: string): ParsedTx {
  const tx = emptyParsed("starknet");
  const self = BigInt(account);
  for (const call of calls) {
    const to = BigInt(call.to);
    const selector = BigInt(call.selector);
    const token = TOKENS.get(to);
    if (to === self) {
      flag(tx, "Change this account's signers or settings");
    } else if (token && selector === TRANSFER && call.calldata.length >= 3) {
      const [recipient, low, high] = call.calldata;
      const amount = BigInt(low) + (BigInt(high) << 128n);
      tx.spends.push({ asset: token.symbol, amount, decimals: token.decimals });
      tx.lines.push({ kind: "send", amount: formatUnits(amount, token.decimals), asset: token.symbol, to: hex(recipient) });
    } else if (APPROVALS.has(selector)) {
      flag(tx, `Let another address spend your ${token?.symbol ?? "tokens"}`, call.calldata[0] ? hex(call.calldata[0]) : undefined);
    } else {
      flag(tx, "Call a contract", hex(call.to));
    }
  }
  return tx;
}

export interface StarknetPrivacyOperation {
  kind: "deposit" | "transfer" | "withdraw";
  token: string;
  amount: bigint;
  /** The pool for a deposit, the receiver otherwise. */
  to: string;
}

/**
 * What the user reads before a private operation moves their funds. The
 * spend counts against the daily limit like a public transfer; an unknown
 * token is never inside a limit.
 */
export function parseStarknetPrivacy(op: StarknetPrivacyOperation): ParsedTx {
  const tx = emptyParsed("starknet");
  const token = knownStarknetToken(op.token);
  const to = hex(op.to);
  if (token) {
    tx.spends.push({ asset: token.symbol, amount: op.amount, decimals: token.decimals });
    tx.lines.push({ kind: "send", amount: formatUnits(op.amount, token.decimals), asset: token.symbol, to });
  } else {
    tx.flagged = true;
    tx.lines.push({ kind: "send", amount: `${op.amount} (base units)`, asset: `unknown token ${hex(op.token)}`, to });
  }
  tx.lines.push({ kind: "action", text: PRIVATE_NOTES[op.kind] });
  return tx;
}

const PRIVATE_NOTES = {
  deposit: "Private: moves the funds into your private balance in the privacy pool",
  transfer: "Private: the amount and the receiver are hidden on-chain",
  withdraw: "Private: takes the funds out of your private balance to a public address",
} as const;

const OUTSIDE_EXECUTION = "OutsideExecution";
const OUTSIDE_EXECUTION_TYPES: TypedData["types"] = {
  StarknetDomain: [
    { name: "name", type: "shortstring" },
    { name: "version", type: "shortstring" },
    { name: "chainId", type: "shortstring" },
    { name: "revision", type: "shortstring" },
  ],
  OutsideExecution: [
    { name: "Caller", type: "ContractAddress" },
    { name: "Nonce", type: "felt" },
    { name: "Execute After", type: "u128" },
    { name: "Execute Before", type: "u128" },
    { name: "Calls", type: "Call*" },
  ],
  Call: [
    { name: "To", type: "ContractAddress" },
    { name: "Selector", type: "selector" },
    { name: "Calldata", type: "felt*" },
  ],
};

/**
 * Check typed data and return the copy to parse and sign. A sponsored
 * transaction (SNIP-9 v2) is rebuilt with its standard types and fields.
 */
export function readStarknetTypedData(raw: TypedData): TypedData {
  const { types, primaryType, domain, message } = raw;
  for (const [name, fields] of Object.entries(types)) {
    const names = [name, ...fields.map((field) => field.name)];
    if (names.some((text) => typeof text !== "string" || /["(),:]/.test(text)) || fields.some(({ type }) => typeof type !== "string" || /[":]/.test(type))) {
      throw new Error("kit/vault: malformed typed data types");
    }
  }
  if (typeof primaryType !== "string") throw new Error("kit/vault: malformed typed data types");
  if (primaryType !== OUTSIDE_EXECUTION) return raw;

  const { name, version, chainId, revision } = domain as Record<string, unknown>;
  const { Caller, Nonce, "Execute After": after, "Execute Before": before, Calls } = message as Record<string, unknown>;
  if (name !== "Account.execute_from_outside" || String(version) !== "2" || String(revision) !== "1" || !Array.isArray(Calls)) {
    throw new Error("kit/vault: only SNIP-9 v2 sponsored transactions are supported");
  }
  return {
    types: OUTSIDE_EXECUTION_TYPES,
    primaryType,
    domain: { name, version, chainId, revision } as TypedData["domain"],
    message: {
      Caller: felt(Caller),
      Nonce: felt(Nonce),
      "Execute After": felt(after),
      "Execute Before": felt(before),
      Calls: Calls.map(({ To, Selector, Calldata }: Record<string, unknown>) => ({
        To: felt(To),
        Selector: felt(selectorOf(String(Selector))),
        Calldata: felts(Calldata),
      })),
    },
  };
}

/** `typedData` comes from `readStarknetTypedData`. */
export function parseStarknetTypedData(typedData: TypedData, account: string): ParsedTx {
  if (typedData.primaryType !== OUTSIDE_EXECUTION) {
    const tx = emptyParsed("starknet");
    const { types, primaryType, domain, message } = typedData;
    tx.flagged = true;
    const domainType = String((domain as Record<string, unknown>).revision) === "1" ? "StarknetDomain" : "StarkNetDomain";
    const content = { domain: signedFields(types, domainType, domain), type: primaryType, message: signedFields(types, primaryType, message) };
    tx.lines.push({ kind: "message", text: visible(JSON.stringify(content, (_key, value) => (typeof value === "bigint" ? value.toString() : value), 2)) });
    return tx;
  }
  const calls = (typedData.message as Record<string, unknown>).Calls as { To: string; Selector: string; Calldata: string[] }[];
  return parseStarknetCalls(calls.map(({ To, Selector, Calldata }) => ({ to: To, selector: Selector, calldata: Calldata })), account);
}

/** Only the fields its type names: the page can add others, which the signature does not cover. */
function signedFields(types: TypedData["types"], type: string, value: unknown): unknown {
  if (type.endsWith("*")) {
    return Array.isArray(value) ? value.map((item) => signedFields(types, type.slice(0, -1), item)) : value;
  }
  const fields = Object.prototype.hasOwnProperty.call(types, type) ? types[type] : undefined;
  if (!fields || typeof value !== "object" || value === null) return value;
  return Object.fromEntries(fields.map((field) => [field.name, signedFields(types, field.type, (value as Record<string, unknown>)[field.name])]));
}

/**
 * The calls of a transaction the account pays for, as flat felts: the copy to
 * parse and sign. starknet.js hashes `entrypoint` as a name whatever it looks
 * like, so anything but a name is refused.
 */
export function readStarknetCalls(calls: Call[]): (StarknetCall & { entrypoint: string })[] {
  return calls.map(({ contractAddress, entrypoint, calldata }) => {
    if (typeof entrypoint !== "string" || !/^[A-Za-z_]\w*$/.test(entrypoint)) throw new Error("kit/vault: malformed Starknet transaction");
    return {
      to: felt(contractAddress),
      entrypoint,
      selector: felt(hash.getSelectorFromName(entrypoint)),
      calldata: felts(CallData.compile(calldata ?? [])),
    };
  });
}

/** The most a transaction can cost, in STRK's smallest unit. It counts as spent: a page picks these numbers. */
export function maxStarknetFee({ resourceBounds, tip }: Pick<V3InvocationsSignerDetails, "resourceBounds" | "tip">): bigint {
  // starknet.js packs these into shared words unchecked, so a larger one would be signed as another field.
  const uint = (value: unknown, bits: bigint) => {
    const number = BigInt(felt(value));
    if (number >> bits) throw new Error("kit/vault: malformed Starknet transaction");
    return number;
  };
  const cost = ({ max_amount, max_price_per_unit }: { max_amount: unknown; max_price_per_unit: unknown }, extra = 0n) =>
    uint(max_amount, 64n) * (uint(max_price_per_unit, 128n) + extra);
  return cost(resourceBounds.l1_gas) + cost(resourceBounds.l1_data_gas) + cost(resourceBounds.l2_gas, uint(tip, 64n));
}

export function addStarknetFee(tx: ParsedTx, fee: bigint): void {
  if (fee > 0n) tx.spends.push({ asset: "STRK", amount: fee, decimals: 18 });
  tx.fee = { amount: formatUnits(fee, 18), asset: "STRK" };
}

function felt(value: unknown): string {
  const numeric = typeof value === "bigint" || Number.isSafeInteger(value) || (typeof value === "string" && /^(0x[0-9a-f]+|\d+)$/i.test(value));
  if (!numeric || BigInt(value as string) < 0n) throw new Error("kit/vault: malformed Starknet transaction");
  return `0x${BigInt(value as string).toString(16)}`;
}

function felts(values: unknown): string[] {
  if (!Array.isArray(values)) throw new Error("kit/vault: malformed Starknet transaction");
  return Array.from(values, felt);
}

/** Fee estimates are signed with a query version, which the network refuses to execute. */
export function isQueryVersion(version: unknown): boolean {
  try {
    return BigInt(version as string | number | bigint) >= 1n << 128n;
  } catch {
    return false;
  }
}

function hex(value: string): string {
  return `0x${BigInt(value).toString(16).padStart(64, "0")}`;
}
