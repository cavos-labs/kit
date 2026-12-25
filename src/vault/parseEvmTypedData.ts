import { evmNetwork } from "../chains/evm/networks";
import { knownEvmToken } from "../chains/evm/tokens";
import { address, allowance, isPermit2, record } from "./parseEvm";
import { visible } from "./parseEvmMessage";
import { emptyParsed, flag, formatUnits, type ParsedTx } from "./policy";

/** EIP-712 typed data, as `eth_signTypedData_v4` takes it. */
export interface EvmTypedData {
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  domain: Record<string, unknown>;
  message: Record<string, unknown>;
}

const DOMAIN_FIELDS: Record<string, string> = {
  name: "string",
  version: "string",
  chainId: "uint256",
  verifyingContract: "address",
  salt: "bytes32",
};
const NAME = /^[A-Za-z_$][\w$]*$/;
const MAX_VALUES = 2_000;
const MAX_DEPTH = 32;

/**
 * Check typed data and return a clean copy with one form for every value, so
 * what is shown, domain included, is what is hashed. Values no type declares, and types nothing
 * uses, are not part of the signature and are left out of the copy.
 */
export function readEvmTypedData(raw: unknown, chainId: number): EvmTypedData {
  const input = record(raw, "typed data");
  onlyKeys(input, ["types", "primaryType", "domain", "message"], "typed data");
  const types = readTypes(input.types);
  const primaryType = input.primaryType;
  if (typeof primaryType !== "string" || primaryType === "EIP712Domain" || !own(types, primaryType)) {
    throw new Error("kit/vault: the typed data names no message type");
  }

  const domain = record(input.domain, "typed data domain");
  onlyKeys(domain, Object.keys(DOMAIN_FIELDS), "typed data domain");
  if (domain.chainId === undefined) throw new Error("kit/vault: this typed data names no network, so it could be used on any");
  const domainType = Object.keys(DOMAIN_FIELDS).filter((name) => domain[name] !== undefined).map((name) => ({ name, type: DOMAIN_FIELDS[name] }));
  const declared = own(types, "EIP712Domain") ? types.EIP712Domain : domainType;
  if (JSON.stringify(declared) !== JSON.stringify(domainType)) throw new Error("kit/vault: the typed data domain does not match its type");

  const reader = new ValueReader({ ...types, EIP712Domain: domainType });
  const cleanDomain = reader.struct("EIP712Domain", domain, "domain");
  if (cleanDomain.chainId !== BigInt(evmNetwork(chainId).id)) throw new Error("kit/vault: this typed data is for another network");
  const message = reader.struct(primaryType, input.message, "message");
  const usedTypes = Object.fromEntries([...reader.used].map((name) => [name, types[name] ?? domainType]));
  return { types: { ...usedTypes, EIP712Domain: domainType }, primaryType, domain: cleanDomain, message };
}

function readTypes(raw: unknown): EvmTypedData["types"] {
  const types: EvmTypedData["types"] = Object.create(null);
  for (const [name, fields] of Object.entries(record(raw, "typed data types"))) {
    if (!NAME.test(name) || !Array.isArray(fields)) throw new Error("kit/vault: malformed typed data types");
    const seen = new Set<string>();
    types[name] = fields.map((entry) => {
      const field = record(entry, "typed data field");
      onlyKeys(field, ["name", "type"], "typed data field");
      if (typeof field.name !== "string" || typeof field.type !== "string" || !NAME.test(field.name) || seen.has(field.name)) {
        throw new Error("kit/vault: malformed typed data types");
      }
      seen.add(field.name);
      return { name: field.name, type: field.type };
    });
  }
  return types;
}

/** Reads values by their declared types. Integers become `bigint`, addresses checksummed, bytes lowercase hex. */
class ValueReader {
  readonly used = new Set<string>();
  private count = 0;
  private depth = 0;

  constructor(private readonly types: EvmTypedData["types"]) {}

  struct(type: string, raw: unknown, path: string): Record<string, unknown> {
    this.used.add(type);
    const value = record(raw, `typed data ${path}`);
    const fields = this.types[type];
    const out: Record<string, unknown> = Object.create(null);
    for (const field of fields) out[field.name] = this.value(field.type, value[field.name], `${path}.${field.name}`);
    return out;
  }

  private value(type: string, raw: unknown, path: string): unknown {
    if (++this.count > MAX_VALUES || this.depth === MAX_DEPTH) throw new Error("kit/vault: the typed data is too large");
    this.depth++;
    const value = this.read(type, raw, path);
    this.depth--;
    return value;
  }

  private read(type: string, raw: unknown, path: string): unknown {
    const bad = () => new Error(`kit/vault: typed data ${path} is not a valid ${type}`);

    const array = /^(.+)\[(\d*)\]$/.exec(type);
    if (array) {
      if (!Array.isArray(raw) || (array[2] !== "" && raw.length !== Number(array[2]))) throw bad();
      // An empty list still uses its type.
      if (own(this.types, array[1])) this.used.add(array[1]);
      return Array.from(raw, (item, i) => this.value(array[1], item, `${path}[${i}]`));
    }
    if (own(this.types, type)) return this.struct(type, raw, path);

    if (type === "string") {
      if (typeof raw !== "string") throw bad();
      return raw;
    }
    if (type === "bool") {
      if (typeof raw !== "boolean") throw bad();
      return raw;
    }
    if (type === "address") return address(raw, `typed data ${path}`);

    const bytes = /^bytes([1-9]|[12]\d|3[0-2])?$/.exec(type);
    if (bytes) {
      if (typeof raw !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(raw)) throw bad();
      if (bytes[1] && raw.length !== 2 + 2 * Number(bytes[1])) throw bad();
      return raw.toLowerCase();
    }
    const integer = /^(u?)int(\d+)$/.exec(type);
    const bits = Number(integer?.[2]);
    if (!integer || bits < 8 || bits > 256 || bits % 8 !== 0) throw new Error(`kit/vault: typed data type "${type}" is not supported`);
    const number = readInteger(raw);
    if (number === null) throw bad();
    const [min, max] = integer[1] ? [0n, 1n << BigInt(bits)] : [-(1n << BigInt(bits - 1)), 1n << BigInt(bits - 1)];
    if (number < min || number >= max) throw bad();
    return number;
  }
}

/** Decimal or `0x` text, a `bigint`, or a number small enough to be exact. */
function readInteger(raw: unknown): bigint | null {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number") return Number.isSafeInteger(raw) ? BigInt(raw) : null;
  return typeof raw === "string" && /^(-?\d+|0x[0-9a-fA-F]+)$/.test(raw) ? BigInt(raw) : null;
}

/** What signing would allow. Never inside a limit: a signature can move money later, without a transaction. */
export function parseEvmTypedData({ types, primaryType, domain, message }: EvmTypedData): ParsedTx {
  const tx = emptyParsed("evm");
  const chainId = Number(domain.chainId);
  const contract = domain.verifyingContract as string | undefined;
  const shape = (type: string) => types[type]?.map((f) => `${f.type} ${f.name}`).join(",");
  const fields = message as Record<string, never>;

  const spendable = (token: string, amount: bigint, spender: string) => {
    flag(tx, allowance(chainId, token, amount), spender);
    if (!knownEvmToken(chainId, token)) flag(tx, "Token contract", token);
  };

  if (primaryType === "Permit" && contract && shape("Permit") === "address owner,address spender,uint256 value,uint256 nonce,uint256 deadline") {
    spendable(contract, fields.value, fields.spender);
    flag(tx, `Valid ${until(fields.deadline)}`);
  } else if (primaryType === "Permit" && contract && shape("Permit") === "address holder,address spender,uint256 nonce,uint256 expiry,bool allowed") {
    // DAI: all or nothing, and an expiry of zero means for ever.
    spendable(contract, fields.allowed ? 1n << 255n : 0n, fields.spender);
    flag(tx, `Valid ${until(fields.expiry === 0n ? 1n << 255n : fields.expiry)}`);
  } else if (
    isPermit2(contract) &&
    (shape(primaryType) === "PermitDetails details,address spender,uint256 sigDeadline" ||
      shape(primaryType) === "PermitDetails[] details,address spender,uint256 sigDeadline") &&
    shape("PermitDetails") === "address token,uint160 amount,uint48 expiration,uint48 nonce"
  ) {
    // Permit2 allowances.
    const details = ([] as { token: string; amount: bigint; expiration: bigint }[]).concat(fields.details);
    for (const { token, amount, expiration } of details) {
      spendable(token, amount, fields.spender);
      flag(tx, `Valid ${until(expiration)}`);
    }
  } else if (
    isPermit2(contract) &&
    /^TokenPermissions(\[\])? permitted,address spender,uint256 nonce,uint256 deadline(,|$)/.test(shape(primaryType) ?? "") &&
    shape("TokenPermissions") === "address token,uint256 amount"
  ) {
    // Permit2 one-time transfers, with or without extra data for an exchange.
    const permitted = ([] as { token: string; amount: bigint }[]).concat(fields.permitted);
    for (const { token, amount } of permitted) spendable(token, amount, fields.spender);
    flag(tx, `Valid ${until(fields.deadline)}`);
  } else if (
    (primaryType === "TransferWithAuthorization" || primaryType === "ReceiveWithAuthorization") &&
    contract &&
    shape(primaryType) === "address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce"
  ) {
    // ERC-3009: whoever holds the signature can make the transfer.
    const token = knownEvmToken(chainId, contract);
    tx.flagged = true;
    tx.lines.push({
      kind: "send",
      amount: token ? formatUnits(fields.value, token.decimals) : `${fields.value as bigint} (base units)`,
      asset: token?.symbol ?? `unknown token ${contract}`,
      to: fields.to,
    });
    flag(tx, `Valid ${until(fields.validBefore)}`);
  } else {
    flag(tx, "Sign data for a contract");
  }
  if (contract) flag(tx, "Contract that takes this signature", contract);
  else flag(tx, "It names no contract");
  // Always, because the part above explains the message and does not replace it.
  tx.lines.push({ kind: "message", text: visible(`${primaryType} ${pretty(message)}\n\nFor ${pretty(domain)}`) });
  return tx;
}

/** Past this many seconds a date means nothing (the year 9999). */
const FOREVER = 253_402_300_799n;

function until(seconds: bigint): string {
  if (seconds > FOREVER) return "for ever";
  return `until ${new Date(Number(seconds) * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function pretty(message: Record<string, unknown>): string {
  return JSON.stringify(message, (_key, value: unknown) => (typeof value === "bigint" ? value.toString() : value), 2);
}

function own(object: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function onlyKeys(object: Record<string, unknown>, allowed: string[], what: string): void {
  const extra = Object.keys(object).find((key) => !allowed.includes(key));
  if (extra !== undefined) throw new Error(`kit/vault: ${what} has an undeclared field "${extra}"`);
}
