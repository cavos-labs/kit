import { checksumAddress } from "../chains/evm/keys";
import { EVM_NATIVE_DECIMALS, evmNetwork } from "../chains/evm/networks";
import { knownEvmToken } from "../chains/evm/tokens";
import { emptyParsed, flag, formatUnits, type ParsedTx } from "./policy";

/**
 * An EIP-1559 transaction as the page asks for it. There is no field for a
 * delegation, a blob or a contract creation, and an unknown one is an error.
 */
export interface EvmTransactionRequest {
  chainId: number;
  nonce: number;
  to: string;
  value: bigint;
  /** `0x`-prefixed call data; "0x" for none. */
  data: string;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

const FIELDS: Record<keyof EvmTransactionRequest, true> = {
  chainId: true,
  nonce: true,
  to: true,
  value: true,
  data: true,
  gas: true,
  maxFeePerGas: true,
  maxPriorityFeePerGas: true,
};

const UINT64 = (1n << 64n) - 1n;
const UINT256 = (1n << 256n) - 1n;
/** What most nodes accept in one transaction. */
const MAX_DATA_BYTES = 128 * 1024;

/**
 * Check a request field by field and return a clean copy. What is shown, what
 * is weighed against the limits and what is signed is this copy.
 */
export function readEvmTransaction(raw: unknown): EvmTransactionRequest {
  const request = record(raw, "transaction");
  for (const key of Object.keys(request)) {
    if (!Object.prototype.hasOwnProperty.call(FIELDS, key)) throw new Error(`kit/vault: unknown transaction field "${key}"`);
  }
  const { nonce, data } = request;
  const { id: chainId } = evmNetwork(request.chainId as number);
  if (!Number.isSafeInteger(nonce) || (nonce as number) < 0) throw new Error("kit/vault: nonce must be a whole number");
  if (typeof data !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(data)) throw new Error("kit/vault: data must be 0x-prefixed bytes");
  if (data.length > 2 + 2 * MAX_DATA_BYTES) throw new Error("kit/vault: the call data is too large");
  const maxFeePerGas = uint(request.maxFeePerGas, "maxFeePerGas", UINT256);
  const maxPriorityFeePerGas = uint(request.maxPriorityFeePerGas, "maxPriorityFeePerGas", UINT256);
  if (maxPriorityFeePerGas > maxFeePerGas) throw new Error("kit/vault: the priority fee is above the maximum fee");
  return {
    chainId,
    nonce: nonce as number,
    to: address(request.to, "to"),
    value: uint(request.value, "value", UINT256),
    data: data.toLowerCase(),
    gas: uint(request.gas, "gas", UINT64),
    maxFeePerGas,
    maxPriorityFeePerGas,
  };
}

const TRANSFER = "a9059cbb"; // transfer(address,uint256)
const APPROVE = "095ea7b3"; // approve(address,uint256)
const INCREASE_ALLOWANCE = "39509351"; // increaseAllowance(address,uint256)
const APPROVE_ALL = "a22cb465"; // setApprovalForAll(address,bool)

/**
 * What a transaction does with the user's money. Only a plain transfer of the
 * native asset, or of a token the vault knows, can fit a limit. The highest
 * fee it allows counts as spent, or a page could drain the account in fees.
 */
export function parseEvmTransaction(request: EvmTransactionRequest): ParsedTx {
  const tx = emptyParsed("evm");
  const { chainId, to, value, data } = request;
  const { symbol } = evmNetwork(chainId);

  if (data === "0x") {
    spend(tx, symbol, value, EVM_NATIVE_DECIMALS);
    tx.lines.push({ kind: "send", amount: formatUnits(value, EVM_NATIVE_DECIMALS), asset: symbol, to });
  } else {
    if (value > 0n) {
      spend(tx, symbol, value, EVM_NATIVE_DECIMALS);
      tx.lines.push({ kind: "send", amount: formatUnits(value, EVM_NATIVE_DECIMALS), asset: symbol, to });
    }
    parseCall(tx, request);
  }

  const fee = request.gas * request.maxFeePerGas;
  spend(tx, symbol, fee, EVM_NATIVE_DECIMALS);
  tx.fee = { amount: formatUnits(fee, EVM_NATIVE_DECIMALS), asset: symbol };
  return tx;
}

function parseCall(tx: ParsedTx, { chainId, to, value, data }: EvmTransactionRequest): void {
  const token = knownEvmToken(chainId, to);
  const call = addressAndWord(data);
  // Money sent along with a token call is not something these functions take.
  const plain = call !== null && value === 0n;

  if (plain && call.selector === TRANSFER) {
    if (token) {
      spend(tx, token.symbol, call.word, token.decimals);
      tx.lines.push({ kind: "send", amount: formatUnits(call.word, token.decimals), asset: token.symbol, to: call.address });
    } else {
      tx.flagged = true;
      tx.lines.push({ kind: "send", amount: `${call.word} (base units)`, asset: `unknown token ${to}`, to: call.address });
    }
  } else if (plain && (call.selector === APPROVE || call.selector === INCREASE_ALLOWANCE)) {
    flag(tx, allowance(chainId, to, call.word), call.address);
    if (!token) flag(tx, "Token contract", to);
  } else if (plain && call.selector === APPROVE_ALL) {
    flag(tx, call.word === 0n ? "Stop letting another address move this collection" : "Let another address move everything you hold in this collection", call.address);
    flag(tx, "Collection contract", to);
  } else {
    flag(tx, "Call a contract", to);
  }
}

/** Amounts at or above this are what apps send to mean "no limit". */
const UNLIMITED = 1n << 95n;

/** Describe permission to spend `amount` of a token, for a transaction or a signed permit. */
export function allowance(chainId: number, tokenAddress: string, amount: bigint): string {
  const token = knownEvmToken(chainId, tokenAddress);
  const what = token ? `your ${token.symbol}` : "an unknown token";
  if (amount === 0n) return `Stop letting another address spend ${what}`;
  if (amount >= UNLIMITED) return `Let another address spend ALL of ${what}, with no limit`;
  return `Let another address spend up to ${token ? formatUnits(amount, token.decimals) : `${amount} (base units)`} of ${what}`;
}

/** Decode `f(address, uint256|bool)`. Null unless the data is exactly that, with nothing hidden in the padding. */
function addressAndWord(data: string): { selector: string; address: string; word: bigint } | null {
  const match = /^0x([0-9a-f]{8})0{24}([0-9a-f]{40})([0-9a-f]{64})$/.exec(data);
  return match && { selector: match[1], address: checksumAddress(`0x${match[2]}`), word: BigInt(`0x${match[3]}`) };
}

/**
 * Counted in 18 decimals whatever the token uses, because one limit covers an
 * asset on every network and Arc's native USDC has 18 where its token has 6.
 */
function spend(tx: ParsedTx, asset: string, amount: bigint, decimals: number): void {
  if (amount === 0n) return;
  tx.spends.push({ asset, amount: amount * 10n ** BigInt(EVM_NATIVE_DECIMALS - decimals), decimals: EVM_NATIVE_DECIMALS });
}

export function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error(`kit/vault: ${what} must be an object`);
  return value as Record<string, unknown>;
}

function uint(value: unknown, field: string, max: bigint): bigint {
  if (typeof value !== "bigint" || value < 0n || value > max) throw new Error(`kit/vault: ${field} is out of range`);
  return value;
}

export function address(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`kit/vault: ${field} must be an address`);
  return checksumAddress(value);
}
