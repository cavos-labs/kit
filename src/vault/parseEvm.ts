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
const PERMIT2_APPROVE = "87517c45"; // approve(address,address,uint160,uint48)
/** transferFrom and both safeTransferFrom: (address from, address to, uint256 amount or token id, …) */
const TRANSFERS_FROM = ["23b872dd", "42842e0e", "b88d4fde"];

/** Uniswap's Permit2, which holds allowances for many tokens. zkSync's network derives addresses differently. */
const PERMIT2 = ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x0000000000225e31d15943971f47ad3022f714fa"];

export const isPermit2 = (contract: string | undefined): boolean => contract !== undefined && PERMIT2.includes(contract.toLowerCase());

/**
 * What a transaction does with the user's money. Only a plain transfer of the
 * native asset, or of a token the vault knows, can fit a limit. `gas` at the
 * highest price it allows counts as spent, or a page could drain the account
 * in fees. Rollups on the OP Stack charge a small data fee on top, which no
 * field of the transaction limits.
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
  // With nothing to weigh, no limit would apply.
  if (tx.spends.length === 0) tx.flagged = true;
  return tx;
}

function parseCall(tx: ParsedTx, { chainId, to, value, data }: EvmTransactionRequest): void {
  const token = knownEvmToken(chainId, to);
  const transfer = plainTransfer(data);
  // Money sent along with a token call is not something a transfer takes.
  if (transfer && value === 0n) {
    const { recipient, amount } = transfer;
    if (token) {
      spend(tx, token.symbol, amount, token.decimals);
      tx.lines.push({ kind: "send", amount: formatUnits(amount, token.decimals), asset: token.symbol, to: recipient });
    } else {
      tx.flagged = true;
      tx.lines.push({ kind: "send", amount: `${amount} (base units)`, asset: `unknown token ${to}`, to: recipient });
    }
    return;
  }

  const selector = data.slice(2, 10);
  const word = (i: number) => data.slice(10 + 64 * i, 74 + 64 * i);
  const number = (i: number) => BigInt(`0x${word(i)}`);
  // The high bytes of an address are ignored, as older contracts do.
  const account = (i: number) => checksumAddress(`0x${word(i).slice(24)}`);
  const words = Math.floor((data.length - 10) / 64);

  if (words >= 2 && (selector === APPROVE || selector === INCREASE_ALLOWANCE)) {
    flag(tx, token ? tokenAllowance(selector, token, number(1)) : unknownAllowance(number(1)), account(0));
  } else if (words >= 2 && selector === APPROVE_ALL) {
    flag(tx, number(1) === 0n ? "Stop letting another address move this collection" : "Let another address move everything you hold in this collection", account(0));
  } else if (words >= 3 && selector === PERMIT2_APPROVE && isPermit2(to)) {
    flag(tx, allowance(chainId, account(0), number(2)), account(1));
    flag(tx, "Token contract", account(0));
  } else if (words >= 3 && TRANSFERS_FROM.includes(selector)) {
    flag(tx, token ? `Move ${formatUnits(number(2), token.decimals)} ${token.symbol}` : `Move token or amount ${number(2)} of an unknown contract`, account(1));
    flag(tx, "Taken from", account(0));
  } else {
    flag(tx, `Call a contract${selector ? `, function 0x${selector}` : ""}`, to);
    return;
  }
  if (!token) flag(tx, "Contract", to);
}

function tokenAllowance(selector: string, token: { symbol: string; decimals: number }, amount: bigint): string {
  if (selector === INCREASE_ALLOWANCE && amount < UNLIMITED) {
    return `Let another address spend ${formatUnits(amount, token.decimals)} more of your ${token.symbol}`;
  }
  return describeAllowance(token, amount);
}

/** NFT contracts share this function, where the number is a token's id and zero is a token like any other. */
function unknownAllowance(amount: bigint): string {
  if (amount >= UNLIMITED) return "Let another address move ALL you hold in an unknown contract, with no limit";
  return `Let another address move token or amount ${amount} of an unknown contract`;
}

/** Amounts at or above this are what apps send to mean "no limit". */
const UNLIMITED = 1n << 95n;

/** Describe permission to spend `amount` of a token, for Permit2 or a signed permit. */
export function allowance(chainId: number, tokenAddress: string, amount: bigint): string {
  return describeAllowance(knownEvmToken(chainId, tokenAddress), amount);
}

function describeAllowance(token: { symbol: string; decimals: number } | undefined, amount: bigint): string {
  const what = token ? `your ${token.symbol}` : "an unknown token";
  if (amount === 0n) return `Stop letting another address spend ${what}`;
  if (amount >= UNLIMITED) return `Let another address spend ALL of ${what}, with no limit`;
  return `Let another address spend up to ${token ? formatUnits(amount, token.decimals) : `${amount} (base units)`} of ${what}`;
}

/** `transfer(address,uint256)`, and nothing else: no extra bytes, nothing hidden in the padding. */
function plainTransfer(data: string): { recipient: string; amount: bigint } | null {
  const match = new RegExp(`^0x${TRANSFER}0{24}([0-9a-f]{40})([0-9a-f]{64})$`).exec(data);
  return match && { recipient: checksumAddress(`0x${match[1]}`), amount: BigInt(`0x${match[2]}`) };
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
