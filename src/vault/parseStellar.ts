import { Address, FeeBumpTransaction, TransactionBuilder, extractBaseAddress, scValToNative, xdr, type Asset, type Memo } from "@stellar/stellar-sdk";
import { visible } from "./parseEvmMessage";
import { emptyParsed, flag, formatUnits, parseUnits, type ParsedTx } from "./policy";

const QUIET_OPS = new Set(["changeTrust", "endSponsoringFutureReserves"]);

/** Data entries the kit itself writes when it sets an account up. */
const KIT_DATA = /^cv:/;

/** 0.01 XLM. A fee up to this is not counted, so an app without an XLM limit can still sign small transactions. */
const QUIET_FEE = 100_000n;

const OP_LABELS: Record<string, string> = {
  setOptions: "Change the account's signers or thresholds",
  bumpSequence: "Change the account's sequence number",
  beginSponsoringFutureReserves: "Pay reserves for another account",
};

/**
 * Only operations sourced from the account can use its signature. A muxed
 * address (`M…`) is the same account with a routing id, so it counts as one.
 */
export function parseStellarTransaction(
  envelope: string,
  networkPassphrase: string,
  account: string,
): ParsedTx {
  const parsed = emptyParsed("stellar");
  let tx = TransactionBuilder.fromXDR(envelope, networkPassphrase);
  if (tx instanceof FeeBumpTransaction) {
    if (extractBaseAddress(tx.feeSource) === account) flag(parsed, "Pay the network fee for another transaction");
    tx = tx.innerTransaction;
  }

  for (const op of tx.operations) {
    if (extractBaseAddress(op.source ?? tx.source) !== account) continue;
    switch (op.type) {
      case "payment":
        parsed.spends.push({ asset: assetId(op.asset), amount: stroops(op.amount), decimals: 7 });
        parsed.lines.push({ kind: "send", amount: trimAmount(op.amount), asset: assetCode(op.asset), to: op.destination });
        break;
      case "createAccount":
        parsed.spends.push({ asset: "XLM", amount: stroops(op.startingBalance), decimals: 7 });
        parsed.lines.push({ kind: "send", amount: trimAmount(op.startingBalance), asset: "XLM", to: op.destination });
        break;
      case "invokeHostFunction":
        readHostFunction(parsed, op.func);
        for (const entry of op.auth ?? []) {
          // The transaction's own signature authorises these. The others carry one of their own.
          if (entry.credentials().switch() !== xdr.SorobanCredentialsType.sorobanCredentialsSourceAccount()) continue;
          for (const sub of entry.rootInvocation().subInvocations()) readInvocation(parsed, sub);
        }
        break;
      case "accountMerge":
        flag(parsed, "Close the account and send its whole balance", op.destination);
        break;
      case "pathPaymentStrictSend":
        flag(parsed, `Swap ${trimAmount(op.sendAmount)} ${assetCode(op.sendAsset)} and send at least ${trimAmount(op.destMin)} ${assetCode(op.destAsset)}`, op.destination);
        break;
      case "pathPaymentStrictReceive":
        flag(parsed, `Swap up to ${trimAmount(op.sendMax)} ${assetCode(op.sendAsset)} and send ${trimAmount(op.destAmount)} ${assetCode(op.destAsset)}`, op.destination);
        break;
      case "manageData":
        if (signIn(tx, op.name)) flag(parsed, `Sign in to ${visible(op.name.slice(0, -SIGN_IN.length))}`);
        else if (!KIT_DATA.test(op.name) || !op.value) flag(parsed, `${op.value ? "Write" : "Delete"} the account's data entry "${visible(op.name)}"`);
        break;
      default:
        if (!QUIET_OPS.has(op.type)) flag(parsed, OP_LABELS[op.type] ?? `Stellar operation ${op.type}`);
    }
  }
  const memo = memoText(tx.memo);
  if (memo) parsed.lines.push({ kind: "action", text: `With the memo "${visible(memo)}"` });
  const fee = BigInt(tx.fee);
  if (extractBaseAddress(tx.source) === account && fee > QUIET_FEE) {
    parsed.spends.push({ asset: "XLM", amount: fee, decimals: 7 });
    parsed.fee = { amount: formatUnits(fee, 7), asset: "XLM" };
  }
  return parsed;
}

const SIGN_IN = " auth";

/** A SEP-10 challenge: it can never run, and signing it logs the user in to the service it names. */
function signIn(tx: { sequence: string }, name: string): boolean {
  return tx.sequence === "0" && name.endsWith(SIGN_IN);
}

function memoText({ type, value }: Memo): string | null {
  if (type === "none" || value === null || value === undefined) return null;
  return typeof value === "string" ? value : Buffer.from(value).toString(type === "text" ? "utf8" : "hex");
}

export function parseStellarAuthEntry(preimageXdr: Uint8Array): ParsedTx {
  const parsed = emptyParsed("stellar");
  const preimage = xdr.HashIdPreimage.fromXDR(Buffer.from(preimageXdr));
  if (preimage.switch() !== xdr.EnvelopeType.envelopeTypeSorobanAuthorization()) {
    flag(parsed, "Unknown authorization");
    return parsed;
  }
  readInvocation(parsed, preimage.sorobanAuthorization().invocation());
  return parsed;
}

function readInvocation(parsed: ParsedTx, invocation: xdr.SorobanAuthorizedInvocation): void {
  const fn = invocation.function();
  if (fn.switch() === xdr.SorobanAuthorizedFunctionType.sorobanAuthorizedFunctionTypeContractFn()) {
    const call = fn.contractFn();
    readContractCall(parsed, call);
  } else {
    flag(parsed, "Deploy a contract");
  }
  for (const sub of invocation.subInvocations()) readInvocation(parsed, sub);
}

function readHostFunction(parsed: ParsedTx, func: xdr.HostFunction): void {
  if (func.switch() !== xdr.HostFunctionType.hostFunctionTypeInvokeContract()) {
    flag(parsed, "Deploy or upload a contract");
    return;
  }
  const call = func.invokeContract();
  readContractCall(parsed, call);
}

function readContractCall(parsed: ParsedTx, call: xdr.InvokeContractArgs): void {
  const args = call.args().map(argument).join(", ");
  flag(parsed, `Call ${visible(call.functionName().toString())}${args ? ` with ${args}` : ""}`, Address.fromScAddress(call.contractAddress()).toString());
}

function argument(value: xdr.ScVal): string {
  try {
    const text = JSON.stringify(scValToNative(value), (_key, field) => (typeof field === "bigint" ? field.toString() : field));
    return visible(text ?? "nothing").replace(/^"|"$/g, "");
  } catch {
    return value.toXDR("hex");
  }
}

function assetId(asset: Asset): string {
  return asset.isNative() ? "XLM" : `${asset.getCode()}:${asset.getIssuer()}`;
}

function assetCode(asset: Asset): string {
  return asset.isNative() ? "XLM" : asset.getCode();
}

function trimAmount(amount: string): string {
  return amount.includes(".") ? amount.replace(/\.?0+$/, "") : amount;
}

function stroops(amount: string): bigint {
  return parseUnits(amount, 7);
}
