import { checksumAddress } from "../chains/evm/keys";
import { bytesToHex } from "../crypto/encoding";
import { emptyParsed, type ParsedTx } from "./policy";

const SIGN_IN = /wants you to sign in with your Ethereum account:/i;
/** The first two lines of a Sign-In with Ethereum message (EIP-4361). */
const SIGN_IN_HEAD = /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:\/\/)?([^\s/?#@]+) wants you to sign in with your Ethereum account:\n(0x[0-9a-fA-F]{40})(?:\n|$)/;

/**
 * A message to sign with `personal_sign`. A sign-in for another site is
 * refused whatever the app's policy: with it, that page would enter the
 * user's account there. `origin` is what the browser reports for the page.
 */
export function parseEvmMessage(message: Uint8Array, account: string, origin: string): ParsedTx {
  const text = readable(message);
  if (SIGN_IN.test(decode(message) ?? "")) assertOwnSignIn(decode(message)!, account, origin);
  const tx = emptyParsed("evm");
  tx.flagged = true;
  if (decode(message) === null) {
    tx.lines.push({ kind: "action", text: "This is not text anyone can read. It could approve a payment. Sign it only if you know what it is." });
  }
  tx.lines.push({ kind: "message", text });
  return tx;
}

function assertOwnSignIn(text: string, account: string, origin: string): void {
  const head = SIGN_IN_HEAD.exec(text);
  if (!head) throw new Error("kit/vault: this sign-in message is malformed");
  const [, domain, signer] = head;
  if (domain.toLowerCase() !== new URL(origin).host.toLowerCase()) {
    throw new Error(`kit/vault: this page asked to sign in to ${domain}, which is another site`);
  }
  if (checksumAddress(signer.toLowerCase()) !== account) throw new Error("kit/vault: this sign-in is for another account");
}

function decode(message: Uint8Array): string | null {
  // Outside the `try`: without a decoder nothing can be checked, so nothing may be signed.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  try {
    return decoder.decode(message);
  } catch {
    return null;
  }
}

/** The message as the user reads it: hex when it is not text. */
function readable(message: Uint8Array): string {
  const text = decode(message);
  return text === null ? bytesToHex(message) : visible(text);
}

/** Spell out characters that hide or reorder what is around them, and blanks long enough to push text out of view. */
export function visible(text: string): string {
  return text
    .replace(/[^\P{C}\n\t]|[\u034f\u2028\u2029\u115f\u1160\u2800\u3164\uffa0]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`)
    .replace(/\s{40,}|(?:[^\S\n]*\n){5,}/g, (blank) => `\n[${blank.length} blank characters]\n`);
}
