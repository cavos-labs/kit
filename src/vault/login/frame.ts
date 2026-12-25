import { loginNonceOf, pkceChallenge } from "../../auth/loginBinding";
import { WebCryptoLoginKey } from "../../auth/loginKey";
import { bytesToBase64Url } from "../../crypto/encoding";
import type { VaultLoginProvider } from "../protocol";
import { newMailbox, openLoginResult, type LoginResult } from "./mailbox";
import { LOGIN_HELLO, LOGIN_OFFER, LOGIN_TTL_MS, type LoginHello, type LoginOffer } from "./offer";

const COLLECT_EVERY_MS = 1_000;

export interface FrameLogin {
  /** Start a login, wait for the sign-in window to finish it, and return the result with the key it answers. */
  run(provider: VaultLoginProvider, request: string): Promise<{ key: WebCryptoLoginKey; result: LoginResult }>;
  /** Answer a sign-in window. Anything but a hello from the vault's own origin is ignored. */
  onMessage(event: Pick<MessageEvent, "origin" | "source" | "data">): void;
}

export interface FrameLoginDeps {
  appId: string;
  /** The vault's own origin. */
  origin: string;
  /** Take the sealed result out of a mailbox; null while there is none. */
  collect(mailbox: string): Promise<string | null>;
  wait?: (ms: number) => Promise<void>;
  now?: () => number;
}

/** The vault frame's half of a sign-in. One at a time: a new one replaces the last. */
export function createFrameLogin(deps: FrameLoginDeps): FrameLogin {
  const wait = deps.wait ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const now = deps.now ?? Date.now;
  let offer: LoginOffer | null = null;

  return {
    async run(provider, request) {
      const key = await WebCryptoLoginKey.create(deps.appId);
      const mine: LoginOffer = {
        type: LOGIN_OFFER,
        request,
        appId: deps.appId,
        provider,
        nonce: loginNonceOf(key.publicKeyRaw()),
        codeChallenge: pkceChallenge(key.codeVerifier),
        publicKey: bytesToBase64Url(key.publicKeyRaw()),
        mailbox: newMailbox(),
      };
      offer = mine;
      const deadline = now() + LOGIN_TTL_MS;
      try {
        while (now() < deadline) {
          await wait(COLLECT_EVERY_MS);
          if (offer !== mine) throw new Error("kit/vault: another sign-in replaced this one");
          // A dropped connection must not end a sign-in the user is in the middle of.
          const sealed = await deps.collect(mine.mailbox).catch(() => null);
          if (sealed) return { key, result: await openLoginResult(key, mine.mailbox, sealed) };
        }
        throw new Error("kit/vault: the sign-in was not finished in time. Sign in again.");
      } finally {
        if (offer === mine) offer = null;
      }
    },
    onMessage({ origin, source, data }) {
      if (origin !== deps.origin || (data as LoginHello | null)?.type !== LOGIN_HELLO) return;
      if (offer && offer.request === (data as LoginHello).request) {
        (source as Window | null)?.postMessage(offer, deps.origin);
      }
    },
  };
}
