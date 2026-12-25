import type { WebCryptoLoginKey } from "../auth/loginKey";
import { base64UrlToBytes, bytesToUtf8 } from "../crypto/encoding";
import { createSocialRecoveryCredential, type SocialRecoveryCredential } from "../recovery/SocialRecoveryCredential";

/** A sign-in the vault's own window completed. */
export interface HeldSignIn {
  /** Authenticates the user to Cavos. */
  token: string;
  /** Lets the enclave restore a wallet. Only until the page reloads: the key is never stored. */
  proof?: { credential: SocialRecoveryCredential; key: WebCryptoLoginKey };
}

/**
 * The sign-ins this vault holds for the page, which never sees them.
 *
 * The token is kept in the vault's `sessionStorage` so it survives a reload,
 * as it did when the page kept it in its own. An expired one is dropped.
 */
export interface SignIns {
  hold(userId: string, token: string, key: WebCryptoLoginKey): void;
  get(userId: string): HeldSignIn | undefined;
  drop(userId: string): void;
}

type TokenStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export function createSignIns(appId: string, storage?: TokenStorage, now: () => number = Date.now): SignIns {
  const held = new Map<string, HeldSignIn>();
  const slot = (userId: string) => `cavos-vault-token:${appId}|${userId}`;
  /** Storage throws when the browser blocks site data; memory is enough until the next reload. */
  const stored = <T>(use: (storage: TokenStorage) => T): T | undefined => {
    try {
      return storage && use(storage);
    } catch {
      return undefined;
    }
  };

  const signIns: SignIns = {
    hold(userId, token, key) {
      held.set(userId, { token, proof: { credential: createSocialRecoveryCredential(token), key } });
      stored((s) => s.setItem(slot(userId), token));
    },
    get(userId) {
      const token = stored((s) => s.getItem(slot(userId)));
      const signIn = held.get(userId) ?? (token ? { token } : undefined);
      if (signIn && expiryOf(signIn.token) <= now()) {
        signIns.drop(userId);
        return undefined;
      }
      return signIn;
    },
    drop(userId) {
      held.delete(userId);
      stored((s) => s.removeItem(slot(userId)));
    },
  };
  return signIns;
}

/** In milliseconds; 0 for a token that names no expiry. */
function expiryOf(token: string): number {
  try {
    const { exp } = JSON.parse(bytesToUtf8(base64UrlToBytes(token.split(".")[1] ?? ""))) as { exp?: unknown };
    return typeof exp === "number" ? exp * 1000 : 0;
  } catch {
    return 0;
  }
}
