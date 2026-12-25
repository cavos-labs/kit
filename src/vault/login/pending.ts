import { LOGIN_TTL_MS, type LoginOffer } from "./offer";

/**
 * The sign-ins this browser's vault windows have taken to a provider. A result
 * is accepted only for one of these, which is what refuses a sign-in that a
 * page started by itself: the vault never recorded it.
 */
export type PendingLogin = Pick<LoginOffer, "nonce" | "provider" | "publicKey" | "mailbox">;

const PREFIX = "cavos-vault-login:";
/** This window's own login, for answers that do not name one. */
const CURRENT = "cavos-vault-login-current";

type Stored = PendingLogin & { expiresAt: number };

export function rememberPending(offer: LoginOffer, now = Date.now()): void {
  for (const key of Object.keys(localStorage)) {
    if (key.startsWith(PREFIX) && !read(key, now)) localStorage.removeItem(key);
  }
  const { nonce, provider, publicKey, mailbox } = offer;
  const stored: Stored = { nonce, provider, publicKey, mailbox, expiresAt: now + LOGIN_TTL_MS };
  localStorage.setItem(PREFIX + nonce, JSON.stringify(stored));
  sessionStorage.setItem(CURRENT, nonce);
}

/** Take the login with this nonce, or this window's own when the answer names none. It can be taken once. */
export function takePending(nonce: string | null, now = Date.now()): PendingLogin | null {
  const wanted = nonce ?? sessionStorage.getItem(CURRENT);
  if (!wanted) return null;
  const found = read(PREFIX + wanted, now);
  localStorage.removeItem(PREFIX + wanted);
  return found;
}

function read(key: string, now: number): Stored | null {
  try {
    const stored = JSON.parse(localStorage.getItem(key) ?? "null") as Stored | null;
    return stored && stored.expiresAt > now ? stored : null;
  } catch {
    return null;
  }
}
