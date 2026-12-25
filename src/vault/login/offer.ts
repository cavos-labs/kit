import type { VaultLoginProvider } from "../protocol";

/**
 * The first messages between the sign-in window and the vault frame. Both are
 * `vault.cavos.xyz`, and each accepts messages from that origin only, so the
 * page that embeds one and opened the other can neither read nor forge them.
 */
export const LOGIN_HELLO = "cavos-vault:login-hello";
export const LOGIN_OFFER = "cavos-vault:login-offer";

/** How long a user has to finish at the provider. The backend's state lives as long. */
export const LOGIN_TTL_MS = 10 * 60_000;

const PROVIDERS: Record<VaultLoginProvider, true> = { google: true, apple: true, github: true, telegram: true };

/** The page names the provider, and the name becomes part of a URL. */
export function isLoginProvider(value: unknown): value is VaultLoginProvider {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(PROVIDERS, value);
}

/** `request` tells two sign-ins of one page apart. The page chooses it; it is not a secret. */
export interface LoginHello {
  type: typeof LOGIN_HELLO;
  request: string;
}

/** A login the frame started, for the window to take to the provider. */
export interface LoginOffer {
  type: typeof LOGIN_OFFER;
  request: string;
  appId: string;
  provider: VaultLoginProvider;
  nonce: string;
  codeChallenge: string;
  /** The login public key, base64url. The result is encrypted to it. */
  publicKey: string;
  mailbox: string;
}
