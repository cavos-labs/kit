/**
 * Card purchases of USDC into the user's Cavos wallet, through Stripe's
 * hosted crypto onramp. Stripe is merchant of record: it runs KYC and payment,
 * and the buyer pays its fees.
 *
 * The backend mints the session for the wallet it has on record for this user
 * and network, so the destination cannot be changed from the client.
 *
 * Stellar: the account needs a USDC trustline before it can receive. Call
 * `CavosStellar.addTrustline(USDC_STELLAR[network])` first.
 */

export type OnrampNetwork = "solana-mainnet" | "solana-devnet" | "stellar-mainnet" | "stellar-testnet";

/** USDC on Stellar, by network (Circle's issuers). */
export const USDC_STELLAR = {
  "stellar-mainnet": { code: "USDC", issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN" },
  "stellar-testnet": { code: "USDC", issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5" },
} as const;

export type OnrampUnavailableReason =
  /** Cavos has not enabled card deposits for this app. */
  | "onramp_disabled"
  /** Stripe cannot serve this customer, e.g. their country. Hide the option. */
  | "onramp_unavailable"
  /** This deployment serves the other mode (live keys serve mainnets only). */
  | "onramp_network_unavailable"
  /** The user has no wallet registered on this network. */
  | "no_wallet";

export class OnrampUnavailableError extends Error {
  constructor(readonly reason: OnrampUnavailableReason) {
    super(`kit/onramp: ${reason}`);
    this.name = "OnrampUnavailableError";
  }
}

export interface StartOnrampOptions {
  /** Cavos backend base URL (e.g. https://cavos.xyz). */
  baseUrl: string;
  appId: string;
  environment?: "development" | "production";
  network: OnrampNetwork;
  /** The login id_token, as for the wallet registry. May refresh it first. */
  authToken: () => string | null | Promise<string | null>;
}

export interface OnrampSession {
  /** Cavos id of this purchase; webhook events carry it as `onramp_id`. */
  onrampId: string;
  /** Stripe's hosted onramp for this session. Treat it as a secret: do not log or share it. */
  url: string;
}

/** Mint an onramp session for the signed-in user. */
export async function startOnramp(opts: StartOnrampOptions): Promise<OnrampSession> {
  const token = await opts.authToken();
  if (!token) throw new Error("kit/onramp: no login token");

  const res = await fetch(new URL("/api/onramp/session", opts.baseUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      app_id: opts.appId,
      ...(opts.environment ? { environment: opts.environment } : {}),
      network: opts.network,
    }),
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string; onramp_id?: string; url?: string };

  if (!res.ok) {
    if (res.status === 403 && data.error === "onramp_disabled") throw new OnrampUnavailableError("onramp_disabled");
    if (res.status === 404) throw new OnrampUnavailableError("no_wallet");
    if (res.status === 422 && data.error === "onramp_network_unavailable") {
      throw new OnrampUnavailableError("onramp_network_unavailable");
    }
    if (res.status === 422) throw new OnrampUnavailableError("onramp_unavailable");
    throw new Error(`kit/onramp: session failed: ${res.status}${data.error ? ` ${data.error}` : ""}`);
  }
  if (!data.onramp_id || !data.url || !data.url.startsWith("https://")) {
    throw new Error("kit/onramp: malformed session response");
  }
  return { onrampId: data.onramp_id, url: data.url };
}

/**
 * Browser helper: open Stripe's onramp in a new tab. Call it straight from a
 * click handler. The tab opens before the network request so popup blockers
 * allow it, and is closed again if the session cannot be created.
 */
export async function openOnramp(opts: StartOnrampOptions): Promise<OnrampSession> {
  const tab = window.open("about:blank", "_blank");
  try {
    const session = await startOnramp(opts);
    if (tab) {
      tab.opener = null;
      tab.location.href = session.url;
    } else {
      window.location.assign(session.url);
    }
    return session;
  } catch (error) {
    tab?.close();
    throw error;
  }
}
