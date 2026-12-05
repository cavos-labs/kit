/**
 * Card purchases of USDC into the user's Cavos wallet, through Stripe's crypto
 * onramp, shown in a Cavos modal on the app's own page. Stripe is merchant of
 * record: it runs KYC and payment, and the buyer pays its fees.
 *
 * The backend mints the session for the wallet it has on record for this user
 * and network, so the destination cannot be changed from the client. The app's
 * environment picks Stripe's mode: development runs on Stripe's sandbox
 * (devnet/testnet), production moves real money (mainnets).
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

/** Stripe's states for a purchase. */
export type OnrampStatus =
  | "initialized"
  | "requires_payment"
  | "fulfillment_processing"
  | "fulfillment_complete"
  | "rejected";

export interface OnrampSession {
  /** Cavos id of this purchase; webhook events carry it as `onramp_id`. */
  onrampId: string;
  /** "test" is Stripe's sandbox, "live" real money. */
  mode: "test" | "live";
  /** Opens this session in Stripe's widget. Treat it as a secret: do not log or share it. */
  clientSecret: string;
  publishableKey: string;
  /** Stripe's hosted page for this session, for clients that cannot embed. Also a secret. */
  url: string | null;
}

const CLIENT_SECRET = /^cos_[A-Za-z0-9]+_secret_[A-Za-z0-9]+$/;
const PUBLISHABLE_KEY = /^pk_(test|live)_[A-Za-z0-9]+$/;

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
  const data = (await res.json().catch(() => ({}))) as {
    error?: string;
    onramp_id?: string;
    mode?: string;
    client_secret?: string;
    publishable_key?: string;
    url?: string | null;
  };

  if (!res.ok) {
    if (res.status === 403 && data.error === "onramp_disabled") throw new OnrampUnavailableError("onramp_disabled");
    if (res.status === 404) throw new OnrampUnavailableError("no_wallet");
    if (res.status === 422 && data.error === "onramp_network_unavailable") {
      throw new OnrampUnavailableError("onramp_network_unavailable");
    }
    if (res.status === 422) throw new OnrampUnavailableError("onramp_unavailable");
    throw new Error(`kit/onramp: session failed: ${res.status}${data.error ? ` ${data.error}` : ""}`);
  }
  const mode = data.mode === "live" || data.mode === "test" ? data.mode : null;
  if (
    !data.onramp_id ||
    !mode ||
    !CLIENT_SECRET.test(data.client_secret ?? "") ||
    !PUBLISHABLE_KEY.test(data.publishable_key ?? "") ||
    !data.publishable_key!.startsWith(`pk_${mode}_`) ||
    (data.url != null && !data.url.startsWith("https://"))
  ) {
    throw new Error("kit/onramp: malformed session response");
  }
  return {
    onrampId: data.onramp_id,
    mode,
    clientSecret: data.client_secret!,
    publishableKey: data.publishable_key!,
    url: data.url ?? null,
  };
}

/**
 * Browser helper: open Stripe's onramp in a new tab. Call it straight from a
 * click handler. The tab opens before the network request so popup blockers
 * allow it, and is closed again if the session cannot be created.
 */
export interface OpenOnrampOptions extends StartOnrampOptions {
  /** Theme of the modal and of Stripe's widget. Defaults to "light". */
  theme?: "light" | "dark";
  /** Called as Stripe moves the purchase along (e.g. "fulfillment_complete"). */
  onStatus?: (status: OnrampStatus) => void;
}

export interface OnrampResult {
  onrampId: string;
  /** The last status Stripe reported before the user closed the modal, or null if none. */
  status: OnrampStatus | null;
}

const SOURCE = "cavos-onramp";
const STATUSES: readonly string[] = [
  "initialized",
  "requires_payment",
  "fulfillment_processing",
  "fulfillment_complete",
  "rejected",
];

/**
 * Browser: open the onramp in a Cavos modal over the current page. The user
 * never leaves the app. Resolves when the user closes the modal, with the last
 * status Stripe reported; the webhook is the record of what was delivered.
 * Rejects (and closes the modal) when the session cannot be started.
 *
 * Stripe renders its widget only on allowlisted domains, so the modal frames
 * `<baseUrl>/onramp`, which mounts it; the session's client secret is handed
 * over by postMessage to that origin only, never in a URL.
 */
export function openOnramp(opts: OpenOnrampOptions): Promise<OnrampResult> {
  const pageUrl = new URL("/onramp", opts.baseUrl);
  const theme = opts.theme === "dark" ? "dark" : "light";
  const modal = mountModal(pageUrl.href, theme);

  return new Promise<OnrampResult>((resolve, reject) => {
    let session: OnrampSession | null = null;
    let pageReady = false;
    let sent = false;
    let status: OnrampStatus | null = null;
    let done = false;

    const finish = (error?: unknown) => {
      if (done) return;
      done = true;
      window.removeEventListener("message", onMessage);
      modal.destroy();
      if (error !== undefined) reject(error);
      else resolve({ onrampId: session!.onrampId, status });
    };

    const send = () => {
      if (sent || !pageReady || !session) return;
      sent = true;
      modal.frame.contentWindow?.postMessage(
        {
          source: SOURCE,
          type: "session",
          clientSecret: session.clientSecret,
          publishableKey: session.publishableKey,
          theme,
        },
        pageUrl.origin,
      );
    };

    function onMessage(event: MessageEvent) {
      if (event.source !== modal.frame.contentWindow || event.origin !== pageUrl.origin) return;
      const data = event.data as { source?: unknown; type?: unknown; status?: unknown; code?: unknown } | null;
      if (!data || data.source !== SOURCE) return;
      if (data.type === "ready") {
        pageReady = true;
        send();
      } else if (data.type === "status" && typeof data.status === "string" && STATUSES.includes(data.status)) {
        status = data.status as OnrampStatus;
        opts.onStatus?.(status);
      } else if (data.type === "error") {
        finish(new Error(`kit/onramp: ${typeof data.code === "string" ? data.code : "widget failed"}`));
      }
    }

    window.addEventListener("message", onMessage);
    modal.onClose(() => {
      if (session) finish();
      else finish(new OnrampClosedError());
    });

    startOnramp(opts).then(
      (s) => {
        if (done) return;
        session = s;
        send();
      },
      (error) => finish(error),
    );
  });
}

/** The user closed the modal before the purchase could start. */
export class OnrampClosedError extends Error {
  constructor() {
    super("kit/onramp: closed");
    this.name = "OnrampClosedError";
  }
}

interface Modal {
  frame: HTMLIFrameElement;
  onClose(listener: () => void): void;
  destroy(): void;
}

function mountModal(src: string, theme: "light" | "dark"): Modal {
  const doc = document;
  const previousFocus = doc.activeElement as HTMLElement | null;
  const previousOverflow = doc.body.style.overflow;
  const mobile = window.matchMedia?.("(max-width: 640px)").matches ?? false;
  const surface = theme === "dark" ? "#111" : "#fff";
  let closeListener: (() => void) | null = null;

  const overlay = doc.createElement("div");
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.setAttribute("aria-label", "Buy USDC");
  overlay.dataset.cavosOnramp = "";
  Object.assign(overlay.style, {
    position: "fixed",
    inset: "0",
    zIndex: "9999",
    display: "flex",
    alignItems: mobile ? "flex-end" : "center",
    justifyContent: "center",
    padding: mobile ? "0" : "16px",
    background: "rgba(0,0,0,0.5)",
    backdropFilter: "blur(10px)",
    webkitBackdropFilter: "blur(10px)",
  } as Partial<CSSStyleDeclaration>);

  const card = doc.createElement("div");
  Object.assign(card.style, {
    position: "relative",
    width: mobile ? "100%" : "min(440px, 100%)",
    height: mobile ? "92vh" : "min(720px, calc(100vh - 32px))",
    background: surface,
    borderRadius: mobile ? "16px 16px 0 0" : "16px",
    overflow: "hidden",
    boxShadow: "0 24px 64px rgba(0,0,0,0.25)",
  } as Partial<CSSStyleDeclaration>);

  const close = doc.createElement("button");
  close.type = "button";
  close.setAttribute("aria-label", "Close");
  close.textContent = "\u00d7";
  Object.assign(close.style, {
    position: "absolute",
    top: "8px",
    right: "8px",
    zIndex: "1",
    width: "32px",
    height: "32px",
    border: "0",
    borderRadius: "8px",
    background: "transparent",
    color: theme === "dark" ? "#fff" : "#111",
    fontSize: "22px",
    lineHeight: "32px",
    cursor: "pointer",
  } as Partial<CSSStyleDeclaration>);

  const frame = doc.createElement("iframe");
  frame.src = src;
  frame.title = "Buy USDC";
  // Identity checks use the camera; card payments may use Payment Request and passkeys.
  frame.allow = "camera; payment; publickey-credentials-get; clipboard-write";
  frame.referrerPolicy = "no-referrer";
  Object.assign(frame.style, { width: "100%", height: "100%", border: "0", display: "block", background: surface });

  const requestClose = () => closeListener?.();
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") requestClose();
  };
  close.addEventListener("click", requestClose);
  doc.addEventListener("keydown", onKey);

  card.append(frame, close);
  overlay.append(card);
  doc.body.append(overlay);
  doc.body.style.overflow = "hidden";
  close.focus();

  return {
    frame,
    onClose(listener) {
      closeListener = listener;
    },
    destroy() {
      doc.removeEventListener("keydown", onKey);
      overlay.remove();
      doc.body.style.overflow = previousOverflow;
      previousFocus?.focus?.();
    },
  };
}
