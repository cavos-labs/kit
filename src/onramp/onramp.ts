/**
 * Card purchases of USDC into the user's Cavos wallet, through Stripe's crypto
 * onramp, shown in a Cavos modal on the app's own page. Stripe is merchant of
 * record: it runs KYC and payment, and the buyer pays its fees.
 *
 * The backend mints the session for the wallet it has on record for this user
 * and network, so the destination cannot be changed from the client. The
 * network picks Stripe's mode: devnet/testnet run on Stripe's sandbox, mainnets
 * move real money.
 *
 * Stellar: the account needs a USDC trustline before it can receive. Call
 * `CavosStellar.addTrustline(USDC_STELLAR[network])` first.
 *
 * `openOnramp` loads Stripe.js into the app's own page, because Stripe renders
 * its widget nowhere else. Stripe publishes no integrity hashes for it, so the
 * page trusts Stripe's CDN for as long as the script is there. It is loaded on
 * the first `openOnramp` call, never before.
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
  /** Card deposits are not offered on this network. */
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

const STATUSES = [
  "initialized",
  "requires_payment",
  "fulfillment_processing",
  "fulfillment_complete",
  "rejected",
] as const;

/** Stripe's states for a purchase. */
export type OnrampStatus = (typeof STATUSES)[number];

export interface OnrampSession {
  /** Cavos id of this purchase; webhook events carry it as `onramp_id`. */
  onrampId: string;
  /** "test" is Stripe's sandbox, "live" real money. */
  mode: "test" | "live";
  /** Opens this session in Stripe's widget. Treat it as a secret: do not log or share it. */
  clientSecret: string;
  publishableKey: string;
  /**
   * Whether Stripe will render its widget on this page. Stripe renders it only
   * at the top level of domains on Cavos's onramp allowlist (localhost always).
   */
  embed: boolean;
  /** Stripe's hosted page for this session, for pages that cannot embed. Also a secret. */
  url: string | null;
}

// The client secret is Stripe's to format: it only has to be one opaque token.
const CLIENT_SECRET = /^\S+$/;
const PUBLISHABLE_KEY = /^pk_(test|live)_[A-Za-z0-9]+$/;
const STRIPE_HOST = /(^|\.)(link\.com|stripe\.com)$/;

/** The status each reason arrives with; any other pairing is an ordinary failure. */
const UNAVAILABLE_STATUS: Record<OnrampUnavailableReason, number> = {
  onramp_disabled: 403,
  no_wallet: 404,
  onramp_unavailable: 422,
  onramp_network_unavailable: 422,
};

function unavailableReason(status: number, error: unknown): OnrampUnavailableReason | null {
  const reasons = Object.keys(UNAVAILABLE_STATUS) as OnrampUnavailableReason[];
  return reasons.find((reason) => reason === error && UNAVAILABLE_STATUS[reason] === status) ?? null;
}

/** The hosted page is shown to the user as Stripe's, so it must be Stripe's. */
function isStripeHostedUrl(value: unknown): value is string {
  if (typeof value !== "string") return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === "https:" && !url.username && !url.password && STRIPE_HOST.test(url.hostname);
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
  const body: unknown = await res.json().catch(() => null);
  const data: Record<string, unknown> = body !== null && typeof body === "object" ? { ...body } : {};

  if (!res.ok) {
    const reason = unavailableReason(res.status, data.error);
    if (reason) throw new OnrampUnavailableError(reason);
    const code = typeof data.error === "string" ? ` ${data.error}` : "";
    throw new Error(`kit/onramp: session failed: ${res.status}${code}`);
  }

  const { onramp_id: onrampId, client_secret: clientSecret, publishable_key: publishableKey } = data;
  const mode = data.mode === "live" || data.mode === "test" ? data.mode : null;
  const embed = data.embed === true;
  const url = data.url ?? null;
  if (
    typeof onrampId !== "string" ||
    !onrampId ||
    !mode ||
    typeof clientSecret !== "string" ||
    !CLIENT_SECRET.test(clientSecret) ||
    typeof publishableKey !== "string" ||
    !PUBLISHABLE_KEY.test(publishableKey) ||
    !publishableKey.startsWith(`pk_${mode}_`) ||
    (url !== null && !isStripeHostedUrl(url)) ||
    (!embed && url === null)
  ) {
    throw new Error("kit/onramp: malformed session response");
  }
  return { onrampId, mode, clientSecret, publishableKey, embed, url };
}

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

/** The user closed the modal before the purchase could start. */
export class OnrampClosedError extends Error {
  constructor() {
    super("kit/onramp: closed");
    this.name = "OnrampClosedError";
  }
}

// Stripe's onramp script needs Stripe.js on the page first; both must load from Stripe.
const STRIPE_JS = "https://js.stripe.com/endive/stripe.js";
const ONRAMP_JS = "https://crypto-js.stripe.com/crypto-onramp-outer.js";

interface StripeOnrampWidget {
  addEventListener(type: string, listener: (event: { payload?: { session?: { status?: unknown } } }) => void): unknown;
  mount(element: HTMLElement): unknown;
}
type StripeOnrampConstructor = (publishableKey: string) => {
  createSession(options: { clientSecret: string; appearance?: { theme: "light" | "dark" } }): StripeOnrampWidget;
};

let active: Promise<OnrampResult> | null = null;

/**
 * Browser: buy in a Cavos modal over the current page; the user never leaves
 * the app. Resolves when the user closes the modal, with the last status Stripe
 * reported; the webhook is the record of what was delivered. Rejects (and
 * closes the modal) when the session cannot be started.
 *
 * One purchase at a time: a call made while the modal is open returns the
 * promise of the open one, and its own options are ignored.
 *
 * Stripe renders its widget only at the top level of allowlisted domains, so
 * the widget is mounted straight into the page. The page's CSP must allow
 * scripts and frames from https://js.stripe.com and https://crypto-js.stripe.com.
 * On a domain that is not on Cavos's allowlist the modal offers Stripe's hosted
 * page in a window instead.
 */
export function openOnramp(opts: OpenOnrampOptions): Promise<OnrampResult> {
  active ??= runOnramp(opts).finally(() => {
    active = null;
  });
  return active;
}

async function runOnramp(opts: OpenOnrampOptions): Promise<OnrampResult> {
  if (typeof document === "undefined") throw new Error("kit/onramp: openOnramp needs a browser");
  const theme = opts.theme === "dark" ? "dark" : "light";
  const modal = mountModal(theme);

  return new Promise<OnrampResult>((resolve, reject) => {
    let session: OnrampSession | null = null;
    let status: OnrampStatus | null = null;
    let done = false;

    const finish = (error?: unknown) => {
      if (done) return;
      done = true;
      modal.destroy();
      if (error !== undefined) reject(error);
      else resolve({ onrampId: session!.onrampId, status });
    };
    modal.onClose(() => (session ? finish() : finish(new OnrampClosedError())));

    const report = (next: unknown) => {
      if (done) return;
      const known = STATUSES.find((candidate) => candidate === next);
      if (!known) return;
      status = known;
      opts.onStatus?.(known);
    };

    startOnramp(opts)
      .then(async (s) => {
        if (done) return;
        session = s;
        if (!s.embed) {
          modal.showHostedLink(s.url!);
          return;
        }
        const StripeOnramp = await loadStripeOnramp();
        if (done) return;
        const widget = StripeOnramp(s.publishableKey).createSession({
          clientSecret: s.clientSecret,
          appearance: { theme },
        });
        widget.addEventListener("onramp_ui_loaded", () => modal.loaded());
        widget.addEventListener("onramp_session_updated", (event) => report(event?.payload?.session?.status));
        widget.mount(modal.body);
      })
      .catch((error) => finish(error));
  });
}

const SCRIPT_TIMEOUT_MS = 30_000;
const loading = new Map<string, Promise<void>>();

/**
 * Load a script once, however many callers ask. A failed load leaves nothing
 * behind, so the next call starts again; the timeout covers a tag the page
 * added itself that had already failed, which fires no further events.
 */
function loadScript(src: string, ready: () => boolean): Promise<void> {
  if (ready()) return Promise.resolve();
  const pending = loading.get(src);
  if (pending) return pending;

  const load = new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src="${src}"]`);
    const script = existing ?? document.createElement("script");

    const settle = (loaded: boolean) => {
      clearTimeout(timer);
      script.removeEventListener("load", onLoad);
      script.removeEventListener("error", onError);
      if (loaded) return resolve();
      if (!existing) script.remove();
      reject(new Error(`kit/onramp: could not load ${src}`));
    };
    const onLoad = () => settle(ready());
    const onError = () => settle(false);
    const timer = setTimeout(onError, SCRIPT_TIMEOUT_MS);
    script.addEventListener("load", onLoad);
    script.addEventListener("error", onError);

    if (!existing) {
      script.src = src;
      script.async = true;
      document.head.append(script);
    }
  }).finally(() => {
    loading.delete(src);
  });
  loading.set(src, load);
  return load;
}

async function loadStripeOnramp(): Promise<StripeOnrampConstructor> {
  const w = window as unknown as { Stripe?: unknown; StripeOnramp?: StripeOnrampConstructor };
  await loadScript(STRIPE_JS, () => !!w.Stripe);
  await loadScript(ONRAMP_JS, () => !!w.StripeOnramp);
  return w.StripeOnramp!;
}

interface Modal {
  /** Where Stripe's widget mounts. */
  body: HTMLElement;
  loaded(): void;
  showHostedLink(url: string): void;
  onClose(listener: () => void): void;
  destroy(): void;
}

const FOCUSABLE = 'button, [href], input, select, textarea, iframe, [tabindex]:not([tabindex="-1"])';
const FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif';

function mountModal(theme: "light" | "dark"): Modal {
  const doc = document;
  const previousFocus = doc.activeElement as HTMLElement | null;
  const previousOverflow = doc.body.style.overflow;
  const mobile = window.matchMedia?.("(max-width: 640px)").matches ?? false;
  const surface = theme === "dark" ? "#111" : "#fff";
  const ink = theme === "dark" ? "#fff" : "#111";
  const muted = theme === "dark" ? "rgba(255,255,255,0.6)" : "rgba(0,0,0,0.55)";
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
    fontFamily: FONT,
  } as Partial<CSSStyleDeclaration>);

  const card = doc.createElement("div");
  Object.assign(card.style, {
    position: "relative",
    display: "flex",
    flexDirection: "column",
    width: mobile ? "100%" : "min(440px, 100%)",
    height: mobile ? "92vh" : "min(720px, calc(100vh - 32px))",
    background: surface,
    color: ink,
    borderRadius: mobile ? "16px 16px 0 0" : "16px",
    overflow: "hidden",
    boxShadow: "0 24px 64px rgba(0,0,0,0.25)",
  } as Partial<CSSStyleDeclaration>);

  const header = doc.createElement("div");
  Object.assign(header.style, {
    display: "flex",
    justifyContent: "flex-end",
    padding: "8px 8px 0",
    flex: "0 0 auto",
  } as Partial<CSSStyleDeclaration>);

  const close = doc.createElement("button");
  close.type = "button";
  close.setAttribute("aria-label", "Close");
  close.textContent = "\u00d7";
  Object.assign(close.style, {
    width: "32px",
    height: "32px",
    border: "0",
    borderRadius: "8px",
    background: "transparent",
    color: ink,
    fontSize: "22px",
    lineHeight: "32px",
    cursor: "pointer",
  } as Partial<CSSStyleDeclaration>);

  const body = doc.createElement("div");
  Object.assign(body.style, { flex: "1 1 auto", overflowY: "auto" } as Partial<CSSStyleDeclaration>);

  const status = doc.createElement("div");
  status.setAttribute("role", "status");
  Object.assign(status.style, {
    position: "absolute",
    inset: "48px 24px auto",
    textAlign: "center",
    fontSize: "14px",
    color: muted,
  } as Partial<CSSStyleDeclaration>);
  status.textContent = "Loading…";

  // Stripe's widget is a cross-origin frame, so Tab cannot be intercepted while
  // focus is inside it. A focusable guard on each side of the card catches focus
  // as it leaves and sends it back in at the other end.
  const focusGuard = (onFocus: () => void) => {
    const guard = doc.createElement("div");
    guard.tabIndex = 0;
    guard.setAttribute("aria-hidden", "true");
    Object.assign(guard.style, {
      position: "fixed",
      width: "1px",
      height: "1px",
      opacity: "0",
      outline: "none",
      pointerEvents: "none",
    } as Partial<CSSStyleDeclaration>);
    guard.addEventListener("focus", onFocus);
    return guard;
  };
  const focusLast = () => {
    const focusable = card.querySelectorAll<HTMLElement>(FOCUSABLE);
    (focusable[focusable.length - 1] ?? close).focus();
  };

  const requestClose = () => closeListener?.();
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") requestClose();
  };
  close.addEventListener("click", requestClose);
  doc.addEventListener("keydown", onKey);

  header.append(close);
  card.append(header, body, status);
  overlay.append(focusGuard(focusLast), card, focusGuard(() => close.focus()));
  doc.body.append(overlay);
  doc.body.style.overflow = "hidden";
  close.focus();

  return {
    body,
    loaded() {
      status.remove();
    },
    showHostedLink(url) {
      status.remove();
      const box = doc.createElement("div");
      Object.assign(box.style, {
        padding: "40px 28px",
        textAlign: "center",
        fontSize: "15px",
        lineHeight: "1.5",
      } as Partial<CSSStyleDeclaration>);
      const text = doc.createElement("p");
      text.textContent = "Stripe completes this purchase in its own secure window.";
      Object.assign(text.style, { margin: "0 0 20px", color: muted } as Partial<CSSStyleDeclaration>);
      const go = doc.createElement("button");
      go.type = "button";
      go.textContent = "Continue with Stripe";
      Object.assign(go.style, {
        border: "0",
        borderRadius: "8px",
        padding: "12px 18px",
        background: "#402AFF",
        color: "#fff",
        fontSize: "15px",
        fontWeight: "600",
        cursor: "pointer",
        fontFamily: "inherit",
      } as Partial<CSSStyleDeclaration>);
      go.addEventListener("click", () => {
        const popup = window.open(url, "cavos-onramp", "popup,width=480,height=760");
        if (!popup) {
          text.textContent = "Your browser blocked the Stripe window. Allow pop-ups for this site and try again.";
          return;
        }
        popup.opener = null;
        text.textContent = "Finish in the Stripe window, then close this.";
        go.remove();
      });
      box.append(text, go);
      body.append(box);
    },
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
