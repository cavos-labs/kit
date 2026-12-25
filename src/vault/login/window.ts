import { isGitHubAuthorizeUrl, isOidcAuthorizeUrl, isTelegramAuthorizeUrl } from "../../auth/authorizeUrl";
import { base64UrlToBytes, bytesToUtf8 } from "../../crypto/encoding";
import { FONT } from "../ui";
import { sealLoginResult, type LoginResult } from "./mailbox";
import { isLoginProvider, LOGIN_HELLO, LOGIN_OFFER, type LoginHello, type LoginOffer } from "./offer";
import { rememberPending, takePending } from "./pending";

const HELLO_EVERY_MS = 150;
const HELLO_FOR_MS = 20_000;
/** How long a window gets to close itself before it says it can be closed. */
const CLOSE_WITHIN_MS = 1_000;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export const CALLBACK_PATH = "/vault/login/callback";

/**
 * The Cavos window an app opens to sign a user in. It serves two addresses:
 * `/vault/login` takes the login to the provider, and `/vault/login/callback`
 * is where the provider's answer comes back.
 *
 * It draws nothing of its own while a login is going well: the user should see
 * the provider's page and no other.
 */
export function startVaultLogin(): void {
  // An empty page follows the system's light or dark, as the providers' do.
  document.documentElement.style.colorScheme = "light dark";
  (location.pathname === CALLBACK_PATH ? finish() : begin()).then(
    (outcome) => {
      if (!outcome) return;
      window.close();
      // Some browsers keep a window that has visited other sites open.
      const title = outcome === "refused" ? "Sign-in cancelled" : "You're signed in";
      setTimeout(() => say(title, "You can close this window and go back to the app."), CLOSE_WITHIN_MS);
    },
    (error: unknown) => {
      // Left open, so the user can read it.
      console.error("[cavos]", error);
      say("Sign-in didn't finish", "Close this window and sign in again from the app.");
    },
  );
}

async function begin(): Promise<null> {
  const opener = window.opener as Window | null;
  if (!opener) throw new Error("kit/vault: this window was not opened by an app, or the app's Cross-Origin-Opener-Policy cut it off");
  const request = new URLSearchParams(location.search).get("request") ?? "";
  const offer = await meetFrame(opener, request);
  const url = await providerUrl(offer);
  rememberPending(offer);
  location.replace(url);
  return null;
}

/**
 * Ask every frame of the page that opened this window. Only a frame on the
 * vault's origin receives the question, and only its answer is accepted.
 */
function meetFrame(opener: Window, request: string): Promise<LoginOffer> {
  const hello: LoginHello = { type: LOGIN_HELLO, request };
  return new Promise((resolve, reject) => {
    const ask = () => {
      for (let i = 0; i < opener.length; i++) opener[i].postMessage(hello, location.origin);
    };
    const settle = (act: () => void) => {
      clearInterval(asking);
      clearTimeout(timeout);
      window.removeEventListener("message", onMessage);
      act();
    };
    const onMessage = (event: MessageEvent) => {
      const offer = event.data as LoginOffer | null;
      if (event.origin !== location.origin || offer?.type !== LOGIN_OFFER || offer.request !== request) return;
      settle(() => resolve(offer));
    };
    window.addEventListener("message", onMessage);
    const asking = setInterval(ask, HELLO_EVERY_MS);
    const timeout = setTimeout(() => settle(() => reject(new Error("kit/vault: the app did not answer"))), HELLO_FOR_MS);
    ask();
  });
}

async function providerUrl(offer: LoginOffer): Promise<string> {
  const { provider, nonce, codeChallenge } = offer;
  if (!isLoginProvider(provider)) throw new Error("kit/vault: unknown sign-in provider");
  const query = new URLSearchParams({
    app_id: offer.appId,
    redirect_uri: location.origin + CALLBACK_PATH,
    nonce,
    code_challenge: codeChallenge,
  });
  const response = await fetch(`/api/oauth/v2/${provider}?${query}`);
  if (!response.ok) throw new Error(`kit/vault: ${provider} sign-in could not start (${response.status})`);
  const { url } = (await response.json()) as { url?: unknown };
  // The backend puts the app's UUID before our half. The app may be known here
  // by its other id (`cav_…`), so the app half is left to the enclave, which
  // checks it against the app the token is used for.
  const nonceMatches = (sent: string) => sent === `${offer.appId}.${nonce}` || (!UUID.test(offer.appId) && sent.endsWith(`.${nonce}`));
  const genuine =
    provider === "github"
      ? isGitHubAuthorizeUrl(url, codeChallenge)
      : provider === "telegram"
        ? isTelegramAuthorizeUrl(url, codeChallenge, nonceMatches)
        : isOidcAuthorizeUrl(url, provider, nonceMatches);
  if (!genuine) throw new Error(`kit/vault: the ${provider} sign-in page is not the one this login asked for`);
  return url as string;
}

/** Hand the provider's answer to the frame that asked for it, if this browser's vault started that login. */
async function finish(): Promise<LoginResult["kind"]> {
  const query = new URLSearchParams(location.search);
  // Out of the address bar and the history before anything else happens.
  history.replaceState(null, "", CALLBACK_PATH);

  const result: LoginResult = query.has("login_error") ? { kind: "refused" } : await exchange(query);
  const pending = takePending(result.kind === "token" ? nonceOf(result.token) : null);
  if (!pending) throw new Error("kit/vault: this sign-in did not start in the vault");

  const sealed = await sealLoginResult(base64UrlToBytes(pending.publicKey), pending.mailbox, result);
  await post("/api/vault/mailbox", { mailbox: pending.mailbox, sealed });
  return result.kind;
}

async function exchange(query: URLSearchParams): Promise<LoginResult> {
  const answer = await post("/api/oauth/callback/exchange", {
    code: query.get("cavos_auth_code") ?? "",
    app_id: query.get("app_id") ?? "",
    redirect_uri: location.origin + CALLBACK_PATH,
  });
  if (typeof answer.jwt === "string") return { kind: "token", token: answer.jwt };
  for (const provider of ["github", "telegram"] as const) {
    const grant = answer[`${provider}_grant`];
    if (typeof grant === "string") return { kind: "grant", provider, grant };
  }
  throw new Error("kit/vault: the sign-in answer is empty");
}

async function post(path: string, body: unknown): Promise<Record<string, unknown>> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`kit/vault: ${path} -> ${response.status}`);
  return (await response.json()) as Record<string, unknown>;
}

/** The client's half of a token's nonce. Unverified: it only finds the login, and the frame verifies the token. */
function nonceOf(token: string): string {
  const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(token.split(".")[1] ?? ""))) as { nonce?: unknown };
  return typeof claims.nonce === "string" ? claims.nonce.slice(claims.nonce.lastIndexOf(".") + 1) : "";
}

/** Plain text on an empty page, for a window the user has to close. */
function say(title: string, body: string): void {
  const heading = document.createElement("h1");
  heading.textContent = title;
  heading.style.cssText = "margin:0 0 8px;font-size:18px;font-weight:600";
  const text = document.createElement("p");
  text.textContent = body;
  text.style.cssText = "margin:0;font-size:15px;line-height:1.5";
  const message = document.createElement("main");
  message.setAttribute("role", "status");
  message.style.cssText = "max-width:320px;margin:30vh auto 0;padding:0 24px;text-align:center";
  message.style.fontFamily = FONT;
  message.append(heading, text);
  document.body.replaceChildren(message);
}
