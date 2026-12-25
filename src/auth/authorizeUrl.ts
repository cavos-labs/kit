/**
 * The backend builds the provider's sign-in URL. These check that it is the
 * provider's own page, asked for with the values this login chose: a code or
 * token issued for any others could be redeemed by someone else.
 */

export function isOidcAuthorizeUrl(
  url: unknown,
  provider: "google" | "apple",
  nonceMatches: (nonce: string) => boolean,
): url is string {
  if (typeof url !== "string") return false;
  const page = provider === "google" ? "https://accounts.google.com/o/oauth2/v2/auth" : "https://appleid.apple.com/auth/authorize";
  try {
    const parsed = new URL(url);
    return parsed.origin + parsed.pathname === page && nonceMatches(parsed.searchParams.get("nonce") ?? "");
  } catch {
    return false;
  }
}

export function isGitHubAuthorizeUrl(url: unknown, challenge: string): url is string {
  if (typeof url !== "string") return false;
  try {
    const parsed = new URL(url);
    return (
      parsed.protocol === "https:" &&
      parsed.host === "github.com" &&
      parsed.pathname === "/login/oauth/authorize" &&
      parsed.searchParams.get("code_challenge") === challenge &&
      parsed.searchParams.get("code_challenge_method") === "S256"
    );
  } catch {
    return false;
  }
}

export function isTelegramAuthorizeUrl(url: unknown, challenge: string, nonceMatches: (nonce: string) => boolean): url is string {
  if (typeof url !== "string") return false;
  try {
    const parsed = new URL(url);
    return (
      parsed.protocol === "https:" &&
      parsed.host === "oauth.telegram.org" &&
      parsed.pathname === "/auth" &&
      parsed.searchParams.get("response_type") === "code" &&
      parsed.searchParams.get("code_challenge") === challenge &&
      parsed.searchParams.get("code_challenge_method") === "S256" &&
      nonceMatches(parsed.searchParams.get("nonce") ?? "") &&
      parsed.searchParams.get("scope") === "openid profile"
    );
  } catch {
    return false;
  }
}
