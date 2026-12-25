import { SignInWindowBlockedError } from "../vault/VaultClient";
import { SIGN_IN_REPLACED } from "../vault/protocol";

/**
 * Where the auth modal goes when the provider reports a connect error, or
 * `null` to stay. The error has to land on a screen that shows it.
 */
export function screenForAuthError(input: {
  screen: string;
  needsDeviceApproval: boolean;
}): "select" | null {
  if (input.needsDeviceApproval && input.screen !== "device-approval") return "select";
  // The connecting spinner has no room for an error: left up, a failed
  // connect read as "taking longer than usual" forever.
  if (input.screen === "deploying") return "select";
  return null;
}

/** What to tell a user whose sign-in failed, or `null` when they simply started another one. */
export function signInErrorMessage(error: unknown): string | null {
  if (!(error instanceof Error)) return "Authentication failed.";
  if (error.message === SIGN_IN_REPLACED) return null;
  if (error instanceof SignInWindowBlockedError) {
    return "Your browser blocked the sign-in window. Allow pop-ups for this site, or open it in your browser, then try again.";
  }
  const text = error.message.replace(/^kit\/[\w-]+: /, "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
