import { describe, expect, it } from "@jest/globals";
import { SignInWindowBlockedError } from "../vault/VaultClient";
import { SIGN_IN_REPLACED } from "../vault/protocol";
import { screenForAuthError, signInErrorMessage } from "./authErrorScreen";

describe("a connect error lands where it can be read", () => {
  it("leaves the connecting spinner, which cannot show it", () => {
    expect(screenForAuthError({ screen: "deploying", needsDeviceApproval: false })).toBe("select");
  });

  it("returns to sign-in for a device that still needs approval", () => {
    expect(screenForAuthError({ screen: "deploying", needsDeviceApproval: true })).toBe("select");
  });

  it("keeps the approval screen, which owns its own errors", () => {
    expect(screenForAuthError({ screen: "device-approval", needsDeviceApproval: true })).toBeNull();
  });

  it("stays on a screen that already shows errors", () => {
    expect(screenForAuthError({ screen: "email", needsDeviceApproval: false })).toBeNull();
  });
});

describe("a failed sign-in is explained to the user", () => {
  it("says nothing when they started another one", () => {
    expect(signInErrorMessage(new Error(SIGN_IN_REPLACED))).toBeNull();
  });

  it("says how to unblock the window", () => {
    expect(signInErrorMessage(new SignInWindowBlockedError())).toContain("Allow pop-ups");
  });

  it("drops the prefix meant for developers", () => {
    expect(signInErrorMessage(new Error("kit/vault: the sign-in was cancelled"))).toBe("The sign-in was cancelled");
  });
});
