import type { Identity } from "../auth/AuthProvider";
import type { CavosWallet, Chain, NetworkEnv } from "../Cavos";
import { AccountClient } from "../account/AccountClient";
import { signConsent, type ConsentProof } from "../account/consent";
import { DEFAULT_SOCIAL_RECOVERY_ATTESTATION } from "../recovery/attestationDefaults";
import { SocialRecoveryClient, type AttestationPolicy } from "../recovery/SocialRecoveryClient";
import { zeroize, type MasterDEK } from "../secret/dek";
import { exportChainKey, type ExportedKey } from "../secret/exportKey";
import { readLocalDek } from "../secret/localDek";
import { Cavos, deleteDeviceKeys, nativeDeviceUnwrapKey } from "./CavosNative";
import { NativeCavosAuth, NativeCavosAuthError } from "./NativeCavosAuth";
import type { MinimumKeySecurity } from "./NativeDeviceUnwrapKey";
import { nativeModule } from "./NativeModule";
import { nativeWrapStore } from "./NativeWrapStore";

export interface CavosClientConfig {
  appId: string;
  environment?: "development" | "production";
  /** Defaults to Starknet. */
  chain?: Chain;
  network: NetworkEnv;
  /** Names the account: the same user and salt open the same account on the web and here. */
  appSalt: string;
  /** Required for Starknet. */
  paymasterApiKey?: string;
  /** Where the sign-in page sends the user back, registered for the app in the Cavos dashboard. */
  redirectUri: string;
  backendUrl?: string;
  rpcUrl?: string;
  /**
   * Restore the account on a new device by signing in, through the attested
   * Cavos enclave. `true` pins the enclave this package ships with.
   */
  socialRecovery?: boolean | AttestationPolicy;
  minimumKeySecurity?: MinimumKeySecurity;
}

/**
 * Cavos on React Native without UI: sign in, restore on launch, sign out,
 * export the key and delete the account. The wallet it returns signs and sends.
 *
 * Google and Apple sign in through the system browser on the Cavos sign-in
 * page, so a user has the same account on the web and in the app.
 */
export class CavosClient {
  private readonly auth: NativeCavosAuth;
  private readonly backendUrl: string;
  private session: { identity: Identity; wallet: CavosWallet } | null = null;

  constructor(private readonly config: CavosClientConfig) {
    this.backendUrl = config.backendUrl ?? "https://cavos.xyz";
    this.auth = new NativeCavosAuth({
      appId: config.appId,
      redirectUri: config.redirectUri,
      backendUrl: this.backendUrl,
      ...(this.recoveryPolicy() ? { attestation: this.recoveryPolicy() } : {}),
    });
  }

  /** The signed-in wallet, or null. */
  wallet(): CavosWallet | null {
    return this.session?.wallet ?? null;
  }

  /**
   * The account signed in on this device before, when this device still holds
   * its key. Null otherwise: the user signs in, and recovery restores the key.
   */
  async restore(): Promise<CavosWallet | null> {
    const identity = await this.auth.restoreIdentity();
    if (!identity) return null;
    if (!(await nativeWrapStore().get(identity.userId))) return null;
    return this.connect(identity, false);
  }

  async signIn(provider: "google" | "apple"): Promise<CavosWallet> {
    return this.connect(await this.auth.login(provider), true);
  }

  /** Email a 9-character sign-in code. */
  async sendEmailCode(email: string): Promise<void> {
    await this.auth.sendOtp(email);
  }

  async verifyEmailCode(email: string, code: string): Promise<CavosWallet> {
    return this.connect(await this.auth.verifyOtp(email, code), true);
  }

  /** Sign out on this device. Its key stays, so signing in again here needs no recovery. */
  async signOut(): Promise<void> {
    this.session = null;
    await this.auth.clearStoredIdentity();
  }

  /**
   * Delete the account with Cavos, then everything this device holds for it.
   * Needs a sign-in in this launch, because Cavos authenticates the request
   * with it; this device's key confirms it.
   */
  async deleteAccount(): Promise<void> {
    const session = this.session;
    if (!session) throw new NativeCavosAuthError("not-authenticated", "kit/native: sign in first");
    if (!this.auth.getAuthToken()) {
      throw new NativeCavosAuthError("not-authenticated", "kit/native: sign in again to delete the account");
    }
    const account = this.accountClient();
    const challenge = await account.challenge("delete_account");
    await account.deleteAccount(challenge, await this.consent(session, challenge));
    const { userId } = session.identity;
    this.session = null;
    await nativeWrapStore().clear(userId);
    await deleteDeviceKeys(this.keyId(userId));
    await this.auth.clearStoredIdentity();
  }

  /**
   * The wallet's private key, for the user to take the account to another
   * wallet. Call it only when the user asks, show it only to them, and never
   * send or store it.
   *
   * The device owner authenticates first, with a biometric or the screen lock,
   * and Cavos records the export, which it allows only within 10 minutes of a
   * sign-in. Throws `not-authenticated` when the sign-in is older: sign in again.
   */
  async exportPrivateKey(reason = "Show your wallet's private key"): Promise<ExportedKey> {
    const session = this.session;
    if (!session || !this.auth.getAuthToken()) {
      throw new NativeCavosAuthError("not-authenticated", "kit/native: sign in again to export the key");
    }
    const presence = await nativeModule().authenticateUser(reason);
    if (presence === "unavailable") {
      throw new NativeCavosAuthError("unavailable", "kit/native: set a screen lock on this device to export the key");
    }
    if (presence !== "authenticated") {
      throw new NativeCavosAuthError("cancelled", "kit/native: the device owner did not confirm");
    }
    const account = this.accountClient();
    const challenge = await account.challenge("export_key");
    const dek = await this.localDek(session);
    if (!dek) throw new Error("kit/native: this device does not hold the wallet key");
    const kept = dek.slice() as MasterDEK;
    try {
      await account.recordKeyExport(challenge, signConsent(dek, session.wallet.chain, this.config.appSalt, challenge));
    } catch (error) {
      zeroize(kept);
      if (error instanceof Error && error.message.includes("fresh_sign_in_required")) {
        throw new NativeCavosAuthError("not-authenticated", "kit/native: sign in again to export the key");
      }
      throw error;
    }
    return exportChainKey(kept, session.wallet.chain, this.config.appSalt);
  }

  private async connect(identity: Identity, freshSignIn: boolean): Promise<CavosWallet> {
    const policy = this.recoveryPolicy();
    const wallet = await Cavos.connect({
      chain: this.config.chain ?? "starknet",
      network: this.config.network,
      identity,
      auth: this.auth,
      appSalt: this.config.appSalt,
      appId: this.config.appId,
      backendUrl: this.backendUrl,
      ...(this.config.environment ? { environment: this.config.environment } : {}),
      ...(this.config.paymasterApiKey ? { paymasterApiKey: this.config.paymasterApiKey } : {}),
      ...(this.config.rpcUrl ? { rpcUrl: this.config.rpcUrl } : {}),
      ...(this.config.minimumKeySecurity ? { minimumKeySecurity: this.config.minimumKeySecurity } : {}),
      ...(policy
        ? {
            socialRecovery: new SocialRecoveryClient({
              baseUrl: this.backendUrl,
              appId: this.config.appId,
              ...(this.config.environment ? { environment: this.config.environment } : {}),
              attestation: policy,
              loginKey: async () => this.auth.getLoginKey(),
            }),
            ...(freshSignIn ? { socialRecoveryCredential: this.auth.getSocialRecoveryCredential() } : {}),
          }
        : {}),
    });
    this.session = { identity, wallet };
    return wallet;
  }

  /** This device's signature over the challenge, or null when it does not hold the account key. */
  private async consent(
    session: { identity: Identity; wallet: CavosWallet },
    challenge: string,
  ): Promise<ConsentProof | null> {
    const dek = await this.localDek(session);
    return dek ? signConsent(dek, session.wallet.chain, this.config.appSalt, challenge) : null;
  }

  /** This device's DEK of the account, or null when it holds none. */
  private async localDek(session: { identity: Identity; wallet: CavosWallet }): Promise<MasterDEK | null> {
    const { userId } = session.identity;
    try {
      return await readLocalDek({
        chain: session.wallet.chain,
        userId,
        appSalt: this.config.appSalt,
        address: session.wallet.address,
        store: nativeWrapStore(),
        unwrapKey: await nativeDeviceUnwrapKey(this.keyId(userId), this.config.minimumKeySecurity),
      });
    } catch {
      return null;
    }
  }

  private accountClient(): AccountClient {
    return new AccountClient({
      baseUrl: this.backendUrl,
      appId: this.config.appId,
      ...(this.config.environment ? { environment: this.config.environment } : {}),
      authToken: () => this.auth.getAuthToken(),
    });
  }

  private keyId(userId: string): string {
    return `${userId}:${this.config.appSalt}`;
  }

  private recoveryPolicy(): AttestationPolicy | undefined {
    const { socialRecovery } = this.config;
    if (socialRecovery === true) return DEFAULT_SOCIAL_RECOVERY_ATTESTATION;
    return socialRecovery || undefined;
  }
}
