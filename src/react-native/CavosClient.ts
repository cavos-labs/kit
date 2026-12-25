import type { Identity } from "../auth/AuthProvider";
import type { CavosWallet, Chain, NetworkEnv } from "../Cavos";
import { AccountClient } from "../account/AccountClient";
import { signConsent, type ConsentProof } from "../account/consent";
import { DEFAULT_SOCIAL_RECOVERY_ATTESTATION } from "../recovery/attestationDefaults";
import { SocialRecoveryClient, type AttestationPolicy } from "../recovery/SocialRecoveryClient";
import { readLocalDek } from "../secret/localDek";
import { withAccountLock } from "../secret/accountLock";
import { parseAppSalt } from "../secret/derive";
import { clearAllWraps, holdsAnyWrap, type LocalWraps } from "../secret/localWraps";
import { Cavos, deleteDeviceKeys, nativeDeviceUnwrapKey } from "./CavosNative";
import { NativeCavosAuth, NativeCavosAuthError } from "./NativeCavosAuth";
import type { MinimumKeySecurity } from "./NativeDeviceUnwrapKey";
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
  /** EVM RPC endpoints by chain id. A network without one uses a public endpoint. */
  evmRpcUrls?: Readonly<Record<number, string>>;
  /**
   * Restore the account on a new device by signing in, through the attested
   * Cavos enclave. `true` pins the enclave this package ships with.
   */
  socialRecovery?: boolean | AttestationPolicy;
  minimumKeySecurity?: MinimumKeySecurity;
}

/**
 * Cavos on React Native without UI: sign in, restore on launch, sign out and
 * delete the account. The wallet it returns signs and sends.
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
    if (!(await holdsAnyWrap(this.wraps(identity.userId)))) return null;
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
    const account = new AccountClient({
      baseUrl: this.backendUrl,
      appId: this.config.appId,
      ...(this.config.environment ? { environment: this.config.environment } : {}),
      authToken: () => this.auth.getAuthToken(),
    });
    const challenge = await account.challenge("delete_account");
    await account.deleteAccount(challenge, await this.consent(session, challenge));
    const { userId } = session.identity;
    this.session = null;
    await withAccountLock(userId, async () => {
      await clearAllWraps(this.wraps(userId));
      await deleteDeviceKeys(this.keyId(userId));
    });
    await this.auth.clearStoredIdentity();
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
      ...(this.config.evmRpcUrls ? { evmRpcUrls: this.config.evmRpcUrls } : {}),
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
    const { userId } = session.identity;
    let dek;
    try {
      dek = await readLocalDek({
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
    return signConsent(dek, session.wallet.chain, this.config.appSalt, challenge);
  }

  private wraps(userId: string): LocalWraps {
    return { store: nativeWrapStore(), userId, appSalt: parseAppSalt(this.config.appSalt) };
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
