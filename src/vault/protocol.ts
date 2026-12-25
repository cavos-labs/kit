import type { Call, InvocationsSignerDetails, TypedData } from "starknet";
import type { PrivacyStatus, PrivacySubmission } from "../chains/starknet/privacy/session";
import type { ConsentProof } from "../account/consent";
import type { SocialRecoveryCredential } from "../recovery/SocialRecoveryCredential";
import type { LoginVerifyRequest } from "../auth/enclaveLogin";
import type { LoginStart } from "../auth/LoginHost";
import type { EvmTransactionRequest } from "./parseEvm";
import type { EvmTypedData } from "./parseEvmTypedData";
import type { NativeChain } from "../secret/derive";

export const VAULT_READY = "cavos-vault:ready";
export const VAULT_HELLO = "cavos-vault:hello";
export const POPUP_READY = "cavos-vault:popup-ready";
export const POPUP_RESULT = "cavos-vault:popup-result";

/** The vault's refusal to open a wallet whose user has no live session. The app should ask them to sign in. */
export const SIGN_IN_REQUIRED = "kit/vault: sign in to open this wallet";

/** The error of a sign-in that ended because the user started another. */
export const SIGN_IN_REPLACED = "kit/vault: another sign-in replaced this one";

/** Whether a vault call failed because the user has to sign in (again). */
export function isSignInRequired(error: unknown): boolean {
  return error instanceof Error && error.message.startsWith(SIGN_IN_REQUIRED);
}

export type VaultChain = NativeChain;
/** The providers a sign-in window can take a user to. */
export type VaultLoginProvider = "google" | "apple" | "github" | "telegram";

/** Who signed in. All the page learns: the provider's token stays in the vault. */
export interface VaultProfile {
  userId: string;
  email?: string;
  name?: string;
  provider: string;
}

export type RecoveryMode = "enclave" | "passkey" | "none";

export interface ConnectParams {
  chain: VaultChain;
  network: string;
  environment?: "development" | "production";
  appSalt: string;
  userId: string;
  userName?: string;
  recovery: RecoveryMode;
  credential?: SocialRecoveryCredential;
  authToken?: string | null;
}

export interface ConnectResult {
  handle: string;
  address: string;
  /**
   * Null when this browser holds no key for the account yet. Ed25519 raw bytes
   * on Solana and Stellar; the 32-byte stark public key on Starknet; the
   * uncompressed secp256k1 key on EVM.
   */
  publicKey: Uint8Array | null;
  isNewAccount: boolean;
  /** A passkey the user added can restore this account on a new device. */
  passkey: boolean;
}

/** An account operation the vault runs for the signed-in user. */
export interface AccountParams {
  userId: string;
  appSalt: string;
  environment?: "development" | "production";
  /** For a user the page signed in itself. The vault uses its own sign-in otherwise. */
  authToken?: string | null;
}

export interface VaultMethods {
  connect(params: ConnectParams): ConnectResult;
  signSolanaTransaction(params: { handle: string; message: Uint8Array }): Uint8Array;
  signStellarTransaction(params: { handle: string; xdr: string; networkPassphrase: string }): Uint8Array;
  signStellarAuthEntry(params: { handle: string; preimage: Uint8Array }): Uint8Array;
  signMessage(params: { handle: string; message: Uint8Array }): Uint8Array;
  signStarknetTypedData(params: { handle: string; typedData: TypedData; accountAddress: string }): string[];
  signStarknetInvoke(params: { handle: string; calls: Call[]; details: InvocationsSignerDetails }): string[];
  /** The pool, prover, discovery and relay come from the app's Cavos settings. The page names none of them. */
  privacyStatus(params: { handle: string; token?: string }): PrivacyStatus;
  /** Decimal string of base units. Only the sum leaves the vault, never a note. */
  privacyBalance(params: { handle: string; token: string }): string;
  privacyRegister(params: { handle: string; paymasterApiKey: string }): PrivacySubmission;
  privacyDeposit(params: { handle: string; token: string; amount: string; paymasterApiKey: string }): PrivacySubmission;
  privacyTransfer(params: {
    handle: string;
    token: string;
    recipient: string;
    amount: string;
    paymasterApiKey: string;
  }): PrivacySubmission;
  privacyWithdraw(params: {
    handle: string;
    token: string;
    recipient: string;
    amount: string;
    paymasterApiKey: string;
  }): PrivacySubmission;
  /** Returns the signed transaction, ready to broadcast. */
  signEvmTransaction(params: { handle: string; transaction: EvmTransactionRequest }): string;
  /** `chainId` is the network the page is on; the data must name the same one. */
  signEvmTypedData(params: { handle: string; typedData: EvmTypedData; chainId: number }): string;
  /** EIP-191 `personal_sign`. */
  signEvmMessage(params: { handle: string; message: Uint8Array }): string;
  forget(params: { userId: string; appSalt: string }): void;
  /**
   * Sign a user in through the Cavos window the page opened for `request`.
   * Resolves once they finish at the provider.
   */
  signIn(params: { provider: VaultLoginProvider; request: string }): VaultProfile;
  /** Make this login's key and PKCE verifier in the vault; only the nonce and the challenge come back. */
  loginStart(params: null): LoginStart;
  /** Run the enclave login for the started login inside the vault; returns the enclave's id_token. */
  loginVerify(params: LoginVerifyRequest): string;
  /** Delete the login key. */
  loginEnd(params: null): void;
  /**
   * Ask the user to confirm the action a server challenge names, then sign it
   * with the wallet's spend key. Null when this browser holds no key.
   */
  consent(params: { userId: string; appSalt: string; challenge: string }): ConsentProof | null;
  /** Once the user confirms in the vault, delete the account at Cavos and this browser's copy of it. */
  deleteAccount(params: AccountParams): void;
  /** Once the user confirms in the vault, turn enclave recovery on or off. */
  setRecovery(params: AccountParams & { enabled: boolean }): void;
  /** Remove this browser's copy of the account: its keys and wraps. */
  erase(params: { userId: string; appSalt: string }): void;
  /** Create a passkey that can restore the connected account on another device. */
  enrollPasskey(params: {
    userId: string;
    appSalt: string;
    userName?: string;
    environment?: "development" | "production";
    authToken?: string | null;
  }): void;
}

export type VaultMethod = keyof VaultMethods;
export type VaultParams<M extends VaultMethod> = Parameters<VaultMethods[M]>[0];
export type VaultResult<M extends VaultMethod> = ReturnType<VaultMethods[M]>;

export type VaultRequest = { [M in VaultMethod]: { id: number; method: M; params: VaultParams<M> } }[VaultMethod];

export type VaultReply =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: string };

export interface VaultEvent {
  event: "show" | "hide";
}

/** The Cavos window is the fallback for passkeys some browsers refuse inside a cross-site frame. */
export type PopupIntent = { kind: "passkey"; userId: string; userName: string; create: boolean; credentialId?: Uint8Array };

export type PopupResult = { secret: Uint8Array; credentialId?: Uint8Array } | { error: string };
