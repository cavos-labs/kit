import { runEnclaveLogin } from "../auth/enclaveLogin";
import { loginNonceOf } from "../auth/loginBinding";
import { createLoginHost } from "../auth/LoginHost";
import { AccountClient } from "../account/AccountClient";
import { consentAction, CONSENT_PREFIX, signConsent, type ConsentAction, type ConsentProof } from "../account/consent";
import type { ControlKey } from "../chains/stellar/WebCryptoControlKey";
import { STARKNET_NETWORKS, type StarknetNetwork } from "../chains/starknet/constants";
import { resolveNativeStarknet, type StarknetSpend } from "../chains/starknet/nativeConnect";
import { parseStarknetPrivacyConfig, type StarknetPrivacyConfig } from "../chains/starknet/privacy/config";
import type { PrivacySdk } from "../chains/starknet/privacy/sdk";
import { PrivacySession, type PrivacySessionDeps } from "../chains/starknet/privacy/session";
import { resolveNativeEvm, type EvmSpend } from "../chains/evm/nativeConnect";
import { evmNetwork } from "../chains/evm/networks";
import { resolveNativeSolana } from "../chains/solana/nativeConnect";
import { resolveNativeStellar } from "../chains/stellar/nativeConnect";
import { DEFAULT_SOCIAL_RECOVERY_ATTESTATION } from "../recovery/attestationDefaults";
import { SocialRecoveryClient, type AttestationPolicy } from "../recovery/SocialRecoveryClient";
import { HttpWalletRegistry } from "../registry/HttpWalletRegistry";
import type { ResolveNativeInput } from "../secret/nativeAccount";
import { zeroize, type MasterDEK } from "../secret/dek";
import { NATIVE_CHAINS, unknownChain } from "../secret/derive";
import { withAccountLock } from "../secret/accountLock";
import { eraseLocalAccount } from "../secret/erase";
import { readLocalDek, type LocalDekInput } from "../secret/localDek";
import { addPasskey } from "../secret/PasskeyDekPort";
import { HttpPasskeyWrapStore, type PasskeyWrapStore } from "../registry/PasskeyWrapStore";
import type { Ed25519SpendSigner } from "../signer/Ed25519SpendSigner";
import type { PasskeyPrfProvider } from "../signer/PasskeyProvider";
import { bigIntTo32Bytes, utf8ToBytes } from "../crypto/encoding";
import { solanaNetworkName, starknetNetworkName, stellarNetworkName, stellarNetworkNameFromId } from "./network";
import { VersionedMessage } from "@solana/web3.js";
import { Signer, stark, type Signature, type V3InvocationsSignerDetails } from "starknet";
import { xdr } from "@stellar/stellar-sdk";
import {
  addStarknetFee,
  isQueryVersion,
  maxStarknetFee,
  parseStarknetCalls,
  parseStarknetPrivacy,
  parseStarknetTypedData,
  readStarknetCalls,
  readStarknetTypedData,
  type StarknetPrivacyOperation,
} from "./parseStarknet";
import { createGatekeeper, parseIdentitySettings, NO_IDENTITY, type IdentitySettings } from "./identity";
import type { JwksLoader } from "./idToken";
import { createFrameLogin, type FrameLogin } from "./login/frame";
import { isLoginProvider } from "./login/offer";
import { idbLedger, type SpendLedger } from "./ledger";
import { VaultModal } from "./modal";
import { parseEvmTransaction, readEvmTransaction } from "./parseEvm";
import { parseEvmMessage } from "./parseEvmMessage";
import { parseEvmTypedData, readEvmTypedData } from "./parseEvmTypedData";
import { parseSolanaMessage } from "./parseSolana";
import { parseStellarAuthEntry, parseStellarTransaction } from "./parseStellar";
import { STRICT_POLICY, type VaultPolicy } from "./limits";
import { evaluate, totals, type Line, type ParsedTx } from "./policy";
import { idbSessions, type SessionStore } from "./session";
import type { ReviewContext } from "./review";
import { createSignIns, type SignIns } from "./signIns";
import {
  SIGN_IN_REQUIRED,
  VAULT_HELLO,
  VAULT_READY,
  type AccountParams,
  type ConnectParams,
  type ConnectResult,
  type VaultMethod,
  type VaultParams,
  type VaultRequest,
} from "./protocol";

type NativeBase = Omit<ResolveNativeInput, "chain" | "importSpend" | "loadPersisted" | "loadUnregistered">;

export interface VaultHandlerDeps {
  /** As the page names it: the app's UUID or its `cav_…` id. */
  appId: string;
  /** The app's UUID, which the backend writes into every sign-in it starts. */
  appUuid?: string;
  /** Only sign-ins the vault itself completed open a wallet, never one the page hands over. */
  vaultLogin?: boolean;
  /** The embedding page, as the browser reports it. */
  origin: string;
  backendUrl: string;
  attestation?: AttestationPolicy;
  policy: VaultPolicy;
  /** How this app's users prove who they are. A wallet only opens for a user who did. */
  identity: IdentitySettings;
  sessions: SessionStore;
  /** Reads an issuer's signing keys. Defaults to fetching its JWKS. */
  loadKeys?: JwksLoader;
  ledger: SpendLedger;
  confirm(lines: Line[], context: ReviewContext): Promise<boolean>;
  consent(action: ConsentAction): Promise<boolean>;
  /** The frame's half of a sign-in in a Cavos window. */
  windowLogin?: FrameLogin;
  /** The sign-ins that window completed. In memory by default. */
  signIns?: SignIns;
  passkey(user: { userId: string; userName: string }): PasskeyPrfProvider;
  passkeyWraps?: (auth: { environment?: "development" | "production"; authToken?: string | null }) => PasskeyWrapStore;
  readDek?: (input: LocalDekInput) => Promise<MasterDEK>;
  resolveSolana?: (input: NativeBase) => Promise<{ address: string; spend: Ed25519SpendSigner | null; isNewAccount: boolean }>;
  resolveStellar?: (input: NativeBase) => Promise<{ address: string; control?: ControlKey; isNewAccount: boolean }>;
  resolveStarknet?: (input: NativeBase) => Promise<{ address: string; spend: StarknetSpend | null; isNewAccount: boolean }>;
  resolveEvm?: (input: NativeBase) => Promise<{ address: string; spend: EvmSpend | null; isNewAccount: boolean }>;
  solanaNetwork?: (recentBlockhash: string) => Promise<string>;
  /** Private transfer settings of the app for a network ("sepolia", "mainnet"), from the Cavos dashboard. Throws on an invalid one. */
  privacy?: (network: string) => StarknetPrivacyConfig | undefined;
  /** Loads the privacy SDK. Only a vault build that bundles it passes one. */
  privacySdk?: () => Promise<PrivacySdk>;
  privacyDeps?: PrivacySessionDeps;
}

interface Account {
  userId: string;
  address: string;
  network: string;
  solana?: Ed25519SpendSigner;
  stellar?: ControlKey;
  starknet?: StarknetSpend;
  evm?: EvmSpend;
  privacy?: PrivacySession;
  paymasterApiKey?: string;
}

export function createVaultHandler(deps: VaultHandlerDeps): (request: VaultRequest) => Promise<unknown> {
  const accounts = new Map<string, Account>();
  const consentPrefix = utf8ToBytes(CONSENT_PREFIX);
  const resolveSolana = deps.resolveSolana ?? resolveNativeSolana;
  const resolveStellar = deps.resolveStellar ?? resolveNativeStellar;
  const resolveStarknet = deps.resolveStarknet ?? resolveNativeStarknet;
  const resolveEvm = deps.resolveEvm ?? resolveNativeEvm;
  const readDek = deps.readDek ?? readLocalDek;
  const passkeyWraps =
    deps.passkeyWraps ??
    ((auth) =>
      new HttpPasskeyWrapStore({
        baseUrl: deps.backendUrl,
        appId: deps.appId,
        ...(auth.environment ? { environment: auth.environment } : {}),
        authToken: () => auth.authToken ?? null,
      }));
  const solanaNetwork = deps.solanaNetwork ?? ((blockhash: string) => solanaNetworkName(blockhash));
  // Every key, wrap and counter is filed under the app that embedded the vault,
  // so a second app on the same site cannot reach them with its own policy.
  const scope = deps.appId;
  const enclaveLogin = { appId: deps.appId, backendUrl: deps.backendUrl, attestation: deps.attestation };
  const login = createLoginHost(enclaveLogin);
  const gate = createGatekeeper({
    appId: deps.appId,
    ...(deps.appUuid ? { appUuid: deps.appUuid } : {}),
    ...(deps.vaultLogin ? { vaultLogin: true } : {}),
    backendUrl: deps.backendUrl,
    settings: deps.identity,
    sessions: deps.sessions,
    ...(deps.loadKeys ? { loadKeys: deps.loadKeys } : {}),
  });
  const queues = new Map<string, Promise<unknown>>();
  /** The accounts whose deletion the user confirmed in this vault. */
  const deletable = new Set<string>();
  const locked = <T>(userId: string, run: () => Promise<T>) => withAccountLock(`${scope}|${userId}`, run);
  const signIns = deps.signIns ?? createSignIns(deps.appId);

  function connectedChain(userId: string, appSalt: string) {
    const open = NATIVE_CHAINS.filter((chain) => accounts.has(`${chain}:${userId}:${appSalt}`));
    return open.find((chain) => accounts.get(`${chain}:${userId}:${appSalt}`)![chain]) ?? open[0];
  }

  async function connect(params: ConnectParams): Promise<ConnectResult> {
    await gate.admit(params.userId, params.authToken ?? null);
    const handle = `${params.chain}:${params.userId}:${params.appSalt}`;
    const signIn = signIns.get(params.userId);
    const credential = params.credential ?? signIn?.proof?.credential;
    const authToken = params.authToken ?? signIn?.token ?? null;
    const wraps = params.recovery === "passkey" ? passkeyWraps({ ...params, authToken }) : undefined;
    const input: NativeBase = {
      identity: { userId: params.userId, ...(params.userName ? { email: params.userName } : {}) },
      appSalt: params.appSalt,
      keyScope: scope,
      network: params.network,
      registry: new HttpWalletRegistry({
        baseUrl: deps.backendUrl,
        appId: deps.appId,
        network: params.network,
        ...(params.environment ? { environment: params.environment } : {}),
        authToken: () => authToken,
      }),
      ...(credential ? { credential } : {}),
      ...(params.recovery === "enclave"
        ? {
            socialRecovery: new SocialRecoveryClient({
              baseUrl: deps.backendUrl,
              appId: deps.appId,
              environment: params.environment,
              attestation: deps.attestation ?? DEFAULT_SOCIAL_RECOVERY_ATTESTATION,
              // The credential only works with the key its own login used.
              ...(signIn?.proof && !params.credential ? { loginKey: async () => signIn.proof!.key } : {}),
            }),
          }
        : {}),
      ...(wraps
        ? {
            passkey: deps.passkey({ userId: params.userId, userName: params.userName ?? params.userId }),
            passkeyWraps: wraps,
            appId: scope,
          }
        : {}),
    };
    // Read after connect, so a device that just restored from a passkey says so.
    const hasPasskey = async () => {
      if (!wraps) return false;
      try {
        return (await wraps.list(params.userId)).length > 0;
      } catch {
        return false;
      }
    };
    const { userId, network } = params;
    const opened = async (account: Account, publicKey: Uint8Array | null, isNewAccount: boolean): Promise<ConnectResult> => {
      accounts.set(handle, account);
      return { handle, address: account.address, publicKey, isNewAccount, passkey: await hasPasskey() };
    };
    switch (params.chain) {
      case "solana": {
        const { address, spend, isNewAccount } = await resolveSolana(input);
        return opened({ userId, address, network, solana: spend ?? undefined }, spend?.publicKeyRaw() ?? null, isNewAccount);
      }
      case "starknet": {
        const { address, spend, isNewAccount } = await resolveStarknet(input);
        const publicKey = spend ? bigIntTo32Bytes(BigInt(spend.publicKey())) : null;
        return opened({ userId, address, network, starknet: spend ?? undefined }, publicKey, isNewAccount);
      }
      case "stellar": {
        const { address, control, isNewAccount } = await resolveStellar(input);
        return opened({ userId, address, network, stellar: control }, control?.publicKeyRaw() ?? null, isNewAccount);
      }
      case "evm": {
        const { address, spend, isNewAccount } = await resolveEvm(input);
        return opened({ userId, address, network, evm: spend ?? undefined }, spend?.publicKeyRaw() ?? null, isNewAccount);
      }
      default:
        return unknownChain(params.chain);
    }
  }

  function account(handle: string): Account {
    const found = accounts.get(handle);
    if (!found) throw new Error("kit/vault: unknown account, connect first");
    return found;
  }

  /** One request per user at a time in this frame. */
  function exclusive<T>(key: string, run: () => Promise<T>): Promise<T> {
    const next = (queues.get(key) ?? Promise.resolve()).then(run, run);
    queues.set(key, next.catch(() => undefined));
    return next;
  }

  function authorizeAndSign<T>(
    acct: Account,
    parsed: ParsedTx,
    network: () => Promise<string>,
    sign: () => Promise<T>,
  ): Promise<T> {
    // An app has two ids; one daily total covers both.
    const ledgerKey = `${deps.appUuid ?? scope}|${acct.userId}`;
    // The page can open this vault in several frames and tabs, so the total is
    // read, checked, signed for and recorded as one step across all of them.
    const withinLimits = () =>
      withAccountLock(`spent:${ledgerKey}`, async () => {
        const spent = new Map<string, bigint>();
        for (const asset of totals(parsed.spends).keys()) {
          spent.set(asset, await deps.ledger.spentToday(ledgerKey, ledgerAsset(parsed, asset)));
        }
        const decision = evaluate(parsed, spent, deps.policy);
        if (decision !== "sign") return { decision };
        const signature = await sign();
        // The daily limit caps what is signed without asking; what the user approves does not use it up.
        await deps.ledger.record(
          ledgerKey,
          parsed.spends.map((spend) => ({ ...spend, asset: ledgerAsset(parsed, spend.asset) })),
        );
        return { decision, signature };
      });
    return exclusive(ledgerKey, async () => {
      const result = await withinLimits();
      if (result.decision === "sign") return result.signature;
      if (result.decision === "block") throw new Error("kit/vault: this app's policy does not allow this transaction");
      if (!(await deps.confirm(parsed.lines, { network: await network(), ...(parsed.fee ? { fee: parsed.fee } : {}) }))) {
        throw new Error("kit/vault: the user rejected this transaction");
      }
      return sign();
    });
  }

  function privacySession(acct: Account, paymasterApiKey: string | undefined): { session: PrivacySession; config: StarknetPrivacyConfig; chainId: string } {
    const spend = requireKey(acct.starknet);
    const network = STARKNET_NETWORKS[acct.network as StarknetNetwork];
    if (!network) throw new Error("kit/vault: private transfers are only available on Starknet");
    const config = deps.privacy?.(acct.network);
    if (!config) {
      throw new Error(`kit/vault: add private transfer settings for ${acct.network} to this app in the Cavos dashboard`);
    }
    if (paymasterApiKey !== undefined) acct.paymasterApiKey = paymasterApiKey;
    acct.privacy ??= new PrivacySession({
      config,
      chainId: network.chainId,
      rpcUrl: network.rpcUrl,
      account: { address: acct.address, spend },
      paymasterApiKey: () => {
        if (!acct.paymasterApiKey) throw new Error("kit/vault: private transfers need the paymaster API key");
        return acct.paymasterApiKey;
      },
      loadSdk: deps.privacySdk ?? (() => Promise.reject(new Error("kit/vault: this vault build cannot run private transfers"))),
      ...(deps.privacyDeps ? { deps: deps.privacyDeps } : {}),
    });
    return { session: acct.privacy, config, chainId: network.chainId };
  }

  async function privacyOperation(
    params: { handle: string; token: string; amount: string; paymasterApiKey: string; recipient?: string },
    kind: StarknetPrivacyOperation["kind"],
    run: (session: PrivacySession, amount: bigint) => Promise<unknown>,
  ): Promise<unknown> {
    const acct = account(params.handle);
    const { session, config, chainId } = privacySession(acct, params.paymasterApiKey);
    const amount = baseUnits(params.amount);
    const to = kind === "deposit" ? config.pool : params.recipient;
    const parsed = parseStarknetPrivacy({ kind, token: address(params.token, "token"), amount, to: address(to, "recipient") });
    const start = await authorizeAndSign(acct, parsed, async () => starknetNetworkName(chainId), async () => () => run(session, amount));
    return start();
  }

  async function consent({ userId, appSalt, challenge }: VaultParams<"consent">): Promise<ConsentProof | null> {
    const action = consentAction(challenge);
    const chain = connectedChain(userId, appSalt);
    if (!chain) throw new Error("kit/vault: connect a wallet first");
    if (!(await deps.consent(action))) throw new Error("kit/vault: the user cancelled");
    if (action === "delete_account") deletable.add(`${userId}:${appSalt}`);
    const { address } = accounts.get(`${chain}:${userId}:${appSalt}`)!;
    let dek: MasterDEK;
    try {
      dek = await readDek({ chain, userId, appSalt, address, keyScope: scope });
    } catch {
      return null;
    }
    return signConsent(dek, chain, appSalt, challenge);
  }

  /** Ask Cavos for a challenge for `action` and the user for their consent to it. */
  async function consented({ userId, appSalt, environment, authToken }: AccountParams, action: ConsentAction) {
    const token = authToken ?? signIns.get(userId)?.token;
    if (!token) throw new Error(SIGN_IN_REQUIRED);
    const client = new AccountClient({
      baseUrl: deps.backendUrl,
      appId: deps.appId,
      ...(environment ? { environment } : {}),
      authToken: () => token,
    });
    const challenge = await client.challenge(action);
    if (consentAction(challenge) !== action) throw new Error("kit/vault: Cavos asked for consent to something else");
    return { client, challenge, proof: await consent({ userId, appSalt, challenge }) };
  }

  async function erase({ userId, appSalt }: VaultParams<"erase">): Promise<void> {
    if (!connectedChain(userId, appSalt)) throw new Error(SIGN_IN_REQUIRED);
    // Kits before 0.8 ask for this after the deletion the user confirmed here.
    // On its own it would let a page destroy a wallet.
    if (!deletable.delete(`${userId}:${appSalt}`)) throw new Error("kit/vault: the user has not confirmed deleting this account");
    for (const chain of NATIVE_CHAINS) accounts.delete(`${chain}:${userId}:${appSalt}`);
    await eraseLocalAccount({ userId, appSalt, keyScope: scope });
  }

  const methods: { [M in VaultMethod]: (params: VaultParams<M>) => Promise<unknown> } = {
    connect,
    async signSolanaTransaction({ handle, message }) {
      if (consentPrefix.every((byte, i) => message[i] === byte)) {
        throw new Error("kit/vault: refusing to sign a consent message as a transaction");
      }
      const acct = account(handle);
      const signer = requireKey(acct.solana);
      const parsed = parseSolanaMessage(message, acct.address);
      return authorizeAndSign(acct, parsed, () => solanaNetwork(recentBlockhash(message)), () =>
        signer.signTransaction(message),
      );
    },
    async signStellarTransaction({ handle, xdr, networkPassphrase }) {
      const acct = account(handle);
      const signer = requireKey(acct.stellar);
      const network = stellarNetworkName(networkPassphrase);
      const parsed = parseStellarTransaction(xdr, networkPassphrase, acct.address);
      return authorizeAndSign(acct, parsed, async () => network, () => signer.signTransaction(xdr, networkPassphrase));
    },
    async signStellarAuthEntry({ handle, preimage }) {
      const acct = account(handle);
      const signer = requireKey(acct.stellar);
      const parsed = parseStellarAuthEntry(preimage);
      const network = stellarNetworkNameFromId(stellarAuthNetworkId(preimage));
      return authorizeAndSign(acct, parsed, async () => network, () => signer.signAuthEntry(preimage));
    },
    async signMessage({ handle, message }) {
      const acct = account(handle);
      return requireKey(acct.solana ?? acct.stellar).signMessage(message);
    },
    async signStarknetTypedData({ handle, typedData, accountAddress }) {
      const acct = account(handle);
      const signer = new Signer(requireKey(acct.starknet).privateKey());
      const data = readStarknetTypedData(typedData);
      const network = starknetNetworkName(data.domain.chainId);
      return authorizeAndSign(acct, parseStarknetTypedData(data, accountAddress), async () => network, async () =>
        toFelts(await signer.signMessage(data, accountAddress)),
      );
    },
    async signStarknetInvoke({ handle, calls, details }) {
      const acct = account(handle);
      const signer = new Signer(requireKey(acct.starknet).privateKey());
      const read = readStarknetCalls(calls);
      const sign = async () =>
        toFelts(
          await signer.signTransaction(
            read.map(({ to, selector, calldata }) => ({ contractAddress: to, entrypoint: selector, calldata })),
            // Cavos accounts are Cairo 1. The older layout would encode other calls than the ones shown.
            { ...details, cairoVersion: "1" },
          ),
        );
      if (isQueryVersion(details.version)) return sign();
      const network = starknetNetworkName(details.chainId);
      const parsed = parseStarknetCalls(read, details.walletAddress);
      addStarknetFee(parsed, maxStarknetFee(details as V3InvocationsSignerDetails));
      return authorizeAndSign(acct, parsed, async () => network, sign);
    },
    async signEvmTransaction({ handle, transaction }) {
      const acct = account(handle);
      const signer = requireKey(acct.evm);
      const request = readEvmTransaction(transaction);
      const network = evmNetworkOf(acct, request.chainId);
      return authorizeAndSign(acct, parseEvmTransaction(request), async () => network, () => signer.signTransaction(request));
    },
    async signEvmTypedData({ handle, typedData, chainId }) {
      const acct = account(handle);
      const signer = requireKey(acct.evm);
      const data = readEvmTypedData(typedData, chainId);
      const network = evmNetworkOf(acct, chainId);
      return authorizeAndSign(acct, parseEvmTypedData(data), async () => network, () => signer.signTypedData(data));
    },
    async signEvmMessage({ handle, message }) {
      const acct = account(handle);
      const signer = requireKey(acct.evm);
      if (!(message instanceof Uint8Array)) throw new Error("kit/vault: message must be bytes");
      const parsed = parseEvmMessage(message, acct.address, deps.origin);
      return authorizeAndSign(acct, parsed, async () => "Any EVM network", () => signer.signMessage(message));
    },
    async privacyStatus({ handle, token }) {
      return privacySession(account(handle), undefined).session.status(token);
    },
    async privacyBalance({ handle, token }) {
      return (await privacySession(account(handle), undefined).session.balance(token)).toString();
    },
    async privacyRegister({ handle, paymasterApiKey }) {
      return privacySession(account(handle), paymasterApiKey).session.register();
    },
    async privacyDeposit(params) {
      return privacyOperation(params, "deposit", (session, amount) => session.deposit(params.token, amount));
    },
    async privacyTransfer(params) {
      return privacyOperation(params, "transfer", (session, amount) => session.transfer(params.token, params.recipient, amount));
    },
    async privacyWithdraw(params) {
      return privacyOperation(params, "withdraw", (session, amount) => session.withdraw(params.token, params.recipient, amount));
    },
    async signIn({ provider, request }) {
      if (!deps.windowLogin) throw new Error("kit/vault: this vault cannot open a sign-in window");
      if (!isLoginProvider(provider)) throw new Error("kit/vault: unknown sign-in provider");
      const { key, result } = await deps.windowLogin.run(provider, request);
      if (result.kind === "refused") throw new Error("kit/vault: the sign-in was cancelled");
      const token =
        result.kind === "token"
          ? result.token
          : await runEnclaveLogin(enclaveLogin, key, { provider: result.provider, grant: result.grant });
      const profile = await gate.signInWith(token, loginNonceOf(key.publicKeyRaw()), result.kind === "grant");
      signIns.hold(profile.userId, token, key);
      return profile;
    },
    loginStart: () => login.start(),
    async loginVerify(request) {
      // Email has no other way in: the user types its code in the app.
      if (deps.vaultLogin && request.provider !== "email") throw new Error(`${SIGN_IN_REQUIRED} (this app signs in through the Cavos window)`);
      const token = await login.verify(request);
      await gate.signedIn(token);
      return token;
    },
    loginEnd: () => login.end(),
    async forget({ userId, appSalt }) {
      // Only lets go of the unlocked keys. Deleting stored ones is not the app's
      // call: without a recovery factor it would destroy the wallet.
      for (const chain of NATIVE_CHAINS) accounts.delete(`${chain}:${userId}:${appSalt}`);
      signIns.drop(userId);
      await gate.signOut(userId);
    },
    consent,
    async deleteAccount(params) {
      const { client, challenge, proof } = await consented(params, "delete_account");
      await locked(params.userId, async () => {
        await client.deleteAccount(challenge, proof);
        await erase(params);
      });
    },
    async setRecovery({ enabled, ...params }) {
      const { client, challenge, proof } = await consented(params, enabled ? "enable_recovery" : "disable_recovery");
      if (!proof) throw new Error("kit/vault: this device does not hold the wallet key");
      await client.setRecovery(enabled, challenge, proof);
    },
    erase: (params) => locked(params.userId, () => erase(params)),
    async enrollPasskey({ userId, appSalt, userName, environment, authToken }) {
      const chain = connectedChain(userId, appSalt);
      if (!chain) throw new Error("kit/vault: connect a wallet before adding a passkey");
      const { address } = accounts.get(`${chain}:${userId}:${appSalt}`)!;
      const dek = await readDek({ chain, userId, appSalt, address, keyScope: scope });
      const user = { userId, userName: userName ?? userId };
      try {
        await addPasskey({
          passkey: deps.passkey(user),
          wraps: passkeyWraps({ environment, authToken: authToken ?? signIns.get(userId)?.token ?? null }),
          owner: { appId: scope, userId },
          dek,
          user,
        });
      } finally {
        zeroize(dek);
      }
    },
  };

  return (request) => (methods[request.method] as (params: unknown) => Promise<unknown>)(request.params);
}

/**
 * EVM keeps its own totals: it counts in 18 decimals and shares asset names,
 * such as USDC, with chains that do not.
 */
function ledgerAsset(parsed: ParsedTx, asset: string): string {
  return parsed.chain === "evm" ? `evm:${asset}` : asset;
}

/** The network's name. Refuses one outside the environment the wallet was opened for. */
function evmNetworkOf(acct: Account, chainId: number): string {
  const { name, testnet } = evmNetwork(chainId);
  if ((testnet === true) !== (acct.network === "evm-testnet")) {
    throw new Error(`kit/vault: ${name} is not a ${acct.network === "evm-testnet" ? "testnet" : "mainnet"} network, and this wallet was opened for one`);
  }
  return name;
}

function recentBlockhash(message: Uint8Array): string {
  return VersionedMessage.deserialize(message).recentBlockhash;
}

function stellarAuthNetworkId(preimage: Uint8Array): Uint8Array {
  return new Uint8Array(xdr.HashIdPreimage.fromXDR(Buffer.from(preimage)).sorobanAuthorization().networkId());
}

function baseUnits(value: unknown): bigint {
  if (typeof value !== "string" || !/^\d+$/.test(value) || BigInt(value) === 0n) {
    throw new Error("kit/vault: amount must be a positive decimal string of base units");
  }
  return BigInt(value);
}

function address(value: unknown, field: string): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value) || BigInt(value) === 0n) {
    throw new Error(`kit/vault: ${field} must be a 0x-prefixed Starknet address`);
  }
  return value;
}

function toFelts(signature: Signature): string[] {
  return stark.formatSignature(signature);
}

function requireKey<T>(key: T | undefined): T {
  if (!key) throw new Error("kit/vault: this browser holds no key for the account");
  return key;
}

export function serveVault(port: MessagePort, handle: (request: VaultRequest) => Promise<unknown>): void {
  port.onmessage = async ({ data }: MessageEvent<VaultRequest>) => {
    try {
      port.postMessage({ id: data.id, ok: true, result: await handle(data) });
    } catch (error) {
      port.postMessage({ id: data.id, ok: false, error: error instanceof Error ? error.message : String(error) });
    }
  };
}

export interface VaultHostOptions {
  /** Cavos backend for the registry and the enclave. Never taken from the app. */
  backendUrl: string;
  attestation?: AttestationPolicy;
  /** Defaults to `/vault/confirm` on this origin. */
  confirmUrl?: string;
  /** Defaults to `/api/vault/policy` on this origin. */
  policyUrl?: string;
  privacySdk?: () => Promise<PrivacySdk>;
}

/** Runs inside the vault iframe. One embedding app per iframe. */
export function startVaultHost(opts: VaultHostOptions): void {
  const confirmUrl = opts.confirmUrl ?? `${location.origin}/vault/confirm`;
  const policyUrl = opts.policyUrl ?? `${location.origin}/api/vault/policy`;
  let claimed = false;

  window.addEventListener("message", async (event) => {
    if (event.source !== window.parent || event.data?.type !== VAULT_HELLO || claimed) return;
    const port = event.ports[0];
    if (!port) return;
    claimed = true;
    const appId = String(event.data.appId ?? "");
    const app = await loadApp(policyUrl, appId);
    if (!originAllowed(app.origins, event.origin)) {
      port.postMessage({
        id: 0,
        ok: false,
        error: `kit/vault: add ${event.origin} to this app's allowed web origins in the Cavos dashboard`,
      });
      port.close();
      return;
    }

    const modal = new VaultModal(event.origin, confirmUrl, (visible) =>
      port.postMessage({ event: visible ? "show" : "hide" }),
    );
    const windowLogin = createFrameLogin({
      appId,
      origin: location.origin,
      collect: (mailbox) => collectLogin(opts.backendUrl, mailbox),
    });
    window.addEventListener("message", (message) => windowLogin.onMessage(message));
    const handle = createVaultHandler({
      appId,
      ...(app.uuid ? { appUuid: app.uuid } : {}),
      vaultLogin: app.vaultLogin,
      origin: event.origin,
      windowLogin,
      signIns: createSignIns(appId, tabStorage()),
      backendUrl: opts.backendUrl,
      attestation: opts.attestation,
      policy: app.policy,
      identity: app.identity,
      sessions: idbSessions(),
      privacy: app.privacy,
      ...(opts.privacySdk ? { privacySdk: opts.privacySdk } : {}),
      ledger: idbLedger(),
      confirm: (lines, context) => modal.review(lines, context),
      consent: (action) => modal.consent(action),
      passkey: (user) => modal.passkey(user),
    });
    serveVault(port, handle);
    port.postMessage({ id: 0, ok: true, result: null });
  });

  window.parent.postMessage({ type: VAULT_READY }, "*");
}

/** Undefined where the browser blocks site data in frames: reading the property throws there. */
function tabStorage(): Storage | undefined {
  try {
    return window.sessionStorage;
  } catch {
    return undefined;
  }
}

async function collectLogin(backendUrl: string, mailbox: string): Promise<string | null> {
  const response = await fetch(`${backendUrl}/api/vault/mailbox/collect`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mailbox }),
  });
  if (!response.ok) throw new Error(`kit/vault: could not read the sign-in result (${response.status})`);
  const { sealed } = (await response.json()) as { sealed?: unknown };
  return typeof sealed === "string" ? sealed : null;
}

interface AppSettings {
  uuid?: string;
  vaultLogin: boolean;
  /** Null when the app registered none. */
  origins: string[] | null;
  policy: VaultPolicy;
  identity: IdentitySettings;
  privacy: (network: string) => StarknetPrivacyConfig | undefined;
}

const NO_PRIVACY = () => undefined;

const UNKNOWN_APP: AppSettings = { vaultLogin: true, origins: [], policy: STRICT_POLICY, identity: NO_IDENTITY, privacy: NO_PRIVACY };

async function loadApp(policyUrl: string, appId: string): Promise<AppSettings> {
  if (!appId) return UNKNOWN_APP;
  try {
    const res = await fetch(`${policyUrl}?app_id=${encodeURIComponent(appId)}`);
    if (!res.ok) return UNKNOWN_APP;
    const body = (await res.json()) as { appId?: unknown; vaultLogin?: unknown; origins?: string[] | null; policy?: VaultPolicy; identity?: unknown; privacy?: unknown };
    return {
      ...(typeof body.appId === "string" ? { uuid: body.appId } : {}),
      vaultLogin: body.vaultLogin === true,
      origins: body.origins ?? null,
      policy: body.policy ?? STRICT_POLICY,
      identity: parseIdentitySettings(body.identity),
      privacy: privacySettings(body.privacy),
    };
  } catch {
    return UNKNOWN_APP;
  }
}

/** The dashboard keys private transfer settings by Starknet network name. */
function privacySettings(raw: unknown): (network: string) => StarknetPrivacyConfig | undefined {
  const byNetwork = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
  return (network) => {
    if (!Object.prototype.hasOwnProperty.call(byNetwork, network)) return undefined;
    try {
      return parseStarknetPrivacyConfig(byNetwork[network]);
    } catch (error) {
      throw new Error(`kit/vault: the private transfer settings for ${network} are invalid. ${error instanceof Error ? error.message : ""}`);
    }
  };
}

/** An app with no registered origins cannot embed the vault at all. */
function originAllowed(origins: string[] | null, origin: string): boolean {
  return origins !== null && origins.includes(origin);
}
