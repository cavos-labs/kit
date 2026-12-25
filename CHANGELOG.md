# Changelog

## 0.8.0

Needs the Cavos backend of the same release: deploy it first. The vault is
built from this package: deploy it right after publishing. Security fixes are
included, so update both.

- **EVM: one account on 51 networks**, from Ethereum and Base to Ink, and on 46
  testnets. `chains: ["evm"]` opens a plain account with the same address on all of
  them, derived from the key the user's other chains already use. `transfer`,
  `execute`, `estimateFee`, `signMessage`, `signTypedData`, and
  `wallet.provider(chainId)`, a standard provider for wagmi, viem and ethers. The
  user pays network fees; there is no sponsorship on EVM. Set your own RPC
  endpoints with `evmRpcUrls`.
- **React's `login()` opens the provider's page in a small window** for Google,
  Apple, GitHub and Telegram when the vault is on, instead of leaving your page. The page never
  receives the sign-in token. Call `login()` straight from a click. A site that sends
  `Cross-Origin-Opener-Policy: same-origin` must change it to
  `same-origin-allow-popups`. Without React, use `signInWithVault`.
- **Protected sign-in**, a setting under Approvals in the dashboard, off until you
  turn it on: Cavos then refuses to deliver those sign-ins to a web page.
- **Fixed: a new user who connected several chains at once could end up with a
  different master key per chain**, with only the last one kept on the device. New
  users get one, and accounts that already have two keep both.
- **The approval window** shows long warnings and addresses in full. Its button works
  only while the whole window is on screen, at least 240 by 280 pixels.
- **Starknet transactions the account pays for** now count their highest fee as
  spent STRK, so they need a STRK limit to be signed without asking.
- **`VaultClient.erase` works only after the user confirms deleting the account**
  in the vault. Sponsored Starknet transactions must be SNIP-9 v2.
- With Protected sign-in on, the vault opens a wallet only for a sign-in it completed
  itself. Tokens from your own identity provider work as before.
- A spending limit applies only to its own chain, and an unknown chain is an error.
- **One chain that cannot open no longer blocks the others.** `connect` fails only
  when the default chain does. `session.chains` lists the chains that opened, and
  `session.wallet(chain)` throws the reason for one that did not.
- A user who turned recovery off gets no second key on a new device, and a failed
  recovery seal no longer blocks a wallet this device already opens.
- **The approval window shows more**: memos, the calls inside a Stellar contract
  call, where a closed account's balance goes, what a Solana token instruction
  gives away, the whole of a Starknet typed message, and totals for long lists.
  Stellar sign-ins to other services, and data entries the kit did not write, now
  ask first. A Stellar fee above 0.01 XLM counts as spent.
- An EVM transfer checks first that the token accepts it. When a network's answer
  to a broadcast is unclear, `EvmBroadcastUnknownError` carries the hash: check it
  before sending again.

## 0.7.1

React Native, for Starknet in a production Expo app (SDK 58, React Native
0.88, New Architecture). No backend change needed. Redeploying the vault is
optional: its script changes only by refactors.

- **`CavosClient` (`@cavos/kit/react-native`): Cavos without UI.** `restore()`,
  `signIn("google" | "apple")`, `sendEmailCode(email)` and
  `verifyEmailCode(email, code)`, `signOut()`, `deleteAccount()`. Google and
  Apple sign in through the system browser on the Cavos page, so a user has
  the same account on the web and in the app. Register the app's redirect URI
  (for example `myapp://cavos`) in the dashboard.
- **The account key is kept across launches on React Native.** It was kept in
  IndexedDB, which React Native does not have, so every launch needed a
  recovery. It is now stored natively, as ciphertext only the device's hardware
  key opens. `Cavos.connect` takes a `wrapStore` for other runtimes.
- **Email sign-in on React Native**, through the recovery enclave.
- **Recovery by sign-in works on Hermes.** The kit adds the WebCrypto calls the
  enclave channel and the release check need, when the runtime has none.
  The app installs `react-native-get-random-values` (a peer dependency); the
  kit imports it.
- **Fixed: opening an existing account on a new device failed** with
  `auth_credential_replayed`. The device sealed the wallet it had just
  recovered a second time with the same login, which Cavos refuses.
- `@expo/config-plugins` is now a peer dependency: the plugin uses your app's
  version instead of installing version 57.

## 0.7.0

Breaking. Needs the backend that returns `identity` from `/api/vault/policy`.
Deploy the backend, then the vault, before the apps that use this package.
Every user signs in once after the vault is deployed.

- **The vault opens a wallet only for a user who signed in.** It used to open
  one for any user id the page named. It now verifies the sign-in itself and
  keeps a session in its own storage: 7 days from the last use, at most 30 from
  sign-in. `logout()` ends it.
- **A connect without a session fails with `SIGN_IN_REQUIRED`.** Use
  `isSignInRequired(error)`. `<CavosProvider>` shows the user as signed out.
- **Bring your own identity is verified.** Register your identity provider for
  the app in the dashboard and pass the user's token: `identityToken` on
  `<CavosProvider>`, or `new StaticIdentity(identity, () => token)`. The vault
  and the registry check it, and `userId` must be its `sub`. An identity passed
  without a token no longer opens a wallet in the vault.
- **Erasing an account needs the wallet to be open.**

## 0.6.2

Security fixes. Deploy the vault from this version.

- **The vault reads a muxed Stellar source as the account.** An operation, a
  transaction or a fee bump sourced by a muxed address (`M…`) of the account
  was neither counted against the limits nor shown, and was signed without
  asking. Sources are now reduced to their base address first.
- **The vault asks before `bumpSequence`.** Raised to its maximum, it makes
  every later transaction of the account invalid.
- **Sign-in only comes from the one-time callback code.** `handleCallback` no
  longer reads a token from `?auth_data=` or `?zk_auth_data=`, and throws when
  the callback carries no `cavos_auth_code`. A token is only accepted from
  Google, Apple or the enclave, as the answer to a login this client started.
  The React provider and the React Native client follow the same rule.

## 0.6.1

Needs the backend that tracks the enclave release of each recovery record.
Deploy the vault before the apps that use this package.

- **Recovery across enclave releases.** Each enclave release seals under a key
  only its own image can use, so a recovery record is opened by the release
  that sealed it. A device that still holds the wallet seals it again with the
  current release at the next sign-in, with no change for the app.
- **A second sign-in when the record is older than the login.** The enclave
  signs email, GitHub and Telegram tokens with a key of its release. When such
  a user recovers on a new device and their record was sealed by an earlier
  release, the connect fails with `SIGN_IN_AGAIN_TO_RECOVER` and a sign-in
  within the hour runs on that release, which then recovers the wallet. Google and
  Apple users are not affected.
- `LoginStart` and the login key carry `enclaveRelease` when a login does not
  run on the current release.

## 0.6.0

Breaking. Needs the matching recovery enclave release and vault bundle, and the
backend that forwards `login_binding` to the enclave. Deploy the vault before
the apps that use this package.

- **A login key replaces the login secret.** Each login makes a non-extractable
  P-256 key pair. Its public-key hash is the login `nonce`, and every enclave
  job for that login is encrypted with it, so a token is only useful on that
  key's channel. The key and the PKCE verifier live in the vault (in the page's
  IndexedDB when `vault: false`) and no script on the page can read them. The
  page only sees the nonce and the PKCE challenge.
- **Email codes are bound to the login key.** `sendOtp` starts the login and
  sends `login_binding` with the request; `verifyOtp` verifies under that same
  key. Asking for another code starts a new login, and only the latest code can
  be verified.
- Removed from the wire: `nonce_preimage` on the credential, `client_nonce` in
  `verify_email` and `verify_github`, and `login_secret` in `verify_telegram`.
  `SocialRecoveryCredential.noncePreimage` is gone and
  `createSocialRecoveryCredential` takes only the token.
- Vault methods `loginStart`, `loginVerify` and `loginEnd`; `CavosAuthOptions.login`
  and `SocialRecoveryClientOptions.loginKey` choose where the key lives.
  `encryptForEnclave` and `runEnclaveJob` take the login key as an argument.
- The `cavos-kit:login-secret:*` and `cavos-kit:pkce:*` `sessionStorage` entries
  are replaced by `cavos-kit:login-nonce:*`, which holds only the public nonce.
- **Only signed enclave releases from v3 are accepted.** The default
  attestation policy pins no image and refuses releases before v3. A release
  must also have been signed in the `release` deployment environment of
  `cavos-labs/cavos-recovery`, by the release workflow as both build config and
  build signer. `EnclaveReleasePolicy` gains a required `environment`.
- React Native keeps its login key in the platform keystore. Enclave sign-in
  and recovery stay unavailable there until it has WebCrypto HKDF and AES-GCM.

## 0.5.5

- Fixed: after an OAuth sign-in in React Strict Mode (the Next.js dev default),
  `isLoading` stayed `true` even though sign-in finished.
- React Native is marked as a work in progress in the README and the package
  description.
- The README and the Stellar skill link the
  [Stellar wallet starter](https://github.com/cavos-labs/cavos-stellar-by-example/tree/main/stellar-wallet-starter).

## 0.5.4

No code changes. Refreshes what npm shows for the package.

- The Stellar quickstart uses `create()` and documents sponsored trustlines.
  It no longer says the first `execute` creates the account and pays.

## 0.5.3

- **`create()` on Stellar.** `wallet.create()` creates the account without sending
  anything, sponsored when an `appId` is set. Use it before `addTrustline` or
  `invokeContract` on a new account. A sponsored account starts with 0 XLM, so
  a first `execute` of XLM fails with `op_underfunded` unless XLM reaches the
  account first; the account is still created.
- `addTrustline` and `invokeContract` on an undeployed account now say to call
  `create()` first.

## 0.5.2

Needs the current Cavos backend and recovery enclave (release v2).

- **Sign in with Telegram.** `login('telegram')` and the modal's "Continue with
  Telegram" button (add `'telegram'` to `providers`). The recovery enclave
  redeems the code and signs the login token, as it does for GitHub. Each bot
  has its own identities, so switching an environment to another bot gives
  every Telegram user a new, empty wallet.
- **The authorize URL is checked before the redirect.** The kit refuses a
  Telegram URL that does not carry exactly this login's PKCE challenge, nonce
  and `openid profile` scope.

## 0.5.1

Needs the current Cavos backend.

- **Account deletion.** `deleteAccount()` from `useCavos()` removes the user's
  Cavos account data for the environment (registration, devices, passkey backup,
  recovery) and this browser's keys, then signs them out. The wallet stays
  on-chain.
- **Recovery opt-out and opt-in.** `disableEnclaveRecovery()` and
  `enableEnclaveRecovery()` stop and resume Cavos holding a recovery copy of the
  key. A user who opted out is never re-enrolled silently, and a new device gets
  a clear error instead of a failed recovery.
- **The consent sheet.** Each of these is confirmed in a sheet the vault draws,
  which signs the server's challenge with the wallet's spend key. Deleting asks
  the user to type `delete`. The app cannot answer for the user.
- **The vault refuses to sign a consent message as a Solana transaction.**

## 0.4.1

- **The code screen fits its card.** The nine code boxes share the card's width
  instead of a fixed 44px each, which overflowed the modal.

## 0.4.0

### Breaking: email sign-in is a code verified inside the recovery enclave

Needs the current Cavos backend and recovery enclave. Google and Apple sign-in
are unchanged.

- **`sendOtp` / `verifyOtp` talk to the enclave.** The enclave generates a
  9-character code, mails it straight to the user's mail server, and verifies
  it. The code travels to the enclave encrypted to its attested key, and the
  enclave answers with its own token (`iss: https://enclave.cavos.xyz`), bound
  to a login secret this client keeps — the same binding Google and Apple
  tokens have. An email login can therefore enrol and recover like any other.
- **Magic links are gone.** `sendMagicLink` and the `emailMode` option are
  removed from `CavosAuth`, the React and React Native providers, and the auth
  modal. The modal's code screen takes 9 characters, and accepts a pasted code
  with spaces or hyphens.
- **Firebase email tokens are no longer recovery credentials.**
  `isSocialRecoveryIssuer` accepts the enclave issuer and rejects
  `securetoken.google.com`.
- **Email sign-in is not available in React Native yet.** It needs the
  attestation check, which the React Native build cannot run today, so
  `sendOtp` and `verifyOtp` throw an `unsupported` error there. Use Google or
  Apple.
- **Email identities change.** The user id of an email login is now derived
  from the address, so a user who signed in by email before gets a new identity.
- **Two enclave measurements are accepted**, `f388b0bf…a150f9` (current) and
  `5ec16356…572825`, so apps keep working while the enclave is replaced.

## 0.3.0

### Breaking: this release needs the current Cavos backend and recovery enclave

Despite the patch number. Google and Apple logins, and everything that goes
through the recovery enclave, speak a new protocol on both sides. This version
does not work against an older backend, and older versions no longer sign in
with Google or Apple against the current one. Upgrade; there is nothing to
configure.

- **A login is bound to the browser that started it.** The login `nonce` is now
  the hash of a secret the kit keeps (OpenID Connect Core §15.5.2, with PKCE's
  S256 transform); the backend prefixes the app. A Google or Apple callback
  whose token does not answer a login this client started is refused with
  `the sign-in response does not match this sign-in`, as the OpenID Connect
  specification requires of clients. The secret rides to the enclave inside the
  encrypted job, and the enclave requires it beside the token.

  The secret is kept in `sessionStorage` for the trip to the provider and back.
  A browser that blocks it cannot complete a Google or Apple login.

- **The enclave's answer is authenticated.** The kit acts only on a copy of the
  result sealed to a key it shares with the attested enclave (RFC 9180 §9.8),
  not on the JSON relayed beside it.

- **An existing recovery record is confirmed with the enclave.** When a wallet
  already has one, the kit asks the enclave what it holds — the recovery public
  key for a Starknet enrolment being resumed, and whether it seals this device's
  DEK on Solana and Stellar — instead of taking the backend's word. A record
  that does not hold the device's DEK is logged as an error; the wallet keeps
  working.

- **One enclave measurement is accepted**, `5ec16356…572825`. Earlier images do
  not produce a sealed answer, so there is none this release could work with.

- **`submitSocialRecoveryToken` / `useExternalSocialRecoveryToken` do not work
  for Google and Apple tokens for now.** A token obtained by the host's own
  login carries neither the app nor a login secret in its nonce. Email is
  unaffected.

### Removed: the Starknet recovery delay

It was zero by default, and a delay only protects an owner who is told a
recovery is pending and can cancel it; neither existed. Recovery on Starknet
now always schedules and finalizes in one step.

- `walletStatus.socialRecoveryReadyAt` is gone, with the countdown in
  `CavosAuthModal`.
- `Cavos.cancelSocialRecovery()` is gone.
- `delaySeconds` is gone from `enrollSocialRecovery`,
  `writeRecoveryAuthority`, `enrollHardwareIsolatedRecovery` and
  `recoverHardwareIsolatedDevice`. `CoordinatedRecoveryResult` no longer has
  `finalized` or `readyAt`.

### Fixed on Starknet

- **A second device no longer tries to deploy an account it cannot sign for.**
  Under lazy deploy, a device that signed in before the first device's first
  transaction was told the account was `undeployed` and sent a deployment built
  from its own key, which the real account rejected with `SRC9: invalid
  signature`. It is now `needs-device-approval`, and `isDeployed` is `false`.

  That device still cannot be authorized through the enclave until the account
  exists: the recovery authority is written on-chain by the first transaction
  of the device that created the wallet. Recovery says so, instead of failing
  on a contract read.

- **Enclave enrolment and recovery ran only when the environment had a single
  recovery provider configured.** With several offered, that setting is empty,
  and both were skipped without an error. The provider is the credential's own.

- **`walletStatus.isSocialRecovering` stayed `true` after a recovery.** The run
  marked the wallet ready, which cancelled the run before it could reconnect.

- **The owner was never told a device had been added by the enclave.** The
  notice was sent without the user's token and refused.

## 0.2.5

### Breaking: Solana pays its own fee by default

Despite the patch number. An app relying on the old default now charges its
users, and fails with `insufficient funds for fee` on a 0 SOL account. Pass
`{ fee: 'sponsored' }` to keep the previous behaviour.

- **`fee` replaces `sponsored`**, because who pays and in what is one question
  with three answers, not two flags that look independent and are not:

  ```ts
  execute(amount, dest)                           // the account pays, in SOL
  execute(amount, dest, { fee: 'sponsored' })     // the app pays
  execute(amount, dest, { fee: { token: USDC } }) // the user pays, in USDC
  ```

  `sponsored: true` / `false` stays as a deprecated alias. `fee` wins if both
  are passed. All three chains resolve `fee`; it is not Solana-only.

- **`{ token }` is typed as Solana-only.** `FeeMode` is `'self' | 'sponsored'`
  everywhere; Solana's options widen it to `SolanaFeeMode`. Writing
  `{ fee: { token } }` against Stellar or Starknet no longer compiles, rather
  than compiling and being ignored.

- **Solana's default is now `'self'`.** The account is a native Ed25519 system
  account: it signs as both authority and fee payer, so there was never a
  reason it could not pay its own way. Starknet and Stellar stay sponsored,
  where a fresh account cannot deploy itself or meet the base reserve without
  help.

- **`fee: { token }` settles the fee in that token**, in the same transaction,
  so an account holding no SOL still transacts. Nothing to configure.

- **`feePayer` is gone.** It took a `Keypair` the integrator supplied, which
  was never self-funding — it was a third party paying.

### Fixed on Solana

All found while testing the above; each has a regression test that fails
against the previous code.

- **`signTransaction` threw on every call.** It compiled a message with no fee
  payer, so web3.js refused it with `Transaction fee payer required`.
- **`execute` truncated lamports above 2^53**, passing a bigint through
  `Number()`. `SystemProgram.transfer` takes a bigint.
- **`isReady()` returned `true` unconditionally**, so the provider's approval
  poll exited on its first pass no matter the real state.
- **`publicKey` returned a hardcoded `{ x: 0n, y: 0n }`** — a fake secp256r1
  point on an Ed25519 chain. `targetsThisDevice` compared against it and so
  answered no for every device, including a real match.
- **`TransferChecked` wrote its u64 with `Buffer`'s BigInt methods**, which the
  global `Buffer` a bundler hands the browser does not carry.

## 0.2.4

- **`persistSession: false`** in `CavosConfig` (and `CavosAuth`) keeps the
  sign-in in `sessionStorage`, so it ends when the tab closes, and removes any
  identity saved earlier in `localStorage`. The default is unchanged.

## 0.2.3

### Email sign-in works with enclave recovery

- **On the enclave, the email provider uses the email link**, even when the
  app asks for `emailMode: 'otp'`. A Cavos email code carries no token the
  enclave verifies, so Solana and Stellar wallets could not be created from it.
  Apps on passkeys keep the mode they chose.
- **A failed connect shows its error.** The modal used to stay on the
  connecting spinner ("taking longer than usual") with the error hidden.
- **The connecting screen names email** when you signed in with email, not the
  provider you used last time.
- The error for a missing recovery proof now says how to continue, instead of
  "sign in again to restore this device" on an account that was new.

## 0.2.2

### Faster sign-in for returning users

Measured on a three-chain app: about 8.7s from the OAuth callback to a ready
wallet, most of it spent on work the login did not need.

- **A wallet already on this device no longer waits on the enclave.** Each
  login re-sealed it and re-claimed its registry rows before `connect`
  returned, about 3.5s. That still happens, in the background.
- **The vault iframe loads with `CavosProvider`**, during the OAuth code
  exchange, instead of after it.
- **A vault that fails to load is not kept**, so the next call mounts a fresh
  one instead of failing the same way.

## 0.2.1

### Passkeys restore native wallets on a new device

A passkey added after sign-up now carries a Solana or Stellar wallet to another
device. Before, `enrollPasskeyDefault()` created a passkey that restored
nothing, and a new device never asked for it.

- **Signing up never asks for a passkey.** The MasterDEK is random, whatever
  `deviceApproval` says. A passkey only restores an account that exists.
- **`enrollPasskeyDefault()` stores a copy of the DEK encrypted under the
  passkey**, created in the vault's origin: `KEK = HKDF(PRF,
  "cavos-passkey-dek-wrap-v1")`, `AES-256-GCM(KEK, DEK, aad = "appId:userId")`.
  Cavos keeps the ciphertext at `/api/passkey-wraps` and cannot open it.
- **A new device asks for the passkey only if one was added**, decrypts in the
  vault and checks the DEK derives the registered address. Several passkeys per
  user work; any of them restores. Declining leaves the device signed in
  without the key.
- **`hasPasskey`** on Solana and Stellar reports whether a passkey was added,
  from the backend, on any browser.
- **Starknet:** on a new device with a passkey approver, the auth modal shows
  "Verify it's you" instead of finishing silently, and a send from an
  unauthorized device opens it with a clear message.
- **The enclave seals wallets created before the app used it.** A device that
  already holds the key seals the DEK at the next sign-in, so a wallet created
  on passkeys, or with the enclave off, becomes recoverable.

### Vault

- Approvals happen in the vault's sheet on every browser. Where the browser
  cannot tell whether the page covers the frame (Safari), Approve arms after a
  short delay instead of moving to a separate Cavos window.
- The passkey sheet asks for one thing: "Add a passkey" to create, "Verify it's
  you" to restore.
- The sheet header shows the Cavos mark only, and the vault iframe no longer
  shows a "Cavos" tooltip.

### Breaking

- Accounts whose DEK was derived from the passkey PRF (created with
  `connect({ passkey: true })` on 0.1.14 to 0.2.0) no longer restore with that
  passkey.
- The vault protocol adds `enrollPasskey` and `ConnectResult.passkey`. Deploy
  the vault host (cavos-web) with this version before apps use it.
- `@noble/ciphers` is now a direct dependency.

## 0.2.0

### The Cavos vault

Signing keys for Solana, Stellar and Starknet move out of the integrator's page
and into the vault, an iframe on a Cavos origin (`vault.cavos.xyz`). The page
asks for signatures; it never holds a key, so a script running on it can no
longer take one.

- **On by default** in `CavosProvider` when `appId` is set. `vault: false`
  turns it off; `vault: { url }` points at another deployment. `Cavos.connect`
  takes the same `vault` option.
- **Limits and approvals come from the dashboard**, per app (Approvals page),
  never from the page. Within the limits the vault signs silently. Over them,
  the app's rule applies: ask the user, block, or sign anyway.
- **The vault reads what it signs.** Solana messages, Stellar transactions and
  Soroban auth entries, Starknet outside executions and invokes. Transfers of
  known assets count against the limits, and so do Solana fees and token
  account rent. Anything it cannot read as a transfer (signer changes, unknown
  programs or contracts) is over the limit. The network shown to the user is
  the one in the payload, not the one the app named.
- **Keys are filed under the app id**, and an app must register the origins
  that may embed it. Keys created by an earlier vault build are not reused.
- **Approvals** happen in the vault's own modal. Where the browser cannot tell
  whether the page is covering it (no Intersection Observer v2), the decision
  moves to a top-level Cavos window. Passkeys fall back to that window too.
- **Legacy copies are retired.** After a vault connect, a Solana or Stellar
  key, device unwrap key or wrapped DEK left in the page's storage is deleted
  once it provably opens the same address. Starknet device keys created before
  the vault stay on-chain and in page storage.
- `@cavos/kit/vault` exports `startVaultHost` and `startVaultConfirm` for the
  pages that serve it, and `dist/vault-browser` ships them as standalone scripts.

### Breaking

- `Ed25519SpendSigner.sign` is now `signTransaction(message)` and
  `signMessage(message)`; `signMessage` applies the Cavos prefix itself.
- `ControlKey.sign` is now `signTransaction(xdr, networkPassphrase)`,
  `signAuthEntry(preimageXdr)` and `signMessage(message)`.
- `StarknetAdapter.signMessageRaw(prefixedBytes)` is now
  `signMessage(message)`, which prefixes.
- `ConnectStellarOptions.deviceKey` is optional.
- `logout()` releases the vault's unlocked keys; it no longer deletes stored ones.

## 0.1.14

### Native Ed25519 + enclave MasterDEK

Solana is a native system account (Ed25519), not a PDA. Spend signs the chain
message; the relayer is only the fee payer. The same MasterDEK derives Solana
and Stellar keys, so one enclave enroll covers a multi-chain session.

- **Connect does not prompt for a passkey.** Passkey is opt-in:
  `enrollPasskeyDefault()` after login, `approveDeviceWithPasskey()` on a new
  device (`connect(id, { passkey: true })`).
- **Enclave enroll is no longer skipped** when this device already has a local
  wrap. A previous connect that claimed the address and then failed to seal left
  the Mac able to spend and a new phone with `not_enrolled`. Reconnect reseals;
  enroll is idempotent once the wrap exists.
- **Identity lookup** (`provider` + `subject`) finds a `dek_sealed` enrollment
  so a second chain or device unwraps instead of minting another DEK.
- **Native Stellar** matches Solana: `approveDeviceWithPasskey()` reconnects
  with `{ passkey: true }`. `setupRecovery` is a no-op; `approveThisDeviceWithPasskey`
  / `approveThisDeviceWithRecovery` throw. Grandfathered Horizon extras still
  load for older wallets.

## 0.1.12

### Seed-lifetime hardening

No public API changes.

**Stellar browser (WebCrypto):** `CavosStellar` no longer keeps the raw control seed (`_controlSeed`) on the instance. The spend path imports the seed into WebCrypto as a non-extractable Ed25519 `CryptoKey` and signs via `crypto.subtle.sign`. XSS cannot call `exportKey` on the imported key. XSS can still call `sign` or `execute` while the tab is unlocked; silent spend remains unchanged.

Account creation still unwraps the seed momentarily to write the `cv:ct` envelope to the ledger, then wipes the scalar. The DEK may remain in-session for passkey or recovery factor enrollment.

**React Native iOS:** `unwrapControlAndSign` keeps the seed and DEK inside the native module. Only the 64-byte Ed25519 signature crosses the JS bridge. Keychain protection class is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. No Face ID prompt.

**Android:** Native `unwrapControlAndSign` is not included in this release; the existing JS-side path continues.

**Scope:** Classic `G…` accounts only. No C-account (Soroban contract account). No MPC.

## 0.1.11

### Registry lookup without a login token

After OAuth, `CavosProvider` stripped `cavos_auth_code` from the URL and then
silent-reconnected the previous localStorage identity in the same tick. That
reconnect called `GET /api/wallets` with no Bearer token and failed with
`Invalid user token` (401).

- **`HttpWalletRegistry.lookup`** skips the fetch when there is no login token
  (`registry lookup skipped: no login token`). HTTP errors include the response
  body. `resolveAddress` already falls back to the address cache when lookup
  throws.
- **`CavosProvider`** marks the OAuth callback in flight *before* cleaning the
  URL, so silent reconnect does not race the code exchange.

## 0.1.10

### Multi-chain sessions

One login, N wallets. `Cavos.connect({ chains, defaultChain })` returns a session
containing wallets for all configured chains. The session IS the default-chain
wallet (for back-compat), augmented with methods to access other chains:

```ts
const session = await Cavos.connect({
  chains: ["solana", "stellar"],
  defaultChain: "stellar",
  network: "testnet",
  ...
});

session.chain;               // "stellar"
session.wallet("solana");    // CavosSolana
session.chainStatus("solana");
session.chainAddress("solana");
```

**React:** `useCavos().setChain("solana")` switches the active chain without
re-authenticating or remounting.

### Lazy deploy

Connect **never** deploys. The first `execute()` call on an undeployed account
deploys + performs the user operation atomically. Status is `"undeployed"` until
then.

```ts
const wallet = await Cavos.connect({ ... });
wallet.status;           // "undeployed"
await wallet.execute(calls); // deploys + runs
wallet.status;           // "ready"
```

### Undeployed signing

`signMessage` works on undeployed wallets. The signature comes from the local
device key — no on-chain state needed. Enables sign-in-with-wallet flows before
the user has transacted.

### Registry lookup-first

The address is named by the **registry**, not derived from identity. The first
device that successfully registers claims the address. Returning logins get that
same address from the registry. This fixes the second-wallet bug where two
devices racing to connect could each compute their own address.

The registry model:
- `(userId, appId, chain) → address`
- Cavos holds the map and cannot spend
- The device holds the key and can sign without Cavos once it has cached the
  address

`appSalt` now names the **device-key slot**, not the address.

### Stellar pending control

Stellar classic `G…` accounts hold the control key **pending** locally before
the account exists on-chain. `signMessage` works immediately after connect (the
Ed25519 control key is already generated and imported into WebCrypto).

The control key is non-extractable in WebCrypto environments — XSS cannot call
`exportKey` on it; signing remains available while the tab is open.

### Auth forwarded to connectors

The `auth` provider (login token) is now forwarded to every chain connector, so
the registry lookup authenticates the end user properly across all configured
chains.

### Passkey approval at login

On passkey-based flows, the device is authorized at login rather than at the
first action. The passkey gesture is local and instant, so waiting buys nothing
and leaves the session in a state that cannot sign.

### Session-wide passkey enrollment

`enrollPasskeyDefault()` creates one credential and registers it across all
configured chains (as an on-chain approver on Starknet/Solana, as the DEK factor
on Stellar).

### Other fixes

- Fixed: a funded Solana address (e.g. from friendbot) is not a deployed wallet.
- Fixed: the selected chain is kept inside the configured set when the config
  changes.
- Fixed: `chainStatus` and `chainAddress` throw if the chain is not configured.
- Fixed: the auth modal finishes on an undeployed wallet (no longer waits for
  deploy).
- Fixed: the recovery credential is not burned on an undeployed wallet.
- Fixed: the login token is sent on device routes, not the recovery session.
- Fixed: a brand-new wallet is no longer treated as one being recovered.
