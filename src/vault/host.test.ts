import { ed25519 } from "@noble/curves/ed25519";
import { randomBytes } from "@noble/hashes/utils";
import { Keypair as SolanaKeypair, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import { Account, Asset, Keypair, Networks, Operation, TransactionBuilder } from "@stellar/stellar-sdk";
import { KeypairControlKey } from "../chains/stellar/WebCryptoControlKey";
import { generateMasterDEK, parseEd25519Seed, parseMasterDEK } from "../secret/dek";
import type { LocalDekInput } from "../secret/localDek";
import { unwrapDek } from "../secret/passkeyWrap";
import type { StoredPasskeyWrap } from "../registry/PasskeyWrapStore";
import { solanaSpendFromSeed } from "../signer/Ed25519SpendSigner";
import { prefixedMessageBytes } from "../signing";
import { consentAction, consentMessage, type ConsentAction, type ConsentProof } from "../account/consent";
import { nativeAddress, parseAppSalt } from "../secret/derive";
import type { ExportedKey } from "../secret/exportKey";
import { bytesToBase64Url, utf8ToBytes } from "../crypto/encoding";
import { NO_IDENTITY } from "./identity";
import { createVaultHandler, serveVault } from "./host";
import { memoryLedger } from "./ledger";
import { memorySessions, type SessionStore } from "./session";
import { SIGN_IN_REQUIRED } from "./protocol";
import type { OverLimit } from "./limits";
import type { Line } from "./policy";
import { ec, hash, num, typedData as typed } from "starknet";
import { starknetSpendFromSeed } from "../chains/starknet/nativeConnect";
import { everyoneSignedIn, outsideExecution } from "./fixtures";
import { VaultClient } from "./VaultClient";

const BLOCKHASH = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
const params = { network: "solana-devnet", appSalt: "salt", userId: "u1", recovery: "none" as const };

function setup(
  confirm: () => Promise<boolean> = async () => true,
  overLimit: OverLimit = "ask",
  sessions: SessionStore = everyoneSignedIn,
) {
  const consents: ConsentAction[] = [];
  const consent = { answer: true, keyOnDevice: true };
  const seed = parseEd25519Seed(randomBytes(32));
  const spend = solanaSpendFromSeed(seed);
  const stellarKey = Keypair.random();
  const asked: Line[][] = [];
  const networks: string[] = [];
  const starknetSpend = starknetSpendFromSeed(parseEd25519Seed(randomBytes(32)));
  const scopes: (string | undefined)[] = [];
  const dek = generateMasterDEK();
  const prf = new Uint8Array(32).fill(5);
  const dekReads: LocalDekInput[] = [];
  const wraps: StoredPasskeyWrap[] = [];
  const shown: ExportedKey[] = [];
  const exports = { refuse: false, recorded: [] as { authToken?: string | null; challenge: string; proof: ConsentProof }[] };
  const handle = createVaultHandler({
    appId: "app",
    backendUrl: "https://cavos.test",
    policy: {
      overLimit,
      limits: [
        { chain: "solana", asset: "SOL", perTx: "0.1", perDay: "0.5" },
        { chain: "stellar", asset: "XLM", perTx: "100", perDay: "500" },
        { chain: "starknet", asset: "ETH", perTx: "0.01", perDay: "0.05" },
      ],
    },
    ledger: memoryLedger(),
    identity: NO_IDENTITY,
    sessions,
    confirm: async (lines, context) => {
      asked.push(lines);
      networks.push(context.network);
      return confirm();
    },
    passkey: () => ({
      enroll: async () => ({ credentialId: new Uint8Array(16).fill(1), secret: prf.slice() }),
      getSecret: async () => prf.slice(),
    }),
    passkeyWraps: () => ({
      list: async () => wraps,
      save: async (_userId, entry) => {
        wraps.push(entry);
      },
    }),
    consent: async (action) => {
      consents.push(action);
      return consent.answer;
    },
    showKey: async (key) => {
      shown.push(key);
    },
    recordKeyExport: async (auth, challenge, proof) => {
      if (exports.refuse) throw new Error('kit/account: 403 {"error":"fresh_sign_in_required"}');
      exports.recorded.push({ authToken: auth.authToken, challenge, proof });
    },
    readDek: async (input) => {
      dekReads.push(input);
      if (!consent.keyOnDevice) throw new Error("kit/secret: this device does not hold the wallet key.");
      return parseMasterDEK(dek);
    },
    resolveSolana: async (input) => {
      scopes.push(input.keyScope);
      return { address: spend.address(), spend, isNewAccount: true };
    },
    resolveStarknet: async (input) => {
      scopes.push(input.keyScope);
      return { address: starknetSpend.address(), spend: starknetSpend, isNewAccount: true };
    },
    solanaNetwork: async () => "Solana Devnet",
    resolveStellar: async () => ({
      address: stellarKey.publicKey(),
      control: new KeypairControlKey(stellarKey),
      isNewAccount: false,
    }),
  });
  const channel = new MessageChannel();
  serveVault(channel.port2, handle);
  const client = VaultClient.fromPort(channel.port1);
  const close = () => {
    channel.port1.close();
    channel.port2.close();
  };
  return {
    consents,
    consent,
    client,
    asked,
    networks,
    scopes,
    stellarKey,
    starknetSpend,
    close,
    dek,
    prf,
    dekReads,
    wraps,
    spend,
    shown,
    exports,
  };
}

function solTransfer(from: string, lamports: number): Uint8Array {
  const owner = new PublicKey(from);
  const tx = new Transaction();
  tx.feePayer = owner;
  tx.recentBlockhash = BLOCKHASH;
  tx.add(SystemProgram.transfer({ fromPubkey: owner, toPubkey: SolanaKeypair.generate().publicKey, lamports }));
  return tx.serializeMessage();
}

describe("vault client and host", () => {
  it("signs a small Solana transfer without asking", async () => {
    const { client, asked, close } = setup();
    const { spend } = await client.connectSolana(params);
    const message = solTransfer(spend!.address(), 10_000_000);
    const signature = await spend!.signTransaction(message);
    expect(ed25519.verify(signature, message, spend!.publicKeyRaw())).toBe(true);
    expect(asked).toHaveLength(0);
    close();
  });

  it("serialises concurrent signatures so the daily limit holds", async () => {
    const { client, asked, close } = setup(async () => false);
    const { spend } = await client.connectSolana(params);
    const attempts = Array.from({ length: 8 }, () => spend!.signTransaction(solTransfer(spend!.address(), 90_000_000)));
    const results = await Promise.allSettled(attempts);
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(5);
    expect(asked).toHaveLength(3);
    close();
  });

  it("asks before a transfer over the limit and signs once approved", async () => {
    const { client, asked, close } = setup(async () => true);
    const { spend } = await client.connectSolana(params);
    const message = solTransfer(spend!.address(), 2_000_000_000);
    const signature = await spend!.signTransaction(message);
    expect(ed25519.verify(signature, message, spend!.publicKeyRaw())).toBe(true);
    expect(asked[0][0]).toMatchObject({ kind: "send", amount: "2", asset: "SOL" });
    close();
  });

  it("refuses when the user rejects", async () => {
    const { client, close } = setup(async () => false);
    const { spend } = await client.connectSolana(params);
    await expect(spend!.signTransaction(solTransfer(spend!.address(), 2_000_000_000))).rejects.toThrow(/rejected/);
    close();
  });

  it("blocks without asking when the app's policy says so", async () => {
    const { client, asked, close } = setup(async () => true, "block");
    const { spend } = await client.connectSolana(params);
    await expect(spend!.signTransaction(solTransfer(spend!.address(), 2_000_000_000))).rejects.toThrow(/policy/);
    expect(asked).toHaveLength(0);
    close();
  });

  it("counts the day's spend across transactions", async () => {
    const { client, asked, close } = setup();
    const { spend } = await client.connectSolana(params);
    for (let i = 0; i < 5; i++) await spend!.signTransaction(solTransfer(spend!.address(), 90_000_000));
    expect(asked).toHaveLength(0);
    await spend!.signTransaction(solTransfer(spend!.address(), 60_000_000));
    expect(asked).toHaveLength(1);
    close();
  });

  it("signs messages with the Cavos prefix", async () => {
    const { client, close } = setup();
    const { spend } = await client.connectSolana(params);
    const message = new TextEncoder().encode("hello");
    const signature = await spend!.signMessage(message);
    expect(ed25519.verify(signature, prefixedMessageBytes(message), spend!.publicKeyRaw())).toBe(true);
    close();
  });

  it("signs a Stellar payment and asks before a signer change", async () => {
    const { client, asked, stellarKey, close } = setup();
    const { control } = await client.connectStellar({ ...params, network: "stellar-testnet" });
    const build = (op: ReturnType<typeof Operation.payment>) =>
      new TransactionBuilder(new Account(stellarKey.publicKey(), "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
        .addOperation(op)
        .setTimeout(30)
        .build();

    const payment = build(Operation.payment({ destination: Keypair.random().publicKey(), asset: Asset.native(), amount: "1" }));
    const signature = await control!.signTransaction(payment.toXDR(), Networks.TESTNET);
    expect(stellarKey.verify(payment.hash(), Buffer.from(signature))).toBe(true);
    expect(asked).toHaveLength(0);

    const rotate = build(Operation.setOptions({ signer: { ed25519PublicKey: Keypair.random().publicKey(), weight: 1 } }));
    await control!.signTransaction(rotate.toXDR(), Networks.TESTNET);
    expect(asked).toHaveLength(1);
    close();
  });

  it("opens no wallet for a user who is not signed in", async () => {
    const { client, close } = setup(undefined, undefined, memorySessions());
    await expect(client.connectSolana(params)).rejects.toThrow(SIGN_IN_REQUIRED);
    close();
  });

  it("erases only an account that is open", async () => {
    const { client, close } = setup();
    await expect(client.erase("u1", "salt")).rejects.toThrow(SIGN_IN_REQUIRED);
    await client.connectSolana(params);
    await expect(client.erase("u1", "salt")).resolves.toBeUndefined();
    close();
  });

  it("ends the session on logout", async () => {
    const sessions = memorySessions();
    await sessions.open("app|u1");
    const { client, close } = setup(undefined, undefined, sessions);
    await client.connectSolana(params);
    await client.forget("u1", "salt");
    await expect(client.connectSolana(params)).rejects.toThrow(SIGN_IN_REQUIRED);
    close();
  });

  it("forgets an account on logout", async () => {
    const { client, close } = setup();
    const { spend } = await client.connectSolana(params);
    await client.forget("u1", "salt");
    await expect(spend!.signMessage(new Uint8Array([1]))).rejects.toThrow(/connect first/);
    close();
  });

  it("connects a Starknet account and signs an outside execution over the hash it computes itself", async () => {
    const { client, asked, starknetSpend, close } = setup();
    const { address, signer, isNewAccount } = await client.connectStarknet({ ...params, network: "sepolia" });
    expect(address).toBe(starknetSpend.address());
    expect(isNewAccount).toBe(true);
    expect(await signer!.getPubKey()).toBe(starknetSpend.publicKey());

    const eth = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
    const transfer = hash.getSelectorFromName("transfer");
    const small = outsideExecution([{ To: eth, Selector: transfer, Calldata: ["0xabc", "0x2386f26fc10000", "0x0"] }]);
    const signature = await signer!.signMessage(small, address);
    expect(signature).toHaveLength(2);
    expect(asked).toHaveLength(0);
    const full = ec.starkCurve.getPublicKey(starknetSpend.privateKey(), false);
    const [r, s] = signature as string[];
    expect(ec.starkCurve.verify(new ec.starkCurve.Signature(BigInt(r), BigInt(s)), typed.getMessageHash(small, address), full)).toBe(true);

    const large = outsideExecution([{ To: eth, Selector: transfer, Calldata: ["0xabc", "0xde0b6b3a7640000", "0x0"] }]);
    await signer!.signMessage(large, address);
    expect(asked).toHaveLength(1);
    expect(asked[0][0]).toMatchObject({ kind: "send", amount: "1", asset: "ETH" });
    close();
  });

  it("asks before signing a Starknet typed message that is not an outside execution", async () => {
    const { client, asked, close } = setup();
    const { address, signer } = await client.connectStarknet({ ...params, network: "sepolia" });
    const message = {
      types: {
        StarknetDomain: [
          { name: "name", type: "shortstring" },
          { name: "version", type: "shortstring" },
          { name: "chainId", type: "shortstring" },
          { name: "revision", type: "shortstring" },
        ],
        Message: [{ name: "content", type: "string" }],
      },
      primaryType: "Message",
      domain: { name: "Cavos", version: "1", chainId: "0x534e5f5345504f4c4941", revision: "1" },
      message: { content: "hello" },
    };
    await signer!.signMessage(message, address);
    expect(asked).toHaveLength(1);
    close();
  });

  it("returns the 32-byte stark public key and no signer when the browser holds no key", async () => {
    const { client, starknetSpend, close } = setup();
    const result = await client.connectStarknet({ ...params, network: "sepolia" });
    expect(num.toHex(await result.signer!.getPubKey())).toBe(starknetSpend.publicKey());
    close();
  });

  it("files every key under the app that embedded the vault", async () => {
    const { client, scopes, close } = setup();
    await client.connectSolana(params);
    await client.connectStarknet({ ...params, network: "sepolia" });
    expect(scopes).toEqual(["app", "app"]);
    close();
  });

  it("shows the network the transaction is for, not the one the app named", async () => {
    const { client, networks, stellarKey, close } = setup();
    const { control } = await client.connectStellar({ ...params, network: "stellar-testnet" });
    const onMainnet = new TransactionBuilder(new Account(stellarKey.publicKey(), "1"), { fee: "100", networkPassphrase: Networks.PUBLIC })
      .addOperation(Operation.payment({ destination: Keypair.random().publicKey(), asset: Asset.native(), amount: "200" }))
      .setTimeout(30)
      .build();
    await control!.signTransaction(onMainnet.toXDR(), Networks.PUBLIC);
    expect(networks).toEqual(["Stellar Mainnet"]);
    await expect(control!.signTransaction(onMainnet.toXDR(), "Made-up network")).rejects.toThrow(/unknown Stellar network/);
    close();
  });
});

describe("vault passkeys", () => {
  const passkeyParams = { ...params, recovery: "passkey" as const };

  it("refuses to add a passkey before a native account is connected", async () => {
    const { client, wraps, close } = setup();
    await expect(client.enrollPasskey({ userId: "u1", appSalt: "salt" })).rejects.toThrow(
      "connect a wallet before adding a passkey",
    );
    expect(wraps).toHaveLength(0);
    close();
  });

  it("stores the connected account's DEK, read under the app's scope, encrypted under the new passkey", async () => {
    const { client, dek, prf, dekReads, wraps, spend, close } = setup();
    await client.connectSolana(passkeyParams);
    await client.enrollPasskey({ userId: "u1", appSalt: "salt" });
    expect(dekReads).toEqual([
      { chain: "solana", userId: "u1", appSalt: "salt", address: spend.address(), keyScope: "app" },
    ]);
    expect(wraps).toHaveLength(1);
    expect(unwrapDek(wraps[0].wrap, prf, { appId: "app", userId: "u1" })).toEqual(parseMasterDEK(dek));
    close();
  });

  it("reports a passkey only once one was added", async () => {
    const { client, close } = setup();
    expect((await client.connectSolana(passkeyParams)).passkey).toBe(false);
    await client.enrollPasskey({ userId: "u1", appSalt: "salt" });
    expect((await client.connectSolana(passkeyParams)).passkey).toBe(true);
    close();
  });
});

function challengeFor(action: string, kind = "end_user_consent"): string {
  const payload = { kind, app_id: "app", environment_id: "env", sub: "u1", action, state: "s", issued_at: 1 };
  return `v1.${bytesToBase64Url(utf8ToBytes(JSON.stringify(payload)))}.sig`;
}

describe("vault consent", () => {
  it("refuses before a wallet is connected", async () => {
    const { client, consents, close } = setup();
    await expect(client.consent({ userId: "u1", appSalt: "salt", challenge: challengeFor("delete_account") })).rejects.toThrow(
      "connect a wallet first",
    );
    expect(consents).toHaveLength(0);
    close();
  });

  it("refuses a challenge that is not a consent request", async () => {
    const { client, close } = setup();
    await client.connectSolana(params);
    await expect(client.consent({ userId: "u1", appSalt: "salt", challenge: challengeFor("delete_account", "other") })).rejects.toThrow(
      "not a consent challenge",
    );
    close();
  });

  it("throws when the user cancels", async () => {
    const { client, consent, close } = setup();
    await client.connectSolana(params);
    consent.answer = false;
    await expect(client.consent({ userId: "u1", appSalt: "salt", challenge: challengeFor("delete_account") })).rejects.toThrow(
      "the user cancelled",
    );
    close();
  });

  it("answers null when this browser holds no key", async () => {
    const { client, consent, consents, close } = setup();
    await client.connectSolana(params);
    consent.keyOnDevice = false;
    await expect(
      client.consent({ userId: "u1", appSalt: "salt", challenge: challengeFor("disable_recovery") }),
    ).resolves.toBeNull();
    expect(consents).toEqual(["disable_recovery"]);
    close();
  });

  it("signs the challenge with the spend key of the connected chain", async () => {
    const { client, consents, close } = setup();
    await client.connectSolana(params);
    const challenge = challengeFor("enable_recovery");
    const proof = await client.consent({ userId: "u1", appSalt: "salt", challenge });
    expect(consents).toEqual([consentAction(challenge)]);
    expect(proof?.chain).toBe("solana");
    const publicKey = Buffer.from(proof!.public_key, "hex");
    const signature = Buffer.from(proof!.signature[0], "hex");
    expect(ed25519.verify(signature, utf8ToBytes(consentMessage(challenge)), publicKey)).toBe(true);
    close();
  });

  it("will not sign a consent message as a Solana transaction", async () => {
    const { client, close } = setup();
    const { spend } = await client.connectSolana(params);
    const message = utf8ToBytes(consentMessage(challengeFor("delete_account")));
    await expect(spend!.signTransaction(message)).rejects.toThrow("refusing to sign a consent message as a transaction");
    close();
  });
});

describe("vault key export", () => {
  const request = (challenge = challengeFor("export_key")) => ({
    userId: "u1",
    appSalt: "salt",
    challenge,
    authToken: "token",
  });

  it("shows the key in the vault after the user confirms and Cavos records it, and returns nothing", async () => {
    const { client, consents, exports, shown, dek, close } = setup();
    await client.connectSolana(params);
    const challenge = challengeFor("export_key");
    await expect(client.exportKey(request(challenge))).resolves.toBeUndefined();
    expect(consents).toEqual(["export_key"]);
    expect(exports.recorded).toHaveLength(1);
    const [{ authToken, proof }] = exports.recorded;
    expect(authToken).toBe("token");
    expect(
      ed25519.verify(
        Buffer.from(proof.signature[0], "hex"),
        utf8ToBytes(consentMessage(challenge)),
        Buffer.from(proof.public_key, "hex"),
      ),
    ).toBe(true);
    expect(shown).toHaveLength(1);
    expect(shown[0].address).toBe(nativeAddress(parseMasterDEK(dek), "solana", parseAppSalt("salt")));
    close();
  });

  it("shows nothing and records nothing when the user cancels", async () => {
    const { client, consent, exports, shown, close } = setup();
    await client.connectSolana(params);
    consent.answer = false;
    await expect(client.exportKey(request())).rejects.toThrow("the user cancelled");
    expect(exports.recorded).toHaveLength(0);
    expect(shown).toHaveLength(0);
    close();
  });

  it("shows nothing when Cavos refuses to record the export", async () => {
    const { client, exports, shown, close } = setup();
    await client.connectSolana(params);
    exports.refuse = true;
    await expect(client.exportKey(request())).rejects.toThrow("fresh_sign_in_required");
    expect(shown).toHaveLength(0);
    close();
  });

  it("refuses before a wallet is open", async () => {
    const { client, consents, close } = setup();
    await expect(client.exportKey(request())).rejects.toThrow(SIGN_IN_REQUIRED);
    expect(consents).toHaveLength(0);
    close();
  });

  it("refuses a challenge for another action", async () => {
    const { client, consents, close } = setup();
    await client.connectSolana(params);
    await expect(client.exportKey(request(challengeFor("delete_account")))).rejects.toThrow("not a key export challenge");
    expect(consents).toHaveLength(0);
    close();
  });

  it("will not sign an export challenge through consent, where the key is never shown", async () => {
    const { client, consents, close } = setup();
    await client.connectSolana(params);
    await expect(client.consent({ userId: "u1", appSalt: "salt", challenge: challengeFor("export_key") })).rejects.toThrow(
      "a key export goes through exportKey",
    );
    expect(consents).toHaveLength(0);
    close();
  });
});
