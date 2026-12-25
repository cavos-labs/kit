import {
  ComputeBudgetProgram,
  Keypair as SolanaKeypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import {
  Account,
  Address,
  Asset,
  Keypair,
  Memo,
  MuxedAccount,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  hash,
  nativeToScVal,
  xdr,
} from "@stellar/stellar-sdk";
import type { VaultPolicy } from "./limits";
import { evaluate, type ParsedTx } from "./policy";
import { parseSolanaMessage } from "./parseSolana";
import { parseStellarAuthEntry, parseStellarTransaction } from "./parseStellar";

const BLOCKHASH = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
const USDC_DEVNET = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
const TOKEN_PROGRAM = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

const none = new Map<string, bigint>();

function solanaMessage(payer: PublicKey, ...ixs: TransactionInstruction[]): Uint8Array {
  const tx = new Transaction();
  tx.feePayer = payer;
  tx.recentBlockhash = BLOCKHASH;
  tx.add(...ixs);
  return tx.serializeMessage();
}

function transferChecked(owner: PublicKey, mint: string, amount: bigint): TransactionInstruction {
  const data = Buffer.alloc(10);
  data[0] = 12;
  data.writeBigUInt64LE(amount, 1);
  data[9] = 6;
  return new TransactionInstruction({
    programId: TOKEN_PROGRAM,
    keys: [
      { pubkey: SolanaKeypair.generate().publicKey, isSigner: false, isWritable: true },
      { pubkey: new PublicKey(mint), isSigner: false, isWritable: false },
      { pubkey: SolanaKeypair.generate().publicKey, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function stellarTx(source: string, ...ops: xdr.Operation[]): string {
  const builder = new TransactionBuilder(new Account(source, "1"), { fee: "100", networkPassphrase: Networks.TESTNET });
  for (const op of ops) builder.addOperation(op);
  return builder.setTimeout(30).build().toXDR();
}

describe("evaluate", () => {
  const policy: VaultPolicy = {
    overLimit: "ask",
    limits: [{ chain: "solana", asset: "SOL", perTx: "0.1", perDay: "0.5" }],
  };
  const sol = (lamports: bigint) => ({ asset: "SOL", amount: lamports, decimals: 9 });
  const parsed = (spends: ParsedTx["spends"], flagged = false): ParsedTx => ({ chain: "solana", spends, lines: [], flagged });

  it("never applies one chain's limit to another", () => {
    const eth: VaultPolicy = { overLimit: "ask", limits: [{ chain: "starknet", asset: "ETH", perTx: "1", perDay: "1" }] };
    const spend = { spends: [{ asset: "ETH", amount: 1n, decimals: 18 }], lines: [], flagged: false };
    expect(evaluate({ chain: "starknet", ...spend }, none, eth)).toBe("sign");
    expect(evaluate({ chain: "solana", ...spend }, none, eth)).toBe("confirm");
  });

  it("signs a spend inside the per-transaction and daily limits", () => {
    expect(evaluate(parsed([sol(50_000_000n)]), none, policy)).toBe("sign");
  });

  it("asks above the per-transaction limit", () => {
    expect(evaluate(parsed([sol(100_000_001n)]), none, policy)).toBe("confirm");
  });

  it("adds up spends of the same asset within one transaction", () => {
    expect(evaluate(parsed([sol(60_000_000n), sol(60_000_000n)]), none, policy)).toBe("confirm");
  });

  it("asks once the day's total would pass the daily limit", () => {
    expect(evaluate(parsed([sol(60_000_000n)]), new Map([["SOL", 450_000_000n]]), policy)).toBe("confirm");
  });

  it("asks for an asset the app did not list", () => {
    expect(evaluate(parsed([{ asset: "SCAM", amount: 1n, decimals: 6 }]), none, policy)).toBe("confirm");
  });

  it("asks whenever the parser flagged the transaction", () => {
    expect(evaluate(parsed([], true), none, policy)).toBe("confirm");
  });

  it("follows the app's rule for anything over the limit", () => {
    const over = parsed([sol(1_000_000_000n)]);
    expect(evaluate(over, none, { ...policy, overLimit: "block" })).toBe("block");
    expect(evaluate(over, none, { ...policy, overLimit: "sign" })).toBe("sign");
  });

  it("reads limits in the token's own decimals", () => {
    const usdc: VaultPolicy = { overLimit: "ask", limits: [{ chain: "solana", asset: "MINT", perTx: "25", perDay: "100" }] };
    expect(evaluate(parsed([{ asset: "MINT", amount: 25_000_000n, decimals: 6 }]), none, usdc)).toBe("sign");
    expect(evaluate(parsed([{ asset: "MINT", amount: 25_000_001n, decimals: 6 }]), none, usdc)).toBe("confirm");
  });
});

describe("parseSolanaMessage", () => {
  const owner = SolanaKeypair.generate().publicKey;
  const account = owner.toBase58();

  it("reads a SOL transfer from the account", () => {
    const to = SolanaKeypair.generate().publicKey;
    const parsed = parseSolanaMessage(
      solanaMessage(owner, SystemProgram.transfer({ fromPubkey: owner, toPubkey: to, lamports: 1_500_000_000 })),
      account,
    );
    expect(parsed.spends).toEqual([
      { asset: "SOL", amount: 1_500_000_000n, decimals: 9 },
      { asset: "SOL", amount: 5_000n, decimals: 9 },
    ]);
    expect(parsed.flagged).toBe(false);
    expect(parsed.lines).toEqual([{ kind: "send", amount: "1.5", asset: "SOL", to: to.toBase58() }]);
  });

  it("reads a token transferChecked signed by the account", () => {
    const parsed = parseSolanaMessage(solanaMessage(owner, transferChecked(owner, USDC_DEVNET, 2_000_000n)), account);
    expect(parsed.spends).toContainEqual({ asset: USDC_DEVNET, amount: 2_000_000n, decimals: 6 });
    expect(parsed.lines[0]).toMatchObject({ kind: "send", amount: "2", asset: "USDC" });
    expect(parsed.flagged).toBe(false);
  });

  it("ignores a transfer into the account", () => {
    const from = SolanaKeypair.generate().publicKey;
    const parsed = parseSolanaMessage(
      solanaMessage(from, SystemProgram.transfer({ fromPubkey: from, toPubkey: owner, lamports: 1 })),
      account,
    );
    expect(parsed.spends).toEqual([]);
    expect(parsed.flagged).toBe(false);
  });

  it("flags an unknown program that touches the account", () => {
    const ix = new TransactionInstruction({
      programId: SolanaKeypair.generate().publicKey,
      keys: [{ pubkey: owner, isSigner: true, isWritable: true }],
      data: Buffer.from([1]),
    });
    expect(parseSolanaMessage(solanaMessage(owner, ix), account).flagged).toBe(true);
  });

  it("flags a system instruction other than a transfer, such as assign", () => {
    const ix = SystemProgram.assign({ accountPubkey: owner, programId: SolanaKeypair.generate().publicKey });
    expect(parseSolanaMessage(solanaMessage(owner, ix), account)).toMatchObject({
      flagged: true,
      lines: [{ text: "Hand this account over to a program" }],
    });
  });

  it("names a token approval and who gets it", () => {
    const [source, thief] = [0, 1].map(() => SolanaKeypair.generate().publicKey);
    const ix = new TransactionInstruction({
      programId: TOKEN_PROGRAM,
      keys: [
        { pubkey: source, isSigner: false, isWritable: true },
        { pubkey: thief, isSigner: false, isWritable: false },
        { pubkey: owner, isSigner: true, isWritable: false },
      ],
      data: Buffer.from([4, 255, 255, 255, 255, 255, 255, 255, 255]),
    });
    expect(parseSolanaMessage(solanaMessage(owner, ix), account).lines).toEqual([
      { kind: "action", text: "Let another address spend your tokens", target: thief.toBase58() },
    ]);
  });

  it("counts the fee, priority fee included, when the account pays it", () => {
    const price = ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1_000_000_000 });
    const limit = ComputeBudgetProgram.setComputeUnitLimit({ units: 200_000 });
    const to = SolanaKeypair.generate().publicKey;
    const parsed = parseSolanaMessage(
      solanaMessage(owner, limit, price, SystemProgram.transfer({ fromPubkey: owner, toPubkey: to, lamports: 1 })),
      account,
    );
    expect(parsed.spends).toContainEqual({ asset: "SOL", amount: 200_005_000n, decimals: 9 });
  });

  it("flags the account in a role the parser does not know", () => {
    const hooked = transferChecked(SolanaKeypair.generate().publicKey, USDC_DEVNET, 1n);
    hooked.keys.push({ pubkey: owner, isSigner: true, isWritable: true });
    const payer = SolanaKeypair.generate().publicKey;
    expect(parseSolanaMessage(solanaMessage(payer, hooked), account).flagged).toBe(true);
  });

  it("counts the rent of a token account the account pays for", () => {
    const ix = new TransactionInstruction({
      programId: new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"),
      keys: [
        { pubkey: owner, isSigner: true, isWritable: true },
        { pubkey: SolanaKeypair.generate().publicKey, isSigner: false, isWritable: true },
        { pubkey: owner, isSigner: false, isWritable: false },
        { pubkey: new PublicKey(USDC_DEVNET), isSigner: false, isWritable: false },
      ],
      data: Buffer.from([1]),
    });
    const parsed = parseSolanaMessage(solanaMessage(owner, ix), account);
    expect(parsed.flagged).toBe(false);
    expect(parsed.spends).toContainEqual({ asset: "SOL", amount: 2_039_280n, decimals: 9 });
  });

  it("flags bytes that are not a message", () => {
    expect(parseSolanaMessage(new Uint8Array([1, 2, 3]), account).flagged).toBe(true);
  });
});

describe("parseStellarTransaction", () => {
  const account = Keypair.random().publicKey();
  const other = Keypair.random().publicKey();

  it("reads an XLM payment from the account", () => {
    const envelope = stellarTx(account, Operation.payment({ destination: other, asset: Asset.native(), amount: "12.5" }));
    const parsed = parseStellarTransaction(envelope, Networks.TESTNET, account);
    expect(parsed.spends).toEqual([{ asset: "XLM", amount: 125_000_000n, decimals: 7 }]);
    expect(parsed.lines).toEqual([{ kind: "send", amount: "12.5", asset: "XLM", to: other }]);
    expect(parsed.flagged).toBe(false);
  });

  it("names issued assets by code and issuer", () => {
    const usdc = new Asset("USDC", other);
    const envelope = stellarTx(account, Operation.payment({ destination: other, asset: usdc, amount: "1" }));
    expect(parseStellarTransaction(envelope, Networks.TESTNET, account).spends).toEqual([
      { asset: `USDC:${other}`, amount: 10_000_000n, decimals: 7 },
    ]);
  });

  it("always asks before changing signers", () => {
    const envelope = stellarTx(account, Operation.setOptions({ signer: { ed25519PublicKey: other, weight: 1 } }));
    expect(parseStellarTransaction(envelope, Networks.TESTNET, account).flagged).toBe(true);
  });

  it("always asks before merging the account away", () => {
    const envelope = stellarTx(account, Operation.accountMerge({ destination: other }));
    expect(parseStellarTransaction(envelope, Networks.TESTNET, account).flagged).toBe(true);
  });

  it("always asks before moving the sequence number, which can lock the account for good", () => {
    const envelope = stellarTx(account, Operation.bumpSequence({ bumpTo: "9223372036854775807" }));
    expect(parseStellarTransaction(envelope, Networks.TESTNET, account).flagged).toBe(true);
  });

  describe("with a muxed address of the account as the source", () => {
    const muxedAccount = () => new MuxedAccount(new Account(account, "1"), "7");
    const muxed = muxedAccount().accountId();
    const payment = (source?: string) =>
      Operation.payment({ destination: other, asset: Asset.native(), amount: "9000", ...(source ? { source } : {}) });

    it("counts a payment the operation sources", () => {
      const parsed = parseStellarTransaction(stellarTx(account, payment(muxed)), Networks.TESTNET, account);
      expect(parsed.spends).toEqual([{ asset: "XLM", amount: 90_000_000_000n, decimals: 7 }]);
    });

    it("counts a payment the transaction sources", () => {
      const envelope = new TransactionBuilder(muxedAccount(), { fee: "100", networkPassphrase: Networks.TESTNET })
        .addOperation(payment())
        .setTimeout(30)
        .build()
        .toXDR();
      const parsed = parseStellarTransaction(envelope, Networks.TESTNET, account);
      expect(parsed.spends).toEqual([{ asset: "XLM", amount: 90_000_000_000n, decimals: 7 }]);
    });

    it("asks before changing signers or merging the account away", () => {
      const takeover = Operation.setOptions({ signer: { ed25519PublicKey: other, weight: 255 }, masterWeight: 0, source: muxed });
      const merge = Operation.accountMerge({ destination: other, source: muxed });
      for (const op of [takeover, merge]) {
        expect(parseStellarTransaction(stellarTx(account, op), Networks.TESTNET, account).flagged).toBe(true);
      }
    });

    it("asks before paying the fee of another transaction", () => {
      const inner = TransactionBuilder.fromXDR(stellarTx(other, payment()), Networks.TESTNET);
      const bump = TransactionBuilder.buildFeeBumpTransaction(muxed, "200", inner as never, Networks.TESTNET);
      expect(parseStellarTransaction(bump.toXDR(), Networks.TESTNET, account).flagged).toBe(true);
    });
  });

  it("asks before signing in to another service or touching data that is not the kit's", () => {
    const read = (sequence: string, name: string, value: string | null) =>
      parseStellarTransaction(
        new TransactionBuilder(new Account(account, sequence), { fee: "100", networkPassphrase: Networks.TESTNET })
          .addOperation(Operation.manageData({ name, value }))
          .setTimeout(30)
          .build()
          .toXDR(),
        Networks.TESTNET,
        account,
      );
    const signIn = read("-1", "anchor.example auth", "nonce");
    expect(signIn).toMatchObject({ flagged: true, lines: [{ text: "Sign in to anchor.example" }] });
    expect(read("1", "profile", "x").flagged).toBe(true);
    expect(read("1", "cv:m", null).flagged).toBe(true);
  });

  it("counts a large fee as spent, and shows the memo and where a merge goes", () => {
    const build = (fee: string, op: xdr.Operation) =>
      new TransactionBuilder(new Account(account, "1"), { fee, networkPassphrase: Networks.TESTNET })
        .addOperation(op)
        .addMemo(Memo.text("deposit 7"))
        .setTimeout(30)
        .build()
        .toXDR();
    const pay = Operation.payment({ destination: other, asset: Asset.native(), amount: "1" });
    const parsed = parseStellarTransaction(build("50000000", pay), Networks.TESTNET, account);
    expect(parsed.spends).toContainEqual({ asset: "XLM", amount: 50_000_000n, decimals: 7 });
    expect(parsed.fee).toEqual({ amount: "5", asset: "XLM" });
    expect(parsed.lines).toContainEqual({ kind: "action", text: 'With the memo "deposit 7"' });
    const merge = parseStellarTransaction(build("100", Operation.accountMerge({ destination: other })), Networks.TESTNET, account);
    expect(merge.lines[0]).toMatchObject({ target: other });
  });

  it("shows the calls a contract call authorises below it", () => {
    const [outer, token] = [8, 9].map((fill) => StrKey.encodeContract(Buffer.alloc(32, fill)));
    const invocation = (contract: string, functionName: string, args: xdr.ScVal[], subInvocations: xdr.SorobanAuthorizedInvocation[]) =>
      new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({ contractAddress: Address.fromString(contract).toScAddress(), functionName, args }),
        ),
        subInvocations,
      });
    const transfer = invocation(token, "transfer", [Address.fromString(other).toScVal(), nativeToScVal(10n ** 12n, { type: "i128" })], []);
    const auth = [
      new xdr.SorobanAuthorizationEntry({
        credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
        rootInvocation: invocation(outer, "claim_reward", [], [transfer]),
      }),
    ];
    const envelope = stellarTx(account, Operation.invokeContractFunction({ contract: outer, function: "claim_reward", args: [], auth }));
    expect(parseStellarTransaction(envelope, Networks.TESTNET, account).lines).toEqual([
      { kind: "action", text: "Call claim_reward", target: outer },
      { kind: "action", text: `Call transfer with ${other}, 1000000000000`, target: token },
    ]);
  });

  it("lets account setup through", () => {
    const envelope = stellarTx(
      account,
      Operation.changeTrust({ asset: new Asset("USDC", other) }),
      Operation.manageData({ name: "cv:m", value: "1" }),
    );
    const parsed = parseStellarTransaction(envelope, Networks.TESTNET, account);
    expect(parsed.flagged).toBe(false);
    expect(parsed.spends).toEqual([]);
  });

  it("skips operations sourced from another account, like a sponsor's", () => {
    const envelope = stellarTx(
      other,
      Operation.beginSponsoringFutureReserves({ sponsoredId: account }),
      Operation.createAccount({ destination: account, startingBalance: "0" }),
      Operation.endSponsoringFutureReserves({ source: account }),
    );
    const parsed = parseStellarTransaction(envelope, Networks.TESTNET, account);
    expect(parsed.flagged).toBe(false);
    expect(parsed.spends).toEqual([]);
  });

  it("reads the inner transaction of a fee bump", () => {
    const inner = TransactionBuilder.fromXDR(
      stellarTx(account, Operation.payment({ destination: other, asset: Asset.native(), amount: "1" })),
      Networks.TESTNET,
    );
    const bump = TransactionBuilder.buildFeeBumpTransaction(other, "200", inner as never, Networks.TESTNET);
    expect(parseStellarTransaction(bump.toXDR(), Networks.TESTNET, account).spends).toEqual([
      { asset: "XLM", amount: 10_000_000n, decimals: 7 },
    ]);
  });
});

describe("parseStellarAuthEntry", () => {
  const contract = StrKey.encodeContract(Buffer.alloc(32, 7));

  function preimage(): Uint8Array {
    const invocation = new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(contract).toScAddress(),
          functionName: "release_funds",
          args: [],
        }),
      ),
      subInvocations: [],
    });
    return new Uint8Array(
      xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
        new xdr.HashIdPreimageSorobanAuthorization({
          networkId: hash(Buffer.from(Networks.TESTNET)),
          nonce: xdr.Int64.fromString("1"),
          signatureExpirationLedger: 100,
          invocation,
        }),
      ).toXDR(),
    );
  }

  it("names the contract and method it would authorise", () => {
    const parsed = parseStellarAuthEntry(preimage());
    expect(parsed.flagged).toBe(true);
    expect(parsed.lines[0]).toEqual({ kind: "action", text: "Call release_funds", target: contract });
  });
});
