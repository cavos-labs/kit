import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { privateKeyToAccount } from "viem/accounts";
import { evmKeyFromSeed } from "./keys";
import { evmSpendFromKey } from "./spend";

describe("EVM signer", () => {
  it("gives the same bytes as viem for random transactions, messages and typed data", async () => {
    for (let i = 0; i < 40; i++) {
      const key = evmKeyFromSeed(randomBytes(32));
      const viem = privateKeyToAccount(`0x${bytesToHex(key)}`);
      const spend = evmSpendFromKey(key);
      const big = (bytes: number) => BigInt(`0x${randomBytes(bytes).toString("hex")}`);
      const request = {
        chainId: 1 + (i % 3) * 8452,
        nonce: i,
        to: viem.address,
        value: i % 4 ? big(9) : 0n,
        data: i % 2 ? `0x${randomBytes(i).toString("hex")}` : "0x",
        gas: 21_000n + big(3),
        maxFeePerGas: big(6) + 1n,
        maxPriorityFeePerGas: i % 5 ? 1n : 0n,
      } as const;
      expect(await spend.signTransaction(request)).toBe(await viem.signTransaction({ ...request, type: "eip1559" }));

      const message = randomBytes(i);
      expect(await spend.signMessage(message)).toBe(await viem.signMessage({ message: { raw: message } }));

      const data = {
        types: { EIP712Domain: [{ name: "chainId", type: "uint256" }], Note: [{ name: "text", type: "string" }, { name: "n", type: "uint256" }] },
        primaryType: "Note" as const,
        domain: { chainId: 1n },
        message: { text: `note ${i}`, n: big(20) },
      };
      expect(await spend.signTypedData(data)).toBe(await viem.signTypedData(data as never));
    }
  });

  it("keeps its own copy of the key", async () => {
    const key = evmKeyFromSeed(randomBytes(32));
    const spend = evmSpendFromKey(key);
    const before = await spend.signMessage(new Uint8Array([1]));
    key.fill(0);
    expect(await spend.signMessage(new Uint8Array([1]))).toBe(before);
  });
});
