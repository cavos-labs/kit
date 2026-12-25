import "fake-indexeddb/auto";
import { Cavos } from "./Cavos";
import { CavosEvm } from "./chains/evm/CavosEvm";
import { CavosSolana } from "./chains/solana/CavosSolana";

describe("a session where one chain cannot open", () => {
  const options = { chains: ["solana", "evm"], network: "testnet", identity: { userId: "u" }, appSalt: "s" } as Parameters<typeof Cavos.connect>[0];
  const solana = { chain: "solana", address: "sol", status: "ready" } as unknown as CavosSolana;

  beforeEach(() => {
    jest.spyOn(console, "warn").mockImplementation(() => undefined);
    jest.spyOn(CavosSolana, "connect").mockResolvedValue(solana);
    jest.spyOn(CavosEvm, "connect").mockRejectedValue(new Error("sign in again"));
  });
  afterEach(() => jest.restoreAllMocks());

  it("opens the others and says why that one is missing", async () => {
    const session = await Cavos.connect(options);
    expect(session.chains).toEqual(["solana"]);
    expect(session.chainAddress("solana")).toBe("sol");
    expect(() => session.wallet("evm")).toThrow("sign in again");
  });

  it("fails when it is the default chain", async () => {
    await expect(Cavos.connect({ ...options, defaultChain: "evm" })).rejects.toThrow("sign in again");
  });
});
