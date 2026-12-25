import { EVM_NETWORKS, evmExplorerTxUrl, evmNetwork } from "./networks";

describe("EVM networks", () => {
  it("has one well-formed entry per chain id and name", () => {
    expect(new Set(EVM_NETWORKS.map((n) => n.id)).size).toBe(EVM_NETWORKS.length);
    expect(new Set(EVM_NETWORKS.map((n) => n.name)).size).toBe(EVM_NETWORKS.length);
    for (const { id, name, symbol, rpcUrl, explorer } of EVM_NETWORKS) {
      expect(Number.isSafeInteger(id) && id > 0).toBe(true);
      expect(name && symbol).toBeTruthy();
      for (const url of [rpcUrl, ...(explorer ? [explorer] : [])]) expect(url).toMatch(/^https:\/\/\S*[^/]$/);
    }
  });

  it("covers Ethereum to Ink, with testnets marked", () => {
    expect(evmNetwork(1)).toMatchObject({ name: "Ethereum", symbol: "ETH" });
    expect(evmNetwork(57073).name).toBe("Ink");
    expect(evmNetwork(84532).testnet).toBe(true);
    expect(EVM_NETWORKS.filter((n) => !n.testnet)).toHaveLength(51);
    for (const n of EVM_NETWORKS) if (/testnet|sepolia/i.test(n.name)) expect(n.testnet).toBe(true);
  });

  it("refuses a network it does not know", () => {
    for (const id of [0, -1, 1.5, NaN, 999_999, "1" as unknown as number]) expect(() => evmNetwork(id)).toThrow("not a supported network");
  });

  it("links to a transaction", () => {
    expect(evmExplorerTxUrl(8453, "0xabc")).toBe("https://basescan.org/tx/0xabc");
  });
});
