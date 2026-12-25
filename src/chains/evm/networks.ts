/**
 * Every EVM network the kit knows. The page can choose one by chain id; it can
 * never add one or change an entry, because the vault shows and signs with
 * this data.
 *
 * Reviewed data, not copied from a library at run time: viem's list had
 * outdated chain ids for the Sonic and Fraxtal testnets when this was written.
 * `scripts/check_evm_networks.mjs` compares it with the live networks.
 */
export interface EvmNetwork {
  /** EIP-155 chain id. It is part of every signature. */
  readonly id: number;
  readonly name: string;
  /** Symbol of the asset fees are paid in. It has 18 decimals on every network here. */
  readonly symbol: string;
  readonly testnet?: true;
  /** Block explorer, without a trailing slash. */
  readonly explorer?: string;
  /** Public endpoint for development. Apps set their own for production. */
  readonly rpcUrl: string;
}

/** What a wallet is opened for: every mainnet, or every testnet. */
export type EvmEnvironment = "evm-mainnet" | "evm-testnet";

export const EVM_NATIVE_DECIMALS = 18;

export const EVM_NETWORKS: readonly EvmNetwork[] = [
  { id: 1, name: "Ethereum", symbol: "ETH", explorer: "https://etherscan.io", rpcUrl: "https://ethereum-rpc.publicnode.com" },
  { id: 8453, name: "Base", symbol: "ETH", explorer: "https://basescan.org", rpcUrl: "https://mainnet.base.org" },
  { id: 10, name: "Optimism", symbol: "ETH", explorer: "https://optimistic.etherscan.io", rpcUrl: "https://mainnet.optimism.io" },
  { id: 42161, name: "Arbitrum One", symbol: "ETH", explorer: "https://arbiscan.io", rpcUrl: "https://arb1.arbitrum.io/rpc" },
  { id: 42170, name: "Arbitrum Nova", symbol: "ETH", explorer: "https://nova.arbiscan.io", rpcUrl: "https://nova.arbitrum.io/rpc" },
  { id: 137, name: "Polygon", symbol: "POL", explorer: "https://polygonscan.com", rpcUrl: "https://polygon-bor-rpc.publicnode.com" },
  { id: 56, name: "BNB Chain", symbol: "BNB", explorer: "https://bscscan.com", rpcUrl: "https://bsc-dataseed.bnbchain.org" },
  { id: 100, name: "Gnosis", symbol: "XDAI", explorer: "https://gnosisscan.io", rpcUrl: "https://rpc.gnosischain.com" },
  { id: 130, name: "Unichain", symbol: "ETH", explorer: "https://uniscan.xyz", rpcUrl: "https://mainnet.unichain.org" },
  { id: 57073, name: "Ink", symbol: "ETH", explorer: "https://explorer.inkonchain.com", rpcUrl: "https://rpc-gel.inkonchain.com" },
  { id: 480, name: "World Chain", symbol: "ETH", explorer: "https://worldscan.org", rpcUrl: "https://worldchain-mainnet.g.alchemy.com/public" },
  { id: 59144, name: "Linea", symbol: "ETH", explorer: "https://lineascan.build", rpcUrl: "https://rpc.linea.build" },
  { id: 534352, name: "Scroll", symbol: "ETH", explorer: "https://scrollscan.com", rpcUrl: "https://rpc.scroll.io" },
  { id: 146, name: "Sonic", symbol: "S", explorer: "https://sonicscan.org", rpcUrl: "https://rpc.soniclabs.com" },
  { id: 143, name: "Monad", symbol: "MON", explorer: "https://monadscan.com", rpcUrl: "https://rpc.monad.xyz" },
  { id: 4326, name: "MegaETH", symbol: "ETH", explorer: "https://mega.etherscan.io", rpcUrl: "https://mainnet.megaeth.com/rpc" },
  { id: 8217, name: "Kaia", symbol: "KAIA", explorer: "https://kaiascan.io", rpcUrl: "https://public-en.node.kaia.io" },
  { id: 5042, name: "Arc", symbol: "USDC", rpcUrl: "https://arc.drpc.org" },
  { id: 42220, name: "Celo", symbol: "CELO", explorer: "https://celoscan.io", rpcUrl: "https://forno.celo.org" },
  { id: 80094, name: "Berachain", symbol: "BERA", explorer: "https://berascan.com", rpcUrl: "https://rpc.berachain.com" },
  { id: 34443, name: "Mode", symbol: "ETH", explorer: "https://modescan.io", rpcUrl: "https://mainnet.mode.network" },
  { id: 999, name: "HyperEVM", symbol: "HYPE", explorer: "https://hyperevmscan.io", rpcUrl: "https://rpc.hyperliquid.xyz/evm" },
  { id: 9745, name: "Plasma", symbol: "XPL", explorer: "https://plasmascan.to", rpcUrl: "https://rpc.plasma.to" },
  { id: 167000, name: "Taiko", symbol: "ETH", explorer: "https://taikoscan.io", rpcUrl: "https://rpc.mainnet.taiko.xyz" },
  { id: 2020, name: "Ronin", symbol: "RON", explorer: "https://app.roninchain.com", rpcUrl: "https://api.roninchain.com/rpc" },
  { id: 747, name: "Flow", symbol: "FLOW", explorer: "https://evm.flowscan.io", rpcUrl: "https://mainnet.evm.nodes.onflow.org" },
  { id: 33139, name: "ApeChain", symbol: "APE", explorer: "https://apescan.io", rpcUrl: "https://rpc.apechain.com/http" },
  { id: 988, name: "Stable", symbol: "USDT0", explorer: "https://stablescan.xyz", rpcUrl: "https://rpc.stable.xyz" },
  { id: 122, name: "Fuse", symbol: "FUSE", explorer: "https://explorer.fuse.io", rpcUrl: "https://rpc.fuse.io" },
  { id: 43114, name: "Avalanche", symbol: "AVAX", explorer: "https://snowtrace.io", rpcUrl: "https://api.avax.network/ext/bc/C/rpc" },
  { id: 204, name: "opBNB", symbol: "BNB", explorer: "https://opbnb.bscscan.com", rpcUrl: "https://opbnb-mainnet-rpc.bnbchain.org" },
  { id: 324, name: "ZKsync Era", symbol: "ETH", explorer: "https://explorer.zksync.io", rpcUrl: "https://mainnet.era.zksync.io" },
  { id: 252, name: "Fraxtal", symbol: "FRAX", explorer: "https://fraxscan.com", rpcUrl: "https://rpc.frax.com" },
  { id: 169, name: "Manta Pacific", symbol: "ETH", explorer: "https://pacific-explorer.manta.network", rpcUrl: "https://pacific-rpc.manta.network/http" },
  { id: 98866, name: "Plume", symbol: "PLUME", explorer: "https://explorer.plume.org", rpcUrl: "https://rpc.plume.org" },
  { id: 4663, name: "Robinhood Chain", symbol: "ETH", explorer: "https://robinhoodchain.blockscout.com", rpcUrl: "https://rpc.mainnet.chain.robinhood.com" },
  { id: 5000, name: "Mantle", symbol: "MNT", explorer: "https://mantlescan.xyz", rpcUrl: "https://rpc.mantle.xyz" },
  { id: 1329, name: "Sei", symbol: "SEI", explorer: "https://seiscan.io", rpcUrl: "https://evm-rpc.sei-apis.com" },
  { id: 7777777, name: "Zora", symbol: "ETH", explorer: "https://explorer.zora.energy", rpcUrl: "https://rpc.zora.energy" },
  { id: 1868, name: "Soneium", symbol: "ETH", explorer: "https://soneium.blockscout.com", rpcUrl: "https://rpc.soneium.org" },
  { id: 747474, name: "Katana", symbol: "ETH", explorer: "https://katanascan.com", rpcUrl: "https://rpc.katana.network" },
  { id: 25, name: "Cronos", symbol: "CRO", explorer: "https://explorer.cronos.org", rpcUrl: "https://evm.cronos.org" },
  { id: 60808, name: "BOB", symbol: "ETH", explorer: "https://explorer.gobob.xyz", rpcUrl: "https://rpc.gobob.xyz" },
  { id: 1514, name: "Story", symbol: "IP", explorer: "https://storyscan.io", rpcUrl: "https://mainnet.storyrpc.io" },
  { id: 360, name: "Shape", symbol: "ETH", explorer: "https://shapescan.xyz", rpcUrl: "https://mainnet.shape.network" },
  { id: 1750, name: "Metal L2", symbol: "ETH", explorer: "https://explorer.metall2.com", rpcUrl: "https://rpc.metall2.com" },
  { id: 2741, name: "Abstract", symbol: "ETH", explorer: "https://abscan.org", rpcUrl: "https://api.mainnet.abs.xyz" },
  { id: 43111, name: "Hemi", symbol: "ETH", explorer: "https://explorer.hemi.xyz", rpcUrl: "https://rpc.hemi.network/rpc" },
  { id: 288, name: "Boba", symbol: "ETH", explorer: "https://bobascan.com", rpcUrl: "https://mainnet.boba.network" },
  { id: 42793, name: "Etherlink", symbol: "XTZ", explorer: "https://explorer.etherlink.com", rpcUrl: "https://node.mainnet.etherlink.com" },
  { id: 1776, name: "Injective", symbol: "INJ", explorer: "https://blockscout.injective.network", rpcUrl: "https://sentry.evm-rpc.injective.network" },
  { id: 11155111, name: "Ethereum Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.etherscan.io", rpcUrl: "https://ethereum-sepolia-rpc.publicnode.com" },
  { id: 84532, name: "Base Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.basescan.org", rpcUrl: "https://sepolia.base.org" },
  { id: 11155420, name: "Optimism Sepolia", symbol: "ETH", testnet: true, explorer: "https://optimism-sepolia.blockscout.com", rpcUrl: "https://sepolia.optimism.io" },
  { id: 421614, name: "Arbitrum Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.arbiscan.io", rpcUrl: "https://sepolia-rollup.arbitrum.io/rpc" },
  { id: 80002, name: "Polygon Amoy", symbol: "POL", testnet: true, explorer: "https://amoy.polygonscan.com", rpcUrl: "https://polygon-amoy-bor-rpc.publicnode.com" },
  { id: 97, name: "BNB Chain Testnet", symbol: "tBNB", testnet: true, explorer: "https://testnet.bscscan.com", rpcUrl: "https://data-seed-prebsc-1-s1.bnbchain.org:8545" },
  { id: 10200, name: "Gnosis Chiado", symbol: "xDAI", testnet: true, explorer: "https://blockscout.chiadochain.net", rpcUrl: "https://rpc.chiadochain.net" },
  { id: 1301, name: "Unichain Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.uniscan.xyz", rpcUrl: "https://sepolia.unichain.org" },
  { id: 763373, name: "Ink Sepolia", symbol: "ETH", testnet: true, explorer: "https://explorer-sepolia.inkonchain.com", rpcUrl: "https://rpc-gel-sepolia.inkonchain.com" },
  { id: 4801, name: "World Chain Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.worldscan.org", rpcUrl: "https://worldchain-sepolia.g.alchemy.com/public" },
  { id: 59141, name: "Linea Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.lineascan.build", rpcUrl: "https://rpc.sepolia.linea.build" },
  { id: 14601, name: "Sonic Testnet", symbol: "S", testnet: true, explorer: "https://testnet.sonicscan.org", rpcUrl: "https://rpc.testnet.soniclabs.com" },
  { id: 10143, name: "Monad Testnet", symbol: "MON", testnet: true, explorer: "https://testnet.monadexplorer.com", rpcUrl: "https://testnet-rpc.monad.xyz" },
  { id: 6343, name: "MegaETH Testnet", symbol: "ETH", testnet: true, explorer: "https://testnet-mega.etherscan.io", rpcUrl: "https://carrot.megaeth.com/rpc" },
  { id: 1001, name: "Kaia Kairos", symbol: "KAIA", testnet: true, explorer: "https://kairos.kaiascan.io", rpcUrl: "https://public-en-kairos.node.kaia.io" },
  { id: 5042002, name: "Arc Testnet", symbol: "USDC", testnet: true, explorer: "https://testnet.arcscan.app", rpcUrl: "https://arc-testnet.drpc.org" },
  { id: 11142220, name: "Celo Sepolia", symbol: "S-CELO", testnet: true, explorer: "https://celo-sepolia.blockscout.com", rpcUrl: "https://forno.celo-sepolia.celo-testnet.org" },
  { id: 80069, name: "Berachain Bepolia", symbol: "BERA", testnet: true, explorer: "https://bepolia.beratrail.io", rpcUrl: "https://bepolia.rpc.berachain.com" },
  { id: 919, name: "Mode Testnet", symbol: "ETH", testnet: true, explorer: "https://sepolia.explorer.mode.network", rpcUrl: "https://sepolia.mode.network" },
  { id: 998, name: "HyperEVM Testnet", symbol: "HYPE", testnet: true, rpcUrl: "https://rpc.hyperliquid-testnet.xyz/evm" },
  { id: 9746, name: "Plasma Testnet", symbol: "XPL", testnet: true, explorer: "https://testnet.plasmascan.to", rpcUrl: "https://testnet-rpc.plasma.to" },
  { id: 167013, name: "Taiko Hoodi", symbol: "ETH", testnet: true, explorer: "https://hoodi.taikoscan.io", rpcUrl: "https://rpc.hoodi.taiko.xyz" },
  { id: 202601, name: "Ronin Saigon", symbol: "RON", testnet: true, explorer: "https://saigon-explorer.roninchain.com", rpcUrl: "https://saigon-testnet.roninchain.com/rpc" },
  { id: 545, name: "Flow Testnet", symbol: "FLOW", testnet: true, explorer: "https://evm-testnet.flowscan.io", rpcUrl: "https://testnet.evm.nodes.onflow.org" },
  { id: 33111, name: "ApeChain Curtis", symbol: "APE", testnet: true, explorer: "https://explorer.curtis.apechain.com", rpcUrl: "https://apechain-curtis.drpc.org" },
  { id: 2201, name: "Stable Testnet", symbol: "USDT0", testnet: true, explorer: "https://testnet.stablescan.xyz", rpcUrl: "https://rpc.testnet.stable.xyz" },
  { id: 123, name: "Fuse Sparknet", symbol: "SPARK", testnet: true, explorer: "https://explorer.fusespark.io", rpcUrl: "https://rpc.fusespark.io" },
  { id: 43113, name: "Avalanche Fuji", symbol: "AVAX", testnet: true, explorer: "https://testnet.snowtrace.io", rpcUrl: "https://api.avax-test.network/ext/bc/C/rpc" },
  { id: 5611, name: "opBNB Testnet", symbol: "tBNB", testnet: true, explorer: "https://testnet.opbnbscan.com", rpcUrl: "https://opbnb-testnet-rpc.bnbchain.org" },
  { id: 2523, name: "Fraxtal Testnet", symbol: "FRAX", testnet: true, rpcUrl: "https://rpc.testnet.frax.com" },
  { id: 3441006, name: "Manta Pacific Sepolia", symbol: "ETH", testnet: true, explorer: "https://pacific-explorer.sepolia-testnet.manta.network", rpcUrl: "https://pacific-rpc.sepolia-testnet.manta.network/http" },
  { id: 98867, name: "Plume Testnet", symbol: "PLUME", testnet: true, explorer: "https://testnet-explorer.plume.org", rpcUrl: "https://testnet-rpc.plume.org" },
  { id: 5003, name: "Mantle Sepolia", symbol: "MNT", testnet: true, explorer: "https://explorer.sepolia.mantle.xyz", rpcUrl: "https://rpc.sepolia.mantle.xyz" },
  { id: 1328, name: "Sei Testnet", symbol: "SEI", testnet: true, explorer: "https://testnet.seiscan.io", rpcUrl: "https://evm-rpc-testnet.sei-apis.com" },
  { id: 999999999, name: "Zora Sepolia", symbol: "ETH", testnet: true, explorer: "https://sepolia.explorer.zora.energy", rpcUrl: "https://sepolia.rpc.zora.energy" },
  { id: 1946, name: "Soneium Minato", symbol: "ETH", testnet: true, explorer: "https://soneium-minato.blockscout.com", rpcUrl: "https://rpc.minato.soneium.org" },
  { id: 737373, name: "Katana Bokuto", symbol: "ETH", testnet: true, rpcUrl: "https://rpc-bokuto.katanarpc.com" },
  { id: 338, name: "Cronos Testnet", symbol: "tCRO", testnet: true, explorer: "https://explorer.cronos.org/testnet", rpcUrl: "https://evm-t3.cronos.org" },
  { id: 808813, name: "BOB Sepolia", symbol: "ETH", testnet: true, explorer: "https://bob-sepolia.explorer.gobob.xyz", rpcUrl: "https://bob-sepolia.rpc.gobob.xyz" },
  { id: 1315, name: "Story Aeneid", symbol: "IP", testnet: true, explorer: "https://aeneid.storyscan.io", rpcUrl: "https://aeneid.storyrpc.io" },
  { id: 11011, name: "Shape Sepolia", symbol: "ETH", testnet: true, explorer: "https://explorer-sepolia.shape.network", rpcUrl: "https://sepolia.shape.network" },
  { id: 1740, name: "Metal L2 Testnet", symbol: "ETH", testnet: true, rpcUrl: "https://testnet.rpc.metall2.com" },
  { id: 11124, name: "Abstract Testnet", symbol: "ETH", testnet: true, explorer: "https://sepolia.abscan.org", rpcUrl: "https://api.testnet.abs.xyz" },
  { id: 743111, name: "Hemi Sepolia", symbol: "ETH", testnet: true, explorer: "https://testnet.explorer.hemi.xyz", rpcUrl: "https://testnet.rpc.hemi.network/rpc" },
  { id: 28882, name: "Boba Sepolia", symbol: "ETH", testnet: true, explorer: "https://testnet.bobascan.com", rpcUrl: "https://sepolia.boba.network" },
  { id: 127823, name: "Etherlink Shadownet", symbol: "XTZ", testnet: true, explorer: "https://shadownet.explorer.etherlink.com", rpcUrl: "https://node.shadownet.etherlink.com" },
];

const BY_ID: ReadonlyMap<number, EvmNetwork> = new Map(EVM_NETWORKS.map((network) => [network.id, network]));

/** The network with this chain id. Throws for one the kit does not know. */
export function evmNetwork(chainId: number): EvmNetwork {
  const network = BY_ID.get(chainId);
  if (!network) throw new Error(`kit/evm: chain id ${JSON.stringify(chainId)} is not a supported network`);
  return network;
}

/** Transaction page on the network's explorer, or null when it has none. */
export function evmExplorerTxUrl(chainId: number, hash: string): string | null {
  const { explorer } = evmNetwork(chainId);
  return explorer ? `${explorer}/tx/${hash}` : null;
}
