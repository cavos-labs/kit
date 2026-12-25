import { checksumAddress } from "./keys";

/**
 * Tokens the vault recognises by contract. Their name and decimals come from
 * here, never from the page or the token itself: anyone can deploy a token
 * called USDC.
 */
export interface EvmToken {
  readonly symbol: string;
  readonly decimals: number;
}

const USDC: EvmToken = { symbol: "USDC", decimals: 6 };

/**
 * USDC issued by Circle, from its own list on 2026-12-25:
 * https://developers.circle.com/stablecoins/usdc-contract-addresses
 * Bridged copies are other assets and are not listed.
 */
const CIRCLE_USDC: readonly (readonly [chainId: number, address: string])[] = [
  [42161, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"], // Arbitrum
  [5042, "0x3600000000000000000000000000000000000000"], // Arc
  [43114, "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E"], // Avalanche C-Chain
  [8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], // Base
  [42220, "0xcebA9300f2b948710d2653dD7B07f33A8B32118C"], // Celo
  [25, "0x3D7F2C478aAfdB65542BCB44bCeeC05849999d2D"], // Cronos
  [1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"], // Ethereum
  [999, "0xb88339CB7199b77E23DB6E890353E22632Ba630f"], // HyperEVM
  [1776, "0xa00C59fF5a080D2b954d0c75e46E22a0c371235a"], // Injective
  [57073, "0x2D270e6886d130D724215A266106e6832161EAEd"], // Ink
  [59144, "0x176211869cA2b568f2A7D4EE941E073a821EE1ff"], // Linea
  [143, "0x754704Bc059F8C67012fEd69BC8A327a5aafb603"], // Monad
  [10, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"], // OP Mainnet
  [9745, "0x2d661C89D812261039AF9764eceaAee884f5F67F"], // Plasma
  [98866, "0x222365EF19F7947e5484218551B56bb3965Aa7aF"], // Plume
  [137, "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"], // Polygon PoS
  [1329, "0xe15fC38F6D8c56aF07bbCBe3BAf5708A2Bf42392"], // Sei
  [146, "0x29219dd400f2Bf60E5a23d13Be72B486D4038894"], // Sonic
  [130, "0x078D782b760474a361dDA0AF3839290b0EF57AD6"], // Unichain
  [480, "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1"], // World Chain
  [324, "0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4"], // ZKsync Era
  [421614, "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d"], // Arbitrum Sepolia
  [5042002, "0x3600000000000000000000000000000000000000"], // Arc Testnet
  [43113, "0x5425890298aed601595a70AB815c96711a31Bc65"], // Avalanche Fuji
  [84532, "0x036CbD53842c5426634e7929541eC2318f3dCF7e"], // Base Sepolia
  [11142220, "0x01C5C0122039549AD1493B8220cABEdD739BC44E"], // Celo Sepolia
  [338, "0xEb33dc5fac03833e132593659e1dE7256aB59794"], // Cronos Testnet
  [11155111, "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"], // Ethereum Sepolia
  [998, "0x2B3370eE501B4a559b57D449569354196457D8Ab"], // HyperEVM Testnet
  [763373, "0xFabab97dCE620294D2B0b0e46C68964e326300Ac"], // Ink Testnet
  [59141, "0xFEce4462D57bD51A6A552365A011b95f0E16d9B7"], // Linea Sepolia
  [10143, "0x534b2f3A21130d7a60830c2Df862319e593943A3"], // Monad Testnet
  [11155420, "0x5fd84259d66Cd46123540766Be93DFE6D43130D7"], // OP Sepolia
  [9746, "0xE67Fb267022cBA8064Dd388CC2FED724F3120D9D"], // Plasma Testnet
  [98867, "0xcB5f30e335672893c7eb944B374c196392C19D18"], // Plume Testnet
  [80002, "0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582"], // Polygon PoS Amoy
  [1328, "0x4fCF1784B31630811181f670Aea7A7bEF803eaED"], // Sei Testnet
  [14601, "0x0BA304580ee7c9a980CF72e55f5Ed2E9fd30Bc51"], // Sonic Testnet
  [1301, "0x31d0220469e10c4E71834a79b1f276d740d3768F"], // Unichain Sepolia
  [4801, "0x66145f38cBAC35Ca6F1Dfb4914dF98F1614aeA88"], // World Chain Sepolia
];

const slot = (chainId: number, address: string) => `${chainId}:${checksumAddress(address)}`;
const TOKENS: ReadonlyMap<string, EvmToken> = new Map(CIRCLE_USDC.map(([chainId, address]) => [slot(chainId, address), USDC]));

export function knownEvmToken(chainId: number, address: string): EvmToken | undefined {
  return TOKENS.get(slot(chainId, address));
}
