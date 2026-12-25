#!/usr/bin/env node
// Compares src/chains/evm/networks.ts with the live networks: the chain id, and
// that blocks carry a base fee, which type 2 transactions need. Reads only.
//
//   node scripts/check_evm_networks.mjs

import { build } from "esbuild";

const { outputFiles } = await build({ entryPoints: ["src/chains/evm/networks.ts"], bundle: true, write: false, format: "esm" });
const { EVM_NETWORKS } = await import(`data:text/javascript,${encodeURIComponent(outputFiles[0].text)}`);

async function rpc(url, method, params) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(10_000),
  });
  const { result, error } = await response.json();
  if (error) throw new Error(error.message);
  return result;
}

async function check({ id, name, rpcUrl }) {
  for (let attempt = 0; ; attempt++) {
    try {
      const live = Number(await rpc(rpcUrl, "eth_chainId", []));
      if (live !== id) return `WRONG ${name}: chain id is ${live}, not ${id}`;
      const block = await rpc(rpcUrl, "eth_getBlockByNumber", ["latest", false]);
      return block.baseFeePerGas === undefined ? `WRONG ${name}: no base fee` : null;
    } catch (error) {
      if (attempt === 2) return `UNREACHABLE ${name} (${rpcUrl}): ${error.message}`;
    }
  }
}

const problems = (await Promise.all(EVM_NETWORKS.map(check))).filter(Boolean);
console.log(`${EVM_NETWORKS.length - problems.length} of ${EVM_NETWORKS.length} networks match`);
problems.forEach((problem) => console.log(problem));
process.exitCode = problems.length ? 1 : 0;
