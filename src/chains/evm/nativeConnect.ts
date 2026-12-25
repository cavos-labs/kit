import type { Ed25519Seed } from "../../secret/dek";
import { resolveNative, type ResolveNativeInput } from "../../secret/nativeAccount";
import { loadFromWraps } from "../../secret/persistedWrap";
import { evmKeyFromSeed } from "./keys";
import { evmSpendFromKey, type EvmSpend } from "./spend";

export type { EvmSpend } from "./spend";

export type ResolveNativeEvmInput = Omit<ResolveNativeInput<EvmSpend>, "chain">;

export async function resolveNativeEvm(
  input: ResolveNativeEvmInput,
): Promise<{ address: string; spend: EvmSpend | null; isNewAccount: boolean }> {
  return resolveNative<EvmSpend>({
    ...input,
    chain: "evm",
    loadPersisted: input.loadPersisted ?? (() => loadFromWraps("evm", input, evmSpendFromSeed)),
    importSpend: input.importSpend ?? (async (seed) => evmSpendFromSeed(seed)),
  });
}

function evmSpendFromSeed(seed: Ed25519Seed): EvmSpend {
  return evmSpendFromKey(evmKeyFromSeed(seed));
}
