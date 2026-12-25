import { evmNetwork } from "./networks";

/** The endpoint answered with an error. It can still have acted on the request: a timeout is reported this way too. */
export class EvmRpcError extends Error {
  constructor(
    message: string,
    readonly code?: number,
    readonly data?: unknown,
  ) {
    super(message);
    this.name = "EvmRpcError";
  }
}

const TIMEOUT_MS = 20_000;

/** JSON-RPC to one network. Checks once that the endpoint serves the network it was given for. */
export class EvmRpc {
  private checked?: Promise<void>;

  constructor(
    readonly chainId: number,
    private readonly url: string,
    private readonly fetchImpl: typeof fetch = (...args) => fetch(...args),
  ) {}

  async request<T>(method: string, params: readonly unknown[] = []): Promise<T> {
    this.checked ??= this.check();
    try {
      await this.checked;
    } catch (error) {
      this.checked = undefined;
      throw error;
    }
    return this.send<T>(method, params);
  }

  private async check(): Promise<void> {
    const served = Number(await this.send<string>("eth_chainId", []));
    if (served !== this.chainId) {
      throw new Error(`kit/evm: the RPC endpoint set for ${evmNetwork(this.chainId).name} (${this.chainId}) serves chain ${served}`);
    }
  }

  private async send<T>(method: string, params: readonly unknown[]): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await this.fetchImpl(this.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: controller.signal,
      });
      const body = (await response.json().catch(() => null)) as {
        result?: T;
        error?: { message?: string; code?: number; data?: unknown };
      } | null;
      if (body?.error) throw new EvmRpcError(body.error.message ?? `${method} failed`, body.error.code, body.error.data);
      if (!response.ok || !body || body.result === undefined) {
        throw new Error(`kit/evm: ${evmNetwork(this.chainId).name} RPC did not answer ${method} (HTTP ${response.status})`);
      }
      return body.result;
    } finally {
      clearTimeout(timer);
    }
  }
}
