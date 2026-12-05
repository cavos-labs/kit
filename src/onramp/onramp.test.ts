import { OnrampUnavailableError, startOnramp } from "./onramp";

const realFetch = globalThis.fetch;

function respond(status: number, body: unknown) {
  const fetchMock = jest.fn(async () => ({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  }));
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  return fetchMock;
}

const opts = {
  baseUrl: "https://cavos.xyz",
  appId: "app-1",
  environment: "development" as const,
  network: "solana-devnet" as const,
  authToken: () => "id-token",
};

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("startOnramp", () => {
  it("posts the app, environment and network with the login token", async () => {
    const fetchMock = respond(200, { onramp_id: "o1", url: "https://crypto.link.com?session_hash=x" });
    await expect(startOnramp(opts)).resolves.toEqual({
      onrampId: "o1",
      url: "https://crypto.link.com?session_hash=x",
    });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [URL, RequestInit];
    expect(String(url)).toBe("https://cavos.xyz/api/onramp/session");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer id-token");
    expect(JSON.parse(init.body as string)).toEqual({
      app_id: "app-1",
      environment: "development",
      network: "solana-devnet",
    });
  });

  it("does not call the backend without a login token", async () => {
    const fetchMock = respond(200, {});
    await expect(startOnramp({ ...opts, authToken: () => null })).rejects.toThrow("no login token");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    [403, "onramp_disabled", "onramp_disabled"],
    [404, "no_wallet", "no_wallet"],
    [422, "onramp_unavailable", "onramp_unavailable"],
    [422, "onramp_network_unavailable", "onramp_network_unavailable"],
  ])("maps %i %s to OnrampUnavailableError(%s)", async (status, error, reason) => {
    respond(status, { error });
    const failure = await startOnramp(opts).catch((e) => e);
    expect(failure).toBeInstanceOf(OnrampUnavailableError);
    expect(failure.reason).toBe(reason);
  });

  it("surfaces other failures as plain errors", async () => {
    respond(502, { error: "onramp_unavailable" });
    const failure = await startOnramp(opts).catch((e) => e);
    expect(failure).not.toBeInstanceOf(OnrampUnavailableError);
    expect(failure.message).toContain("502");
  });

  it("rejects a response without an https url", async () => {
    respond(200, { onramp_id: "o1", url: "javascript:alert(1)" });
    await expect(startOnramp(opts)).rejects.toThrow("malformed");
  });
});
