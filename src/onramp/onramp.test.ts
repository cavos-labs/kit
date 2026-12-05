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

const OK = {
  onramp_id: "o1",
  mode: "test",
  client_secret: "cos_1Abc_secret_Xyz",
  publishable_key: "pk_test_123",
  embed: true,
  url: "https://crypto.link.com?session_hash=x",
};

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
    const fetchMock = respond(200, OK);
    await expect(startOnramp(opts)).resolves.toEqual({
      onrampId: "o1",
      mode: "test",
      clientSecret: "cos_1Abc_secret_Xyz",
      publishableKey: "pk_test_123",
      embed: true,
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

  it.each([
    [502, { error: "onramp_unavailable" }],
    [404, { error: "Resource not found" }],
    [404, null],
    [422, { error: "validation_failed" }],
    [403, { error: "no_wallet" }],
  ])("surfaces %i %j as a plain error", async (status, body) => {
    respond(status, body);
    const failure = await startOnramp(opts).catch((e) => e);
    expect(failure).not.toBeInstanceOf(OnrampUnavailableError);
    expect(failure.message).toContain(String(status));
  });

  it.each(["https://crypto.link.com?session_hash=x", "https://crypto.onramp.stripe.com/s/x"])(
    "accepts the hosted url %s",
    async (url) => {
      respond(200, { ...OK, url });
      await expect(startOnramp(opts)).resolves.toMatchObject({ url });
    },
  );

  it.each([
    ["a url that is not a url", { url: "crypto.link.com" }],
    ["a non-https url", { url: "javascript:alert(1)" }],
    ["an http url", { url: "http://crypto.link.com?session_hash=x" }],
    ["a url off Stripe's domains", { url: "https://crypto.link.com.evil.example/?session_hash=x" }],
    ["a url that only names Stripe in its credentials", { url: "https://crypto.link.com@evil.example/" }],
    ["a url with credentials", { url: "https://user:pass@crypto.link.com/" }],
    ["no onramp id", { onramp_id: "" }],
    ["no client secret", { client_secret: undefined }],
    ["an empty client secret", { client_secret: "" }],
    ["a client secret that is not one token", { client_secret: "cos_1 secret" }],
    ["a client secret that is not a string", { client_secret: 7 }],
    ["a secret key in place of the publishable key", { publishable_key: "sk_test_123" }],
    ["a publishable key of the other mode", { publishable_key: "pk_live_123" }],
    ["an unknown mode", { mode: "prod" }],
    ["neither an embeddable page nor a hosted url", { embed: false, url: null }],
  ])("rejects a response with %s", async (_label, patch) => {
    respond(200, { ...OK, ...patch });
    await expect(startOnramp(opts)).rejects.toThrow("malformed");
  });

  it("accepts an embeddable session without a hosted url", async () => {
    respond(200, { ...OK, url: null });
    await expect(startOnramp(opts)).resolves.toMatchObject({ embed: true, url: null });
  });

  it("treats a missing embed flag as not embeddable", async () => {
    respond(200, { ...OK, embed: undefined });
    await expect(startOnramp(opts)).resolves.toMatchObject({ embed: false });
  });
});
