import { withAccountLock } from "./accountLock";

const pause = () => new Promise((resolve) => setTimeout(resolve, 2));

/** Grants one holder per name at a time, as the browser does across tabs. */
function webLocks() {
  const held = new Map<string, Promise<unknown>>();
  const names: string[] = [];
  return {
    names,
    request: (name: string, run: () => Promise<unknown>) => {
      names.push(name);
      const turn = (held.get(name) ?? Promise.resolve()).then(run);
      held.set(name, turn.catch(() => undefined));
      return turn;
    },
  };
}

function setNavigator(value: unknown) {
  Object.defineProperty(globalThis, "navigator", { value, configurable: true, writable: true });
}

describe.each([
  ["with Web Locks", () => ({ locks: webLocks() })],
  ["without Web Locks", () => ({})],
  ["without a navigator", () => undefined],
])("withAccountLock %s", (_name, navigatorValue) => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  beforeEach(() => setNavigator(navigatorValue()));
  afterAll(() => {
    if (original) Object.defineProperty(globalThis, "navigator", original);
    else delete (globalThis as { navigator?: unknown }).navigator;
  });

  it("runs one at a time for an account, in order", async () => {
    const events: string[] = [];
    const job = (name: string) => () =>
      (async () => {
        events.push(`${name} in`);
        await pause();
        events.push(`${name} out`);
        return name;
      })();
    const results = await Promise.all(["a", "b", "c"].map((name) => withAccountLock("user", job(name))));
    expect(results).toEqual(["a", "b", "c"]);
    expect(events).toEqual(["a in", "a out", "b in", "b out", "c in", "c out"]);
  });

  it("reports a failure to its caller and lets the next one run", async () => {
    const failed = withAccountLock("user", async () => {
      throw new Error("nope");
    });
    const next = withAccountLock("user", async () => "ran");
    await expect(failed).rejects.toThrow("nope");
    await expect(next).resolves.toBe("ran");
  });

  it("does not make one account wait for another", async () => {
    void withAccountLock("stuck", () => new Promise(() => undefined));
    await expect(withAccountLock("other", async () => "ran")).resolves.toBe("ran");
  });
});
