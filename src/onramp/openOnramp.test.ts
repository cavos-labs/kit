
/**
 * The slice of the DOM the onramp modal touches. The suite runs under jest's
 * node environment, like the rest of the kit.
 */
type Listener = (event: Record<string, unknown>) => void;

const NATIVELY_FOCUSABLE = ["button", "input", "select", "textarea", "iframe"];

class FakeNode {
  private readonly listeners = new Map<string, Set<Listener>>();

  addEventListener(type: string, listener: Listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(listener);
  }

  removeEventListener(type: string, listener: Listener) {
    this.listeners.get(type)?.delete(listener);
  }

  dispatch(type: string, event: Record<string, unknown> = {}) {
    for (const listener of [...(this.listeners.get(type) ?? [])]) listener(event);
  }

  listenerCount(type: string) {
    return this.listeners.get(type)?.size ?? 0;
  }
}

class FakeElement extends FakeNode {
  children: FakeElement[] = [];
  parent: FakeElement | null = null;
  style: Record<string, string> = {};
  dataset: Record<string, string> = {};
  attributes: Record<string, string> = {};
  textContent = "";
  tabIndex: number;
  type = "";
  src = "";
  async = false;

  constructor(
    private readonly doc: FakeDocument,
    readonly tagName: string,
  ) {
    super();
    this.tabIndex = NATIVELY_FOCUSABLE.includes(tagName) ? 0 : -1;
  }

  setAttribute(name: string, value: string) {
    this.attributes[name] = value;
  }

  append(...nodes: FakeElement[]) {
    for (const node of nodes) {
      node.remove();
      node.parent = this;
      this.children.push(node);
    }
  }

  remove() {
    if (!this.parent) return;
    this.parent.children = this.parent.children.filter((child) => child !== this);
    this.parent = null;
  }

  get isConnected(): boolean {
    return this === this.doc.root || (this.parent?.isConnected ?? false);
  }

  focus() {
    if (!this.isConnected) return;
    this.doc.activeElement = this;
    this.dispatch("focus");
  }

  descendants(): FakeElement[] {
    return this.children.flatMap((child) => [child, ...child.descendants()]);
  }

  /** Knows `tag[src="…"]`; any other selector is read as "focusable elements". */
  querySelectorAll(selector: string): FakeElement[] {
    const bySrc = /^(\w+)\[src="(.*)"\]$/.exec(selector);
    return this.descendants().filter((node) =>
      bySrc ? node.tagName === bySrc[1] && node.src === bySrc[2] : node.tabIndex >= 0,
    );
  }

  querySelector(selector: string): FakeElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

class FakeDocument extends FakeNode {
  readonly root = new FakeElement(this, "html");
  readonly head = new FakeElement(this, "head");
  readonly body = new FakeElement(this, "body");
  activeElement: FakeElement | null = null;

  constructor() {
    super();
    this.root.append(this.head, this.body);
  }

  createElement(tagName: string) {
    return new FakeElement(this, tagName);
  }

  querySelector(selector: string) {
    return this.root.querySelector(selector);
  }
}

interface FakeWidget {
  fire(type: string, event?: Record<string, unknown>): void;
  frame: FakeElement | null;
}

interface FakeWindow {
  open: jest.Mock;
  Stripe?: unknown;
  StripeOnramp?: unknown;
}

const STRIPE_JS = "https://js.stripe.com/endive/stripe.js";
const ONRAMP_JS = "https://crypto-js.stripe.com/crypto-onramp-outer.js";
const HOSTED = "https://crypto.link.com?session_hash=x";

const SESSION = {
  onramp_id: "o1",
  mode: "test",
  client_secret: "cos_1Abc_secret_Xyz",
  publishable_key: "pk_test_123",
  embed: true,
  url: HOSTED,
};

const opts = {
  baseUrl: "https://cavos.xyz",
  appId: "app-1",
  network: "solana-devnet" as const,
  authToken: () => "id-token",
};

const globals = globalThis as unknown as { document?: FakeDocument; window?: FakeWindow; fetch: unknown };
const realFetch = globals.fetch;

// The module keeps the open purchase and the scripts in flight; each test gets its own copy.
let openOnramp: typeof import("./onramp").openOnramp;
let OnrampClosedError: typeof import("./onramp").OnrampClosedError;

let doc: FakeDocument;
let win: FakeWindow;
let widget: FakeWidget;
let fetchMock: jest.Mock;

/** Let the promise chain between two events of the flow run. */
async function settle() {
  for (let i = 0; i < 20; i++) await Promise.resolve();
}

function respond(body: unknown) {
  fetchMock = jest.fn(async () => ({ ok: true, status: 200, json: async () => body }));
  globals.fetch = fetchMock;
}

function stripeOnramp() {
  const listeners = new Map<string, Listener>();
  widget = {
    frame: null,
    fire: (type, event = {}) => listeners.get(type)?.(event),
  };
  return () => ({
    createSession: () => ({
      addEventListener: (type: string, listener: Listener) => listeners.set(type, listener),
      mount: (element: FakeElement) => {
        widget.frame = doc.createElement("iframe");
        element.append(widget.frame);
      },
    }),
  });
}

function script(src: string) {
  return doc.head.children.find((node) => node.tagName === "script" && node.src === src) ?? null;
}

/** Answer the kit's two script tags as Stripe's CDN would. */
async function serveStripe() {
  await settle();
  win.Stripe = () => undefined;
  script(STRIPE_JS)!.dispatch("load");
  await settle();
  win.StripeOnramp = stripeOnramp();
  script(ONRAMP_JS)!.dispatch("load");
  await settle();
}

function overlays() {
  return doc.body.children.filter((node) => "cavosOnramp" in node.dataset);
}

function modal() {
  const [overlay] = overlays();
  const [leadingGuard, card, trailingGuard] = overlay.children;
  const [header, body] = card.children;
  return { overlay, leadingGuard, trailingGuard, card, body, close: header.children[0] };
}

beforeEach(() => {
  doc = new FakeDocument();
  win = { open: jest.fn() };
  globals.document = doc;
  globals.window = win;
  respond(SESSION);
  jest.resetModules();
  ({ openOnramp, OnrampClosedError } = jest.requireActual<typeof import("./onramp")>("./onramp"));
});

afterEach(() => {
  delete globals.document;
  delete globals.window;
  globals.fetch = realFetch;
  jest.useRealTimers();
});

describe("openOnramp", () => {
  it("rejects where there is no document", async () => {
    delete globals.document;
    await expect(openOnramp(opts)).rejects.toThrow("needs a browser");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("mounts Stripe's widget and resolves with the last status when closed", async () => {
    const opener = doc.createElement("button");
    doc.body.append(opener);
    opener.focus();
    doc.body.style.overflow = "auto";
    const onStatus = jest.fn();

    const result = openOnramp({ ...opts, onStatus });
    expect(overlays()).toHaveLength(1);
    expect(doc.body.style.overflow).toBe("hidden");
    expect(doc.activeElement).toBe(modal().close);

    await serveStripe();
    expect(widget.frame!.parent).toBe(modal().body);

    widget.fire("onramp_session_updated", { payload: { session: { status: "requires_payment" } } });
    widget.fire("onramp_session_updated", { payload: { session: { status: "not_a_status" } } });
    widget.fire("onramp_session_updated", {});
    expect(onStatus.mock.calls).toEqual([["requires_payment"]]);

    modal().close.dispatch("click");
    await expect(result).resolves.toEqual({ onrampId: "o1", status: "requires_payment" });
    expect(overlays()).toHaveLength(0);
    expect(doc.body.style.overflow).toBe("auto");
    expect(doc.activeElement).toBe(opener);
    expect(doc.listenerCount("keydown")).toBe(0);

    widget.fire("onramp_session_updated", { payload: { session: { status: "fulfillment_complete" } } });
    expect(onStatus).toHaveBeenCalledTimes(1);
  });

  it("keeps one modal and one session while a purchase is open", async () => {
    doc.body.style.overflow = "scroll";
    const first = openOnramp(opts);
    const second = openOnramp(opts);
    expect(second).toBe(first);
    expect(overlays()).toHaveLength(1);

    doc.dispatch("keydown", { key: "Escape" });
    await expect(first).rejects.toBeInstanceOf(OnrampClosedError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(doc.body.style.overflow).toBe("scroll");

    const next = openOnramp(opts);
    expect(next).not.toBe(first);
    expect(overlays()).toHaveLength(1);
    doc.dispatch("keydown", { key: "Escape" });
    await expect(next).rejects.toBeInstanceOf(OnrampClosedError);
  });

  it("does not mount the widget for a user who closed while it was loading", async () => {
    const result = openOnramp(opts);
    await settle();
    modal().close.dispatch("click");
    await expect(result).resolves.toEqual({ onrampId: "o1", status: null });

    await serveStripe();
    expect(widget.frame).toBeNull();
    expect(overlays()).toHaveLength(0);
  });

  it("closes the modal when a Stripe script fails, and loads it again on the next call", async () => {
    const failed = openOnramp(opts);
    await settle();
    script(STRIPE_JS)!.dispatch("error");
    await expect(failed).rejects.toThrow(`could not load ${STRIPE_JS}`);
    expect(overlays()).toHaveLength(0);
    expect(script(STRIPE_JS)).toBeNull();

    const retried = openOnramp(opts);
    await serveStripe();
    expect(widget.frame!.parent).toBe(modal().body);
    modal().close.dispatch("click");
    await expect(retried).resolves.toMatchObject({ onrampId: "o1" });
  });

  it("rejects a script that loads without defining Stripe", async () => {
    const result = openOnramp(opts);
    await settle();
    script(STRIPE_JS)!.dispatch("load");
    await expect(result).rejects.toThrow(`could not load ${STRIPE_JS}`);
  });

  it("gives up on a script tag of the page's own that never loads, and leaves it there", async () => {
    jest.useFakeTimers();
    const own = doc.createElement("script");
    own.src = STRIPE_JS;
    doc.head.append(own);

    const result = openOnramp(opts);
    await settle();
    expect(doc.head.children).toEqual([own]);

    jest.advanceTimersByTime(30_000);
    await expect(result).rejects.toThrow(`could not load ${STRIPE_JS}`);
    expect(script(STRIPE_JS)).toBe(own);
    expect(own.listenerCount("load") + own.listenerCount("error")).toBe(0);
  });

  it("offers Stripe's hosted page where the widget cannot be embedded", async () => {
    respond({ ...SESSION, embed: false });
    const result = openOnramp(opts);
    await settle();
    expect(doc.head.children).toHaveLength(0);

    const [box] = modal().body.children;
    const [text, go] = box.children;

    win.open.mockReturnValueOnce(null);
    go.dispatch("click");
    expect(text.textContent).toContain("blocked");
    expect(go.isConnected).toBe(true);

    const popup = { opener: {} as unknown };
    win.open.mockReturnValueOnce(popup);
    go.dispatch("click");
    expect(win.open).toHaveBeenLastCalledWith(HOSTED, "cavos-onramp", expect.stringContaining("popup"));
    expect(popup.opener).toBeNull();
    expect(go.isConnected).toBe(false);

    modal().close.dispatch("click");
    await expect(result).resolves.toEqual({ onrampId: "o1", status: null });
  });

  it("keeps focus inside the modal", async () => {
    const result = openOnramp(opts);
    const { leadingGuard, trailingGuard, close } = modal();

    leadingGuard.focus();
    expect(doc.activeElement).toBe(close);

    await serveStripe();
    trailingGuard.focus();
    expect(doc.activeElement).toBe(close);
    leadingGuard.focus();
    expect(doc.activeElement).toBe(widget.frame);

    close.dispatch("click");
    await result;
  });
});
