import { formatUnits, parseUnits, type Line } from "./policy";
import { amountHero, caption, details, el, messageBox, quietTitle, type Detail, type Sheet } from "./ui";

export interface ReviewContext {
  network: string;
  /** The fee limit the transaction sets, on chains where the user pays it. */
  fee?: { amount: string; asset: string };
}

/** What the user is asked to approve, the same in the vault frame and in the Cavos window. */
export function renderReview(view: Sheet, lines: Line[], { network, fee }: ReviewContext, app: string): void {
  const context: Detail[] = [
    { label: "App", value: app },
    { label: "Network", value: network },
    ...(fee ? [{ label: "Network fee", value: `Up to ${fee.amount} ${fee.asset}` }] : []),
  ];
  const [first] = lines;
  if (lines.length === 1 && first.kind === "send") {
    view.title.textContent = "Send";
    quietTitle(view.title);
    view.body.append(
      amountHero(first.amount, first.asset),
      details([{ label: "To", value: first.to, mono: true, stacked: true }, ...context]),
    );
  } else {
    const messages = lines.flatMap((line) => (line.kind === "message" ? [line.text] : []));
    const rest = lines.flatMap((line) => (line.kind === "message" ? [] : [lineDetail(line)]));
    view.title.textContent = messages.length === 0 ? "Approve this transaction" : "Sign this message";
    // What it does goes above the text itself, where it is read first.
    view.body.append(el("div", { height: "16px" }), details([...sendTotals(lines), ...rest]), ...messages.map(messageBox), details(context));
  }
  view.body.append(caption("Cavos signs small amounts on its own. This one needs you."));
}

/** What leaves in all, first: in a long list the largest send could sit below the fold. */
function sendTotals(lines: Line[]): Detail[] {
  const sends = lines.flatMap((line) => (line.kind === "send" ? [line] : []));
  if (sends.length < 2) return [];
  const sums = new Map<string, bigint>();
  for (const { asset, amount } of sends) {
    if (/^\d+(\.\d+)?$/.test(amount)) sums.set(asset, (sums.get(asset) ?? 0n) + parseUnits(amount, TOTAL_DECIMALS));
  }
  const value = [...sums].map(([asset, sum]) => `${formatUnits(sum, TOTAL_DECIMALS)} ${asset}`).join(", ");
  return [{ label: `${sends.length} payments, in total`, value, stacked: true }];
}

/** More than any asset has. */
const TOTAL_DECIMALS = 40;

function lineDetail(line: Exclude<Line, { kind: "message" }>): Detail {
  if (line.kind === "send") {
    return { label: `Send ${line.amount} ${line.asset}`, value: line.to, mono: true, stacked: true };
  }
  return line.target
    ? { label: line.text, value: line.target, mono: true, stacked: true }
    : { label: line.text, value: "", stacked: true };
}

export function hostOf(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

/** Intersection Observer v2 can tell whether the page covers or fades the frame. */
export function canTrackVisibility(): boolean {
  return typeof IntersectionObserverEntry !== "undefined" && "isVisible" in IntersectionObserverEntry.prototype;
}
