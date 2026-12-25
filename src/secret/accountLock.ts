const queues = new Map<string, Promise<unknown>>();

/**
 * Runs one piece of account set-up at a time per user, whatever the chain.
 * Chains connect in parallel and share one master secret; without this, each
 * would find none and create its own.
 *
 * Web Locks also cover the browser's other tabs, which share the same storage.
 * Without them (React Native, old browsers) a queue covers this runtime only.
 */
export function withAccountLock<T>(account: string, run: () => Promise<T>): Promise<T> {
  const locks = typeof navigator === "undefined" ? undefined : navigator.locks;
  if (locks) return locks.request(`cavos-kit:account:${account}`, run) as Promise<T>;

  const turn = (queues.get(account) ?? Promise.resolve()).then(run);
  const settled = turn.catch(() => undefined).then(() => {
    if (queues.get(account) === settled) queues.delete(account);
  });
  queues.set(account, settled);
  return turn;
}
