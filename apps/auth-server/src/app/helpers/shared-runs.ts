/**
 * Work that runs once at a time for each key in this process, for work that waits for
 * a lock of its own on a connection of the pool: however many ask, one connection is
 * held for a key.
 *
 * Who asks while a run is under way gets the next one, which starts when that one has
 * ended, and shares its outcome with everybody who waits. Nobody joins the run under
 * way, which may have read its time, or what it works on, before they asked.
 */
export function sharedRuns<T>(): (
  key: string,
  run: () => Promise<T>
) => Promise<T> {
  const running = new Map<string, Promise<T>>();
  const waiting = new Map<string, Promise<T>>();

  async function start(key: string, run: () => Promise<T>): Promise<T> {
    const current = run();
    running.set(key, current);
    try {
      return await current;
    } finally {
      // Not the next one's, which may have begun.
      if (running.get(key) === current) running.delete(key);
    }
  }

  return (key, run) => {
    // First, as the run under way may just have ended and this one not have begun.
    const next = waiting.get(key);
    if (next !== undefined) return next;
    const current = running.get(key);
    if (current === undefined) return start(key, run);
    const begin = () => {
      waiting.delete(key);
      return start(key, run);
    };
    // Whether the run under way fails is no matter of those who wait.
    const queued = current.then(begin, begin);
    waiting.set(key, queued);
    return queued;
  };
}
