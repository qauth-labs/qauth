#!/usr/bin/env node
/**
 * Spends the rate limit of an address, for the bindings under graphs/ (#565, #568): a binding runs it
 * in the setup of the scenario whose next request the server has to refuse.
 *
 *   spend-limit.mjs <url> <count> <content type> <body>
 *
 * It sends the request `count` times, many at once, from this machine: the address a replay's own
 * requests come from too. delurio's `repeat` sends them one after another from delur.io, which takes
 * longer than the minute the count of `/oauth/token` is kept for.
 */
const AT_ONCE = 25;
const [url, count, type, body] = process.argv.slice(2);

try {
  if (
    !URL.canParse(url ?? '') ||
    !/^[1-9]\d*$/.test(count ?? '') ||
    !type ||
    body === undefined
  ) {
    throw new Error('<url> <count> <content type> <body>');
  }
  let left = Number(count);
  const sender = async () => {
    while (left > 0) {
      left -= 1;
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': type },
        body,
        signal: AbortSignal.timeout(30_000),
      });
      await response.arrayBuffer();
      if (response.status >= 500)
        throw new Error(`the server answered ${response.status}`);
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, sender));
} catch (error) {
  console.error(`spend-limit: ${error.message}`);
  process.exitCode = 1;
}
