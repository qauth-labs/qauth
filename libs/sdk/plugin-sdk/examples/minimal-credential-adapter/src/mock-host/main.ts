/**
 * The mock host as a program: `node main.ts [--address 127.0.0.1] [--port 0]`.
 *
 * Once it listens it writes one line of JSON to its standard output, `origin` and
 * the `certificate` to trust, and runs until it gets SIGTERM or SIGINT. It starts
 * with nothing on it: a test fills it through the control path (`control.ts`).
 */
import { parseArgs } from 'node:util';

import { startMockHost } from './server.ts';

const { values } = parseArgs({
  options: {
    address: { type: 'string', default: '127.0.0.1' },
    port: { type: 'string', default: '0' },
  },
});
const { origin, certificate, close } = await startMockHost({
  address: values.address,
  port: Number(values.port),
});
for (const signal of ['SIGINT', 'SIGTERM'] as const)
  process.once(signal, () => void close());
console.log(JSON.stringify({ origin, certificate }));
