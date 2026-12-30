/**
 * Starts the effect stub on its own (`server.ts`), until it is stopped:
 *
 *   node effect-stub/serve.ts --domain <folder> [--domain <folder>] [--port 4470]
 *                             [--upstream <origin>] [--data <file>]
 *
 * `--domain` is the folder of a domain graph, whose actions it answers. `--upstream` answers every
 * other request. `--data` is where it writes the entities' examples, which a binding reads as
 * `{stub.examples.<entity>.<field>}` (graphs/bindings/effects.binding.yaml).
 */
import { parseArgs } from 'node:util';

import { readDomain } from './operations.ts';
import { EFFECT_STUB_PORT, startEffectStub, writeExamples } from './server.ts';

const { values } = parseArgs({
  options: {
    domain: { type: 'string', multiple: true },
    port: { type: 'string', default: String(EFFECT_STUB_PORT) },
    upstream: { type: 'string' },
    data: { type: 'string' },
  },
});
if (values.domain === undefined)
  throw new Error('--domain <folder> is missing');

const domains = values.domain.map(readDomain);
const stub = await startEffectStub({
  domains,
  port: Number(values.port),
  upstream: values.upstream,
});
if (values.data !== undefined) writeExamples(stub, values.data);
const actions = domains.flatMap((domain) =>
  domain.operations.map(({ id }) => id)
);
console.log(
  `effect stub: ${stub.origin} answers ${actions.join(', ') || 'no action'}`
);

const stop = () => void stub.close();
process.once('SIGTERM', stop);
process.once('SIGINT', stop);
