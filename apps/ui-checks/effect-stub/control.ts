/**
 * Tells a running effect stub how to answer: the command a binding runs (its `setup` and `events`).
 *
 *   node effect-stub/control.ts ok <action>               it answers the entity's example (the default)
 *   node effect-stub/control.ts hold <action>             its requests wait until they are released
 *   node effect-stub/control.ts fail <action> [<code>]    it fails with this refusal, or as a server that broke
 *   node effect-stub/control.ts release [<action>] [--fail <code>]
 *                                                         what is held gets its answer: the example, or the failure
 *
 * `<action>` is a name of the domain, such as `Consent.revoke`; `<code>` one of its refusals, or
 * `5xx`. The stub is at EFFECT_STUB_URL, or http://127.0.0.1:4470. Exit 1 when it refuses.
 */
import { parseArgs } from 'node:util';

const USAGE =
  'usage: control.ts ok|hold <action> | fail <action> [<code>] | release [<action>] [--fail <code>]';

/** The path and the body of the request the arguments ask for; null when they ask for none. */
function requestOf(args: readonly string[], failure: string | undefined) {
  const [command, action, code, ...rest] = args;
  if (rest.length > 0) return null;
  if (command === 'release' && code === undefined) {
    const as =
      failure === undefined ? { mode: 'ok' } : { mode: 'fail', code: failure };
    return { path: 'release', body: { action, as } };
  }
  if (action === undefined || failure !== undefined) return null;
  if (command === 'fail')
    return { path: 'set', body: { action, to: { mode: 'fail', code } } };
  if ((command === 'ok' || command === 'hold') && code === undefined) {
    return { path: 'set', body: { action, to: { mode: command } } };
  }
  return null;
}

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: { fail: { type: 'string' } },
});
const request = requestOf(positionals, values.fail);
if (request === null) {
  console.error(USAGE);
  process.exitCode = 1;
} else {
  const stub = process.env['EFFECT_STUB_URL'] ?? 'http://127.0.0.1:4470';
  const answer = await fetch(new URL(`/__effect-stub/${request.path}`, stub), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(request.body),
    signal: AbortSignal.timeout(20_000),
  });
  if (!answer.ok) {
    const { detail } = (await answer.json()) as { detail?: string };
    console.error(`effect stub: ${detail ?? answer.status}`);
    process.exitCode = 1;
  }
}
