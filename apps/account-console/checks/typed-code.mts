/**
 * What a walk of a replay types as its code (graphs/bindings/account-console.binding.yaml):
 *
 *   node checks/typed-code.mts mailed | shown | <a code>
 *
 * `mailed` is the code the fake realm mailed to the new address of the person the walk signed in,
 * `shown` the one their authenticator app shows for the set-up that waits, and anything else is
 * typed as it is. It writes `{ "typed": <code> }` to dist/ui-checks/replay/account-console.json,
 * which the binding reads. Exit 1 when the check server (serve.mts) has no such code.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const OUTPUT = join(
  import.meta.dirname,
  '../../../dist/ui-checks/replay/account-console.json'
);
const KINDS: Readonly<Record<string, 'address' | 'totp'>> = {
  mailed: 'address',
  shown: 'totp',
};

const [asked = ''] = process.argv.slice(2);
const kind = KINDS[asked];
let typed: string | undefined = asked;
if (kind !== undefined) {
  const answer = await fetch('http://127.0.0.1:4440/checks/codes', {
    signal: AbortSignal.timeout(20_000),
  });
  typed = ((await answer.json()) as Partial<Record<string, string>>)[kind];
}
if (!typed) {
  console.error(`typed-code: the fake realm has no code that was ${asked}`);
  process.exitCode = 1;
} else {
  mkdirSync(dirname(OUTPUT), { recursive: true });
  writeFileSync(OUTPUT, `${JSON.stringify({ typed })}\n`);
}
