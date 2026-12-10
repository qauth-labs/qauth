/**
 * Serves the built account console for the browser checks of apps/ui-checks
 * (`pages.json`): `dist/apps/account-console/server/index.mjs`, which the
 * command in `pages.json` builds first, on 127.0.0.1:4440, with a session
 * secret made for this run alone. The console sets its own headers, so the
 * checks run under the policy a deployment sends, with no front before it.
 *
 * Node built-ins only, run with Node's type stripping: `node checks/serve.mts`
 * from apps/account-console. It stops the server on SIGTERM or SIGINT, and
 * exits when the server does.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';

const app = spawn(process.execPath, ['../../dist/apps/account-console/server/index.mjs'], {
  cwd: join(import.meta.dirname, '..'),
  env: {
    ...process.env,
    PORT: '4440',
    HOST: '127.0.0.1',
    ACCOUNT_CONSOLE_SESSION_SECRET: randomBytes(48).toString('base64'),
  },
  stdio: ['ignore', 'inherit', 'inherit'],
});

const stop = (): void => {
  app.kill('SIGTERM');
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
app.on('exit', (code, signal) => {
  process.exitCode = code ?? (signal === 'SIGTERM' ? 0 : 1);
});
