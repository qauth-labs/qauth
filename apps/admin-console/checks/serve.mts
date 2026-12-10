/**
 * Serves the built admin console for the browser checks of apps/ui-checks
 * (`pages.json`): `dist/apps/admin-console/server/index.mjs`, which the
 * command in `pages.json` builds first, on 127.0.0.1:4450, with a session
 * secret made for this run alone. The console sets its own headers, so the
 * checks run under the policy a deployment sends, with no front before it.
 *
 * Node built-ins only, run with Node's type stripping: `node checks/serve.mts`
 * from apps/admin-console. It stops the server on SIGTERM or SIGINT, and
 * exits when the server does.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';

const app = spawn(process.execPath, ['../../dist/apps/admin-console/server/index.mjs'], {
  cwd: join(import.meta.dirname, '..'),
  env: {
    ...process.env,
    PORT: '4450',
    HOST: '127.0.0.1',
    ADMIN_CONSOLE_SESSION_SECRET: randomBytes(48).toString('base64'),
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
