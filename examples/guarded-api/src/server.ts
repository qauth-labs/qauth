/**
 * Run the guarded API: `pnpm --dir examples guarded-api`.
 *
 * QAUTH_ISSUER       the realm's issuer (default http://localhost:3000)
 * API_URL            this API's URL, the tokens' audience (default http://localhost:4000)
 * HOST               the address to listen on (default: loopback)
 */
import { buildGuardedApi } from './app.js';

const issuer = process.env['QAUTH_ISSUER'] ?? 'http://localhost:3000';
const resource = process.env['API_URL'] ?? 'http://localhost:4000';

const app = await buildGuardedApi({ issuer, resource, logger: true });
const url = new URL(resource);
// Loopback unless HOST names another address: the example serves plain http.
// On localhost, Fastify listens on every address the name has (127.0.0.1 and ::1).
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];
await app.listen({
  host:
    process.env['HOST'] ??
    (LOOPBACK.includes(url.hostname)
      ? url.hostname.replace(/^\[|\]$/g, '')
      : '127.0.0.1'),
  port: Number(url.port || (url.protocol === 'https:' ? 443 : 80)),
});
