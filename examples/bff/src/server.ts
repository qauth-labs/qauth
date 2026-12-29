/**
 * Run the BFF: `pnpm --dir examples bff`.
 *
 * QAUTH_ISSUER          the realm's issuer (default http://localhost:3000)
 * QAUTH_CLIENT_ID       the BFF's client (default examples-bff)
 * QAUTH_CLIENT_SECRET   its secret, as the seed printed it (required)
 * BFF_URL               this server's origin (default http://localhost:4001)
 * API_URL               the notes API (default http://localhost:4000)
 * HOST                  the address to listen on (default: loopback)
 */
import { buildBff } from './app.js';

const clientSecret = process.env['QAUTH_CLIENT_SECRET'];
if (clientSecret === undefined || clientSecret === '') {
  throw new Error(
    'set QAUTH_CLIENT_SECRET to the secret the seed printed for the BFF client'
  );
}
const origin = process.env['BFF_URL'] ?? 'http://localhost:4001';

const app = await buildBff({
  issuer: process.env['QAUTH_ISSUER'] ?? 'http://localhost:3000',
  clientId: process.env['QAUTH_CLIENT_ID'] ?? 'examples-bff',
  clientSecret,
  origin,
  apiUrl: process.env['API_URL'] ?? 'http://localhost:4000',
  logger: true,
});
const url = new URL(origin);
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
