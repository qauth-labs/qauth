/**
 * Where the spike's processes listen. `SPIKE_PORT_BASE` (default 4710) moves
 * all of them, so two runs on one machine need not clash.
 *
 * Three set-ups share one stub and one client:
 * - `static`: the app renders no framework script, under the spike's policy;
 * - `hydrate`: the app renders TanStack Start's `<Scripts />`, same policy;
 * - `formAction`: the `static` app under the policy with `form-action 'self'`.
 *
 * A fourth app, `transformApp`, renders no `<Scripts />` but answers through
 * Start's own handler; the checks read its HTML directly, with no proxy.
 */
const base = Number(process.env['SPIKE_PORT_BASE'] ?? 4710);

export const PORTS = {
  staticProxy: base,
  staticApp: base + 1,
  stub: base + 2,
  client: base + 3,
  hydrateProxy: base + 10,
  hydrateApp: base + 11,
  formActionProxy: base + 20,
  transformApp: base + 31,
} as const;

/** The realm origin of a proxy: `localhost`, so a `__Host-` cookie is kept over http. */
export const realmOrigin = (port: number) => `http://localhost:${port}`;

/** The client's origin: another host, so the redirect after success leaves the realm. */
export const CLIENT_ORIGIN = `http://127.0.0.1:${PORTS.client}`;

export const ORIGINS = {
  static: realmOrigin(PORTS.staticProxy),
  hydrate: realmOrigin(PORTS.hydrateProxy),
  formAction: realmOrigin(PORTS.formActionProxy),
} as const;
