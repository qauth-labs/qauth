import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { DEPLOY_DIR, WORKSPACE_ROOT } from './helpers/compose';

/**
 * The distributed deployment's proxy site against the auth server's routes
 * (#709; ADR-019 Decisions 5 and 8), read from the files, without Docker:
 * every route of the web role is one `proxy/site/realms.conf` sends to the
 * web nodes, no route it leaves to the api nodes is a web one, and no route
 * of the auth server stands under `/ui/`, which goes to the ceremony app.
 */

const ROUTES_DIR = join(WORKSPACE_ROOT, 'apps/auth-server/src/app/routes');
const read = (path: string) => readFileSync(path, 'utf8');
const site = read(join(DEPLOY_DIR, 'proxy/site/realms.conf'));

/** The path constants a route module names in place of a literal, and their values. */
const PATH_CONSTANTS: Readonly<Record<string, string>> = {
  ACCOUNT_STATUS_PATH: '/interaction/v1-rc.0/account/status',
  START_ROUTE: '/interaction/v1-rc.0/upstream/:type/start',
};

/** The modules that mount routes of plugins, whose own files name no path. */
const PLUGIN_ROUTES: Readonly<Record<string, readonly string[]>> = {
  upstream: ['GET /upstream/:type/callback', 'POST /upstream/:type/callback'],
};

interface RouteModule {
  readonly module: string;
  readonly prefix: string;
  readonly web: boolean;
  /** `METHOD /path`, as the module registers them. */
  readonly routes: readonly string[];
}

/** A route module's source file: `<module>.ts`, or its directory's `index.ts`. */
function sourceOf(module: string): string {
  try {
    return read(join(ROUTES_DIR, `${module}.ts`));
  } catch {
    return read(join(ROUTES_DIR, module, 'index.ts'));
  }
}

/** Every entry of the route manifest, read from its source. */
function routeModules(): RouteModule[] {
  const manifest = read(join(WORKSPACE_ROOT, 'apps/auth-server/src/app/route-manifest.ts'));
  const entries = manifest
    .slice(manifest.indexOf('export const ROUTE_MANIFEST'))
    .split(/^ {4}module: /m)
    .slice(1);
  return entries.map((entry) => {
    const module = /^'([^']+)'/.exec(entry)?.[1];
    if (module === undefined) throw new Error(`No module name in ${entry.slice(0, 80)}`);
    const roles = /^ {4}roles: ([^\n]+),$/m.exec(entry)?.[1];
    if (roles === undefined) throw new Error(`${module} names no roles`);
    const prefix = /^ {4}prefix: '([^']+)'/m.exec(entry)?.[1] ?? '';
    const web = roles.includes("'web'");
    return { module, prefix, web, routes: web ? routesOf(module, prefix) : [] };
  });
}

/** The routes of a web module, from its `.get(` and `.post(` calls. */
function routesOf(module: string, prefix: string): readonly string[] {
  if (PLUGIN_ROUTES[module] !== undefined) return PLUGIN_ROUTES[module];
  const calls = sourceOf(module).matchAll(
    /\.(get|post|put|patch|delete)\(\s*(?:'(\/[^']*)'|([A-Z][A-Z_]+)),/g
  );
  const routes = [...calls].map(([, method = '', literal, constant]) => {
    const path = literal ?? PATH_CONSTANTS[constant ?? ''];
    if (path === undefined) throw new Error(`${module} registers ${constant}: name its value here`);
    return `${method.toUpperCase()} ${prefix}${path}`;
  });
  if (routes.length === 0) throw new Error(`No route found in the web module ${module}`);
  return routes;
}

/** A path a client would request for a route: each parameter filled in. */
const sample = (path: string) => path.replace(/:[a-zA-Z]+/g, 'x1').replace(/(?<=.)\/$/, '');

/** The upstream realms.conf sends `method path` to: its own locations, else the api nodes. */
function upstreamOf(method: string, path: string): string {
  const locations = [
    ...site.matchAll(/^ {4}location (=|\^~) (\S+) \{[^}]*?proxy_pass http:\/\/(\$?[a-z_]+)/gm),
  ].map(([, modifier, location = '', upstream = '']) => ({ modifier, location, upstream }));
  // nginx: an exact match first, then the longest `^~` prefix.
  const match =
    locations.find(({ modifier, location }) => modifier === '=' && location === path) ??
    locations
      .filter(({ modifier, location }) => modifier === '^~' && path.startsWith(location))
      .sort((a, b) => b.location.length - a.location.length)[0];
  if (match === undefined) return 'qauth_auth_server';
  if (!match.upstream.startsWith('$')) return match.upstream;
  const map = new RegExp(`^map \\$request_method \\${match.upstream} \\{([^}]*)\\}`, 'm').exec(
    site
  )?.[1];
  const values = Object.fromEntries(
    [...(map ?? '').matchAll(/^\s+(\S+)\s+(\S+);$/gm)].map(([, key, value]) => [key, value])
  );
  return values[method] ?? values['default'] ?? 'no upstream';
}

describe('the distributed deployment’s proxy site and the auth server’s routes', () => {
  const modules = routeModules();
  const webRoutes = modules.flatMap(({ routes }) => routes);

  it('reads the manifest: the authorization endpoint, the Interaction API and the verification form are web routes', () => {
    expect(webRoutes).toEqual(
      expect.arrayContaining([
        'GET /oauth/authorize',
        'POST /interaction/v1-rc.0/:interactionId/answer',
        'GET /interaction/v1-rc.0/account/status',
        'GET /interaction/v1-rc.0/upstream/:type/start',
        'GET /auth/verify',
        'POST /auth/verify/form',
        'GET /approvals/:realmId/:approvalId',
      ])
    );
  });

  it.each(webRoutes)('sends %s to the web nodes', (route) => {
    const [method = '', path = ''] = route.split(' ');
    expect(upstreamOf(method, sample(path))).toBe('qauth_web');
  });

  it.each([
    'POST /auth/verify',
    'POST /auth/login',
    'POST /oauth/token',
    'POST /oauth/register',
    'GET /oauth/userinfo',
    'GET /interaction/v1-rc.0/openapi.json',
    'GET /.well-known/openid-configuration',
  ])('leaves %s to the api nodes', (route) => {
    const [method = '', path = ''] = route.split(' ');
    expect(upstreamOf(method, path)).toBe('qauth_auth_server');
  });

  it('names no location under /ui: the ceremony app’s paths follow the shared realm rules', () => {
    expect(site).toMatch(/^ {4}include \/etc\/nginx\/qauth\/realm\.conf;$/m);
    expect(
      [...site.matchAll(/location\s+\S+\s+(\S+)/g)].map(([, path]) => path)
    ).not.toContainEqual(expect.stringMatching(/^\/ui/i));
  });

  it('no route of the auth server stands under /ui (ADR-019 Decision 5)', () => {
    for (const { module, prefix } of modules) {
      expect(module, 'the module').not.toMatch(/^ui(\/|$)/);
      expect(prefix, module).not.toMatch(/^\/ui(\/|$)/);
    }
    for (const route of webRoutes) expect(route).not.toMatch(/ \/ui(\/|$)/);
  });
});
