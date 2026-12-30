import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { describe, expect, it } from 'vitest';

import { protectApiSnippet } from './index';
import { protectedResourceMetadata } from './protected-resource-metadata';

/**
 * The metadata the developer portal shows for a resource server (#605) is
 * what `@qauth-labs/resource-guard` serves for the same configuration: the
 * document, its path and its URL. A library of the consoles may not depend
 * on an SDK, so the SDK is loaded by its entry point, as the auth server's
 * suites load it.
 */

interface ResourceGuardInstance {
  getProtectedResourceMetadata(): unknown;
  getMetadataPath(): string;
  getMetadataUrl(): string;
}

interface ResourceGuardModule {
  readonly ResourceGuard: new (
    config: Record<string, unknown>
  ) => ResourceGuardInstance;
}

/** The guard's package, by its entry point (`exports["."]` of its package.json). */
async function loadResourceGuard(): Promise<ResourceGuardModule> {
  const entry = pathToFileURL(
    resolve(__dirname, '../../../sdk/resource-guard/src/index.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as ResourceGuardModule;
}

const CONFIGURATIONS = [
  {
    resource: 'https://mcp.example.com/mcp',
    issuer: 'https://auth.example.com',
    scopes: ['notes:read', 'notes:write'],
  },
  // A trailing slash on either, and a resource at the origin's root.
  {
    resource: 'https://mcp.example.com/',
    issuer: 'https://auth.example.com/',
    scopes: ['a:b'],
  },
  // A deeper path, a port, a repeated scope and one the guard never advertises.
  {
    resource: 'https://mcp.example.com:8443/tools/notes/',
    issuer: 'https://auth.example.com/realms/acme',
    scopes: ['notes:read', 'offline_access', 'notes:read'],
  },
  // A development realm's loopback resource.
  {
    resource: 'http://localhost:8088/mcp',
    issuer: 'http://localhost:3000',
    scopes: ['x:y'],
  },
  // Only a scope the guard never advertises: no scopes_supported at all.
  {
    resource: 'https://mcp.example.com/mcp',
    issuer: 'https://auth.example.com',
    scopes: ['offline_access'],
  },
] as const;

describe('the metadata of a resource server (#605)', () => {
  it.each(CONFIGURATIONS)(
    'is what resource-guard serves for $resource',
    async ({ resource, issuer, scopes }) => {
      const { ResourceGuard } = await loadResourceGuard();
      const guard = new ResourceGuard({
        resource,
        authorizationServer: issuer,
        scopesSupported: [...scopes],
      });
      const generated = protectedResourceMetadata({ resource, issuer, scopes });
      expect(generated.metadata).toEqual(guard.getProtectedResourceMetadata());
      expect(generated.path).toBe(guard.getMetadataPath());
      expect(generated.url).toBe(guard.getMetadataUrl());
    }
  );

  it('describes the configuration the snippet shows', () => {
    const resource = 'https://mcp.example.com/mcp';
    const issuer = 'https://auth.example.com';
    const scopes = ['notes:read', 'notes:write'];
    const { code } = protectApiSnippet({ resource, issuer, scopes });
    expect(code).toContain(`resource: '${resource}',`);
    expect(code).toContain(`authorizationServer: '${issuer}',`);
    expect(code).toContain("scopesSupported: ['notes:read', 'notes:write'],");
    expect(code).toContain("app.requireScopes('notes:read')");
    const { metadata } = protectedResourceMetadata({
      resource,
      issuer,
      scopes,
    });
    expect(metadata.scopes_supported).toEqual(scopes);
  });

  it('keeps the example scopes and resource when the console knows none', () => {
    const { code } = protectApiSnippet({ scopes: [] });
    expect(code).toContain("resource: 'https://api.example.com',");
    expect(code).toContain("scopesSupported: ['notes:read', 'notes:write'],");
  });
});
