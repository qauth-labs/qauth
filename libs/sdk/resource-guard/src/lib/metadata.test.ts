import { describe, expect, it } from 'vitest';

import { ResourceGuard } from './core';
import {
  buildProtectedResourceMetadata,
  metadataPathForResource,
  metadataUrlForResource,
  PRM_WELL_KNOWN_PREFIX,
} from './metadata';

describe('buildProtectedResourceMetadata', () => {
  it('produces an RFC 9728 document pointing at the AS', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com',
      authorizationServer: 'https://auth.example.com',
    });
    expect(doc).toEqual({
      resource: 'https://mcp.example.com',
      authorization_servers: ['https://auth.example.com'],
      bearer_methods_supported: ['header'],
    });
  });

  it('normalises trailing slashes on resource and AS', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com/',
      authorizationServer: 'https://auth.example.com/',
    });
    expect(doc.resource).toBe('https://mcp.example.com');
    expect(doc.authorization_servers[0]).toBe('https://auth.example.com');
  });

  it('advertises supported scopes when provided', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com',
      authorizationServer: 'https://auth.example.com',
      scopesSupported: ['mcp:read', 'mcp:write'],
    });
    expect(doc.scopes_supported).toEqual(['mcp:read', 'mcp:write']);
  });

  it('omits scopes_supported when the list is empty', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com',
      authorizationServer: 'https://auth.example.com',
      scopesSupported: [],
    });
    expect(doc.scopes_supported).toBeUndefined();
  });

  // #284 — `offline_access` governs refresh-token issuance at the AS, not what
  // this resource authorizes, so the MCP spec keeps it out of scopes_supported.
  it('excludes offline_access from scopes_supported', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com',
      authorizationServer: 'https://auth.example.com',
      scopesSupported: ['mcp:read', 'offline_access', 'mcp:write'],
    });
    expect(doc.scopes_supported).toEqual(['mcp:read', 'mcp:write']);
  });

  it('omits scopes_supported when filtering leaves nothing to advertise', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com',
      authorizationServer: 'https://auth.example.com',
      scopesSupported: ['offline_access'],
    });
    expect(doc.scopes_supported).toBeUndefined();
  });
});

describe('metadataPathForResource (RFC 9728 §3.1)', () => {
  it('uses the bare well-known prefix for a path-less resource', () => {
    expect(metadataPathForResource('https://mcp.example.com')).toBe(
      PRM_WELL_KNOWN_PREFIX
    );
    expect(metadataPathForResource('https://mcp.example.com/')).toBe(
      PRM_WELL_KNOWN_PREFIX
    );
  });

  it('inserts the resource path after the well-known prefix', () => {
    expect(metadataPathForResource('https://host.example.com/mcp/memory')).toBe(
      '/.well-known/oauth-protected-resource/mcp/memory'
    );
  });

  it('strips a trailing slash on the resource path', () => {
    expect(metadataPathForResource('https://host.example.com/mcp/')).toBe(
      '/.well-known/oauth-protected-resource/mcp'
    );
  });

  it('falls back to the bare prefix for a non-URL resource', () => {
    expect(metadataPathForResource('urn:example:resource')).toBe(
      PRM_WELL_KNOWN_PREFIX
    );
  });
});

describe('metadataUrlForResource', () => {
  it('builds an absolute URL on the resource origin', () => {
    expect(metadataUrlForResource('https://mcp.example.com')).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource'
    );
  });

  it('keeps the resource path segment in the URL', () => {
    expect(metadataUrlForResource('https://host.example.com/mcp/memory')).toBe(
      'https://host.example.com/.well-known/oauth-protected-resource/mcp/memory'
    );
  });
});

// #1088 — without `scopesSupported`, the guard's document is the one 0.2.2
// serves, byte for byte: `requiredScopes` as given (a repeated entry repeated,
// as 0.2.2 lists it), `offline_access` left out, and no `scopes_supported`
// key when nothing is left to list.
describe('ResourceGuard.getProtectedResourceMetadata without scopesSupported (as 0.2.2)', () => {
  const RESOURCE = 'https://mcp.example.com';
  const ISSUER = 'https://auth.example.com';
  const BASE = `"resource":"${RESOURCE}","authorization_servers":["${ISSUER}"],"bearer_methods_supported":["header"]`;

  it.each([
    [undefined, `{${BASE}}`],
    [[], `{${BASE}}`],
    [['offline_access'], `{${BASE}}`],
    [['mcp:read'], `{${BASE},"scopes_supported":["mcp:read"]}`],
    [
      ['mcp:read', 'offline_access', 'mcp:write', 'mcp:read'],
      `{${BASE},"scopes_supported":["mcp:read","mcp:write","mcp:read"]}`,
    ],
  ])('requiredScopes %j', (requiredScopes, document) => {
    const guard = new ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
      ...(requiredScopes ? { requiredScopes } : {}),
    });
    expect(JSON.stringify(guard.getProtectedResourceMetadata())).toBe(document);
  });
});

// #1088 — with `scopesSupported`, the guard's document is the one a host
// would otherwise build itself with `buildProtectedResourceMetadata`.
describe('ResourceGuard.getProtectedResourceMetadata with scopesSupported', () => {
  const RESOURCE = 'https://mcp.example.com';
  const ISSUER = 'https://auth.example.com';
  const TOOL_SCOPES = ['notes:read', 'notes:write', 'notes:delete'];

  const guard = (config: {
    requiredScopes?: string[];
    scopesSupported?: string[];
  }) =>
    new ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
      ...config,
    });

  it('lists every supported scope, as buildProtectedResourceMetadata does', () => {
    expect(
      guard({ scopesSupported: TOOL_SCOPES }).getProtectedResourceMetadata()
    ).toEqual(
      buildProtectedResourceMetadata({
        resource: RESOURCE,
        authorizationServer: ISSUER,
        scopesSupported: TOOL_SCOPES,
      })
    );
  });

  it('lists scopesSupported, not requiredScopes alone', () => {
    const doc = guard({
      requiredScopes: ['notes:read'],
      scopesSupported: TOOL_SCOPES,
    }).getProtectedResourceMetadata();
    expect(doc.scopes_supported).toEqual(TOOL_SCOPES);
  });

  it('omits scopes_supported when nothing is left to advertise', () => {
    expect(
      guard({ scopesSupported: [] }).getProtectedResourceMetadata()
    ).not.toHaveProperty('scopes_supported');
    expect(
      guard({
        scopesSupported: ['offline_access'],
      }).getProtectedResourceMetadata()
    ).not.toHaveProperty('scopes_supported');
  });

  it('returns a copy whose scopes a caller cannot change', () => {
    const perTool = guard({ scopesSupported: TOOL_SCOPES });
    perTool
      .getProtectedResourceMetadata()
      .scopes_supported?.push('notes:admin');
    expect(perTool.getProtectedResourceMetadata().scopes_supported).toEqual(
      TOOL_SCOPES
    );
  });
});
