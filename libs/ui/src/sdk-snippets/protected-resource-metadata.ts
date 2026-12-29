/**
 * The RFC 9728 protected resource metadata a registered resource server
 * publishes (#605): the document `@qauth-labs/resource-guard` serves for the
 * configuration {@link protectApiSnippet} shows, where it serves it, and its
 * absolute URL. The developer portal's resource server page shows it to
 * copy, before the server runs.
 *
 * Plain data, no I/O and no SDK import: the consoles bundle no SDK. A unit
 * test holds it equal to what the SDK serves for the same configuration.
 */

/** RFC 9728 §3.1: the well-known suffix of a protected resource's metadata. */
const WELL_KNOWN = '/.well-known/oauth-protected-resource';

/**
 * Scopes that concern the authorization server, not the resource: the SDK
 * never advertises them, as the MCP authorization spec says a protected
 * resource should not.
 */
const NON_RESOURCE_SCOPES: ReadonlySet<string> = new Set(['offline_access']);

/** The document, with the members the SDK's guard writes for this configuration. */
export interface ProtectedResourceMetadata {
  readonly resource: string;
  readonly authorization_servers: readonly string[];
  readonly scopes_supported?: readonly string[];
  readonly bearer_methods_supported: readonly string[];
}

/** What the page knows: the resource server's indicator and scopes, and the realm's issuer. */
export interface ProtectedResourceMetadataInput {
  readonly resource: string;
  readonly issuer: string;
  readonly scopes: readonly string[];
}

/** The document, and where the resource server serves it. */
export interface ResourceServerMetadata {
  readonly metadata: ProtectedResourceMetadata;
  /** Its path on the resource server's origin (RFC 9728 §3.1). */
  readonly path: string;
  /** Its absolute URL, which the guard's `WWW-Authenticate` challenge names (RFC 9728 §5.1). */
  readonly url: string;
}

/** A value with one trailing slash taken off, but a bare `/`. */
function withoutTrailingSlash(value: string): string {
  return value.length > 1 && value.endsWith('/') ? value.slice(0, -1) : value;
}

/** The well-known path of the metadata of `resource`: the suffix, then the resource's path. */
function metadataPath(resource: string): string {
  let pathname: string;
  try {
    pathname = new URL(resource).pathname;
  } catch {
    pathname = '/';
  }
  if (!pathname.startsWith('/')) return WELL_KNOWN;
  const path = withoutTrailingSlash(pathname);
  return path === '' || path === '/' ? WELL_KNOWN : `${WELL_KNOWN}${path}`;
}

/** The metadata `resource` publishes when the realm whose issuer is `issuer` protects it. */
export function protectedResourceMetadata(
  input: ProtectedResourceMetadataInput
): ResourceServerMetadata {
  const scopes = [...new Set(input.scopes)].filter(
    (scope) => !NON_RESOURCE_SCOPES.has(scope)
  );
  const path = metadataPath(input.resource);
  let url = path;
  try {
    url = `${new URL(input.resource).origin}${path}`;
  } catch {
    // Not a URL: the path alone, as the SDK answers.
  }
  return {
    metadata: {
      resource: withoutTrailingSlash(input.resource),
      authorization_servers: [withoutTrailingSlash(input.issuer)],
      ...(scopes.length > 0 ? { scopes_supported: scopes } : {}),
      bearer_methods_supported: ['header'],
    },
    path,
    url,
  };
}
