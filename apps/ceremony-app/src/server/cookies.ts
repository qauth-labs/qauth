/**
 * What every QAuth cookie's name starts with: the session cookie
 * `__Host-qauth_session`, the flow cookie `__Host-qauth_flow` (#592) and any
 * later one. The proxy strips them from every request to `/ui/*` (ADR-019
 * Decision 5), so the ceremony app never sees them.
 */
export const QAUTH_COOKIE_PREFIX = '__Host-qauth_';

/**
 * The names of the QAuth cookies a `Cookie` header carries, in order: empty
 * when the proxy stripped them, as it must. Browsers since RFC 6265bis match
 * the `__Host-` prefix without regard to case, so this does too: a proxy that
 * strips only one spelling still fails here.
 *
 * Only names are returned, never a value, so a caller can log them.
 */
export function qauthCookieNames(header: string | null | undefined): string[] {
  if (!header) return [];
  const prefix = QAUTH_COOKIE_PREFIX.toLowerCase();
  const names: string[] = [];
  for (const pair of header.split(';')) {
    const equals = pair.indexOf('=');
    const name = (equals === -1 ? pair : pair.slice(0, equals)).trim();
    if (name.toLowerCase().startsWith(prefix)) names.push(name);
  }
  return names;
}
