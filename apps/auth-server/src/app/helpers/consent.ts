import {
  type FirstPartyClientFields,
  type FirstPartyProfile,
  redirectTarget,
  resolveFirstPartyProfile,
} from '@qauth-labs/shared-validation';

import { env } from '../../config/env';
import { isAgentClient, isCimdClient } from './client-kind';
import { isDangerousScope, isReservedAdminScope } from './step-up';

/**
 * Minimal view of an oauth_clients row consumed by the consent-screen
 * helpers. Kept local to avoid a `qauth/enforce-module-boundaries`
 * violation (`scope:app` → `scope:infra`) — the full types still live in
 * `@qauth-labs/infra-db` and repositories return them directly.
 *
 * It carries the fields `resolveFirstPartyProfile` reads (ADR-017 Decision
 * 2), required, so the consent decision always sees the operator-set
 * first-party profile the waiver of {@link administrativeConsentFor} rests on.
 */
export interface OAuthClientLike extends FirstPartyClientFields {
  scopes: string[];
  dynamicRegisteredAt: number | null;
  /**
   * `oauth_clients.is_agent`, read through the fail-closed `isAgentClient`:
   * only an explicit `true` makes the client an agent. Required, so no caller
   * of `canSkipConsent` can leave it out and skip the screen for an agent.
   */
  isAgent: boolean;
  /**
   * `oauth_clients.management_api_access` (#656): the operator listed the
   * client for the management API, the CLI client scripts sign in through.
   * Only an explicit `true` lists it. Required, so no caller of
   * `canSkipConsent` can leave it out and skip the screen for such a client.
   */
  managementApiAccess: boolean | null;
}

/**
 * Minimal view of an oauth_consents row consumed by the consent-screen
 * helpers. See {@link OAuthClientLike} for the rationale.
 */
export interface OAuthConsentLike {
  scopes: string[];
  /** RFC 8707 resource → the scopes approved for it (`oauth_consents.resource_scopes`). */
  resourceScopes: Record<string, string[]>;
  revokedAt: number | null;
}

/**
 * True iff every `requested` scope is already present in `granted`. Empty
 * `requested` is trivially covered — the authorization request itself
 * carried no scope, so there is nothing to consent to.
 *
 * Callers use this on the /oauth/authorize GET path to decide whether the
 * consent screen can be skipped for a previously-granted (user, client).
 */
export function isScopeSubset(requested: string[], granted: string[]): boolean {
  if (requested.length === 0) return true;
  const set = new Set(granted);
  for (const s of requested) {
    if (!set.has(s)) return false;
  }
  return true;
}

/**
 * True iff the stored grant covers `scopes` at every one of `resources` (RFC
 * 8707). A `resource` becomes the token's `aud`, any absolute URI is accepted,
 * and nothing else on the authorization-code flow limits it, so the consent
 * screen is where it is decided: the grant records the approved scopes per
 * resource, and an approval for one resource server says nothing about
 * another.
 *
 * Without a `resource` the `aud` is not the client's to choose (the operator-
 * configured audience, else the client_id) and the scopes alone decide.
 */
export function consentCovers(
  consent: OAuthConsentLike,
  scopes: string[],
  resources: readonly string[]
): boolean {
  if (!isScopeSubset(scopes, consent.scopes)) return false;
  // `hasOwn` first: an empty scope set is a subset of anything, and must
  // still not be served for a resource the user never saw.
  return resources.every((resource) => {
    const consented = Object.hasOwn(consent.resourceScopes, resource)
      ? consent.resourceScopes[resource]
      : undefined;
    return consented !== undefined && isScopeSubset(scopes, consented);
  });
}

/**
 * Intersect the client's configured scope allowlist with what the request
 * asks for, preserving the request order and de-duplicating.
 *
 * Matches `authorize.ts`'s existing deny-by-default behaviour: a scope that
 * the client has not been provisioned for is silently dropped instead of
 * being granted.
 */
export function filterRequestedScopes(
  requestedRaw: string | undefined,
  client: OAuthClientLike
): string[] {
  const requested = (requestedRaw ?? '')
    .split(/\s+/)
    .filter((s) => s.length > 0);
  const allow = new Set(client.scopes);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const s of requested) {
    if (!allow.has(s)) continue;
    if (seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

/**
 * An administrative consent (ADR-017 Decision 9): the operator's first-party
 * profile on the client stands for the user's consent, so no consent screen
 * is shown and no `oauth_consents` row is written.
 */
export interface AdministrativeConsent {
  /** The client's resolved first-party profile, the waiver's basis. */
  readonly basis: FirstPartyProfile;
  /** The scopes it covers: the requested ones, already in the client's allowlist. */
  readonly scopes: readonly string[];
}

/**
 * A first-party client's administrative consent set (ADR-017 Decision 4):
 * the requested scopes, already filtered by the client's allowlist, minus the
 * dangerous ones (`isDangerousScope`). Empty for a client whose first-party
 * profile does not resolve (`resolveFirstPartyProfile`, fail-closed).
 *
 * `/oauth/authorize` passes it to `evaluateStepUp` as a first-party client's
 * prior-consent scopes, so a dangerous scope is always an elevation there:
 * the consent screen shows it, and a stored consent does not hide it.
 */
export function administrativeConsentScopes(
  client: FirstPartyClientFields,
  requestedScopes: readonly string[]
): string[] {
  if (resolveFirstPartyProfile(client) === null) return [];
  return requestedScopes.filter((scope) => !isDangerousScope(scope));
}

/**
 * The administrative consent that covers this request, or `null` (ADR-017
 * Decision 9). It covers the request when the client's first-party profile
 * resolves and no requested scope is dangerous: the administrative consent
 * set is then the whole request. Nothing else widens it: any client whose
 * profile does not resolve (no profile, a row that breaks the profile's
 * rules, a policy that does not parse) gets `null`, and a dangerous scope
 * gets `null` for every client, so the screen shows it. Every reserved admin
 * scope (`qauth:admin:*`) is dangerous (#959): the administrative consent
 * never covers an admin sign-in.
 *
 * `prompt=consent` is not read here: `evaluateStepUp` turns it into
 * `requiresConsent`, which every caller checks before it skips the screen.
 * RFC 8707 resources need no stored grant either: the operator vouched for
 * the client that names them, and a QAuth API audience the client does not
 * list was refused before the consent decision.
 *
 * `userConsentOnly` lists the requested scopes only the user's own consent
 * covers: a registered protected resource's scopes the client gets through
 * the resource alone, which its own list does not hold (#1087). No operator
 * vouched for the client having them, so a request for one gets `null`, and
 * a stored consent, or the screen, decides.
 */
export function administrativeConsentFor(
  client: FirstPartyClientFields,
  requestedScopes: readonly string[],
  userConsentOnly: readonly string[] = []
): AdministrativeConsent | null {
  const profile = resolveFirstPartyProfile(client);
  if (profile === null) return null;
  if (requestedScopes.some(isDangerousScope)) return null;
  if (requestedScopes.some((scope) => userConsentOnly.includes(scope)))
    return null;
  return { basis: profile.profile, scopes: [...requestedScopes] };
}

/**
 * What authorized an authorization code, and the refresh-token family its
 * exchange starts (#958): `user` for the user's own decision (the consent
 * screen, or a stored consent the consent skip re-checked), `administrative`
 * for an administrative consent ({@link administrativeConsentFor}). Stored on
 * the code and on every token of the family (`consent_basis`), so
 * `/oauth/token` reads it rather than re-deriving it from the client row.
 */
export type ConsentBasis = 'user' | 'administrative';

/**
 * Whether an administrative consent still stands behind a refresh-token
 * family of this client over `scopes` (#958, ADR-017 Decision 9): the client
 * is not an AI agent (fail-closed `isAgentClient`), its first-party profile
 * resolves now (fail-closed `resolveFirstPartyProfile`), and no scope is
 * dangerous (`isDangerousScope`) or a reserved admin scope (`qauth:admin:*`).
 * The maintainer's decision on #959 classes every reserved admin scope as
 * dangerous, and `isDangerousScope` holds it; this check refuses them itself
 * as well, so a deployment that overrides `isDangerousScope` still never gives
 * an admin token a family without a stored consent.
 *
 * `/oauth/token` asks it of a code minted under an administrative consent
 * before it starts a family without a stored consent, and the refresh grant
 * asks it of such a family at every use. The answer is read from the client
 * as it is now, not as it was at `/oauth/authorize`: a profile removed in
 * between, or a scope that has become dangerous since, starts or keeps no
 * family. A dangerous scope never gets one: the administrative consent never
 * covers it, and only a stored consent gives a family for it.
 */
export function administrativeConsentStands(
  client: FirstPartyClientFields,
  scopes: readonly string[]
): boolean {
  if (isAgentClient(client)) return false;
  if (resolveFirstPartyProfile(client) === null) return false;
  return !scopes.some(
    (scope) => isDangerousScope(scope) || isReservedAdminScope(scope)
  );
}

/**
 * Whether every `/oauth/authorize` request of this client asks for a fresh
 * login as `prompt=login` does (ADR-017 Decision 9): its first-party profile
 * resolves to `native_backend`. Passed to `evaluateStepUp` as
 * `forceFreshLogin`, whatever the request's own `prompt` says, since the
 * backend builds that URL and QAuth does not rely on the parameter arriving
 * intact. The browser leg of a native app then completes only on a sign-in
 * within the window `prompt=login` allows, never on an older live session.
 */
export function forcesLoginPrompt(client: FirstPartyClientFields): boolean {
  return resolveFirstPartyProfile(client)?.profile === 'native_backend';
}

/**
 * Whether nothing about a request assures which client sent it: the client is
 * public, so it proves nothing at the token endpoint, and the redirect URI is
 * no `https` one on a web host, which would at least deliver the code to that
 * host alone (draft-ietf-oauth-v2-1@17 §7.3.1).
 */
function nothingAssuresClient(
  client: OAuthClientLike,
  redirectUri: string
): boolean {
  if (client.tokenEndpointAuthMethod !== 'none') return false;
  return (
    !redirectUri.toLowerCase().startsWith('https:') ||
    redirectTarget(redirectUri)?.target !== 'host'
  );
}

/**
 * Whether the consent screen can be skipped for this (user, client) given
 * the existing consent row, the scopes and RFC 8707 resources being requested
 * now, and the redirect URI the code would go to.
 *
 * Returns true, whatever the consent row, when an administrative consent
 * covers the request ({@link administrativeConsentFor}): an operator-flagged
 * first-party client asking for no dangerous scope and none of
 * `userConsentOnly` (ADR-017 Decision 9, #1087). That is the one condition
 * beside a stored consent.
 *
 * Otherwise returns false when:
 *   - the client is an AI agent (fail-closed `isAgentClient`): every
 *     authorization of an agent shows the screen, which names it as an agent
 *     and says how long it may keep working, even when a stored consent
 *     covers the request (ADR-015 Decision 11, ADR-014 §11)
 *   - the operator listed the client for the management API
 *     (`managementApiAccess`, #656): a public client on a loopback redirect,
 *     which any program on the user's machine can name, so a stored consent
 *     never lets one get a management token without the user's interaction
 *     (draft-ietf-oauth-v2-1@17 §7.3.1)
 *   - the client is public and the code goes to this device or to an app's
 *     own scheme ({@link nothingAssuresClient}): nothing assures which
 *     program asks, so no earlier decision answers for it
 *     (draft-ietf-oauth-v2-1@17 §7.3.1)
 *   - the client's first-party profile resolves and a requested scope is
 *     dangerous (`isDangerousScope`): such a client sees the screen for it
 *     even when a stored consent covers the request (ADR-017 Decision 9).
 *     `/oauth/authorize` reaches the same answer through `evaluateStepUp`,
 *     whose prior-consent scopes for such a client leave dangerous ones out;
 *     this keeps it for a caller that asks only this question
 *   - no active consent row exists
 *   - the requested scopes are not a subset of the granted ones
 *   - the scopes were not granted for every requested resource
 *     (see {@link consentCovers})
 *   - the client registered itself and is still inside the
 *     `DYNAMIC_CLIENT_BADGE_DAYS` window (we force re-consent to give the
 *     user another chance to notice the "New app" warning per issue #150
 *     phishing-defense requirements)
 *
 * A client known by its URL (CIMD) gets that warning too while it is new to
 * the realm ({@link isNewClient}), but is never asked again because of it
 * (#1870). The server fetched its document from the address the screen leads
 * with, so what the person allowed is that verified address, and a stored
 * consent for it stays good. Of a client that registered itself nothing is
 * verified, so there the second look is all the person has.
 *
 * Every caller that would issue a code without the screen asks this
 * question: the browser fast path and `prompt=none` on `/oauth/authorize`,
 * and the re-check of a skip under the consent row's lock in the transaction
 * that mints the code. (The legacy Bearer path, which asked it too, was
 * retired by #524.)
 */
export function canSkipConsent(
  consent: OAuthConsentLike | undefined,
  client: OAuthClientLike,
  requestedScopes: string[],
  requestedResources: readonly string[],
  redirectUri: string,
  userConsentOnly: readonly string[] = []
): boolean {
  if (isAgentClient(client)) return false;
  if (client.managementApiAccess === true) return false;
  if (nothingAssuresClient(client, redirectUri)) return false;
  if (
    resolveFirstPartyProfile(client) !== null &&
    requestedScopes.some(isDangerousScope)
  ) {
    return false;
  }
  if (
    administrativeConsentFor(client, requestedScopes, userConsentOnly) !== null
  )
    return true;
  if (!consent) return false;
  if (consent.revokedAt !== null) return false;
  if (isDynamicClientWithinBadgeWindow(client)) return false;
  return consentCovers(consent, requestedScopes, requestedResources);
}

/**
 * Whether `since` is less than `DYNAMIC_CLIENT_BADGE_DAYS` days ago. Never
 * for a client with no such time, and never when the setting is `0`.
 */
function isWithinBadgeWindow(since: number | null): boolean {
  if (!since) return false;
  if (env.DYNAMIC_CLIENT_BADGE_DAYS <= 0) return false;
  const windowMs = env.DYNAMIC_CLIENT_BADGE_DAYS * 24 * 60 * 60 * 1000;
  return Date.now() - since < windowMs;
}

/**
 * Whether the client registered itself (RFC 7591) so recently that a stored
 * consent does not skip the screen yet: the question of
 * {@link canSkipConsent}. Never for a client with no `dynamicRegisteredAt`,
 * one known by its URL included; whether a screen marks a client as new is
 * {@link isNewClient}.
 */
export function isDynamicClientWithinBadgeWindow(
  client: Pick<OAuthClientLike, 'dynamicRegisteredAt'>
): boolean {
  return isWithinBadgeWindow(client.dynamicRegisteredAt);
}

/** The columns of an oauth_clients row {@link isNewClient} reads. */
export interface NewClientSource {
  /** `registrationType` says how the client was registered (`cimd`, `dynamic`). */
  metadata: Record<string, unknown> | null;
  dynamicRegisteredAt: number | null;
  /**
   * `oauth_clients.created_at`: when the realm first stored the client. `null`
   * for one deleted since. Required, so no caller can leave it out and show a
   * client known by its URL without the mark.
   */
  createdAt: number | null;
}

/**
 * Whether a screen marks the client as new (#150, #1870): the realm has known
 * it for less than `DYNAMIC_CLIENT_BADGE_DAYS` days.
 *
 * - A client that registered itself: since its registration.
 * - A client known by the URL of its metadata document (CIMD): since its row
 *   was first stored in the realm, by its first request or by the seed's
 *   `cimd_clients` grant. Reading the document again keeps `created_at`
 *   (`upsertCimdClient`), so it does not start the count again.
 *
 * Never any other client: one an operator or a developer registered. The mark is a notice
 * and nothing else: whether a stored consent skips the screen is
 * {@link canSkipConsent}'s question.
 */
export function isNewClient(client: NewClientSource): boolean {
  return (
    isDynamicClientWithinBadgeWindow(client) ||
    (isCimdClient(client) && isWithinBadgeWindow(client.createdAt))
  );
}

const DURATION_UNITS: readonly (readonly [seconds: number, name: string])[] = [
  [86_400, 'day'],
  [3_600, 'hour'],
  [60, 'minute'],
  [1, 'second'],
];

/**
 * A whole number of seconds as English prose that names every unit it holds:
 * `3600` is "1 hour", `90000` "1 day and 1 hour", `90061` "1 day, 1 hour,
 * 1 minute and 1 second".
 *
 * Exact, never rounded: the consent screen uses it for a realm's
 * `sso_max_lifespan`, how long an agent may keep working, and must state that
 * limit neither shorter nor longer than it is. A fraction of a second is
 * dropped; the realm stores whole seconds.
 *
 * @param seconds - a duration in seconds, at least 1 (the realm refuses zero
 *   or less)
 */
export function describeDuration(seconds: number): string {
  let rest = Math.floor(seconds);
  const parts: string[] = [];
  for (const [size, name] of DURATION_UNITS) {
    const count = Math.floor(rest / size);
    if (count === 0) continue;
    rest -= count * size;
    parts.push(`${count} ${name}${count === 1 ? '' : 's'}`);
  }
  if (parts.length <= 1) return parts[0] ?? '0 seconds';
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/**
 * Extract the host (with its port) of a redirect URI, for the issuer page an
 * authorization error is shown on instead of a redirect
 * (`helpers/authorization-error.ts`), so the user sees where the link goes.
 * Returns the raw value if it can't be parsed (so the page still shows
 * *something* rather than hiding it). The consent screen does not use it: it
 * shows where the code goes from `clientDisplay` (`helpers/client-display.ts`,
 * #593), which also tells a loopback redirect apart as "this device".
 */
export function redirectHost(redirectUri: string): string {
  try {
    return new URL(redirectUri).host || redirectUri;
  } catch {
    return redirectUri;
  }
}
