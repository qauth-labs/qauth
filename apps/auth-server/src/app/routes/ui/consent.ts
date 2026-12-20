import { InvalidCsrfTokenError } from '@qauth-labs/shared-errors';
import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import type { FastifyInstance } from 'fastify';
import { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { MINT_TRANSACTION, STEP_UP_FRESH_AUTH_WINDOW_MS } from '../../constants';
import { mintAuthorizationCode } from '../../helpers/authorization-code';
import { sendAuthorizationError } from '../../helpers/authorization-error';
import { subjectGrant } from '../../helpers/authorization-subject';
import { resolveBrowserSession } from '../../helpers/browser-session';
import {
  findExceedingAgentScopesForClient,
  unlistedReservedAudiences,
  userGrantDefaultAudience,
} from '../../helpers/client-auth';
import { clientDisplay } from '../../helpers/client-display';
import {
  isAgentClient,
  resolveClient,
  unresolvedClientError,
} from '../../helpers/client-resolution';
import { isClientUsable, unusableClientError } from '../../helpers/client-status';
import {
  agentPersistenceLine,
  canSkipConsent,
  consentCovers,
  forcesLoginPrompt,
  STORED_CONSENT_LINE,
} from '../../helpers/consent';
import { malformedDpopJktError, readAuthorizationDpopJkt } from '../../helpers/dpop';
import { resolveEnvironmentPolicy } from '../../helpers/environment-policy';
import { allowFormActionTo, formActionSourceOf } from '../../helpers/form-action';
import { html, render, safe } from '../../helpers/html';
import { consentAudienceOf } from '../../helpers/mapped-audiences';
import {
  buildRedirectUrl,
  isRedirectUriAllowedForPolicy,
  redirectUriMatchesRegistered,
  redirectUriNotPermittedError,
  unregisteredRedirectUriError,
} from '../../helpers/oauth-redirect';
import { redirectToLoginWithPendingAuthorization } from '../../helpers/pending-authorization';
import {
  grantRequestedScopes,
  registeredResourcesOf,
  resourceScopeDisplay,
  uiLocalesOf,
} from '../../helpers/protected-resources';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { realmIssuer } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import {
  catalogScopeDisplay,
  scopeCatalogOf,
  withCatalogCeiling,
} from '../../helpers/scope-catalog';
import { highestAgentModeInScopes } from '../../helpers/scope-modes';
import { csrfTokensEqual, generateCsrfToken } from '../../helpers/session-cookie';
import {
  burnConsentCsrfToken,
  readSessionSideRecord,
  writeSessionSideRecord,
} from '../../helpers/session-side-record';
import { evaluateStepUp, isDangerousScope, parsePromptMode } from '../../helpers/step-up';
import { uiStylesheetLink } from '../../helpers/ui-assets';
import { emitUserEvent } from '../../helpers/user-events';
import { markRelaxedCsp } from '../../plugins/security-headers';
import { type ConsentForm, consentFormSchema } from '../../schemas/consent';
import { authorizeQuerySchema } from '../../schemas/oauth';

/**
 * Order-independent equality of two scope sets. Used by the consent POST to
 * confirm the POSTed (allowlist-filtered) scopes match exactly the set bound to
 * the session on the GET render — defence against a tampered hidden `scope`
 * field. Both inputs are already de-duplicated by `grantRequestedScopes`.
 */
function scopeSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const set = new Set(a);
  return b.every((s) => set.has(s));
}

/**
 * Order- and duplicate-independent equality of two RFC 8707 resource lists.
 * Unlike scopes, `resource` values are not de-duplicated by the schema.
 */
function resourceSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  const left = new Set(a);
  const right = new Set(b);
  return left.size === right.size && [...right].every((r) => left.has(r));
}

/**
 * Whether an active stored consent of the user's covers `request` (#916): the
 * request's scopes at every RFC 8707 resource it names (`consentCovers`), the
 * rule `/oauth/token` starts a refresh-token family under.
 */
async function storedConsentCoversRequest(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  oauthClientId: string,
  request: { scopes: string[]; resources: readonly string[] }
): Promise<boolean> {
  const consent = await fastify.repositories.oauthConsents.findActive(
    realmId,
    userId,
    oauthClientId
  );
  return consent !== undefined && consentCovers(consent, request.scopes, request.resources);
}

/**
 * Consent screen & Allow/Deny POST handler (issue #150).
 *
 * GET  /ui/consent — server-renders the consent page given the same query
 *                    parameters as /oauth/authorize. Expects a signed
 *                    session cookie; otherwise redirects to the login page
 *                    with `return_to=/ui/resume/<handle>`, the authorize URL
 *                    itself being parked server-side (#316 follow-up).
 * POST /ui/consent — processes Allow / Deny; on Allow, issues an
 *                    authorization code and redirects to redirect_uri; on
 *                    Deny, redirects with error=access_denied (RFC 6749
 *                    §4.1.2.1). CSRF-protected via a form token bound to
 *                    the signed session cookie.
 */

function buildAuthorizeUrl(query: Record<string, string | string[] | number | undefined>): string {
  const u = new URL('/oauth/authorize', 'http://placeholder');
  for (const [k, v] of Object.entries(query)) {
    if (v == null) continue;
    // RFC 8707: `resource` may be multi-valued — append one param per entry
    // so every requested resource survives the login round-trip.
    if (Array.isArray(v)) {
      for (const entry of v) {
        if (entry !== '') u.searchParams.append(k, entry);
      }
    } else {
      // `max_age` arrives as a number from the parsed query; stringify before
      // appending. Empty strings are dropped to keep the URL clean.
      const s = String(v);
      if (s !== '') u.searchParams.set(k, s);
    }
  }
  // Return only the path + query portion; login's return_to rejects absolute.
  return `${u.pathname}?${u.searchParams.toString()}`;
}

/**
 * The heading's subject: the verified host with its registrable domain in
 * bold, or "An unverified app". Never the name the client declared
 * (ADR-019 Decision 6, #593).
 */
function clientSubject(client: ClientDisplay) {
  const verified = client.verifiedDomain;
  if (!verified) return html`An unverified app`;
  const { host, registrableDomain } = verified;
  const prefix = host.endsWith(registrableDomain)
    ? host.slice(0, host.length - registrableDomain.length)
    : '';
  const highlighted = prefix === '' ? host : registrableDomain;
  return html`<span class="domain">${prefix}<strong>${highlighted}</strong></span>`;
}

/** The page title: the verified host, or a plain statement that there is none. */
function clientTitle(client: ClientDisplay): string {
  return client.verifiedDomain
    ? `Authorize ${client.verifiedDomain.host}`
    : 'Authorize an unverified app';
}

/**
 * Who the client is, in the order of ADR-019 Decision 6: what the server
 * verified (or that it verified nothing), a shared-hosting flag, where the
 * code goes with the "this device" warning, and only then the name the client
 * declared, marked as declared. Every value comes from `clientDisplay`; this
 * page computes none of it.
 */
function clientBlock(client: ClientDisplay) {
  const verifiedLine =
    client.kind === 'cimd'
      ? html`<p class="verified">The app's details are published at this address.</p>`
      : client.kind === 'admin_registered'
        ? html`<p class="verified">Verified by the operator of this server.</p>`
        : html`<div class="badge">
            This server could not verify who runs this app. Continue only if you trust where it
            sends you.
          </div>`;

  const sharedHosting = client.verifiedDomain?.sharedHosting
    ? html`<div class="warn">
        This address is on a shared hosting service, where anyone can publish an app. Make sure the
        whole address is the one you expect.
      </div>`
    : safe('');

  const redirect = client.redirect;
  const redirectBlock =
    redirect === undefined
      ? safe('')
      : redirect.target === 'this_device'
        ? html`<p class="redirect"><strong>You will be redirected to:</strong> this device</p>
            <div class="warn">
              This app will receive your authorization code on this device. Only continue if you
              started this sign-in yourself.
            </div>`
        : redirect.target === 'app'
          ? html`<p class="redirect">
              <strong>You will be redirected to:</strong> the app
              <code>${redirect.scheme ?? ''}</code>
            </p>`
          : html`<p class="redirect">
              <strong>You will be redirected to:</strong> <code>${redirect.host ?? ''}</code>
            </p>`;

  const declaredName = client.declaredName
    ? html`<p class="declared">
        Name declared by the app: <bdi class="declared-name">${client.declaredName}</bdi>
      </p>`
    : safe('');

  const badge = client.newClient
    ? html`<div class="badge">
        Newly registered application — double-check the address before approving.
      </div>`
    : safe('');

  return html`${verifiedLine} ${sharedHosting} ${redirectBlock} ${declaredName} ${badge}`;
}

function consentPage(opts: {
  /** Who the client is (`helpers/client-display.ts`). */
  client: ClientDisplay;
  audience: string[];
  scopes: string[];
  /**
   * The consent text of a registered protected resource's scope (#1087), or
   * of the realm's scope catalog for every other scope it holds (#702), in
   * the request's `ui_locales` or English, by scope. A scope it does not hold
   * is shown as its value.
   */
  scopeTexts: ReadonlyMap<string, string>;
  csrfToken: string;
  /** Per-request CSP nonce (issue #113) stamped onto the page's own inline <style>. */
  cspNonce: string;
  authorizeParams: Record<string, string | undefined>;
  /** RFC 8707 resource indicators — emitted as one hidden input per URI. */
  resources: string[];
  userIdentifier: string;
  /**
   * ADR-014 §11 (#845): for an agent client (fail-closed `isAgentClient`), the
   * realm's `sso_max_lifespan` the persistence line names, `null` when the
   * realm sets none. Absent for any other client, whose page has neither line.
   *
   * `storedConsent` (#916): a stored consent of the user's already covers the
   * request, so the page says that consent keeps working until it is revoked
   * in place of the "Remember this decision" box, which could not change it.
   */
  agent?: { ssoMaxLifespanSeconds: number | null; storedConsent: boolean };
}): string {
  const scopeRows = opts.scopes.length
    ? opts.scopes.map((s) => html`<li><code>${s}</code> — ${opts.scopeTexts.get(s) ?? s}</li>`)
    : [html`<li><em>No scopes requested.</em></li>`];

  const hidden = [
    ...Object.entries(opts.authorizeParams)
      .filter(([, v]) => v != null && v !== '')
      .map(([k, v]) => html`<input type="hidden" name="${k}" value="${String(v)}" />`),
    ...opts.resources.map((r) => html`<input type="hidden" name="resource" value="${r}" />`),
  ];

  const audienceBlock = opts.audience.length
    ? html`<p><strong>Tokens will be valid for:</strong> ${opts.audience.join(', ')}</p>`
    : safe('');

  // ADR-014 §11 (#845): an agent client is named as an AI agent, in QAuth's
  // words rather than anything the client declared, and the page says how long
  // it may keep working once allowed. It says "This app", not the name the
  // client declared, which the page shows only labelled as declared
  // (ADR-019 Decision 6, #593).
  const agentNotice = opts.agent
    ? html`<div class="agent">
        <p>This app is an AI agent.</p>
        <p>${agentPersistenceLine(opts.agent.ssoMaxLifespanSeconds)}</p>
      </div>`
    : safe('');

  // #916: for an agent, unticking the box would not stop a stored consent
  // that already covers the request, so the page offers no box there: it
  // says the consent keeps working until revoked, and the code is recorded
  // as remembered. That page alone posts `stored_consent=1`, which the POST
  // requires beside the session's binding, so a page with the box submitted
  // after another tab rebound the client never reads as one without it.
  // Every other page offers the box, ticked by default.
  const remember = opts.agent?.storedConsent
    ? html`<p class="remembered">${STORED_CONSENT_LINE}</p>
        <input type="hidden" name="stored_consent" value="1" />`
    : html`<label class="forever">
        <input type="checkbox" name="allow_forever" value="1" checked />
        Remember this decision
      </label>`;

  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${clientTitle(opts.client)}</title>
          ${uiStylesheetLink()}
          <style nonce="${opts.cspNonce}">
            .card {
              max-width: 32.5rem;
            }
            h1 {
              margin-bottom: 0.5rem;
            }
            .domain {
              overflow-wrap: anywhere;
            }
            .verified {
              margin-top: 0;
              color: var(--success);
            }
            .declared,
            .as-user {
              color: var(--muted-foreground);
            }
            .as-user {
              margin-top: 0;
            }
            .declared-name {
              color: var(--foreground);
              overflow-wrap: anywhere;
              display: inline-block;
              max-width: 100%;
              overflow: hidden;
              vertical-align: bottom;
            }
            ul.scopes {
              padding-left: 1.25rem;
            }
            ul.scopes li {
              margin: 0.375rem 0;
            }
            .agent,
            .badge,
            .warn {
              margin: 1rem 0;
              padding: 0.625rem 0.75rem;
              border-radius: var(--radius-control);
            }
            .agent {
              background-color: var(--muted);
              color: var(--foreground);
            }
            .agent p {
              margin: 0;
              color: inherit;
            }
            .agent p + p {
              margin-top: 0.25rem;
            }
            .badge {
              background-color: var(--warning-surface);
              color: var(--warning);
            }
            .warn {
              background-color: var(--destructive-surface);
              color: var(--destructive);
            }
            .actions {
              display: flex;
              gap: 0.75rem;
              margin-top: 1.5rem;
            }
            .actions button {
              flex: 1;
              margin-top: 0;
            }
            button.deny {
              border-color: var(--input);
              background-color: transparent;
              color: var(--foreground);
            }
            button.deny:hover {
              background-color: var(--muted);
            }
            .forever {
              display: flex;
              align-items: center;
              gap: 0.5rem;
              margin-top: 1rem;
              font-weight: var(--font-weight-regular);
              color: var(--body);
            }
            .remembered {
              margin: 1rem 0 0;
              color: var(--body);
            }
          </style>
        </head>
        <body>
          <form class="card" method="post" action="/ui/consent">
            <h1>${clientSubject(opts.client)} wants to access your account</h1>
            ${clientBlock(opts.client)}
            <p class="as-user">Signed in as ${opts.userIdentifier}</p>
            ${agentNotice}
            <p><strong>Requested access:</strong></p>
            <ul class="scopes">
              ${scopeRows}
            </ul>
            ${audienceBlock} ${remember}
            <input type="hidden" name="csrf_token" value="${opts.csrfToken}" />
            ${hidden}
            <div class="actions">
              <button type="submit" name="decision" value="deny" class="deny">Deny</button>
              <button type="submit" name="decision" value="allow" class="allow">Allow</button>
            </div>
          </form>
        </body>
      </html>`
  );
}

export default async function (fastify: FastifyInstance) {
  /**
   * Render the consent page. Query parameters mirror /oauth/authorize so a
   * 302 from that endpoint to here carries enough state to both render and
   * re-issue the authorize call on Allow.
   */
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/consent',
    {
      schema: {
        description:
          'Render the OAuth consent screen. Requires a valid __Host-qauth_session cookie; otherwise redirects to /ui/login.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        // 503: a CIMD client's metadata document could not be fetched now (#1178).
        'x-qauth-errors': [400, 503],
        querystring: authorizeQuerySchema,
      },
      config: { surface: 'browser' },
    },
    async (request, reply) => {
      const query = request.query as z.infer<typeof authorizeQuerySchema>;

      // RFC 9207 §2 (#282): same issuer identifier the discovery documents
      // advertise, echoed as `iss` on every authorization response this route
      // emits. The consent screen terminates the authorization request on both
      // Allow and Deny, so its redirects are authorization responses too and
      // carry the mix-up defence exactly like /oauth/authorize's. The issuer
      // is the request realm's, from its row (ADR-019 Decision 1, #490).
      const iss = realmIssuer(requestRealm(request));

      const session = await resolveBrowserSession(fastify, request, reply);
      if (!session) {
        // #316 follow-up: the rebuilt authorize URL is parked server-side and
        // the browser only carries a short handle, so a 2048-char `state` can
        // no longer inflate this Location header past a proxy's header buffer.
        return redirectToLoginWithPendingAuthorization(
          fastify,
          reply,
          // `dpop_jkt` may be repeated (`dpopJktParamSchema`); only a
          // single value goes back to /oauth/authorize, which checks it again.
          buildAuthorizeUrl({
            ...query,
            dpop_jkt: typeof query.dpop_jkt === 'string' ? query.dpop_jkt : undefined,
          })
        );
      }

      const realm = requestRealm(request);
      // Pre-registered → CIMD resolution (a CIMD client reaching consent was
      // already materialised by /oauth/authorize, so findByClientId inside
      // resolveClient hits it; if its document cache expired it is re-fetched
      // and re-validated here).
      const { client, failure } = await resolveClient(fastify, realm, query.client_id);
      if (!client) throw unresolvedClientError(failure);
      // A disabled or operator-suspended client (ANT-2026-DR5XI3LV).
      if (!isClientUsable(client)) throw unusableClientError();
      if (!redirectUriMatchesRegistered(query.redirect_uri, client.redirectUris)) {
        throw unregisteredRedirectUriError();
      }

      // ADR-008 §5/§7 (#197): effective environment policy for this (client,
      // realm). The consent screen is one of the FEW browser surfaces that
      // unambiguously carries a `client_id`, so it is where a client-scoped T3
      // relaxation (below) is safe to apply. The localhost redirect gate also
      // applies on the render path so we never show a consent screen for a
      // redirect the POST handler will (correctly) refuse.
      const policy = resolveEnvironmentPolicy(client, realm);
      if (
        !isRedirectUriAllowedForPolicy(query.redirect_uri, policy, env.REDIRECT_URI_CUSTOM_SCHEMES)
      ) {
        throw redirectUriNotPermittedError();
      }
      // The consent form's answer redirects to the client's redirect_uri,
      // checked above: Chromium and WebKit check `form-action` on that
      // redirect too, so the page allows it (helpers/form-action.ts).
      allowFormActionTo(reply, formActionSourceOf(query.redirect_uri));

      // RFC 9449 §10 (#480): the DPoP key the code will be bound to, carried
      // to the POST as a hidden field while DPoP is on. /oauth/authorize
      // refused a malformed value before redirecting here.
      const dpopJkt = readAuthorizationDpopJkt(fastify, query.dpop_jkt);
      if (dpopJkt.kind === 'malformed') {
        throw malformedDpopJktError();
      }

      // ADR-007 §2 (#184): fail fast on the render path too — don't show a
      // consent screen for an over-cap agent scope that the POST handler will
      // (correctly) refuse to mint a code for. Same deny-by-default gate;
      // redirect_uri is already validated above. This fires before the user
      // has seen the screen (and the destination host on it), so the error of
      // a client no operator provisioned is shown rather than redirected, as
      // on /oauth/authorize (RFC 9700 §4.11.2).
      if (findExceedingAgentScopesForClient(query.scope, client).length > 0) {
        return sendAuthorizationError(reply, client, query.redirect_uri, {
          error: 'invalid_scope',
          error_description: 'requested scope exceeds the agent scope mode for this client',
          state: query.state ?? undefined,
          iss,
        });
      }

      // ADR-019 Decision 6 (#593): who the client is, verified domain first,
      // from the server's own records. Computed before anything is bound to
      // the session, since a redirect it cannot show refuses the screen.
      const display = clientDisplay(client, { redirectUri: query.redirect_uri });

      // RFC 8707: the validated, array-normalized `resource` (never a
      // re-parse of request.url — see the note in oauth/authorize.ts). Shown
      // as the audience, bound to the session below and recorded on the
      // grant, so what the user approves is what the token is issued for.
      const resources = query.resource ?? [];

      // The client's allowlist under the realm's scope catalog (#702), and a
      // registered protected resource's scopes for the resources the request
      // names (#1087): the rule /oauth/authorize applies, so the screen lists
      // what the code will carry.
      const registered = await registeredResourcesOf(fastify, realm.id);
      const catalog = await scopeCatalogOf(fastify, realm.id);
      const scopes = grantRequestedScopes(
        query.scope,
        withCatalogCeiling(client, catalog),
        resources,
        registered
      );
      // The resource's own words for its scopes, and the catalog's for every
      // other scope it holds, in the request's `ui_locales` (OpenID Connect
      // Core 1.0 §3.1.2.1) or English.
      const locales = uiLocalesOf(query.ui_locales);
      const scopeTexts = new Map<string, string>();
      for (const scope of scopes) {
        const text = (
          resourceScopeDisplay(scope, client, resources, registered, locales) ??
          catalogScopeDisplay(scope, catalog, locales)
        )?.text;
        if (text !== undefined) scopeTexts.set(scope, text);
      }

      // #509: a QAuth API audience (`urn:qauth:aud:`) is issued only to a
      // client that lists it. /oauth/authorize refuses such a request before
      // it redirects here; a request that comes straight to this screen is
      // refused the same way, so no consent is shown, bound or stored for an
      // audience the token endpoint would refuse.
      if (unlistedReservedAudiences(client, resources).length > 0) {
        return sendAuthorizationError(reply, client, query.redirect_uri, {
          error: 'invalid_target',
          error_description: 'a QAuth API audience is issued only to a client that lists it',
          state: query.state ?? undefined,
          iss,
        });
      }

      // The CSRF token, the bound scopes and resources, and the identifier
      // shown below live in the session's side record (#488), not in the
      // session: rendering this screen writes Redis only.
      const side = await readSessionSideRecord(fastify, session);

      // #916: whether a stored consent of the user's already covers what an
      // agent's page lists, by the rule `/oauth/token` mints a refresh token
      // under (`consentCovers`: these scopes at every resource named). Such a
      // page shows no "Remember this decision" box, which could not stop that
      // consent. Never for any other client: a stored consent that covers its
      // request skips the page, so a page it sees (`prompt=consent`, a scope
      // elevation) keeps the box.
      const agent = isAgentClient(client);
      const storedConsent =
        agent &&
        (await storedConsentCoversRequest(fastify, realm.id, session.userId, client.id, {
          scopes,
          resources,
        }));

      // Reuse the session's existing CSRF token if present; only mint a
      // fresh one when none exists yet. Rotating on every GET would break
      // multi-tab flows: opening the consent page in a second tab would
      // invalidate the first tab's hidden form field, so the first tab's
      // submit would fail even though the user's intent is legitimate.
      // The token is still burned on successful POST, and a new session
      // (re-login) always mints a new one.
      const csrfToken = side.csrfToken ?? generateCsrfToken();

      // Scope-presentation integrity (#150 hardening): bind the EXACT scope set
      // the user is about to see to the session, keyed by client_id. The POST
      // handler grants only these scopes — the hidden `scope` form field is
      // attacker-controllable, so the persisted grant must match what was
      // rendered, not what is submitted. Always persisted (the scope set can
      // change between GETs for the same client), so this write also covers the
      // first-time CSRF-token mint above. The RFC 8707 resources shown as the
      // audience are bound the same way: they become the token's `aud`.
      // The side record expires with the session: rendering the screen never
      // extends it.
      await writeSessionSideRecord(fastify, session, {
        csrfToken,
        // ADR-014 §11 (#845): whether this page names the client as an AI
        // agent, which the POST checks the client still is; and whether it
        // showed the stored consent in place of the box (#916), which the
        // POST records on the code.
        consent: { clientId: client.clientId, scopes, resources, agent, stored: storedConsent },
      });

      reply.header('Content-Type', 'text/html; charset=utf-8');
      reply.header('Cache-Control', 'no-store');
      // Clickjacking / MIME-sniffing / referrer hardening are applied globally
      // by the security-headers plugin (issue #113), including the strict
      // nonce-based CSP that this page's inline <style> relies on.
      //
      // ADR-008 §5 (#197) T3 relaxation, CLIENT-SCOPED. T3 security headers /
      // CSRF / secure cookies are largely GLOBAL controls with NO client in
      // scope, so they DEFAULT TO STRICT (production) everywhere — see the
      // security-headers plugin and session-cookie helper, which stay strict.
      // The consent screen is the rare browser surface that unambiguously
      // carries a `client_id`, so it is the one place we may safely relax the
      // CSP for a `development` client: it permits `'unsafe-inline'` styles so a
      // developer iterating on this page is not forced to nonce every style.
      // `t3SecurityEnforced` is true for staging/production (and fail-safe for
      // an unset client/realm), so this NEVER loosens a hardened deployment.
      //
      // The actual header swap is owned by the GLOBAL security-headers plugin's
      // onSend (the one place that already overrides helmet's CSP, for Swagger):
      // here we only MARK the reply. That keeps the CSP-override logic in a
      // single location and means this route needs no onSend of its own (so the
      // unit-test harness, which mocks a bare `fastify`, is unaffected).
      if (!policy.t3SecurityEnforced) {
        markRelaxedCsp(reply);
      }

      // The resources the realm's audience mappers add to a token whose
      // request names none (#703), so the screen still names every place the
      // token may be used.
      const mappedAudience =
        resources.length > 0
          ? []
          : await consentAudienceOf(fastify, {
              realmId: realm.id,
              client,
              scopes,
              registered,
              defaultAudience: userGrantDefaultAudience(client),
              resources,
            });

      return reply.send(
        consentPage({
          client: display,
          // The precedence `resolveAudience` applies to the token's `aud`: the
          // requested `resource` overrides the client's configured audience,
          // so the screen names the resource server the token will be for.
          audience:
            resources.length > 0
              ? resources
              : [...new Set([...(client.audience ?? []), ...mappedAudience])],
          scopes,
          scopeTexts,
          csrfToken,
          cspNonce: reply.cspNonce.style,
          authorizeParams: {
            client_id: query.client_id,
            redirect_uri: query.redirect_uri,
            state: query.state,
            // The form submits the scopes this page LISTS (the
            // allowlist-filtered set bound to the session above), never the
            // raw request. The POST re-filters the submitted value against the
            // allowlist as it is THEN, so a raw value would pick up scopes the
            // client's owner added after this render, and match a binding a
            // later render rewrote: a grant of scopes this page never showed.
            scope: scopes.join(' '),
            nonce: query.nonce,
            code_challenge: query.code_challenge,
            code_challenge_method: query.code_challenge_method,
            response_type: query.response_type,
            // ADR-007 §2 (#185): preserve the step-up params so the POST mint
            // path re-evaluates them server-side.
            prompt: query.prompt,
            max_age: query.max_age !== undefined ? String(query.max_age) : undefined,
            // RFC 9449 §10 (#480): absent, so no hidden field, while DPoP is
            // off or the request bound no key.
            dpop_jkt: dpopJkt.kind === 'bound' ? dpopJkt.jkt : undefined,
          },
          // Rendered as one hidden <input name="resource" value="<uri>" />
          // per entry so the POST body carries every requested resource URI
          // back to the handler, which compares them with the binding above.
          resources,
          // #230: the identifier of the credential the user signed in with.
          // A sign-in without one, or a lost side record, shows the stable
          // subject id instead.
          userIdentifier: side.identifier ?? session.userId,
          // ADR-014 §11 (#845): the AI-agent line and the persistence line,
          // which names the realm's `sso_max_lifespan` (#552) when it sets
          // one. Read from the request realm's row, as /oauth/token reads it.
          agent: agent ? { ssoMaxLifespanSeconds: realm.ssoMaxLifespan, storedConsent } : undefined,
        })
      );
    }
  );

  /**
   * Process the Allow / Deny decision. Emits a final redirect to the
   * client's redirect_uri in both cases.
   */
  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/consent',
    {
      schema: {
        description:
          'Submit the consent decision. CSRF-protected; re-uses the authorize params to issue a code on Allow.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        // 503: a CIMD client's metadata document could not be fetched now (#1178).
        'x-qauth-errors': [400, 503],
        body: consentFormSchema,
      },
      config: {
        surface: 'browser',
        rateLimit: {
          max: env.AUTHORIZE_RATE_LIMIT,
          timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const body = request.body as ConsentForm;

      // RFC 9207 §2 (#282): same issuer identifier the discovery documents
      // advertise, echoed as `iss` on every authorization response this route
      // emits. The consent screen terminates the authorization request on both
      // Allow and Deny, so its redirects are authorization responses too and
      // carry the mix-up defence exactly like /oauth/authorize's. The issuer
      // is the request realm's, from its row (ADR-019 Decision 1, #490).
      const iss = realmIssuer(requestRealm(request));

      const session = await resolveBrowserSession(fastify, request, reply);
      if (!session) {
        // No session: re-route through login then come straight back to
        // authorize. We deliberately do NOT redirect into /ui/consent —
        // /oauth/authorize is the canonical entry point and will re-check
        // client validity.
        const returnTo = buildAuthorizeUrl({
          client_id: body.client_id,
          redirect_uri: body.redirect_uri,
          state: body.state,
          scope: body.scope,
          nonce: body.nonce,
          code_challenge: body.code_challenge,
          code_challenge_method: body.code_challenge_method,
          response_type: body.response_type,
          // ADR-007 §2 (#185): carry the step-up params back so /oauth/authorize
          // re-applies them after the login round-trip.
          prompt: body.prompt,
          max_age: body.max_age !== undefined ? String(body.max_age) : undefined,
          // RFC 9449 §10 (#480): /oauth/authorize reads and checks it again.
          dpop_jkt: typeof body.dpop_jkt === 'string' ? body.dpop_jkt : undefined,
        });
        // #316 follow-up: short handle in the URL, full authorize URL in Redis.
        return redirectToLoginWithPendingAuthorization(fastify, reply, returnTo);
      }

      const side = await readSessionSideRecord(fastify, session);
      if (!csrfTokensEqual(side.csrfToken, body.csrf_token)) {
        // No client: the posted `client_id` is not resolved before this check.
        await emitUserEvent(
          request,
          'urn:qauth:event:request.csrf_rejected:v1-rc.0',
          { form: 'consent' },
          { userId: session.userId, actor: 'user' }
        );
        throw new InvalidCsrfTokenError();
      }

      // Burn the CSRF token so the form cannot be replayed. A fresh one is
      // minted on the next GET /ui/consent render.
      await burnConsentCsrfToken(fastify, session);

      const realm = requestRealm(request);
      const { client, failure } = await resolveClient(fastify, realm, body.client_id);
      if (!client) throw unresolvedClientError(failure);
      // A disabled or operator-suspended client (ANT-2026-DR5XI3LV).
      if (!isClientUsable(client)) throw unusableClientError();
      if (!redirectUriMatchesRegistered(body.redirect_uri, client.redirectUris)) {
        throw unregisteredRedirectUriError();
      }

      // ADR-008 §5/§7 (#197): effective environment policy for this (client,
      // realm). Gates the localhost redirect and the automatic step-up below.
      const policy = resolveEnvironmentPolicy(client, realm);
      if (
        !isRedirectUriAllowedForPolicy(body.redirect_uri, policy, env.REDIRECT_URI_CUSTOM_SCHEMES)
      ) {
        throw redirectUriNotPermittedError();
      }

      // RFC 9449 §10 (#480): the DPoP key the code is bound to, from the
      // rendered form. A malformed value was never rendered, so it is refused.
      const dpopJkt = readAuthorizationDpopJkt(fastify, body.dpop_jkt);
      if (dpopJkt.kind === 'malformed') {
        throw malformedDpopJktError();
      }

      // Deny path: redirect with error=access_denied, state preserved
      // (RFC 6749 §4.1.2.1).
      if (body.decision === 'deny') {
        await emitUserEvent(
          request,
          'urn:qauth:event:consent.denied:v1-rc.0',
          { error: 'access_denied' },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        return reply.redirect(
          buildRedirectUrl(body.redirect_uri, {
            error: 'access_denied',
            error_description: 'User denied the authorization request.',
            state: body.state ?? undefined,
            iss,
          }),
          302
        );
      }

      // ADR-007 §2 (#184): enforce the agent scope-mode cap HERE, on the path
      // that actually mints the authorization code. The pre-consent cap check
      // in /oauth/authorize is bypassed for first-time consent (the common
      // case), because authorize redirects to this route before issuing the
      // code. Without this gate a `readonly`-capped agent whose allowlist
      // contains `agent:exec` could POST `scope=agent:exec` here and obtain an
      // exec code (the hidden `scope` field is attacker-controlled; the CSRF
      // token binds the session, not the scope). Deny-by-default, fail-closed:
      // a non-agent / un-capped client is rejected too. RFC 6749 §4.1.2.1
      // `invalid_scope`, state preserved.
      const exceedingAgentScopes = findExceedingAgentScopesForClient(body.scope, client);
      if (exceedingAgentScopes.length > 0) {
        await emitUserEvent(
          request,
          'urn:qauth:event:consent.denied:v1-rc.0',
          { error: 'invalid_scope', reason: 'agent_scope_mode_exceeded' },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        return reply.redirect(
          buildRedirectUrl(body.redirect_uri, {
            error: 'invalid_scope',
            error_description: 'requested scope exceeds the agent scope mode for this client',
            state: body.state ?? undefined,
            iss,
          }),
          302
        );
      }

      // ADR-014 §11 (#845): a code is minted only for the client the page
      // showed. A CIMD document can change `is_agent` between the GET and
      // this POST: a client that became an agent was never named as one or
      // told the user how long it may keep working, and one that stopped
      // being one was shown lines that no longer hold. Either way nothing is
      // granted, and the request starts over at /oauth/authorize, which
      // checks everything again and shows the page the client needs now. A
      // binding without the flag (a record written by a node of the previous
      // release) reads as a page that named no agent.
      const shownAsAgent = side.consentAgent[client.clientId] === true;
      if (shownAsAgent !== isAgentClient(client)) {
        fastify.log.warn(
          { realmId: realm.id, clientId: client.clientId, shownAsAgent },
          'the client changed whether it is an agent since its consent page; showing the page again'
        );
        return reply.redirect(
          buildAuthorizeUrl({
            client_id: body.client_id,
            redirect_uri: body.redirect_uri,
            state: body.state,
            scope: body.scope,
            nonce: body.nonce,
            code_challenge: body.code_challenge,
            code_challenge_method: body.code_challenge_method,
            response_type: body.response_type,
            prompt: body.prompt,
            max_age: body.max_age !== undefined ? String(body.max_age) : undefined,
            dpop_jkt: typeof body.dpop_jkt === 'string' ? body.dpop_jkt : undefined,
            resource: body.resource,
          }),
          302
        );
      }

      // Scope-presentation integrity (#150 hardening). The hidden `scope` field
      // is attacker-controllable, so we do NOT trust it to determine the granted
      // set. The GET render bound the EXACT scopes shown to the user into the
      // session, keyed by client_id. We grant those. As defence-in-depth we
      // still re-filter the POSTed scopes against the client allowlist and
      // require them to match the bound set: any divergence (a tampered hidden
      // field that survived the allowlist intersection) is refused rather than
      // silently granting a set the user never saw. A missing binding (a POST
      // with no preceding GET in this session) is likewise refused.
      const boundScopes = side.consentScopes[client.clientId];
      // Re-filtered by the rule the GET applied, at the resources it bound
      // (#1087): a resource's scopes only for those, and only while it is
      // open to the client. The resources themselves are checked below.
      const postedScopes = grantRequestedScopes(
        body.scope,
        withCatalogCeiling(client, await scopeCatalogOf(fastify, realm.id)),
        side.consentResources[client.clientId] ?? [],
        await registeredResourcesOf(fastify, realm.id)
      );
      if (boundScopes === undefined || !scopeSetsEqual(boundScopes, postedScopes)) {
        await emitUserEvent(
          request,
          'urn:qauth:event:consent.denied:v1-rc.0',
          { error: 'invalid_scope', reason: 'consent_scope_mismatch' },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        return reply.redirect(
          buildRedirectUrl(body.redirect_uri, {
            error: 'invalid_scope',
            error_description: 'consent scope does not match the rendered authorization request',
            state: body.state ?? undefined,
            iss,
          }),
          302
        );
      }
      // Grant the bound (user-visible) scopes — never the raw POST body.
      const scopes = boundScopes;

      // RFC 8707: the same integrity rule for the resources, which become the
      // token's `aud`. The GET bound the resources it named as the audience;
      // the hidden `resource` fields must name exactly those, or this is a
      // page the session no longer describes (a later render rebound it) or
      // a tampered form. A session rendered before resources were bound
      // carries no entry, which reads as "named none".
      const boundResources = side.consentResources[client.clientId] ?? [];
      const postedResources = body.resource ?? [];
      if (!resourceSetsEqual(boundResources, postedResources)) {
        await emitUserEvent(
          request,
          'urn:qauth:event:consent.denied:v1-rc.0',
          { error: 'invalid_target', reason: 'consent_resource_mismatch' },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        return reply.redirect(
          buildRedirectUrl(body.redirect_uri, {
            error: 'invalid_target',
            error_description: 'consent resource does not match the rendered authorization request',
            state: body.state ?? undefined,
            iss,
          }),
          302
        );
      }
      // Record and bind the resources the screen named — never the raw POST.
      const resources = boundResources;

      // ADR-007 §2 (#185): step-up gate on the mint path. Re-authentication is
      // enforced HERE, not only pre-consent, because the hidden `scope`/`prompt`/
      // `max_age` fields are attacker-controllable and the CSRF token binds the
      // session, not the scope. A dangerous scope (write:* / agent:admin /
      // agent:exec), `prompt=login`, or an exceeded `max_age` must be backed by
      // a fresh authentication: if the session is stale we refuse to mint the
      // code and bounce through /ui/login (which re-mints the session,
      // resetting auth_time). Prior consent is intentionally NOT consulted here
      // — every scope about to be minted is treated as needing the gate, so the
      // dangerous-op re-auth cannot be skipped by a stale prior grant.
      // Only `requiresFreshLogin` is consulted on this mint path: the user is
      // actively consenting (this IS the consent screen submit), so
      // `requiresConsent` — always true here given `priorConsentScopes: []` —
      // is irrelevant. We just need to confirm the authentication is fresh
      // enough for whatever (incl. dangerous) scopes are about to be granted.
      //
      // ADR-017 Decision 9: a `native_backend` client's request asks for a
      // fresh login here as on /oauth/authorize, whatever the posted `prompt`
      // says, so a page reached without /oauth/authorize (a direct GET of
      // this screen) cannot mint a code for a native app's browser leg on a
      // sign-in older than the window either. `prompt=none` included: this
      // screen is already the UI that `none` forbids.
      const prompt = parsePromptMode(body.prompt);
      const forcedLogin = forcesLoginPrompt(client);
      const stepUp = evaluateStepUp({
        requestedScopes: scopes,
        priorConsentScopes: [],
        prompt,
        maxAgeSeconds: body.max_age ?? null,
        authTimeMs: session.authTime,
        nowMs: Date.now(),
        freshAuthWindowMs: STEP_UP_FRESH_AUTH_WINDOW_MS,
        // ADR-008 §5 (#197): relax the automatic dangerous-scope fresh-login on
        // the mint path for a development client; explicit prompt/max_age still
        // force step-up in every environment.
        enforceDangerousStepUp: policy.agentStepUpEnforced,
        forceFreshLogin: forcedLogin,
      });
      // The authorization request again, to come back to through the login
      // page: what the step-up below and a session ended mid-mint do.
      const authorizeReturnTo = (): string =>
        buildAuthorizeUrl({
          client_id: body.client_id,
          redirect_uri: body.redirect_uri,
          state: body.state,
          scope: body.scope,
          nonce: body.nonce,
          code_challenge: body.code_challenge,
          code_challenge_method: body.code_challenge_method,
          response_type: body.response_type,
          prompt: body.prompt,
          max_age: body.max_age !== undefined ? String(body.max_age) : undefined,
          resource: resources,
          dpop_jkt: dpopJkt.kind === 'bound' ? dpopJkt.jkt : undefined,
        });
      if (stepUp.requiresFreshLogin) {
        await emitUserEvent(
          request,
          'urn:qauth:event:step_up.required:v1-rc.0',
          {
            reason: forcedLogin ? 'native_profile_login_required' : 'fresh_authentication_required',
            ...(stepUp.dangerous.length > 0 ? { dangerousScopes: stepUp.dangerous } : {}),
            ...(prompt === null ? {} : { prompt }),
            ...(body.max_age === undefined ? {} : { maxAge: body.max_age }),
          },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        // #316 follow-up: short handle in the URL, full authorize URL in Redis.
        return redirectToLoginWithPendingAuthorization(fastify, reply, authorizeReturnTo());
      }

      // Allow: issue a code and, if the user checked the box, persist the
      // grant. The grant upsert merges with any prior record so subsequent
      // requests with a subset of these scopes, for the resource(s) this
      // screen named as the audience, skip the screen, unless the client is
      // an agent (ADR-015 Decision 11). An approval that is
      // not persisted is one-time: /oauth/token mints a refresh token only
      // under a stored consent, the row the user can list and revoke.
      //
      // #916: the code records whether the approval was remembered, and
      // /oauth/token mints an agent a refresh token only for a code that
      // was, so an agent approved with the box unticked gets none under a
      // consent stored before. An agent page that showed a stored consent in
      // place of the box (bound by the GET, for this client, only while it
      // is still the agent the page named) is remembered and stores nothing
      // of its own: the stored consent is the one the user can revoke, and
      // one revoked since the page gives no refresh token at /oauth/token.
      // A binding without the flag (a record written by a node of the
      // previous release) reads as a page with the box.
      //
      // The form must say so too: only that page posts `stored_consent=1`.
      // The binding is per client and every GET rewrites it, so a page with
      // the box, opened before a covering consent was stored and submitted
      // after a second tab rebound the client, would otherwise read as the
      // page without it, and an unticked box as remembered. The marker
      // posted against a binding without the flag reads as the box as well.
      // A forged marker buys no more than ticking the box: /oauth/token still
      // needs a covering stored consent, and nothing is stored here.
      const storedShown =
        shownAsAgent && side.consentStored[client.clientId] === true && body.stored_consent === '1';
      const remembered = storedShown || body.allow_forever === '1';
      //
      // #549: the code, the record of the client this session served
      // (`session_clients`, what back-channel logout reads) and the
      // remembered grant commit together, in one READ COMMITTED transaction
      // (`MINT_TRANSACTION`). A sign-out that committed first leaves no live
      // session, and neither a code nor a grant is written: the code's ID
      // token would name a session no logout reaches.
      const minted = await fastify.db.transaction(async (tx) => {
        const outcome = await mintAuthorizationCode(
          fastify,
          {
            // A code of the redirect flow (ADR-017 Decision 10, #664).
            issuedVia: 'authorize',
            oauthClientId: client.id,
            userId: session.userId,
            redirectUri: body.redirect_uri,
            codeChallenge: body.code_challenge,
            codeChallengeMethod: body.code_challenge_method,
            nonce: body.nonce ?? null,
            // The session's authentication, as `/oauth/authorize` binds it
            // (`subjectGrant`): OIDC Core §2 `auth_time`, the REAL end-user
            // authentication time, so `max_age` evaluates the actual session
            // age; its RFC 8176 `amr` (#662); its eIDAS LoA for `acr` (#237,
            // NULL for a password login); its absolute end, which caps the
            // refresh family (ADR-019 Decision 3, #552); and the session whose
            // `sid` the ID token names and which records this client (ADR-019
            // Decisions 3 and 4, #549).
            ...subjectGrant(session),
            scopes,
            // RFC 8707: bind the resource(s) the screen named to this code so
            // /oauth/token can set the issued access token's `aud` claim.
            resource: resources,
            state: body.state ?? null,
            // RFC 9449 §10 (#480): the DPoP key the token request must prove.
            dpopJkt: dpopJkt.kind === 'bound' ? dpopJkt.jkt : null,
            remembered,
            // #916: the page named the client an agent, which the check
            // above holds it still is.
            agentClient: shownAsAgent,
            // #958: the user answered the consent screen.
            consentBasis: 'user',
          },
          tx
        );
        if (outcome !== 'session_ended' && !storedShown && body.allow_forever === '1') {
          await fastify.repositories.oauthConsents.upsertGrant(
            realm.id,
            session.userId,
            client.id,
            scopes,
            resources,
            tx
          );
        }
        return outcome;
      }, MINT_TRANSACTION);
      if (minted === 'session_ended') {
        // The session ended under this request: the answer a request arriving
        // after the sign-out gets, the login page and back to authorize.
        await emitUserEvent(
          request,
          'urn:qauth:event:authorization.failed:v1-rc.0',
          { error: 'login_required', reason: 'session_ended_during_authorization' },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
        return redirectToLoginWithPendingAuthorization(fastify, reply, authorizeReturnTo());
      }
      const { code } = minted;

      // ADR-007 §2 (#185): every elevation that grants a dangerous scope is
      // recorded as a distinct step-up event (in addition to the normal
      // consent.granted event), with the fresh `auth_time` so an operator can
      // see the dangerous grant was minted right after a re-authentication.
      const dangerousGranted = scopes.filter(isDangerousScope);
      if (dangerousGranted.length > 0) {
        // Per-agent action record (ADR-007 §2, #186). When the elevating
        // client is an agent (fail-closed `isAgentClient`), the event records
        // the effective agent scope mode so the dangerous grant is accountable
        // in the agent-activity view; a non-agent client records none. The
        // actor is the user, who granted the elevation, and the agent is the
        // event's client: this is a user-driven consent elevation, not
        // on-behalf-of delegation, so there is no `act` chain.
        const scopeMode = isAgentClient(client) ? highestAgentModeInScopes(scopes) : null;
        await emitUserEvent(
          request,
          'urn:qauth:event:step_up.elevated:v1-rc.0',
          {
            scopes,
            dangerousScopes: dangerousGranted,
            ...(scopeMode === null ? {} : { scopeMode }),
            authenticatedAt: new Date(session.authTime).toISOString(),
          },
          { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
        );
      }

      await emitUserEvent(
        request,
        'urn:qauth:event:consent.granted:v1-rc.0',
        {
          scopes,
          remembered,
          ...(dangerousGranted.length > 0 ? { dangerousScopes: dangerousGranted } : {}),
        },
        { realmId: realm.id, userId: session.userId, clientId: client.clientId, actor: 'user' }
      );

      return reply.redirect(
        buildRedirectUrl(body.redirect_uri, {
          code,
          state: body.state ?? undefined,
          iss,
        }),
        302
      );
    }
  );
}

// Exported for the /oauth/authorize fast-path (skip-consent branch).
export { canSkipConsent };
