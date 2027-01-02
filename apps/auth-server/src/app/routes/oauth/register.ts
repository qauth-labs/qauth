import { randomBytes, randomUUID } from 'node:crypto';

import { Argon2QueueFullError } from '@qauth-labs/fastify-plugin-password';
import {
  ForbiddenError,
  MisdirectedRequestError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import { assertRegistrableBackchannelLogoutDestination } from '../../helpers/backchannel-logout-destination';
import { dynamicRegistrationEnabledOf } from '../../helpers/cimd-policy';
import { assertDeveloperClientLimit } from '../../helpers/developer-client-limit';
import {
  registrationSchemaError,
  rejectRegistration,
  validateAndNormalize,
} from '../../helpers/dynamic-client-registration';
import { idTokenAlgorithmProblem } from '../../helpers/id-token-algorithm';
import { dynamicRegistrationScopesOf } from '../../helpers/realm-policy-readers';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { resolveRegistrationDeveloperId } from '../../helpers/registration-attribution';
import { requestRealm } from '../../helpers/request-realm';
import { emitUserEvent } from '../../helpers/user-events';
import { assertVerifiedOwner } from '../../helpers/verified-owner';
import {
  type DynamicClientRegistrationRequest,
  dynamicClientRegistrationRequestSchema,
  type DynamicClientRegistrationResponse,
  dynamicClientRegistrationResponseSchema,
} from '../../schemas/oauth';

/** `Retry-After`, in seconds, of a registration refused because too many wait for a hash. */
const SHED_REGISTRATION_RETRY_AFTER_SECONDS = 1;

/**
 * Hash the secret of a client that registers itself. Anyone may ask for one, so
 * the hashes wait in a bounded queue of their own and a burst is refused.
 *
 * @throws TemporarilyUnavailableError when that queue is full
 */
async function hashRegisteredSecret(
  fastify: FastifyInstance,
  realmId: string,
  secret: string
): Promise<string> {
  try {
    return await fastify.passwordHasher.hashPassword(secret, {
      queue: 'registration',
    });
  } catch (error) {
    if (!(error instanceof Argon2QueueFullError)) throw error;
    throw new TemporarilyUnavailableError(
      SHED_REGISTRATION_RETRY_AFTER_SECONDS,
      {
        reason: 'argon2_queue_full',
        realmId,
        queued: error.queued,
        queueLimit: error.queueLimit,
      }
    );
  }
}

/**
 * POST /oauth/register
 *
 * OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591).
 *
 * Policy: **open** registration. There is no `initial_access_token` gate.
 * Defense-in-depth for this project lives at the consent screen (issue
 * #150) — a dynamically registered client cannot harm a user without a
 * consent-grant on the /oauth/authorize flow. That means this endpoint
 * MUST remain tightly scope-capped and rate-limited, which is what the
 * helper + route config below enforce.
 *
 * Response shape follows RFC 7591 §3.2.1. `client_secret` is omitted
 * entirely for public clients (`token_endpoint_auth_method=none`).
 */
export default async function (fastify: FastifyInstance) {
  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/register',
    {
      schema: {
        description:
          "OAuth 2.0 Dynamic Client Registration (RFC 7591). Open-mode — no initial_access_token required — while the realm takes dynamic registrations: one that switched them off (registration.dynamicRegistrationEnabled) refuses every registration with 403 access_denied, and its discovery documents leave registration_endpoint out. Scope requests are capped to the realm's dynamic_registration_allowed_scopes list, which never holds a scope in QAuth's reserved qauth: namespace. A registration with a developer's access token makes the developer the client's owner; an agent client (is_agent: true) so registered needs an owner whose account is verified, its primary identity proved, and is otherwise refused with 403 access_denied.",
        tags: ['OAuth', 'Registration'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 401, 403, 503],
        body: dynamicClientRegistrationRequestSchema,
        response: {
          201: dynamicClientRegistrationResponseSchema,
        },
      },
      // RFC 7591 §3.2.2: a body the schema refuses answers
      // `invalid_client_metadata` (or `invalid_redirect_uri`), never the
      // generic `invalid_request` (#513).
      schemaErrorFormatter: (issues) => registrationSchemaError(issues),
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (ADR-019 Decision 7, #513).
        errorFormat: 'oauth',
        // IP-scoped rate limit, at least as strict as /oauth/token.
        // Registration is append-only and expensive (argon2id hash on
        // confidential clients), so a burst-proof cap is mandatory.
        rateLimit: {
          max: env.REGISTER_CLIENT_RATE_LIMIT,
          timeWindow: env.REGISTER_CLIENT_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const body = request.body as DynamicClientRegistrationRequest;

      // #374: attribute the client when the caller presented a developer access
      // token, so a signed-in developer's dynamic registration is manageable
      // from the portal instead of invisible. Resolved BEFORE any write, so a
      // bad token fails the request rather than leaving an unowned row behind.
      const developerId = await resolveRegistrationDeveloperId(
        fastify,
        request
      );

      const realm = requestRealm(request);

      // The realm's allowlist (#516): the list its row holds, or, for a realm
      // with no policies yet, the list its fill will hold. Nothing is written:
      // the boot step stores the fill, so a request cannot overwrite it with
      // this node's environment. Defaults are intentionally tight (OIDC core
      // scopes). The realm is read from the database, not from the resolver's
      // row, which can be up to its cache time old (#487): a list an operator
      // set since must apply. A realm deleted within that cache time has no
      // row. It is refused the way the resolver refuses a host no realm owns,
      // before the secret hash: an empty allowlist would only narrow the
      // scopes, and the insert would then fail on the realm foreign key.
      const current = await fastify.repositories.realms.findById(realm.id);
      if (!current) {
        throw new MisdirectedRequestError({
          reason: 'realm_deleted',
          realmId: realm.id,
        });
      }
      // The realm's switch (ADR-020 §3, #696): a realm that takes no dynamic
      // registrations refuses every one, before anything else is checked or
      // hashed. Read from the row just loaded, so a realm an admin closed
      // refuses at once, on every node.
      if (!dynamicRegistrationEnabledOf(fastify, current)) {
        throw new ForbiddenError(
          'Dynamic client registration is switched off in this realm'
        );
      }
      const allowedScopes = dynamicRegistrationScopesOf(
        fastify.policyStore,
        current
      );

      // Validate + normalize against realm policy. Throws the RFC 7591 §3.2.2
      // error classes on policy violations; the global error handler answers
      // them with HTTP 400 and the bare code in `error`.
      const normalized = validateAndNormalize(
        body,
        allowedScopes,
        env.REDIRECT_URI_CUSTOM_SCHEMES
      );

      // ADR-015 Decision 8 (#846): an agent client attributed to a developer
      // makes that developer its owner, and only a verified account owns an
      // agent, whatever REQUIRE_VERIFIED_ACCOUNT says. Refused with 403
      // `access_denied` and recorded as `user.agent_ownership_refused`, before
      // anything is written. An anonymous registration has no owner, and a
      // client that is no agent owns nothing, so neither is checked.
      if (developerId !== null && normalized.isAgent) {
        await assertVerifiedOwner(
          request,
          { realmId: realm.id, userId: developerId },
          'client_registration'
        );
      }

      // OpenID Connect Back-Channel Logout 1.0 §2.2 (#624; ADR-019 Decision
      // 8): the URI's form passed above; its host must resolve, and only to
      // public addresses. A client's own registration never uses the
      // deployment allowlist, so a private or loopback address is refused,
      // even for a development client. Delivery checks again every time.
      if (normalized.backchannelLogoutUri !== null) {
        await assertRegistrableBackchannelLogoutDestination(
          fastify,
          normalized.backchannelLogoutUri,
          current.name
        );
      }

      // OpenID Connect Dynamic Client Registration 1.0 §2 (#1241): an ID-token
      // algorithm the realm cannot sign with now is invalid client metadata,
      // never stored to be refused at every token request.
      const idTokenProblem = await idTokenAlgorithmProblem(
        fastify,
        realm,
        normalized.idTokenSignedResponseAlg
      );
      if (idTokenProblem !== undefined) {
        rejectRegistration('invalid_client_metadata', idTokenProblem);
      }

      // A registration attributed to a developer adds to the same list as
      // `POST /api/clients`, so it counts against the same ceiling, checked
      // before the argon2id hash. An anonymous one belongs to no developer.
      if (developerId) {
        await assertDeveloperClientLimit(fastify, realm.id, developerId);
      }

      // Generate client_id (UUIDv4 — opaque, guessable-resistant, URL-safe
      // without encoding). We keep it simple rather than inventing a new
      // format — downstream auth code already handles UUID client IDs.
      const clientId = randomUUID();

      // Confidential clients get a 32-byte secret, hashed with argon2id
      // before persistence. Plaintext is returned exactly once in the
      // response body and never logged.
      let plaintextSecret: string | undefined;
      let clientSecretHash: string;
      if (normalized.isPublic) {
        // Public client: no usable secret. DB column is NOT NULL, so we
        // store a value of a real argon2id hash's form that no secret
        // matches, so any accidental client_secret_post attempt fails
        // cleanly. No hash is computed: anyone may register such a client.
        clientSecretHash = fastify.passwordHasher.unmatchableHash();
      } else {
        plaintextSecret = randomBytes(32).toString('hex');
        clientSecretHash = await hashRegisteredSecret(
          fastify,
          realm.id,
          plaintextSecret
        );
      }

      const clientName = normalized.clientName ?? `dcr-${clientId.slice(0, 8)}`;

      const created = await fastify.repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        clientSecretHash,
        name: clientName,
        description: normalized.softwareId
          ? `Dynamically registered (${normalized.softwareId})`
          : 'Dynamically registered client',
        redirectUris: normalized.redirectUris,
        // OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675); `[]` = never
        // redirect after a logout.
        postLogoutRedirectUris: normalized.postLogoutRedirectUris,
        // OpenID Connect Back-Channel Logout 1.0 §2.2 (#624): the client's
        // own, so never one the egress allowlist may open; NULL = no logout
        // token.
        backchannelLogoutUri: normalized.backchannelLogoutUri,
        backchannelLogoutUriSource:
          normalized.backchannelLogoutUri === null ? null : 'client',
        backchannelLogoutSessionRequired:
          normalized.backchannelLogoutSessionRequired,
        idTokenSignedResponseAlg: normalized.idTokenSignedResponseAlg,
        scopes: normalized.scopes,
        grantTypes: normalized.grantTypes,
        responseTypes: normalized.responseTypes,
        tokenEndpointAuthMethod: normalized.tokenEndpointAuthMethod,
        // Public clients MUST use PKCE (OAuth 2.1 §4.1.3 / RFC 9700).
        // Confidential clients SHOULD also use PKCE with authorization_code;
        // we keep the project-wide default of requirePkce=true.
        requirePkce: true,
        enabled: true,
        // #374: the developer's `users.id` when the request carried their
        // access token, otherwise NULL. An anonymous registration genuinely
        // has no developer to attribute to, and inventing one would hand the
        // client to whoever the server guessed — see
        // `helpers/registration-attribution.ts` for why that case is left
        // unowned rather than papered over, and what the portal tells such a
        // developer instead.
        developerId,
        // ADR-007 §2: first-class agent classification. Defaults to false
        // (standard client); an attributed agent client needs a verified
        // owner (ADR-015 Decision 8, checked above).
        isAgent: normalized.isAgent,
        // ADR-008 §4 (#196): `environment` is OPERATOR-SET, never self-asserted.
        // We deliberately do NOT pass it here, so a self-declared
        // `environment: development` in the DCR body cannot relax the client —
        // the column keeps its `production` default (the strictest profile),
        // exactly as `maxAgentMode` is omitted from self-registration. The DCR
        // request schema strips unknown fields, so an `environment` key never
        // reaches this handler in the first place; omitting it from the insert
        // is the defence-in-depth that keeps that guarantee true even if the
        // schema changes.
        environment: 'production',
        // RFC 7591 §2 `jwks` / `jwks_uri` (#384): explicitly NULL, never taken
        // from the request. `dynamicClientRegistrationRequestSchema` does not
        // define either field (nor `private_key_jwt` as an auth method), so Zod
        // already strips them — but stripping is a side effect, not a control.
        // Pinning the columns here is the control, for the same reason
        // `environment` is pinned above: a client MUST NOT be able to register,
        // through an unauthenticated endpoint, the keys that authenticate it or
        // a URL the authorization server will dereference. `private_key_jwt` is
        // provisioned by an operator (the `db:seed-oauth-clients` manifest) or
        // established by the CIMD url==client_id binding, never self-asserted.
        jwks: null,
        jwksUri: null,
        // ADR-011 (#434): no ID-JAG target, never taken from the request. The
        // targets are foreign authorization servers and MCP servers an operator
        // lets this client mint or redeem an ID-JAG for, so only the seed
        // manifest sets them. Pinned like `environment`; the request schema
        // defines no such field.
        idJagTargets: [],
        // ADR-014 §11 (#1687): no agent type it may start. Only an operator
        // lists them, in a realm file; pinned like `idJagTargets`, and the
        // request schema defines no such field.
        spawnAllowlist: [],
        // ADR-014 §5 (#1701): no right of an agent type, which only an
        // operator registers, in a realm file. Pinned like `spawnAllowlist`,
        // and the request schema defines no such field.
        registeredRights: {},
        // ADR-014 §7 (#1678): no resource to report about, which only an operator
        // names, in the seed manifest. Pinned the same way.
        eventAudiences: null,
        // RFC 9449 §5.2 (#480): whether the client must use DPoP is the
        // operator's decision, made in the seed manifest. Pinned like
        // `idJagTargets`; the request schema defines no such field.
        dpopBoundAccessTokens: false,
        // ANT-2026-O8U3P920: never operator-provisioned. The anonymous (or
        // self-registered) caller chose these redirect URIs, so authorization
        // errors are shown on the issuer rather than redirected to them. Pinned
        // explicitly, like `environment`, so no change to the request schema
        // can ever make a self-registration trusted.
        provisionedByOperator: false,
        // ADR-019 Decision 6 (#593): no verified domain. Only an admin sets
        // one, on a client the operator provisioned; pinned like
        // `provisionedByOperator`, and the request schema defines no such field.
        verifiedDomain: null,
        // ADR-017 Decision 2 (#631): never first party. First-partyness is the
        // operator's to set, never self-asserted; pinned NULL like
        // `verifiedDomain`, written NULL by the repository whatever it is
        // given, and refused by the database on a dynamically registered row.
        firstPartyProfile: null,
        firstPartyPolicy: null,
        firstPartyReason: null,
        // Stamp the dyn-reg timestamp so the consent screen (issue #150)
        // can surface the "New app" phishing-defense badge within
        // DYNAMIC_CLIENT_BADGE_DAYS of registration.
        dynamicRegisteredAt: Date.now(),
        metadata: {
          registrationType: 'dynamic',
          ...(normalized.softwareId
            ? { softwareId: normalized.softwareId }
            : {}),
          ...(normalized.softwareVersion
            ? { softwareVersion: normalized.softwareVersion }
            : {}),
          ...(normalized.clientUri ? { clientUri: normalized.clientUri } : {}),
          ...(normalized.logoUri ? { logoUri: normalized.logoUri } : {}),
          ...(normalized.tosUri ? { tosUri: normalized.tosUri } : {}),
          ...(normalized.policyUri ? { policyUri: normalized.policyUri } : {}),
          ...(normalized.contacts ? { contacts: normalized.contacts } : {}),
        },
      });

      // The new client registered itself: it is the subject and the actor.
      await emitUserEvent(
        request,
        'urn:qauth:event:client.created:v1-rc.0',
        {
          registration: 'dynamic',
          isPublic: normalized.isPublic,
          isAgent: normalized.isAgent,
          grantTypes: normalized.grantTypes,
          scopes: normalized.scopes,
          authMethod: normalized.tokenEndpointAuthMethod,
        },
        {
          realmId: realm.id,
          subject: { type: 'client', id: clientId },
          clientId,
          actor: 'client',
        }
      );

      const issuedAtSeconds = Math.floor(created.createdAt / 1000);

      const response: DynamicClientRegistrationResponse = {
        client_id: clientId,
        client_id_issued_at: issuedAtSeconds,
        // RFC 7591: omit `client_secret` entirely for public clients.
        ...(plaintextSecret
          ? {
              client_secret: plaintextSecret,
              // 0 = never expires, per RFC 7591 §3.2.1.
              client_secret_expires_at: 0,
            }
          : {}),
        client_name: clientName,
        redirect_uris: normalized.redirectUris,
        // RFC 7591 §3.2.1: the registered metadata, omitted when empty like
        // the other optional fields below.
        ...(normalized.postLogoutRedirectUris.length > 0
          ? { post_logout_redirect_uris: normalized.postLogoutRedirectUris }
          : {}),
        ...(normalized.backchannelLogoutUri !== null
          ? {
              backchannel_logout_uri: normalized.backchannelLogoutUri,
              backchannel_logout_session_required:
                normalized.backchannelLogoutSessionRequired,
            }
          : {}),
        ...(normalized.idTokenSignedResponseAlg !== null
          ? {
              id_token_signed_response_alg: normalized.idTokenSignedResponseAlg,
            }
          : {}),
        grant_types: normalized.grantTypes,
        response_types: normalized.responseTypes,
        token_endpoint_auth_method: normalized.tokenEndpointAuthMethod,
        ...(normalized.scopeString ? { scope: normalized.scopeString } : {}),
        ...(normalized.clientUri ? { client_uri: normalized.clientUri } : {}),
        ...(normalized.logoUri ? { logo_uri: normalized.logoUri } : {}),
        ...(normalized.tosUri ? { tos_uri: normalized.tosUri } : {}),
        ...(normalized.policyUri ? { policy_uri: normalized.policyUri } : {}),
        ...(normalized.contacts ? { contacts: normalized.contacts } : {}),
        ...(normalized.softwareId
          ? { software_id: normalized.softwareId }
          : {}),
        ...(normalized.softwareVersion
          ? { software_version: normalized.softwareVersion }
          : {}),
        // Echo the agent classification back only when set, mirroring the
        // optional-field convention above (omit for standard clients).
        ...(normalized.isAgent ? { is_agent: true } : {}),
      };

      // RFC 7591 §3.2.1: response MUST NOT be cached (contains secret).
      reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');
      return reply.code(201).send(response);
    }
  );
}
