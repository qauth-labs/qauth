import { z } from 'zod';

import { defineEventType } from '../definition';
import { extensibleEnum } from '../envelope';
import {
  CAEP_SESSION_REVOKED,
  CAEP_TOKEN_CLAIMS_CHANGE,
  QAUTH_TOKEN_REVOKED,
} from '../ssf-mapping';
import {
  CLIENT_FIRST_PARTY_FLOWS,
  CLIENT_FIRST_PARTY_PROFILES,
} from './client';
import {
  count,
  FIRST_RELEASE,
  oauthError,
  reason,
  recordId,
  scopeList,
  scopeMode,
} from './fields';

/**
 * The OAuth and OpenID Connect endpoints: authorization, consent, step-up,
 * the token endpoint, revocation, introspection and userinfo. The client is
 * in the envelope's `client`; the user, when there is one, is the subject.
 */

const grantType = () =>
  z
    .string()
    .min(1)
    .max(255)
    .describe(
      'The `grant_type` of the token request, such as `authorization_code`.'
    );

const failure = () => ({
  error: oauthError(),
  reason: reason().optional(),
});

/** What was asked for beyond a bound on an agent's rights. `when` says which reasons come with it. */
const outsideRights = (when: string) =>
  z
    .array(
      z.strictObject({
        actions: z
          .array(z.string().min(1).max(128))
          .max(32)
          .describe('The actions one object asks for.'),
        locations: z
          .array(z.string().min(1).max(512))
          .max(32)
          .describe('Where it asks for them.'),
      })
    )
    .min(1)
    .max(8)
    .optional()
    .describe(`${when} A value shaped like a secret is \`***\`.`);

/** When the rights are beyond the root ceiling of the agent the request names (#1705). */
const OUTSIDE_ROOT_CEILING =
  'With the error `invalid_authorization_details` and the reason `outside_root_ceiling`: each object of `authorization_details` that no one credential adapter holds both in the root ceiling of the agent the request names and in the client’s `registered_rights` (ADR-014 §5 and §13), in the words of the request.';

export const authorizationCompleted = defineEventType({
  name: 'authorization.completed',
  version: 1,
  rc: 0,
  title: 'Authorization granted',
  description:
    'The authorization endpoint sent the client back with an authorization response that grants access.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
});

export const authorizationFailed = defineEventType({
  name: 'authorization.failed',
  version: 1,
  rc: 0,
  title: 'Authorization refused',
  description:
    'The authorization endpoint, the RFC 8628 device authorization endpoint or the device code-entry page refused a request: an unknown client, a redirect URI that is not registered, a client not allowed the grant, a scope the client may not have, a denial, or a user code that names nothing or is entered past a limit.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    ...failure(),
    outsideRights: outsideRights(
      `With the reason \`outside_registered_rights\`: each object of \`authorization_details\` that no one credential adapter of the client’s \`registered_rights\` holds (ADR-014 §5), in the words of the request. Nobody had to sign in to send it, so the words prove nothing and may hold anything, personal data too. ${OUTSIDE_ROOT_CEILING}`
    ),
  }),
});

export const stepUpRequired = defineEventType({
  name: 'step_up.required',
  version: 1,
  rc: 0,
  title: 'Step-up required',
  description:
    'A request needs a fresh sign-in or new consent before it can go on, for example for a dangerous scope (ADR-007 §2).',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    reason: reason(),
    error: oauthError().optional(),
    elevatedScopes: scopeList(
      'The scopes the request adds to what the user already granted.'
    ).optional(),
    dangerousScopes: scopeList(
      'The requested scopes classed as dangerous.'
    ).optional(),
    prompt: z
      .string()
      .min(1)
      .max(64)
      .optional()
      .describe('The OpenID Connect `prompt` value of the request.'),
    maxAge: z
      .int()
      .min(0)
      .optional()
      .describe('The `max_age` of the request, in seconds.'),
  }),
});

export const stepUpElevated = defineEventType({
  name: 'step_up.elevated',
  version: 1,
  rc: 0,
  title: 'Dangerous scopes granted after a step-up',
  description:
    'After a fresh sign-in, a user granted a client dangerous scopes (ADR-007 §2).',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    scopes: scopeList('Every scope granted.'),
    dangerousScopes: scopeList('The granted scopes classed as dangerous.'),
    scopeMode: scopeMode().optional(),
    authenticatedAt: z.iso
      .datetime()
      .optional()
      .describe('When the fresh sign-in happened, as an RFC 3339 time in UTC.'),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 §3.4 `assurance-level-change` signals that the authentication method changed, and needs the level before and after in a namespace. QAuth’s step-up asks for a fresh sign-in with the same method and records no assurance level, so that event would say nothing true. It maps once step-up can raise the level, with passkeys or TOTP (ADR-018 §3).',
});

export const consentGranted = defineEventType({
  name: 'consent.granted',
  version: 1,
  rc: 0,
  title: 'Consent granted',
  description: 'A user granted a client the scopes it asked for.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    scopes: scopeList('The scopes granted.'),
    remembered: z
      .boolean()
      .describe(
        'Whether the approval stands for later requests: the user chose to remember it.'
      ),
    dangerousScopes: scopeList(
      'The granted scopes classed as dangerous.'
    ).optional(),
    startsTree: z
      .literal(true)
      .optional()
      .describe(
        'Present when the approval starts a new Authority Tree (ADR-014 §1): the client is an AI agent, and the deployment has the tree on. The `new_agent_grant` notice then tells the account’s owner, unless the realm switched it off.'
      ),
  }),
});

/**
 * The endpoints that decide an administrative consent: the authorization
 * endpoint, and the authorization challenge endpoint (ADR-017 phase F1,
 * #665).
 */
export const ADMINISTRATIVE_CONSENT_PATHS = [
  '/oauth/authorize',
  '/oauth/authorize-challenge',
] as const;

export const consentAdministrative = defineEventType({
  name: 'consent.administrative',
  version: 1,
  rc: 0,
  title: 'Consent skipped for a first-party client',
  description:
    "The consent screen was skipped for an operator-flagged first-party client (ADR-017 Decision 9): the client's first-party profile stood for the user's consent to the requested scopes in its allowlist, none of them dangerous. QAuth stores no consent for the user; an authorization code was issued.",
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    basis: extensibleEnum(CLIENT_FIRST_PARTY_PROFILES).describe(
      'The first-party profile an operator set on the client (ADR-017 Decision 2), which the waiver rests on: `web_redirect` or `native_backend`. The set may grow in a minor release.'
    ),
    scopes: scopeList(
      'The scopes the waiver covered: the requested scopes in the client’s allowlist. A dangerous scope is never among them; it shows the consent screen.'
    ),
    resources: z
      .array(z.string().min(1).max(2048))
      .min(1)
      .max(64)
      .optional()
      .describe(
        'The RFC 8707 resource indicators of the request, which the code is bound to. Absent when the request named none.'
      ),
    path: extensibleEnum(ADMINISTRATIVE_CONSENT_PATHS).describe(
      'The endpoint that skipped the screen: `/oauth/authorize`, or `/oauth/authorize-challenge`, which shows none. The set may grow in a minor release.'
    ),
  }),
});

export const consentDenied = defineEventType({
  name: 'consent.denied',
  version: 1,
  rc: 0,
  title: 'Consent denied',
  description:
    'Consent was not given: the user declined, or the request did not match what the consent screen showed.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    error: oauthError().optional(),
    reason: reason().optional(),
    outsideRights: outsideRights(OUTSIDE_ROOT_CEILING),
  }),
});

export const consentRevoked = defineEventType({
  name: 'consent.revoked',
  version: 1,
  rc: 0,
  title: 'Consent revoked',
  description:
    "A user withdrew a client's consent, or an admin revoked it (#699). QAuth revoked the refresh tokens the consent covered.",
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    consentId: recordId('The id of the consent that was withdrawn.'),
    revokedRefreshCount: count(
      'How many refresh tokens were revoked with it.'
    ).optional(),
  }),
  security: true,
  ssf: {
    event: CAEP_TOKEN_CLAIMS_CHANGE,
    clientOnly: true,
    members: { claims: { value: { scope: '' } } },
  },
  ssfNote:
    'A withdrawn consent covered every scope the client held for the user, so the `scope` of its tokens for that user is now empty, and QAuth revoked the refresh tokens the consent covered.',
});

export const tokenIssued = defineEventType({
  name: 'token.issued',
  version: 1,
  rc: 0,
  title: 'Tokens issued',
  description:
    'The token endpoint issued tokens: for an authorization code, a refresh, client credentials, a token exchange or a JWT bearer assertion.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    grantType: grantType(),
    scopes: scopeList('The scopes of the issued access token.').optional(),
    audience: z
      .array(z.string().min(1).max(2048))
      .max(64)
      .optional()
      .describe('The audience of the issued token.'),
    resources: z
      .array(z.string().min(1).max(2048))
      .max(64)
      .optional()
      .describe('The RFC 8707 resource indicators the token is bound to.'),
    expiresIn: z
      .int()
      .min(0)
      .optional()
      .describe('The lifetime of the issued access token, in seconds.'),
    issuedTokenType: z
      .string()
      .min(1)
      .max(255)
      .optional()
      .describe('The RFC 8693 `issued_token_type` of a token exchange.'),
    refreshFamilyId: recordId(
      'The refresh family the issued refresh token belongs to. Every rotation keeps it.'
    ).optional(),
    delegationDepth: z
      .int()
      .min(0)
      .max(16)
      .optional()
      .describe(
        'How many actors the RFC 8693 `act` chain of the issued token holds.'
      ),
    idJagId: z
      .string()
      .min(1)
      .max(255)
      .optional()
      .describe(
        'The `jti` of the identity assertion authorization grant minted or consumed (ADR-011). Never the grant itself.'
      ),
    idJagIssuer: z
      .string()
      .min(1)
      .max(2048)
      .optional()
      .describe(
        'The issuer of a consumed identity assertion authorization grant (ADR-011).'
      ),
    scopeMode: scopeMode().optional(),
  }),
});

export const tokenRefreshRepeated = defineEventType({
  name: 'token.refresh_repeated',
  version: 1,
  rc: 0,
  title: 'Refresh repeated',
  description:
    'An AI agent sent a refresh token of an Authority Tree once more within a minute of its rotation, under the same DPoP key, and nobody had used the answer of the first request (ADR-015 Decision 2). QAuth replaced that answer: the tokens in it stopped working, and the tree goes on. Emitted beside the `token.issued` of the new tokens. Many of them from one agent mean that answers get lost on their way to it.',
  category: 'user',
  severity: 'info',
  since: 'v0.4.1',
  subject: 'user',
  data: z.strictObject({
    refreshFamilyId: recordId(
      'The refresh family of the token. Every rotation and repeat keeps it.'
    ),
    secondsSinceRotation: z
      .int()
      .min(0)
      .max(60)
      .describe(
        'How many seconds ago the token was first rotated, whatever repeats came between.'
      ),
  }),
});

export const tokenRequestFailed = defineEventType({
  name: 'token.request_failed',
  version: 1,
  rc: 0,
  title: 'Token request refused',
  description:
    'The token endpoint refused a request: failed client authentication, an invalid or replayed grant, a scope or resource outside what was granted.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    grantType: grantType().optional(),
    ...failure(),
    refreshFamilyId: recordId(
      'The refresh family a replayed grant (reason `code_replay`, `device_code_replay` or `refresh_replay`) had issued, which the refusal revoked. Absent when the grant issued none.'
    ).optional(),
    revokedRefreshCount: count(
      'How many refresh tokens of that family the refusal revoked; 0 when they were revoked already. Present for the reasons `code_replay`, `device_code_replay` and `refresh_replay`.'
    ).optional(),
    outsideRights: outsideRights(
      `When a code is refused that is for an agent of the person’s own. ${OUTSIDE_ROOT_CEILING} With the reason \`outside_registered_rights\`: each one that no one credential adapter of the client’s \`registered_rights\` holds any more. Absent when a token exchange is refused.`
    ),
  }),
});

/**
 * The replays that revoke a refresh family (RFC 9700 §2.2.2, OAuth 2.1
 * §4.1.3), and a device code redeemed a second time (RFC 8628, #659).
 */
export const REPLAY_REASONS = [
  'code_replay',
  'device_code_replay',
  'refresh_replay',
] as const;

export const tokenFamilyRevoked = defineEventType({
  name: 'token.family_revoked',
  version: 1,
  rc: 0,
  title: 'Refresh tokens revoked after a replay',
  description:
    'A replayed grant made QAuth revoke the refresh family it had issued: an authorization code or a device code redeemed a second time, or a refresh token presented after it was rotated or revoked, but for the repeat of a refresh that `token.refresh_repeated` records. Emitted only when the replay revoked refresh tokens, beside the `token.request_failed` that refused it.',
  category: 'user',
  severity: 'critical',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    reason: extensibleEnum(REPLAY_REASONS).describe(
      '`code_replay`: an authorization code redeemed a second time. `device_code_replay`: an RFC 8628 device code redeemed a second time. `refresh_replay`: a refresh token presented after it was rotated or revoked. The set may grow in a minor release.'
    ),
    refreshFamilyId: recordId('The refresh family that was revoked.'),
    // Emitted only when the replay revoked something, so never 0.
    revokedRefreshCount: z
      .int()
      .min(1)
      .max(1_000_000)
      .describe(
        'How many refresh tokens of the family were revoked, at least 1.'
      ),
  }),
  security: true,
  ssf: {
    event: CAEP_SESSION_REVOKED,
    clientOnly: true,
    initiatingEntity: 'policy',
    members: {
      reason_admin: {
        data: 'reason',
        map: {
          code_replay: {
            en: 'An authorization code was redeemed a second time; the refresh tokens it had issued were revoked.',
          },
          device_code_replay: {
            en: 'A device code was redeemed a second time; the refresh tokens it had issued were revoked.',
          },
          refresh_replay: {
            en: 'A refresh token was presented after it was rotated or revoked; its family was revoked.',
          },
        },
      },
    },
  },
  ssfNote:
    'A refresh family is the client’s standing session for the user, so its revocation is `session-revoked`. The replay policy revoked it, so `initiating_entity` is `policy`.',
});

export const tokenRevoked = defineEventType({
  name: 'token.revoked',
  version: 1,
  rc: 0,
  title: 'Token revoked',
  description:
    'A client revoked a token at the RFC 7009 revocation endpoint, or a node of an Authority Tree ended itself, a node below it or its tree.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    typeHint: z
      .string()
      .min(1)
      .max(64)
      .optional()
      .describe(
        'The `token_type_hint` the client sent, such as `refresh_token`.'
      ),
  }),
  security: true,
  ssf: {
    event: QAUTH_TOKEN_REVOKED,
    clientOnly: true,
    members: { token_type_hint: { data: 'typeHint' } },
  },
  ssfNote:
    'Sent only when the revoked token was a user’s: the event’s subject. A revocation that matched no token of the client, a refresh token whose family was revoked already, or a node’s request that ended nothing, records the event without one, and no stream receives it.',
});

export const tokenRevocationFailed = defineEventType({
  name: 'token.revocation_failed',
  version: 1,
  rc: 0,
  title: 'Token revocation refused',
  description:
    'The revocation endpoint, or the API of the nodes of an Authority Tree, refused a request, for example on failed client authentication.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  data: z.strictObject(failure()),
});

export const tokenIntrospected = defineEventType({
  name: 'token.introspected',
  version: 1,
  rc: 0,
  title: 'Token introspected',
  description:
    'A resource server introspected an active token (RFC 7662). Recorded once per token and introspecting client, at its first introspection: a repeat while the token lives records nothing.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    tokenClientId: z
      .string()
      .min(1)
      .max(255)
      .optional()
      .describe('The `client_id` the introspected token was issued to.'),
  }),
});

export const tokenIntrospectionFailed = defineEventType({
  name: 'token.introspection_failed',
  version: 1,
  rc: 0,
  title: 'Token introspection refused',
  description:
    'An introspection request failed: client authentication, or a token that is invalid, expired, revoked or not one the caller may inspect.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject(failure()),
});

export const userinfoServed = defineEventType({
  name: 'userinfo.served',
  version: 1,
  rc: 0,
  title: 'User info served',
  description: 'The userinfo endpoint returned claims for an access token.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
});

export const userinfoRequestFailed = defineEventType({
  name: 'userinfo.request_failed',
  version: 1,
  rc: 0,
  title: 'User info request refused',
  description: 'The userinfo endpoint refused a request.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject(failure()),
});

/**
 * The authorization challenge endpoint of OAuth 2.0 for First-Party
 * Applications (ADR-017, #646), experimental behind
 * `FIRST_PARTY_LOGIN_ENABLED`. A first-party backend calls it for each of its
 * users, so the address in the envelope's `request.ip` is the end user's, as
 * the backend asserted it in its client assertion, whenever the request got
 * that far (ADR-017 Decision 11): `ipSource` says which address it is, and
 * `peerIp` keeps the address the request itself came from.
 */

/** Where an event's `request.ip` came from (ADR-017 Decision 11). */
export const AUTHORIZE_CHALLENGE_IP_SOURCES = ['asserted', 'peer'] as const;

const authorizeChallengeAddresses = () => ({
  ipSource: extensibleEnum(AUTHORIZE_CHALLENGE_IP_SOURCES).describe(
    "Where the envelope's `request.ip` came from. `asserted`: the end user's address, as the client's backend asserted it in the `qauth_end_user_ip` claim of its client assertion. `peer`: the address the request came from, when the request was refused before an asserted address was read. The set may grow in a minor release."
  ),
  peerIp: z
    .union([z.ipv4(), z.ipv6()])
    .describe(
      "The address the request came from: the first-party backend's, as QAuth derived it from the connection and `TRUST_PROXY`. An IPv4-mapped IPv6 address is written in its IPv4 form."
    ),
});

/**
 * Why the authorization challenge endpoint refused a request before its
 * first-party gate, or after it, on the end-user address (#646):
 *
 * - `browser_origin`: the request carried `Origin` or `Sec-Fetch-Site`, so a
 *   browser sent it (ADR-017 Decision 1);
 * - `unsupported_header`: it carried an `OAuth-Client-Attestation` header,
 *   which the endpoint cannot bind yet, or a `DPoP` header while
 *   `DPOP_ENABLED` is off (ADR-017 Decision 3);
 * - `unsupported_media_type`: its body is not
 *   `application/x-www-form-urlencoded` (FiPA §5.1);
 * - `repeated_parameter`: a parameter appeared twice;
 * - `body_too_large`: its body is over the endpoint's 16 KiB (`413`);
 * - `malformed_body`: the form parser could not read its body;
 * - `invalid_parameter`: a parameter the schema refuses, such as a
 *   `client_assertion` over 8192 characters;
 * - `client_authentication_failed`: the client did not authenticate (`401
 *   invalid_client`, or `503 temporarily_unavailable` when a secret check was
 *   shed);
 * - `end_user_ip_missing`, `end_user_ip_malformed`, `end_user_ip_not_public`:
 *   the client assertion carried no `qauth_end_user_ip`, a value that is not
 *   an IP address, or, outside `development`, an address no end user
 *   connects from across the internet (ADR-017 Decision 7);
 * - `session_store_unavailable`: the store of the `auth_session` the request
 *   presented failed, or the one the round's next handle is bound in, so the
 *   round was refused with `temporarily_unavailable` (ADR-017 Decision 7,
 *   fail closed, #647);
 * - `frozen_parameter`: a later round carried an authorization-request
 *   parameter, frozen at round 0; `unsupported_parameter`: a round carried
 *   `dpop_jkt`, `request` or `request_uri`, which the endpoint cannot honour;
 *   either way its transaction stays live (ADR-017 Decision 3, #665);
 * - the DPoP proof (FiPA §9.5.1, §9.6.1, #716), which also leaves the
 *   transaction live: `dpop_missing_proof`, none came although the client's
 *   tokens or the `auth_session` are bound to a key; `dpop_proof_refused`, it
 *   failed a check of RFC 9449 §4.3, which the log names; `dpop_key_mismatch`,
 *   it proved another key than the `auth_session` is bound to
 *   (`invalid_dpop_proof`, all three); `dpop_nonce_required`, it carried no
 *   nonce of the server, or an old one (`use_dpop_nonce`): the first request
 *   of a client that holds none, and no attack by itself;
 * - `answer_not_offered`: a later round answered a step the last answer did
 *   not offer; `interaction_type_missing`:
 *   it named no step while several were offered; `invalid_answer`: the
 *   answer is malformed (#665);
 * - the authorization request's own refusals, after the round's limits
 *   (#665): `unsupported_response_type`; `pkce_missing`, `pkce_incomplete`,
 *   `pkce_method_unsupported`; `redirect_uri_not_registered`,
 *   `redirect_uri_not_permitted`; `login_hint_invalid`; `acr_values`
 *   (`unmet_authentication_requirements`); `prompt_unsupported`,
 *   `prompt_none` (`login_required`), `create_without_openid`;
 *   `agent_scope_mode_exceeded` (`invalid_scope`);
 *   `resource_outside_client_audience`, `resource_not_approved` (#605),
 *   `audience_algorithm_conflict`, `reserved_audience_not_listed`
 *   (`invalid_target`);
 * - `sign_in_unavailable`: a store the sign-in round or the check of its DPoP
 *   proof needs failed (503, fail closed).
 */
export const AUTHORIZE_CHALLENGE_REQUEST_REFUSAL_REASONS = [
  'browser_origin',
  'unsupported_header',
  'unsupported_media_type',
  'repeated_parameter',
  'body_too_large',
  'malformed_body',
  'invalid_parameter',
  'client_authentication_failed',
  'end_user_ip_missing',
  'end_user_ip_malformed',
  'end_user_ip_not_public',
  'session_store_unavailable',
  'frozen_parameter',
  'unsupported_parameter',
  'answer_not_offered',
  'interaction_type_missing',
  'invalid_answer',
  'unsupported_response_type',
  'pkce_missing',
  'pkce_incomplete',
  'pkce_method_unsupported',
  'redirect_uri_not_registered',
  'redirect_uri_not_permitted',
  'login_hint_invalid',
  'acr_values',
  'prompt_unsupported',
  'prompt_none',
  'create_without_openid',
  'agent_scope_mode_exceeded',
  'resource_outside_client_audience',
  'audience_algorithm_conflict',
  'reserved_audience_not_listed',
  'sign_in_unavailable',
  'resource_not_approved',
  'dpop_missing_proof',
  'dpop_proof_refused',
  'dpop_key_mismatch',
  'dpop_nonce_required',
] as const;

export const authorizeChallengeRequestRejected = defineEventType({
  name: 'authorize_challenge.request_rejected',
  version: 1,
  rc: 0,
  title: 'Authorization challenge request refused',
  description:
    "The authorization challenge endpoint (experimental) refused a request: a browser sent it, it carried a header the endpoint cannot bind, a body that is not a form, too large or unreadable, a repeated parameter or one the schema refuses, its client did not authenticate (`invalid_client`; `temporarily_unavailable` when a secret check was shed), its client assertion carried no usable end-user address, it carried `dpop_jkt` or a request object, which the endpoint cannot honour, a later round carried a frozen authorization-request parameter or answered a step it was not offered, its DPoP proof was missing, not valid or of another key than its `auth_session` is bound to (`invalid_dpop_proof`) or carried no current nonce (`use_dpop_nonce`), its authorization request failed a check (with that check's error: `unsupported_response_type`, `unmet_authentication_requirements`, `login_required`, `invalid_scope`, `invalid_target` or `invalid_request`), or a store the round needs failed (`temporarily_unavailable`).",
  category: 'user',
  severity: 'warning',
  since: 'v0.4.0',
  data: z.strictObject({
    error: oauthError(),
    reason: extensibleEnum(
      AUTHORIZE_CHALLENGE_REQUEST_REFUSAL_REASONS
    ).describe(
      'Why the request was refused: an edge check (`browser_origin`, `unsupported_header`, `unsupported_media_type`, `repeated_parameter`, `body_too_large`, `malformed_body`, `invalid_parameter`), `client_authentication_failed`, the end-user address (`end_user_ip_missing`, `end_user_ip_malformed`, `end_user_ip_not_public`), the round (`frozen_parameter`, `unsupported_parameter`, `answer_not_offered`, `interaction_type_missing`, `invalid_answer`), its DPoP proof (`dpop_missing_proof`, `dpop_proof_refused`, `dpop_key_mismatch`, `dpop_nonce_required`), an authorization-request check (`unsupported_response_type`, `pkce_missing`, `pkce_incomplete`, `pkce_method_unsupported`, `redirect_uri_not_registered`, `redirect_uri_not_permitted`, `login_hint_invalid`, `acr_values`, `prompt_unsupported`, `prompt_none`, `create_without_openid`, `agent_scope_mode_exceeded`, `resource_outside_client_audience`, `resource_not_approved`, `audience_algorithm_conflict`, `reserved_audience_not_listed`), or a store (`session_store_unavailable`, `sign_in_unavailable`). The set may grow in a minor release.'
    ),
    ...authorizeChallengeAddresses(),
  }),
  personalData: ['ipSource', 'peerIp'],
});

/**
 * Why the authorization challenge endpoint's first-party gate refused a
 * client (ADR-017 Decision 2, #646):
 *
 * - `cimd_client`: the `client_id` is a Client ID Metadata Document URL that
 *   no stored client holds. A CIMD client is never first party, so it is
 *   refused without being authenticated and its document is never fetched;
 * - `client_disabled`: the client is switched off or suspended;
 * - `not_first_party`: no operator flagged the client, or its row breaks a
 *   rule of the profile (a public, secret, dynamic, CIMD or agent client);
 * - `profile_not_native_backend`: the client is flagged `web_redirect`, which
 *   signs in on the redirect flow only;
 * - `authorization_code_grant_missing`: a `native_backend` client without the
 *   `authorization_code` grant;
 * - `flow_not_allowed`: the flow the request starts, or a later round's
 *   transaction runs, is not in the client's `flows`;
 * - `registration_not_allowed`: a registration the realm's sign-up switch or
 *   the client's `flows` no longer allows, or whose bot challenge the client
 *   cannot answer (ADR-017 Decision 8, #665);
 * - `reset_not_allowed`: a reset the client's `flows` no longer allows.
 */
export const AUTHORIZE_CHALLENGE_CLIENT_REFUSAL_REASONS = [
  'cimd_client',
  'client_disabled',
  'not_first_party',
  'profile_not_native_backend',
  'authorization_code_grant_missing',
  'code_response_type_missing',
  'flow_not_allowed',
  'registration_not_allowed',
  'reset_not_allowed',
] as const;

export const authorizeChallengeClientRejected = defineEventType({
  name: 'authorize_challenge.client_rejected',
  version: 1,
  rc: 0,
  title: 'Authorization challenge client refused',
  description:
    'The authorization challenge endpoint (experimental) refused a client with `unauthorized_client`: it is not an operator-flagged `native_backend` client with the `authorization_code` grant, the flow it asked for is not among its `flows` (ADR-017 Decision 2), or a registration or a reset the realm or the client no longer allows (Decision 8). A CIMD client is refused before it authenticates, its document never fetched, and the event then names no client.',
  category: 'user',
  severity: 'warning',
  since: 'v0.4.0',
  data: z.strictObject({
    error: oauthError(),
    reason: extensibleEnum(AUTHORIZE_CHALLENGE_CLIENT_REFUSAL_REASONS).describe(
      '`cimd_client`, `client_disabled`, `not_first_party`, `profile_not_native_backend`, `authorization_code_grant_missing`, `code_response_type_missing`, `flow_not_allowed`, `registration_not_allowed` or `reset_not_allowed`. The set may grow in a minor release.'
    ),
    profile: extensibleEnum(CLIENT_FIRST_PARTY_PROFILES)
      .nullable()
      .describe(
        "The client's stored first-party profile, `web_redirect` or `native_backend`, or `null` when it has none. The set may grow in a minor release."
      ),
    flow: extensibleEnum(CLIENT_FIRST_PARTY_FLOWS).describe(
      'The flow the request starts: `login`, `register` (`prompt=create`) or `reset`. The set may grow in a minor release.'
    ),
    ...authorizeChallengeAddresses(),
  }),
  personalData: ['ipSource', 'peerIp'],
});

/**
 * Why the authorization challenge endpoint sent a client on to a browser
 * with `redirect_to_web` (ADR-017 Decisions 3, 4 and 8, #665):
 *
 * - `no_interaction_types`: the request listed no `interaction_types_supported`;
 * - `prompt_consent`: `prompt=consent`, whose screen only a browser shows;
 * - `consent_required`: a granted scope the administrative consent does not
 *   cover, a dangerous one or one only the user's consent covers;
 * - `fresh_sign_in`: a registration or a reset under `max_age` or
 *   `prompt=login`, which proves no authenticator;
 * - `step_not_offered`: the step the sign-in requires next is one the client
 *   did not list;
 * - `step_not_available`: a step the sign-in needs that this endpoint cannot
 *   serve, such as a recovery code, which only the hosted pages redeem.
 */
export const AUTHORIZE_CHALLENGE_REDIRECT_REASONS = [
  'no_interaction_types',
  'prompt_consent',
  'consent_required',
  'fresh_sign_in',
  'step_not_offered',
  'step_not_available',
] as const;

export const authorizeChallengeRedirectedToWeb = defineEventType({
  name: 'authorize_challenge.redirected_to_web',
  version: 1,
  rc: 0,
  title: 'Authorization challenge sent to the browser',
  description:
    "The authorization challenge endpoint (experimental) sent a first-party client on to a browser with `redirect_to_web`, FiPA's own continuation: the request listed no step it can render, asked for a consent screen or for a scope the administrative consent does not cover, asked for a registration or a reset under `max_age` or `prompt=login`, or the sign-in needs a step the client did not list or the endpoint cannot serve. A throttle is never answered so. A transaction the round took ends.",
  category: 'user',
  severity: 'info',
  since: 'v0.4.0',
  data: z.strictObject({
    flow: extensibleEnum(CLIENT_FIRST_PARTY_FLOWS).describe(
      'The flow the request starts, or the transaction runs: `login`, `register` (`prompt=create`) or `reset`. The set may grow in a minor release.'
    ),
    reason: extensibleEnum(AUTHORIZE_CHALLENGE_REDIRECT_REASONS).describe(
      '`no_interaction_types`, `prompt_consent`, `consent_required`, `fresh_sign_in`, `step_not_offered` or `step_not_available`. The set may grow in a minor release.'
    ),
    ...authorizeChallengeAddresses(),
  }),
  personalData: ['ipSource', 'peerIp'],
});

/**
 * Why the authorization challenge endpoint refused a round's `auth_session`
 * with `invalid_session` (ADR-017 Decision 6, #647):
 *
 * - `unknown`: no handle QAuth holds: never issued, or past its
 *   transaction's absolute expiry;
 * - `client_mismatch`: the handle is bound to another client; the owner's
 *   transaction lives on;
 * - `replay`: a handle already used, presented by its own client while its
 *   transaction was live, which ended the transaction;
 * - `ended`: a handle already used, of a transaction that had completed,
 *   expired or ended; no replay;
 * - `rounds_exhausted`: the transaction took all its rounds;
 * - `failures_exhausted`: one step took more failed answers than its budget;
 * - `subject_mismatch`: a round named or proved another user than the one
 *   the transaction signs in, which ended the transaction (ADR-017
 *   Decision 4, "One subject per transaction");
 * - `transaction_ended`: the sign-in engine ended the transaction (another
 *   user named or proved, a code burned, a reset since it began, or its age),
 *   which the sign-in's own audit event records (#665);
 * - `dpop_not_bound`: the round carried a DPoP proof and its transaction
 *   started without one, so it is bound to no key; `dpop_disabled`: the
 *   transaction is bound to a DPoP key and `DPOP_ENABLED` is off, so no proof
 *   can be checked. Either way the transaction lives on (#716).
 */
export const AUTHORIZE_CHALLENGE_SESSION_REFUSAL_REASONS = [
  'unknown',
  'client_mismatch',
  'replay',
  'ended',
  'rounds_exhausted',
  'failures_exhausted',
  'subject_mismatch',
  'transaction_ended',
  'dpop_not_bound',
  'dpop_disabled',
] as const;

/** The id of an `auth_session` transaction, which no handle reveals. */
const authSessionTransactionId = () =>
  z
    .uuid()
    .describe(
      'The `auth_session` transaction the handle was bound to: an id QAuth mints for the transaction, the same in every round of it, and never the handle, which is not recorded.'
    );

export const authorizeChallengeSessionRejected = defineEventType({
  name: 'authorize_challenge.session_rejected',
  version: 1,
  rc: 0,
  title: 'Authorization challenge session refused',
  description:
    "The authorization challenge endpoint (experimental) refused a round's `auth_session` with `invalid_session` (ADR-017 Decision 6): QAuth holds no such handle, it is bound to another client, it was used already (a `replay` while its transaction was live, which ends the transaction), its transaction ended or spent its budget, a round named another user than the transaction's, the sign-in ended the transaction, or its binding to a DPoP key does not fit the round. The handle itself is never recorded.",
  category: 'user',
  severity: 'warning',
  since: 'v0.4.0',
  data: z.strictObject({
    reason: extensibleEnum(
      AUTHORIZE_CHALLENGE_SESSION_REFUSAL_REASONS
    ).describe(
      '`unknown`, `client_mismatch`, `replay`, `ended`, `rounds_exhausted`, `failures_exhausted`, `subject_mismatch`, `transaction_ended`, `dpop_not_bound` or `dpop_disabled`. The set may grow in a minor release.'
    ),
    transactionId: authSessionTransactionId()
      .optional()
      .describe(
        'The `auth_session` transaction the handle was bound to, an id QAuth mints and never the handle; absent for `unknown`. For `client_mismatch`, the transaction of the client the handle belongs to.'
      ),
    ...authorizeChallengeAddresses(),
  }),
  personalData: ['ipSource', 'peerIp'],
});

export const authorizeChallengeEndUserIpChanged = defineEventType({
  name: 'authorize_challenge.end_user_ip_changed',
  version: 1,
  rc: 0,
  title: 'Authorization challenge address changed',
  description:
    "A round of an `auth_session` transaction at the authorization challenge endpoint (experimental) came for another end-user address than the round before, as the client asserted it (ADR-017 Decision 6): a risk signal, which never ends the transaction. The envelope's `request.ip` is the new address.",
  category: 'user',
  severity: 'info',
  since: 'v0.4.0',
  data: z.strictObject({
    transactionId: authSessionTransactionId(),
    previousIp: z
      .union([z.ipv4(), z.ipv6()])
      .describe(
        "The end user's address the round before asserted. An IPv4-mapped IPv6 address is written in its IPv4 form."
      ),
    changes: z
      .number()
      .int()
      .positive()
      .describe(
        'How many rounds of the transaction, this one included, asserted another address than the round before.'
      ),
    ...authorizeChallengeAddresses(),
  }),
  personalData: ['previousIp', 'ipSource', 'peerIp'],
});

export const OAUTH_EVENT_TYPES = [
  authorizationCompleted,
  authorizationFailed,
  stepUpRequired,
  stepUpElevated,
  consentGranted,
  consentAdministrative,
  consentDenied,
  consentRevoked,
  tokenIssued,
  tokenRefreshRepeated,
  tokenRequestFailed,
  tokenFamilyRevoked,
  tokenRevoked,
  tokenRevocationFailed,
  tokenIntrospected,
  tokenIntrospectionFailed,
  userinfoServed,
  userinfoRequestFailed,
  authorizeChallengeRequestRejected,
  authorizeChallengeClientRejected,
  authorizeChallengeRedirectedToWeb,
  authorizeChallengeSessionRejected,
  authorizeChallengeEndUserIpChanged,
] as const;
