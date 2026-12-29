import {
  dropped,
  type MemberRule,
  ruleByPattern,
  ruleIn,
  type RuleTable,
  unless,
  whenSet,
} from './rules';

/**
 * What becomes of a client's settings that its entry in `realm.json` does not
 * take (#1337). `clients.ts` holds the rules that write the entry.
 */

const legacy = whenSet({
  status: 'needs-operator',
  detail:
    'A member of a Keycloak older than 24. Export the realm again from Keycloak 24 to 26.',
});
const bookkeeping = dropped('Keycloak’s own bookkeeping.');
const adapter = dropped(
  'For Keycloak’s own app adapters, which QAuth does not call.'
);
const notCarried = whenSet({
  status: 'dropped',
  detail: 'Not carried over: the client is not in realm.json.',
});
const noOfflineSession = whenSet({
  status: 'dropped',
  detail:
    'QAuth has no offline sessions: the realm’s refresh token lifetime applies.',
});
const clientSession = whenSet({
  status: 'needs-operator',
  detail:
    'A session of its own for a client does not carry over. QAuth’s admin API can give the client shorter token lifetimes (`clients.update`).',
});
const authorizationServices = whenSet({
  status: 'unsupported',
  detail:
    'Keycloak’s authorization services (UMA) do not carry over, and ADR-018 plans no such API. The rest of the client is converted.',
});
const screens = whenSet({
  status: 'dropped',
  detail:
    'QAuth’s own pages and the realm policies’ `brand` say how its screens look.',
});
const noLinks = whenSet({
  status: 'dropped',
  detail: 'A realm file holds no links of a client.',
});

export const CLIENT_RULES: RuleTable = Object.freeze({
  id: dropped('Keycloak made this id. QAuth gives the client one of its own.'),
  type: whenSet({
    status: 'dropped',
    detail: 'An experimental label of Keycloak’s.',
  }),
  rootUrl: whenSet({
    status: 'dropped',
    detail:
      'Used to resolve the client’s relative URIs. QAuth keeps only the resolved ones.',
  }),
  adminUrl: whenSet({
    status: 'dropped',
    detail:
      'Keycloak’s own calls to the app. QAuth tells an app of a logout at its `backchannel_logout_uri`.',
  }),
  baseUrl: noLinks,
  surrogateAuthRequired: bookkeeping,
  enabled: dropped('A client of a realm file is on.'),
  alwaysDisplayInConsole: dropped(
    'QAuth’s account console lists the apps a person gave access to.'
  ),
  registrationAccessToken: whenSet({
    status: 'dropped',
    detail:
      'A secret, which manages the client in Keycloak. It stays in the export: QAuth needs none.',
  }),
  defaultRoles: legacy,
  webOrigins: whenSet({
    status: 'needs-operator',
    detail:
      'QAuth takes browser origins for the whole deployment, in `CORS_ORIGIN`. If the app calls QAuth from a browser, add its origins there.',
  }),
  notBefore: whenSet({
    status: 'dropped',
    detail: 'QAuth takes no token Keycloak issued, so there is none to revoke.',
  }),
  bearerOnly: dropped('Off or not set: nothing to carry over.'),
  consentRequired: unless([true], 'QAuth asks for consent too.', {
    status: 'changed',
    detail:
      'QAuth asks each person for consent the first time. Only a client with a `first_party_profile` skips it.',
  }),
  implicitFlowEnabled: whenSet({
    status: 'dropped',
    detail:
      'OAuth 2.1 has no implicit grant. The app must move to the authorization code flow with PKCE.',
  }),
  directAccessGrantsEnabled: whenSet({
    status: 'dropped',
    detail:
      'OAuth 2.1 has no password grant. If the app asks people for their password itself, it must move to the authorization code flow with PKCE.',
  }),
  directGrantsOnly: legacy,
  authorizationServicesEnabled: authorizationServices,
  authorizationSettings: authorizationServices,
  frontchannelLogout: whenSet({
    status: 'dropped',
    detail:
      'QAuth has no front-channel logout (ADR-018). An app that must know of a logout takes back-channel logout.',
  }),
  protocol: dropped('Every client of QAuth speaks OpenID Connect.'),
  authenticationFlowBindingOverrides: whenSet({
    status: 'needs-operator',
    detail:
      'A sign-in flow of its own for this client does not carry over: QAuth has no flow editor.',
  }),
  fullScopeAllowed: dropped(
    'It says whether every role of a person may be in the app’s tokens. In QAuth a role is in a token only when a mapper puts it there.'
  ),
  nodeReRegistrationTimeout: adapter,
  registeredNodes: adapter,
  clientTemplate: legacy,
  useTemplateConfig: legacy,
  useTemplateScope: legacy,
  useTemplateMappers: legacy,
  // `scopes.ts` and `mappers.ts` say what became of these, for a client in realm.json.
  defaultClientScopes: notCarried,
  optionalClientScopes: notCarried,
  protocolMappers: notCarried,
  access: bookkeeping,
  origin: bookkeeping,
});

/** How Keycloak writes “any algorithm” or “none” for a client. */
const anyAlgorithm = (finding: Parameters<typeof whenSet>[0]): MemberRule =>
  unless(
    ['', 'any', 'unsigned', 'not required', null],
    'Not set: nothing to carry over.',
    finding
  );
const requestObjects = anyAlgorithm({
  status: 'unsupported',
  issue: 726,
  detail: 'QAuth takes no signed or encrypted authorization request (JAR) yet.',
});
const responseMode = whenSet({
  status: 'unsupported',
  detail:
    'QAuth does not sign or encrypt authorization responses (JARM). No issue adds it yet.',
});
const encryption = whenSet({
  status: 'unsupported',
  detail: 'QAuth does not encrypt what it sends an app. No issue adds it yet.',
});
const secretRotation = dropped(
  'Times and settings of a secret that does not carry over.'
);
const frontChannel = dropped('QAuth has no front-channel logout (ADR-018).');
const tokenExchange = whenSet({
  status: 'needs-operator',
  detail:
    'QAuth exchanges tokens for agents only: a client with `is_agent: true` and the token exchange grant. Decide whether this client is one.',
});
const assertionGrant = whenSet({
  status: 'needs-operator',
  detail:
    'QAuth takes such an assertion only from an issuer the realm trusts. Set the issuer up, then give the client the grant.',
});
const acr = whenSet({
  status: 'needs-operator',
  detail:
    'QAuth has no such setting for a client. An app that asks for one of these `acr` values needs a change.',
});
const externalTokens = whenSet({
  status: 'unsupported',
  detail:
    'QAuth takes no token of another provider here. No issue adds it yet.',
});
const introspection = whenSet({
  status: 'dropped',
  detail: 'QAuth sets who may introspect a token, and what it answers, itself.',
});
const deviceTimes = whenSet({
  status: 'dropped',
  detail:
    '`DEVICE_CODE_LIFETIME` and `DEVICE_CODE_INTERVAL` set it for the whole deployment.',
});
const keySource = dropped('It says which key Keycloak reads.');

/** What becomes of a client's `attributes`. */
export const CLIENT_ATTRIBUTE_RULES: RuleTable = Object.freeze({
  // Keys of the app: `clients.ts` takes one for `client-jwt`.
  'jwks.url': whenSet({
    status: 'dropped',
    detail: 'The client signs in without this key.',
  }),
  'jwks.string': whenSet({
    status: 'dropped',
    detail: 'The client signs in without this key.',
  }),
  'use.jwks.url': keySource,
  'use.jwks.string': keySource,
  'jwt.credential.certificate': dropped(
    'The client signs in without this key.'
  ),
  'jwt.credential.public.key': dropped('The client signs in without this key.'),
  'jwt.credential.kid': dropped('The id of the client’s key.'),

  // Tokens.
  'use.refresh.tokens': dropped('See `standardFlowEnabled`.'),
  'access.token.lifespan': whenSet({
    status: 'needs-operator',
    detail:
      'A realm file has no lifetime for one client. After the import, set `accessTokenLifespanSeconds` on the client through the admin API: it may only be shorter than the realm’s.',
  }),
  'access.token.signed.response.alg': whenSet({
    status: 'changed',
    detail:
      'Access tokens are signed with the realm’s algorithm. An API that needs another names it in `access_token_signing_alg` of its entry in `resources`.',
  }),
  'access.token.header.type.rfc9068': dropped(
    'QAuth’s access tokens always have this type.'
  ),
  'token.response.type.bearer.lower-case': dropped(
    'QAuth has one spelling for every app.'
  ),
  'client_credentials.use_refresh_token': whenSet({
    status: 'changed',
    detail:
      'QAuth gives no refresh token here: the app asks for a new token instead.',
  }),
  'client.use.lightweight.access.token.enabled': whenSet({
    status: 'dropped',
    detail:
      'QAuth has one kind of access token. The mappers write to it what Keycloak wrote to the lightweight one: see `protocolMappers`, and `clientScopes` of the realm.',
  }),
  'tls.client.certificate.bound.access.tokens': whenSet({
    status: 'unsupported',
    issue: 409,
    detail:
      'QAuth binds tokens to a key with DPoP (`dpop_bound_access_tokens`), not to a certificate yet.',
  }),
  'client.session.idle.timeout': clientSession,
  'client.session.max.lifespan': clientSession,
  'client.offline.session.idle.timeout': noOfflineSession,
  'client.offline.session.max.lifespan': noOfflineSession,

  // Requests and responses.
  'exclude.session.state.from.auth.response': dropped(
    'QAuth sends no `session_state`.'
  ),
  'exclude.issuer.from.auth.response': whenSet({
    status: 'changed',
    detail:
      'QAuth always sends `iss` with an authorization response. The app must accept it.',
  }),
  'id.token.as.detached.signature': whenSet({
    status: 'unsupported',
    detail: 'QAuth has no hybrid flow, which this belongs to.',
  }),
  'request.object.signature.alg': requestObjects,
  'request.object.encryption.alg': requestObjects,
  'request.object.encryption.enc': requestObjects,
  'request.object.required': requestObjects,
  'request.uris': requestObjects,
  'require.pushed.authorization.requests': whenSet({
    status: 'unsupported',
    issue: 726,
    detail: 'QAuth takes no pushed authorization requests (PAR) yet.',
  }),
  'authorization.signed.response.alg': responseMode,
  'authorization.encrypted.response.alg': responseMode,
  'authorization.encrypted.response.enc': responseMode,
  'id.token.encrypted.response.alg': encryption,
  'id.token.encrypted.response.enc': encryption,
  'user.info.encrypted.response.alg': encryption,
  'user.info.encrypted.response.enc': encryption,
  'user.info.response.signature.alg': anyAlgorithm({
    status: 'unsupported',
    detail:
      'QAuth answers userinfo as JSON, not as a signed JWT. No issue adds it yet.',
  }),
  'allow.oidc.params.in.redirect.uris': whenSet({
    status: 'dropped',
    detail:
      'No redirect URI of QAuth carries a parameter of the authorization response.',
  }),

  // How the client signs in.
  'token.endpoint.auth.signing.alg': whenSet({
    status: 'dropped',
    detail: 'The client’s key says which algorithms it signs with.',
  }),
  'token.endpoint.auth.signing.max.exp': whenSet({
    status: 'dropped',
    detail: 'QAuth sets how long a client’s assertion may last itself.',
  }),
  'client.secret.authentication.allowed.method': dropped(
    'The client signs in without a secret.'
  ),
  'client.secret.rotated': whenSet({
    status: 'dropped',
    detail: 'An old secret of the client. It stays in the export.',
  }),
  'client.secret.rotation.enabled': secretRotation,
  'client.secret.creation.time': secretRotation,
  'client.secret.expiration.time': secretRotation,
  'client.secret.remaining.expiration.time': secretRotation,
  'client.secret.rotated.creation.time': secretRotation,
  'client.secret.rotated.expiration.time': secretRotation,

  // Grants.
  'pkce.code.challenge.method': dropped('The client has no code flow.'),
  'oidc.ciba.grant.enabled': whenSet({
    status: 'unsupported',
    detail:
      'QAuth has no CIBA for apps. No issue adds it yet: ADR-018 puts it after 1.0.',
  }),
  'oauth2.device.code.lifespan': deviceTimes,
  'oauth2.device.polling.interval': deviceTimes,
  'standard.token.exchange.enabled': tokenExchange,
  'standard.token.exchange.enableRefreshRequestedTokenType': whenSet({
    status: 'dropped',
    detail: 'QAuth gives no refresh token for an exchange.',
  }),
  'standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration':
    whenSet({
      status: 'dropped',
      detail: 'QAuth sets how long an exchanged token lasts itself.',
    }),
  'oauth2.jwt.authorization.grant.enabled': assertionGrant,
  'oauth2.jwt.authorization.grant.idp': assertionGrant,
  'oauth2.jwt.authorization.grant.audience': assertionGrant,
  'external.token.enabled': externalTokens,
  'external.token.idp': externalTokens,

  // Logout.
  'post.logout.redirect.uris': dropped(
    'The client signs nobody in, so nobody logs out from it.'
  ),
  'backchannel.logout.revoke.offline.tokens': whenSet({
    status: 'dropped',
    detail: 'QAuth has no offline sessions to revoke.',
  }),
  'logout.confirmation.enabled': whenSet({
    status: 'dropped',
    detail: 'QAuth decides itself when it asks a person to confirm a logout.',
  }),
  'frontchannel.logout.url': frontChannel,
  'frontchannel.logout.session.required': frontChannel,

  // What people see.
  logoUri: whenSet({
    status: 'unsupported',
    issue: 1511,
    detail: 'QAuth keeps no logo for a client yet.',
  }),
  tosUri: noLinks,
  policyUri: noLinks,
  'display.on.consent.screen': screens,
  'consent.screen.text': screens,
  login_theme: screens,

  // Assurance, subjects and introspection.
  'acr.loa.map': acr,
  'acr.uri.map': acr,
  'default.acr.values': acr,
  'minimum.acr.value': acr,
  sectorIdentifierUri: whenSet({
    status: 'unsupported',
    detail:
      'QAuth gives every app the same `sub` for a person: it has no pairwise subjects. No issue adds them yet.',
  }),
  'allow.token.introspection.without.audience.check': introspection,
  'client.introspection.response.allow.jwt.claim.enabled': introspection,
  'allow.userinfo.with.lightweight.access.token': whenSet({
    status: 'dropped',
    detail: 'QAuth has one kind of access token, which userinfo takes.',
  }),
  realm_client: bookkeeping,
  'security.admin.console': bookkeeping,
});

const samlSetting = dropped(
  'A setting of SAML, which this client does not speak.'
);
const certificateSignIn = whenSet({
  status: 'dropped',
  detail:
    'It belongs to the sign-in with a certificate, which this client does not use.',
});
const privateKey = whenSet({
  status: 'dropped',
  detail:
    'A private key of the app: a secret. It stays in the export, and QAuth never needs it.',
});

/** What becomes of the attributes of a client whose names begin or end alike. */
export const CLIENT_ATTRIBUTE_PATTERN_RULES: RuleTable = Object.freeze({
  '*private.key': privateKey,
  'saml.*': samlSetting,
  'saml_*': samlSetting,
  'x509.*': certificateSignIn,
});

/** The rule for a member of a client. */
export const clientRule = (member: string): MemberRule | undefined =>
  ruleIn(CLIENT_RULES, member);

/** The rule for one of a client's `attributes`. */
export const clientAttributeRule = (name: string): MemberRule | undefined =>
  ruleByPattern(CLIENT_ATTRIBUTE_PATTERN_RULES, name) ??
  ruleIn(CLIENT_ATTRIBUTE_RULES, name);
