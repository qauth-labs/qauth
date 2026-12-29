import {
  dropped,
  type MemberRule,
  OFF,
  ruleByPattern,
  ruleIn,
  type RuleTable,
  unless,
  whenSet,
} from './rules';

/**
 * What becomes of the settings of an OpenID Connect provider that its entry in
 * `realm.json` does not take (#1339). `identity-providers.ts` holds the rules
 * that write the entry.
 */

/** `rule`, for a setting that says nothing while it is empty. */
const whenNamed = (rule: MemberRule): MemberRule =>
  Object.assign(
    (value: unknown) => (value === null || value === '' ? OFF : rule(value)),
    {
      ...(rule.same === undefined ? {} : { same: rule.same }),
    }
  );

const noTokens = whenSet({
  status: 'unsupported',
  detail:
    'QAuth keeps no token of a provider, so no app can read one or call the provider with it.',
});
const partOfTokens = dropped('QAuth keeps no token of a provider.');
const organizations = whenSet({
  status: 'unsupported',
  detail:
    'QAuth has no organizations. No issue adds them yet: ADR-018 puts them after 1.0.',
});

/** The settings of the provider itself. */
export const PROVIDER_RULES: RuleTable = Object.freeze({
  internalId: dropped('Keycloak made this id.'),
  types: dropped('What this kind of provider can do in Keycloak.'),
  updateProfileFirstLoginMode: dropped(
    'A setting of older versions: the flow of the first sign-in decides this in Keycloak 24 to 26.'
  ),
  storeToken: noTokens,
  addReadTokenRoleOnCreate: partOfTokens,
  authenticateByDefault: whenSet({
    status: 'needs-operator',
    detail:
      'QAuth sends nobody to a provider by itself. An app names the provider in its request, with `qauth_upstream`.',
  }),
  // `identity-provider-access.ts` has the rules that keep people out: these are the rest.
  linkOnly: () => OFF,
  postBrokerLoginFlowAlias: () => OFF,
  firstBrokerLoginFlowAlias: whenNamed(
    dropped(
      'Keycloak’s own flow. QAuth never finds an account by the address a provider sends: whoever has an account signs in to it once, which links the two.'
    )
  ),
  organizationId: organizations,
  organizationLinks: organizations,
});

const noLogout = whenSet({
  status: 'unsupported',
  detail:
    'QAuth does not sign people out at a provider, and is not told when the provider does.',
});
const partOfLogout = dropped(
  'Part of the sign-out at the provider, which QAuth does not do.'
);
const addresses = whenSet({
  status: 'changed',
  detail:
    'QAuth reads the provider’s addresses from its discovery document, `/.well-known/openid-configuration` under the issuer. If the provider has none, or its host has a private address, write its addresses in `endpoints` before the import. The server refuses an import with an address that does not resolve, or a private one that the deployment’s egress allowlist does not open (`EGRESS_ALLOWLIST_PATH`).',
});
const ownKey = whenNamed(
  dropped('QAuth takes the provider’s keys from its key set alone.')
);
const asTokenIssuer = whenSet({
  status: 'unsupported',
  detail:
    'It lets apps sign in, or get tokens, with what this provider signs. A provider of a realm file only signs people in.',
});
const partOfTokenIssuer = dropped(
  'Part of letting apps use what this provider signs: see `supportsClientAssertions` and `jwtAuthorizationGrantEnabled`.'
);

/** The settings in the provider's `config`. */
export const PROVIDER_CONFIG_RULES: RuleTable = Object.freeze({
  // Where the provider is, and how QAuth checks what it signs.
  authorizationUrl: addresses,
  tokenUrl: addresses,
  jwksUrl: addresses,
  metadataDescriptorUrl: addresses,
  tokenIntrospectionUrl: whenSet({
    status: 'dropped',
    detail: 'QAuth does not ask a provider about its tokens.',
  }),
  validateSignature: whenNamed(
    unless(['true'], 'QAuth always checks the signature of an ID token.', {
      status: 'changed',
      detail:
        'Keycloak does not check the signature of the provider’s ID tokens. QAuth always does, with the provider’s key set.',
    })
  ),
  useJwksUrl: whenNamed(
    unless(['true'], 'QAuth reads the provider’s key set too.', {
      status: 'changed',
      detail:
        'Keycloak checks ID tokens with a key of its settings. QAuth reads the provider’s key set, so the provider must have one.',
    })
  ),
  publicKeySignatureVerifier: ownKey,
  publicKeySignatureVerifierKeyId: ownKey,
  allowedClockSkew: whenSet({
    status: 'changed',
    detail:
      'QAuth allows 30 seconds between its clock and the provider’s, and no setting changes it.',
  }),
  disableNonce: whenSet({
    status: 'needs-operator',
    detail:
      'QAuth always sends a `nonce`, and refuses an ID token without it. Check that the provider puts it there: if not, nobody can sign in through it.',
  }),
  disableTypeClaimCheck: dropped(
    'QAuth does not check the `typ` of a provider’s token.'
  ),
  requiresShortStateParameter: whenSet({
    status: 'needs-operator',
    detail:
      'The provider takes only a short `state`, and QAuth sends 43 characters. Check with a sign-in that it takes them.',
  }),

  // Those of the other way to sign in to the provider: a secret beside a key, or the reverse.
  clientSecret: whenSet({
    status: 'dropped',
    detail: 'Not used: the provider takes a key. It stays in the export.',
  }),
  clientAssertionSigningAlg: whenSet({
    status: 'dropped',
    detail: 'Not used: the provider takes the client secret.',
  }),

  // What the request to the provider says.
  pkceEnabled: whenNamed(
    unless(['true'], 'QAuth always uses PKCE too.', {
      status: 'changed',
      detail:
        'QAuth uses PKCE with every provider. Check with a sign-in that this one accepts the two extra parameters.',
    })
  ),
  pkceMethod: whenNamed(
    unless(['S256'], 'The same in QAuth.', {
      status: 'changed',
      detail: 'QAuth uses `S256`, the safe method, with every provider.',
    })
  ),
  prompt: whenSet({
    status: 'needs-operator',
    detail:
      'QAuth sends no `prompt` to a provider. If people must sign in there anew each time, or choose an account, set that at the provider.',
  }),
  acceptsPromptNoneForwardFromClient: whenSet({
    status: 'unsupported',
    detail: 'QAuth passes no `prompt=none` of an app on to a provider.',
  }),
  loginHint: whenSet({
    status: 'dropped',
    detail:
      'QAuth sends the provider no `login_hint`, so people may type their name there again.',
  }),
  uiLocales: whenSet({
    status: 'dropped',
    detail: 'QAuth always tells the provider the languages of its page.',
  }),
  passMaxAge: whenSet({
    status: 'unsupported',
    detail:
      'QAuth asks a provider for a new sign-in by itself (`prompt=login` and `max_age=0`) where a request needs one, and never passes an app’s own `max_age` on.',
  }),
  forwardParameters: whenSet({
    status: 'unsupported',
    detail: 'QAuth passes no parameter of an app’s request on to a provider.',
  }),
  clientAssertionAudience: whenSet({
    status: 'changed',
    detail: 'The audience of an assertion of QAuth is the provider’s issuer.',
  }),
  jwtX509HeadersEnabled: whenSet({
    status: 'dropped',
    detail:
      'It adds Keycloak’s certificate to an assertion. QAuth would sign with a key of its own.',
  }),

  // What it does with the answer.
  filteredByClaim: () => OFF,
  claimFilterName: () => OFF,
  claimFilterValue: () => OFF,
  isAccessTokenJWT: whenSet({
    status: 'needs-operator',
    detail:
      'Keycloak’s mappers read the provider’s access token too. QAuth’s read the ID token and the userinfo answer alone, so have the provider send the claims there.',
  }),
  syncMode: whenSet({
    status: 'changed',
    detail:
      'QAuth runs the mappers at every sign-in, and keeps what a provider sends beside what the person or an admin entered. Neither replaces the other.',
  }),
  doNotStoreUsers: whenSet({
    status: 'unsupported',
    detail: 'QAuth keeps an account for everyone who signs in.',
  }),
  caseSensitiveOriginalUsername: dropped('QAuth has no user names.'),
  allowAdminRoleMapping: dropped(
    'No mapper of a provider gives a role in QAuth.'
  ),
  storeTokenInSession: partOfTokens,
  minValidityToken: partOfTokens,
  showInAccountConsole: whenSet({
    status: 'dropped',
    detail: 'QAuth’s account console has no such setting.',
  }),

  // Signing out.
  logoutUrl: noLogout,
  backchannelSupported: noLogout,
  sendIdTokenOnLogout: partOfLogout,
  sendClientIdOnLogout: partOfLogout,

  // The provider as an issuer of tokens for apps.
  supportsClientAssertions: asTokenIssuer,
  jwtAuthorizationGrantEnabled: asTokenIssuer,
  supportsClientAssertionReuse: partOfTokenIssuer,
  allowClientIdAsAudience: partOfTokenIssuer,
  fedClientAssertionMaxExp: partOfTokenIssuer,
});

/** The settings in `config` whose names begin alike. */
export const PROVIDER_CONFIG_PATTERN_RULES: RuleTable = Object.freeze({
  'jwtAuthorizationGrant*': partOfTokenIssuer,
  'kc.org*': organizations,
});

/** The rule for a member of a provider. */
export const providerRule = (member: string): MemberRule | undefined =>
  ruleIn(PROVIDER_RULES, member);

/** The rule for a setting in a provider's `config`. */
export const providerConfigRule = (name: string): MemberRule | undefined =>
  ruleIn(PROVIDER_CONFIG_RULES, name) ??
  ruleByPattern(PROVIDER_CONFIG_PATTERN_RULES, name);
