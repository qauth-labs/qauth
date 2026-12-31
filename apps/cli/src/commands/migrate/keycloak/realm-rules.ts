import { BUILT_IN_FLOWS, type FlowMember } from './flows';
import type { Finding } from './report';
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
 * What becomes of the realm's settings that no realm policy takes from the
 * export (#1337). `policies.ts` holds the ones it does, `realm-elements.ts`
 * the lists (roles, groups, identity providers and the like).
 */

const ownKeys = dropped(
  'The realm makes its own keys in QAuth. The value stays in the export.'
);
const noImplicitGrant = dropped('OAuth 2.1 has no implicit grant.');
const noRememberMe = whenSet({
  status: 'dropped',
  detail: 'QAuth has no “remember me”.',
});
const noOfflineSession = whenSet({
  status: 'dropped',
  detail:
    'QAuth has no offline sessions: `tokens.refreshTokenLifespanSeconds` limits every refresh token.',
});
const clientSession = whenSet({
  status: 'needs-operator',
  detail:
    'QAuth has no session of its own for each client. Its admin API can give a client shorter token lifetimes than the realm’s (`clients.update`).',
});
const signInTime = dropped(
  '`INTERACTION_TTL` limits how long a sign-in may take, for the whole deployment.'
);
const mailedCode = dropped(
  'QAuth sets this itself: a mailed code lasts ten minutes.'
);
const ownDelays = dropped(
  'QAuth’s wait after wrong passwords starts at one second and doubles, which no setting changes.'
);
const cache = dropped('A cache setting of Keycloak’s own.');
const theme = whenSet({
  status: 'dropped',
  detail:
    'Themes do not carry over. The realm policies’ `brand` sets colors, font and links.',
});
const translations = whenSet({
  status: 'dropped',
  detail:
    'Translations do not carry over. The realm policies’ `localization.overrides` replaces messages of QAuth’s pages.',
});
const events = dropped(
  'Events do not carry over. QAuth always records its own; the realm policies’ `retention` says for how long.'
);

/** What becomes of a flow of the realm's own. */
export const OWN_FLOW: Finding = {
  status: 'needs-operator',
  detail:
    'A flow of your own, which does not carry over: QAuth has no flow editor. See which of its steps the realm policies’ `signIn` covers.',
};

/**
 * The rule for the flow that `member` names, by its name alone.
 * `realm-elements.ts` records the line of an own flow with the built-in name.
 */
const customFlow = (member: FlowMember): MemberRule =>
  unless(
    [BUILT_IN_FLOWS[member]],
    'Keycloak’s own flow. QAuth has its own sign-in, which no flow changes.',
    OWN_FLOW
  );
const authenticatorApp = (values: readonly unknown[]): MemberRule =>
  unless(values, 'QAuth’s authenticator codes are the same.', {
    status: 'needs-operator',
    detail:
      'QAuth’s authenticator codes are time-based, with SHA-1, 6 digits and 30 seconds, for every realm. People whose app gives other codes set it up again.',
  });
const passkeys = dropped(
  'Passkeys are bound to Keycloak’s own domain, so people add them again. QAuth sets their requirements itself.'
);
const legacy = whenSet({
  status: 'needs-operator',
  detail:
    'A member of a Keycloak older than 24. Export the realm again from Keycloak 24 to 26.',
});
const federation = whenSet({
  status: 'unsupported',
  detail:
    'QAuth has no user federation (LDAP, Kerberos). No issue adds it yet: ADR-018 puts LDAP after 1.0.',
});
const organizations = whenSet({
  status: 'unsupported',
  detail:
    'QAuth has no organizations. No issue adds them yet: ADR-018 puts them after 1.0.',
});
const noUserNames =
  'People sign in to QAuth with their email address; it has no user names.';

export const REALM_RULES: RuleTable = Object.freeze({
  id: dropped('Keycloak made this id. QAuth gives the realm one of its own.'),
  displayName: whenSet({
    status: 'needs-operator',
    detail:
      'The name people see is part of the realm policies’ `brand.strings`. Set it there in realm.json.',
  }),
  displayNameHtml: whenSet({
    status: 'dropped',
    detail: 'QAuth’s pages show no HTML from a setting.',
  }),
  enabled: unless([true], 'A realm is enabled in QAuth too.', {
    status: 'needs-operator',
    detail:
      'The realm is disabled in Keycloak, which a realm file cannot say. Disable it in QAuth through the admin API.',
  }),
  notBefore: whenSet({
    status: 'dropped',
    detail: 'QAuth takes no token Keycloak issued, so there is none to revoke.',
  }),
  sslRequired: dropped(
    'Not a setting of a realm in QAuth: its issuer is an https URL.'
  ),
  defaultSignatureAlgorithm: whenSet({
    status: 'changed',
    detail:
      'The realm signs with its own keys, whose algorithms the discovery document names. An app or an API that takes one algorithm only may need a change.',
  }),

  // Tokens and sessions.
  revokeRefreshToken: unless(
    [true],
    'QAuth always replaces a refresh token when it is used.',
    {
      status: 'changed',
      detail:
        'QAuth replaces a refresh token every time it is used, so each app must keep the new one. Using an old one again ends the app’s access.',
    }
  ),
  refreshTokenMaxReuse: whenSet({
    status: 'changed',
    detail:
      'QAuth allows no reuse: using a replaced refresh token ends the app’s access.',
  }),
  accessTokenLifespanForImplicitFlow: noImplicitGrant,
  ssoSessionIdleTimeout: whenSet({
    status: 'needs-operator',
    target: 'policies.sessions.idleTimeoutSeconds',
    detail:
      'realm.json sets no idle limit. Keycloak counts an app’s token refresh as use of the session and QAuth counts the browser alone, so the same number would end sessions still in use. Set the limit this realm should have.',
  }),
  ssoSessionIdleTimeoutRememberMe: noRememberMe,
  ssoSessionMaxLifespanRememberMe: noRememberMe,
  rememberMe: noRememberMe,
  offlineSessionIdleTimeout: noOfflineSession,
  offlineSessionMaxLifespanEnabled: noOfflineSession,
  offlineSessionMaxLifespan: noOfflineSession,
  clientOfflineSessionIdleTimeout: noOfflineSession,
  clientOfflineSessionMaxLifespan: noOfflineSession,
  clientSessionIdleTimeout: clientSession,
  clientSessionMaxLifespan: clientSession,
  accessCodeLifespan: dropped(
    'An authorization code lasts five minutes in QAuth, in every realm.'
  ),
  accessCodeLifespanUserAction: signInTime,
  accessCodeLifespanLogin: signInTime,
  actionTokenGeneratedByAdminLifespan: mailedCode,
  actionTokenGeneratedByUserLifespan: mailedCode,
  oauth2DeviceCodeLifespan: dropped(
    '`DEVICE_CODE_LIFETIME` sets it for the whole deployment.'
  ),
  oauth2DevicePollingInterval: dropped(
    '`DEVICE_CODE_INTERVAL` sets it for the whole deployment.'
  ),
  passwordCredentialGrantAllowed: dropped('OAuth 2.1 has no password grant.'),

  // Accounts and sign-in.
  registrationEmailAsUsername: unless([true], noUserNames, {
    status: 'changed',
    detail: `${noUserNames} Tell the people who sign in with a user name today.`,
  }),
  loginWithEmailAllowed: unless([true], noUserNames, {
    status: 'changed',
    detail: noUserNames,
  }),
  duplicateEmailsAllowed: whenSet({
    status: 'needs-operator',
    detail:
      'An email address is one account in QAuth. People who share one are not in the users file: `users` has a line for each.',
  }),
  resetPasswordAllowed: unless([true], 'QAuth offers a password reset too.', {
    status: 'changed',
    detail:
      'QAuth’s sign-in always offers a password reset, by a code mailed to the person.',
  }),
  editUsernameAllowed: dropped(noUserNames),
  userCacheEnabled: cache,
  realmCacheEnabled: cache,
  requiredCredentials: dropped(
    'The realm policies’ `signIn.methods` says how people sign in.'
  ),
  permanentLockout: whenSet({
    status: 'changed',
    detail:
      'No setting in QAuth. In every realm, 100 wrong passwords in a row turn the password off until the person resets it.',
  }),
  maxTemporaryLockouts: ownDelays,
  bruteForceStrategy: ownDelays,
  minimumQuickLoginWaitSeconds: ownDelays,
  waitIncrementSeconds: ownDelays,
  quickLoginCheckMilliSeconds: ownDelays,
  maxSecondaryAuthFailures: ownDelays,
  otpPolicyType: authenticatorApp(['totp']),
  otpPolicyAlgorithm: authenticatorApp(['HmacSHA1']),
  otpPolicyDigits: authenticatorApp([6]),
  otpPolicyPeriod: authenticatorApp([30]),
  otpPolicyInitialCounter: dropped(
    'QAuth’s authenticator codes are time-based: no counter.'
  ),
  otpPolicyLookAheadWindow: dropped(
    'QAuth takes the code before and after the current one too.'
  ),
  otpPolicyCodeReusable: dropped('QAuth takes a code once.'),
  otpSupportedApplications: dropped(
    'A list Keycloak’s pages show. Any authenticator app works.'
  ),

  // Keys.
  privateKey: ownKeys,
  publicKey: ownKeys,
  certificate: ownKeys,
  codeSecret: ownKeys,

  // Pages, mail and events.
  loginTheme: theme,
  accountTheme: theme,
  adminTheme: theme,
  emailTheme: theme,
  internationalizationEnabled: translations,
  supportedLocales: translations,
  defaultLocale: translations,
  localizationTexts: translations,
  browserSecurityHeaders: dropped(
    'QAuth’s pages send security headers of their own.'
  ),
  eventsEnabled: events,
  eventsExpiration: events,
  eventsListeners: events,
  enabledEventTypes: events,
  adminEventsEnabled: events,
  adminEventsDetailsEnabled: events,

  // Authentication flows.
  browserFlow: customFlow('browserFlow'),
  registrationFlow: customFlow('registrationFlow'),
  directGrantFlow: customFlow('directGrantFlow'),
  resetCredentialsFlow: customFlow('resetCredentialsFlow'),
  clientAuthenticationFlow: customFlow('clientAuthenticationFlow'),
  dockerAuthenticationFlow: customFlow('dockerAuthenticationFlow'),
  firstBrokerLoginFlow: customFlow('firstBrokerLoginFlow'),

  // What QAuth has no equal for.
  userFederationProviders: federation,
  userFederationMappers: federation,
  organizationsEnabled: organizations,
  userManagedAccessAllowed: whenSet({
    status: 'unsupported',
    detail: 'QAuth has no user-managed access (UMA), and ADR-018 plans none.',
  }),
  verifiableCredentialsEnabled: whenSet({
    status: 'unsupported',
    detail: 'QAuth issues no verifiable credentials.',
  }),
  scimApiEnabled: whenSet({
    status: 'unsupported',
    detail:
      'QAuth has no SCIM API. No issue adds it yet: ADR-018 puts it after 1.0.',
  }),
  adminPermissionsEnabled: whenSet({
    status: 'needs-operator',
    detail:
      'Keycloak’s fine-grained admin permissions do not carry over. Give QAuth’s admins their roles in its admin console.',
  }),
  adminPermissionsClient: dropped(
    'Keycloak’s own client for its admin permissions.'
  ),

  // Members only an older Keycloak filled.
  protocolMappers: legacy,
  defaultRoles: legacy,
  social: legacy,
  socialProviders: legacy,
  updateProfileOnInitialSocialLogin: legacy,
  applicationScopeMappings: legacy,
  applications: legacy,
  oauthClients: legacy,
  clientTemplates: legacy,
});

const ciba = dropped(
  'QAuth has no CIBA for apps. No issue adds it yet: ADR-018 puts it after 1.0.'
);

/** What becomes of the realm's `attributes`. Keycloak also writes some of its settings there, by their own names. */
export const REALM_ATTRIBUTE_RULES: RuleTable = Object.freeze({
  cibaBackchannelTokenDeliveryMode: ciba,
  cibaExpiresIn: ciba,
  cibaInterval: ciba,
  cibaAuthRequestedUserHint: ciba,
  parRequestUriLifespan: dropped(
    'QAuth takes no pushed authorization requests yet.'
  ),
  frontendUrl: whenSet({
    status: 'dropped',
    detail:
      'The realm’s host and issuer are set when the realm is created, never by a realm file. Every app needs the new issuer.',
  }),
  'acr.loa.map': whenSet({
    status: 'needs-operator',
    detail:
      'QAuth has no such map. An app that asks for one of these `acr` values needs a change.',
  }),
  adminEventsExpiration: events,
  realmReusableOtpCode: dropped('QAuth takes a code once.'),
  shortVerificationUri: whenSet({
    status: 'dropped',
    detail: 'QAuth gives devices its own verification page.',
  }),
  userProfileEnabled: dropped(
    'Every realm has a user profile in Keycloak 24 to 26, and in QAuth.'
  ),
});

/** What becomes of the members of the realm whose names begin alike. */
export const REALM_PATTERN_RULES: RuleTable = Object.freeze({
  'webAuthnPolicy*': passkeys,
});

/** The same for the realm's `attributes`. */
export const REALM_ATTRIBUTE_PATTERN_RULES: RuleTable = Object.freeze({
  // A lifetime of one kind of mailed action, `actionTokenGeneratedByUserLifespan.verify-email`.
  'actionTokenGeneratedByUserLifespan*': mailedCode,
});

/** The rule for a member of the realm. */
export const realmRule = (member: string): MemberRule | undefined =>
  ruleByPattern(REALM_PATTERN_RULES, member) ?? ruleIn(REALM_RULES, member);

/** The rule for one of the realm's `attributes`. */
export const realmAttributeRule = (name: string): MemberRule | undefined =>
  ruleByPattern(REALM_ATTRIBUTE_PATTERN_RULES, name) ??
  ruleIn(REALM_ATTRIBUTE_RULES, name) ??
  ruleIn(REALM_RULES, name);
