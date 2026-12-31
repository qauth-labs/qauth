import type { KeycloakIdentityProvider, KeycloakRealm } from './export-model';
import type { ReportLine } from './report';
import { isOff } from './rules';
import { filled } from './values';

/**
 * The rules by which Keycloak keeps out some of the people an identity
 * provider knows (#1339). QAuth has none of them for a provider, and a
 * provider an admin adds is on by default. So a converted one with such a rule
 * is written turned off, and one that is not converted has a line for each, for
 * whoever adds it by hand.
 */

/** A rule of Keycloak that keeps people out. */
export interface AccessRule {
  /** The setting that holds it, within the provider: `linkOnly`, `config.filteredByClaim`. */
  readonly name: string;
  /** What Keycloak does, in a sentence. */
  readonly rule: string;
  /** What to know before the provider is turned on, in a sentence. */
  readonly before: string;
}

/** The flow of a first sign-in that Keycloak comes with, and its step that makes an account. */
const FIRST_SIGN_IN = 'first broker login';
const MAKES_ACCOUNT = 'idp-create-user-if-unique';

/**
 * Whether the flow `alias` may make an account, with the flows within it;
 * `undefined` when the export does not hold the flow.
 */
function makesAccounts(
  realm: KeycloakRealm,
  alias: string,
  within: readonly string[] = []
): boolean | undefined {
  const flow = realm.authenticationFlows?.find(
    (candidate) => candidate.alias === alias
  );
  if (flow === undefined || within.includes(alias)) return undefined;
  return (flow.authenticationExecutions ?? []).some(
    ({ authenticator, flowAlias, requirement }) =>
      requirement !== 'DISABLED' &&
      (authenticator === MAKES_ACCOUNT ||
        (typeof flowAlias === 'string' &&
          makesAccounts(realm, flowAlias, [...within, alias]) === true))
  );
}

/**
 * Whether the flow `alias` is the built-in one. A realm can be made with a flow
 * of its own under that name, which the export then marks as not built in.
 */
const isBuiltInFlow = (realm: KeycloakRealm, alias: string): boolean =>
  alias === FIRST_SIGN_IN &&
  !(realm.authenticationFlows ?? []).some(
    (candidate) => candidate.alias === alias && candidate.builtIn === false
  );

const ALLOW_SIGN_UP = 'the realm policies’ `accounts.allowSignUp`';

/** The rule of the flow of a first sign-in: the provider's, or else the realm's. */
function firstSignInRule(
  { firstBrokerLoginFlowAlias }: KeycloakIdentityProvider,
  realm: KeycloakRealm
): AccessRule | undefined {
  const name = 'firstBrokerLoginFlowAlias';
  const flow =
    filled(firstBrokerLoginFlowAlias) ??
    filled(realm.firstBrokerLoginFlow) ??
    FIRST_SIGN_IN;
  if (!isBuiltInFlow(realm, flow)) {
    return {
      name,
      rule: 'Keycloak runs a flow of your own at a first sign-in, the provider’s or the realm’s, which may keep people out.',
      before: `QAuth gives everybody whom the provider signs in an account while ${ALLOW_SIGN_UP} is on. Turn it on once that is right.`,
    };
  }
  return makesAccounts(realm, flow) === false
    ? {
        name,
        rule: 'Keycloak makes no account at a first sign-in, since that step of its own flow is off: only people who have an account come in.',
        before: `Turn it on once ${ALLOW_SIGN_UP} is off, or once everybody it knows may have an account.`,
      }
    : undefined;
}

/** Whether the setting `name` of a provider's `config` is on. */
const isOn = ({ config }: KeycloakIdentityProvider, name: string): boolean =>
  config?.[name]?.trim().toLowerCase() === 'true';

/** The rules that keep people of `provider` out, in Keycloak alone. */
export function accessRulesOf(
  provider: KeycloakIdentityProvider,
  realm: KeycloakRealm
): readonly AccessRule[] {
  const { linkOnly, postBrokerLoginFlowAlias, config } = provider;
  const setting = (name: string) => filled(config?.[name]);
  const organization = (['organizationId', 'organizationLinks'] as const).find(
    (name) => !isOff(provider[name])
  );
  const rules: (AccessRule | false | undefined)[] = [
    linkOnly === true && {
      name: 'linkOnly',
      rule: 'In Keycloak people only link this provider to their account, and nobody signs in with it.',
      before: 'Turn it on only if everybody it knows may sign in.',
    },
    firstSignInRule(provider, realm),
    !isOff(postBrokerLoginFlowAlias) && {
      name: 'postBrokerLoginFlowAlias',
      rule: 'Keycloak runs a flow of your own after each sign-in with this provider, which may ask for more or keep people out.',
      before:
        'Turn it on once you know that nothing is missing: the realm policies’ `signIn.mfa` asks for a second factor.',
    },
    isOn(provider, 'filteredByClaim') && {
      name: 'config.filteredByClaim',
      rule: 'Keycloak lets in only people with a certain claim here, such as those of one company.',
      before: 'Turn it on once the provider itself lets in nobody else.',
    },
    setting('hostedDomain') !== undefined &&
      setting('hostedDomain') !== '*' && {
        name: 'config.hostedDomain',
        rule: 'Keycloak lets in only people of the domains named here.',
        before:
          'Turn it on once the provider itself lets in nobody else, for example because your app there is open to your own organization alone.',
      },
    setting('tenantId') !== undefined && {
      name: 'config.tenantId',
      rule: 'Keycloak lets in only people of the tenant named here.',
      before: 'Turn it on once it takes that tenant alone.',
    },
    (organization !== undefined || setting('kc.org.domain') !== undefined) && {
      name: organization ?? 'config.kc.org.domain',
      rule: 'The provider belongs to an organization, and Keycloak may refuse people whose address is not in its domain. QAuth has no organizations.',
      before: 'Turn it on once the provider itself lets in nobody else.',
    },
  ];
  return rules.filter((rule): rule is AccessRule => typeof rule === 'object');
}

/**
 * The lines for a provider that is not in `realm.json`, by its `element`: what
 * Keycloak holds back, and a provider added by hand would not.
 */
export function heldBackLines(
  provider: KeycloakIdentityProvider,
  realm: KeycloakRealm,
  element: string
): ReportLine[] {
  const line = (name: string, detail: string): ReportLine => ({
    element: `${element}.${name}`,
    status: 'needs-operator',
    detail,
  });
  return [
    ...(provider.enabled === false
      ? [
          line(
            'enabled',
            'It is off in Keycloak. One you add to QAuth is on, unless you turn it off.'
          ),
        ]
      : []),
    ...(provider.trustEmail === true
      ? []
      : [
          line(
            'trustEmail',
            'Keycloak does not take an address of this provider as verified. One you add to QAuth counts its accounts as verified, unless you turn its verified switch off (`marks_verified`).'
          ),
        ]),
    ...accessRulesOf(provider, realm).map(({ name, rule, before }) =>
      line(
        name,
        `${rule} A provider you add to QAuth does not do this by itself, so add it turned off. ${before}`
      )
    ),
  ];
}
