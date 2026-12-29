import {
  IDENTITY_PROVIDER_ASSERTION_ALGORITHMS,
  IDENTITY_PROVIDERS_MAX,
  type RealmFileIdentityProvider,
} from '@qauth-labs/realm-file';

import type { KeycloakIdentityProvider, KeycloakRealm } from './export-model';
import { accessRulesOf, heldBackLines } from './identity-provider-access';
import {
  convertProviderMappers,
  type ProviderMapperEntry,
  type ProviderOutcome,
} from './identity-provider-mappers';
import { providerConfigRule, providerRule } from './identity-provider-rules';
import type { ProfileFields } from './profile-fields';
import { elementOf, type Finding, type ReportLine } from './report';
import { isOff, Ledger, OFF } from './rules';
import {
  issuersOf,
  knownIssuerOf,
  PLUGIN_PROVIDERS,
  upstreamAliasesOf,
} from './upstream-links';
import {
  cut,
  elementNamed,
  filled,
  HOLDS_SECRET,
  holdsCredentials,
  holdsSecret,
  needsAllowedHost,
  SECRET_PLACE,
  secretState,
  tooLongToApprove,
} from './values';

/**
 * The identity providers of an export (#1339): the OpenID Connect ones as the
 * realm file's `identityProviders` (#714), each with its mappers
 * (`identity-provider-mappers.ts`), and a line for every setting of each.
 *
 * A provider decides who signs in, so an entry never lets in more people than
 * Keycloak does. One whose Keycloak keeps people out by a rule that QAuth does
 * not have is written turned off, and its line says so. One that QAuth cannot
 * hold stays out, and its lines say why.
 */

const MEMBER = 'identityProviders';

/** A provider's entry, before the realm file's parser reads it. */
export type ProviderEntry = Omit<RealmFileIdentityProvider, 'mappers'> & {
  readonly mappers?: readonly ProviderMapperEntry[];
};

/** The types of Keycloak that are any OpenID Connect provider. */
const GENERIC: ReadonlySet<string> = new Set(['oidc', 'keycloak-oidc']);

/** The bounds of an entry (`realmFileIdentityProviderSchema`). */
const MAX_CLIENT_ID_LENGTH = 255;
const MAX_NAME_LENGTH = 64;
const MAX_SCOPES = 32;
const MAX_ORDER = 9999;
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/;

/** What no button of a sign-in page shows (`DISPLAY_TEXT_PATTERN` in the interaction contract). */
const NOT_SHOWN = /[<>\p{C}\p{Z}\s\u115F\u1160\u3164\uFFA0]+/gu;

/** The setting that has Keycloak's mappers read the provider's access token. */
const READS_ACCESS_TOKEN = 'isAccessTokenJWT';

const SAME = 'The same in QAuth.';

const SEE_REASONS =
  'Its other lines say why. Convert again once that is right, or add it to `identityProviders` yourself.';

/** What to register at a provider whose type in QAuth is `type`. */
const redirectUriLine = (element: string, type: string): ReportLine => ({
  element: `${element}.redirectUri`,
  status: 'needs-operator',
  // The realm's host is not in an export.
  value: `https://<realm host>/upstream/${type}/callback`,
  detail:
    'Add this redirect URI to the registration you have at the provider, with the host of the QAuth realm. Keycloak’s was `/realms/<realm>/broker/<alias>/endpoint`: leave it there until you turn Keycloak off.',
});

/** Why QAuth cannot take `issuer`, if it cannot: what the server's own check refuses. */
function issuerProblem(
  issuer: string,
  secrets: readonly string[]
): string | undefined {
  if (holdsCredentials(issuer)) {
    return 'The issuer holds a user name or a password, which goes in no file.';
  }
  if (holdsSecret(issuer, secrets))
    return `The issuer cannot go in a file. ${HOLDS_SECRET}`;
  const written = /^https:\/\/([^/?#\\]+)(?:\/[^?#\\]*)?$/
    .exec(issuer)?.[1]
    ?.toLowerCase();
  const host = URL.parse(issuer)?.host;
  const isAscii = /^[\x21-\x7e]+$/.test(issuer);
  if (
    written === undefined ||
    !isAscii ||
    (written !== host && written !== `${host}:443`)
  ) {
    return 'QAuth takes an issuer that is an `https` URL with no query and no fragment, its host in the form that is called (`xn--…` for a name with other letters).';
  }
  return needsAllowedHost(URL.parse(issuer)?.hostname ?? '')
    ? 'The provider is at a private address, and QAuth reads no discovery document there: the server would refuse the whole import. Add the provider to `identityProviders` yourself, with its addresses in `endpoints`, once the deployment’s egress allowlist opens them for the realm (`EGRESS_ALLOWLIST_PATH`).'
    : undefined;
}

/** The place of a provider among the realm's, as Keycloak reads it; `undefined` when it says none. */
function guiOrderOf({ config }: KeycloakIdentityProvider): number | undefined {
  const text = filled(config?.['guiOrder']);
  return text !== undefined && /^[+-]?\d{1,9}$/.test(text)
    ? Number(text)
    : undefined;
}

/** What the rest of the realm says about its providers. */
interface ProviderContext {
  readonly realm: KeycloakRealm;
  readonly secrets: readonly string[];
  /** Whether any provider has a place of its own: then those without one come last. */
  readonly isOrdered: boolean;
}

/** The conversion of one OpenID Connect provider. */
class ProviderConversion {
  readonly #provider: KeycloakIdentityProvider;
  /** Its alias in QAuth. */
  readonly #alias: string;
  /** The provider as the report names it. */
  readonly #element: string;
  readonly #context: ProviderContext;
  readonly #members = new Ledger();
  readonly #config = new Ledger();
  /** Why the provider stays out, each at its setting. */
  readonly #refusals: ReportLine[] = [];

  constructor(
    provider: KeycloakIdentityProvider,
    alias: string,
    element: string,
    context: ProviderContext
  ) {
    this.#provider = provider;
    this.#alias = alias;
    this.#element = element;
    this.#context = context;
  }

  /** The provider's entry, if it can have one, and its lines. */
  convert(): {
    readonly entry?: ProviderEntry;
    readonly lines: readonly ReportLine[];
  } {
    const issuer = this.#issuer();
    const clientId = this.#clientId();
    const authentication = this.#authentication();
    if (
      issuer === undefined ||
      clientId === undefined ||
      authentication === undefined
    ) {
      return { lines: this.#refusals };
    }
    const entry: ProviderEntry = {
      alias: this.#alias,
      display_name: this.#displayName(),
      ...this.#place(),
      ...this.#access(),
      issuer,
      client_id: clientId,
      ...authentication,
      scopes: this.#scopes(),
      ...this.#userinfo(),
    };
    if (tooLongToApprove(entry).length > 0) {
      return {
        lines: [
          {
            element: `${this.#element}.config`,
            status: 'needs-operator',
            detail:
              'One of its settings is too long for an approval, which shows each value whole, so the server would refuse the import. Shorten it in Keycloak, such as the scopes, and convert again.',
          },
        ],
      };
    }
    // Keycloak does neither unless it is told to.
    for (const name of ['validateSignature', 'pkceEnabled']) {
      const unset = providerConfigRule(name)?.('false');
      if (this.#setting(name) === undefined && unset !== undefined)
        this.#configLine(name, unset);
    }
    // Keycloak reads the access token of another Keycloak whatever the setting says.
    const readsToken = providerConfigRule(READS_ACCESS_TOKEN)?.('true');
    if (
      this.#provider.providerId === 'keycloak-oidc' &&
      readsToken !== undefined
    ) {
      this.#configLine(READS_ACCESS_TOKEN, readsToken);
    }
    for (const member of ['alias', 'providerId', 'config'])
      this.#members.claim(member);
    return {
      entry,
      lines: [
        redirectUriLine(this.#element, `oidc_${this.#alias}`),
        ...this.#members.settle(
          this.#provider,
          providerRule,
          (name) => `${this.#element}.${name}`
        ),
        ...this.#config.settle(
          this.#provider.config ?? {},
          providerConfigRule,
          (name) => `${this.#element}.config.${name}`
        ),
      ],
    };
  }

  /** The setting `name` of `config`, unless it is blank. */
  #setting(name: string): string | undefined {
    return filled(this.#provider.config?.[name]);
  }

  #isOn(name: string): boolean {
    return this.#setting(name)?.toLowerCase() === 'true';
  }

  /** Record what became of the member `name`. */
  #memberLine(name: string, finding: Finding): void {
    this.#members.add(name, finding, `${this.#element}.${name}`);
  }

  /** Record what became of the setting `name` of `config`. */
  #configLine(name: string, finding: Finding): void {
    this.#config.add(name, finding, `${this.#element}.config.${name}`);
  }

  /** The same for a setting the export may leave out: then there is nothing to say. */
  #configLineIfSet(name: string, finding: Finding): void {
    if (this.#provider.config?.[name] !== undefined)
      this.#configLine(name, finding);
  }

  /** Where a setting is in `realm.json`. */
  #target(member: string): string {
    return `${elementOf(MEMBER, this.#alias)}.${member}`;
  }

  /** Keep the provider out of `realm.json`, because of the setting `name` of `config`. */
  #refuse(
    name: string,
    status: Finding['status'],
    detail: string,
    value?: string
  ): undefined {
    this.#refusals.push({
      element: `${this.#element}.config.${name}`,
      status,
      ...(value === undefined ? {} : { value }),
      detail,
    });
    return undefined;
  }

  #issuer(): string | undefined {
    const [issuer, ...others] = issuersOf(this.#provider.config?.['issuer']);
    if (issuer === undefined) {
      return this.#refuse(
        'issuer',
        'needs-operator',
        'The export names no issuer, so Keycloak does not check who made an ID token. QAuth does, always. Enter the issuer in Keycloak, exactly as the provider writes it, and convert again.'
      );
    }
    if (others.length > 0) {
      return this.#refuse(
        'issuer',
        'needs-operator',
        'Keycloak takes the sign-ins of more than one issuer for this provider, and a provider of QAuth has one. Leave the one people sign in with in Keycloak, make another provider for each of the others, and convert again.'
      );
    }
    const problem = issuerProblem(issuer, this.#context.secrets);
    if (problem !== undefined)
      return this.#refuse('issuer', 'needs-operator', problem);
    this.#configLine('issuer', {
      status: 'mapped',
      value: issuer,
      target: this.#target('issuer'),
      detail: SAME,
    });
    return issuer;
  }

  #clientId(): string | undefined {
    const clientId = this.#setting('clientId');
    if (clientId === undefined) {
      return this.#refuse(
        'clientId',
        'needs-operator',
        'The export names no client id.'
      );
    }
    if (holdsSecret(clientId, this.#context.secrets)) {
      return this.#refuse('clientId', 'needs-operator', HOLDS_SECRET);
    }
    if (clientId.length > MAX_CLIENT_ID_LENGTH) {
      return this.#refuse(
        'clientId',
        'needs-operator',
        `QAuth takes a client id of at most ${MAX_CLIENT_ID_LENGTH} characters.`
      );
    }
    this.#configLine('clientId', {
      status: 'mapped',
      value: clientId,
      target: this.#target('client_id'),
      detail:
        'QAuth is the same app at the provider as Keycloak was. Keep the registration: some providers give each app another `sub` for the same person.',
    });
    return clientId;
  }

  /** How QAuth signs in to the provider, with the lines of the client's secret. */
  #authentication():
    | Pick<
        ProviderEntry,
        'token_endpoint_auth_method' | 'token_endpoint_auth_signing_alg'
      >
    | undefined {
    const method = this.#setting('clientAuthMethod');
    const line = (finding: Omit<Finding, 'target'>) =>
      this.#configLine('clientAuthMethod', {
        ...finding,
        ...(method === undefined ? {} : { value: method }),
        target: this.#target('token_endpoint_auth_method'),
      });
    switch (method) {
      case undefined:
        line({
          status: 'mapped',
          detail:
            'Not set. Keycloak then uses `client_secret_post`, and so does realm.json.',
        });
        this.#secret();
        return { token_endpoint_auth_method: 'client_secret_post' };
      case 'client_secret_basic':
      case 'client_secret_post':
        line({ status: 'mapped', detail: SAME });
        this.#secret();
        return { token_endpoint_auth_method: method };
      case 'client_secret_basic_unencoded':
        line({
          status: 'changed',
          detail:
            'QAuth encodes the client id and the secret first (`client_secret_basic`). That makes a difference only when one of them has a character other than a letter, a digit, `-`, `.`, `_` or `~`.',
        });
        this.#secret();
        return { token_endpoint_auth_method: 'client_secret_basic' };
      case 'private_key_jwt': {
        line({
          status: 'needs-operator',
          detail:
            'QAuth has no operation yet that makes the key for this, so nobody can sign in through the provider. Have the provider give the registration a client secret, and write `client_secret_basic` or `client_secret_post` here.',
        });
        return {
          token_endpoint_auth_method: method,
          ...this.#assertionAlgorithm(),
        };
      }
      case 'client_secret_jwt':
        return this.#refuse(
          'clientAuthMethod',
          'unsupported',
          'QAuth does not sign in to a provider with an assertion made from the client secret. Have the provider take `client_secret_basic` or `client_secret_post`, set that in Keycloak, and convert again.',
          method
        );
      default:
        return this.#refuse(
          'clientAuthMethod',
          'needs-operator',
          'This converter does not know this way to sign in to a provider. Set `client_secret_basic` or `client_secret_post` in Keycloak, if the provider takes one, and convert again.'
        );
    }
  }

  #assertionAlgorithm(): Pick<
    ProviderEntry,
    'token_endpoint_auth_signing_alg'
  > {
    const name = 'clientAssertionSigningAlg';
    const given = this.#setting(name);
    if (given === undefined) return {};
    const algorithm = IDENTITY_PROVIDER_ASSERTION_ALGORITHMS.find(
      (known) => known === given
    );
    const target = this.#target('token_endpoint_auth_signing_alg');
    this.#configLine(
      name,
      algorithm === undefined
        ? {
            status: 'needs-operator',
            value: given,
            target,
            detail: `QAuth signs an assertion with ${IDENTITY_PROVIDER_ASSERTION_ALGORITHMS.map((known) => `\`${known}\``).join(', ')}, and with \`RS256\` when the entry names none.`,
          }
        : { status: 'mapped', value: given, target, detail: SAME }
    );
    return algorithm === undefined
      ? {}
      : { token_endpoint_auth_signing_alg: algorithm };
  }

  /** The client secret, which is in no file: the provider signs nobody in before an admin sets it. */
  #secret(): void {
    this.#configLine('clientSecret', {
      status: 'needs-secret',
      detail: `The secret QAuth signs in to this provider with. ${SECRET_PLACE[secretState(this.#provider.config?.['clientSecret'])]} Set it on the provider’s page in the admin console after the import: until then nobody can sign in through the provider.`,
    });
  }

  #displayName(): string {
    const name = filled(this.#provider.displayName);
    const target = this.#target('display_name');
    const shown = cut(
      (name ?? '').replace(NOT_SHOWN, ' ').trim(),
      MAX_NAME_LENGTH
    ).trim();
    // As one line it may hold a secret that a line break parts in the export.
    const isSecret = [name, shown].some(
      (text) => text !== undefined && holdsSecret(text, this.#context.secrets)
    );
    if (name === undefined || shown === '' || isSecret) {
      this.#memberLine('displayName', {
        status: isSecret ? 'needs-operator' : 'mapped',
        target,
        detail: isSecret
          ? `${HOLDS_SECRET} The button shows the alias until you write another name.`
          : 'It has no name in Keycloak, so its button shows the alias.',
      });
      return this.#alias;
    }
    this.#memberLine('displayName', {
      status: shown === name ? 'mapped' : 'changed',
      value: name,
      target,
      detail:
        shown === name
          ? 'The name on its button.'
          : `The name on its button: one line of at most ${MAX_NAME_LENGTH} characters, with no \`<\`, no \`>\` and none that does not show.`,
    });
    return shown;
  }

  /** Its place on the sign-in page, and whether it is there. */
  #place(): Pick<ProviderEntry, 'order' | 'hidden'> {
    const given = guiOrderOf(this.#provider);
    const order =
      given === undefined ? MAX_ORDER : Math.min(Math.max(given, 0), MAX_ORDER);
    this.#configLineIfSet(
      'guiOrder',
      this.#setting('guiOrder') === undefined
        ? OFF
        : {
            status: given === order ? 'mapped' : 'changed',
            target: this.#target('order'),
            detail:
              given === order
                ? 'Lowest first, and a provider without a place comes last, as in Keycloak.'
                : `QAuth takes a place from 0 to ${MAX_ORDER}: this became ${order}.`,
          }
    );
    const hide: Finding = {
      status: 'mapped',
      target: this.#target('hidden'),
      detail:
        'The sign-in page leaves it out. An app still sends people there with `qauth_upstream`.',
    };
    const isHidden = this.#provider.hideOnLogin === true;
    if (this.#provider.hideOnLogin !== undefined) {
      this.#memberLine('hideOnLogin', isHidden ? hide : OFF);
    }
    const wasHidden = this.#isOn('hideOnLoginPage');
    this.#configLineIfSet('hideOnLoginPage', wasHidden ? hide : OFF);
    return {
      ...(this.#context.isOrdered ? { order } : {}),
      ...(isHidden || wasHidden ? { hidden: true } : {}),
    };
  }

  /**
   * Whether people sign in with it, and whether what it says of them counts.
   * A rule of Keycloak that lets in only some of its people has no counterpart,
   * so such a provider is off until the operator has decided.
   */
  #access(): Pick<ProviderEntry, 'enabled' | 'marks_verified'> {
    const target = this.#target('enabled');
    const rules = accessRulesOf(this.#provider, this.#context.realm);
    for (const { name, rule, before } of rules) {
      const finding: Finding = {
        status: 'needs-operator',
        target,
        detail: `${rule} QAuth has no such rule, so realm.json has the provider off (\`enabled\`). ${before}`,
      };
      if (name.startsWith('config.'))
        this.#configLine(name.slice('config.'.length), finding);
      else this.#memberLine(name, finding);
    }
    if (rules.some(({ name }) => name === 'config.filteredByClaim')) {
      for (const name of ['claimFilterName', 'claimFilterValue']) {
        this.#configLineIfSet(name, {
          status: 'dropped',
          detail: 'Part of the rule: see `filteredByClaim`.',
        });
      }
    }

    const wasOn = this.#provider.enabled !== false;
    const isOn = wasOn && rules.length === 0;
    this.#memberLine('enabled', {
      status: isOn === wasOn ? 'mapped' : 'changed',
      value: wasOn,
      target,
      detail:
        isOn === wasOn
          ? wasOn
            ? SAME
            : 'Off in QAuth too: nobody can sign in through it.'
          : 'Off in realm.json: a rule that may keep people out in Keycloak does not carry over. Its line says which.',
    });

    const isTrusted = this.#provider.trustEmail === true;
    this.#memberLine('trustEmail', {
      status: isTrusted ? 'changed' : 'mapped',
      value: isTrusted,
      target: this.#target('marks_verified'),
      detail: isTrusted
        ? 'An account made through the provider counts as verified, even when the provider says that it did not check the address (`email_verified`), which Keycloak heeds. The address itself counts only when the provider says that it did. Keycloak also takes one about which the provider says nothing.'
        : 'Neither an account made through the provider nor its address counts as verified: QAuth checks the address itself.',
    });
    return { enabled: isOn, marks_verified: isTrusted };
  }

  /** The scopes Keycloak asks for: `openid` always, whether the setting names it or not. */
  #scopes(): string[] {
    const setting = this.#setting('defaultScope');
    const asked = [
      ...new Set([
        'openid',
        ...(setting ?? '').split(/\s+/).filter((scope) => scope !== ''),
      ]),
    ];
    const taken = asked
      .filter(
        (scope) =>
          SCOPE_TOKEN.test(scope) && !holdsSecret(scope, this.#context.secrets)
      )
      .slice(0, MAX_SCOPES);
    const isWhole = taken.length === asked.length;
    this.#configLine('defaultScope', {
      status: isWhole ? 'mapped' : 'needs-operator',
      value: taken.join(' '),
      target: this.#target('scopes'),
      detail: isWhole
        ? 'The scopes QAuth asks the provider for, the same as Keycloak: `openid` always.'
        : `Some of the scopes are not here: QAuth takes at most ${MAX_SCOPES}, each a word of printable ASCII, and none that holds a secret.`,
    });
    return taken;
  }

  /** Whether QAuth reads the provider's userinfo endpoint: when Keycloak does. */
  #userinfo(): Pick<ProviderEntry, 'fetch_userinfo'> {
    const isDisabled = this.#isOn('disableUserInfo');
    const isRead = this.#setting('userInfoUrl') !== undefined && !isDisabled;
    const target = this.#target('fetch_userinfo');
    this.#configLineIfSet(
      'disableUserInfo',
      isDisabled
        ? {
            status: 'mapped',
            target,
            detail: 'QAuth does not read the userinfo endpoint either.',
          }
        : OFF
    );
    this.#configLineIfSet(
      'userInfoUrl',
      isRead
        ? {
            status: 'changed',
            target,
            detail:
              'QAuth reads the userinfo endpoint after each sign-in, as Keycloak does, but at the address that the provider’s discovery document names.',
          }
        : isDisabled
          ? { status: 'dropped', detail: 'Not used: see `disableUserInfo`.' }
          : OFF
    );
    return isRead ? { fetch_userinfo: true } : {};
  }
}

/** Where the docs list the provider plugins, with the package of each. */
const PLUGINS_PAGE =
  'https://docs.qauth.dev/operate/images/#qauths-provider-plugins';

/** The finding for a provider that is not in the realm file because of its type, if so. */
function typeFinding(providerId: string): Finding | undefined {
  if (GENERIC.has(providerId)) return undefined;
  const value = providerId === '' ? {} : { value: providerId };
  if (providerId === 'saml') {
    return {
      status: 'unsupported',
      ...value,
      detail:
        'QAuth has no SAML. No issue adds it yet: ADR-018 puts it after 1.0.',
    };
  }
  const issuer = knownIssuerOf(providerId);
  const links =
    issuer === undefined
      ? ''
      : ` If \`users.federatedIdentities\` has a line for it, people are linked to it. The import of the people keeps their links only with a provider of \`identityProviders\`: add it there, with the alias that line names, the issuer \`${issuer}\` and the same client id. The redirect URI to register is then \`https://<realm host>/upstream/oidc_<alias>/callback\`.`;
  return PLUGIN_PROVIDERS.has(providerId)
    ? {
        status: 'needs-operator',
        ...value,
        detail: `One of [QAuth’s provider plugins](${PLUGINS_PAGE}) signs people in with it, and no realm file holds the settings of a plugin. Install the plugin, and set it up with the registration you have now. Its other settings in Keycloak do not come along: this report names those that keep people out.${links}`,
      }
    : {
        status: 'unsupported',
        ...value,
        detail: `QAuth has no provider of this kind, and no plugin of its own for it. If it speaks OpenID Connect, you can add it to \`identityProviders\` in realm.json yourself.${links}`,
      };
}

/** The line of the client secret of a provider that is not in `realm.json`, when the export has one. */
function secretLine(
  provider: KeycloakIdentityProvider,
  element: string
): ReportLine[] {
  const state = secretState(provider.config?.['clientSecret']);
  if (state === 'absent') return [];
  return [
    {
      element: `${element}.config.clientSecret`,
      status: 'needs-secret',
      detail: `The secret QAuth would sign in to this provider with. ${SECRET_PLACE[state]} Give it when you set the provider up.`,
    },
  ];
}

/** Why the provider `keycloakAlias` can have no entry under `alias`, whatever its settings are. */
function entryProblem(
  keycloakAlias: string,
  alias: string | undefined,
  entries: number,
  secrets: readonly string[]
): string | undefined {
  if (alias === undefined) {
    return 'QAuth takes an alias of lower-case letters, digits and `_`, at most 58 characters, a letter or a digit first, and two providers of this realm may not come to one. Rename the provider in Keycloak and convert again.';
  }
  if ([keycloakAlias, alias].some((name) => holdsSecret(name, secrets))) {
    return `Its alias is the problem. ${HOLDS_SECRET} Rename the provider in Keycloak and convert again.`;
  }
  return entries >= IDENTITY_PROVIDERS_MAX
    ? `A realm of QAuth has at most ${IDENTITY_PROVIDERS_MAX} such providers, and this one is beyond them.`
    : undefined;
}

/**
 * Convert the identity providers of the export and their mappers, with their
 * lines. `fields` gets the profile fields the mappers write.
 */
export function convertIdentityProviders(
  realm: KeycloakRealm,
  fields: ProfileFields,
  ledger: Ledger,
  secrets: readonly string[]
): readonly ProviderEntry[] {
  const providers = realm.identityProviders;
  if (providers !== undefined && isOff(providers)) ledger.add(MEMBER, OFF);
  const aliases = upstreamAliasesOf(realm);
  const context: ProviderContext = {
    realm,
    secrets,
    isOrdered: (providers ?? []).some(
      (provider) => guiOrderOf(provider) !== undefined
    ),
  };
  const outcomes = new Map<string, ProviderOutcome>();
  const entries = new Map<string, ProviderEntry>();

  /** Convert `provider`: its lines, the one about it first. */
  const convert = (
    provider: KeycloakIdentityProvider,
    element: string
  ): readonly ReportLine[] => {
    const type = filled(provider.providerId) ?? '';
    outcomes.set(
      provider.alias,
      PLUGIN_PROVIDERS.has(type) ? 'plugin' : 'left out'
    );
    const byType = typeFinding(type);
    if (byType !== undefined) {
      return [
        { element, ...byType },
        ...(PLUGIN_PROVIDERS.has(type) ? [redirectUriLine(element, type)] : []),
        // Nobody can add a provider that speaks another protocol by hand.
        ...(type === 'saml' ? [] : heldBackLines(provider, realm, element)),
        ...secretLine(provider, element),
      ];
    }
    const leftOut = (
      why: string,
      reasons: readonly ReportLine[] = []
    ): ReportLine[] => [
      {
        element,
        status: 'needs-operator',
        value: type,
        detail: `It is not in realm.json. ${why}`,
      },
      ...reasons,
      ...heldBackLines(provider, realm, element),
      ...secretLine(provider, element),
    ];
    const alias = aliases.get(provider.alias);
    const problem = entryProblem(provider.alias, alias, entries.size, secrets);
    if (alias === undefined || problem !== undefined)
      return leftOut(problem ?? '');
    const { entry, lines } = new ProviderConversion(
      provider,
      alias,
      element,
      context
    ).convert();
    if (entry === undefined) return leftOut(SEE_REASONS, lines);

    outcomes.set(provider.alias, 'converted');
    entries.set(provider.alias, entry);
    const renamed =
      alias === provider.alias
        ? ''
        : 'QAuth takes an alias of lower-case letters, digits and `_`, so it has the one the target says. ';
    return [
      {
        element,
        status: 'changed',
        value: type,
        target: elementOf(MEMBER, alias),
        detail: `${renamed}QAuth makes an account at a first sign-in only if the realm policies’ \`accounts.allowSignUp\` is on, which is \`registrationAllowed\` in the export. Keycloak’s own flow does not ask for that. An app that names the provider in its request (\`kc_idp_hint\`) now does so in \`qauth_upstream\`, as \`oidc_\` and the alias.`,
      },
      ...lines,
    ];
  };

  for (const [index, provider] of (providers ?? []).entries()) {
    ledger.addAll(
      MEMBER,
      convert(provider, elementNamed(MEMBER, provider.alias, index, secrets))
    );
  }

  const mappers = convertProviderMappers(
    realm,
    outcomes,
    fields,
    ledger,
    secrets
  );
  return [...entries].map(([alias, entry]) => {
    const own = mappers.get(alias) ?? [];
    return own.length === 0 ? entry : { ...entry, mappers: own };
  });
}
