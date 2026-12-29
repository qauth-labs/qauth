import type { RealmFileScope } from '@qauth-labs/realm-file';
import {
  ANY_CLIENT,
  catalogScopeNameProblem,
  catalogScopeTextSchema,
  isQauthOwnScope,
  SCOPE_CATALOG_LIMITS,
  systemScope,
} from '@qauth-labs/shared-validation';

import type { ClientEntry, ConvertedClient } from './clients';
import type {
  KeycloakClient,
  KeycloakClientScope,
  KeycloakProtocolMapper,
  KeycloakRealm,
} from './export-model';
import { elementOf, type Finding } from './report';
import { type Ledger, OFF, UNKNOWN_MEMBER } from './rules';
import { elementNamed, filled, holdsSecret, tooLongToApprove } from './values';

/**
 * The client scopes of an export (#1340): the realm file's `scopes`, and the
 * `scopes` of each client's entry. Keycloak's own scopes become QAuth's, or
 * go with a reason.
 *
 * A scope is carried over only when QAuth gives it to the same people of the
 * same clients. One that Keycloak keeps for people with a role stays out, and
 * so do its mappers: in QAuth, everybody who signs in would get it.
 */

/** A client of the export that `realm.json` holds. */
export type CarriedClient = ConvertedClient & { readonly entry: ClientEntry };

export const isCarried = (client: ConvertedClient): client is CarriedClient =>
  client.entry !== undefined;

/** Whether people sign in to the client, so that a token of it may name one. */
export const signsPeopleIn = ({ entry }: CarriedClient): boolean =>
  entry.grant_types.some((grant) => grant !== 'client_credentials');

/** A `scopes` entry, before the realm file's parser reads it. */
export type ScopeEntry = Pick<RealmFileScope, 'scope' | 'text' | 'clients'>;

/** A mapper as Keycloak makes it: its types, one per version, and the settings that say what it writes. */
interface StockMapper {
  readonly types: readonly string[];
  /** A setting that is off, or that a new realm has not, is blank. */
  readonly config: Readonly<Record<string, string>>;
}
type StockMappers = Readonly<Record<string, StockMapper>>;

/** Whether `mapper` is one of `stock` as Keycloak made it, so that its scope's line speaks for it. */
export function isStock(
  mapper: KeycloakProtocolMapper,
  stock: StockMappers
): boolean {
  const name = mapper.name ?? '';
  const own = Object.hasOwn(stock, name) ? stock[name] : undefined;
  if (own === undefined || !own.types.includes(mapper.protocolMapper ?? ''))
    return false;
  return Object.entries(own.config).every(([setting, value]) => {
    const set = filled(mapper.config?.[setting]) ?? '';
    return (set === 'false' ? '' : set) === value;
  });
}

/** A client scope of the export, and what its mappers may do. */
export interface ScopeOutcome {
  readonly scope: KeycloakClientScope;
  /** Its element in the report. */
  readonly element: string;
  /**
   * `carried`: its mappers go with it. `own`: it is Keycloak's own, with the
   * mappers `ownMappers` names. `left-out`: it is not in `realm.json`.
   * `foreign`: it is of another protocol, and so are its mappers.
   */
  readonly fate: 'carried' | 'own' | 'left-out' | 'foreign';
  /** The clients of `realm.json` that have it. */
  readonly clients: readonly CarriedClient[];
  /** The mappers Keycloak makes with it, by name. */
  readonly ownMappers: StockMappers;
}

export interface ConvertedScopes {
  readonly entries: readonly ScopeEntry[];
  /** The `scopes` of each client's entry, by its `client_id`. */
  readonly ofClient: ReadonlyMap<string, readonly string[]>;
  readonly outcomes: readonly ScopeOutcome[];
}

/** The scopes of Keycloak that are QAuth's system scopes, by the same name and meaning. */
const SYSTEM: ReadonlySet<string> = new Set([
  'openid',
  'profile',
  'email',
  'offline_access',
]);

/** The standard scopes of OpenID Connect that QAuth has in no realm: the realm file adds them. */
const STANDARD_TEXTS: ReadonlyMap<string, string> = new Map([
  ['address', 'View your postal address'],
  ['phone', 'View your phone number'],
]);

/** The scopes that speak of a person, which a token of the app itself never names. */
const PERSONAL: ReadonlySet<string> = new Set([
  ...SYSTEM,
  ...STANDARD_TEXTS.keys(),
]);

interface OwnScope {
  readonly detail: string;
  readonly mappers: StockMappers;
}

const REALM_ROLES = 'oidc-usermodel-realm-role-mapper';
const SESSION_NOTE = 'oidc-usersessionmodel-note-mapper';
/** The settings of a role mapper of Keycloak's own that writes to the access token alone. */
const ACCESS_TOKEN_ALONE = { 'id.token.claim': '', 'userinfo.token.claim': '' };

/** The scopes Keycloak makes for its own use, with the mappers it gives them. */
const OWN_SCOPES: ReadonlyMap<string, OwnScope> = new Map<string, OwnScope>([
  [
    'roles',
    {
      detail:
        'Keycloak’s own: it puts every role of a person in the claims `realm_access` and `resource_access`. In QAuth a role is in a token only when a mapper of the realm puts it there. If an app or an API reads the realm roles there, give the client a `role` mapper with the claim `["realm_access", "roles"]`, in `mappers`.',
      mappers: {
        'realm roles': {
          types: [REALM_ROLES],
          config: {
            ...ACCESS_TOKEN_ALONE,
            'claim.name': 'realm_access.roles',
            'usermodel.realmRoleMapping.rolePrefix': '',
          },
        },
        'client roles': {
          types: ['oidc-usermodel-client-role-mapper'],
          config: {
            ...ACCESS_TOKEN_ALONE,
            'claim.name': 'resource_access.${client_id}.roles',
            'usermodel.clientRoleMapping.clientId': '',
            'usermodel.clientRoleMapping.rolePrefix': '',
          },
        },
        'audience resolve': {
          types: ['oidc-audience-resolve-mapper'],
          config: {},
        },
      },
    },
  ],
  [
    'web-origins',
    {
      detail:
        'Keycloak’s own: the claim `allowed-origins`, for its app adapters. QAuth takes browser origins in `CORS_ORIGIN`.',
      mappers: {
        'allowed web origins': {
          types: ['oidc-allowed-origins-mapper'],
          config: {},
        },
      },
    },
  ],
  [
    'acr',
    {
      detail: 'Keycloak’s own, for the claim `acr`, which QAuth sets itself.',
      mappers: { 'acr loa level': { types: ['oidc-acr-mapper'], config: {} } },
    },
  ],
  [
    'basic',
    {
      detail:
        'Keycloak’s own, for the claims `sub` and `auth_time`, which QAuth sets itself.',
      mappers: {
        sub: { types: ['oidc-sub-mapper'], config: {} },
        auth_time: {
          types: [SESSION_NOTE],
          config: { 'claim.name': 'auth_time' },
        },
      },
    },
  ],
  [
    'microprofile-jwt',
    {
      detail:
        'Keycloak’s own, for MicroProfile apps: the user name as `upn` and the realm roles as `groups`. QAuth has no user names. A `role` mapper with the claim `["groups"]` gives the roles.',
      mappers: {
        upn: {
          types: [
            'oidc-usermodel-attribute-mapper',
            'oidc-usermodel-property-mapper',
          ],
          config: { 'claim.name': 'upn', 'user.attribute': 'username' },
        },
        groups: {
          types: [REALM_ROLES],
          config: {
            'claim.name': 'groups',
            'usermodel.realmRoleMapping.rolePrefix': '',
          },
        },
      },
    },
  ],
  [
    'organization',
    {
      detail:
        'QAuth has no organizations. No issue adds them yet: ADR-018 puts them after 1.0.',
      mappers: {
        organization: {
          types: ['oidc-organization-membership-mapper'],
          config: { 'claim.name': 'organization' },
        },
      },
    },
  ],
  [
    'service_account',
    {
      detail:
        'Keycloak’s own, for the tokens of an app itself: its `client_id`, which QAuth sets itself, and the address its request came from, which QAuth puts in no token.',
      mappers: {
        'Client ID': {
          types: [SESSION_NOTE],
          config: { 'claim.name': 'client_id' },
        },
        'Client Host': {
          types: [SESSION_NOTE],
          config: { 'claim.name': 'clientHost' },
        },
        'Client IP Address': {
          types: [SESSION_NOTE],
          config: { 'claim.name': 'clientAddress' },
        },
      },
    },
  ],
  [
    'kc-admin-api',
    {
      detail: 'Keycloak’s own, for its admin API.',
      mappers: {
        'admin-api-audience': { types: ['oidc-audience-mapper'], config: {} },
      },
    },
  ],
]);

/** The attributes of a client scope this converter reads, or that say nothing about its tokens. */
const KNOWN_ATTRIBUTES: ReadonlySet<string> = new Set([
  'always.display.consent',
  'consent.screen.text',
  'display.on.consent.screen',
  'dynamic.scope.regexp',
  'gui.order',
  'include.in.openid.provider.metadata',
  'include.in.token.scope',
  'is.dynamic.scope',
  'is.parameterized.scope',
]);

const isKnownAttribute = (name: string): boolean =>
  KNOWN_ATTRIBUTES.has(name) || name.startsWith('parameterized.scope.');

/** A text of Keycloak's message files, such as `${profileScopeConsentText}`. */
const MESSAGE_KEY = /^\$\{.*\}$/;

/** The scopes only people with a role get, with those roles, by the scope's name. */
function roleGates(
  realm: KeycloakRealm
): ReadonlyMap<string, readonly string[]> {
  const gates = new Map<string, string[]>();
  const add = (
    scope: string | null | undefined,
    roles: readonly string[]
  ): void => {
    if (typeof scope !== 'string' || roles.length === 0) return;
    gates.set(scope, [...(gates.get(scope) ?? []), ...roles]);
  };
  for (const { clientScope, roles } of realm.scopeMappings ?? []) {
    // Keycloak's own: a person may keep an app signed in. QAuth has no such role.
    const own = clientScope === 'offline_access' ? ['offline_access'] : [];
    add(
      clientScope,
      (roles ?? []).filter((role) => !own.includes(role))
    );
  }
  for (const [clientId, mappings] of Object.entries(
    realm.clientScopeMappings ?? {}
  )) {
    for (const { clientScope, roles } of mappings) {
      add(
        clientScope,
        (roles ?? []).map((role) => `${clientId}/${role}`)
      );
    }
  }
  return gates;
}

/** What `scope` is shown as on the consent screen, with what the reader learns of it. */
function consentText(
  scope: KeycloakClientScope,
  realm: KeycloakRealm,
  secrets: readonly string[]
): { readonly text?: Record<string, string> } & Pick<
  Finding,
  'status' | 'detail'
> {
  const own =
    systemScope(scope.name)?.text['en'] ?? STANDARD_TEXTS.get(scope.name);
  const written = filled(scope.attributes?.['consent.screen.text'])?.trim();
  const isKey = written !== undefined && MESSAGE_KEY.test(written);
  if (own !== undefined && (written === undefined || isKey)) {
    // The catalog of every realm holds the text of a system scope already.
    return {
      ...(SYSTEM.has(scope.name) ? {} : { text: { en: own } }),
      status: 'mapped',
      detail: 'People see QAuth’s own text for it.',
    };
  }
  if (written === undefined) {
    return {
      text: { en: scope.name },
      status: 'mapped',
      detail: 'It has no consent text, so people see its name, as in Keycloak.',
    };
  }
  const text = { en: written };
  if (
    isKey ||
    holdsSecret(written, secrets) ||
    !catalogScopeTextSchema.safeParse(text).success
  ) {
    const why = isKey
      ? 'Its consent text is a key of Keycloak’s translations'
      : `QAuth does not take its consent text (at most ${SCOPE_CATALOG_LIMITS.textMaxLength} characters, with no \`<\`, no \`>\` and no secret)`;
    return {
      text: { en: own ?? scope.name },
      status: 'needs-operator',
      detail: `${why}, so people see ${own === undefined ? 'its name' : 'QAuth’s own text'}. Write the text they should see.`,
    };
  }
  const locale =
    realm.internationalizationEnabled === true
      ? filled(realm.defaultLocale)
      : undefined;
  const localized =
    locale === undefined ? text : { ...text, [locale]: written };
  if (locale === undefined || /^en(-|$)/.test(locale)) {
    return {
      text: localized,
      status: 'mapped',
      detail: 'People see the same text.',
    };
  }
  return {
    text: catalogScopeTextSchema.safeParse(localized).success
      ? localized
      : text,
    status: 'changed',
    detail:
      'Its consent text is that of the realm’s default locale. QAuth needs an English one too, for everybody else, and until you write it `en` holds the same words.',
  };
}

/** `finding`, with each note that something works differently. */
export function noted(
  finding: Finding,
  notes: readonly (string | false)[]
): Finding {
  const said = notes.filter((note): note is string => note !== false);
  if (said.length === 0) return finding;
  const status = finding.status === 'mapped' ? 'changed' : finding.status;
  return { ...finding, status, detail: [finding.detail, ...said].join(' ') };
}

/** What to do about each value of a scope that is too long for an approval. */
const TOO_LONG_TO_APPROVE: Readonly<Record<keyof ScopeEntry, string>> =
  Object.freeze({
    scope: 'Shorten its name in Keycloak and convert again.',
    text: 'Shorten its text in realm.json.',
    clients:
      'Leave out some of its `clients` in realm.json, and open the scope to those in QAuth’s admin console after the import.',
  });

/** `finding` of a scope, with what keeps an import from taking its `entry`, if anything does. */
function approvable(finding: Finding, entry: ScopeEntry | undefined): Finding {
  const long = entry === undefined ? [] : tooLongToApprove(entry);
  if (long.length === 0) return finding;
  return {
    ...finding,
    status: 'needs-operator',
    detail: [
      'The server refuses an import with this scope as it is, since an approver must be shown each value whole and it holds one too long for that.',
      ...long.map((member) => TOO_LONG_TO_APPROVE[member]),
      finding.detail,
    ].join(' '),
  };
}

/** Why `scope` cannot be a scope of the realm, if it cannot. */
function refusalOf(
  scope: KeycloakClientScope,
  gate: readonly string[] | undefined,
  secrets: readonly string[]
): Finding | undefined {
  const { name, attributes } = scope;
  if (holdsSecret(name, secrets)) {
    return {
      status: 'needs-operator',
      detail:
        'Its name holds a secret, or a URL with a user name or a password, so it is in no file, and this report names it by its place in the export, counted from 0. Give it another name in Keycloak and convert again.',
    };
  }
  if (gate !== undefined) {
    return {
      status: 'needs-operator',
      value: gate.join(', '),
      detail:
        'Keycloak gives this scope only to people with one of these roles, and QAuth gives a scope to everybody who signs in to a client that has it. So it is in no client of realm.json. If the API checks the role itself, add the scope to `scopes` and to the clients.',
    };
  }
  if (
    attributes?.['is.parameterized.scope'] === 'true' ||
    attributes?.['is.dynamic.scope'] === 'true'
  ) {
    return {
      status: 'needs-operator',
      detail:
        'A scope with a parameter in it. QAuth matches a scope exactly (ADR-020): the app asks for such a right in `authorization_details` (RAR).',
    };
  }
  if (SYSTEM.has(name)) return undefined;
  if (isQauthOwnScope(name)) {
    return {
      status: 'needs-operator',
      detail:
        'QAuth keeps this name for a scope of its own. Give the scope another name in Keycloak, and in the apps, and convert again.',
    };
  }
  if (catalogScopeNameProblem(name) !== undefined) {
    return {
      status: 'needs-operator',
      detail: `QAuth takes a name of at most ${SCOPE_CATALOG_LIMITS.scopeMaxLength} printable ASCII characters, with no space, quote, angle bracket, brace, backslash or asterisk. Give the scope another name in Keycloak, and in the apps, and convert again.`,
    };
  }
  return undefined;
}

/** The names of a list of client scopes, each once. */
const namesOf = (list: readonly string[] | null | undefined): string[] => [
  ...new Set((list ?? []).filter((name) => name.trim() !== '')),
];

const scopesOf = (client: KeycloakClient): string[] =>
  namesOf([
    ...(client.defaultClientScopes ?? []),
    ...(client.optionalClientScopes ?? []),
  ]);

/** The conversion of the client scopes of one realm. */
class ScopeConversion {
  readonly #realm: KeycloakRealm;
  readonly #secrets: readonly string[];
  readonly #clients: readonly CarriedClient[];
  readonly #gates: ReadonlyMap<string, readonly string[]>;
  readonly #entries: ScopeEntry[] = [];

  constructor(
    realm: KeycloakRealm,
    clients: readonly CarriedClient[],
    secrets: readonly string[]
  ) {
    this.#realm = realm;
    this.#clients = clients;
    this.#secrets = secrets;
    this.#gates = roleGates(realm);
  }

  /** The clients that have the scope `name`. A scope of a person is none of an app that signs nobody in. */
  #holdersOf(name: string): CarriedClient[] {
    return this.#clients.filter(
      (carried) =>
        scopesOf(carried.client).includes(name) &&
        (signsPeopleIn(carried) || !PERSONAL.has(name))
    );
  }

  /** What becomes of `scope`, with its entry recorded. */
  #scope(scope: KeycloakClientScope): Pick<
    ScopeOutcome,
    'fate' | 'clients' | 'ownMappers'
  > & {
    readonly finding: Finding;
  } {
    const out = { clients: [], ownMappers: {} };
    if ((filled(scope.protocol) ?? 'openid-connect') !== 'openid-connect') {
      const detail =
        'A scope of another protocol than OpenID Connect, with its mappers.';
      return {
        ...out,
        fate: 'foreign',
        finding: { status: 'dropped', detail },
      };
    }
    const own = OWN_SCOPES.get(scope.name);
    if (own !== undefined) {
      const finding: Finding = { status: 'dropped', detail: own.detail };
      return { ...out, fate: 'own', ownMappers: own.mappers, finding };
    }
    const refusal = refusalOf(
      scope,
      this.#gates.get(scope.name),
      this.#secrets
    );
    if (refusal !== undefined)
      return { ...out, fate: 'left-out', finding: refusal };

    const isSystem = SYSTEM.has(scope.name);
    const clients = this.#holdersOf(scope.name);
    if (clients.length === 0 && !isSystem) {
      const detail =
        'No client of realm.json has it, and a scope is open to one at least.';
      return {
        ...out,
        fate: 'left-out',
        finding: { status: 'dropped', detail },
      };
    }
    const { text, status, detail } = consentText(
      scope,
      this.#realm,
      this.#secrets
    );
    const tooMany = clients.length > SCOPE_CATALOG_LIMITS.clients;
    const ids = clients.map(({ entry }) => entry.client_id);
    const entry: ScopeEntry | undefined =
      text === undefined
        ? undefined
        : {
            scope: scope.name,
            text,
            ...(isSystem ? {} : { clients: tooMany ? ANY_CLIENT : ids }),
          };
    if (entry !== undefined) this.#entries.push(entry);
    const flag = (name: string) => scope.attributes?.[name] === 'false';
    const finding = noted(
      { status, target: elementOf('scopes', scope.name), detail },
      [
        scope.name === 'offline_access' &&
          'QAuth has no offline sessions: the realm’s refresh token lifetime applies.',
        flag('display.on.consent.screen') &&
          'Keycloak does not name it on the consent screen, and QAuth names every scope there.',
        flag('include.in.token.scope') &&
          'Keycloak leaves it out of the token’s `scope`, and QAuth writes it there.',
        tooMany &&
          !isSystem &&
          'More clients have it than a scope can list, so it is open to `any_client`: a client gets it when its own `scopes` hold it.',
      ]
    );
    return {
      fate: 'carried',
      clients,
      ownMappers: {},
      finding: approvable(finding, entry),
    };
  }

  scopes(ledger: Ledger): ScopeOutcome[] {
    const list = this.#realm.clientScopes;
    if (list === undefined) return [];
    if (list === null || list.length === 0) ledger.add('clientScopes', OFF);
    return (list ?? []).map((scope, index) => {
      const element = elementNamed(
        'clientScopes',
        scope.name,
        index,
        this.#secrets
      );
      const { finding, ...outcome } = this.#scope(scope);
      ledger.add('clientScopes', finding, element);
      if (outcome.fate === 'carried') {
        Object.keys(scope.attributes ?? {}).forEach((name, place) => {
          if (isKnownAttribute(name)) return;
          const member = elementNamed('attributes', name, place, this.#secrets);
          ledger.add('clientScopes', UNKNOWN_MEMBER, `${element}.${member}`);
        });
      }
      return { scope, element, ...outcome };
    });
  }

  get entries(): readonly ScopeEntry[] {
    return this.#entries;
  }
}

/** What an app that signs nobody in learns of its scopes. */
const MACHINE_ONLY =
  'A scope that speaks of a person, such as `profile`, is not among its scopes: nobody signs in to this client.';

/** Why the client gets none of the scopes `names`. */
function whyNone(names: readonly string[], people: boolean): string {
  const why =
    'realm.json: the realm’s part of the report says why, at `clientScopes`.';
  if (people || !names.some((name) => PERSONAL.has(name)))
    return `None of these is in ${why}`;
  return names.every((name) => PERSONAL.has(name))
    ? MACHINE_ONLY
    : `${MACHINE_ONLY} The others are not in ${why}`;
}

/**
 * The `scopes` of a client's entry, with the client's lines. Keycloak puts
 * its default scopes in a token without a request, and QAuth gives only what
 * a request names, so the app is told which to ask for.
 */
function scopesOfClient(
  carried: CarriedClient,
  outcomes: ReadonlyMap<string, ScopeOutcome>,
  secrets: readonly string[]
): string[] {
  const { client, lines } = carried;
  const people = signsPeopleIn(carried);
  const isGiven = (name: string): boolean =>
    (people || !PERSONAL.has(name)) &&
    (outcomes.get(name)?.fate === 'carried' ||
      (SYSTEM.has(name) && !outcomes.has(name)));
  const defaults = namesOf(client.defaultClientScopes);
  const optionals = namesOf(client.optionalClientScopes).filter(
    (name) => !defaults.includes(name)
  );
  const asked = defaults.filter(isGiven);
  const scopes = [
    ...new Set([
      ...(people ? ['openid'] : []),
      ...asked,
      ...optionals.filter(isGiven),
    ]),
  ];
  const unstated = !Array.isArray(
    client.defaultClientScopes ?? client.optionalClientScopes
  );
  const list = defaults.length === 0 ? {} : { value: defaults.join(' ') };

  if (scopes.length === 0) {
    lines.add('defaultClientScopes', {
      status: 'needs-operator',
      ...list,
      target: 'scopes',
      detail: `QAuth gives an app a token of its own only for a scope, and none is left for this one. ${MACHINE_ONLY} Define a scope of the API it calls, in \`resources\` or \`scopes\` of realm.json, and list it in the client’s entry.`,
    });
  } else if (unstated) {
    lines.add('defaultClientScopes', {
      status: 'needs-operator',
      target: 'scopes',
      detail:
        'The export does not say which scopes the client has, so its entry lists `openid` alone. Add the others the app uses, such as `profile` and `email`.',
    });
  } else if (asked.length > 0) {
    lines.add('defaultClientScopes', {
      status: 'changed',
      value: asked.join(' '),
      target: 'scopes',
      detail: `Keycloak gives the app these scopes without a request, and QAuth gives only what a request names. The app must now ask for them in \`scope\`${people ? ', with `openid` for an ID token.' : `. ${MACHINE_ONLY}`}`,
    });
  } else if (client.defaultClientScopes !== undefined) {
    lines.add(
      'defaultClientScopes',
      defaults.length === 0
        ? OFF
        : { status: 'dropped', ...list, detail: whyNone(defaults, people) }
    );
  }
  if (client.optionalClientScopes !== undefined) {
    const kept = optionals.filter(isGiven);
    lines.add(
      'optionalClientScopes',
      kept.length > 0
        ? {
            status: 'mapped',
            value: kept.join(' '),
            target: 'scopes',
            detail: 'The app gets one when it asks for it, as in Keycloak.',
          }
        : optionals.length === 0
          ? OFF
          : {
              status: 'dropped',
              value: optionals.join(' '),
              detail: whyNone(optionals, people),
            }
    );
  }
  // A scope of the operator's own that the app loses is a line of its own.
  for (const [member, names] of [
    ['defaultClientScopes', defaults],
    ['optionalClientScopes', optionals],
  ] as const) {
    names.forEach((name, index) => {
      const outcome = outcomes.get(name);
      if (isGiven(name) || (PERSONAL.has(name) && !people)) return;
      if (
        outcome === undefined
          ? OWN_SCOPES.has(name)
          : outcome.fate !== 'left-out'
      )
        return;
      lines.add(
        member,
        {
          status: 'needs-operator',
          detail:
            outcome === undefined
              ? 'The export does not hold this client scope, so the app does not get it. Export the realm again with its client scopes.'
              : 'The app does not get this scope: the realm’s part of the report says why, at `clientScopes`.',
        },
        elementNamed(member, name, index, secrets)
      );
    });
  }
  return scopes;
}

/** Convert the client scopes of `realm`, with their lines and those of `clients`. */
export function convertScopes(
  realm: KeycloakRealm,
  clients: readonly ConvertedClient[],
  ledger: Ledger,
  secrets: readonly string[]
): ConvertedScopes {
  const carried = clients.filter(isCarried);
  const conversion = new ScopeConversion(realm, carried, secrets);
  const outcomes = conversion.scopes(ledger);
  const byName = new Map(
    outcomes.map((outcome) => [outcome.scope.name, outcome])
  );
  return {
    entries: conversion.entries,
    ofClient: new Map(
      carried.map((client) => [
        client.entry.client_id,
        scopesOfClient(client, byName, secrets),
      ])
    ),
    outcomes,
  };
}
