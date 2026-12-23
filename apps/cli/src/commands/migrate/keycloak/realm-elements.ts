import type { KeycloakGroup, KeycloakRealm } from './export-model';
import type { KeycloakExport } from './read-export';
import { elementOf, type Finding, type ReportLine } from './report';
import { isOff, type Ledger, OFF } from './rules';
import { clearSecrets, elementNamed, SECRET_PLACE, secretState } from './values';

/**
 * What the export lists (#1337): roles, groups, users, identity providers, key
 * providers, flows and the like. The converter carries none of them over yet,
 * or by design never, and the report has a line for each. What belongs to one
 * client goes to that client's lines. `scopes.ts` and `mappers.ts` convert the
 * client scopes and the mappers.
 */

/** Records lines for the clients they belong to. */
export class ClientLines {
  readonly #known: ReadonlySet<string>;
  readonly #lines = new Map<string, ReportLine[]>();

  constructor(realm: KeycloakRealm) {
    this.#known = new Set((realm.clients ?? []).map((client) => client.clientId));
  }

  /** Give `line` to the client `clientId`; `false` when the export has no such client. */
  add(clientId: string, line: ReportLine): boolean {
    if (!this.#known.has(clientId)) return false;
    const lines = this.#lines.get(clientId);
    if (lines === undefined) this.#lines.set(clientId, [line]);
    else lines.push(line);
    return true;
  }

  of(clientId: string): readonly ReportLine[] {
    return this.#lines.get(clientId) ?? [];
  }
}

/** What the users of an export come to. The report names no person. */
export interface UserCount {
  readonly people: number;
  readonly federated: number;
  /** The names of the attributes the people have. */
  readonly attributes: ReadonlySet<string>;
  /** The roles each service account holds beside the realm's default ones, by its client. */
  readonly serviceAccountRoles: ReadonlyMap<string, readonly string[]>;
}

/** The role every user of `realm` holds, which stands for the default ones. */
const defaultRoleOf = (realm: string): string => `default-roles-${realm.toLowerCase()}`;

/** Count the users of `source`, one of its files at a time. */
export async function countUsers(source: KeycloakExport): Promise<UserCount> {
  const defaultRole = defaultRoleOf(source.realm.realm);
  const serviceAccountRoles = new Map<string, readonly string[]>();
  const attributes = new Set<string>();
  let people = 0;
  let federated = 0;
  for await (const page of source.users()) {
    federated += page.federatedUsers;
    for (const user of page.users) {
      const clientId = user.serviceAccountClientId;
      if (clientId === null || clientId === undefined) {
        people += 1;
        for (const name of Object.keys(user.attributes ?? {})) attributes.add(name);
        continue;
      }
      const roles = [
        ...(user.realmRoles ?? []).filter((role) => role !== defaultRole),
        ...Object.entries(user.clientRoles ?? {}).flatMap(([client, names]) =>
          names.map((name) => `${client}/${name}`)
        ),
      ];
      if (roles.length > 0) serviceAccountRoles.set(clientId, roles);
    }
  }
  return { people, federated, attributes, serviceAccountRoles };
}

const KEY_PROVIDER = 'org.keycloak.keys.KeyProvider';

/** The settings of a key provider that hold its private key, or the way to it. */
const KEY_MATERIAL = ['privateKey', 'secret', 'keystorePassword', 'keyPassword'];

/** The settings of a component that hold a secret: a key's, and the password of a directory's account. */
const COMPONENT_SECRETS = [...KEY_MATERIAL, 'bindCredential'];

/** The secrets of the realm itself: its mail server's, its identity providers' and its components'. */
export const realmSecrets = (realm: KeycloakRealm): (string | null | undefined)[] => [
  realm.smtpServer?.['password'],
  ...(realm.identityProviders ?? []).map((provider) => provider.config?.['clientSecret']),
  ...Object.values(realm.components ?? {}).flatMap((components) =>
    components.flatMap((component) =>
      COMPONENT_SECRETS.flatMap((name) => component.config?.[name] ?? [])
    )
  ),
];

/**
 * Whether the export is the admin console's partial one, which holds no user,
 * masks every secret and takes the private keys out of the key providers. One
 * secret in clear is enough for it not to be: the report says of a partial
 * export that it holds none, and somebody may share it for that.
 */
export function isPartialExport(realm: KeycloakRealm, count: UserCount): boolean {
  if (count.people > 0 || count.federated > 0) return false;
  const keyProviders = realm.components?.[KEY_PROVIDER] ?? [];
  const keys = keyProviders.flatMap((provider) =>
    KEY_MATERIAL.flatMap((name) => provider.config?.[name] ?? [])
  );
  const configs = Object.values(realm.components ?? {}).flatMap((components) =>
    components.flatMap((component) => Object.values(component.config ?? {}).flat())
  );
  const secrets = [...realmSecrets(realm), ...(realm.clients ?? []).map((client) => client.secret)];
  if (clearSecrets(secrets).length > 0) return false;
  return (
    [...secrets, ...configs].some((secret) => secretState(secret) === 'masked') ||
    (keyProviders.length > 0 && keys.every(isOff))
  );
}

/** The realm's lists, with the ledger of its lines. */
interface Context {
  readonly realm: KeycloakRealm;
  readonly ledger: Ledger;
  readonly clients: ClientLines;
  /** The secrets of the export, which no element may name. */
  readonly secrets: readonly string[];
}

/** One line for each entry of a list of the realm, or one that says it is empty. */
function eachOf<T>(
  { ledger }: Context,
  member: string,
  list: readonly T[] | null | undefined,
  line: (entry: T) => readonly [name: string, finding: Finding] | undefined
): void {
  if (list === undefined) return;
  if (list === null || list.length === 0) {
    ledger.add(member, OFF);
    return;
  }
  ledger.claim(member);
  for (const entry of list) {
    const named = line(entry);
    if (named !== undefined) ledger.add(member, named[1], elementOf(member, named[0]));
  }
}

const unsupported = (issue: number, detail: string): Finding => ({
  status: 'unsupported',
  issue,
  detail,
});

const ROLE = 'Roles are not converted yet.';

/** The realm roles Keycloak makes for itself. */
function ownRole(name: string, realm: string): Finding | undefined {
  if (name === 'offline_access') {
    return { status: 'dropped', detail: 'Keycloak’s own. QAuth has no offline sessions.' };
  }
  if (name === 'uma_authorization') {
    return { status: 'dropped', detail: 'Keycloak’s own. QAuth has no user-managed access (UMA).' };
  }
  return name === defaultRoleOf(realm)
    ? { status: 'dropped', detail: 'It stands for the default roles: see `defaultRole`.' }
    : undefined;
}

function roles(context: Context): void {
  const { realm, ledger, clients, secrets } = context;
  if (realm.roles !== undefined) {
    if (isOff(realm.roles)) ledger.add('roles', OFF);
    else ledger.claim('roles');
  }
  for (const { name } of realm.roles?.realm ?? []) {
    ledger.add(
      'roles',
      ownRole(name, realm.realm) ?? unsupported(1338, ROLE),
      elementOf('roles.realm', name)
    );
  }
  for (const [clientId, list] of Object.entries(realm.roles?.client ?? {})) {
    for (const { name } of list) {
      const finding = unsupported(1338, ROLE);
      if (!clients.add(clientId, { element: elementOf('roles', name), ...finding })) {
        ledger.add('roles', finding, elementOf(elementOf('roles.client', clientId), name));
      }
    }
  }
  if (realm['defaultRole'] !== undefined) {
    ledger.add(
      'defaultRole',
      isOff(realm['defaultRole'])
        ? OFF
        : unsupported(1338, 'The roles every new person gets are not converted yet.')
    );
  }
  if (realm['defaultGroups'] !== undefined) {
    ledger.add(
      'defaultGroups',
      isOff(realm['defaultGroups'])
        ? OFF
        : unsupported(1338, 'The groups every new person joins are not converted yet.')
    );
  }

  // Which roles reach the tokens of a client, or which people get a client scope.
  const scopeMapping = (
    member: 'scopeMappings' | 'clientScopeMappings',
    mapping: { readonly client?: string | null; readonly clientScope?: string | null },
    index: number
  ): void => {
    const client = mapping.client ?? undefined;
    if (client === undefined) {
      ledger.add(
        member,
        {
          status: 'dropped',
          detail: 'It says which people get this client scope: see `clientScopes`.',
        },
        elementNamed(member, mapping.clientScope ?? '', index, secrets)
      );
      return;
    }
    const finding: Finding = {
      status: 'dropped',
      detail:
        'It says which roles may be in the app’s tokens while `fullScopeAllowed` is off. In QAuth a role is in a token only when a mapper puts it there: see `protocolMappers`, and `clientScopes` of the realm.',
    };
    if (!clients.add(client, { element: member, ...finding })) {
      ledger.add(member, finding, elementOf(member, client));
    }
  };
  for (const member of ['scopeMappings', 'clientScopeMappings'] as const) {
    const value = realm[member];
    if (value === undefined) continue;
    if (isOff(value)) ledger.add(member, OFF);
    else ledger.claim(member);
    const mappings = Array.isArray(value) ? value : Object.values(value ?? {}).flat();
    mappings.forEach((mapping, index) => scopeMapping(member, mapping, index));
  }
}

/** The path of every group of a tree, `/staff/admins`. */
const pathsOf = (groups: readonly KeycloakGroup[], parent = ''): string[] =>
  groups.flatMap((group) => {
    const path = `${parent}/${group.name}`;
    return [path, ...pathsOf(group.subGroups ?? [], path)];
  });

function users(context: Context, count: UserCount, partial: boolean): void {
  const { realm, ledger, clients } = context;
  ledger.add(
    'users',
    count.people > 0
      ? { ...unsupported(1341, 'People are not converted yet.'), value: count.people }
      : partial
        ? {
            status: 'needs-operator',
            detail:
              'The export holds no users: one made in the admin console never does. To move them, export the realm with `kc.sh export`.',
          }
        : {
            status: 'dropped',
            detail:
              'The export holds no users. If the realm has some, `--users skip` left them out: export it again without that.',
          }
  );
  if (count.federated > 0) {
    ledger.add('federatedUsers', {
      ...unsupported(1341, 'People of a user storage provider are not converted yet.'),
      value: count.federated,
    });
  } else if (realm.federatedUsers !== undefined) {
    ledger.add('federatedUsers', OFF);
  }
  for (const [clientId, held] of count.serviceAccountRoles) {
    const finding: Finding = {
      status: 'needs-operator',
      value: held.join(', '),
      detail:
        'The roles of the client’s service account. QAuth gives roles to people, not to a client: say what the app may do with scopes.',
    };
    if (!clients.add(clientId, { element: 'serviceAccount.roles', ...finding })) {
      ledger.add('users', finding, elementOf('users', `service-account-${clientId}`));
    }
  }
}

function identityProviders(context: Context): void {
  const { realm, ledger } = context;
  eachOf(context, 'identityProviders', realm.identityProviders, ({ alias, providerId }) => [
    alias,
    {
      ...unsupported(1339, 'Identity providers are not converted yet.'),
      ...(typeof providerId === 'string' ? { value: providerId } : {}),
    },
  ]);
  for (const { alias, config } of realm.identityProviders ?? []) {
    const state = secretState(config?.['clientSecret']);
    if (state === 'absent') continue;
    ledger.add(
      'identityProviders',
      {
        status: 'needs-secret',
        detail: `The secret QAuth would sign in to this provider with. ${SECRET_PLACE[state]} Give it when you set the provider up.`,
      },
      `${elementOf('identityProviders', alias)}.config.clientSecret`
    );
  }
  eachOf(
    context,
    'identityProviderMappers',
    realm.identityProviderMappers,
    ({ name, identityProviderAlias }) => [
      `${identityProviderAlias ?? ''}/${name ?? ''}`,
      unsupported(1339, 'Mappers of identity providers are not converted yet.'),
    ]
  );
}

const COMPONENTS: Readonly<Record<string, Finding>> = Object.freeze({
  [KEY_PROVIDER]: {
    status: 'dropped',
    detail:
      'A key of the realm. It stays in the export: the realm makes its own keys in QAuth, and every app reads them from the new issuer.',
  },
  'org.keycloak.storage.UserStorageProvider': {
    status: 'unsupported',
    detail:
      'QAuth has no user federation (LDAP, Kerberos). No issue adds it yet: ADR-018 puts LDAP after 1.0. Its secrets stay in the export.',
  },
  'org.keycloak.userprofile.UserProfileProvider': {
    status: 'needs-operator',
    detail:
      'The profile of a person does not carry over, but for the fields that a mapper reads: realm.json adds those. Write the others you need in the realm policies’ `userProfile.fields`.',
  },
});

const REGISTRATION_POLICY =
  'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy';

/**
 * The rules for apps that register themselves, as one: Keycloak’s stock ones
 * let no unknown host in, and QAuth’s defaults do, so the operator decides.
 */
const OPEN_REGISTRATION: Finding = {
  status: 'needs-operator',
  target: 'policies.registration',
  detail:
    'Keycloak’s rules for apps that register themselves do not carry over, and QAuth’s defaults are open: any app may register, or name itself by an https URL. If this realm should not take such apps, set `registration.dynamicRegistrationEnabled` and `registration.cimd.enabled` to `false` in realm.json.',
};

const UNKNOWN_COMPONENT: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this kind of provider. Check in Keycloak what it does, and whether your apps need it.',
};

function components({ realm, ledger }: Context): void {
  // Keycloak gives every realm it creates such rules. An export with other
  // components and none of these is of a realm that takes any app, as QAuth does.
  if (isOff(realm.components)) {
    ledger.add('components', OPEN_REGISTRATION, elementOf('components', REGISTRATION_POLICY));
  } else {
    ledger.claim('components');
  }
  for (const [type, list] of Object.entries(realm.components ?? {})) {
    if (type === REGISTRATION_POLICY) {
      if ((list ?? []).length === 0) continue;
      ledger.add('components', OPEN_REGISTRATION, elementOf('components', type));
      continue;
    }
    for (const { name, providerId } of list) {
      const finding = Object.hasOwn(COMPONENTS, type) ? COMPONENTS[type] : UNKNOWN_COMPONENT;
      ledger.add(
        'components',
        { ...finding, ...(typeof providerId === 'string' ? { value: providerId } : {}) },
        elementOf(elementOf('components', type), name ?? '')
      );
    }
  }
}

/** The configurations Keycloak’s own flows come with. */
const OWN_AUTHENTICATOR_CONFIGS: ReadonlySet<string> = new Set([
  'browser-conditional-credential',
  'create unique user config',
  'review profile config',
]);

/** The steps that ask for a second factor. */
const SECOND_FACTORS: ReadonlySet<string> = new Set([
  'auth-otp-form',
  'auth-recovery-authn-code-form',
  'webauthn-authenticator',
]);

/** Whom a flow asks for a second factor: nobody, those who have one or meet another condition, or everyone. */
const ASKED = ['nobody', 'some', 'everyone'] as const;
type Asked = (typeof ASKED)[number];

/**
 * Whom the flow `alias` asks for a second factor, with the flows within it;
 * `undefined` when the export does not hold the flow. Only a `CONDITIONAL`
 * flow heeds its conditions: in a `REQUIRED` one, Keycloak passes over them.
 */
function secondFactorOf(
  realm: KeycloakRealm,
  alias: string,
  within: readonly string[] = []
): Asked | undefined {
  const flow = realm.authenticationFlows?.find((candidate) => candidate.alias === alias);
  if (flow === undefined || within.includes(alias)) return undefined;
  let asked: Asked = 'nobody';
  for (const { authenticator, flowAlias, requirement } of flow.authenticationExecutions ?? []) {
    if (requirement === 'DISABLED') continue;
    let step: Asked = 'nobody';
    if (typeof flowAlias === 'string') {
      step = secondFactorOf(realm, flowAlias, [...within, alias]) ?? 'nobody';
      if (step === 'everyone' && requirement === 'CONDITIONAL') step = 'some';
    } else if (SECOND_FACTORS.has(authenticator ?? '')) {
      step = 'everyone';
    } else if (authenticator === 'auth-conditional-otp-form') {
      step = 'some';
    }
    if (ASKED.indexOf(step) > ASKED.indexOf(asked)) asked = step;
  }
  return asked;
}

/**
 * The flow of the browser sign-in. Its second factor does not carry over, and
 * the realm file states `signIn.mfa`, so without a word an import would leave
 * a realm that asks for one with a password alone.
 */
function browserFlow({ realm, ledger }: Context): void {
  const alias = realm.browserFlow;
  if (alias === undefined) return;
  if (alias === null || alias === '') return ledger.add('browserFlow', OFF);
  const asked = secondFactorOf(realm, alias);
  const isOwn = alias !== 'browser';
  if (asked === 'nobody' && !isOwn) return;
  const off = 'realm.json sets `signIn.mfa` to `off`';
  let detail: string;
  switch (asked) {
    case 'everyone':
      detail = `It asks everyone for a second factor. ${off}, so a password alone would sign a person in: set it to \`required\` before the import.`;
      break;
    case 'some':
      detail = `It asks people for a second factor when they have one, or on another condition. ${off}, so QAuth asks nobody. QAuth cannot ask only some people: set it to \`required\` if everyone should use one.`;
      break;
    case 'nobody':
      detail = `It has none of Keycloak’s own second factors, but a step of another provider may be one. If so, set \`signIn.mfa\` to \`required\` before the import: ${off}.`;
      break;
    case undefined:
      detail = `The export does not say which steps it has. If it asks for a second factor, set \`signIn.mfa\` to \`required\` before the import: ${off}.`;
      break;
  }
  ledger.add('browserFlow', {
    status: 'needs-operator',
    value: alias,
    target: 'policies.signIn.mfa',
    detail: isOwn
      ? `A flow of your own, which does not carry over: QAuth has no flow editor. ${detail}`
      : detail,
  });
}

function authentication(context: Context): void {
  const { realm } = context;
  browserFlow(context);
  eachOf(context, 'authenticationFlows', realm.authenticationFlows, (flow) => {
    // A flow within another comes with it.
    if (flow.topLevel === false) return undefined;
    return [
      flow.alias,
      flow.builtIn === true
        ? {
            status: 'dropped',
            detail:
              'Keycloak’s own flow. QAuth has its own sign-in: the realm policies’ `signIn` says which methods and second factors it takes.',
          }
        : {
            status: 'needs-operator',
            detail:
              'A flow of your own, with the flows within it. QAuth has no flow editor: see which of its steps the realm policies’ `signIn` covers.',
          },
    ];
  });
  eachOf(context, 'authenticatorConfig', realm.authenticatorConfig, ({ alias }) => [
    alias ?? '',
    OWN_AUTHENTICATOR_CONFIGS.has(alias ?? '')
      ? { status: 'dropped', detail: 'It belongs to one of Keycloak’s own flows.' }
      : {
          status: 'needs-operator',
          detail:
            'The settings of a step of a flow of your own. A secret among them stays in the export.',
        },
  ]);
  eachOf(context, 'requiredActions', realm.requiredActions, (action) => [
    action.alias ?? '',
    action.enabled === true && action.defaultAction === true
      ? {
          status: 'needs-operator',
          detail:
            'Keycloak asks every new person for this. QAuth has no such list: see the realm policies’ `signIn.mfa` and `passkeys.offerAfterSignIn`.',
        }
      : {
          status: 'dropped',
          detail: 'Keycloak asks nobody new for this, and QAuth has no such list.',
        },
  ]);
}

function clientPolicies({ realm, ledger }: Context): void {
  const finding: Finding = {
    status: 'unsupported',
    detail:
      'QAuth has no policies that check clients. No issue adds them yet. The realm policies’ `registration` covers apps that register themselves.',
  };
  if (realm.clientProfiles !== undefined) {
    ledger.add('clientProfiles', isOff(realm.clientProfiles?.profiles) ? OFF : finding);
  }
  if (realm.clientPolicies !== undefined) {
    ledger.add('clientPolicies', isOff(realm.clientPolicies?.policies) ? OFF : finding);
  }
}

/** Record a line for each entry of the realm's lists. */
export function accountForElements(
  realm: KeycloakRealm,
  ledger: Ledger,
  clients: ClientLines,
  count: UserCount,
  partial: boolean,
  secrets: readonly string[]
): void {
  const context: Context = { realm, ledger, clients, secrets };
  roles(context);
  eachOf(
    context,
    'groups',
    realm.groups === undefined ? undefined : pathsOf(realm.groups ?? []),
    (path) => [path, unsupported(1338, 'Groups are not converted yet.')]
  );
  users(context, count, partial);
  for (const member of ['defaultDefaultClientScopes', 'defaultOptionalClientScopes']) {
    const value = realm[member];
    if (value === undefined) continue;
    ledger.add(
      member,
      isOff(value)
        ? OFF
        : {
            status: 'dropped',
            detail:
              'The scopes Keycloak gives a new client. In QAuth each client’s own entry lists its scopes.',
          }
    );
  }
  identityProviders(context);
  components(context);
  eachOf(context, 'organizations', realm.organizations, ({ name, alias }) => [
    alias ?? name ?? '',
    {
      status: 'unsupported',
      detail: 'QAuth has no organizations. No issue adds them yet: ADR-018 puts them after 1.0.',
    },
  ]);
  authentication(context);
  clientPolicies(context);

  if ((realm.clients ?? []).length === 0) {
    ledger.add('clients', {
      status: 'needs-operator',
      detail: partial
        ? 'The export holds no clients. Export the realm again with its clients.'
        : 'The export holds no clients, so realm.json has none.',
    });
  }
}
