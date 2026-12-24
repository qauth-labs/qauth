import type { KeycloakRealm } from './export-model';
import type { KeycloakExport } from './read-export';
import { elementOf, type Finding, type ReportLine } from './report';
import { defaultRoleOf, referencesOf, shownRole } from './role-graph';
import { isOff, type Ledger, OFF } from './rules';
import { addressOf, inUserStore, isServiceAccount, type People } from './users';
import { clearSecrets, elementNamed, SECRET_PLACE, secretState } from './values';

/**
 * What the export lists (#1337): identity providers, key providers, flows and
 * the like. The converter carries none of them over yet, or by design
 * never, and the report has a line for each. What belongs to one client goes to
 * that client's lines. People are in `users.ts`, roles and groups in
 * `roles-groups.ts`, client scopes in `scopes.ts` and the mappers in
 * `mappers.ts`.
 */

/** Records lines for the clients they belong to. */
export class ClientLines {
  readonly #known: ReadonlySet<string>;
  readonly #lines = new Map<string, ReportLine[]>();

  constructor(realm: KeycloakRealm) {
    this.#known = new Set((realm.clients ?? []).map((client) => client.clientId));
  }

  /** Whether the export has the client `clientId`. */
  has(clientId: string): boolean {
    return this.#known.has(clientId);
  }

  /** Give `line` to the client `clientId`; `false` when the export has no such client. */
  add(clientId: string, line: ReportLine): boolean {
    if (!this.has(clientId)) return false;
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
export interface UserCount extends People {
  readonly federated: number;
  /** The ids of people that are the `client_id` of a client too. */
  readonly idsOfClients: ReadonlySet<string>;
  /** The names of the attributes the people have. */
  readonly attributes: ReadonlySet<string>;
  /** The roles each service account holds beside the realm's default ones, by its client. */
  readonly serviceAccountRoles: ReadonlyMap<string, readonly string[]>;
}

/** Count the users of `source`, one of its files at a time. */
export async function countUsers(source: KeycloakExport): Promise<UserCount> {
  const defaultRole = defaultRoleOf(source.realm);
  const clientIds = new Set((source.realm.clients ?? []).map(({ clientId }) => clientId));
  const idsOfClients = new Set<string>();
  const serviceAccountRoles = new Map<string, readonly string[]>();
  const attributes = new Set<string>();
  const addresses = new Set<string>();
  const sharedAddresses = new Set<string>();
  let people = 0;
  let federated = 0;
  for await (const page of source.users()) {
    federated += page.federatedUsers;
    for (const user of page.users) {
      if (!isServiceAccount(user)) {
        people += 1;
        if (typeof user.id === 'string' && clientIds.has(user.id)) idsOfClients.add(user.id);
        for (const name of Object.keys(user.attributes ?? {})) attributes.add(name);
        const address = addressOf(user);
        if (address === undefined) continue;
        if (addresses.has(address)) sharedAddresses.add(address);
        addresses.add(address);
        continue;
      }
      const roles = referencesOf({
        realm: user.realmRoles?.filter((role) => role !== defaultRole),
        client: user.clientRoles,
      }).map(shownRole);
      if (roles.length > 0) serviceAccountRoles.set(user.serviceAccountClientId as string, roles);
    }
  }
  return { people, sharedAddresses, federated, idsOfClients, attributes, serviceAccountRoles };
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

/** Which roles reach the tokens of a client, or which people get a client scope. */
function scopeMappings({ realm, ledger, clients, secrets }: Context): void {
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

function users(context: Context, count: UserCount, partial: boolean): void {
  const { realm, ledger, clients } = context;
  // `convertUsers` has the line for the people there are.
  if (count.people === 0) {
    ledger.add(
      'users',
      partial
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
  }
  if (count.federated > 0) {
    ledger.add('federatedUsers', inUserStore(count.federated));
  } else if (realm.federatedUsers !== undefined) {
    ledger.add('federatedUsers', OFF);
  }
  for (const [clientId, held] of count.serviceAccountRoles) {
    const finding: Finding = {
      status: 'needs-operator',
      value: held.join(', '),
      detail:
        'The roles of the client’s service account, which this command does not carry over. Say what the app may do with scopes, or give the client the roles on its Roles tab: a role mapper puts them in its tokens.',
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

/** What becomes of a component, by its type. */
export const COMPONENTS: Readonly<Record<string, Finding>> = Object.freeze({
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

export const REGISTRATION_POLICY =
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
      detail = `It asks people for a second factor when they have one, or on another condition. ${off}, so QAuth asks only those who have one there, such as an authenticator app that carries over. Set it to \`required\` if everyone should use one, or to \`required_for_admins\`.`;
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
  scopeMappings(context);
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
