import type { RealmFileGroup } from '@qauth-labs/realm-file';
import {
  checkTokenMapper,
  type ClaimMapper,
  type ClaimPath,
  type ConstantValue,
  foldClaimName,
  isReservedClaim,
  MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
  type TokenMapper,
  type TokenTarget,
} from '@qauth-labs/shared-claim-mappers';
import { systemScope } from '@qauth-labs/shared-validation';

import type { ConvertedClient } from './clients';
import type {
  KeycloakClient,
  KeycloakProtocolMapper,
  KeycloakRealm,
} from './export-model';
import { attributesOf, ProfileFields } from './profile-fields';
import { elementOf, type Finding, type ReportLine } from './report';
import { DEFAULT_ROLES_GROUP } from './roles-groups';
import { type Ledger, OFF } from './rules';
import {
  type CarriedClient,
  isCarried,
  isStock,
  noted,
  type ScopeOutcome,
  signsPeopleIn,
} from './scopes';
import {
  cut,
  elementNamed,
  filled,
  holdsSecret,
  textsOf,
  tooLongToApprove,
} from './values';

/**
 * The protocol mappers of an export (#1340), of its clients and of its client
 * scopes: the realm file's `mappers` (#704), and the profile fields they read.
 *
 * A mapper is written only when it gives an app the claim Keycloak gives it,
 * by the same name and of the same type, and no more of the person than
 * Keycloak does. Any other stays out, and its line says what to do.
 */

/** A `mappers` entry, before the realm file's parser reads it. */
export type MapperEntry = (
  | { readonly client_id: string }
  | { readonly scope: string }
) & {
  readonly name: string;
  readonly definition: TokenMapper;
};

export interface ConvertedMappers {
  readonly entries: readonly MapperEntry[];
  /** The fields of `policies.userProfile.fields` they read. */
  readonly fields: ProfileFields;
}

/** What a mapper is on: a client, or a scope of the clients that have it. */
interface Attachment {
  readonly to: { readonly client_id: string } | { readonly scope: string };
  /** The clients whose tokens it writes to. */
  readonly clients: readonly CarriedClient[];
}

/** A setting of a mapper, unless it is blank. */
type Config = (name: string) => string | undefined;

/** What a mapper that writes a claim comes with. */
interface ClaimSource {
  readonly mapper: KeycloakProtocolMapper;
  readonly claim: ClaimPath;
  readonly tokens: readonly TokenTarget[];
  readonly config: Config;
  readonly attachment: Attachment;
}

/** What becomes of a mapper: why it stays out, or the mappers it becomes. */
type Outcome =
  | { readonly finding: Finding }
  | {
      readonly finding: Finding;
      /** `suffix` tells several apart, by name. */
      readonly definitions: readonly {
        readonly definition: ClaimMapper;
        readonly suffix?: string;
      }[];
      /** The attribute that an `attribute` mapper reads, by its name in Keycloak. */
      readonly attribute?: string;
    };

const TARGET = 'mappers';
const MAX_NAME_LENGTH = 100;

const left = (
  status: Finding['status'],
  detail: string,
  more: Partial<Finding> = {}
): Outcome => ({
  finding: { status, detail, ...more },
});

const SETS_ITSELF: Finding = {
  status: 'dropped',
  detail:
    'QAuth sets this claim itself, and no mapper writes it. An app that reads another value there needs a change.',
};
const KEEPS_CLAIM: Finding = {
  status: 'dropped',
  detail:
    'QAuth keeps this claim for itself: it sets it or leaves it out by rules of its own, and no mapper writes it. An app that reads another value there needs a change.',
};
/** The mapper of every stock realm that no rule of QAuth stands in for. */
const NO_VERIFIED_PHONE: Finding = {
  status: 'dropped',
  detail:
    'QAuth verifies no phone number, so no token of it says that one is, and no mapper writes this claim. An app that reads it needs a change.',
};
const SOME_ACCESS_TOKENS: Finding = {
  status: 'needs-operator',
  detail:
    'Some of the clients that have this scope use lightweight access tokens, and Keycloak writes this claim to the access tokens of some of the clients and not of the others. A mapper of a scope in QAuth writes it for each of them. Put the mapper on the clients that need it in Keycloak, and convert again.',
};
const NOT_FOR_EVERYBODY: Finding = {
  status: 'needs-operator',
  detail:
    'QAuth gives the scope `openid` to every client that people sign in to, and only some of them have it here, so more apps would get this claim. Put the mapper on the clients that need it in Keycloak, and convert again.',
};
const NO_ORGANIZATIONS: Finding = {
  status: 'unsupported',
  detail:
    'QAuth has no organizations. No issue adds them yet: ADR-018 puts them after 1.0.',
};
const SCRIPT: Finding = {
  status: 'unsupported',
  detail:
    'QAuth runs no script where it signs tokens (ADR-020). If one of its own mappers gives the same claim, add it to `mappers`. The ADR leaves other logic to a plugin.',
};
const UNKNOWN_MAPPER: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this kind of mapper. Check in Keycloak what it writes, and whether your apps need it.',
};
const UNDECLARED: Finding = {
  status: 'dropped',
  detail:
    'One of Keycloak’s own mappers, for an attribute that the realm’s user profile does not declare, and that no person and no group of the export has, so it writes nothing for them. An export without its people cannot show that one of them has it.',
};
const WRITES_NOTHING: Finding = {
  status: 'dropped',
  detail: 'It is not complete, so it writes nothing in Keycloak either.',
};
/** The mappers of Keycloak that none of QAuth's five types does the work of. */
const OTHER_MAPPERS: ReadonlyMap<string, Finding> = new Map<string, Finding>([
  ['oidc-full-name-mapper', SETS_ITSELF],
  ['oidc-sub-mapper', SETS_ITSELF],
  ['oidc-acr-mapper', SETS_ITSELF],
  ['oidc-amr-mapper', SETS_ITSELF],
  ['oidc-nonce-backwards-compatible-mapper', SETS_ITSELF],
  [
    'oidc-session-state-mapper',
    {
      status: 'dropped',
      detail: 'QAuth sends no `session_state`. The session’s id is `sid`.',
    },
  ],
  [
    'oidc-allowed-origins-mapper',
    {
      status: 'dropped',
      detail:
        'For Keycloak’s own app adapters. QAuth takes browser origins in `CORS_ORIGIN`.',
    },
  ],
  [
    'oidc-audience-resolve-mapper',
    {
      status: 'needs-operator',
      detail:
        'Keycloak adds every API that a person has a role of to the token’s audience. In QAuth the app names the API in its request (`resource`), or an `audience` mapper adds it. Register the API in `resources` first.',
    },
  ],
  [
    'oidc-usersessionmodel-note-mapper',
    {
      status: 'unsupported',
      detail:
        'It copies a note of Keycloak’s session, and QAuth keeps none. No issue adds them.',
    },
  ],
  [
    'oidc-sha256-pairwise-sub-mapper',
    {
      status: 'unsupported',
      detail:
        'QAuth gives every app the same `sub` for a person: it has no pairwise subjects. No issue adds them yet.',
    },
  ],
  [
    'oidc-hardcoded-role-mapper',
    {
      status: 'needs-operator',
      detail:
        'It gives everybody who uses the app a role they do not hold. No mapper of QAuth does: give them the role, or write the claim with a `constant` mapper.',
    },
  ],
  [
    'oidc-role-name-mapper',
    {
      status: 'needs-operator',
      detail:
        'It gives a role another name in the tokens, and QAuth writes a role by its own. Rename the role, or change what reads the token.',
    },
  ],
  ['oidc-organization-membership-mapper', NO_ORGANIZATIONS],
  ['oidc-organization-group-membership-mapper', NO_ORGANIZATIONS],
]);

const isScript = (type: string): boolean =>
  type === 'oidc-script-based-protocol-mapper' || type.startsWith('script-');

/** The mappers Keycloak makes with its scopes `profile` and `phone` that read an attribute, by name. */
const STOCK_ATTRIBUTES: ReadonlyMap<string, string> = new Map([
  ['middle name', 'middleName'],
  ['nickname', 'nickname'],
  ['profile', 'profile'],
  ['picture', 'picture'],
  ['website', 'website'],
  ['gender', 'gender'],
  ['birthdate', 'birthdate'],
  ['zoneinfo', 'zoneinfo'],
  ['locale', 'locale'],
  ['updated at', 'updatedAt'],
  ['phone number', 'phoneNumber'],
]);

/** The parts of an address, as the settings of Keycloak's address mapper name them. */
const ADDRESS_PARTS = [
  'street',
  'locality',
  'region',
  'postal_code',
  'country',
  'formatted',
];

/** What Keycloak keeps of a person beside attributes, and QAuth has no mapper for. */
const PERSON: ReadonlyMap<string, string> = new Map([
  [
    'username',
    'QAuth has no user names: people sign in with their email address. The app takes the person from `sub`, and shows `name` or `email`.',
  ],
  [
    'email',
    'QAuth gives the email address as the claim `email` alone, with the scope `email`, and no mapper copies it. The app reads it there.',
  ],
  [
    'emailVerified',
    'QAuth says this as the claim `email_verified` alone, with the scope `email`, and no mapper copies it. The app reads it there.',
  ],
  ['id', 'QAuth gives a person’s id as `sub`. The app reads it there.'],
]);

/** The two parts of a name, which QAuth keeps apart for its own claim `name`. */
const NAME_PARTS: ReadonlySet<string> = new Set(['firstName', 'lastName']);

/** The first letter in lower case, as Keycloak reads the name of a property. */
const lowerFirst = (text: string): string =>
  text.charAt(0).toLowerCase() + text.slice(1);

/** One name of a claim path before a dot (`JsonUtils.splitClaimPath`): `\.` is a dot of the name. */
const CLAIM_COMPONENT = /((?:\\.|[^\\.])+?)\./y;

/** The path of the claim `name`, as Keycloak splits it at its dots. */
export function claimPathOf(name: string): string[] {
  const unescaped = (part: string): string => part.replace(/\\(.)/g, '$1');
  const path: string[] = [];
  let start = 0;
  CLAIM_COMPONENT.lastIndex = 0;
  for (
    let match = CLAIM_COMPONENT.exec(name);
    match !== null;
    match = CLAIM_COMPONENT.exec(name)
  ) {
    path.push(unescaped(match[1] ?? ''));
    start = CLAIM_COMPONENT.lastIndex;
  }
  if (start < name.length) path.push(unescaped(name.slice(start)));
  return path;
}

/**
 * The setting that says whether a mapper writes to the access tokens of a
 * client: one that uses lightweight access tokens has another.
 */
const accessSettingOf = ({ client }: CarriedClient): string =>
  client.attributes?.['client.use.lightweight.access.token.enabled'] === 'true'
    ? 'lightweight.claim'
    : 'access.token.claim';

/**
 * Where a mapper writes for `clients`; `undefined` when it writes to the
 * access tokens of some of them alone. Keycloak takes the ID token's setting
 * for userinfo when it has none.
 */
function tokensOf(
  config: Config,
  clients: readonly CarriedClient[]
): readonly TokenTarget[] | undefined {
  const isOn = (name: string): boolean => config(name) === 'true';
  const access = new Set(
    clients.map((client) => isOn(accessSettingOf(client)))
  );
  if (access.size > 1) return undefined;
  const id = isOn('id.token.claim');
  return [
    ...(access.has(true) ? (['access_token'] as const) : []),
    ...(id ? (['id_token'] as const) : []),
    ...((
      config('userinfo.token.claim') === undefined
        ? id
        : isOn('userinfo.token.claim')
    )
      ? (['userinfo'] as const)
      : []),
  ];
}

/** Whether Keycloak writes the claim to its answer about a token too: as to the access token, by default. */
const isIntrospected = (config: Config): boolean =>
  (config('introspection.token.claim') ?? config('access.token.claim')) ===
  'true';

/** Whether every role of a person may be in the client's tokens. Keycloak's default follows consent. */
const hasFullScope = ({
  fullScopeAllowed,
  consentRequired,
}: KeycloakClient): boolean => fullScopeAllowed ?? consentRequired !== true;

/** The value of a hardcoded claim, as Keycloak reads it; `undefined` when it is none, so no claim. */
export function constantOf(text: string, type: string | undefined): unknown {
  switch (type) {
    case 'boolean':
      return text.toLowerCase() === 'true';
    case 'int':
    case 'long': {
      const value = /^[+-]?\d+$/.test(text) ? Number(text) : undefined;
      // Keycloak's `int` has 32 bits.
      return type === 'int' && value !== undefined && (value | 0) !== value
        ? undefined
        : value;
    }
    case 'JSON':
      try {
        return JSON.parse(text) ?? undefined;
      } catch {
        return undefined;
      }
    default:
      return text;
  }
}

/** A name QAuth takes for a mapper that Keycloak calls `name`: one line, and none of `taken`. */
export function mapperNameFor(
  name: string,
  taken: ReadonlySet<string>,
  secrets: readonly string[]
): string {
  const line = name.replace(/[\p{C}\p{Zl}\p{Zp}\s]+/gu, ' ').trim();
  // As one line it may hold a secret that a line break parts in the export.
  const isSecret = [name, line].some((text) => holdsSecret(text, secrets));
  const base = line === '' || isSecret ? 'mapper' : line;
  let unique = cut(base, MAX_NAME_LENGTH).trim();
  for (let count = 2; taken.has(unique); count += 1) {
    const suffix = ` (${count})`;
    unique = `${cut(base, MAX_NAME_LENGTH - suffix.length).trim()}${suffix}`;
  }
  return unique;
}

/** The conversion of the mappers of one realm. */
class MapperConversion {
  readonly #realm: KeycloakRealm;
  readonly #secrets: readonly string[];
  readonly #clients: ReadonlyMap<string, CarriedClient>;
  readonly #hasAttribute: (name: string) => boolean;
  readonly #fields = new ProfileFields();
  readonly #entries: MapperEntry[] = [];
  /** Whether the realm file has the group of the default roles, which every new account joins. */
  readonly #hasDefaultRoles: boolean;
  /** The names taken, by what the mapper is on. */
  readonly #names = new Map<string, Set<string>>();

  constructor(
    realm: KeycloakRealm,
    clients: readonly CarriedClient[],
    groups: readonly RealmFileGroup[],
    ofPeople: ReadonlySet<string>,
    secrets: readonly string[]
  ) {
    this.#realm = realm;
    this.#hasDefaultRoles = groups.some(
      ({ group }) => group === DEFAULT_ROLES_GROUP
    );
    this.#secrets = secrets;
    this.#clients = new Map(
      clients.map((client) => [client.entry.client_id, client])
    );
    this.#hasAttribute = attributesOf(realm, ofPeople);
  }

  get result(): ConvertedMappers {
    return { entries: this.#entries, fields: this.#fields };
  }

  /** The lines of the mappers of a client that `realm.json` holds. */
  client(carried: CarriedClient): ReportLine[] {
    const mappers = carried.client.protocolMappers;
    if (mappers === undefined) return [];
    if (mappers === null || mappers.length === 0)
      return [{ element: 'protocolMappers', ...OFF }];
    if (!signsPeopleIn(carried)) {
      return this.#each(mappers, 'protocolMappers', () => ({
        status: 'needs-operator',
        detail:
          'A mapper of QAuth writes to the tokens of people, and nobody signs in to this client: a token of the app itself gets no claim from one. What reads the token must know the app by its `client_id`.',
      }));
    }
    const attachment: Attachment = {
      to: { client_id: carried.entry.client_id },
      clients: [carried],
    };
    return this.#each(mappers, 'protocolMappers', (mapper) =>
      this.#convert(mapper, attachment)
    );
  }

  /** The lines of the mappers of a client scope. */
  scope({
    scope,
    element,
    fate,
    clients,
    ownMappers,
  }: ScopeOutcome): ReportLine[] {
    const mappers = scope.protocolMappers ?? [];
    const parent = `${element}.protocolMappers`;
    switch (fate) {
      case 'foreign':
        return [];
      case 'own':
        return this.#each(
          mappers.filter((mapper) => !isStock(mapper, ownMappers)),
          parent,
          () => ({
            status: 'needs-operator',
            detail:
              'A mapper of your own, or one of Keycloak’s that was changed, on a scope of Keycloak’s that does not carry over. If an app needs its claim, put it on a client or on another scope in Keycloak, and convert again.',
          })
        );
      case 'left-out':
        return this.#each(mappers, parent, () => ({
          status: 'dropped',
          detail: 'Its scope is not in realm.json.',
        }));
      case 'carried': {
        const forSome =
          scope.name === 'openid' &&
          [...this.#clients.values()].some(
            (client) => signsPeopleIn(client) && !clients.includes(client)
          );
        return this.#each(mappers, parent, (mapper) => {
          if (clients.length === 0) {
            return {
              status: 'dropped',
              detail: 'No client of realm.json has its scope.',
            };
          }
          if (forSome) return NOT_FOR_EVERYBODY;
          return this.#convert(mapper, { to: { scope: scope.name }, clients });
        });
      }
    }
  }

  #each(
    mappers: readonly KeycloakProtocolMapper[],
    parent: string,
    rule: (mapper: KeycloakProtocolMapper) => Finding
  ): ReportLine[] {
    return mappers.map((mapper, index) => {
      const type = filled(mapper.protocolMapper);
      return {
        element: elementNamed(parent, mapper.name ?? '', index, this.#secrets),
        ...(type === undefined ? {} : { value: type }),
        ...rule(mapper),
      };
    });
  }

  /** Convert `mapper`, and write what it becomes. */
  #convert(mapper: KeycloakProtocolMapper, attachment: Attachment): Finding {
    const outcome = this.#outcomeOf(mapper, attachment);
    if (!('definitions' in outcome)) return outcome.finding;

    const checked: {
      readonly definition: TokenMapper;
      readonly suffix?: string;
    }[] = [];
    for (const { definition, suffix } of outcome.definitions) {
      const texts = [JSON.stringify(definition), ...textsOf(definition)];
      if (texts.some((text) => holdsSecret(text, this.#secrets))) {
        return {
          status: 'needs-operator',
          detail:
            'It holds a secret, or a URL with a user name or a password, so it stays in the export. A token shows every claim to the app: check whether this one belongs there.',
        };
      }
      const check = checkTokenMapper(definition, {
        registeredResources: new Set(),
      });
      if (!check.ok) {
        const [problem] = check.problems;
        return {
          status: 'needs-operator',
          detail: `QAuth does not take it as it is: \`${problem?.path[0] ?? 'definition'}\` ${problem?.message ?? 'is not valid'}. Write another mapper in \`mappers\`, and change what reads the claim.`,
        };
      }
      if (tooLongToApprove({ definition }).length > 0) {
        return {
          status: 'needs-operator',
          detail:
            'It stays in the export: the server refuses an import with it, since an approver must be shown each value whole, and this one is too long for that. Write a mapper with a shorter value in `mappers`, or have the app read the value elsewhere.',
        };
      }
      checked.push({
        definition: check.mapper,
        ...(suffix === undefined ? {} : { suffix }),
      });
    }

    const key = JSON.stringify(attachment.to);
    const names = this.#names.get(key) ?? new Set<string>();
    if (names.size + checked.length > MAX_TOKEN_MAPPERS_PER_ATTACHMENT) {
      return {
        status: 'needs-operator',
        detail: `A client or a scope of QAuth has at most ${MAX_TOKEN_MAPPERS_PER_ATTACHMENT} mappers, and this one is beyond them.`,
      };
    }
    this.#names.set(key, names);
    for (const { definition, suffix } of checked) {
      const name = mapperNameFor(
        `${mapper.name ?? ''}${suffix ?? ''}`,
        names,
        this.#secrets
      );
      names.add(name);
      this.#entries.push({ ...attachment.to, name, definition });
      if (definition.type === 'attribute' && outcome.attribute !== undefined) {
        this.#fields.add(outcome.attribute, definition.attribute);
      }
    }
    return noted(outcome.finding, [
      'scope' in attachment.to &&
        systemScope(attachment.to.scope) !== undefined &&
        'Every client of the realm may ask for this scope, one that registers itself too.',
      isIntrospected((name) => filled(mapper.config?.[name])) &&
        'QAuth’s answer about a token (introspection) holds no claim of a mapper, so an API that asks there does not get it.',
    ]);
  }

  #outcomeOf(mapper: KeycloakProtocolMapper, attachment: Attachment): Outcome {
    const type = filled(mapper.protocolMapper) ?? '';
    const config: Config = (name) => filled(mapper.config?.[name]);
    if (isScript(type)) return { finding: SCRIPT };
    const other = OTHER_MAPPERS.get(type);
    if (other !== undefined) return { finding: other };

    const tokens = tokensOf(config, attachment.clients);
    if (type === 'oidc-address-mapper') return this.#address(config, tokens);
    const rule = this.#ruleFor(type);
    const isAudience = type === 'oidc-audience-mapper';
    if (rule === undefined && !isAudience) return { finding: UNKNOWN_MAPPER };
    if (tokens?.length === 0) {
      return isIntrospected(config)
        ? left(
            'unsupported',
            'Keycloak writes it only in its answer about a token (introspection), and no mapper of QAuth writes there. No issue adds it.'
          )
        : left('dropped', 'It writes to no token in Keycloak either.');
    }
    if (rule === undefined) return this.#audience(config, tokens);

    const claim = claimPathOf(config('claim.name') ?? '');
    const [top] = claim;
    if (top === undefined) return { finding: WRITES_NOTHING };
    if (foldClaimName(top) === foldClaimName('phone_number_verified')) {
      return { finding: NO_VERIFIED_PHONE };
    }
    // Keycloak writes no `session_state` for a mapper either.
    if (isReservedClaim(top) || top === 'session_state')
      return { finding: KEEPS_CLAIM };
    if (tokens === undefined) return { finding: SOME_ACCESS_TOKENS };
    return rule({ mapper, claim, tokens, config, attachment });
  }

  /** The rule for a mapper of one of the types QAuth has, by its type in Keycloak. */
  #ruleFor(type: string): ((source: ClaimSource) => Outcome) | undefined {
    switch (type) {
      case 'oidc-usermodel-attribute-mapper':
        return (source) =>
          this.#attribute(source, source.config('user.attribute'));
      case 'oidc-usermodel-property-mapper':
        return (source) => this.#property(source);
      case 'oidc-group-membership-mapper':
        return (source) => this.#group(source);
      case 'oidc-usermodel-realm-role-mapper':
        return (source) => this.#realmRoles(source);
      case 'oidc-usermodel-client-role-mapper':
        return (source) => this.#clientRoles(source);
      case 'oidc-hardcoded-claim-mapper':
        return (source) => this.#constant(source);
      default:
        return undefined;
    }
  }

  #property(source: ClaimSource): Outcome {
    const property = lowerFirst(source.config('user.attribute') ?? '');
    if (property === '') return { finding: WRITES_NOTHING };
    if (PERSON.has(property) || NAME_PARTS.has(property))
      return this.#attribute(source, property);
    return left(
      'needs-operator',
      'It copies something Keycloak keeps of a person that no mapper of QAuth reads. Check whether the app needs it.',
      { value: property }
    );
  }

  #attribute(source: ClaimSource, attribute: string | undefined): Outcome {
    if (attribute === undefined) return { finding: WRITES_NOTHING };
    const { mapper, claim, tokens, config, attachment } = source;
    const value = { value: attribute };
    const person = PERSON.get(attribute);
    // An attribute may be called `id`. The id of a person is only read as a property.
    if (
      person !== undefined &&
      !(attribute === 'id' && this.#hasAttribute('id'))
    ) {
      return left('needs-operator', person, value);
    }
    if (
      'scope' in attachment.to &&
      STOCK_ATTRIBUTES.get(mapper.name ?? '') === attribute &&
      !this.#hasAttribute(attribute)
    ) {
      return { finding: { ...UNDECLARED, ...value } };
    }
    if (holdsSecret(attribute, this.#secrets)) {
      return left(
        'needs-operator',
        'The name of its attribute holds a secret, or a URL with a user name or a password, so it stays in the export.'
      );
    }
    const type = config('jsonType.label');
    const isList = config('multivalued') === 'true';
    if (isList || (type !== undefined && type !== 'String')) {
      return left(
        'needs-operator',
        `Keycloak writes ${isList ? 'a list' : 'a number, a boolean or an object'} here, and a field of a QAuth profile holds one text, which the app may not read as it should. If it can take a text, add the field to \`policies.userProfile.fields\` and an \`attribute\` mapper to \`mappers\`.`,
        value
      );
    }
    const field = this.#fields.nameFor(attribute);
    if ('problem' in field) {
      return left(
        'needs-operator',
        `${field.problem} Add a field of another name to \`policies.userProfile.fields\`, and an \`attribute\` mapper that reads it to \`mappers\`.`,
        value
      );
    }
    const target = elementOf('policies.userProfile.fields', field.name);
    return {
      attribute,
      definitions: [
        {
          definition: {
            type: 'attribute',
            claim,
            tokens: [...tokens],
            attribute: field.name,
          },
        },
      ],
      finding: NAME_PARTS.has(attribute)
        ? {
            status: 'needs-operator',
            ...value,
            target,
            detail:
              'An `attribute` mapper, which reads this profile field: realm.json adds it, empty. QAuth keeps the parts of a name apart, for its claim `name`, and no mapper reads those. Fill the field when you import the people, or have the app read `name`.',
          }
        : {
            status: 'changed',
            ...value,
            target,
            detail:
              'An `attribute` mapper, which reads this profile field: realm.json adds it, and only an admin edits it. It reads the person’s own value alone: Keycloak takes one of their groups when they have none.',
          },
    };
  }

  #address(
    config: Config,
    tokens: readonly TokenTarget[] | undefined
  ): Outcome {
    const parts = ADDRESS_PARTS.map(
      (part) => config(`user.attribute.${part}`) ?? part
    );
    if (
      tokens?.length === 0 ||
      !parts.some((part) => this.#hasAttribute(part))
    ) {
      return { finding: UNDECLARED };
    }
    return left(
      'needs-operator',
      'QAuth has no mapper for a whole address. For each part of it, add a field to `policies.userProfile.fields`, and an `attribute` mapper with a claim such as `["address", "locality"]` to `mappers`.'
    );
  }

  #group({ claim, tokens, config }: ClaimSource): Outcome {
    const isPath = config('full.path') === 'true';
    // An export without the member does not say.
    const groups = this.#realm.groups;
    const isNested =
      groups === undefined ||
      (groups ?? []).some((group) => (group.subGroups ?? []).length > 0);
    const finding: Pick<Finding, 'status' | 'detail'> = isNested
      ? {
          status: 'needs-operator',
          detail: `A \`group\` mapper, which writes each group by its name in QAuth: its path, with \`:\` for each \`/\`. Keycloak writes \`${isPath ? '/staff/admins' : 'admins'}\` here where QAuth writes \`staff:admins\`, so what reads the claim must learn the new names. Keycloak writes only the groups a person was put in. In QAuth a person in \`staff:admins\` is in \`staff\` too, and the claim has both, so what lets in \`staff\` lets in everybody in a group within it. Check that before the import.`,
        }
      : isPath
        ? {
            status: 'changed',
            detail:
              'A `group` mapper, which writes each group by its name in QAuth. Keycloak writes `/staff` here where QAuth writes `staff`, so what reads the claim must learn the new names.',
          }
        : {
            status: 'mapped',
            detail:
              'A `group` mapper, which writes each group by its name in QAuth.',
          };
    return {
      definitions: [
        { definition: { type: 'group', claim, tokens: [...tokens] } },
      ],
      finding: noted({ ...finding, target: TARGET }, [
        this.#hasDefaultRoles &&
          `The claim also has \`${DEFAULT_ROLES_GROUP}\`, the group of the default roles, which Keycloak has not: every new account is in it.`,
      ]),
    };
  }

  /** Why the roles of `source` are not the list of plain names a `role` mapper writes, if they are not. */
  #roleProblem(
    source: ClaimSource,
    prefix: string | undefined,
    ofClient?: string
  ): string | undefined {
    const { attachment, config } = source;
    const type = config('jsonType.label');
    const add = 'add a `role` mapper to `mappers`';
    if (prefix !== undefined) {
      return `Keycloak puts a text before the name of each role, and QAuth writes the name alone. If what reads the claim can take that, ${add}.`;
    }
    if (config('multivalued') !== 'true') {
      return `Keycloak writes one role here, as a text, whichever comes first, and QAuth writes a list of them all. If what reads the claim can take a list, ${add}.`;
    }
    if (type !== undefined && type !== 'String') {
      return `Keycloak does not write the names of the roles as texts here, and QAuth does. If what reads the claim can take that, ${add}.`;
    }
    // Keycloak never keeps a client's own roles from it.
    const isKept = attachment.clients.some(
      ({ client }) => !hasFullScope(client) && client.clientId !== ofClient
    );
    return isKept
      ? `Keycloak writes only the roles in the scope of the client here, since \`fullScopeAllowed\` is off, and QAuth writes every role of the person. If the app may see them all, ${add}.`
      : undefined;
  }

  #realmRoles(source: ClaimSource): Outcome {
    const prefix = source.config('usermodel.realmRoleMapping.rolePrefix');
    const problem = this.#roleProblem(source, prefix);
    if (problem !== undefined) return left('needs-operator', problem);
    const { claim, tokens } = source;
    return {
      definitions: [
        { definition: { type: 'role', claim, tokens: [...tokens] } },
      ],
      finding: {
        status: 'changed',
        target: TARGET,
        detail:
          'A `role` mapper, which writes the realm roles of the person, as a list. Keycloak’s own, such as `offline_access`, are no longer among them.',
      },
    };
  }

  #clientRoles(source: ClaimSource): Outcome {
    const { config, claim, tokens } = source;
    const clientId = config('usermodel.clientRoleMapping.clientId');
    const problem = this.#roleProblem(
      source,
      config('usermodel.clientRoleMapping.rolePrefix'),
      clientId
    );
    if (problem !== undefined) return left('needs-operator', problem);
    const roleOf = (client: string) => ({
      definition: {
        type: 'role' as const,
        // Keycloak escapes the dots of the `client_id`, so it is one name, or a part of one.
        claim: claim.map((part) =>
          part.replaceAll('${client_id}', () => client)
        ),
        tokens: [...tokens],
        client,
      },
    });
    if (clientId !== undefined) {
      if (!this.#clients.has(clientId)) {
        return left(
          'needs-operator',
          'It writes the roles of a client that is not in realm.json, and QAuth has a role only of a client it holds. Make them realm roles, or roles of a client in realm.json, and add a `role` mapper to `mappers`.',
          { value: clientId }
        );
      }
      return {
        definitions: [roleOf(clientId)],
        finding: {
          status: 'mapped',
          value: clientId,
          target: TARGET,
          detail:
            'A `role` mapper, which writes the person’s roles of this client, as a list.',
        },
      };
    }
    const withRoles = [...this.#clients.keys()].filter(
      (client) => (this.#realm.roles?.client?.[client] ?? []).length > 0
    );
    if (withRoles.length === 0) {
      return left(
        'dropped',
        'It writes the roles of every client, and none in realm.json has one.'
      );
    }
    return {
      definitions: withRoles.map((client) => ({
        ...roleOf(client),
        suffix: ` (${client})`,
      })),
      finding: {
        status: 'changed',
        target: TARGET,
        detail:
          'A `role` mapper for each client of realm.json that has roles. The roles of any other client, and of Keycloak’s own, are no longer in the claim, and a client you add later needs a mapper of its own.',
      },
    };
  }

  #audience(
    config: Config,
    tokens: readonly TokenTarget[] | undefined
  ): Outcome {
    const client = config('included.client.audience');
    const audience = client ?? config('included.custom.audience');
    if (audience === undefined) return { finding: WRITES_NOTHING };
    if (tokens?.includes('access_token') === false) {
      return left(
        'dropped',
        'An ID token of QAuth is for the app alone, so it has no other `aud`.',
        {
          value: audience,
        }
      );
    }
    return left(
      'needs-operator',
      'QAuth adds only an API that the realm registers, by its URI and with its scopes, which the export does not hold. Register the API in `resources` of realm.json, then add an `audience` mapper with its URI to `mappers`, or have the app name the API in its request (`resource`). The API must then take that URI as the `aud`.',
      { value: audience }
    );
  }

  #constant({ mapper, claim, tokens, config }: ClaimSource): Outcome {
    // A blank text is a value too.
    const text = mapper.config?.['claim.value'];
    const value =
      text === undefined || text === null
        ? undefined
        : constantOf(text, config('jsonType.label'));
    if (value === undefined) return { finding: WRITES_NOTHING };
    if (typeof value === 'number' && !Number.isSafeInteger(value)) {
      return left(
        'needs-operator',
        'Its number is too large for JSON to hold exactly. Write it as a text in a `constant` mapper, if what reads the claim can take that.'
      );
    }
    return {
      definitions: [
        {
          definition: {
            type: 'constant',
            claim,
            tokens: [...tokens],
            value: value as ConstantValue,
          },
        },
      ],
      finding: {
        status: 'mapped',
        target: TARGET,
        detail: 'A `constant` mapper, with the same value.',
      },
    };
  }
}

/**
 * Convert the mappers of `clients` and of the client scopes, with their lines.
 * `groups` are the ones of the realm file, and `known.ofPeople` names the
 * attributes that people of the export have.
 */
export function convertMappers(
  realm: KeycloakRealm,
  clients: readonly ConvertedClient[],
  scopes: readonly ScopeOutcome[],
  groups: readonly RealmFileGroup[],
  ledger: Ledger,
  known: {
    readonly ofPeople: ReadonlySet<string>;
    readonly secrets: readonly string[];
  }
): ConvertedMappers {
  const carried = clients.filter(isCarried);
  const conversion = new MapperConversion(
    realm,
    carried,
    groups,
    known.ofPeople,
    known.secrets
  );
  for (const client of carried)
    client.lines.addAll('protocolMappers', conversion.client(client));
  for (const scope of scopes)
    ledger.addAll('clientScopes', conversion.scope(scope));
  return conversion.result;
}
