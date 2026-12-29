import type { RealmFileGroup, RealmFileRole } from '@qauth-labs/realm-file';
import {
  GROUP_ATTRIBUTES_MAX,
  GROUP_ROLES_MAX,
  groupAttributesSchema,
  groupNameSchema,
  ROLE_DESCRIPTION_MAX_LENGTH,
  ROLE_NAME_MAX_LENGTH,
  roleDescriptionSchema,
} from '@qauth-labs/shared-validation';

import { CliError } from '../../../errors';
import type {
  KeycloakGroup,
  KeycloakRealm,
  KeycloakUser,
} from './export-model';
import type { ClientLines } from './realm-elements';
import { elementOf, type Finding } from './report';
import {
  referencesOf,
  type RoleClients,
  type RoleExpansion,
  RoleGraph,
  type RoleReference,
  shownRole,
} from './role-graph';
import { isOff, type Ledger, OFF, UNKNOWN_MEMBER } from './rules';
import {
  cut,
  filled,
  fitsApprovalLine,
  HOLDS_SECRET,
  holdsSecret,
} from './values';

/**
 * A realm's roles and groups (#1338) as the realm file's `roles` and
 * `groups`. Two things QAuth has not (ADR-020 §2 D) are taken apart, so that
 * everyone keeps the roles they have in Keycloak:
 *
 * - A composite role is a plain role, and what carries it carries every role
 *   it reaches as well.
 * - A group of Keycloak's tree is a flat group, named by its path, and who is
 *   in it is in every group on that path. A QAuth name holds no `/`, so
 *   `/staff/admins` is named `staff:admins`.
 *
 * Keycloak's default role stands for the default ones, and QAuth's defaults
 * are groups, so it becomes the default group {@link DEFAULT_ROLES_GROUP}.
 */

/** The default group that carries the default roles. */
export const DEFAULT_ROLES_GROUP = 'default-roles';

/** What stands between the names of a path in a group's name. */
const PATH_SEPARATOR = ':';

/** The groups and the roles an account gets: the ones to assign in QAuth. */
export interface Assignments {
  readonly groups: readonly string[];
  readonly roles: readonly RoleReference[];
}

/** The realm's roles and groups, converted. */
export interface ConvertedAccess {
  /** `undefined` when the export says nothing of roles: a file that leaves them out changes none. */
  readonly roles: RealmFileRole[] | undefined;
  readonly groups: RealmFileGroup[] | undefined;
  /**
   * What `user` gets in QAuth, for the import of the users (#1341, #1343):
   * the default roles through their group, composites with all they reach, and
   * every group on the path of each of the user's groups. A new account joins
   * the default groups by itself, so one that is not to be in them leaves them.
   *
   * Say `federated` of one of the export's `federatedUsers`. Keycloak gives
   * each of them the default roles and groups whenever it reads them, and
   * exports only what they have besides.
   */
  readonly assignmentsOf: (
    user: Pick<KeycloakUser, 'realmRoles' | 'clientRoles' | 'groups'>,
    options?: { readonly federated?: boolean }
  ) => Assignments;
}

const SAME = 'The same in QAuth.';

/** Said of each default group, since the database joins every new account to it, whoever makes the account. */
const JOINED_BY_ALL =
  'Every account made after the import joins it, an imported one too, whether or not the person has its roles in Keycloak.';

const ADMIN_RIGHTS =
  'It gives the right to administer Keycloak. Give QAuth’s admins their roles in its admin console.';

const BAD_ROLE_NAME =
  'QAuth takes a role name of up to 100 letters, digits, `.`, `_`, `:` and `-`, which starts with a letter or a digit. Rename the role in Keycloak, and in the apps that check it, and convert again. Until then nobody gets it.';

const BAD_GROUP_NAME =
  'QAuth takes a group name of letters, digits, `.`, `_`, `:` and `-`, in words with one space between them. Rename the group in Keycloak, and in the apps that check it, and convert again. Until then nobody in it, or in a group below it, gets its roles.';

const SAME_NAME = `Another group comes to the same name in QAuth, since a \`${PATH_SEPARATOR}\` stands for each \`/\` of a path and \`${DEFAULT_ROLES_GROUP}\` is the group of the default roles. To be in one would be to be in both, so neither is guessed: rename this one in Keycloak and convert again. Until then nobody gets its roles.`;

const TOO_MANY_ROLES = `With each composite taken apart it carries more than ${GROUP_ROLES_MAX} roles, the most a QAuth group takes. Split it in Keycloak and convert again. Until then nobody gets its roles.`;

/** The values of a group, beside its description, that an import may be refused for, and what to do about each. */
const TOO_LONG_TO_APPROVE = Object.freeze({
  attributes:
    'Shorten its attributes in realm.json, or leave out the ones no app needs.',
  roles:
    'Leave out some of its roles in realm.json, and give the group those in QAuth’s admin console after the import.',
});

/** An attribute whose name says that it is a secret. A group's attributes are anyone's words, so the name is all there is to go by. */
const SECRET_NAME =
  /secret|passw(?:or)?d|passphrase|pwd|credential|token|(?:api|private|access|signing|encryption|client|ssh|master|shared)[-_.: ]?key|(?:^|[-_.: ])(?:pat|pin)(?:$|[-_.: ])/i;

/** The members of the representations whose line, or whose value in `realm.json`, accounts for them. */
const KNOWN = Object.freeze({
  roles: ['realm', 'client'],
  role: [
    ...[
      'id',
      'name',
      'description',
      'scopeParamRequired',
      'composite',
      'composites',
    ],
    ...['clientRole', 'containerId', 'attributes'],
  ],
  composites: ['realm', 'client'],
  group: [
    ...[
      'id',
      'name',
      'description',
      'path',
      'parentId',
      'subGroupCount',
      'subGroups',
    ],
    ...['attributes', 'realmRoles', 'clientRoles', 'access'],
  ],
} as const);

/** Records what became of `<element><suffix>`. */
type AddLine = (finding: Finding, suffix?: string) => void;

/** A line for each member of `object` that Keycloak 24 to 26 does not write, unless it is not set. */
function unknownMembers(
  object: object,
  known: readonly string[],
  add: AddLine
): void {
  for (const [member, value] of Object.entries(object)) {
    if (!known.includes(member) && !isOff(value))
      add(UNKNOWN_MEMBER, `.${member}`);
  }
}

/** A description as QAuth takes one, a single line, with a line of the report when it is not the export's. */
function descriptionOf(
  text: string | null | undefined,
  secrets: readonly string[],
  add: AddLine
): { description?: string } {
  const given = filled(text);
  if (given === undefined) return {};
  const description = cut(
    given.trim().replace(/\s+/g, ' '),
    ROLE_DESCRIPTION_MAX_LENGTH
  ).trimEnd();
  // As one line it may hold a secret that a line break parts in the export.
  if ([given, description].some((written) => holdsSecret(written, secrets))) {
    add({ status: 'dropped', detail: HOLDS_SECRET }, '.description');
    return {};
  }
  if (!roleDescriptionSchema.safeParse(description).success) {
    add(
      {
        status: 'dropped',
        detail: 'It holds characters that show as nothing.',
      },
      '.description'
    );
    return {};
  }
  const refused = !fitsApprovalLine(
    `description: ${JSON.stringify(description)}`
  );
  if (refused || description !== given) {
    add(
      {
        status: refused ? 'needs-operator' : 'changed',
        detail: [
          ...(refused
            ? [
                'The server refuses an import that needs an approval with it, since an approver must be shown each value whole and this one is too long for that. Shorten it in realm.json.',
              ]
            : []),
          ...(description === given
            ? []
            : [
                `Written as one line of at most ${ROLE_DESCRIPTION_MAX_LENGTH} characters.`,
              ]),
        ].join(' '),
      },
      '.description'
    );
  }
  return { description };
}

/** What is said of the roles of an `expansion` that nobody gets, if there are any. */
function missingRoles({ admin, left }: RoleExpansion): Finding | undefined {
  if (admin.length + left.length === 0) return undefined;
  return {
    status: 'needs-operator',
    value: [...admin, ...left].map(shownRole).join(', '),
    detail: [
      'These roles come with it in Keycloak and are not in realm.json.',
      ...(admin.length > 0
        ? [
            'The ones of Keycloak’s own clients, or of its admins, give the right to administer Keycloak: give QAuth’s admins their roles in its admin console.',
          ]
        : []),
      ...(left.length > 0
        ? [
            'The line of each other role says why, unless the export does not hold it.',
          ]
        : []),
    ].join(' '),
  };
}

const byName = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The roles a group carries, as the realm file names them. */
const carriedRoles = ({ carried }: RoleExpansion): RoleReference[] =>
  carried
    .map((reference) => ({ ...reference }))
    .sort((a, b) => byName(shownRole(a), shownRole(b)));

/**
 * Why the server refuses an import with `entry` in it, if it does. A change of
 * a group needs an approval, which shows the approver each value whole.
 */
function approvalProblems(entry: RealmFileGroup): string[] {
  const long = (['attributes', 'roles'] as const).filter(
    (member) =>
      entry[member] !== undefined &&
      !fitsApprovalLine(`${member}: ${JSON.stringify(entry[member])}`)
  );
  return long.length === 0
    ? []
    : [
        'The server refuses an import with this group as it is, since an approver must be shown each value whole and it holds one too long for that.',
        ...long.map((member) => TOO_LONG_TO_APPROVE[member]),
      ];
}

/** Where the rules read the realm and record their lines. */
interface Context {
  readonly realm: KeycloakRealm;
  readonly ledger: Ledger;
  readonly clients: ClientLines;
  readonly graph: RoleGraph;
  readonly converted: ReadonlySet<string>;
  readonly secrets: readonly string[];
}

/** What became of the role `reference`. */
function roleFinding(
  { graph, clients, converted }: Context,
  reference: RoleReference
): Finding {
  const { role, client_id } = reference;
  switch (graph.fateOf(reference)) {
    case 'own':
      if (client_id !== undefined)
        return { status: 'dropped', detail: 'Keycloak’s own.' };
      if (role === graph.defaultRole) {
        return {
          status: 'dropped',
          detail: 'It stands for the default roles: see `defaultRole`.',
        };
      }
      return {
        status: 'dropped',
        detail:
          role === 'offline_access'
            ? 'Keycloak’s own. QAuth has no offline sessions.'
            : 'Keycloak’s own. QAuth has no user-managed access (UMA).',
      };
    case 'admin':
      return { status: 'dropped', detail: ADMIN_RIGHTS };
    case 'left':
      if (client_id === undefined || converted.has(client_id)) {
        return { status: 'needs-operator', detail: BAD_ROLE_NAME };
      }
      return {
        status: 'needs-operator',
        detail: clients.has(client_id)
          ? 'A client role needs its client, and this one is not in realm.json. Make the client one QAuth takes, or make this a realm role, in Keycloak and convert again. Until then nobody gets it.'
          : 'A client role needs its client, which the export does not hold. Until it does, nobody gets the role.',
      };
    case 'carried': {
      const inner = referencesOf(graph.find(reference)?.composites ?? {});
      if (inner.length === 0)
        return { status: 'mapped', target: 'roles', detail: SAME };
      const reached = carriedRoles(graph.expand(inner))
        .map(shownRole)
        .join(', ');
      return {
        status: 'changed',
        target: 'roles',
        ...(reached === '' ? {} : { value: reached }),
        detail:
          'QAuth has no composite roles, so this is a plain role. Whatever has it in Keycloak gets the roles within it too, each on its own. Who gets it later in QAuth gets this role alone.',
      };
    }
  }
}

/** The entry of a role in `roles`, with its lines; `undefined` when it is not carried over. */
function roleEntry(
  context: Context,
  reference: RoleReference
): RealmFileRole | undefined {
  const { ledger, clients, graph, secrets } = context;
  const { role: name, client_id } = reference;
  const add: AddLine = (finding, suffix = '') => {
    if (client_id === undefined) {
      ledger.add(
        'roles',
        finding,
        `${elementOf('roles.realm', name)}${suffix}`
      );
    } else if (
      !clients.add(client_id, {
        element: elementOf('roles', name) + suffix,
        ...finding,
      })
    ) {
      const element = elementOf(elementOf('roles.client', client_id), name);
      ledger.add('roles', finding, `${element}${suffix}`);
    }
  };
  add(roleFinding(context, reference));
  const role = graph.find(reference);
  if (role === undefined || graph.fateOf(reference) !== 'carried')
    return undefined;
  const inner = referencesOf(role.composites ?? {});
  const missing = missingRoles(graph.expand(inner));
  if (missing !== undefined) add(missing, '.composites');
  if (!isOff(role.attributes)) {
    add(
      { status: 'dropped', detail: 'QAuth’s roles have no attributes.' },
      '.attributes'
    );
  }
  unknownMembers(role, KNOWN.role, add);
  unknownMembers(
    role.composites ?? {},
    KNOWN.composites,
    (finding, suffix = '') => add(finding, `.composites${suffix}`)
  );
  return { ...reference, ...descriptionOf(role.description, secrets, add) };
}

function convertRoles(context: Context): RealmFileRole[] | undefined {
  const { realm, ledger } = context;
  const { roles } = realm;
  if (roles === undefined) return undefined;
  if (isOff(roles)) {
    ledger.add('roles', OFF);
    return undefined;
  }
  ledger.claim('roles');
  unknownMembers(roles ?? {}, KNOWN.roles, (finding, suffix = '') =>
    ledger.add('roles', finding, `roles${suffix}`)
  );
  const references: RoleReference[] = [
    ...(roles?.realm ?? []).map(({ name }) => ({ role: name })),
    ...Object.entries(roles?.client ?? {}).flatMap(([client_id, list]) =>
      list.map(({ name }) => ({ role: name, client_id }))
    ),
  ];
  return references.flatMap((reference) => roleEntry(context, reference) ?? []);
}

/** The default role as the default group {@link DEFAULT_ROLES_GROUP}; `undefined` when there is none to make. */
function defaultRolesGroup({
  realm,
  ledger,
  graph,
}: Context): RealmFileGroup | undefined {
  const role = graph.find({ role: graph.defaultRole });
  if (role === undefined) {
    if (realm.defaultRole !== undefined) {
      ledger.add(
        'defaultRole',
        isOff(realm.defaultRole)
          ? OFF
          : {
              status: 'needs-operator',
              detail:
                'The roles every new account gets. The export does not say which they are: export the realm again with its groups and roles.',
            }
      );
    }
    return undefined;
  }
  const expansion = graph.expand(referencesOf(role.composites ?? {}));
  const roles = carriedRoles(expansion);
  const missing = missingRoles(expansion);
  if (roles.length > GROUP_ROLES_MAX) {
    ledger.add('defaultRole', {
      status: 'needs-operator',
      detail: TOO_MANY_ROLES,
    });
    return undefined;
  }
  const entry: RealmFileGroup = {
    group: DEFAULT_ROLES_GROUP,
    description: 'The default roles of the realm in Keycloak.',
    default: true,
    ...(roles.length === 0 ? {} : { roles }),
  };
  const problems = approvalProblems(entry);
  ledger.add('defaultRole', {
    status: problems.length > 0 ? 'needs-operator' : 'changed',
    value: graph.defaultRole,
    target: elementOf('groups', DEFAULT_ROLES_GROUP),
    detail: [
      ...problems,
      `QAuth’s defaults are groups, so the default roles are the ones of the default group \`${DEFAULT_ROLES_GROUP}\`.`,
      JOINED_BY_ALL,
    ].join(' '),
  });
  if (missing !== undefined)
    ledger.add('defaultRole', missing, 'defaultRole.composites');
  return entry;
}

/** A group of Keycloak's tree. */
interface GroupNode {
  readonly group: KeycloakGroup;
  /** `/staff/admins`: how the report and Keycloak name it. */
  readonly path: string;
  /** `staff:admins`: its name in QAuth. */
  readonly name: string;
  /** The groups it is in, the outermost first. */
  readonly above: readonly GroupNode[];
}

/** Every group of a tree, each before the ones in it. */
function nodesOf(
  groups: readonly KeycloakGroup[],
  above: readonly GroupNode[]
): GroupNode[] {
  if (new Set(groups.map((group) => group.name)).size < groups.length) {
    throw new CliError(
      'The export lists a group twice, which Keycloak never writes: export the realm again.'
    );
  }
  return groups.flatMap((group) => {
    const names = [...above.map((node) => node.group.name), group.name];
    const node = {
      group,
      path: `/${names.join('/')}`,
      name: names.join(PATH_SEPARATOR),
      above,
    };
    return [node, ...nodesOf(group.subGroups ?? [], [...above, node])];
  });
}

/** Why the name of `node` is none QAuth takes, if it is not. Each name of the path is checked, then the whole. */
function nameProblem({ name, group, above }: GroupNode): string | undefined {
  const taken = ({ group }: Pick<GroupNode, 'group'>): boolean =>
    groupNameSchema.safeParse(group.name).success;
  if (!taken({ group })) return BAD_GROUP_NAME;
  if (!above.every(taken)) {
    return 'Its path holds the name of a group above it, which QAuth does not take: see the line of that group. Until then nobody gets its roles.';
  }
  return groupNameSchema.safeParse(name).success
    ? undefined
    : `It is named by its path, which is longer than the ${ROLE_NAME_MAX_LENGTH} characters a QAuth group’s name takes. Shorten the names on it in Keycloak and convert again. Until then nobody gets its roles.`;
}

/** The attributes of a group that QAuth takes, with a line for each. */
function attributesOf(
  { attributes }: KeycloakGroup,
  secrets: readonly string[],
  add: AddLine
): { attributes?: Record<string, string> } {
  const kept: [name: string, value: string][] = [];
  const problemOf = (
    name: string,
    values: readonly string[]
  ): Finding | undefined => {
    const ask = (detail: string): Finding => ({
      status: 'needs-operator',
      detail,
    });
    if (values.length === 0) return OFF;
    if (SECRET_NAME.test(name)) {
      return ask(
        'Its name says that it is a secret, so it stays in the export. An attribute is no place for one: everyone who reads the group sees it, and a mapper can put it in a token.'
      );
    }
    if (values.some((value) => holdsSecret(value, secrets)))
      return ask(HOLDS_SECRET);
    if (values.length > 1) {
      return ask(
        'It has several values, and QAuth keeps one for each name. Write the one your apps need in the group’s `attributes` in realm.json.'
      );
    }
    if (!groupAttributesSchema.safeParse({ [name]: values[0] }).success) {
      return ask(
        'QAuth takes a name of a letter and then up to 63 letters, digits, `.`, `_`, `:` and `-`, and a value of one line of up to 255 characters. Write the attribute that way in realm.json if your apps need it.'
      );
    }
    return kept.length < GROUP_ATTRIBUTES_MAX
      ? undefined
      : ask(
          `A QAuth group has at most ${GROUP_ATTRIBUTES_MAX} attributes, and it has them.`
        );
  };
  for (const [name, list] of Object.entries(attributes ?? {})) {
    const values = (list ?? []).filter((value) => value !== null);
    const problem = problemOf(name, values);
    if (problem === undefined) kept.push([name, values[0] ?? '']);
    add(
      problem ?? {
        status: 'mapped',
        target: 'groups',
        detail: `${SAME} See that it is no secret: everyone who reads the group sees it.`,
      },
      `.${elementOf('attributes', name)}`
    );
  }
  return kept.length === 0 ? {} : { attributes: Object.fromEntries(kept) };
}

/** The realm's groups, found by the paths that the default groups and the users name them with. */
class Groups {
  readonly nodes: readonly GroupNode[];
  /** `null` for a path that is two groups', since a name may hold a `/`: nobody is put in either by it. */
  readonly #byPath = new Map<string, GroupNode | null>();
  /** Those every new account joins: the default ones, and each group above one. */
  readonly #defaults = new Set<GroupNode>();
  /** How many groups come to each name in QAuth, the group of the default roles among them. */
  readonly #named = new Map<string, number>([[DEFAULT_ROLES_GROUP, 1]]);

  constructor(realm: KeycloakRealm) {
    this.nodes = nodesOf(realm.groups ?? [], []);
    for (const { name } of this.nodes)
      this.#named.set(name, (this.#named.get(name) ?? 0) + 1);
    for (const node of this.nodes) {
      const path = node.group.path ?? node.path;
      this.#byPath.set(path, this.#byPath.has(path) ? null : node);
    }
    for (const path of realm.defaultGroups ?? []) {
      for (const node of this.on(path)) this.#defaults.add(node);
    }
  }

  find(path: string): GroupNode | undefined {
    return this.#byPath.get(path) ?? undefined;
  }

  /** The group at `path` and every group above it: being in it is being in them all. */
  on(path: string): readonly GroupNode[] {
    const node = this.find(path);
    return node === undefined ? [] : [...node.above, node];
  }

  /** Whether no other group comes to the name of `node`: only then is it one group's in QAuth. */
  isNamedAlone({ name }: GroupNode): boolean {
    return this.#named.get(name) === 1;
  }

  isDefault(node: GroupNode): boolean {
    return this.#defaults.has(node);
  }
}

/** The paths of the groups above `node` that are not in `carried`, for a line's value; `undefined` for none. */
function lostAbove(
  node: GroupNode,
  carried: ReadonlySet<GroupNode>
): string | undefined {
  const lost = node.above.filter((other) => !carried.has(other));
  return lost.length === 0
    ? undefined
    : lost.map(({ path }) => path).join(', ');
}

/**
 * The entry of a group in `groups`, with its lines; `undefined` when it is not
 * carried over. `carried` has those of the groups above it that are.
 */
function groupEntry(
  { ledger, graph, secrets }: Context,
  groups: Groups,
  node: GroupNode,
  carried: ReadonlySet<GroupNode>
): RealmFileGroup | undefined {
  const { group, path, name, above } = node;
  const add: AddLine = (finding, suffix = '') =>
    ledger.add('groups', finding, `${elementOf('groups', path)}${suffix}`);
  const expansion = graph.expand(
    referencesOf({ realm: group.realmRoles, client: group.clientRoles })
  );
  const roles = carriedRoles(expansion);
  const problem =
    nameProblem(node) ??
    (groups.isNamedAlone(node) ? undefined : SAME_NAME) ??
    (roles.length > GROUP_ROLES_MAX ? TOO_MANY_ROLES : undefined);
  if (problem !== undefined) {
    add({ status: 'needs-operator', detail: problem });
    return undefined;
  }

  // The lines of its members, which follow its own.
  const lines: [finding: Finding, suffix: string][] = [];
  const addLater: AddLine = (finding, suffix = '') =>
    void lines.push([finding, suffix]);
  const entry: RealmFileGroup = {
    group: name,
    ...descriptionOf(group.description, secrets, addLater),
    ...(groups.isDefault(node) ? { default: true } : {}),
    ...attributesOf(group, secrets, addLater),
    ...(roles.length === 0 ? {} : { roles }),
  };
  const lost = lostAbove(node, carried);
  const problems = [
    ...(lost === undefined
      ? []
      : [
          'A group above it is not in realm.json, so whoever is in it does not get the roles of that one: see its line.',
        ]),
    ...approvalProblems(entry),
  ];
  const hasBelow = (group.subGroups ?? []).length > 0;
  add({
    status: problems.length > 0 ? 'needs-operator' : 'changed',
    ...(lost === undefined ? {} : { value: lost }),
    target: elementOf('groups', name),
    detail: [
      ...problems,
      ...(above.length > 0
        ? [
            `QAuth’s groups are flat, and this one is named by its path, with a \`${PATH_SEPARATOR}\` for each \`/\`.`,
          ]
        : []),
      ...(above.length > 0 && lost === undefined
        ? [
            'Whoever is in it is in each group above it too, so they keep the roles they have.',
          ]
        : []),
      ...(hasBelow
        ? [
            'Whoever is in a group below it is in it too, so they keep the roles they have.',
          ]
        : []),
      'Keycloak puts the path of a group in tokens unless its mapper says otherwise: an app that checks it must learn the name in QAuth.',
    ].join(' '),
  });
  const missing = missingRoles(expansion);
  if (missing !== undefined) add(missing, '.roles');
  unknownMembers(group, KNOWN.group, add);
  for (const [finding, suffix] of lines) add(finding, suffix);
  return entry;
}

/** What became of a default group: `node`, or a path that is no group of the export's. */
function defaultGroupFinding(
  node: GroupNode | undefined,
  carried: ReadonlySet<GroupNode>
): Finding {
  if (node === undefined) {
    return {
      status: 'needs-operator',
      detail:
        'The export does not say which group this is, so no new account joins it.',
    };
  }
  if (!carried.has(node)) {
    return {
      status: 'needs-operator',
      detail:
        'The group is not in realm.json, so no new account joins it: see its line in `groups`.',
    };
  }
  const target = elementOf('groups', node.name);
  const lost = lostAbove(node, carried);
  if (lost !== undefined) {
    return {
      status: 'needs-operator',
      value: lost,
      target,
      detail: `A default group, as in Keycloak. A group above it is not in realm.json, so no new account gets the roles of that one: see its line in \`groups\`. ${JOINED_BY_ALL}`,
    };
  }
  return node.above.length > 0
    ? {
        status: 'changed',
        target,
        detail: `A default group, as in Keycloak. Each group above it is one too, so a new account gets their roles as it does now. ${JOINED_BY_ALL}`,
      }
    : {
        status: 'mapped',
        target,
        detail: `A default group, as in Keycloak. ${JOINED_BY_ALL}`,
      };
}

function convertGroups(
  context: Context,
  groups: Groups
): RealmFileGroup[] | undefined {
  const { realm, ledger } = context;
  const { defaultGroups } = realm;
  if (realm.groups !== undefined) {
    if (isOff(realm.groups)) ledger.add('groups', OFF);
    else ledger.claim('groups');
  }
  const carried = new Set<GroupNode>();
  const entries: RealmFileGroup[] = [];
  for (const node of groups.nodes) {
    const entry = groupEntry(context, groups, node, carried);
    if (entry === undefined) continue;
    carried.add(node);
    entries.push(entry);
  }

  if (defaultGroups !== undefined && isOff(defaultGroups))
    ledger.add('defaultGroups', OFF);
  for (const path of defaultGroups ?? []) {
    ledger.add(
      'defaultGroups',
      defaultGroupFinding(groups.find(path), carried),
      elementOf('defaultGroups', path)
    );
  }

  const defaults = defaultRolesGroup(context);
  if (defaults !== undefined) return [defaults, ...entries];
  return isOff(realm.groups) ? undefined : entries;
}

/**
 * Convert the roles and groups of `realm`, with a line for each. A client
 * role goes to its client's lines, and is carried over only with the client.
 */
export function convertRolesAndGroups(
  realm: KeycloakRealm,
  ledger: Ledger,
  clients: ClientLines,
  roleClients: RoleClients,
  secrets: readonly string[]
): ConvertedAccess {
  const graph = new RoleGraph(realm, roleClients);
  const { converted } = roleClients;
  const context: Context = {
    realm,
    ledger,
    clients,
    graph,
    converted,
    secrets,
  };
  const tree = new Groups(realm);
  const roles = convertRoles(context);
  const groups = convertGroups(context, tree);
  const names = new Set((groups ?? []).map((entry) => entry.group));

  return {
    roles,
    groups,
    assignmentsOf(user, { federated = false } = {}) {
      const held = referencesOf({
        realm: [
          ...(user.realmRoles ?? []),
          ...(federated ? [graph.defaultRole] : []),
        ],
        client: user.clientRoles,
      });
      const isDefaultRole = ({ role, client_id }: RoleReference): boolean =>
        client_id === undefined && role === graph.defaultRole;
      const inDefaults =
        names.has(DEFAULT_ROLES_GROUP) && held.some(isDefaultRole);
      const joined = [
        ...(inDefaults ? [DEFAULT_ROLES_GROUP] : []),
        ...[
          ...(user.groups ?? []),
          ...(federated ? (realm.defaultGroups ?? []) : []),
        ]
          .flatMap((path) => tree.on(path))
          .filter((node) => tree.isNamedAlone(node) && names.has(node.name))
          .map((node) => node.name),
      ];
      return {
        groups: [...new Set(joined)].sort(byName),
        roles: carriedRoles(
          graph.expand(
            inDefaults ? held.filter((role) => !isDefaultRole(role)) : held
          )
        ),
      };
    },
  };
}
