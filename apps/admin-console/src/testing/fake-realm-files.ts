/**
 * TEST SUPPORT: a realm's realm file (#707) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers it, for
 * the console's realm-file screens: `realms.export`, the dry run
 * `realms.imports.plan` and the apply `realms.imports.apply`, a file's or a
 * promotion's from the realm's paired sandbox (#555).
 *
 * Each realm holds a small realm file of its own: a few policies, the clients
 * its operator manages and its roles. Acme and Globex each have a paired
 * sandbox whose file differs from theirs: a tighter password, a mail
 * transport that needs a secret the live realm lacks, a client renamed, one
 * created that authenticates with a secret, a role created, and three values
 * that describe the sandbox's environment (its ceiling, a client's
 * environment and a loopback redirect URI). Acme's pair is what the
 * registered pages show; Globex's is the one the end-to-end test promotes,
 * so a page another check loads never changes under it.
 *
 * The rules are the admin API's, kept to what a screen shows: a file the
 * format refuses (a section it does not have, named) or one holding a
 * section the import does not plan is refused 422, each issue under
 * `/file`; a promotion withholds every environment-bound value of the
 * sandbox it does not select, and lists it with its path and why; the plan's
 * digest covers the realm, its base version, the prune flag and the changes,
 * and the apply refuses another (`409 plan_changed`), a missing `If-Match`
 * (`428`) and one naming another plan (`412`) before it asks an approval. A
 * plan with a security change runs only with an approved approval, bound to
 * the request's body and so to the digest; one with writes alone runs at
 * once. A created client that authenticates with a secret gets one, answered
 * once. Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

import { createHash, randomBytes } from 'node:crypto';

import type { AdministrationRoute } from './fake-administration.ts';

/** The realm-file format the admin API reads and writes. */
export const REALM_FILE_FORMAT = 'urn:qauth:realm-file:v1-rc.0';

/** Acme's paired sandbox realm. */
export const ACME_SANDBOX_REALM_ID = '8e2f3a4b-5c6d-4e7f-8a91-b2c3d4e5f607';
/** Globex's paired sandbox realm, which the end-to-end test promotes from. */
export const GLOBEX_SANDBOX_REALM_ID = '4f5a6b7c-8d9e-4fa0-8b1c-2d3e4f5a6b7c';

/** The sections of a realm file, in the file's order. */
const FILE_SECTIONS = [
  'policies',
  'clients',
  'cimd_clients',
  'resources',
  'scopes',
  'roles',
  'groups',
  'system_client',
] as const;

/** The sections an import does not plan yet: a file that holds one is refused, naming it. */
const UNPLANNED_SECTIONS: ReadonlySet<string> = new Set([
  'cimd_clients',
  'resources',
  'system_client',
]);

/** The natural key of each list section an import plans. */
const LIST_KEYS: Readonly<Record<string, string>> = {
  clients: 'client_id',
  scopes: 'scope',
  roles: 'role',
  groups: 'name',
};

/** The client authentication methods that use a client secret. */
const SECRET_METHODS: ReadonlySet<string> = new Set([
  'client_secret_basic',
  'client_secret_post',
]);

/** The environments, from the strictest to the laxest. */
const ENVIRONMENTS = ['production', 'staging', 'development'] as const;

type Direction = 'tightening' | 'loosening' | 'neutral';
type Section = Record<string, unknown>[];

/** A realm file, as the fake holds one. */
interface FakeFile {
  realm: string;
  policies: Record<string, unknown>;
  clients: Section;
  roles: Section;
  scopes?: Section;
  groups?: Section;
  /** The sections a request's file holds; a section it leaves out says nothing. All, when absent. */
  present?: readonly string[];
}

/** A realm's state: its realm file, its version and whether its SMTP password is set. */
interface FakeRealmState {
  readonly id: string;
  readonly name: string;
  /** The live realm this one is the sandbox of, or `null`. */
  readonly sandboxOf: string | null;
  /** This realm's sandbox, or `null`. */
  readonly sandbox: string | null;
  file: FakeFile;
  version: number;
  readonly smtpPasswordSet: boolean;
}

/** One change of a plan, as the admin API's `AdminImportChange`. */
interface FakeChange {
  readonly section: string;
  readonly key: string | null;
  readonly path: string;
  readonly op: 'create' | 'update' | 'delete';
  readonly before: unknown;
  readonly after: unknown;
  readonly direction: Direction;
  readonly class: 'write' | 'security';
  readonly effects: string[];
  readonly permissions: string[];
  readonly scopes: string[];
  readonly secret: boolean;
  readonly environmentBound: boolean;
  readonly needsSecret: boolean;
  readonly selected: boolean;
}

/** An environment-bound value of a sandbox's file: its promotion path, and why. */
interface Withheld {
  readonly path: string;
  readonly reason: string;
}

/** A plan, as the admin API's `AdminImportPlan`. */
interface FakePlan {
  readonly realmId: string;
  readonly source: {
    readonly type: 'file' | 'sandbox';
    readonly realmId: string | null;
    readonly select: string[];
  };
  readonly baseVersion: number;
  readonly prune: boolean;
  readonly digest: string;
  readonly class: 'write' | 'security';
  readonly effects: string[];
  readonly permissions: string[];
  readonly scopes: string[];
  readonly approvalRequired: boolean;
  readonly secretsToSet: string[];
  readonly warnings: string[];
  readonly changes: FakeChange[];
  /** The items the file leaves out and the import keeps. No screen shows them. */
  readonly onlyInRealm: { readonly section: string; readonly key: string }[];
  readonly withheld: Withheld[];
}

/** One member of a request the admin API refuses, under its JSON Pointer. */
interface Issue {
  readonly pointer: string;
  readonly message: string;
}

export interface FakeRealmFiles {
  /** The realm-file request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined;
  /** The realm file `realmId` holds now, as `realms.export` answers it, or `undefined`. */
  fileOf(realmId: string): Record<string, unknown> | undefined;
  /** The bodies of every apply that ran, oldest first. */
  applied(): readonly Record<string, unknown>[];
}

export interface FakeRealmFilesOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  readonly emptyRealmId: string;
}

/** What the approval page calls an import. */
const IMPORT_TITLE = 'Apply a realm-file import';

/** The approval page's title of a realm-file operation, or `undefined`. */
export function realmFilesTitleOf(operation: string): string | undefined {
  return operation === 'realms.imports.apply' ? IMPORT_TITLE : undefined;
}

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const problem = (
  status: number,
  code: string,
  title: string,
  more: Record<string, unknown> = {}
): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0707',
      ...more,
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

/** A 422 naming each member at fault, as the admin API refuses a realm file. */
const refusedFile = (issues: readonly Issue[], detail: string): Response =>
  problem(422, 'unprocessable_content', 'Unprocessable Content', {
    detail,
    errors: issues,
  });

const REFUSED_FILE = 'The realm file cannot be imported into this realm.';
const REFUSED_PROMOTION =
  "The sandbox's configuration cannot be promoted into this realm.";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

const same = (a: unknown, b: unknown): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A segment of a JSON Pointer (RFC 6901 §4). */
const pointerSegment = (segment: string): string =>
  segment.replaceAll('~', '~0').replaceAll('/', '~1');

/** Whether a redirect URI describes the environment: it uses `http`, or a loopback host. */
function environmentUri(uri: string): boolean {
  try {
    const url = new URL(uri);
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return (
      url.protocol === 'http:' ||
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host === '::1' ||
      host.startsWith('127.')
    );
  } catch {
    return false;
  }
}

/** The message of a member that is not a section of the format, as the format writes it. */
function unknownSection(key: string): string {
  const sections = ['format', 'realm', ...FILE_SECTIONS].join(', ');
  return `"${key}" is not a section of a realm file of format ${REALM_FILE_FORMAT}, which has ${sections}: a section a later release adds is refused, never skipped, so import such a file with that release, or correct the name`;
}

/** The leaves of a policy document, by dotted path; a list is one leaf. */
function leaves(
  value: Record<string, unknown>,
  prefix = ''
): Map<string, unknown> {
  const out = new Map<string, unknown>();
  for (const [member, entry] of Object.entries(value)) {
    const path = prefix === '' ? member : `${prefix}.${member}`;
    if (isRecord(entry))
      for (const [inner, leaf] of leaves(entry, path)) out.set(inner, leaf);
    else out.set(path, entry);
  }
  return out;
}

/** `value` with the leaf at the dotted `path` set to `leaf`. */
function setLeaf(
  value: Record<string, unknown>,
  path: string,
  leaf: unknown
): void {
  const segments = path.split('.');
  let node = value;
  for (const segment of segments.slice(0, -1)) {
    if (!isRecord(node[segment])) node[segment] = {};
    node = node[segment] as Record<string, unknown>;
  }
  node[segments.at(-1) as string] = leaf;
}

/** Which way a value moves on an ordered scale, `stricter` first. */
function along(
  before: unknown,
  after: unknown,
  order: readonly unknown[]
): Direction {
  const from = order.indexOf(before);
  const to = order.indexOf(after);
  if (from === -1 || to === -1) return 'loosening';
  return to < from ? 'tightening' : to > from ? 'loosening' : 'neutral';
}

/** Which way a number moves when a higher one is stricter (`higherIsStricter`) or a lower. */
function numeric(
  before: unknown,
  after: unknown,
  higherIsStricter: boolean
): Direction {
  if (typeof before !== 'number' || typeof after !== 'number')
    return 'loosening';
  if (before === after) return 'neutral';
  return after > before === higherIsStricter ? 'tightening' : 'loosening';
}

/** How a policy field's change is judged, as `realms.policies.update` judges it. */
function policyRule(
  path: string,
  before: unknown,
  after: unknown
): { direction: Direction; security: boolean; environmentBound: boolean } {
  switch (path) {
    case 'password.minLength':
      return {
        ...tightOrLoose(numeric(before, after, true)),
        environmentBound: false,
      };
    case 'sessions.idleTimeoutMinutes':
      return {
        ...tightOrLoose(numeric(before, after, false)),
        environmentBound: false,
      };
    case 'posture.maxEnvironmentLaxity':
      return {
        ...tightOrLoose(along(before, after, ENVIRONMENTS)),
        environmentBound: true,
      };
    default:
      // Where mail goes, and what carries a link, is a security change whichever way it moves.
      if (path.startsWith('mail.')) {
        return {
          direction: 'neutral',
          security: true,
          environmentBound: false,
        };
      }
      return {
        direction: 'loosening',
        security: true,
        environmentBound: false,
      };
  }
}

/** A tightening or a neutral change is a write; a loosening one is a security change. */
const tightOrLoose = (direction: Direction) => ({
  direction,
  security: direction === 'loosening',
});

/** The scopes the permissions of a change need. */
const scopesOf = (security: boolean): string[] => [
  security ? 'qauth:admin:security' : 'qauth:admin:write',
];

/** The permissions of a change of `section`, by its class. */
function permissionsOf(
  section: string,
  op: FakeChange['op'],
  security: boolean
): string[] {
  switch (section) {
    case 'policies':
      return [security ? 'realms.policies.security' : 'realms.policies.write'];
    case 'clients':
      return [security ? 'clients.security' : 'clients.write'];
    case 'roles':
      return [op === 'create' ? 'roles.write' : 'roles.security'];
    default:
      return [`${section}.security`];
  }
}

/** The effects of a security change of `section`. */
function effectsOf(section: string, security: boolean): string[] {
  if (!security) return [];
  if (section === 'policies') return ['posture-loosening'];
  if (section === 'clients') return ['credential-path'];
  return ['token-content'];
}

/** The promotion path of a change (`/policies/password/minLength`, `/clients/web/redirect_uris`). */
function changePath(
  change: Pick<FakeChange, 'section' | 'key' | 'path'>
): string {
  if (change.section === 'policies') {
    return `/policies/${change.path.split('.').map(pointerSegment).join('/')}`;
  }
  const item = `/${change.section}/${pointerSegment(change.key ?? '')}`;
  return change.path === '' ? item : `${item}/${pointerSegment(change.path)}`;
}

/** Whether `selected` names `path` or a value under it. */
const covers = (path: string, selected: readonly string[]): boolean =>
  selected.some((entry) => entry === path || entry.startsWith(`${path}/`));

/** The seeded realm file of each realm, and of the two sandboxes. */
function seededFile(
  name: string,
  kind: 'operator' | 'live' | 'sandbox',
  prefix: string
): FakeFile {
  if (kind === 'operator') {
    return {
      realm: name,
      policies: {
        password: { minLength: 15 },
        sessions: { idleTimeoutMinutes: 30 },
        posture: { maxEnvironmentLaxity: 'production' },
        mail: { transport: 'log' },
      },
      clients: [
        {
          client_id: 'docs-app',
          name: 'Documentation',
          environment: 'production',
          grant_types: ['authorization_code', 'refresh_token'],
          redirect_uris: ['https://docs.operator.example/callback'],
          token_endpoint_auth_method: 'none',
        },
      ],
      roles: [{ role: 'auditor', description: 'Reads the audit log' }],
    };
  }
  const sandbox = kind === 'sandbox';
  const portal = `${prefix}-portal`;
  return {
    realm: name,
    policies: {
      password: { minLength: sandbox ? 14 : 12 },
      sessions: { idleTimeoutMinutes: 30 },
      posture: { maxEnvironmentLaxity: sandbox ? 'staging' : 'production' },
      mail: { transport: sandbox ? 'smtp' : 'log' },
    },
    clients: [
      {
        client_id: portal,
        name: sandbox ? 'Customer portal' : 'Portal',
        environment: sandbox ? 'staging' : 'production',
        grant_types: ['authorization_code', 'refresh_token'],
        redirect_uris: sandbox
          ? [
              `https://portal.${prefix}.example/callback`,
              'http://localhost:3000/callback',
            ]
          : [`https://portal.${prefix}.example/callback`],
        token_endpoint_auth_method: 'client_secret_basic',
      },
      ...(sandbox
        ? [
            {
              client_id: `${prefix}-reports`,
              name: 'Reports',
              grant_types: ['client_credentials'],
              token_endpoint_auth_method: 'client_secret_basic',
            },
          ]
        : []),
    ],
    roles: [
      { role: 'billing', description: 'Billing staff' },
      ...(sandbox ? [{ role: 'support', description: 'Support staff' }] : []),
    ],
  };
}

/** The realm files of the fake's realms, with the paired sandboxes of Acme and Globex. */
export function createFakeRealmFiles(
  options: FakeRealmFilesOptions
): FakeRealmFiles {
  const { operatorRealmId, tenantRealmId, emptyRealmId } = options;
  const realm = (
    id: string,
    name: string,
    kind: 'operator' | 'live' | 'sandbox',
    prefix: string,
    pair: { sandboxOf?: string; sandbox?: string } = {}
  ): FakeRealmState => ({
    id,
    name,
    sandboxOf: pair.sandboxOf ?? null,
    sandbox: pair.sandbox ?? null,
    file: seededFile(name, kind, prefix),
    version: 3,
    smtpPasswordSet: false,
  });
  const realms = new Map<string, FakeRealmState>(
    [
      realm(operatorRealmId, 'Operator', 'operator', 'operator'),
      realm(tenantRealmId, 'Acme', 'live', 'acme', {
        sandbox: ACME_SANDBOX_REALM_ID,
      }),
      realm(ACME_SANDBOX_REALM_ID, 'Acme sandbox', 'sandbox', 'acme', {
        sandboxOf: tenantRealmId,
      }),
      realm(emptyRealmId, 'Globex', 'live', 'globex', {
        sandbox: GLOBEX_SANDBOX_REALM_ID,
      }),
      realm(GLOBEX_SANDBOX_REALM_ID, 'Globex sandbox', 'sandbox', 'globex', {
        sandboxOf: emptyRealmId,
      }),
    ].map((state) => [state.id, state])
  );
  const appliedBodies: Record<string, unknown>[] = [];

  /** A realm's file as `realms.export` writes it: format, realm, then each section. */
  function exported(state: FakeRealmState): Record<string, unknown> {
    const { file } = state;
    return {
      format: REALM_FILE_FORMAT,
      realm: state.name,
      policies: clone(file.policies),
      clients: clone(file.clients).sort((a, b) =>
        byCodeUnit(String(a['client_id']), String(b['client_id']))
      ),
      ...(file.scopes === undefined ? {} : { scopes: clone(file.scopes) }),
      roles: clone(file.roles).sort((a, b) =>
        byCodeUnit(String(a['role']), String(b['role']))
      ),
      ...(file.groups === undefined ? {} : { groups: clone(file.groups) }),
    };
  }

  /** The file a request carries, checked as the format checks it: its issues, or the file. */
  function parsed(
    raw: unknown,
    at: string
  ): { file?: FakeFile; issues: Issue[] } {
    if (!isRecord(raw)) {
      return {
        issues: [
          { pointer: at, message: 'is not a realm file: a JSON object' },
        ],
      };
    }
    const issues: Issue[] = [];
    for (const key of Object.keys(raw)) {
      if (key === 'format' || key === 'realm') continue;
      if (!(FILE_SECTIONS as readonly string[]).includes(key)) {
        issues.push({
          pointer: `${at}/${pointerSegment(key)}`,
          message: unknownSection(key),
        });
      }
    }
    if (raw['format'] !== undefined && raw['format'] !== REALM_FILE_FORMAT) {
      issues.push({
        pointer: `${at}/format`,
        message: `names another format than ${REALM_FILE_FORMAT}, the one this server reads`,
      });
    }
    if (typeof raw['realm'] !== 'string' || raw['realm'] === '') {
      issues.push({
        pointer: `${at}/realm`,
        message: 'is the name of a realm',
      });
    }
    if (raw['policies'] !== undefined && !isRecord(raw['policies'])) {
      issues.push({
        pointer: `${at}/policies`,
        message: 'is an object of policy groups',
      });
    }
    for (const [section, key] of Object.entries(LIST_KEYS)) {
      const list = raw[section];
      if (list === undefined) continue;
      if (
        !Array.isArray(list) ||
        !list.every(
          (item) =>
            isRecord(item) && typeof item[key] === 'string' && item[key] !== ''
        )
      ) {
        issues.push({
          pointer: `${at}/${section}`,
          message: `is a list of objects, each with its ${key}`,
        });
      }
    }
    if (issues.length > 0) return { issues };
    // The format takes the file: a section the import does not plan yet is refused, naming it.
    for (const section of UNPLANNED_SECTIONS) {
      if (raw[section] !== undefined) {
        issues.push({
          pointer: `${at}/${section}`,
          message: `this server does not import the ${section} section yet: leave it out of the file, and change it through its own operations`,
        });
      }
    }
    if (issues.length > 0) return { issues };
    const file: FakeFile = {
      realm: raw['realm'] as string,
      policies: isRecord(raw['policies']) ? clone(raw['policies']) : {},
      clients: Array.isArray(raw['clients'])
        ? clone(raw['clients'] as Section)
        : [],
      roles: Array.isArray(raw['roles']) ? clone(raw['roles'] as Section) : [],
      ...(Array.isArray(raw['scopes'])
        ? { scopes: clone(raw['scopes'] as Section) }
        : {}),
      ...(Array.isArray(raw['groups'])
        ? { groups: clone(raw['groups'] as Section) }
        : {}),
      // A section the file leaves out says nothing: it is planned as unchanged.
      present: FILE_SECTIONS.filter((section) => raw[section] !== undefined),
    };
    return { file, issues };
  }

  const present = (file: FakeFile, section: string): boolean =>
    file.present?.includes(section) ?? true;

  /**
   * The environment-bound values of `sandbox`'s file that differ from `live`'s: what a promotion
   * withholds unless the admin selects it.
   */
  function environmentBound(live: FakeFile, sandbox: FakeFile): Withheld[] {
    const out: Withheld[] = [];
    const ceiling = (file: FakeFile) =>
      (file.policies['posture'] as Record<string, unknown> | undefined)?.[
        'maxEnvironmentLaxity'
      ];
    if (!same(ceiling(live), ceiling(sandbox))) {
      out.push({
        path: '/policies/posture/maxEnvironmentLaxity',
        reason:
          "The environment ceiling: the laxest environment the realm's clients may declare.",
      });
    }
    for (const client of sandbox.clients) {
      const id = client['client_id'] as string;
      const held = live.clients.find((entry) => entry['client_id'] === id);
      const item = `/clients/${pointerSegment(id)}`;
      if (held === undefined) {
        const uris = (client['redirect_uris'] as string[] | undefined) ?? [];
        if (client['environment'] !== undefined || uris.some(environmentUri)) {
          out.push({
            path: item,
            reason: 'A new client that describes the environment it runs in.',
          });
        }
        continue;
      }
      if (!same(held['environment'], client['environment'])) {
        out.push({
          path: `${item}/environment`,
          reason: 'The environment the client declares.',
        });
      }
      const before = (held['redirect_uris'] as string[] | undefined) ?? [];
      const after = (client['redirect_uris'] as string[] | undefined) ?? [];
      const differing = [
        ...after.filter((uri) => !before.includes(uri)),
        ...before.filter((uri) => !after.includes(uri)),
      ].filter(environmentUri);
      for (const uri of differing) {
        out.push({
          path: `${item}/redirect_uris/${pointerSegment(uri)}`,
          reason: 'A redirect URI that uses http or a loopback host.',
        });
      }
    }
    return out;
  }

  /** `sandbox`'s file with each withheld value as `live` holds it: unchanged, never deleted. */
  function withheldFile(
    live: FakeFile,
    sandbox: FakeFile,
    withheld: ReadonlySet<string>
  ): FakeFile {
    const file = clone(sandbox);
    if (withheld.has('/policies/posture/maxEnvironmentLaxity')) {
      const held = (
        live.policies['posture'] as Record<string, unknown> | undefined
      )?.['maxEnvironmentLaxity'];
      setLeaf(file.policies, 'posture.maxEnvironmentLaxity', held ?? null);
    }
    file.clients = file.clients.flatMap((client) => {
      const id = client['client_id'] as string;
      const item = `/clients/${pointerSegment(id)}`;
      const held = live.clients.find((entry) => entry['client_id'] === id);
      if (held === undefined) return withheld.has(item) ? [] : [client];
      if (withheld.has(`${item}/environment`)) {
        if (held['environment'] === undefined) delete client['environment'];
        else client['environment'] = held['environment'];
      }
      const before = (held['redirect_uris'] as string[] | undefined) ?? [];
      const after = (client['redirect_uris'] as string[] | undefined) ?? [];
      const uriPath = (uri: string) =>
        `${item}/redirect_uris/${pointerSegment(uri)}`;
      const kept = after.filter(
        (uri) => before.includes(uri) || !withheld.has(uriPath(uri))
      );
      const restored = before.filter(
        (uri) => !after.includes(uri) && withheld.has(uriPath(uri))
      );
      if (client['redirect_uris'] !== undefined || restored.length > 0) {
        client['redirect_uris'] = [...kept, ...restored];
      }
      return [client];
    });
    return file;
  }

  /** The changes of one list section, its items matched by `key`. */
  function listChanges(
    section: string,
    before: Section,
    after: Section,
    prune: boolean,
    keep: ReadonlySet<string>
  ): FakeChange[] {
    const key = LIST_KEYS[section] as string;
    const changes: FakeChange[] = [];
    const change = (
      fields: Pick<
        FakeChange,
        'key' | 'path' | 'op' | 'before' | 'after' | 'direction'
      > & {
        security: boolean;
        environmentBound?: boolean;
        needsSecret?: boolean;
      }
    ): FakeChange => ({
      section,
      key: fields.key,
      path: fields.path,
      op: fields.op,
      before: fields.before,
      after: fields.after,
      direction: fields.direction,
      class: fields.security ? 'security' : 'write',
      effects: effectsOf(section, fields.security),
      permissions: permissionsOf(section, fields.op, fields.security),
      scopes: scopesOf(fields.security),
      secret: false,
      environmentBound: fields.environmentBound ?? false,
      needsSecret: fields.needsSecret ?? false,
      selected: false,
    });
    for (const item of after) {
      const id = item[key] as string;
      const held = before.find((entry) => entry[key] === id);
      if (held === undefined) {
        const uris = (item['redirect_uris'] as string[] | undefined) ?? [];
        changes.push(
          change({
            key: id,
            path: '',
            op: 'create',
            before: null,
            after: item,
            direction: section === 'roles' ? 'neutral' : 'loosening',
            // Creating a role is a write: no account holds it yet.
            security: section !== 'roles',
            environmentBound:
              section === 'clients' &&
              (item['environment'] !== undefined || uris.some(environmentUri)),
            needsSecret:
              section === 'clients' &&
              SECRET_METHODS.has(String(item['token_endpoint_auth_method'])),
          })
        );
        continue;
      }
      const members = [...new Set([...Object.keys(held), ...Object.keys(item)])]
        .filter((member) => member !== key)
        .sort(byCodeUnit);
      for (const member of members) {
        const from = held[member] ?? null;
        const to = item[member] ?? null;
        if (same(from, to)) continue;
        if (
          section === 'clients' &&
          (member === 'name' || member === 'description')
        ) {
          changes.push(
            change({
              key: id,
              path: member,
              op: 'update',
              before: from,
              after: to,
              direction: 'neutral',
              security: false,
            })
          );
          continue;
        }
        let direction: Direction = 'loosening';
        let bound = false;
        if (section === 'clients' && member === 'environment') {
          direction = along(from, to, ENVIRONMENTS);
          bound = true;
        } else if (Array.isArray(from) && Array.isArray(to)) {
          const added = to.filter((entry) => !from.includes(entry));
          const removed = from.filter((entry) => !to.includes(entry));
          direction =
            added.length === 0 && removed.length > 0
              ? 'tightening'
              : 'loosening';
          bound =
            member === 'redirect_uris' &&
            [...added, ...removed].some(
              (uri) => typeof uri === 'string' && environmentUri(uri)
            );
        }
        changes.push(
          change({
            key: id,
            path: member,
            op: 'update',
            before: from,
            after: to,
            direction,
            security: true,
            environmentBound: bound,
          })
        );
      }
    }
    if (prune) {
      for (const item of before) {
        const id = item[key] as string;
        if (after.some((entry) => entry[key] === id)) continue;
        // A pruning promotion deletes nothing a withheld path names.
        if (keep.has(`/${section}/${pointerSegment(id)}`)) continue;
        changes.push(
          change({
            key: id,
            path: '',
            op: 'delete',
            before: item,
            after: null,
            direction: 'tightening',
            security: true,
          })
        );
      }
    }
    return changes;
  }

  /** The changes of the policies: each field the file holds that differs, by its path. */
  function policyChanges(
    before: Record<string, unknown>,
    after: Record<string, unknown>
  ) {
    const held = leaves(before);
    const changes: FakeChange[] = [];
    for (const [path, value] of leaves(after)) {
      const from = held.get(path) ?? null;
      if (same(from, value)) continue;
      const rule = policyRule(path, from, value);
      changes.push({
        section: 'policies',
        key: null,
        path,
        op: 'update',
        before: from,
        after: value,
        direction: rule.direction,
        class: rule.security ? 'security' : 'write',
        effects: effectsOf('policies', rule.security),
        permissions: permissionsOf('policies', 'update', rule.security),
        scopes: scopesOf(rule.security),
        secret: false,
        environmentBound: rule.environmentBound,
        needsSecret: false,
        selected: false,
      });
    }
    return changes;
  }

  /** The plan of importing `file` into `state`, with what a promotion withholds and selects. */
  function planOf(
    state: FakeRealmState,
    file: FakeFile,
    options: {
      readonly prune: boolean;
      readonly source: FakePlan['source'];
      readonly withheld: readonly Withheld[];
    }
  ): { plan: FakePlan; planned: FakeFile } {
    const { prune, source, withheld } = options;
    const keep = new Set(withheld.map((entry) => entry.path));
    const planned =
      keep.size === 0 ? file : withheldFile(state.file, file, keep);
    const changes: FakeChange[] = [];
    const onlyInRealm: { section: string; key: string }[] = [];
    if (present(planned, 'policies')) {
      changes.push(...policyChanges(state.file.policies, planned.policies));
    }
    for (const section of ['clients', 'scopes', 'roles', 'groups']) {
      if (!present(planned, section)) continue;
      const before =
        (state.file as unknown as Record<string, Section | undefined>)[
          section
        ] ?? [];
      const after =
        (planned as unknown as Record<string, Section | undefined>)[section] ??
        [];
      changes.push(...listChanges(section, before, after, prune, keep));
      if (prune) continue;
      const key = LIST_KEYS[section] as string;
      const listed = new Set(after.map((item) => item[key]));
      for (const item of before) {
        if (!listed.has(item[key]))
          onlyInRealm.push({ section, key: item[key] as string });
      }
    }
    const secrets: string[] = [];
    const transport = (
      planned.policies['mail'] as Record<string, unknown> | undefined
    )?.['transport'];
    const marked = changes.map((change): FakeChange => {
      const needsSmtp =
        change.section === 'policies' &&
        change.path === 'mail.transport' &&
        change.after === 'smtp' &&
        !state.smtpPasswordSet;
      return {
        ...change,
        needsSecret: change.needsSecret || needsSmtp,
        selected:
          change.environmentBound && covers(changePath(change), source.select),
      };
    });
    if (transport === 'smtp' && !state.smtpPasswordSet)
      secrets.push('mail.smtp.password');
    const security = marked.some((change) => change.class === 'security');
    const permissions = [
      ...new Set(marked.flatMap((change) => change.permissions)),
    ].sort(byCodeUnit);
    const digest = createHash('sha256')
      .update(
        JSON.stringify({
          realmId: state.id,
          baseVersion: state.version,
          prune,
          changes: marked,
        })
      )
      .digest('base64url');
    const plan: FakePlan = {
      realmId: state.id,
      source,
      baseVersion: state.version,
      prune,
      digest,
      class: security ? 'security' : 'write',
      effects: [...new Set(marked.flatMap((change) => change.effects))].sort(
        byCodeUnit
      ),
      permissions,
      scopes: [...new Set(marked.flatMap((change) => change.scopes))].sort(
        byCodeUnit
      ),
      approvalRequired: security,
      secretsToSet: secrets,
      warnings:
        source.type === 'file' && file.realm !== state.name
          ? [
              `The file was written for the realm "${file.realm}", and it is imported into the realm "${state.name}".`,
            ]
          : [],
      changes: marked,
      onlyInRealm,
      withheld: [...withheld],
    };
    return { plan, planned };
  }

  /** The plan a request's body asks for, or the admin API's refusal of it. */
  function requestPlan(
    state: FakeRealmState,
    body: Record<string, unknown>
  ): { plan: FakePlan; planned: FakeFile } | Response {
    const prune = body['prune'] === true;
    const hasFile = body['file'] !== undefined;
    const hasSource = body['source'] !== undefined;
    if (hasFile === hasSource)
      return problem(400, 'invalid_request', 'Bad Request');
    if (hasFile) {
      const { file, issues } = parsed(body['file'], '/file');
      if (file === undefined) return refusedFile(issues, REFUSED_FILE);
      return planOf(state, file, {
        prune,
        source: { type: 'file', realmId: null, select: [] },
        withheld: [],
      });
    }
    const source = body['source'];
    if (
      !isRecord(source) ||
      source['type'] !== 'sandbox' ||
      typeof source['realmId'] !== 'string'
    ) {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const select = source['select'] ?? [];
    if (
      !Array.isArray(select) ||
      !select.every((entry) => typeof entry === 'string')
    ) {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const sandbox =
      state.sandbox === null ? undefined : realms.get(state.sandbox);
    if (
      sandbox === undefined ||
      sandbox.id !== source['realmId'].toLowerCase()
    ) {
      return refusedFile(
        [
          {
            pointer: '/source/realmId',
            message:
              'names no sandbox realm paired with this realm: a promotion reads only the paired sandbox of the realm it imports into',
          },
        ],
        REFUSED_PROMOTION
      );
    }
    const file = parsed(exported(sandbox), '/source').file as FakeFile;
    const bound = environmentBound(state.file, file);
    const offered = new Set(bound.map((entry) => entry.path));
    const unknown = (select as string[])
      .map((path, index) => ({ path, index }))
      .filter(({ path }) => !offered.has(path));
    if (unknown.length > 0) {
      return refusedFile(
        unknown.map(({ index }) => ({
          pointer: `/source/select/${index}`,
          message:
            'names no environment-bound value of the sandbox that differs from this realm’s: plan the promotion again',
        })),
        REFUSED_PROMOTION
      );
    }
    return planOf(state, file, {
      prune,
      source: {
        type: 'sandbox',
        realmId: sandbox.id,
        select: [...(select as string[])],
      },
      withheld: bound.filter(
        (entry) => !(select as string[]).includes(entry.path)
      ),
    });
  }

  /** Write `planned` into `state` as the plan says, and answer the secrets it made. */
  function apply(
    state: FakeRealmState,
    plan: FakePlan,
    planned: FakeFile
  ): { id: string; client_id: string; clientSecret: string }[] {
    const secrets: { id: string; client_id: string; clientSecret: string }[] =
      [];
    const file = state.file;
    for (const change of plan.changes) {
      if (change.section === 'policies') {
        setLeaf(file.policies, change.path, clone(change.after));
        continue;
      }
      const key = LIST_KEYS[change.section] as string;
      const record = file as unknown as Record<string, Section | undefined>;
      const list = record[change.section] ?? [];
      record[change.section] = list;
      const index = list.findIndex((entry) => entry[key] === change.key);
      if (change.op === 'delete') {
        if (index !== -1) list.splice(index, 1);
        continue;
      }
      const source = (
        (planned as unknown as Record<string, Section | undefined>)[
          change.section
        ] ?? []
      ).find((entry) => entry[key] === change.key);
      if (source === undefined) continue;
      if (change.op === 'create') {
        list.push(clone(source));
        if (change.needsSecret) {
          secrets.push({
            id: crypto.randomUUID(),
            client_id: change.key as string,
            clientSecret: randomBytes(24).toString('base64url'),
          });
        }
        continue;
      }
      const held = list[index];
      if (held === undefined) continue;
      if (source[change.path] === undefined) delete held[change.path];
      else held[change.path] = clone(source[change.path]);
    }
    if (plan.changes.length > 0) state.version += 1;
    return secrets;
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined {
    const [resource, sub] = rest;
    const state = realms.get(realmId);
    const read = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    if (resource === 'realm-file' && sub === undefined && method === 'GET') {
      return read('realms.export', () => {
        if (state === undefined) return problem(404, 'not_found', 'Not Found');
        return new Response(`${JSON.stringify(exported(state), null, 2)}\n`, {
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'content-disposition': `attachment; filename="${state.name.replaceAll(/[^A-Za-z0-9._-]/g, '_')}.realm.json"`,
            'cache-control': 'no-store',
          },
        });
      });
    }
    if (resource !== 'imports' || method !== 'POST') return undefined;
    const request = isRecord(body) ? body : {};
    if (sub === undefined) {
      return read('realms.imports.plan', () => {
        if (state === undefined) return problem(404, 'not_found', 'Not Found');
        if (request['mode'] !== 'dry-run')
          return problem(400, 'invalid_request', 'Bad Request');
        const made = requestPlan(state, request);
        return made instanceof Response ? made : json(200, made.plan, {});
      });
    }
    if (sub !== 'apply') return undefined;
    // The plan again, against the realm as it stands: refused before the approval gate when it
    // cannot be made, when If-Match is missing or names another plan, or when it moved.
    const made = state === undefined ? undefined : requestPlan(state, request);
    const check = (): Response | undefined => {
      if (state === undefined) return problem(404, 'not_found', 'Not Found');
      if (
        request['mode'] !== 'apply' ||
        typeof request['planDigest'] !== 'string'
      ) {
        return problem(400, 'invalid_request', 'Bad Request');
      }
      const ifMatch = headers.get('if-match');
      if (ifMatch === null)
        return problem(428, 'precondition_required', 'Precondition Required');
      if (ifMatch !== '*' && ifMatch !== `"${request['planDigest']}"`) {
        return problem(412, 'precondition_failed', 'Precondition Failed');
      }
      if (made instanceof Response) return made;
      if (made !== undefined && made.plan.digest !== request['planDigest']) {
        return problem(409, 'plan_changed', 'Conflict', {
          detail:
            'the plan of the file differs from the one the request names (planDigest): plan the import again and review what changed',
        });
      }
      return undefined;
    };
    const run = (): Response => {
      const refused = check();
      if (
        refused !== undefined ||
        made === undefined ||
        made instanceof Response
      ) {
        return refused ?? problem(404, 'not_found', 'Not Found');
      }
      const secrets = apply(state as FakeRealmState, made.plan, made.planned);
      appliedBodies.push(clone(request));
      return json(200, { ...made.plan, createdClientSecrets: secrets });
    };
    const security =
      made !== undefined &&
      !(made instanceof Response) &&
      made.plan.class === 'security';
    return {
      operation: 'realms.imports.apply',
      security,
      params: {},
      title: IMPORT_TITLE,
      check,
      run,
    };
  }

  return {
    route,
    fileOf: (realmId) => {
      const state = realms.get(realmId);
      return state === undefined ? undefined : exported(state);
    },
    applied: () => appliedBodies,
  };
}
