import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import {
  hasUrlCredentials,
  REALM_FILE_SECTIONS,
  type RealmFile,
  realmNameWarning,
} from '@qauth-labs/realm-file';
import {
  SECURITY_EFFECTS,
  type SecurityEffect,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import {
  PERMISSION_REGISTRY,
  type PermissionRegistry,
} from '../../helpers/admin-permissions';
import { ADMIN_SCOPES } from '../../helpers/admin-scopes';
import { CHANGE_DIRECTIONS, scopesOf } from '../change-preview';
import { CLIENTS_SECTION } from './clients-section';
import { GROUPS_SECTION } from './groups-section';
import { IDENTITY_PROVIDERS_SECTION } from './identity-providers-section';
import { MAPPERS_SECTION } from './mappers-section';
import { POLICIES_SECTION } from './policies-section';
import { RESOURCES_SECTION } from './resources-section';
import { ROLES_SECTION } from './roles-section';
import { SCOPES_SECTION } from './scopes-section';
import {
  changePath,
  type EnvironmentBoundPath,
  IMPORT_CHANGE_OPS,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportSection,
  type ImportState,
  promotionPath,
  promotionPathSegments,
} from './section';

/**
 * THE IMPORT PLAN OF A REALM FILE (ADR-018 §5, ADR-019 Decisions 7 and 11,
 * ADR-020 fork G, issue #518): before anything is applied, every change an
 * import would make, which way it moves, the single operation it equals and
 * what that needs, and a digest the approval of the import binds to.
 *
 * {@link planImport} is pure: the realm's state and a parsed file in, the
 * plan out. The dry run (`POST /admin/v1-rc.0/realms/{realmId}/imports`,
 * `./routes.ts`) answers it; the apply (#531) recomputes it and refuses when
 * the digest differs.
 *
 * - **Sections.** Each section of {@link IMPORT_SECTIONS} compares its value
 *   in the file with the realm's state; a section the file leaves out says
 *   nothing and changes nothing. A file holding a section no entry plans
 *   yet is refused, naming it: the import never skips part of a file.
 * - **Deletes.** An item the realm has and the file leaves out stays, unless
 *   the import prunes (`prune: true`). A plan that does not prune lists each
 *   in `onlyInRealm` (#1839), by its section and its key, so a check of the
 *   realm against its file sees it: exactly the items the same import would
 *   delete if it pruned. It is no change, so it is not in the digest.
 * - **What it needs.** The plan's class is the strictest of its changes
 *   (`security` when one is), its effects, permissions and scopes those of
 *   every change: the strictest change gates the import (ADR-019 Decision
 *   11), and the diff marks each change so a reviewer sees what loosens. A
 *   plan with no change is a `write` that needs no permission.
 * - **No secret.** A file holds none; a secret field shows only as set or
 *   not set; a URL the realm stores with a user name or password shows them
 *   as `***`. `secretsToSet` names the secrets the file's choices need and
 *   the realm lacks, which are set on the realm itself, never by an import.
 * - **The digest.** The SHA-256 digest, base64url, of the RFC 8785
 *   canonical JSON of the realm id, the base `policies_version`, the prune
 *   flag and the changes. A change holds no display text, so the digest
 *   covers every member of every change and differs when anything the plan
 *   would do differs, the base version included; the warnings and the
 *   rendered text (`./render.ts`) are not in it. It is taken over the changes
 *   as shown, a stored URL's user name and password masked, so it never
 *   depends on a secret.
 * - **Withheld values** (ADR-019 Decision 11, #555). A promotion from a
 *   sandbox plans the sandbox's realm file against the live realm with a
 *   `withheld` input: the environment-bound values of the file
 *   ({@link environmentBoundPaths}) the admin did not select. A withheld
 *   path is treated as unchanged, never as a delete: the realm keeps its
 *   value, and a pruning import keeps an item it names. The plan lists each
 *   in `withheld` with its reason, and marks a change that carries a
 *   selected one `selected`.
 */

/** The sections an import plans, in the realm file's order (`REALM_FILE_SECTIONS`). */
export const IMPORT_SECTIONS: readonly ImportSection[] = Object.freeze([
  POLICIES_SECTION,
  CLIENTS_SECTION,
  RESOURCES_SECTION,
  SCOPES_SECTION,
  ROLES_SECTION,
  GROUPS_SECTION,
  MAPPERS_SECTION,
  IDENTITY_PROVIDERS_SECTION,
]);

/** The section `name` an import plans, if it plans one. */
export function importSection(name: string): ImportSection | undefined {
  return IMPORT_SECTIONS.find((section) => section.name === name);
}

const classSchema = z.enum(['write', 'security']);
const effectsSchema = z.array(z.enum(SECURITY_EFFECTS));
const scopesSchema = z.array(
  z.enum([ADMIN_SCOPES.read, ADMIN_SCOPES.write, ADMIN_SCOPES.security])
);

/** One change of an import plan. */
export const importChangeSchema = z
  .object({
    section: z.string().meta({
      description:
        'The section of the realm file: policies, clients, resources, scopes, roles, groups, mappers or identityProviders.',
    }),
    key: z.string().nullable().meta({
      description:
        "The item's natural key, such as a client's client_id, a role's name (a client role's as <client_id>/<name>), a group's name, a token mapper's attachment and name (client:<client_id>/<name> or scope:<scope>/<name>) or an identity provider's alias; null for the policies, whose fields are matched by their path.",
    }),
    path: z.string().meta({
      description:
        'The dotted path of the field within the item, such as password.minScore, redirect_uris or, for a mapper of an identity provider, mappers.<name>; empty when the change creates or deletes the whole item.',
    }),
    op: z.enum(IMPORT_CHANGE_OPS).meta({
      description:
        'create for an item the realm lacks, update for a field of one it has, delete for an item it has and the file leaves out, which only a pruning import deletes. A mapper of an identity provider is created and deleted with the list of its entry, whether or not the import prunes.',
    }),
    before: z.unknown().meta({
      description:
        'The value the realm holds, as stored; null for an item it lacks. A secret field shows set or not set, never a value.',
    }),
    after: z.unknown().meta({
      description:
        'The value the import would store; null for an item it deletes. A secret field shows set or not set, never a value.',
    }),
    direction: z.enum(CHANGE_DIRECTIONS).meta({
      description:
        'Whether the change tightens, loosens or neither; a change whose direction is unknown counts as loosening.',
    }),
    class: classSchema.meta({
      description:
        'security when the single operation the change equals is a security operation (ADR-019 Decision 11).',
    }),
    effects: effectsSchema.meta({
      description:
        'The effects that make the change a security change; empty for a write.',
    }),
    permissions: z.array(z.string()).meta({
      description: 'The admin permissions the change needs.',
    }),
    scopes: scopesSchema.meta({
      description: 'The admin scopes the change needs.',
    }),
    secret: z.boolean().meta({
      description:
        'Whether the field is a secret, shown only as set or not set.',
    }),
    environmentBound: z.boolean().meta({
      description:
        'Whether the value describes the environment the realm runs in, which a sandbox promotion leaves out unless it is selected (ADR-019 Decision 11).',
    }),
    needsSecret: z.boolean().meta({
      description:
        'Whether the change leaves the realm needing a secret it does not hold: one secretsToSet names, or the client secret of a client that authenticates with one. An identity provider without its client secret signs nobody in until upstreamProviders.update sets it.',
    }),
    selected: z.boolean().meta({
      description:
        "Whether the change promotes an environment-bound value of the sandbox that the admin selected (source.select): it is promoted although it describes the sandbox's environment. Always false outside a promotion.",
    }),
  })
  .meta({ id: 'AdminImportChange' });

/** Where the configuration a plan imports comes from. */
export const IMPORT_SOURCE_TYPES = Object.freeze(['file', 'sandbox'] as const);

export type ImportSourceType = (typeof IMPORT_SOURCE_TYPES)[number];

/** Where the configuration a plan imports comes from: a file, or the paired sandbox realm. */
export interface ImportSource {
  readonly type: ImportSourceType;
  /** The sandbox realm a promotion reads; `null` for a file. */
  readonly realmId: string | null;
  /**
   * The environment-bound values of the sandbox the admin selected to
   * promote, by promotion path; empty for a file. A change that carries one
   * is marked `selected`.
   */
  readonly select: readonly string[];
}

/** The source of an import whose body carries the realm file. */
export const FILE_SOURCE: ImportSource = Object.freeze({
  type: 'file',
  realmId: null,
  select: Object.freeze([]),
});

const sourceSchema = z
  .object({
    type: z.enum(IMPORT_SOURCE_TYPES).meta({
      description:
        "file: the request's realm file. sandbox: a promotion, the realm file of the live realm's paired sandbox, as realms.export answers it (ADR-019 Decision 11).",
    }),
    realmId: z.uuid().nullable().meta({
      description: 'The sandbox realm a promotion reads; null for a file.',
    }),
    select: z.array(z.string()).meta({
      description:
        "The environment-bound values of the sandbox the admin selected to promote, by path, as the request's source.select names them; empty for a file.",
    }),
  })
  .meta({
    description: 'Where the configuration the plan imports comes from.',
  });

const withheldSchema = z
  .array(
    z.object({
      path: z.string().meta({
        description:
          'The promotion path of the value: a JSON Pointer into the realm file, a client named by its client_id and a redirect URI by itself, such as /policies/posture/maxEnvironmentLaxity, /clients/web/environment or /clients/web/redirect_uris/http:~1~1localhost~1callback. source.select names it to promote it.',
      }),
      reason: z
        .string()
        .meta({ description: 'Why the value describes the environment.' }),
    })
  )
  .meta({
    description:
      "The environment-bound values of the sandbox that differ from the live realm's and that the promotion holds back because they were not selected, each with its path and why: the live realm keeps its own value for each, and a pruning promotion deletes nothing a withheld path names. Empty for a file.",
  });

const onlyInRealmSchema = z
  .array(
    z.object({
      section: z
        .string()
        .meta({ description: "The section of the realm file, as a change's." }),
      key: z.string().meta({
        description:
          "The item's natural key in that section, as a change's; the user name and password of a URL in it show as ***.",
      }),
    })
  )
  .meta({
    description:
      'The items the realm has and the file leaves out, in the sections the file has: exactly those the same import would delete with prune true, by section in the order of the realm file and then by key. The import changes none of them and the digest does not cover them. Empty when the import prunes, since each is then a change. A role or a mapper of a client that is listed is not listed itself, nor is a mapper of such a scope. An item no realm file describes is never listed: a client a developer owns, one that registered itself, a CIMD client, the system client, the client of a service account, a client no operator provisioned, a resource server a developer registered, and an identity provider whose stored settings this release cannot read. Nor is a system scope, which no import removes. A promotion lists no item whose deletion it would withhold because it describes the environment.',
  });

/** The plan of an import. */
export const importPlanSchema = z
  .object({
    realmId: z.uuid().meta({ description: 'The realm the import targets.' }),
    source: sourceSchema,
    baseVersion: z.int().min(0).meta({
      description:
        "The realm's policies_version the plan was made against: the realm's ETag, without its quotes.",
    }),
    prune: z.boolean().meta({
      description:
        'Whether items the realm has and the file leaves out are deleted.',
    }),
    digest: z.string().meta({
      description:
        'The SHA-256 digest, base64url, of the RFC 8785 form of the realm id, the base version, the prune flag and the changes as the plan shows them, a URL credential masked: the approval of the import binds to it, and the apply refuses a plan whose digest differs.',
    }),
    class: classSchema.meta({
      description:
        'The strictest class of the changes: security when any change is; write when none is, or when there is no change.',
    }),
    effects: effectsSchema.meta({
      description: 'Every effect of the security changes.',
    }),
    permissions: z.array(z.string()).meta({
      description:
        'Every admin permission the changes need; empty when there is no change.',
    }),
    scopes: scopesSchema.meta({
      description: 'Every admin scope the changes need.',
    }),
    approvalRequired: z.boolean().meta({
      description:
        'Whether applying the plan needs an approval: exactly when it is security.',
    }),
    secretsToSet: z.array(z.string()).meta({
      description:
        "The secret fields the file's choices need and the realm lacks, by path, such as mail.smtp.password or identityProviders.<alias>.client_secret: set on the realm itself, never by an import.",
    }),
    warnings: z.array(z.string()).meta({
      description:
        'What the import does not stop on but says, such as a file written for a realm of another name, how many accounts an identity provider it deletes is linked to, or how many live agent nodes end with the clients it deletes or gives a lower agent mode.',
    }),
    changes: z.array(importChangeSchema).meta({
      description:
        'Every change, section by section in the order of the realm file, each section in its own order; empty when the import would change nothing. onlyInRealm says whether the realm has more than the file.',
    }),
    onlyInRealm: onlyInRealmSchema,
    withheld: withheldSchema,
  })
  .meta({ id: 'AdminImportPlan' });

export type ImportChange = z.infer<typeof importChangeSchema>;
export type ImportPlan = z.infer<typeof importPlanSchema>;

/** What {@link planImport} takes beside the state and the file. */
export interface PlanImportOptions {
  /** Delete an item the realm has and the file leaves out. `false` by default. */
  readonly prune?: boolean;
  /** The permission catalog the scopes are read from; the server's by default. */
  readonly permissions?: Pick<PermissionRegistry, 'get'>;
  /** Where the file comes from; a file of the request by default. */
  readonly source?: ImportSource;
  /**
   * The paths the import treats as unchanged, each with why (#555): the
   * realm keeps its value at each, and keeps an item one names even when
   * the import prunes. None by default. A promotion withholds every
   * environment-bound value of the sandbox its source does not select.
   */
  readonly withheld?: readonly EnvironmentBoundPath[];
}

/** What a user name and password in a URL show as. */
const MASK = '***';

/** The usual form of a URL with user information: its scheme and `://`, then up to the `@`. */
const USER_INFO = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#\s]*@/u;

/**
 * `value` with every string that is a URL with a user name or password
 * masked, at any depth: a value the realm stored before the realm file's
 * rule existed (#515) is shown without its secret.
 */
export function maskUrlCredentials(value: unknown): unknown {
  if (typeof value === 'string') {
    if (!hasUrlCredentials(value)) return value;
    // The usual form keeps the rest of the URL, and a URL masked already
    // stays as it is; any other (`https:/user@host`, which only a URL parser
    // reads so) is shown as the mask alone.
    const masked = value.replace(USER_INFO, `$1${MASK}@`);
    return hasUrlCredentials(masked.replace(`${MASK}@`, '')) ? MASK : masked;
  }
  if (Array.isArray(value)) return value.map(maskUrlCredentials);
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([member, entry]) => [
        member,
        maskUrlCredentials(entry),
      ])
    );
  }
  return value;
}

/**
 * A promotion path (#555) with the URL credentials in its segments masked,
 * as {@link maskUrlCredentials} masks a value. The path of a redirect URI
 * the live realm stored before the realm file's rule (#515) holds the URI's
 * user name or password: an audit row records the path so, and a printed
 * plan shows it so. A selection is matched by the path as the plan gives it.
 */
export function maskPathCredentials(path: string): string {
  const segments = promotionPathSegments(path);
  if (segments === undefined || !segments.some(hasUrlCredentials)) return path;
  return promotionPath(
    ...segments.map((segment) => String(maskUrlCredentials(segment)))
  );
}

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/**
 * The digest of a plan: SHA-256, base64url, of the RFC 8785 canonical JSON
 * of what it would do.
 */
export function planDigest(input: {
  readonly realmId: string;
  readonly baseVersion: number;
  readonly prune: boolean;
  readonly changes: readonly ImportChange[];
}): string {
  const canonical = canonicalizeJson({
    realmId: input.realmId,
    baseVersion: input.baseVersion,
    prune: input.prune,
    changes: input.changes,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/** A section of the realm file the import does not plan yet, as the issue that refuses it says. */
function unplannedSections(file: RealmFile): string[] {
  return REALM_FILE_SECTIONS.map((section) => section.name).filter(
    (name) =>
      (file as unknown as Record<string, unknown>)[name] !== undefined &&
      importSection(name) === undefined
  );
}

/**
 * The environment-bound values of `file` that differ from the realm `state`
 * describes (ADR-019 Decision 11, #555): what a promotion withholds unless
 * the admin selects it, section by section as each declares its own, each
 * with its promotion path and why.
 *
 * @throws ImportPlanError when the file names a client of the realm no realm
 *   file manages, as {@link planImport} does
 */
export function environmentBoundPaths(
  state: ImportState,
  file: RealmFile,
  options: Pick<PlanImportOptions, 'prune'> = {}
): EnvironmentBoundPath[] {
  const prune = options.prune ?? false;
  return IMPORT_SECTIONS.flatMap((section) => [
    ...section.environmentBound({ state, file, prune }),
  ]);
}

/**
 * `file` with each path of `withheld` as the realm `state` describes holds
 * it (#555): unchanged, never deleted. The file the plan of a promotion is
 * made from, and the one the apply's client checks read.
 */
export function withheldFile(
  state: ImportState,
  file: RealmFile,
  withheld: ReadonlySet<string>,
  options: Pick<PlanImportOptions, 'prune'> = {}
): RealmFile {
  if (withheld.size === 0) return file;
  const prune = options.prune ?? false;
  const copy: Record<string, unknown> = { ...file };
  for (const section of IMPORT_SECTIONS) {
    if (copy[section.name] === undefined) continue;
    copy[section.name] = section.withhold({ state, file, prune }, withheld);
  }
  return copy as unknown as RealmFile;
}

/** A mapper's key (`mapperKeyOf`): what it is attached to, a pointer token, and its name. */
const MAPPER_KEY = /^(client|scope):([^/]*)(\/.*)$/su;

/**
 * An item's natural key with the credentials of a URL in it masked, as
 * {@link maskUrlCredentials} masks a value: a `client_id` the realm stored
 * before the realm file's rule (#515) may hold a user name and password, and
 * the key of a role or a mapper of that client holds it too.
 */
function maskKeyCredentials(key: string): string {
  const mapper = MAPPER_KEY.exec(key);
  if (mapper === null) return String(maskUrlCredentials(key));
  const [, kind, attachment, name] = mapper;
  return `${kind}:${maskPathCredentials(`/${attachment}`).slice(1)}${name}`;
}

/**
 * The items the realm has and `file` leaves out (#1839): those the import
 * would delete if it pruned. Read from each section's own comparison, not
 * from a second plan that prunes, which is refused for a file that maps
 * claims of a client it leaves out.
 *
 * A promotion that prunes withholds the deletion of an item that describes
 * the environment, and one that does not prune offers no path to select it
 * by: such an item is kept here too, and what it takes with it when it is
 * deleted, its roles and mappers, stands on its own then.
 */
function onlyInRealm(
  state: ImportState,
  file: RealmFile,
  source: ImportSource
): ImportPlan['onlyInRealm'] {
  const itemsOf = (listed: RealmFile) =>
    IMPORT_SECTIONS.flatMap((section) =>
      section
        .onlyInRealm({ state, file: listed })
        .map((item) => ({ section: section.name, ...item }))
    );
  let items = itemsOf(file);
  if (source.type === 'sandbox') {
    const kept = items
      .filter((item) => item.environmentBound)
      .map((item) => promotionPath(item.section, item.key));
    items = itemsOf(withheldFile(state, file, new Set(kept)));
  }
  return items.map(({ section, key }) => ({
    section,
    key: maskKeyCredentials(key),
  }));
}

/** Whether `selected` names `path` or a value under it. */
const coversSelected = (path: string, selected: readonly string[]): boolean =>
  selected.some((entry) => entry === path || entry.startsWith(`${path}/`));

/** One change with what it needs, its values masked. */
function changeOf(
  section: ImportSection,
  draft: ImportChangeDraft,
  permissions: Pick<PermissionRegistry, 'get'>,
  selected: readonly string[]
): ImportChange {
  const needed = [...new Set(section.permissionsFor(draft))].sort(byCodeUnit);
  return {
    section: section.name,
    key: draft.key,
    path: draft.path,
    op: draft.op,
    before: maskUrlCredentials(draft.before),
    after: maskUrlCredentials(draft.after),
    direction: draft.direction,
    class: draft.class,
    effects: SECURITY_EFFECTS.filter((effect) =>
      draft.effects.includes(effect)
    ),
    permissions: needed,
    scopes: scopesOf(needed, permissions),
    secret: draft.secret,
    environmentBound: draft.environmentBound,
    needsSecret: draft.needsSecret,
    selected:
      draft.environmentBound &&
      coversSelected(changePath({ section: section.name, ...draft }), selected),
  };
}

/**
 * The plan of importing `file` into the realm `state` describes.
 *
 * @throws ImportPlanError when the file holds a section the import does not
 *   plan yet, or names a client of the realm no realm file manages
 */
export function planImport(
  state: ImportState,
  file: RealmFile,
  options: PlanImportOptions = {}
): ImportPlan {
  const prune = options.prune ?? false;
  const permissions = options.permissions ?? PERMISSION_REGISTRY;
  const unplanned = unplannedSections(file);
  if (unplanned.length > 0) {
    throw new ImportPlanError(
      unplanned.map((name) => ({
        pointer: `/${name}`,
        message: `this server does not import the ${name} section yet: leave it out of the file, and change it through its own operations`,
      }))
    );
  }

  const source = options.source ?? FILE_SOURCE;
  const withheld = options.withheld ?? [];
  const selected = source.select;
  const planned = withheldFile(
    state,
    file,
    new Set(withheld.map((entry) => entry.path)),
    {
      prune,
    }
  );
  const changes: ImportChange[] = [];
  const secrets = new Set<string>();
  const warnings: string[] = [];
  for (const section of IMPORT_SECTIONS) {
    const diff = section.diff({ state, file: planned, prune });
    for (const draft of diff.changes) {
      changes.push(changeOf(section, draft, permissions, selected));
    }
    for (const path of diff.secretsToSet ?? []) secrets.add(path);
    warnings.push(...(diff.warnings ?? []));
  }

  const security = changes.some((change) => change.class === 'security');
  const effects = new Set<SecurityEffect>(
    changes.flatMap((change) => change.effects)
  );
  const needed = [
    ...new Set(changes.flatMap((change) => change.permissions)),
  ].sort(byCodeUnit);
  // A promotion names its realm; the sandbox's name in its file is no mistake.
  const warning =
    source.type === 'file'
      ? realmNameWarning(file, state.realmName)
      : undefined;
  return {
    realmId: state.realmId,
    source: {
      type: source.type,
      realmId: source.realmId,
      select: [...source.select],
    },
    baseVersion: state.policiesVersion,
    prune,
    digest: planDigest({
      realmId: state.realmId,
      baseVersion: state.policiesVersion,
      prune,
      changes,
    }),
    class: security ? 'security' : 'write',
    effects: SECURITY_EFFECTS.filter((effect) => effects.has(effect)),
    permissions: needed,
    scopes: scopesOf(needed, permissions),
    approvalRequired: security,
    secretsToSet: [...secrets],
    warnings: [...(warning === undefined ? [] : [warning]), ...warnings],
    changes,
    onlyInRealm: prune ? [] : onlyInRealm(state, planned, source),
    withheld: withheld.map(({ path, reason }) => ({ path, reason })),
  };
}
