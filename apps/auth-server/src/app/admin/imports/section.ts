import type {
  RealmFile,
  RealmFileClient,
  RealmFileGroup,
  RealmFileMapper,
  RealmFileResource,
  RealmFileRole,
  RealmFileScope,
} from '@qauth-labs/realm-file';
import { realmFileSection } from '@qauth-labs/realm-file';
import type { SecurityEffect } from '@qauth-labs/shared-validation';
import type { z } from 'zod';

import type { ChangeDirection } from '../change-preview';
import type { ImportIdentityProvider } from './identity-providers-section';

/**
 * THE SECTIONS AN IMPORT PLANS (ADR-019 Decision 11, issue #518): what a
 * section of the realm file adds to the import plan, besides its schema and
 * natural key, which the format fixes (`@qauth-labs/realm-file`, #515): how
 * its value in a file differs from the realm's state, change by change, and
 * the admin permissions each change needs.
 *
 * A section is added with {@link defineSection} and listed in
 * `IMPORT_SECTIONS` (`./plan.ts`). A file that holds a section the import
 * does not plan yet is refused, naming the section: an import never skips
 * part of a file.
 *
 * The same entry writes the section when a realm is exported (#530,
 * `../exports/realm-file.ts`): its value in a file that describes the
 * state. An area adds its section to both at once, so the export writes
 * only what the import plans, and a file the export writes imports back
 * with no change.
 *
 * It also declares its own environment-bound values (ADR-019 Decision 11,
 * #555): the values of a file that describe the environment the file was
 * written in, such as a sandbox's environment ceiling or a client's loopback
 * redirect URI, which a promotion from the sandbox withholds unless the admin
 * selects them one by one, and how a withheld one is left as the realm has
 * it. Each is named by a promotion path ({@link promotionPath}).
 */

/** What an import's change does to its item. */
export const IMPORT_CHANGE_OPS = Object.freeze([
  'create',
  'update',
  'delete',
] as const);

export type ImportChangeOp = (typeof IMPORT_CHANGE_OPS)[number];

/**
 * The realm as an import reads it: what each section compares a file with.
 * It holds no secret value: which secret policy fields are set, never what
 * they hold, and no client's secret.
 */
export interface ImportState {
  /** The target realm, the one the import names. */
  readonly realmId: string;
  /** Its name, which a file's `realm` only advises. */
  readonly realmName: string;
  /** The policies' counter (`policies_version`), the base the plan is made against. */
  readonly policiesVersion: number;
  /** The stored policy document: every field, no secret. */
  readonly policies: Readonly<Record<string, unknown>>;
  /** The secret policy fields that hold a value, by path, such as `mail.smtp.password`. */
  readonly setSecrets: readonly string[];
  /** The clients a realm file describes (the operator manages them), each as a file lists it. */
  readonly clients: readonly RealmFileClient[];
  /**
   * The `client_id`s of the realm's other clients, which no realm file's
   * `clients` names, each with why: a client a developer owns, one that
   * registered itself, a CIMD client, the system client, a service account's.
   */
  readonly unmanagedClients: ReadonlyMap<string, string>;
  /**
   * The `client_id`s of the agent types (`isAgentType`) among the clients this
   * read covers, whoever manages them: what a client's `spawn_allowlist` may
   * name (#1687) beside the agent types of the file.
   */
  readonly agentTypes: ReadonlySet<string>;
  /**
   * Why a file may not create a client with `clientId`, or `undefined`: an
   * id the server keeps for a client no realm file manages, such as the
   * system client's or a CIMD `client_id`, which no operator client takes.
   */
  readonly reservedClientId: (clientId: string) => string | undefined;
  /**
   * The realm's scope catalog (#702), each scope as a file lists it, by
   * value: every system scope among them, at the text QAuth ships when the
   * realm has no row of it.
   */
  readonly scopes: readonly RealmFileScope[];
  /**
   * The realm's roles (#1324), each as a file lists it: realm roles first,
   * then client roles by `client_id`, each by name. No account that holds one.
   */
  readonly roles: readonly RealmFileRole[];
  /** The realm's groups (#1324), each as a file lists it, by name. No member of one. */
  readonly groups: readonly RealmFileGroup[];
  /**
   * The resources the operator registers (#1087), each as a file lists it,
   * by indicator: no resource server a developer registered (#605).
   */
  readonly resources: readonly RealmFileResource[];
  /**
   * The indicators of the realm's resource servers that no realm file
   * describes, each with why: one a developer registered (#605).
   */
  readonly unmanagedResources: ReadonlyMap<string, string>;
  /**
   * The indicators of every resource the realm registered and approved,
   * whoever registered it: what an audience mapper may name (#703), before
   * the import's resources are applied.
   */
  readonly approvedResources: ReadonlySet<string>;
  /**
   * The realm's token mappers (#704), each as a file lists it, by key
   * (`mapperKeyOf`): those of the clients the operator manages and those of
   * the catalog's scopes. A mapper of a client no realm file names is not
   * here, as its client is not.
   */
  readonly mappers: readonly RealmFileMapper[];
  /**
   * The realm's generic OpenID Connect providers (#714), each as a file lists
   * it, with what no file says of it: whether its icon is uploaded, whether
   * its client secret is stored, how many accounts are linked to it.
   */
  readonly identityProviders: readonly ImportIdentityProvider[];
  /**
   * The aliases of the realm's providers that no realm file describes, each
   * with why: one whose stored settings this release cannot read.
   */
  readonly unmanagedIdentityProviders: ReadonlyMap<string, string>;
}

/**
 * A reference token of a JSON Pointer (RFC 6901 §3): `~` written `~0` and `/`
 * written `~1`.
 */
const pointerToken = (value: string): string =>
  value.replaceAll('~', '~0').replaceAll('/', '~1');

/** A reference token of a JSON Pointer as the value it names (RFC 6901 §4). */
const pointerValue = (token: string): string =>
  token.replaceAll('~1', '/').replaceAll('~0', '~');

/**
 * A promotion path (#555): a JSON Pointer (RFC 6901) into a realm file, in
 * which an item of a section with a natural key is named by that key, not by
 * its place, and a member of a set of URIs by the URI itself:
 * `/policies/posture/maxEnvironmentLaxity`, `/clients/web-app`,
 * `/clients/web-app/environment`,
 * `/clients/web-app/redirect_uris/http:~1~1localhost:3000~1callback`.
 */
export function promotionPath(...segments: readonly string[]): string {
  return segments.map((segment) => `/${pointerToken(segment)}`).join('');
}

/**
 * The segments of a promotion path, each unescaped, or `undefined` when it is
 * no JSON Pointer to a member.
 */
export function promotionPathSegments(path: string): string[] | undefined {
  if (!path.startsWith('/')) return undefined;
  const tokens = path.slice(1).split('/');
  if (tokens.some((token) => /~(?![01])/.test(token))) return undefined;
  return tokens.map(pointerValue);
}

/**
 * The promotion path of a plan's change: its section, its item's natural key
 * when it has one, and each segment of its dotted field path. A change of a
 * set of URIs covers the path of each URI it adds or removes, which this path
 * is the prefix of.
 */
export function changePath(change: {
  readonly section: string;
  readonly key: string | null;
  readonly path: string;
}): string {
  const segments = [change.section];
  if (change.key !== null) segments.push(change.key);
  if (change.path !== '') segments.push(...change.path.split('.'));
  return promotionPath(...segments);
}

/**
 * A value of a file that describes the environment the file was written in
 * and differs from the realm's (ADR-019 Decision 11, #555): a promotion from
 * the sandbox withholds it unless the admin selects it.
 */
export interface EnvironmentBoundPath {
  /** Its promotion path ({@link promotionPath}). */
  readonly path: string;
  /** Why it describes the environment, a sentence that names no secret. */
  readonly reason: string;
}

/** What a section is asked to compare. */
export interface ImportSectionContext {
  readonly state: ImportState;
  readonly file: RealmFile;
  /** Whether an item the realm has and the file leaves out is deleted. */
  readonly prune: boolean;
}

/** One change a section finds, before its permissions are named. */
export interface ImportChangeDraft {
  /** The item's natural key, `null` in a section without one (`policies`). */
  readonly key: string | null;
  /**
   * The dotted path of the field within the item, such as
   * `password.minScore` or `redirect_uris`; empty for a whole item created
   * or deleted.
   */
  readonly path: string;
  readonly op: ImportChangeOp;
  /** The value the realm holds, `null` for an item it does not have; never a secret's value. */
  readonly before: unknown;
  /** The value the import would store, `null` for an item it deletes; never a secret's value. */
  readonly after: unknown;
  readonly direction: ChangeDirection;
  /** `security` when the single operation the change equals is a security operation. */
  readonly class: 'write' | 'security';
  /** The effects that make it a security change; empty for a write. */
  readonly effects: readonly SecurityEffect[];
  /** Whether the field is a secret, shown only as set or not set. */
  readonly secret: boolean;
  /** Whether the value describes the environment the realm runs in (ADR-019 Decision 11). */
  readonly environmentBound: boolean;
  /** Whether the change leaves the realm needing a secret it does not hold. */
  readonly needsSecret: boolean;
}

/** What a section finds. */
export interface ImportSectionDiff {
  /** Its changes, in the section's order. */
  readonly changes: readonly ImportChangeDraft[];
  /** The secrets its value needs and the realm lacks, by path. */
  readonly secretsToSet?: readonly string[];
  /** What its changes do beside what they write, a sentence each. */
  readonly warnings?: readonly string[];
}

/**
 * An item the realm has and the file leaves out, in a section the file has:
 * what an import that prunes deletes, and one that does not leaves as it is.
 */
export interface RealmOnlyItem {
  /** Its natural key, as a change names it. */
  readonly key: string;
  /**
   * Whether it describes the environment the realm runs in: a promotion that
   * prunes withholds its deletion unless the admin selects it (#555).
   */
  readonly environmentBound: boolean;
}

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** The items of `held` whose key none of `listed` has, by key. */
export function realmOnlyItems<Item>(
  held: readonly Item[],
  listed: readonly Item[],
  keyOf: (item: Item) => string,
  isEnvironmentBound: (item: Item) => boolean = () => false
): RealmOnlyItem[] {
  const keys = new Set(listed.map(keyOf));
  return held
    .filter((item) => !keys.has(keyOf(item)))
    .map((item) => ({
      key: keyOf(item),
      environmentBound: isEnvironmentBound(item),
    }))
    .sort((a, b) => byCodeUnit(a.key, b.key));
}

/** One reason a file cannot be planned against the realm: where in the file, and why. */
export interface ImportPlanIssue {
  /** A JSON Pointer into the file (RFC 6901). */
  readonly pointer: string;
  readonly message: string;
}

/** A file the import cannot plan, with every reason. No message quotes a value. */
export class ImportPlanError extends Error {
  readonly issues: readonly ImportPlanIssue[];
  override readonly name = 'ImportPlanError';

  constructor(issues: readonly ImportPlanIssue[]) {
    super(
      `The realm file cannot be imported: ${issues.map((issue) => `${issue.pointer}: ${issue.message}`).join('; ')}`
    );
    this.issues = issues;
  }
}

/** A section as {@link defineSection} takes it. */
export interface ImportSectionDefinition {
  /** Its top-level key: a section of the realm file's format. */
  readonly name: string;
  /** The schema of its value, or of one entry of a list: the format's. */
  readonly schema: () => z.ZodType;
  /** The member it matches items by, the format's; `undefined` for `policies`. */
  readonly naturalKey: string | undefined;
  /** How its value in the file differs from the realm's state. */
  readonly diff: (context: ImportSectionContext) => ImportSectionDiff;
  /**
   * The items the realm has and the file leaves out, by key: exactly those
   * its `diff` deletes when the import prunes, whether or not this one does.
   * Empty when the file leaves the section out. It refuses no file.
   */
  readonly onlyInRealm: (
    context: Pick<ImportSectionContext, 'state' | 'file'>
  ) => readonly RealmOnlyItem[];
  /**
   * Its value in a file that describes `state`, which an export writes
   * (#530): every item of the realm the section holds, an empty list
   * included, so the file says the whole of it. Never a secret's value. Its
   * `diff` against `state` finds no change.
   */
  readonly export: (state: ImportState) => unknown;
  /** The admin permissions one of its changes needs, from the catalog. */
  readonly permissionsFor: (change: ImportChangeDraft) => readonly string[];
  /**
   * Its environment-bound values (ADR-019 Decision 11, #555): each value of
   * the file that describes the environment the file was written in and that
   * the import would change, as a promotion withholds it, in the section's
   * order. Empty when the file leaves the section out or none differs.
   */
  readonly environmentBound: (
    context: ImportSectionContext
  ) => readonly EnvironmentBoundPath[];
  /**
   * Its value of the file with every path of `withheld` that is the
   * section's left as the realm holds it: the realm's value in the file's
   * place, an item the realm lacks left out, an item only the realm holds
   * kept. A withheld path is unchanged, never deleted, whether or not the
   * import prunes. Called only when the file holds the section.
   */
  readonly withhold: (
    context: ImportSectionContext,
    withheld: ReadonlySet<string>
  ) => unknown;
}

/** A section of the import plan. */
export type ImportSection = Readonly<ImportSectionDefinition>;

/**
 * Define a section of the import plan.
 *
 * @throws {Error} when the realm file's format has no section of that name,
 *   or matches it by another natural key
 */
export function defineSection(
  definition: ImportSectionDefinition
): ImportSection {
  const format = realmFileSection(definition.name);
  if (format === undefined) {
    throw new Error(`${definition.name} is not a section of the realm file`);
  }
  if (format.naturalKey !== definition.naturalKey) {
    throw new Error(
      `The realm file matches ${definition.name} by ${String(format.naturalKey)}, not ${String(definition.naturalKey)}`
    );
  }
  return Object.freeze({ ...definition });
}
