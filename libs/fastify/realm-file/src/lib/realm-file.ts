import {
  type CimdClientSpec,
  cimdClientSpecSchema,
  type ResourceSpec,
  resourceSpecSchema,
} from '@qauth-labs/infra-db/seed-manifest';
import type { SystemClientSpec } from '@qauth-labs/infra-db/system-client';
import {
  REALM_POLICY_REGISTRY,
  type RealmPolicies,
} from '@qauth-labs/server-realm-policy';
import { z } from 'zod';

import {
  realmFileShapeProblem,
  URL_CREDENTIALS_MESSAGE,
  urlCredentialPaths,
} from './credentials';
import { REALM_FILE_FORMAT } from './format';
import {
  IDENTITY_PROVIDERS_MAX,
  realmFileIdentityProviderSchema,
} from './identity-providers';
import {
  boundedIssues,
  MAX_REALM_FILE_ISSUES,
  type RealmFileIssue,
  realmFileIssues,
} from './issues';
import {
  REALM_FILE_SECTIONS,
  realmFileClientSchema,
  realmFileGroupSchema,
  realmFileMapperSchema,
  realmFileRoleSchema,
  realmFileScopeSchema,
  realmFileSystemClientSchema,
} from './sections';

/**
 * THE DECLARATIVE REALM FILE (ADR-018 §5, ADR-019 Decision 11, ADR-020 fork
 * G, issue #515): a realm's configuration as one JSON document, which the
 * admin API and the CLI export and import, and which holds no secret value.
 *
 * Its top-level keys are `format` (optional, {@link REALM_FILE_FORMAT} by
 * default), `realm`, the realm's name, and the sections of
 * {@link REALM_FILE_SECTIONS}. Every object is strict but a JWK, whose
 * members RFC 7517 leaves open: an unknown member is refused, and named, so a
 * typo fails, a secret fails, and a section of a later release fails instead
 * of being skipped. No string is a URL with a user name or password.
 *
 * Never in a file: the realm's host, its endpoint hosts and issuer, its keys
 * and passkey RP ID, users and sessions, secret values, ids the server
 * generates and timestamps, the sandbox pairing, and clients a developer owns
 * or that registered themselves. Items are matched by natural keys: the realm
 * by its name, which only advises (the caller chooses the target realm), a
 * client by its `client_id`, a protected resource by its `resource`, a scope
 * of the catalog by its value, a role
 * by its name and client (`roleKeyOf`), a group by its name, a token mapper
 * by what it is attached to and its name (`mapperKeyOf`), an identity
 * provider by its alias. Which account holds a role, belongs to a group or is
 * linked to an identity provider is never in a file.
 */

/** A `clients` entry, as parsed. */
export type RealmFileClient = z.output<typeof realmFileClientSchema>;

/** A `scopes` entry, as parsed. */
export type RealmFileScope = z.output<typeof realmFileScopeSchema>;

/** A `roles` entry, as parsed. */
export type RealmFileRole = z.output<typeof realmFileRoleSchema>;

/** A `groups` entry, as parsed. */
export type RealmFileGroup = z.output<typeof realmFileGroupSchema>;

/** A `mappers` entry (#704), as parsed. */
export type RealmFileMapper = z.output<typeof realmFileMapperSchema>;

/** An `identityProviders` entry (#714), as parsed. */
export type RealmFileIdentityProvider = z.output<
  typeof realmFileIdentityProviderSchema
>;

/** A `resources` entry (#1087), as a parsed file holds it. */
export type RealmFileResource = ResourceSpec;

/** A parsed realm file: defaults filled, in the shape of {@link realmFileSchema}. */
export interface RealmFile {
  readonly format: typeof REALM_FILE_FORMAT;
  readonly realm: string;
  readonly policies?: RealmPolicies;
  readonly clients?: readonly RealmFileClient[];
  readonly cimd_clients?: readonly CimdClientSpec[];
  readonly resources?: readonly ResourceSpec[];
  readonly scopes?: readonly RealmFileScope[];
  readonly roles?: readonly RealmFileRole[];
  readonly groups?: readonly RealmFileGroup[];
  readonly mappers?: readonly RealmFileMapper[];
  readonly identityProviders?: readonly RealmFileIdentityProvider[];
  readonly system_client?: SystemClientSpec;
}

/** The members before the sections. */
export const REALM_FILE_HEADER_KEYS = Object.freeze([
  'format',
  'realm',
] as const);

const formatSchema = z
  .literal(REALM_FILE_FORMAT, {
    error: (issue) =>
      `this server reads realm files of format ${REALM_FILE_FORMAT}, not ${JSON.stringify(issue.input)}: a file of another format needs a release that reads it`,
  })
  .default(REALM_FILE_FORMAT)
  .describe(
    `The file's format. Optional: a file without it is read as ${REALM_FILE_FORMAT}. A breaking change raises its release-candidate number before QAuth 1.0.0, and its major version after.`
  );

const realmSchema = z
  .string()
  .min(1)
  .describe(
    "The name of the realm the file describes. It only advises: the caller of an import chooses the target realm, and a different name is a warning, so a sandbox realm's file can go to its live realm."
  );

/** Where each `client_id` first appears, so the second appearance names the first. */
function uniqueNaturalKeys(
  file: Record<string, unknown>,
  ctx: z.core.$RefinementCtx
): void {
  const firstSeen = new Map<string, Map<string, string>>();
  for (const section of REALM_FILE_SECTIONS) {
    const key = section.naturalKey;
    const value = file[section.name];
    if (key === undefined || value === undefined) continue;
    const entries: Array<[unknown, Array<string | number>]> =
      section.kind === 'list' && Array.isArray(value)
        ? value.map((entry, index) => [entry, [section.name, index]])
        : [[value, [section.name]]];
    let seen = firstSeen.get(key);
    if (seen === undefined) firstSeen.set(key, (seen = new Map()));
    for (const [entry, path] of entries) {
      const record = entry as Record<string, unknown>;
      const name =
        section.entryKey === undefined ? record[key] : section.entryKey(record);
      if (typeof name !== 'string') continue;
      const where = path.join('.');
      const first = seen.get(name);
      if (first === undefined) {
        seen.set(name, where);
        continue;
      }
      ctx.addIssue({
        code: 'custom',
        path: [...path, key],
        message:
          section.entryKey === undefined
            ? `${key} "${name}" is listed at ${first} already: a ${key} names one item of the realm, so it appears once in a file`
            : `"${name}" is listed at ${first} already: an entry's key names one item of the realm, so it appears once in a file`,
      });
    }
  }
}

function buildSchema(policies: z.ZodType<RealmPolicies>) {
  return z
    .strictObject({
      format: formatSchema,
      realm: realmSchema,
      policies: policies.optional(),
      clients: z.array(realmFileClientSchema).optional(),
      cimd_clients: z.array(cimdClientSpecSchema).optional(),
      resources: z.array(resourceSpecSchema).optional(),
      scopes: z.array(realmFileScopeSchema).optional(),
      roles: z.array(realmFileRoleSchema).optional(),
      groups: z.array(realmFileGroupSchema).optional(),
      mappers: z.array(realmFileMapperSchema).optional(),
      identityProviders: z
        .array(realmFileIdentityProviderSchema)
        .max(IDENTITY_PROVIDERS_MAX)
        .optional(),
      system_client: realmFileSystemClientSchema.optional(),
    })
    .superRefine(uniqueNaturalKeys);
}

let built:
  | { policies: z.ZodType; schema: ReturnType<typeof buildSchema> }
  | undefined;

/**
 * The Zod schema of the realm file, over the realm policies registered now.
 * An area that registers a policy group adds it to the file, as the policy
 * registry rebuilds its `document` view on every registration.
 */
export function realmFileSchema(): ReturnType<typeof buildSchema> {
  const policies = REALM_POLICY_REGISTRY.schema('document');
  if (built?.policies !== policies) {
    built = {
      policies,
      schema: buildSchema(policies as z.ZodType<RealmPolicies>),
    };
  }
  return built.schema;
}

/** Options of {@link parseRealmFile}. */
export interface ParseRealmFileOptions {
  /**
   * The environment the seed reads `SYSTEM_CLIENT_ID` from: a `system_client`
   * section that names no `client_id` takes it, as a seed manifest's does
   * (`parseManifest`), before the default `system`.
   */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

/** The outcome of {@link safeParseRealmFile}. */
export type RealmFileParseResult =
  | { readonly success: true; readonly file: RealmFile }
  | { readonly success: false; readonly issues: readonly RealmFileIssue[] };

/** A realm file that is not valid, with every issue and its path. */
export class RealmFileError extends Error {
  readonly issues: readonly RealmFileIssue[];

  constructor(issues: readonly RealmFileIssue[]) {
    const [first] = issues;
    const more = issues.length > 1 ? ` (and ${issues.length - 1} more)` : '';
    super(
      `The realm file is not valid: ${first?.pointer || '/'}: ${first?.message ?? ''}${more}`
    );
    this.name = 'RealmFileError';
    this.issues = issues;
  }
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** `raw` with a `system_client` that names no `client_id` given the configured one. */
function withSystemClientId(
  raw: unknown,
  options: ParseRealmFileOptions
): unknown {
  const configured = options.env?.['SYSTEM_CLIENT_ID']?.trim();
  if (
    !configured ||
    !isRecord(raw) ||
    !isRecord(raw['system_client']) ||
    raw['system_client']['client_id'] !== undefined
  ) {
    return raw;
  }
  return {
    ...raw,
    system_client: { ...raw['system_client'], client_id: configured },
  };
}

/**
 * Parse a realm file, already read as JSON, and say every issue it has, up to
 * `MAX_REALM_FILE_ISSUES`.
 *
 * A string that is a URL with a user name or password is refused wherever it
 * is (`./credentials`), with an issue of its own that never quotes it. Any
 * other issue at that string, or at a member that holds it, is left out,
 * since a schema's message may quote the value it refuses, the string within
 * it included; an unknown member's issue stays, as it names only the member.
 */
export function safeParseRealmFile(
  raw: unknown,
  options: ParseRealmFileOptions = {}
): RealmFileParseResult {
  const shape = realmFileShapeProblem(raw);
  if (shape !== undefined) {
    return {
      success: false,
      issues: [{ path: [], pointer: '', message: shape }],
    };
  }
  const credentialPaths = urlCredentialPaths(raw, MAX_REALM_FILE_ISSUES + 1);
  const credentials = credentialPaths.map((path) => ({
    path,
    message: URL_CREDENTIALS_MESSAGE,
  }));
  if (credentials.length > MAX_REALM_FILE_ISSUES) {
    // Not all of them were looked for, so no message of the schema is
    // answered: it might quote one that was not.
    return {
      success: false,
      issues: [
        ...boundedIssues(credentials.slice(0, MAX_REALM_FILE_ISSUES)),
        {
          path: [],
          pointer: '',
          message: 'the file has more problems: correct these first',
        },
      ],
    };
  }
  const result = realmFileSchema().safeParse(withSystemClientId(raw, options));
  if (result.success && credentials.length === 0) {
    return { success: true, file: result.data as RealmFile };
  }
  const issues = result.success
    ? []
    : realmFileIssues(result.error, credentialPaths);
  return { success: false, issues: boundedIssues([...issues, ...credentials]) };
}

/**
 * Parse a realm file, already read as JSON: defaults filled, the policies'
 * included.
 *
 * @throws RealmFileError when the file is not valid, with every issue
 */
export function parseRealmFile(
  raw: unknown,
  options: ParseRealmFileOptions = {}
): RealmFile {
  const result = safeParseRealmFile(raw, options);
  if (!result.success) throw new RealmFileError(result.issues);
  return result.file;
}

/**
 * The warning an import into `targetRealm` gives for `file`, or `undefined`:
 * the file's `realm` only advises, so another name does not stop the import
 * (a sandbox realm's file goes to its live realm), but it is said.
 */
export function realmNameWarning(
  file: Pick<RealmFile, 'realm'>,
  targetRealm: string
): string | undefined {
  if (file.realm === targetRealm) return undefined;
  return `the file describes the realm "${file.realm}" and is imported into "${targetRealm}": the target realm is the one the import names`;
}
