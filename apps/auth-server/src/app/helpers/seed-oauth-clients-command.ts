import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmdirSync,
  rmSync,
  writeSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import {
  type CimdGrantResult,
  databasePlugin,
  describeSystemClientResult,
  isCimdClientIdShape,
  type RepositoryName,
  type ResourceSeedResult,
} from '@qauth-labs/fastify-plugin-db';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
import {
  createRealmSecretStoreOfRealms,
  defaultsFromEnv,
  realmPolicyPlugin,
  type RealmSecretCipher,
} from '@qauth-labs/fastify-plugin-realm-policy';
import {
  type RealmFile,
  type RealmFileIssue,
  safeParseRealmFile,
} from '@qauth-labs/realm-file';
import { authorityTreeEnvSchema } from '@qauth-labs/server-config';
import Fastify from 'fastify';

import { storedClientOf } from '../admin/imports/client-fields';
import { renderPlan } from '../admin/imports/render';
import { ImportPlanError } from '../admin/imports/section';
import {
  recordFailedSeed,
  runSeed,
  SEED_COMMAND,
  type SeedMode,
  SeedRealmNotFoundError,
  type SeedResult,
} from '../admin/imports/seed';
import { NOT_PROVISIONED_REASON } from '../admin/imports/state';
import { ADMIN_ROLE_CATALOG } from './admin-roles';
import { UnprocessableContentError } from './api-request-errors';
import type { BreakGlassOperator } from './break-glass';
import { hostOperator } from './break-glass-host';
import { describeCommandError } from './command-error';

/**
 * THE SEED SCRIPT'S COMMAND (issue #533): `db:seed-oauth-clients`, run on a
 * host that holds the database credentials. Its arguments, the file it reads,
 * the report it prints and the process it runs in; the run itself is
 * `admin/imports/seed.ts`.
 *
 * The report keeps the seed's shape: the `Seeded realm` line, then each
 * secret as a block of a line of two spaces and the client id, then
 * `secret:`, `fingerprint:` and `action:`. The wire-suite CI job and
 * `scripts/upgrade-test/upgrade-test.sh` read a client's secret from it. With
 * a secrets file, the block's `secret:` line is in the file alone.
 */

/** Exit codes. */
export const SEED_EXIT = Object.freeze({
  done: 0,
  /**
   * Refused or failed: nothing changed, or the rest was applied and an entry
   * was refused or (`--sync`) left needing a secret it does not hold.
   */
  failed: 1,
  /** A usage error, no `DATABASE_URL`, a malformed `AUTHORITY_TREE_ENABLED`, or the system client under `clients`: nothing was read or written. */
  usage: 2,
});

export const SEED_USAGE = `Usage: seed-oauth-clients --manifest=<path> [--rotate | --sync] [--dry-run]
                          [--secrets-file=<path>]
       Set DATABASE_URL in the environment, and AUTHORITY_TREE_ENABLED as the auth server has it.

Applies a realm file (urn:qauth:realm-file:v1-rc.0) to the realm it names, directly on the database.
A seed manifest is a realm file: its policies and clients are applied through the realm-file import,
its cimd_clients, resources and system_client each entry converged on the file. The file holds no
secret: a client that authenticates with one gets a new secret, printed once.

  --manifest=<path>  The realm file. A positional path works too.
  (no flag)          Create each client the realm lacks; skip each it holds.
  --rotate           Also converge each client the realm holds on its entry, and give it a new
                     secret. It vouches for a client no operator path is known to have written.
  --sync             Also converge each client the realm holds on its entry; its secret is kept.
  --dry-run          Print the plan, change nothing (the run is still recorded).
  --secrets-file=<path>
                     Write the new secrets to this new file, which its owner alone can read, and
                     not to standard output. Nx stores what a target prints: run through Nx, the
                     command makes such a file itself when the flag is not given, and names it.

Every run is recorded in the realm's admin audit log, with the operating-system user and the host.
Exit codes: 0 done, 1 refused or failed (an entry refused or left needing a secret, the rest
applied; or nothing changed), 2 a usage error or no DATABASE_URL.`;

/** Arguments the command does not take; the message ends with the usage. */
export class SeedUsageError extends Error {
  constructor(problem: string) {
    super(`${problem}\n\n${SEED_USAGE}`);
    this.name = 'SeedUsageError';
  }
}

/** What the command was asked to do. */
export interface SeedCommand {
  readonly manifestPath: string;
  readonly mode: SeedMode;
  readonly dryRun: boolean;
  /** Where the new secrets go, in place of standard output (`--secrets-file`). */
  readonly secretsPath?: string;
}

/**
 * Read the command's arguments: the file, by `--manifest=<path>`,
 * `--manifest <path>` or as the one positional argument, and the flags.
 *
 * @returns `'help'` for `--help` or `-h`
 * @throws SeedUsageError for an unknown option, a missing file, two files,
 *   or `--rotate` with `--sync`
 */
export function parseSeedArguments(
  argv: readonly string[]
): SeedCommand | 'help' {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      options: {
        manifest: { type: 'string' },
        rotate: { type: 'boolean' },
        sync: { type: 'boolean' },
        'dry-run': { type: 'boolean' },
        'secrets-file': { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
      allowPositionals: true,
    });
  } catch (error) {
    throw new SeedUsageError(
      error instanceof Error ? error.message : String(error)
    );
  }
  const { values, positionals } = parsed;
  if (values.help === true) return 'help';
  const paths = [
    ...(values.manifest === undefined ? [] : [values.manifest]),
    ...positionals,
  ];
  if (paths.length === 0 || paths[0] === '')
    throw new SeedUsageError('Name the file: --manifest=<path>.');
  if (paths.length > 1) throw new SeedUsageError('Name one file.');
  if (values.rotate === true && values.sync === true) {
    throw new SeedUsageError(
      '--rotate and --sync are two ways to treat a client the realm holds: pass one.'
    );
  }
  const secretsPath = values['secrets-file'];
  if (secretsPath === '')
    throw new SeedUsageError('Name the file: --secrets-file=<path>.');
  return {
    manifestPath: paths[0] as string,
    mode:
      values.rotate === true
        ? 'rotate'
        : values.sync === true
          ? 'sync'
          : 'create',
    dryRun: values['dry-run'] === true,
    ...(secretsPath === undefined ? {} : { secretsPath }),
  };
}

/** A file the command refuses: its issues, each with where it is. */
export class SeedFileError extends Error {
  readonly issues: readonly Pick<RealmFileIssue, 'pointer' | 'message'>[];
  /** The exit code: 2 for the system client under `clients`, 1 otherwise. */
  readonly exitCode: number;

  constructor(
    issues: readonly Pick<RealmFileIssue, 'pointer' | 'message'>[],
    exitCode: number = SEED_EXIT.failed
  ) {
    super('The file is not valid');
    this.issues = issues;
    this.exitCode = exitCode;
    this.name = 'SeedFileError';
  }
}

/** The `client_id` of the realm's system client, as the auth server reads it. */
export function systemClientIdOf(
  environ: Readonly<Record<string, string | undefined>>
): string {
  return environ['SYSTEM_CLIENT_ID']?.trim() || 'system';
}

/**
 * Parse the file's JSON as a realm file. A file with nothing to apply is
 * refused, as the seed manifest always was; so is a `clients` entry for the
 * system client, which only `system_client` and the migration runner
 * provision (#631): an entry would rewrite it as an ordinary client. Both
 * the deployment's id (`SYSTEM_CLIENT_ID`) and the one `system_client`
 * names are the system client's, so a file that names another cannot free
 * the deployment's for `clients`.
 *
 * @throws SeedFileError
 */
export function parseSeedFile(
  raw: unknown,
  environ: Readonly<Record<string, string | undefined>>
): RealmFile {
  const parsed = safeParseRealmFile(raw, { env: environ });
  if (!parsed.success) throw new SeedFileError(parsed.issues);
  const file = parsed.file;
  // The seed provisions clients and policies; a realm's scope catalog
  // (#702), roles and groups (#1324), token mappers (#704) and identity
  // providers (#714) are imported through the admin API, which plans and
  // authorizes each change. A file
  // that lists any is refused, never applied in part; an empty section, as
  // an export of a realm with none writes it, asks for nothing.
  const unseeded = (
    ['scopes', 'roles', 'groups', 'mappers', 'identityProviders'] as const
  ).filter((name) => (file[name]?.length ?? 0) > 0);
  if (unseeded.length > 0) {
    throw new SeedFileError(
      unseeded.map((name) => ({
        pointer: `/${name}`,
        message: `the seed does not apply the ${name} section: leave it out, and import the realm file through the admin API instead. Nothing was written.`,
      }))
    );
  }
  // Nor does it give a client a role it holds as itself (#1511): the roles are
  // the realm's own.
  const withRoles = (file.clients ?? []).flatMap((entry, position) =>
    (entry.service_account_roles?.length ?? 0) > 0 ? [position] : []
  );
  if (withRoles.length > 0) {
    throw new SeedFileError(
      withRoles.map((position) => ({
        pointer: `/clients/${position}/service_account_roles`,
        message:
          'the seed gives a client no role: leave service_account_roles out, and give the roles in the admin console or import the realm file through the admin API. Nothing was written.',
      }))
    );
  }
  const entries =
    (file.clients?.length ?? 0) +
    (file.cimd_clients?.length ?? 0) +
    (file.resources?.length ?? 0);
  if (
    entries === 0 &&
    file.system_client === undefined &&
    file.policies === undefined
  ) {
    throw new SeedFileError([
      {
        pointer: '/clients',
        message:
          'the file lists nothing: add policies, or an entry to clients, cimd_clients, resources or system_client',
      },
    ]);
  }
  const systemClientIds = new Set([systemClientIdOf(environ)]);
  if (file.system_client?.client_id !== undefined) {
    systemClientIds.add(file.system_client.client_id);
  }
  const clients = file.clients ?? [];
  const index = clients.findIndex((entry) =>
    systemClientIds.has(entry.client_id)
  );
  if (index >= 0) {
    const systemClientId = clients[index]?.client_id;
    throw new SeedFileError(
      [
        {
          pointer: `/clients/${index}/client_id`,
          message: `"${systemClientId}" is the system client (SYSTEM_CLIENT_ID): provision it under "system_client", not under "clients". Nothing was written.`,
        },
      ],
      SEED_EXIT.usage
    );
  }
  return file;
}

/** Record a run that failed, and say whether it is recorded. */
async function reportFailedRun(
  record: () => Promise<boolean>,
  io: SeedIo
): Promise<void> {
  try {
    if (await record())
      io.err('The failed run is recorded in the admin audit log.');
  } catch (error) {
    io.err(
      `The failed run could not be recorded in the admin audit log: ${describeCommandError(error)}`
    );
  }
}

/** Where the command writes. */
export interface SeedIo {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
  /** Where the new secrets go, when standard output is not to hold them. */
  readonly secrets?: SecretsFile;
}

/** A file for the new secrets, which its owner alone can read. */
export interface SecretsFile {
  readonly path: string;
  readonly write: (line: string) => void;
  /** Close it, and remove it when nothing was written. */
  readonly close: () => void;
}

/**
 * Open a new file for the secrets, at `path` or in a new directory of its own.
 * It is opened before the run, since a secret the run made and could not write
 * would be lost.
 *
 * @throws when `path` exists or cannot be written
 */
export function openSecretsFile(path: string | undefined): SecretsFile {
  const own =
    path === undefined ? mkdtempSync(join(tmpdir(), 'qauth-seed-')) : undefined;
  const file = path ?? join(own as string, 'secrets.txt');
  const descriptor = openSync(file, 'wx', 0o600);
  let written = false;
  return {
    path: file,
    write: (line) => {
      written = true;
      writeSync(descriptor, `${line}\n`);
    },
    close: () => {
      closeSync(descriptor);
      if (written) return;
      rmSync(file, { force: true });
      if (own !== undefined) rmdirSync(own);
    },
  };
}

/**
 * Set by the Nx executor of the operator tools (`tools/operator-tool`): what
 * the command prints is stored in a file of Nx's cache.
 */
const OUTPUT_IS_STORED = 'QAUTH_OUTPUT_IS_STORED';

/** The first 8 hex characters of the secret's SHA-256, for cross-checking. */
function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 8);
}

/**
 * ADR-017 question 11: PKCE stays required at the authorization challenge
 * endpoint unless the operator switches it off for one client. Say so, by
 * name, every time the file does.
 */
function warnPkceOff(file: RealmFile, io: SeedIo): void {
  for (const entry of file.clients ?? []) {
    const policy = storedClientOf(entry).first_party_policy as {
      readonly pkce_required?: boolean;
    } | null;
    if (policy?.pkce_required === false) {
      io.err(
        `WARNING: ${entry.client_id}: first_party_policy.pkce_required is false. Its native ` +
          'sign-in at the authorization challenge endpoint will not require PKCE. The ' +
          'redirect flow still does.'
      );
    }
  }
}

/**
 * ADR-017 question 24: DPoP is on for a `native_backend` client unless the
 * operator switches it off for that client. Say so, by name, every time the
 * file does.
 */
function warnDpopOff(file: RealmFile, io: SeedIo): void {
  for (const entry of file.clients ?? []) {
    const stored = storedClientOf(entry);
    if (
      stored.first_party_profile === 'native_backend' &&
      !stored.dpop_bound_access_tokens
    ) {
      io.err(
        `WARNING: ${entry.client_id}: dpop_bound_access_tokens is false. Its access tokens ` +
          'will be Bearer tokens, not bound to a key of its backend (FiPA §9.5 says they ' +
          'should be).'
      );
    }
  }
}

/** The refused entries, on stderr; whether there was one. */
function reportRefusals(result: SeedResult, io: SeedIo): boolean {
  const { refused } = result.selection;
  const unmanaged = refused.filter((r) => r.kind === 'unmanaged');
  if (unmanaged.length > 0) {
    io.err(
      'Refused, and left unchanged: these clients exist and no realm file manages them, so the ' +
        'seed never rewrites them:\n  ' +
        unmanaged
          .map(
            (r) =>
              `${r.clientId} (${r.reason}` +
              (r.reason === NOT_PROVISIONED_REASON
                ? ': --rotate vouches for it'
                : '') +
              ')'
          )
          .join(', ') +
        '\n'
    );
  }
  const reserved = refused.filter((r) => r.kind === 'reserved');
  if (reserved.length > 0) {
    io.err(
      'Refused: these client_ids are kept for a client no realm file manages, so the seed never ' +
        'creates one under them:\n  ' +
        reserved.map((r) => `${r.clientId} (${r.reason})`).join(', ') +
        '\n'
    );
  }
  // #891: the stored client narrows its client_credentials grant, and the
  // entry would lift that narrowing.
  const scopesDropped = refused.filter(
    (r) => r.kind === 'client_credentials_scopes_dropped'
  );
  if (scopesDropped.length > 0) {
    io.err(
      'Refused, and left unchanged: these clients limit the scopes client_credentials may issue ' +
        '(client_credentials_scopes), and their entries do not, so --rotate or --sync would lift ' +
        'the limit. Add client_credentials_scopes to the entry, or to lift the limit on purpose ' +
        'set the column to NULL first:\n  ' +
        scopesDropped.map((r) => r.clientId).join(', ') +
        '\n'
    );
  }
  // #1511: the stored client asks for a stricter sign-in than its realm, and
  // the entry would drop that.
  const policyDropped = refused.filter(
    (r) => r.kind === 'sign_in_policy_dropped'
  );
  if (policyDropped.length > 0) {
    io.err(
      'Refused, and left unchanged: these clients have a sign-in policy of their own ' +
        '(sign_in_policy), and their entries do not, so --rotate or --sync would drop it. Add ' +
        'sign_in_policy to the entry, or to drop it on purpose remove it in the admin console ' +
        'first:\n  ' +
        policyDropped.map((r) => r.clientId).join(', ') +
        '\n'
    );
  }
  // #1673: the auth server would refuse the agent type every time it asks.
  const outsideTree = refused.filter((r) => r.kind === 'authority_tree');
  if (outsideTree.length > 0) {
    io.err(
      'Refused, and left unchanged: AUTHORITY_TREE_ENABLED is on, and these entries are agent ' +
        'types (is_agent with a max_agent_mode) that break its rules:\n  ' +
        outsideTree.map((r) => `${r.clientId}: ${r.reason}`).join('\n  ') +
        '\n'
    );
  }
  return refused.length > 0;
}

/** What the `clients` entries did: the summary line, the secrets, and the rest. */
function reportClients(result: SeedResult, io: SeedIo): void {
  const realm = result.realm.name;
  const converged = result.selection.converged.length;
  const { created, skipped } = result.selection;
  io.out(
    `\nSeeded realm "${realm}": ${created.length} created, ` +
      (result.mode === 'sync'
        ? `${converged} synced, `
        : `${result.rotated.length} rotated, `) +
      `${skipped.length} skipped.\n`
  );

  const withSecret = [
    ...result.createdClientSecrets.map((s) => ({
      clientId: s.clientId,
      secret: s.clientSecret,
      action: 'created',
    })),
    ...result.rotated
      .filter((r) => r.clientSecret !== undefined)
      .map((r) => ({
        clientId: r.clientId,
        secret: r.clientSecret as string,
        action: 'rotated',
      })),
  ];
  if (withSecret.length > 0) {
    io.out(
      'Store these plaintext secrets securely — the DB only keeps argon2id hashes.\n' +
        '  (fingerprint = first 8 chars of sha256(secret), for cross-checking)\n'
    );
    if (io.secrets !== undefined) {
      io.out(
        `The secrets are in ${io.secrets.path}, which you alone can read. Store them, then delete the file.\n`
      );
    }
    for (const entry of withSecret) {
      const block = (secret: readonly string[]) => [
        `  ${entry.clientId}`,
        ...secret,
        `    fingerprint: ${fingerprint(entry.secret)}`,
        `    action:      ${entry.action}`,
      ];
      const whole = block([`    secret:      ${entry.secret}`]);
      if (io.secrets === undefined) {
        for (const line of whole) io.out(line);
      } else {
        for (const line of whole) io.secrets.write(line);
        for (const line of block([])) io.out(line);
      }
    }
    io.out('');
  }

  // #1138: a private_key_jwt or public client holds a hash no secret
  // matches, and is named on one line, never as a block of its own: a reader
  // of the secret block that matched its id line would take the next secret.
  const secretless = [
    ...result.createdWithoutSecret.map((c) => ({ ...c, action: 'created' })),
    ...result.rotated
      .filter((r) => r.authenticatesWith !== undefined)
      .map((r) => ({
        clientId: r.clientId,
        authenticatesWith: r.authenticatesWith as string,
        action: 'rotated',
      })),
  ];
  if (secretless.length > 0) {
    io.out(
      'No secret for these clients: they authenticate without one, and the DB keeps a hash ' +
        'no secret matches.' +
        (secretless.some((c) => c.action === 'rotated')
          ? ' On a rotated one it replaced the hash of any secret an earlier release printed.'
          : '')
    );
    for (const c of secretless) {
      io.out(
        `  ${c.clientId}: ${c.action}, no secret (authenticates with ${c.authenticatesWith})`
      );
    }
    io.out('');
  }

  if (result.vouched.length > 0) {
    io.out(
      'Vouched for, as provisioned by the operator (no operator path was known to have written ' +
        'them):\n  ' +
        result.vouched.join(', ') +
        '\n'
    );
  }

  if (result.firstPartyChanges.length > 0) {
    io.out(
      'First-party profile changed (recorded as client.first_party_changed):'
    );
    for (const change of result.firstPartyChanges) {
      io.out(
        `  ${change.clientId}` +
          (change.revokedTokenCount
            ? `: profile removed, ${change.revokedTokenCount} refresh tokens revoked`
            : '')
      );
    }
    io.out('');
  }

  if (result.needSecret.length > 0) {
    io.err(
      'These clients now authenticate with a client secret they do not hold: --sync keeps a ' +
        'secret, and makes none. Run the seed with --rotate to issue one:\n  ' +
        result.needSecret.join(', ') +
        '\n'
    );
  }

  if (result.secretRetired.length > 0) {
    io.out(
      'Secret retired (the client now authenticates without one, so no secret it held lets it ' +
        'in):\n  ' +
        result.secretRetired.join(', ') +
        '\n'
    );
  }

  if (skipped.length > 0) {
    io.out(
      'Skipped (already exist; pass --rotate to re-issue secrets, or --sync to converge them on ' +
        'the file):\n  ' +
        skipped.join(', ') +
        '\n'
    );
  }
}

/** What each `cimd_clients` entry did (#770); whether one was refused. */
function reportCimdGrants(
  realm: string,
  granted: readonly CimdGrantResult[],
  io: SeedIo
): boolean {
  if (granted.length === 0) return false;
  io.out(
    `\nCIMD clients in realm "${realm}" (scopes, client_credentials_scopes and audience only; no secret):`
  );
  for (const g of granted) {
    io.out(
      `  ${g.clientId}: ${g.status === 'not_cimd' ? 'REFUSED' : g.status}`
    );
  }
  io.out('');
  const refused = granted.filter((g) => g.status === 'not_cimd');
  if (refused.length > 0) {
    io.err(
      'Refused, and left unchanged: a client with this client_id exists and is not a CIMD ' +
        'client. Provision it under "clients" instead:\n  ' +
        refused.map((r) => r.clientId).join(', ') +
        '\n'
    );
  }
  // #956: an entry without the list removes the row's, which closes the
  // grant here but opens it on a node of an earlier release.
  for (const g of granted) {
    if (g.removedClientCredentialsScopes === undefined) continue;
    io.err(
      `${g.clientId}: removed client_credentials_scopes ${JSON.stringify(g.removedClientCredentialsScopes)}, ` +
        'which the entry does not list. The client_credentials grant now issues this CIMD client no ' +
        'token; a node of an earlier release issues it every scope of scopes. To keep the list, add ' +
        'it to the entry and run the seed again.\n'
    );
  }
  return refused.length > 0;
}

/**
 * What each `resources` entry did (#1087). A change of a resource's scopes or
 * of who may ask for them changes what tokens carry, so every change is named.
 */
function reportResources(
  realm: string,
  results: readonly ResourceSeedResult[],
  io: SeedIo
) {
  if (results.length === 0) return;
  io.out(`\nProtected resources in realm "${realm}":`);
  for (const r of results) {
    io.out(`  ${r.resource}: ${r.status}`);
    for (const change of r.changes) io.out(`    ${change}`);
  }
  io.out('');
}

/** What a dry run would do, as the plan and the lines beside it. */
function reportDryRun(result: SeedResult, file: RealmFile, io: SeedIo): void {
  const realm = result.realm.name;
  io.out(`Dry run of the seed of realm "${realm}": nothing is changed.\n`);
  io.out(renderPlan(result.plan));
  const { created, converged, skipped } = result.selection;
  io.out(
    `Clients: ${created.length} to create, ${converged.length} to ` +
      `${result.mode === 'rotate' ? 'converge and give a new secret' : 'converge'}, ` +
      `${skipped.length} to skip.`
  );
  if (result.mode === 'rotate' && converged.length > 0) {
    io.out(`  A new secret for: ${converged.join(', ')}`);
  }
  if (result.vouched.length > 0) {
    io.out(
      `  Vouched for, as provisioned by the operator: ${result.vouched.join(', ')}`
    );
  }
  if (result.secretRetired.length > 0) {
    io.out(
      `  Secret retired (now authenticates without one): ${result.secretRetired.join(', ')}`
    );
  }
  if (skipped.length > 0)
    io.out(`  Skipped (already exist): ${skipped.join(', ')}`);
  const beside = [
    ...(file.cimd_clients ?? []).map(
      (entry) => `cimd_clients ${entry.client_id}`
    ),
    ...(file.resources ?? []).map((entry) => `resources ${entry.resource}`),
    ...(file.system_client === undefined
      ? []
      : [`system_client ${file.system_client.client_id ?? ''}`.trim()]),
  ];
  if (beside.length > 0) {
    io.out(
      'Applied beside the plan, each entry converged on the file (the import does not plan these ' +
        'sections yet):\n  ' +
        beside.join(', ')
    );
  }
  io.out(
    `\nRecorded in the admin audit log as realms.imports.plan. Nothing was changed.`
  );
}

/**
 * Print what a run did, or in a dry run would do.
 *
 * @returns the exit code ({@link SEED_EXIT})
 */
export function reportSeed(
  result: SeedResult,
  file: RealmFile,
  io: SeedIo
): number {
  let refused = false;
  if (result.status === 'planned') {
    reportDryRun(result, file, io);
    refused = reportRefusals(result, io);
    warnPkceOff(file, io);
    warnDpopOff(file, io);
    return refused ? SEED_EXIT.failed : SEED_EXIT.done;
  }
  const realm = result.realm.name;
  if (result.plan.changes.length > 0) {
    io.out(
      `Applied the import plan ${result.plan.digest} to realm "${realm}": ` +
        `${result.plan.changes.length} ${result.plan.changes.length === 1 ? 'change' : 'changes'}.`
    );
  }
  // As the seed always did: no summary without a `clients` entry.
  if ((file.clients?.length ?? 0) > 0) reportClients(result, io);
  refused = reportRefusals(result, io) || refused;
  warnPkceOff(file, io);
  warnDpopOff(file, io);
  refused = reportCimdGrants(realm, result.cimdGrants, io) || refused;
  reportResources(realm, result.resources, io);
  if (result.systemClient !== undefined) {
    const line = describeSystemClientResult(result.systemClient);
    if (
      result.systemClient.status === 'refused' ||
      result.systemClient.status === 'realm_not_found'
    ) {
      io.err(line);
      refused = true;
    } else {
      io.out(`\n${line}\n`);
    }
  }
  for (const warning of result.plan.warnings) io.err(`Warning: ${warning}`);
  // A client --sync left needing a secret it does not hold cannot
  // authenticate: the run is applied, and fails as a refused entry does.
  return refused || result.needSecret.length > 0
    ? SEED_EXIT.failed
    : SEED_EXIT.done;
}

/**
 * The cipher of the seed's realm secret store: none. The seed never sets or
 * reads a secret value (a realm file holds none, and an import never writes
 * one), and holds no KEK; its store only says whether a secret is set, which
 * the policies' rules ask (an SMTP transport needs its password).
 */
const NO_CIPHER: RealmSecretCipher = Object.freeze({
  encrypt: async () => {
    throw new Error('The seed sets no realm secret');
  },
  decrypt: async () => {
    throw new Error('The seed reads no realm secret');
  },
});

/**
 * The repositories a run of the seed reads and writes: the command's process
 * builds these alone, and reading any other is an error.
 */
export const SEED_REPOSITORIES: readonly RepositoryName[] = [
  'realms',
  'oauthClients',
  'refreshTokens',
  'serviceAccounts',
  // How many agents a client it lowers ends (#1725).
  'agentTokenLedger',
  'adminAuditLog',
  'events',
  'realmSecrets',
];

/** Read the file at `path` as JSON. @throws SeedFileError */
function readJson(path: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new SeedFileError([
      {
        pointer: '',
        message: `cannot read ${path}: ${(error as NodeJS.ErrnoException).code ?? String(error)}`,
      },
    ]);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new SeedFileError([
      {
        pointer: '',
        message: `${path} is not JSON: ${(error as Error).message}`,
      },
    ]);
  }
}

/** What the process takes beside its arguments. */
export interface SeedProcessOptions {
  /** Who runs the command, and where. Default: the operating system's answer. */
  readonly operator?: () => BreakGlassOperator;
  /** The repository's `.env`, read before the environment when it exists. */
  readonly envFile?: string;
}

/** Each refused member of the file, on stderr. */
function reportFileIssues(error: SeedFileError, io: SeedIo): void {
  io.err('The file is not a valid realm file; nothing was written:');
  for (const issue of error.issues)
    io.err(`  ${issue.pointer || '/'}: ${issue.message}`);
}

/**
 * Run the command as its own process: `argv` is the arguments after the
 * script's name, `environ` the process environment.
 *
 * @returns the exit code ({@link SEED_EXIT})
 */
export async function runSeedProcess(
  argv: readonly string[],
  environ: Record<string, string | undefined>,
  io: SeedIo,
  options: SeedProcessOptions = {}
): Promise<number> {
  let command;
  try {
    command = parseSeedArguments(argv);
  } catch (error) {
    if (!(error instanceof SeedUsageError)) throw error;
    io.err(error.message);
    return SEED_EXIT.usage;
  }
  if (command === 'help') {
    io.out(SEED_USAGE);
    return SEED_EXIT.done;
  }
  // The repository's .env, as the seed always read it: a variable the
  // environment sets wins.
  if (options.envFile !== undefined && existsSync(options.envFile)) {
    process.loadEnvFile(options.envFile);
  }
  const databaseUrl = environ['DATABASE_URL']?.trim();
  if (!databaseUrl) {
    io.err('DATABASE_URL must be set in the environment.');
    return SEED_EXIT.usage;
  }

  // The server's switch, as its environment schema reads it: this process
  // holds the agent types it writes to the same rules (#1673).
  const authorityTree = authorityTreeEnvSchema
    .pick({ AUTHORITY_TREE_ENABLED: true })
    .safeParse(environ);
  if (!authorityTree.success) {
    io.err('AUTHORITY_TREE_ENABLED must be true or false.');
    return SEED_EXIT.usage;
  }

  let file: RealmFile;
  try {
    file = parseSeedFile(readJson(resolve(command.manifestPath)), environ);
  } catch (error) {
    if (!(error instanceof SeedFileError)) throw error;
    reportFileIssues(error, io);
    return error.exitCode;
  }

  // Only a client can get a secret, and only in a run that writes.
  let secrets: SecretsFile | undefined;
  if (
    !command.dryRun &&
    (file.clients?.length ?? 0) > 0 &&
    (command.secretsPath !== undefined || environ[OUTPUT_IS_STORED] === 'true')
  ) {
    try {
      secrets = openSecretsFile(
        command.secretsPath === undefined
          ? undefined
          : resolve(command.secretsPath)
      );
    } catch (error) {
      io.err(
        `The secrets file cannot be made (${(error as NodeJS.ErrnoException).code ?? String(error)}): ` +
          'name a new file, in a directory you can write to, with --secrets-file. Nothing was changed.'
      );
      return SEED_EXIT.usage;
    }
  }

  // The database, the realm policies and the password hasher: no route, no
  // listening port, and a realm secret store that says whether a secret is
  // set and holds no key to read or write one.
  const server = Fastify({ logger: { level: 'warn' } });
  try {
    await server.register(databasePlugin, {
      config: { connectionString: databaseUrl, pool: { max: 2, min: 0 } },
      adminRoleCatalog: ADMIN_ROLE_CATALOG,
      repositories: SEED_REPOSITORIES,
    });
    await server.register(realmPolicyPlugin, {
      seeds: defaultsFromEnv(environ),
      realms: server.repositories.realms,
      secrets: createRealmSecretStoreOfRealms({
        repository: server.repositories.realmSecrets,
        cipher: NO_CIPHER,
      }),
      // The SMTP hosts a realm may name although they are not public, read
      // as the server's environment schema reads SMTP_ALLOWED_HOSTS.
      allowedSmtpHosts: (environ['SMTP_ALLOWED_HOSTS'] ?? '')
        .split(',')
        .map((host) =>
          host
            .trim()
            .toLowerCase()
            .replace(/\.$/, '')
            .replace(/^\[(.*)\]$/, '$1')
        )
        .filter((host) => host !== ''),
    });
    await server.register(passwordPlugin, {});
    await server.ready();
    const run = {
      id: randomUUID(),
      arguments: [...argv],
      operator: (options.operator ?? (() => hostOperator(environ)))(),
    };
    let result: SeedResult;
    try {
      result = await runSeed(server, {
        file,
        mode: command.mode,
        dryRun: command.dryRun,
        systemClientId:
          file.system_client?.client_id ?? systemClientIdOf(environ),
        isCimdClientId: isCimdClientIdShape,
        authorityTreeEnabled: authorityTree.data.AUTHORITY_TREE_ENABLED,
        run,
      });
    } catch (error) {
      if (error instanceof SeedRealmNotFoundError) {
        io.err(
          `Realm "${error.realm}" not found. The auth-server creates the default realm, ` +
            'named by DEFAULT_REALM_NAME, when it boots: start it once against this database, ' +
            'or set "realm" in the manifest to an existing realm, before seeding clients.'
        );
        return SEED_EXIT.failed;
      }
      io.err(`${SEED_COMMAND}: ${describeCommandError(error)}`);
      // A policy document the rules refuse names each field at fault.
      const issues =
        error instanceof UnprocessableContentError
          ? error.fields.map((field) => ({
              ...field,
              pointer: `/policies${field.pointer}`,
            }))
          : error instanceof ImportPlanError
            ? error.issues
            : [];
      for (const issue of issues)
        io.err(`  ${issue.pointer || '/'}: ${issue.message}`);
      io.err('Nothing was changed.');
      await reportFailedRun(
        () =>
          recordFailedSeed(
            server,
            { file, mode: command.mode, dryRun: command.dryRun, run },
            error
          ),
        io
      );
      return SEED_EXIT.failed;
    }
    return reportSeed(
      result,
      file,
      secrets === undefined ? io : { ...io, secrets }
    );
  } finally {
    secrets?.close();
    await server.close();
  }
}
