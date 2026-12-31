import { parseFlags, requiredFlag, switchFlag, uuidFlag } from '../../args';
import { CliError } from '../../errors';
import { EXIT } from '../../exit-codes';
import { REMOTE_USAGE } from '../../remote/options';
import { AdminApiError, problemOf } from '../../remote/problem';
import type { Runtime } from '../../runtime';
import type { Command } from '../command';
import { type ImportPlan, renderPlan } from './plan-text';
import {
  adminClientOf,
  asLines,
  READ_SCOPE,
  readRealmFile,
  REALM_FLAGS,
  realmPath,
} from './shared';

/**
 * `qauth realm diff` (#518, #532): the plan of importing a realm file, from
 * the admin API's dry run (`POST /admin/v1-rc.0/realms/{realmId}/imports`,
 * `mode: "dry-run"`), which applies nothing. It prints the plan's text, every
 * change marked as tightening, loosening or neutral, or with `--json` the
 * plan exactly as the API answers it. With `--exit-code` it exits 4 when the
 * realm differs from the file, so a CI job fails on a realm that drifted: when
 * the plan has a change, or names an item only the realm has (#1839), such as
 * a client somebody added by hand. `--partial` says that the file describes a
 * part of the realm on purpose: such items are printed and not counted.
 */

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  file: { type: 'string' },
  prune: { type: 'boolean' },
  json: { type: 'boolean' },
  'exit-code': { type: 'boolean' },
  partial: { type: 'boolean' },
} as const);

/** The dry run of `file` against the realm, as `qauth realm diff` and `import` send it. */
export function dryRunBody(file: Record<string, unknown>, prune: boolean) {
  return { mode: 'dry-run' as const, prune, file };
}

/** The answer of a dry run: the plan, parsed, and the body as sent. */
export interface DryRun {
  readonly plan: ImportPlan;
  readonly text: string;
}

/**
 * Send the dry run of `file` with `client`.
 *
 * @throws AdminApiError when the admin API refused it
 */
export async function dryRun(
  client: ReturnType<typeof adminClientOf>,
  realmId: string,
  file: Record<string, unknown>,
  prune: boolean
): Promise<DryRun> {
  const response = await client.send({
    method: 'POST',
    path: `${realmPath(realmId)}/imports`,
    body: dryRunBody(file, prune),
  });
  if (response.status !== 200) {
    throw new AdminApiError(
      problemOf(response.status, response.text),
      'The dry run'
    );
  }
  let plan: ImportPlan;
  try {
    plan = JSON.parse(response.text) as ImportPlan;
  } catch {
    throw new CliError('The dry run answered a body that is not JSON.');
  }
  if (
    !Array.isArray(plan?.changes) ||
    typeof plan.digest !== 'string' ||
    (plan.onlyInRealm !== undefined && !Array.isArray(plan.onlyInRealm))
  ) {
    throw new CliError('The dry run answered no import plan.');
  }
  return { plan, text: response.text };
}

/**
 * Whether the realm differs from the file, as `--exit-code` counts it: the
 * plan has a change, or, unless the file is `partial`, an item only the realm
 * has. A server from before #1839 does not say which items those are: that is
 * written to standard error, and the changes alone decide. Not for a plan that
 * prunes, whose changes hold the deletion of each.
 */
function differs(
  plan: ImportPlan,
  partial: boolean,
  runtime: Runtime
): boolean {
  if (plan.onlyInRealm === undefined && !plan.prune) {
    runtime.stderr(
      'This server does not report the items that only the realm has, such as a client added by hand: --exit-code counts the changes alone.\n'
    );
  }
  return (
    plan.changes.length > 0 || (!partial && (plan.onlyInRealm ?? []).length > 0)
  );
}

export const diffCommand: Command = {
  name: 'diff',
  summary: 'Show what importing a realm file would change, and apply nothing.',
  usage: [
    'Usage: qauth realm diff --realm <id> --file <file> [--prune] [--json]',
    '                        [--exit-code [--partial]]',
    '',
    "Sends the file to the admin API's dry run (realms.imports.plan, qauth:admin:read) and",
    'prints the plan: every change, marked ! when it loosens, with its direction',
    '(tightening, loosening or neutral), its class and what applying it needs. It also',
    'names the items that only the realm has, in the sections the file has.',
    '',
    '  --realm <id>    the realm, by its id',
    '  --file <file>   the realm file',
    '  --prune         plan deleting what the realm has and the file leaves out',
    '  --json          print the plan as the admin API answers it, as JSON',
    '  --exit-code     exit 4 when the realm differs from the file: the plan has a change,',
    '                  or the realm has an item the file leaves out',
    '  --partial       the file describes only a part of the realm: with --exit-code, do',
    '                  not count the items that only the realm has',
    '',
    REMOTE_USAGE,
  ].join('\n'),

  async run(args, runtime) {
    const values = parseFlags(args, FLAGS);
    const realmId = uuidFlag(values, 'realm', "the realm's id");
    const path = requiredFlag(values, 'file', 'the realm file');
    const client = adminClientOf(values, runtime, READ_SCOPE);
    const file = await readRealmFile(path);

    const { plan, text } = await dryRun(
      client,
      realmId,
      file,
      switchFlag(values, 'prune')
    );
    runtime.stdout(
      switchFlag(values, 'json') ? asLines(text) : renderPlan(plan)
    );
    return switchFlag(values, 'exit-code') &&
      differs(plan, switchFlag(values, 'partial'), runtime)
      ? EXIT.changesPending
      : EXIT.ok;
  },
};
