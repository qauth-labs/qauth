import {
  parseFlags,
  requiredFlag,
  stringFlag,
  switchFlag,
  uuidFlag,
} from '../../args';
import { CliError, UsageError } from '../../errors';
import { EXIT } from '../../exit-codes';
import { REMOTE_USAGE } from '../../remote/options';
import { AdminApiError, problemOf } from '../../remote/problem';
import type { Runtime } from '../../runtime';
import { printable } from '../../text';
import type { Command } from '../command';
import {
  type ApprovalContext,
  type ApprovalWording,
  MAX_REASON_LENGTH,
  sendApproved,
} from './approval';
import { dryRun } from './diff';
import { type ImportPlan, renderPlan } from './plan-text';
import {
  adminClientOf,
  IMPORT_SCOPE,
  readRealmFile,
  REALM_FLAGS,
  realmPath,
} from './shared';

/**
 * `qauth realm import` (#531, #532): import a realm file, as any caller of
 * the admin API does.
 *
 * 1. The dry run (`POST …/imports`, `mode: "dry-run"`) answers the plan,
 *    which is printed.
 * 2. The apply (`POST …/imports/apply`) names the plan's digest in its body
 *    and its `If-Match`: the server applies that plan or nothing.
 * 3. A plan with a security change is answered `403 approval_required`. The
 *    CLI files the approval for exactly that request (`approvals.create`,
 *    `POST …/approvals`), prints its page's URL and exits 3. A human admin
 *    approves it on the page; the import is then run again with
 *    `--approval <id>`. With `--wait` the CLI reads the approval until it is
 *    approved, denied or expired, and on approval sends the apply again
 *    with `QAuth-Approval`.
 * 4. The secret of each client the import created that authenticates with
 *    one is printed once, to standard output, in a labeled block. It is
 *    written to no file and to no other stream. Standard output must be a
 *    terminal, where it is seen and not kept: when it is a CI job's log, a
 *    pipe or a file, a plan that creates such a client is refused before
 *    anything is applied, unless `--print-secrets` says the output may hold
 *    a secret.
 */

/** The operation an import's approval is filed for. */
const APPLY_OPERATION = 'realms.imports.apply';

/** How often `--wait` reads the approval. */
export { APPROVAL_POLL_INTERVAL_MS } from './approval';

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  file: { type: 'string' },
  prune: { type: 'boolean' },
  wait: { type: 'boolean' },
  approval: { type: 'string' },
  reason: { type: 'string' },
  'print-secrets': { type: 'boolean' },
} as const);

/** A client secret the apply answered, once. */
interface CreatedClientSecret {
  readonly id: string;
  readonly client_id: string;
  readonly clientSecret: string;
}

/** The answer of an apply: the plan applied, and the secrets made for it. */
interface ApplyResult extends ImportPlan {
  readonly createdClientSecrets?: readonly CreatedClientSecret[];
}

/** The body of the apply of the plan `digest` answered: the dry run's, with the digest. */
function applyBody(
  file: Record<string, unknown>,
  prune: boolean,
  digest: string
) {
  return { mode: 'apply' as const, prune, planDigest: digest, file };
}

/** The `client_id` of each client the plan creates that gets a secret. */
function clientsGivenASecret(plan: ImportPlan): string[] {
  return plan.changes
    .filter(
      (change) =>
        change.section === 'clients' &&
        change.op === 'create' &&
        change.needsSecret
    )
    .map((change) => change.key ?? '');
}

/**
 * Refuse a plan whose secrets would be printed where they are kept.
 *
 * @throws CliError when the plan creates a client that gets a secret,
 *   standard output is not a terminal, and `--print-secrets` is not given
 */
function checkWhereSecretsGo(
  runtime: Runtime,
  plan: ImportPlan,
  printSecrets: boolean
): void {
  const clients = clientsGivenASecret(plan);
  if (clients.length === 0 || runtime.stdoutIsTerminal || printSecrets) return;
  throw new CliError(
    printable(
      `The plan creates ${clients.length === 1 ? 'a client' : 'clients'} that authenticate${clients.length === 1 ? 's' : ''} with a secret (${clients.join(', ')}), and the import prints each secret once on standard output, which is not a terminal here, or is a CI job's: a CI log or a file would keep it. Nothing was applied. Run the import from a terminal, or give --print-secrets where the output may hold a secret.`
    )
  );
}

/** Print what the apply did, and the secrets it made, once. */
function reportApplied(runtime: Runtime, result: ApplyResult): void {
  const count = result.changes.length;
  runtime.stdout(
    printable(
      `Applied plan ${result.digest}: ${count} ${count === 1 ? 'change' : 'changes'} to realm ${result.realmId}.`
    ) + '\n'
  );
  const secrets = result.createdClientSecrets ?? [];
  if (secrets.length === 0) return;
  const lines = [
    '',
    'Client secrets of the clients this import created, shown this once: QAuth stores',
    'only their hash. Put each in your secret store now; a lost secret is rotated,',
    'never shown again.',
    ...(runtime.stdoutIsTerminal
      ? []
      : [
          'Standard output is not a terminal: wherever it goes, such as a CI log or a file,',
          'now holds these secrets. Remove them from there once they are stored.',
        ]),
    '----- BEGIN QAUTH CLIENT SECRETS -----',
  ];
  secrets.forEach((secret, index) => {
    if (index > 0) lines.push('');
    lines.push(`client_id: ${printable(secret.client_id)}`);
    lines.push(`id: ${printable(secret.id)}`);
    lines.push(`client_secret: ${printable(secret.clientSecret)}`);
  });
  lines.push('----- END QAUTH CLIENT SECRETS -----', '');
  runtime.stdout(lines.join('\n'));
}

/** What the import does once it knows the plan: apply this body. */
type ImportContext = ApprovalContext & {
  readonly body: ReturnType<typeof applyBody>;
};

/** How the import's approval messages name it. */
const WORDING: ApprovalWording = Object.freeze({
  noun: 'import',
  why: 'The plan holds a security change, so the import needs an approval.',
  misfiled:
    'it was filed for another file, plan or caller. Run the import without --approval to file one for this plan.',
});

/** Send the apply, with the approval `approvalId` when there is one. */
async function sendApply(
  context: ImportContext,
  approvalId: string | undefined
) {
  return context.client.send({
    method: 'POST',
    path: `${realmPath(context.realmId)}/imports/apply`,
    body: context.body,
    headers: {
      'if-match': `"${context.body.planDigest}"`,
      ...(approvalId === undefined ? {} : { 'qauth-approval': approvalId }),
    },
  });
}

/**
 * Apply the plan, filing and waiting for its approval as needed. Answers the
 * exit code.
 */
async function applyPlan(
  context: ImportContext,
  given: string | undefined
): Promise<typeof EXIT.ok | typeof EXIT.approvalRequired> {
  const response = await sendApproved(context, given, (approvalId) =>
    sendApply(context, approvalId)
  );
  if (response === EXIT.approvalRequired) return response;
  if (response.status === 200) {
    let result: ApplyResult;
    try {
      result = JSON.parse(response.text) as ApplyResult;
    } catch {
      throw new CliError('The import was applied, but its answer is not JSON.');
    }
    reportApplied(context.runtime, result);
    return EXIT.ok;
  }
  const problem = problemOf(response.status, response.text);
  const error = new AdminApiError(problem, 'The import');
  if (problem.code === 'plan_changed') {
    throw new CliError(
      `${error.message}\nThe realm changed since the dry run, and nothing was applied: run the import again to plan against the realm as it stands.`
    );
  }
  throw error;
}

export const importCommand: Command = {
  name: 'import',
  summary: 'Import a realm file: dry run, show the plan, then apply it.',
  usage: [
    'Usage: qauth realm import --realm <id> --file <file> [--prune] [--wait]',
    '                          [--approval <id>] [--reason <text>] [--print-secrets]',
    '',
    "Runs the admin API's dry run and prints the plan, then applies exactly that plan",
    '(realms.imports.apply), naming its digest. A plan with a security change needs an',
    "approval: the CLI files it, prints its page's URL and exits 3. The secret of a",
    'client the import creates is printed once, on standard output, and only to a',
    'terminal unless --print-secrets is given.',
    '',
    '  --realm <id>       the realm, by its id',
    '  --file <file>      the realm file',
    '  --prune            delete what the realm has and the file leaves out',
    '  --wait             wait for the approval, then apply; fail if it is declined or expires',
    '  --approval <id>    apply with this approval, once it is approved',
    '  --reason <text>    why, shown to the approver as quoted text',
    "  --print-secrets    print created clients' secrets when standard output is not a",
    '                     terminal, such as a CI log or a file, which keeps them',
    '',
    REMOTE_USAGE,
  ].join('\n'),

  async run(args, runtime) {
    const values = parseFlags(args, FLAGS);
    const realmId = uuidFlag(values, 'realm', "the realm's id");
    const path = requiredFlag(values, 'file', 'the realm file');
    const approval =
      values['approval'] === undefined
        ? undefined
        : uuidFlag(values, 'approval', "the approval's id");
    const reason = stringFlag(values, 'reason');
    if (reason !== undefined && Array.from(reason).length > MAX_REASON_LENGTH) {
      throw new UsageError(
        `--reason holds at most ${MAX_REASON_LENGTH} characters.`
      );
    }
    const prune = switchFlag(values, 'prune');
    const client = adminClientOf(values, runtime, IMPORT_SCOPE);
    const file = await readRealmFile(path);

    const { plan } = await dryRun(client, realmId, file, prune);
    runtime.stdout(renderPlan(plan));
    if (plan.changes.length === 0) return EXIT.ok;
    checkWhereSecretsGo(runtime, plan, switchFlag(values, 'print-secrets'));

    return applyPlan(
      {
        runtime,
        client,
        realmId,
        operation: APPLY_OPERATION,
        body: applyBody(file, prune, plan.digest),
        wording: WORDING,
        wait: switchFlag(values, 'wait'),
        ...(reason === undefined ? {} : { reason }),
      },
      approval
    );
  },
};
