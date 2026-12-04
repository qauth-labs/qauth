import { isUuid, parseFlags, requiredFlag, stringFlag, switchFlag, uuidFlag } from '../../args';
import { CliError, UsageError } from '../../errors';
import { EXIT } from '../../exit-codes';
import type { AdminClient } from '../../remote/admin-client';
import { REMOTE_USAGE } from '../../remote/options';
import { AdminApiError, problemOf } from '../../remote/problem';
import type { Runtime } from '../../runtime';
import { printable } from '../../text';
import type { Command } from '../command';
import { dryRun } from './diff';
import { type ImportPlan, renderPlan } from './plan-text';
import { adminClientOf, IMPORT_SCOPE, readRealmFile, REALM_FLAGS, realmPath } from './shared';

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
export const APPROVAL_POLL_INTERVAL_MS = 5_000;

/** The longest reason an approval takes (approvals.create). */
const MAX_REASON_LENGTH = 500;

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  file: { type: 'string' },
  prune: { type: 'boolean' },
  wait: { type: 'boolean' },
  approval: { type: 'string' },
  reason: { type: 'string' },
  'print-secrets': { type: 'boolean' },
} as const);

/** An approval, as the admin API answers it. */
interface Approval {
  readonly id: string;
  readonly status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'consumed' | 'expired';
  readonly approvalUrl: string;
  readonly expiresAt: string;
  readonly approvalsRequired: number;
}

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
function applyBody(file: Record<string, unknown>, prune: boolean, digest: string) {
  return { mode: 'apply' as const, prune, planDigest: digest, file };
}

/** What the import does once it knows the plan. */
interface ImportContext {
  readonly runtime: Runtime;
  readonly client: AdminClient;
  readonly realmId: string;
  readonly body: ReturnType<typeof applyBody>;
  readonly wait: boolean;
  readonly reason?: string;
}

/** `value` as an approval, or a failure naming `what`. */
function approvalOf(value: unknown, what: string): Approval {
  const approval = value as Partial<Approval> | null;
  if (
    typeof approval?.id !== 'string' ||
    !isUuid(approval.id) ||
    typeof approval.status !== 'string' ||
    typeof approval.approvalUrl !== 'string' ||
    typeof approval.expiresAt !== 'string'
  ) {
    throw new CliError(`${what} answered no approval.`);
  }
  return approval as Approval;
}

/** File the approval of the apply `context.body`, for the request the server refused. */
async function fileApproval(context: ImportContext): Promise<Approval> {
  const filed = await context.client.json<unknown>(
    {
      method: 'POST',
      path: `${realmPath(context.realmId)}/approvals`,
      body: {
        operation: APPLY_OPERATION,
        body: context.body,
        ...(context.reason === undefined ? {} : { reason: context.reason }),
      },
    },
    'Filing the approval'
  );
  return approvalOf(filed, 'Filing the approval');
}

/** The approval `approvalId` as it stands. */
async function readApproval(context: ImportContext, approvalId: string): Promise<Approval> {
  const read = await context.client.json<unknown>(
    { method: 'GET', path: `${realmPath(context.realmId)}/approvals/${approvalId}` },
    `Reading the approval ${approvalId}`
  );
  return approvalOf(read, `Reading the approval ${approvalId}`);
}

/** Why an approval that is neither pending nor approved lets nothing apply. */
function closedApproval(approval: Approval): CliError {
  const reasons: Record<string, string> = {
    denied: 'was declined',
    cancelled: 'was withdrawn',
    expired: 'expired before it was approved',
    consumed: 'was used by an earlier request',
  };
  return new CliError(
    printable(
      `The approval ${approval.id} ${reasons[approval.status] ?? `is ${approval.status}`}: nothing was applied. Run the import again to file a new one.`
    )
  );
}

/** Print where the approval waits to be given. */
function announce(runtime: Runtime, approval: Approval): void {
  const who =
    approval.approvalsRequired > 1
      ? `${approval.approvalsRequired} approvals, each by a different human admin`
      : "a human admin's approval";
  runtime.stdout(
    [
      '',
      'The plan holds a security change, so the import needs an approval.',
      `Approval ${approval.id} is ${approval.status}; it needs ${who} and expires at ${approval.expiresAt}.`,
      `Approve it at: ${approval.approvalUrl}`,
      '',
    ]
      .map(printable)
      .join('\n')
  );
}

/**
 * Read the approval until it is approved; answer it then.
 *
 * @throws CliError when it is declined, withdrawn, used or expires first
 */
async function waitForApproval(context: ImportContext, filed: Approval): Promise<Approval> {
  const { runtime } = context;
  const expiresAt = Date.parse(filed.expiresAt);
  runtime.stderr(`Waiting for the approval ${filed.id}…\n`);
  let approval = filed;
  for (;;) {
    if (approval.status === 'approved') return approval;
    if (approval.status !== 'pending') throw closedApproval(approval);
    if (!Number.isNaN(expiresAt) && runtime.now() > expiresAt) {
      throw closedApproval({ ...approval, status: 'expired' });
    }
    await runtime.sleep(APPROVAL_POLL_INTERVAL_MS);
    approval = await readApproval(context, approval.id);
  }
}

/** The `client_id` of each client the plan creates that gets a secret. */
function clientsGivenASecret(plan: ImportPlan): string[] {
  return plan.changes
    .filter(
      (change) => change.section === 'clients' && change.op === 'create' && change.needsSecret
    )
    .map((change) => change.key ?? '');
}

/**
 * Refuse a plan whose secrets would be printed where they are kept.
 *
 * @throws CliError when the plan creates a client that gets a secret,
 *   standard output is not a terminal, and `--print-secrets` is not given
 */
function checkWhereSecretsGo(runtime: Runtime, plan: ImportPlan, printSecrets: boolean): void {
  const clients = clientsGivenASecret(plan);
  if (clients.length === 0 || runtime.stdoutIsTerminal || printSecrets) return;
  throw new CliError(
    printable(
      `The plan creates ${clients.length === 1 ? 'a client' : 'clients'} that authenticate${clients.length === 1 ? 's' : ''} with a secret (${clients.join(', ')}), and the import prints each secret once on standard output, which is not a terminal here: a CI log or a file would keep it. Nothing was applied. Run the import from a terminal, or give --print-secrets where the output may hold a secret.`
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

/** Send the apply, with the approval `approvalId` when there is one. */
async function sendApply(context: ImportContext, approvalId: string | undefined) {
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
  const { runtime } = context;
  // The approval the last apply carried, if any.
  let carried = given;
  for (;;) {
    const response = await sendApply(context, carried);
    if (response.status === 200) {
      let result: ApplyResult;
      try {
        result = JSON.parse(response.text) as ApplyResult;
      } catch {
        throw new CliError('The import was applied, but its answer is not JSON.');
      }
      reportApplied(runtime, result);
      return EXIT.ok;
    }
    const problem = problemOf(response.status, response.text);
    if (problem.status !== 403 || problem.code !== 'approval_required') {
      const error = new AdminApiError(problem, 'The import');
      if (problem.code === 'plan_changed') {
        throw new CliError(
          `${error.message}\nThe realm changed since the dry run, and nothing was applied: run the import again to plan against the realm as it stands.`
        );
      }
      throw error;
    }

    let approval: Approval;
    if (carried === undefined) {
      approval = await fileApproval(context);
    } else {
      approval = await readApproval(context, carried);
      if (approval.status === 'approved') {
        // Approved, and refused all the same: it approves another request.
        throw new CliError(
          `The approval ${approval.id} is approved, but not for this import: it was filed for another file, plan or caller. Run the import without --approval to file one for this plan.`
        );
      }
    }
    if (approval.status !== 'pending') throw closedApproval(approval);
    announce(runtime, approval);
    if (!context.wait) {
      runtime.stdout(
        `Once it is approved, run the import again with --approval ${approval.id}; add --wait to wait for it there.\n`
      );
      return EXIT.approvalRequired;
    }
    carried = (await waitForApproval(context, approval)).id;
  }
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
    if (reason !== undefined && [...reason].length > MAX_REASON_LENGTH) {
      throw new UsageError(`--reason holds at most ${MAX_REASON_LENGTH} characters.`);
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
        body: applyBody(file, prune, plan.digest),
        wait: switchFlag(values, 'wait'),
        ...(reason === undefined ? {} : { reason }),
      },
      approval
    );
  },
};
