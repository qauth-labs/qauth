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
  type ApprovalWording,
  MAX_REASON_LENGTH,
  sendApproved,
} from './approval';
import { adminClientOf, REALM_FLAGS, realmPath, SPLIT_SCOPE } from './shared';

/**
 * `qauth realm split` (ADR-019 Decision 1): the operator-realm split, as any
 * caller of the admin API runs it.
 *
 * In simple mode the deployment's one realm is also the operator realm. The
 * split (`POST …/realms/{operatorRealmId}/split`, `realms.operator.split`)
 * creates the operator realm as a realm of its own, on a host of its own,
 * moves the operator flag to it, and enrols its first admin; the former
 * operator realm keeps its host and issuer. It is a security operation:
 * the server answers `403 approval_required`, and the CLI files, announces
 * and waits for the approval as `qauth realm import` does.
 *
 * The answer holds a live secret, the one-time enrolment URL of the new
 * operator realm's first admin. It is printed once, to standard output, in
 * a labeled block, and written to no file. When standard output is not a
 * terminal, the split is refused before anything is sent, unless
 * `--print-secrets` says the output may hold a secret.
 */

/** The operation a split's approval is filed for. */
const SPLIT_OPERATION = 'realms.operator.split';

/** The longest life of an enrolment URL the server takes, in minutes. */
const MAX_ENROLMENT_MINUTES = 1_440;

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  name: { type: 'string' },
  // `--issuer` is taken by the remote flags (the operator realm's issuer
  // the admin token is got from); the new realm's issuer is `--new-issuer`.
  'new-issuer': { type: 'string' },
  'expires-in': { type: 'string' },
  wait: { type: 'boolean' },
  approval: { type: 'string' },
  reason: { type: 'string' },
  'print-secrets': { type: 'boolean' },
} as const);

/** How the split's approval messages name it. */
const WORDING: ApprovalWording = Object.freeze({
  noun: 'split',
  why: 'The split is a security operation, so it needs an approval.',
  misfiled:
    'it was filed for another name, issuer or caller. Run the split without --approval to file one for this split.',
});

/** The body of the split. */
interface SplitBody {
  readonly name: string;
  readonly issuer: string;
  readonly enrolmentExpiresInMinutes?: number;
}

/** The answer of a split: the new operator realm, and what the split did. */
interface SplitResult {
  readonly id: string;
  readonly name: string;
  readonly issuer: string;
  readonly hosts?: readonly { readonly host: string; readonly kind: string }[];
  readonly formerOperatorRealm: { readonly id: string; readonly name: string };
  readonly enrolment: {
    readonly accountId: string;
    readonly grantId: string;
    readonly role: string;
    readonly url: string;
    readonly expiresAt: string;
    readonly approvesFrom: string;
  };
  readonly revokedGrants?: readonly string[];
  readonly stoppedServiceAccounts?: readonly {
    readonly id: string;
    readonly name: string;
  }[];
  readonly notices?: readonly string[];
}

/**
 * The `--expires-in` minutes, when given.
 *
 * @throws UsageError when it is not a whole number from 1 to 1440
 */
function expiresInOf(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const minutes = /^\d{1,4}$/.test(value) ? Number(value) : Number.NaN;
  if (!(minutes >= 1 && minutes <= MAX_ENROLMENT_MINUTES)) {
    throw new UsageError(
      `--expires-in must be a whole number of minutes from 1 to ${MAX_ENROLMENT_MINUTES}.`
    );
  }
  return minutes;
}

/**
 * Refuse a split whose enrolment URL would be printed where it is kept.
 *
 * @throws CliError when standard output is not a terminal and
 *   `--print-secrets` is not given
 */
function checkWhereTheUrlGoes(runtime: Runtime, printSecrets: boolean): void {
  if (runtime.stdoutIsTerminal || printSecrets) return;
  throw new CliError(
    "The split answers the enrolment URL of the new operator realm's first admin, a live secret, and prints it once on standard output, which is not a terminal here, or is a CI job's: a CI log or a file would keep it. Nothing was sent. Run the split from a terminal, or give --print-secrets where the output may hold a secret."
  );
}

/** `result` as a split's answer, or a failure. */
function splitResultOf(text: string): SplitResult {
  let value: Partial<SplitResult> | null;
  try {
    value = JSON.parse(text) as Partial<SplitResult> | null;
  } catch {
    value = null;
  }
  if (
    typeof value?.id !== 'string' ||
    typeof value.name !== 'string' ||
    typeof value.issuer !== 'string' ||
    typeof value.formerOperatorRealm?.id !== 'string' ||
    typeof value.enrolment?.url !== 'string'
  ) {
    throw new CliError(
      'The split was applied, but its answer is not the one expected: the enrolment URL cannot be shown. Read the new operator realm through the admin API.'
    );
  }
  return value as SplitResult;
}

/** Print what the split did, and the enrolment URL, once. */
function reportSplit(runtime: Runtime, result: SplitResult): void {
  const former = result.formerOperatorRealm;
  const revoked = result.revokedGrants?.length ?? 0;
  const stopped = result.stoppedServiceAccounts ?? [];
  const lines = [
    `Split the operator realm: realm ${result.name} (${result.id}) is the operator realm now.`,
    `  issuer: ${result.issuer}`,
    ...(result.hosts ?? []).map(
      ({ host, kind }) => `  host: ${host} (${kind})`
    ),
    `The former operator realm, ${former.name} (${former.id}), keeps its host and issuer, and is not the operator realm any more.`,
    `Revoked ${revoked} admin ${revoked === 1 ? 'grant' : 'grants'}.`,
    'The service account that ran this split lived in the former operator realm: it is refused from now on.',
  ];
  if (stopped.length > 0) {
    lines.push(
      `Stopped ${stopped.length} service ${stopped.length === 1 ? 'account' : 'accounts'} of the former operator realm:`,
      ...stopped.map((account) => `  ${account.name} (${account.id})`),
      "They are refused from now on: create them again in the new operator realm with the host's service-accounts create command."
    );
  }
  lines.push(...(result.notices ?? []));
  runtime.stdout(lines.map(printable).join('\n') + '\n');

  const { enrolment } = result;
  const block = [
    '',
    "The enrolment URL of the new operator realm's first admin, shown this once: it",
    'works once, until it expires. Open it in the browser of the admin it enrols;',
    'never send it where it is kept.',
    ...(runtime.stdoutIsTerminal
      ? []
      : [
          'Standard output is not a terminal: wherever it goes, such as a CI log or a file,',
          'now holds this URL. Remove it from there once it is used.',
        ]),
    '----- BEGIN QAUTH ADMIN ENROLMENT -----',
    `account_id: ${printable(enrolment.accountId)}`,
    `grant_id: ${printable(enrolment.grantId)}`,
    `role: ${printable(enrolment.role)}`,
    `expires_at: ${printable(enrolment.expiresAt)}`,
    `approves_from: ${printable(enrolment.approvesFrom)}`,
    `url: ${printable(enrolment.url)}`,
    '----- END QAUTH ADMIN ENROLMENT -----',
    '',
  ];
  runtime.stdout(block.join('\n'));
}

export const splitCommand: Command = {
  name: 'split',
  summary:
    'Split the operator realm off the default realm, onto a host of its own.',
  usage: [
    'Usage: qauth realm split --realm <id> --name <name> --new-issuer <url>',
    '                         [--expires-in <minutes>] [--wait] [--approval <id>]',
    '                         [--reason <text>] [--print-secrets]',
    '',
    'Creates the operator realm as a realm of its own, on a host of its own, and moves',
    'the operator flag to it (realms.operator.split, a security operation); the former',
    'operator realm keeps its host and issuer. The split needs an approval: the CLI files',
    "it, prints its page's URL and exits 3. The new operator realm's first admin is",
    'enrolled with a one-time URL, printed once, on standard output, and only to a',
    'terminal unless --print-secrets is given. The service accounts of the former',
    'operator realm, the one running this command among them, are refused from then on.',
    '',
    '  --realm <id>             the operator realm, by its id',
    "  --name <name>            the new operator realm's name",
    "  --new-issuer <url>       the new operator realm's issuer, on a host of its own",
    "  --expires-in <minutes>   how long the enrolment URL works, 1 to 1440 (the server's",
    '                           default: 60)',
    '  --wait                   wait for the approval, then split; fail if it is declined or',
    '                           expires',
    '  --approval <id>          split with this approval, once it is approved',
    '  --reason <text>          why, shown to the approver as quoted text',
    '  --print-secrets          print the enrolment URL when standard output is not a',
    '                           terminal, such as a CI log or a file, which keeps it',
    '',
    REMOTE_USAGE,
  ].join('\n'),

  async run(args, runtime) {
    const values = parseFlags(args, FLAGS);
    const realmId = uuidFlag(values, 'realm', "the operator realm's id");
    const name = requiredFlag(values, 'name', "the new operator realm's name");
    const issuer = requiredFlag(
      values,
      'new-issuer',
      "the new operator realm's issuer"
    );
    const expiresIn = expiresInOf(stringFlag(values, 'expires-in'));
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
    checkWhereTheUrlGoes(runtime, switchFlag(values, 'print-secrets'));
    const client = adminClientOf(values, runtime, SPLIT_SCOPE);

    const body: SplitBody = {
      name,
      issuer,
      ...(expiresIn === undefined
        ? {}
        : { enrolmentExpiresInMinutes: expiresIn }),
    };
    const context = {
      runtime,
      client,
      realmId,
      operation: SPLIT_OPERATION,
      body,
      wait: switchFlag(values, 'wait'),
      wording: WORDING,
      ...(reason === undefined ? {} : { reason }),
    };
    const response = await sendApproved(context, approval, (approvalId) =>
      client.send({
        method: 'POST',
        path: `${realmPath(realmId)}/split`,
        body,
        ...(approvalId === undefined
          ? {}
          : { headers: { 'qauth-approval': approvalId } }),
      })
    );
    if (response === EXIT.approvalRequired) return response;
    if (response.status !== 201) {
      throw new AdminApiError(
        problemOf(response.status, response.text),
        'The split'
      );
    }
    reportSplit(runtime, splitResultOf(response.text));
    return EXIT.ok;
  },
};
