import { isUuid } from '../../args';
import { CliError } from '../../errors';
import { EXIT } from '../../exit-codes';
import type { AdminClient, AdminResponse } from '../../remote/admin-client';
import { problemOf } from '../../remote/problem';
import type { Runtime } from '../../runtime';
import { printable } from '../../text';
import { realmPath } from './shared';

/**
 * THE APPROVAL OF A SECURITY OPERATION, AS THE REALM COMMANDS GET IT (#531,
 * #532): what `qauth realm import` and `qauth realm split` share.
 *
 * A request the admin API answers `403 approval_required` is filed for
 * approval as it is (`approvals.create`, `POST …/approvals`): the same
 * operation, the same body. The CLI prints the approval page's URL and exits
 * 3; a human admin approves it there, and the command is run again with
 * `--approval <id>`. With `--wait` the CLI reads the approval until it is
 * approved, denied or expired, and on approval sends the request again with
 * `QAuth-Approval`.
 */

/** How often `--wait` reads the approval. */
export const APPROVAL_POLL_INTERVAL_MS = 5_000;

/** The longest reason an approval takes (approvals.create). */
export const MAX_REASON_LENGTH = 500;

/** An approval, as the admin API answers it. */
export interface Approval {
  readonly id: string;
  readonly status:
    | 'pending'
    | 'approved'
    | 'denied'
    | 'cancelled'
    | 'consumed'
    | 'expired';
  readonly approvalUrl: string;
  readonly expiresAt: string;
  readonly approvalsRequired: number;
}

/** How a command's messages name what needs the approval. */
export interface ApprovalWording {
  /** The command, as "run the … again" names it: `import`, `split`. */
  readonly noun: string;
  /** The line that says why the request needs an approval. */
  readonly why: string;
  /**
   * What an approved approval refused all the same is told, after "it": the
   * request it was filed for, and how to file one for this request.
   */
  readonly misfiled: string;
}

/** A request that may need an approval, and what to file for it. */
export interface ApprovalContext {
  readonly runtime: Runtime;
  readonly client: AdminClient;
  /** The realm the approval is filed in, by its id (a UUID the caller checked). */
  readonly realmId: string;
  /** The operation the approval is filed for, such as `realms.imports.apply`. */
  readonly operation: string;
  /** The request's body, which the approval binds to. */
  readonly body: unknown;
  readonly wait: boolean;
  readonly reason?: string;
  readonly wording: ApprovalWording;
}

/** `value` as an approval, or a failure naming `what`. */
export function approvalOf(value: unknown, what: string): Approval {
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

/** File the approval of `context.body`, for the request the server refused. */
export async function fileApproval(
  context: ApprovalContext
): Promise<Approval> {
  const filed = await context.client.json<unknown>(
    {
      method: 'POST',
      path: `${realmPath(context.realmId)}/approvals`,
      body: {
        operation: context.operation,
        body: context.body,
        ...(context.reason === undefined ? {} : { reason: context.reason }),
      },
    },
    'Filing the approval'
  );
  return approvalOf(filed, 'Filing the approval');
}

/** The approval `approvalId` as it stands. */
export async function readApproval(
  context: ApprovalContext,
  approvalId: string
): Promise<Approval> {
  const read = await context.client.json<unknown>(
    {
      method: 'GET',
      path: `${realmPath(context.realmId)}/approvals/${approvalId}`,
    },
    `Reading the approval ${approvalId}`
  );
  return approvalOf(read, `Reading the approval ${approvalId}`);
}

/** Why an approval that is neither pending nor approved lets nothing apply. */
export function closedApproval(
  approval: Approval,
  wording: ApprovalWording
): CliError {
  const reasons: Record<string, string> = {
    denied: 'was declined',
    cancelled: 'was withdrawn',
    expired: 'expired before it was approved',
    consumed: 'was used by an earlier request',
  };
  return new CliError(
    printable(
      `The approval ${approval.id} ${reasons[approval.status] ?? `is ${approval.status}`}: nothing was applied. Run the ${wording.noun} again to file a new one.`
    )
  );
}

/** Print where the approval waits to be given. */
export function announce(
  runtime: Runtime,
  approval: Approval,
  wording: ApprovalWording
): void {
  const who =
    approval.approvalsRequired > 1
      ? `${approval.approvalsRequired} approvals, each by a different human admin`
      : "a human admin's approval";
  runtime.stdout(
    [
      '',
      wording.why,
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
export async function waitForApproval(
  context: ApprovalContext,
  filed: Approval
): Promise<Approval> {
  const { runtime, wording } = context;
  const expiresAt = Date.parse(filed.expiresAt);
  runtime.stderr(`Waiting for the approval ${filed.id}…\n`);
  let approval = filed;
  for (;;) {
    if (approval.status === 'approved') return approval;
    if (approval.status !== 'pending') throw closedApproval(approval, wording);
    if (!Number.isNaN(expiresAt) && runtime.now() > expiresAt) {
      throw closedApproval({ ...approval, status: 'expired' }, wording);
    }
    await runtime.sleep(APPROVAL_POLL_INTERVAL_MS);
    approval = await readApproval(context, approval.id);
  }
}

/**
 * Send the request with `send`, filing and waiting for its approval as
 * needed: `send` is given the approval to carry, if any. Answers the first
 * answer that is not `403 approval_required`, for the caller to read, or
 * {@link EXIT.approvalRequired} when an approval was filed or is still
 * pending and `--wait` was not given.
 *
 * @throws CliError when the approval is closed, or approved for another request
 */
export async function sendApproved(
  context: ApprovalContext,
  given: string | undefined,
  send: (approvalId: string | undefined) => Promise<AdminResponse>
): Promise<AdminResponse | typeof EXIT.approvalRequired> {
  const { runtime, wording } = context;
  // The approval the last request carried, if any.
  let carried = given;
  for (;;) {
    const response = await send(carried);
    const problem =
      response.status === 403
        ? problemOf(response.status, response.text)
        : undefined;
    if (problem?.code !== 'approval_required') return response;

    let approval: Approval;
    if (carried === undefined) {
      approval = await fileApproval(context);
    } else {
      approval = await readApproval(context, carried);
      if (approval.status === 'approved') {
        // Approved, and refused all the same: it approves another request.
        throw new CliError(
          `The approval ${approval.id} is approved, but not for this ${wording.noun}: ${wording.misfiled}`
        );
      }
    }
    if (approval.status !== 'pending') throw closedApproval(approval, wording);
    announce(runtime, approval, wording);
    if (!context.wait) {
      runtime.stdout(
        `Once it is approved, run the ${wording.noun} again with --approval ${approval.id}; add --wait to wait for it there.\n`
      );
      return EXIT.approvalRequired;
    }
    carried = (await waitForApproval(context, approval)).id;
  }
}
