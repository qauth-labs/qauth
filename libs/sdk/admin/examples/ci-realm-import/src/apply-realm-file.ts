/**
 * Apply a realm file from CI, the way `qauth realm import` does by hand:
 * plan it (a dry run that changes nothing), apply exactly that plan, and when
 * the plan holds a security change, wait for a human admin to approve it,
 * then apply it again. A service account never approves: the approval page's
 * URL goes to the job's log, where a human finds it.
 */
import type { AdminClient } from '@qauth-labs/admin';

export interface ApplyRealmFileOptions {
  /** A client of the admin API, authenticated as the CI job's service account. */
  readonly client: AdminClient;
  /** The realm the file describes. */
  readonly realmId: string;
  /** The realm file, as JSON. */
  readonly file: Record<string, unknown>;
  /** Why the job applies it: an approver reads it beside the change. */
  readonly reason: string;
  /** Whether what the realm has and the file leaves out is deleted. */
  readonly prune?: boolean;
  /** How long to wait for a human, in milliseconds; an approval lives 5 minutes. */
  readonly approvalTimeoutMs?: number;
  /** How often to read the approval while waiting, in milliseconds. */
  readonly approvalIntervalMs?: number;
  /** Where progress goes, a line at a time: never a token or a proof. */
  readonly report?: (line: string) => void;
}

/** What the job did. */
export interface ApplyRealmFileResult {
  /** Whether a change was applied: a file the realm already matches applies nothing. */
  readonly applied: boolean;
  /** The digest of the plan. */
  readonly digest: string;
  /** How many changes the plan held. */
  readonly changes: number;
}

export async function applyRealmFile(
  options: ApplyRealmFileOptions
): Promise<ApplyRealmFileResult> {
  const { client, realmId, file, reason } = options;
  const report = options.report ?? (() => undefined);
  const prune = options.prune ?? false;

  const plan = await client.realms.imports.plan({
    path: { realmId },
    body: { mode: 'dry-run', prune, file },
  });
  const { digest, changes, approvalRequired } = plan.data;
  report(
    `plan ${digest}: ${changes.length} change(s)${approvalRequired ? ', a human must approve it' : ''}`
  );
  if (changes.length === 0) return { applied: false, digest, changes: 0 };

  // The apply names the plan's digest, in its body and its If-Match: the
  // server applies that plan or nothing, so a realm that moved meanwhile
  // is never changed by a plan nobody read.
  let outcome = await client.realms.imports.apply(
    {
      path: { realmId },
      headers: { 'if-match': `"${digest}"` },
      body: { mode: 'apply', prune, planDigest: digest, file },
    },
    { reason }
  );
  while (outcome.kind === 'pendingApproval') {
    const { approval } = outcome;
    report(`waiting for an approval until ${approval.expiresAt}: ${approval.approvalUrl}`);
    // Rejects with an ApprovalError when nobody approves in time, or an
    // approver declines: the job fails, and nothing was applied.
    await client.waitForApproval(approval.id, {
      realmId,
      ...(options.approvalTimeoutMs === undefined ? {} : { timeoutMs: options.approvalTimeoutMs }),
      ...(options.approvalIntervalMs === undefined
        ? {}
        : { intervalMs: options.approvalIntervalMs }),
    });
    report(`approved: applying plan ${digest}`);
    outcome = await outcome.retry();
  }
  report(`applied plan ${digest} to realm ${outcome.data.realmId}`);
  return { applied: true, digest, changes: changes.length };
}
