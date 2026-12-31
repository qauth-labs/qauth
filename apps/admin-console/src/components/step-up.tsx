import { Alert, Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useCallback, useId, useRef, useState } from 'react';

import type {
  ApprovalView,
  OperationRequestInput,
  PreviewResult,
  StepUpResult,
} from '../server/step-up';

/**
 * THE STEP-UP IN THE BROWSER (#677): a page that runs a security operation
 * calls {@link useSecurityOperation}, which posts to the step-up function
 * (`POST /actions/step-up`, `server/step-up.ts`) and, while the operation
 * waits for its approval, shows {@link ApprovalNotice} and asks the function
 * again until the decision is in. The function waits on the server, up to 20
 * seconds a call, and retries the operation with the approval itself.
 */

/** The step-up function's route. */
export const STEP_UP_URL = '/actions/step-up';

/** How the browser posts to the step-up function: `fetch` by default. */
export type StepUpPost = (
  body: Record<string, unknown>
) => Promise<StepUpResult>;

/** Post `body` to the step-up function from the console's own page. */
export const postStepUp: StepUpPost = async (body) => {
  const response = await fetch(STEP_UP_URL, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
  });
  if (response.status === 401) return { kind: 'signedOut' };
  return (await response.json()) as StepUpResult;
};

/**
 * Ask the step-up function what a security operation would change, through
 * the admin API's preview of it (`realms.policies.update`'s, #589): the diff
 * a page shows before its step-up. Resolves `undefined` when the console
 * stopped answering.
 */
export async function previewOperation(
  operation: {
    readonly operation: string;
    readonly request: OperationRequestInput;
  },
  options: {
    readonly csrf: string;
    readonly returnTo: string;
    readonly post?: StepUpPost;
  }
): Promise<PreviewResult | undefined> {
  const post = options.post ?? postStepUp;
  try {
    const result = (await post({
      csrf: options.csrf,
      returnTo: options.returnTo,
      action: 'preview',
      ...operation,
    })) as StepUpResult | PreviewResult;
    switch (result.kind) {
      case 'preview':
      case 'refused':
      case 'signedOut':
      case 'signInAgain':
        return result;
      default:
        return undefined;
    }
  } catch {
    return undefined;
  }
}

/** The most `continue` calls one operation makes: past an approval's 5 minutes, it has expired. */
const MAX_CONTINUES = 30;

/**
 * Run a security operation through the step-up function: `start`, then, while
 * it answers `approval`, `continue` with the approval's id, telling
 * `onApproval` each time. Resolves with the function's last answer, and
 * rejects when one of its answers is not the function's.
 */
export async function runSecurityOperation(
  operation: {
    readonly operation: string;
    readonly request: OperationRequestInput;
    readonly reason?: string;
  },
  options: {
    readonly csrf: string;
    /** The page's path, where a new sign-in comes back to. */
    readonly returnTo: string;
    readonly post?: StepUpPost;
    readonly onApproval?: (approval: ApprovalView) => void;
  }
): Promise<StepUpResult> {
  const post: StepUpPost = async (body) => {
    const result = (await (options.post ?? postStepUp)(
      body
    )) as StepUpResult | null;
    // JSON that is not the function's, such as a gateway's error, is no answer to read.
    if (typeof result?.kind !== 'string')
      throw new TypeError('the step-up function gave no answer');
    return result;
  };
  const common = { csrf: options.csrf, returnTo: options.returnTo };
  let result = await post({ ...common, action: 'start', ...operation });
  for (
    let call = 0;
    result.kind === 'approval' && call < MAX_CONTINUES;
    call += 1
  ) {
    options.onApproval?.(result.approval);
    result = await post({
      ...common,
      action: 'continue',
      approvalId: result.approval.approvalId,
    });
  }
  return result.kind === 'approval'
    ? { kind: 'closed', reason: 'expired' }
    : result;
}

/** Where a security operation of the page stands. */
export type SecurityOperationState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'running' }
  | { readonly kind: 'waiting'; readonly approval: ApprovalView }
  | { readonly kind: 'finished'; readonly result: StepUpResult }
  /**
   * The console stopped answering before the operation's end (a failed request, or an answer that
   * is not the function's, such as a proxy's error page), or the admin API gave the console no
   * answer it could read: it may have run or not.
   */
  | { readonly kind: 'lost' };

/**
 * Whether `answer` stands for one that never came: the console's server got none it could read from
 * the admin API, or a gateway between them answered in its place. The step-up function gives both as
 * a refusal, by a code of its own (`server/step-up.ts`, `server/handler.ts`), but nothing refused the
 * operation: it may have run or not.
 */
const isNoAnswer = (answer: StepUpResult): boolean =>
  answer.kind === 'refused' &&
  answer.status >= 500 &&
  ['admin_api_unavailable', 'bad_response', 'unknown'].includes(answer.code);

/**
 * Run security operations from a page, and follow where the last one stands. `reset` forgets a
 * finished one, so the next starts from idle; it does nothing while one runs. `run` resolves with
 * the function's last answer, or `undefined` when no answer says whether it ran (`lost`): it never
 * rejects, so the page is never left waiting on an operation that stopped.
 */
export function useSecurityOperation(
  csrf: string,
  options: {
    /** How the operation's requests are posted: the step-up function's own route by default. */
    readonly post?: StepUpPost;
  } = {}
): {
  readonly state: SecurityOperationState;
  readonly run: (
    operation: string,
    request: OperationRequestInput,
    reason?: string
  ) => Promise<StepUpResult | undefined>;
  readonly reset: () => void;
} {
  const { post } = options;
  const [state, setState] = useState<SecurityOperationState>({ kind: 'idle' });
  const running = useRef(false);
  const run = useCallback(
    async (
      operation: string,
      request: OperationRequestInput,
      reason?: string
    ) => {
      if (running.current)
        return { kind: 'closed', reason: 'unknown' } as const;
      running.current = true;
      setState({ kind: 'running' });
      try {
        const result = await runSecurityOperation(
          { operation, request, ...(reason === undefined ? {} : { reason }) },
          {
            csrf,
            returnTo: `${window.location.pathname}${window.location.search}`,
            ...(post === undefined ? {} : { post }),
            onApproval: (approval) => setState({ kind: 'waiting', approval }),
          }
        );
        if (isNoAnswer(result)) {
          setState({ kind: 'lost' });
          return undefined;
        }
        setState({ kind: 'finished', result });
        return result;
      } catch {
        setState({ kind: 'lost' });
        return undefined;
      } finally {
        running.current = false;
      }
    },
    [csrf, post]
  );
  const reset = useCallback(() => {
    if (!running.current) setState({ kind: 'idle' });
  }, []);
  return { state, run, reset };
}

/**
 * The notice of an operation that waits for its approval: the link to the
 * realm's approval page, where the admin approves with their passkey (the
 * page leads to the ceremony app), and whether a second admin's approval is
 * recommended or mandatory there. With no other admin able to approve, it
 * says so: as a warning when a second approval is mandatory.
 */
export function ApprovalNotice({
  approval,
}: {
  readonly approval: ApprovalView;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const mandatory = approval.twoAdmin === 'mandatory';
  const alone = approval.eligibleApprovers === 0;
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {t('admin.step-up.heading')}
      </Heading>
      {approval.title === null ? null : (
        <Text className="font-semibold">{approval.title}</Text>
      )}
      <Text>{t('admin.step-up.body')}</Text>
      <Text>
        {mandatory
          ? t('admin.step-up.mandatory', { count: approval.approvalsRequired })
          : t('admin.step-up.recommended')}
      </Text>
      {alone ? (
        <Alert variant={mandatory ? 'warning' : 'info'}>
          {t('admin.step-up.single-admin')}
        </Alert>
      ) : null}
      <Link href={approval.approvalUrl} target="_blank">
        {t('admin.step-up.open')}
      </Link>
      <Alert variant="info">{t('admin.step-up.waiting')}</Alert>
    </section>
  );
}

/** What a finished security operation's page says. */
export function StepUpOutcome({
  result,
  labelOf,
}: {
  readonly result: StepUpResult;
  /** The name of the field a refusal's issue points at (`/redirectUris`), when the page has one. */
  readonly labelOf?: (pointer: string) => string | undefined;
}) {
  const { t } = useTranslator();
  switch (result.kind) {
    case 'done':
      return <Alert variant="success">{t('admin.step-up.done')}</Alert>;
    case 'closed':
      return (
        <Alert variant="warning">
          {t('admin.step-up.closed', { reason: result.reason })}
        </Alert>
      );
    case 'signInAgain':
      return (
        <Alert variant="warning">
          {t('admin.step-up.sign-in-again')}{' '}
          <a href={result.url}>{t('admin.step-up.sign-in-again-action')}</a>
        </Alert>
      );
    case 'signedOut':
      return <Alert variant="warning">{t('admin.step-up.signed-out')}</Alert>;
    case 'refused':
      return (
        <Alert variant="error">
          {t('admin.step-up.refused', { errorCode: result.code })}
          {result.issues === undefined || result.issues.length === 0 ? null : (
            // What the admin API named at fault: its messages name a member, never a value.
            <ul
              data-refusal-issues=""
              className="flex list-disc flex-col gap-1 ps-5 pt-2"
            >
              {result.issues.map((issue) => {
                const label = labelOf?.(issue.pointer);
                return (
                  <li key={`${issue.pointer}\u0000${issue.message}`}>
                    {label === undefined ? (
                      <code className="font-mono">{issue.pointer || '/'}</code>
                    ) : (
                      <span className="font-medium">{label}</span>
                    )}{' '}
                    {issue.message}
                  </li>
                );
              })}
            </ul>
          )}
        </Alert>
      );
    case 'approval':
      return <ApprovalNotice approval={result.approval} />;
  }
}
