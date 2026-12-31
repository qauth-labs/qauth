import { Alert, Button, CopyField, Heading, Link, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import {
  type ChangeDirection,
  StepUpDialog,
  useForgetOnPageHide,
} from '@qauth-labs/ui/interactive';
import { useEffect, useId, useMemo, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import type {
  ImportIssue,
  ImportPlan,
  ImportSourceInput,
  PlanResult,
} from '../server/realm-file';
import {
  REALM_IMPORT_ACTION_PATH,
  secretScreenOf,
} from '../server/realm-file-path';
import type { StepUpResult } from '../server/step-up';
import { ChangeOutcome } from './administration';
import { sectionHref } from './console-shell';
import { useStepUpState } from './settings';
import {
  ApprovalNotice,
  postStepUp,
  StepUpOutcome,
  type StepUpPost,
  useSecurityOperation,
} from './step-up';

/**
 * THE REVIEW OF A REALM FILE'S IMPORT (#707, ADR-020 fork G, ADR-019
 * Decision 11): the plan the admin API's dry run answers (`realms.imports.plan`),
 * as a table of changes, and Apply, which runs it through the console's
 * step-up function, bound to the plan's digest.
 *
 * - Each change says which way it moves (tightening, loosening or neutral),
 *   whether it is a security change, and the permissions it needs, as the
 *   admin API says: the console decides none of it. The plan's class is its
 *   strictest change's, and it sets the step-up: a plan with a security
 *   change takes the passkey approval, one with writes alone runs at once.
 * - Deletions are shown apart, and planned only when the admin asks for a
 *   prune: nothing is deleted by default.
 * - A secret the import needs and cannot carry (`secretsToSet`) links to the
 *   screen where it is set.
 * - Apply names the digest of the plan shown. A realm or a source that moved
 *   since makes another plan, which the admin API refuses (`plan_changed`):
 *   the page plans again, and the new plan needs a new approval.
 */

/** How the page posts to the import route: `fetch` by default. */
export type ImportPost = (
  body: Record<string, unknown>
) => Promise<PlanResult | StepUpResult>;

/** Post `body` to the import route from the console's own page. */
export const postRealmImport: ImportPost = async (body) => {
  const response = await fetch(REALM_IMPORT_ACTION_PATH, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
  });
  if (response.status === 401) return { kind: 'signedOut' };
  return (await response.json()) as PlanResult | StepUpResult;
};

/** The page's path, where a new sign-in comes back to. */
const currentPath = () =>
  `${window.location.pathname}${window.location.search}`;

/**
 * Ask the import route for the plan of importing `source` into `realmId`: the dry run, which
 * applies nothing. Resolves `undefined` when the console stopped answering.
 */
export async function planRealmImport(
  input: {
    readonly realmId: string;
    readonly prune: boolean;
    readonly source: ImportSourceInput;
  },
  options: { readonly csrf: string; readonly post?: ImportPost }
): Promise<PlanResult | undefined> {
  const post = options.post ?? postRealmImport;
  try {
    const result = await post({
      csrf: options.csrf,
      returnTo: currentPath(),
      action: 'plan',
      realmId: input.realmId,
      prune: input.prune,
      ...input.source,
    });
    switch (result.kind) {
      case 'plan':
      case 'invalid':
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

/**
 * The step-up function's post for the apply of `plan`: its `start` goes to the import route, which
 * files the apply with the plan's digest; its `continue` to the step-up function, as any other.
 */
export function applyPost(
  input: {
    readonly realmId: string;
    readonly prune: boolean;
    readonly planDigest: string;
    readonly source: ImportSourceInput;
  },
  post: ImportPost = postRealmImport,
  stepUpPost: StepUpPost = postStepUp
): StepUpPost {
  return async (body) => {
    if (body['action'] !== 'start') return stepUpPost(body);
    const reason = body['reason'];
    return (await post({
      csrf: body['csrf'],
      returnTo: body['returnTo'],
      action: 'apply',
      realmId: input.realmId,
      prune: input.prune,
      planDigest: input.planDigest,
      ...input.source,
      ...(typeof reason === 'string' ? { reason } : {}),
    })) as StepUpResult;
  };
}

/** The words of a change's direction. Each key is written out, so the catalog check reads it. */
function directionText(t: Translator['t'], direction: ChangeDirection): string {
  switch (direction) {
    case 'tightening':
      return t('admin.realm-file.direction.tightening');
    case 'loosening':
      return t('admin.realm-file.direction.loosening');
    case 'neutral':
      return t('admin.realm-file.direction.neutral');
  }
}

const DIRECTION_TONES: Record<ChangeDirection, string> = {
  tightening: 'border-success/40 text-success',
  loosening: 'border-warning/40 text-warning',
  neutral: 'border-border text-muted-foreground',
};

type PlanChange = ImportPlan['changes'][number];

/** A change's direction, read defensively: an unknown one is taken as loosening. */
const directionOf = (change: PlanChange): ChangeDirection =>
  Object.hasOwn(DIRECTION_TONES, change.direction)
    ? change.direction
    : 'loosening';

/** What a change changes: the section, the item by its natural key, and the field. */
function targetOf(change: PlanChange): string {
  const parts = [change.section, change.key, change.path].filter(
    (part): part is string => typeof part === 'string' && part !== ''
  );
  return parts.join(' · ');
}

/** A value of a plan, as one line of text: a string as itself, anything else as JSON. */
function valueText(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return typeof value === 'string' ? value : JSON.stringify(value);
}

/** Whether a change is of a client's agent mode: an empty one permits none, where "None" would read as no ceiling. */
const isAgentMode = (change: PlanChange) =>
  change.section === 'clients' && change.path === 'max_agent_mode';

/** A value of a change: a secret's is never shown, an absent one says so, in the words of `absent`. */
function PlanValue({
  value,
  secret,
  absent,
}: {
  readonly value: unknown;
  readonly secret: boolean;
  readonly absent: string;
}) {
  const { t } = useTranslator();
  if (secret)
    return <span className="italic">{t('admin.realm-file.secret-value')}</span>;
  const text = valueText(value);
  if (text === null) {
    return <span className="text-muted-foreground italic">{absent}</span>;
  }
  return <code className="font-mono text-xs wrap-anywhere">{text}</code>;
}

/**
 * The changes of a plan, as a table named by its caption: each change a row headed by what it
 * changes, its value before and after, and which way it moves, its class and the permissions it
 * needs. A change that describes the sandbox's environment is marked so, and whether it was
 * selected; one that needs a secret the import cannot carry says so.
 */
export function PlanTable({
  caption,
  changes,
}: {
  readonly caption: string;
  readonly changes: readonly PlanChange[];
}) {
  const { t } = useTranslator();
  const captionId = useId();
  return (
    <div className="overflow-x-auto">
      <table
        aria-labelledby={captionId}
        data-plan-table=""
        className="w-full min-w-[40rem] table-fixed border-collapse text-start text-sm"
      >
        <caption
          id={captionId}
          className="text-foreground pb-2 text-start font-semibold"
        >
          {caption}
        </caption>
        <thead>
          <tr className="border-border text-muted-foreground border-b">
            <th scope="col" className="w-1/4 py-2 pe-3 font-medium">
              {t('admin.realm-file.column.target')}
            </th>
            <th scope="col" className="py-2 pe-3 font-medium">
              {t('admin.realm-file.column.before')}
            </th>
            <th scope="col" className="py-2 pe-3 font-medium">
              {t('admin.realm-file.column.after')}
            </th>
            <th scope="col" className="w-1/4 py-2 font-medium">
              {t('admin.realm-file.column.change')}
            </th>
          </tr>
        </thead>
        <tbody>
          {changes.map((change) => {
            const direction = directionOf(change);
            const changeClass = change.class === 'write' ? 'write' : 'security';
            const absent = isAgentMode(change)
              ? t('admin.clients.agent-mode.none')
              : t('admin.realm-file.no-value');
            return (
              <tr
                key={`${change.section}\u0000${change.key ?? ''}\u0000${change.path}\u0000${change.op}`}
                data-section={change.section}
                data-key={change.key ?? undefined}
                data-path={change.path}
                data-op={change.op}
                data-direction={direction}
                data-class={changeClass}
                data-environment={change.environmentBound ? 'bound' : undefined}
                data-selected={change.selected ? 'true' : undefined}
                className="border-border border-b"
              >
                <th
                  scope="row"
                  className="text-foreground py-2 pe-3 align-top font-medium wrap-anywhere"
                >
                  <span className="flex flex-col items-start gap-1">
                    <code className="font-mono text-xs">
                      {targetOf(change)}
                    </code>
                    <span className="text-muted-foreground text-xs font-normal">
                      {opText(t, change.op)}
                    </span>
                  </span>
                </th>
                <td className="text-body py-2 pe-3 align-top">
                  <PlanValue
                    value={change.before}
                    secret={change.secret}
                    absent={absent}
                  />
                </td>
                <td className="text-foreground py-2 pe-3 align-top">
                  <PlanValue
                    value={change.after}
                    secret={change.secret}
                    absent={absent}
                  />
                </td>
                <td className="py-2 align-top">
                  <span className="flex flex-col items-start gap-1">
                    <span
                      className={`rounded-control border px-1.5 py-0.5 text-xs font-medium ${DIRECTION_TONES[direction]}`}
                    >
                      {directionText(t, direction)}
                    </span>
                    <span className="text-muted-foreground text-xs">
                      {changeClass === 'security'
                        ? t('admin.realm-file.class.security')
                        : t('admin.realm-file.class.write')}
                    </span>
                    {change.permissions.length === 0 ? null : (
                      <span className="text-muted-foreground text-xs">
                        {t('admin.realm-file.needs', {
                          permissions: change.permissions.join(', '),
                        })}
                      </span>
                    )}
                    {change.environmentBound ? (
                      <span className="text-foreground text-xs font-medium">
                        {change.selected
                          ? t('admin.realm-file.mark.environment-selected')
                          : t('admin.realm-file.mark.environment')}
                      </span>
                    ) : null}
                    {change.needsSecret ? (
                      <span className="text-foreground text-xs font-medium">
                        {t('admin.realm-file.mark.needs-secret')}
                      </span>
                    ) : null}
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** What a change does to its target. Each key is written out, so the catalog check reads it. */
function opText(t: Translator['t'], op: PlanChange['op']): string {
  switch (op) {
    case 'create':
      return t('admin.realm-file.op.create');
    case 'update':
      return t('admin.realm-file.op.update');
    case 'delete':
      return t('admin.realm-file.op.delete');
  }
}

/** The issues of a file or a source the admin API refused, each under the member it names. */
export function ImportIssues({
  issues,
  traceId,
  heading,
}: {
  readonly issues: readonly ImportIssue[];
  readonly traceId: string | null;
  readonly heading: string;
}) {
  const { t } = useTranslator();
  return (
    <Alert variant="error" title={heading} data-import-issues="">
      {issues.length === 0 ? null : (
        <ul className="flex list-disc flex-col gap-1 ps-5">
          {issues.map((issue) => (
            <li key={`${issue.pointer}\u0000${issue.message}`}>
              <code className="font-mono">
                {issue.pointer.replace(/^\/file(?=\/|$)/, '') || '/'}
              </code>{' '}
              {issue.message}
            </li>
          ))}
        </ul>
      )}
      {traceId === null ? null : (
        <p className="font-mono text-xs">
          {t('admin.server-info.failed-trace', { traceId })}
        </p>
      )}
    </Alert>
  );
}

/** A client secret an import created, as the apply answers it: shown once. */
interface CreatedSecret {
  readonly client_id: string;
  readonly clientSecret: string;
}

/** The secrets of the clients an apply created, from its answer. */
function createdSecretsOf(data: unknown): CreatedSecret[] {
  if (typeof data !== 'object' || data === null) return [];
  const secrets = (data as { readonly createdClientSecrets?: unknown })
    .createdClientSecrets;
  if (!Array.isArray(secrets)) return [];
  return secrets.filter(
    (entry): entry is CreatedSecret =>
      typeof entry === 'object' &&
      entry !== null &&
      typeof entry.client_id === 'string' &&
      typeof entry.clientSecret === 'string'
  );
}

/**
 * The review of a plan, and its Apply. `source` is what the plan was made from, which the apply
 * sends again with the plan's digest; `onPlanAgain` plans the import again, once the plan shown
 * no longer holds (it moved, or it ran). `onApplying` hears whether the apply runs or waits for
 * its approval, so the page keeps what would plan again (and drop this review) still meanwhile.
 */
export function ImportReview({
  view,
  plan,
  source,
  onPlanAgain,
  onApplying,
  importPost,
}: {
  readonly view: ConsoleView;
  readonly plan: ImportPlan;
  readonly source: ImportSourceInput;
  readonly onPlanAgain: () => void;
  readonly onApplying?: (applying: boolean) => void;
  /** How the page posts to the import route; `fetch` by default. */
  readonly importPost?: ImportPost;
}) {
  const { t, rich } = useTranslator();
  const post = useMemo(
    () =>
      applyPost(
        {
          realmId: plan.realmId,
          prune: plan.prune,
          planDigest: plan.digest,
          source,
        },
        importPost
      ),
    [plan.realmId, plan.prune, plan.digest, source, importPost]
  );
  const { state, run, reset } = useSecurityOperation(view.csrf, { post });
  const stepUpState = useStepUpState(state);
  const [dialogOpen, setDialogOpen] = useState(false);
  const result = state.kind === 'finished' ? state.result : undefined;
  const waiting = state.kind === 'waiting' ? state.approval : undefined;
  const running = state.kind === 'running' || waiting !== undefined;
  const ran = result?.kind === 'done';
  useEffect(() => {
    onApplying?.(running);
  }, [onApplying, running]);
  // A review that goes away no longer applies anything.
  useEffect(() => () => onApplying?.(false), [onApplying]);
  // The operation ran: the dialog closes.
  useEffect(() => {
    if (stepUpState === null) setDialogOpen(false);
  }, [stepUpState]);

  const security = plan.class !== 'write' || plan.approvalRequired;
  const changes = plan.changes.filter((change) => change.op !== 'delete');
  const deletions = plan.changes.filter((change) => change.op === 'delete');
  const count = (direction: ChangeDirection) =>
    plan.changes.filter((change) => directionOf(change) === direction).length;
  const empty = plan.changes.length === 0;

  const apply = () => {
    if (security) {
      reset();
      setDialogOpen(true);
      return;
    }
    void run('realms.imports.apply', { path: { realmId: plan.realmId } });
  };
  const planChanged =
    result?.kind === 'refused' &&
    result.status === 409 &&
    result.code === 'plan_changed';

  return (
    <div
      className="flex flex-col gap-6"
      data-plan={plan.digest}
      data-plan-class={plan.class}
    >
      <section
        aria-labelledby="realm-import-plan-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="realm-import-plan-heading">
          {t('admin.realm-file.plan.heading')}
        </Heading>
        {empty ? (
          <Alert variant="info">{t('admin.realm-file.plan.empty')}</Alert>
        ) : (
          <Alert
            variant="info"
            data-save-class={security ? 'security' : 'write'}
          >
            <p>
              {t('admin.realm-file.plan.counts', {
                count: plan.changes.length,
                tightening: count('tightening'),
                loosening: count('loosening'),
                neutral: count('neutral'),
              })}
            </p>
            <p>
              {security
                ? rich('admin.realm-file.plan.security', {
                    scope: 'qauth:admin:security',
                    code: (chunks) => (
                      <code className="font-mono">{chunks}</code>
                    ),
                  })
                : t('admin.realm-file.plan.write')}
            </p>
            {plan.permissions.length === 0 ? null : (
              <p>
                {t('admin.realm-file.plan.permissions', {
                  permissions: plan.permissions.join(', '),
                })}
              </p>
            )}
          </Alert>
        )}
        <Text size="sm">
          {rich('admin.realm-file.plan.digest', {
            digest: plan.digest,
            code: (chunks) => (
              <code className="font-mono wrap-anywhere">{chunks}</code>
            ),
          })}
        </Text>
        {plan.warnings.length === 0 ? null : (
          <Alert variant="warning">
            <ul className="flex list-disc flex-col gap-1 ps-5">
              {plan.warnings.map((warning) => (
                <li key={warning}>{warning}</li>
              ))}
            </ul>
          </Alert>
        )}
      </section>

      {changes.length === 0 ? null : (
        <PlanTable
          caption={t('admin.realm-file.plan.changes')}
          changes={changes}
        />
      )}

      <section
        aria-labelledby="realm-import-deletions-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="realm-import-deletions-heading">
          {t('admin.realm-file.deletions.heading')}
        </Heading>
        {deletions.length > 0 ? (
          <PlanTable
            caption={t('admin.realm-file.deletions.caption')}
            changes={deletions}
          />
        ) : (
          <Text>
            {plan.prune
              ? t('admin.realm-file.deletions.none')
              : t('admin.realm-file.deletions.off')}
          </Text>
        )}
      </section>

      {plan.secretsToSet.length === 0 ? null : (
        <section
          aria-labelledby="realm-import-secrets-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="realm-import-secrets-heading">
            {t('admin.realm-file.secrets.heading')}
          </Heading>
          <Text>{t('admin.realm-file.secrets.body')}</Text>
          <ul
            className="flex list-disc flex-col gap-1 ps-5"
            data-secrets-to-set=""
          >
            {plan.secretsToSet.map((path) => {
              const screen = secretScreenOf(path);
              return (
                <li key={path}>
                  <code className="font-mono">{path}</code>
                  {screen === undefined ? null : (
                    <>
                      {' '}
                      <Link href={sectionHref(screen, view)}>
                        {t('admin.realm-file.secrets.set', { path })}
                      </Link>
                    </>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section
        aria-labelledby="realm-import-apply-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="realm-import-apply-heading">
          {t('admin.realm-file.apply.heading')}
        </Heading>
        <Text>
          {security
            ? t('admin.realm-file.apply.security')
            : t('admin.realm-file.apply.write')}
        </Text>
        <div>
          <Button
            type="button"
            onClick={apply}
            disabled={empty || ran || planChanged}
            loading={running}
            data-apply=""
          >
            {t('admin.realm-file.apply.action')}
          </Button>
        </div>
        {waiting === undefined ? null : <ApprovalNotice approval={waiting} />}
        {result === undefined ? null : (
          <ApplyOutcome
            result={result}
            planChanged={planChanged}
            onPlanAgain={onPlanAgain}
          />
        )}
        {state.kind === 'lost' ? (
          <Alert variant="error">{t('admin.step-up.lost')}</Alert>
        ) : null}
      </section>

      {dialogOpen && stepUpState !== null ? (
        <StepUpDialog
          title={t('admin.realm-file.apply.dialog')}
          approval={{ twoAdmin: null, eligibleApprovers: null }}
          state={stepUpState}
          onStart={(note) => {
            void run(
              'realms.imports.apply',
              { path: { realmId: plan.realmId } },
              note
            );
          }}
          onClose={() => setDialogOpen(false)}
        >
          <p>
            {t('admin.realm-file.apply.dialog-body', {
              count: plan.changes.length,
              realm: view.selected.name,
            })}
          </p>
        </StepUpDialog>
      ) : null}
    </div>
  );
}

/**
 * What the apply's end says: what ran and the secrets it made, or why it did not run. The secrets
 * leave the page with it: a page the browser keeps for Back shows none.
 */
export function ApplyOutcome({
  result,
  planChanged,
  onPlanAgain,
}: {
  readonly result: StepUpResult;
  readonly planChanged: boolean;
  readonly onPlanAgain: () => void;
}) {
  const { t } = useTranslator();
  const [gone, setGone] = useState(false);
  const secrets = result.kind === 'done' ? createdSecretsOf(result.data) : [];
  useForgetOnPageHide(secrets.length > 0 && !gone, () => setGone(true));
  if (result.kind === 'done') {
    return (
      <ChangeOutcome>
        <div className="flex flex-col gap-3" data-import-outcome="applied">
          <p>{t('admin.realm-file.apply.done')}</p>
          {secrets.length === 0 ? null : gone ? (
            <p>{t('admin.realm-file.apply.secrets-gone')}</p>
          ) : (
            <>
              <p>{t('admin.realm-file.apply.secrets')}</p>
              {secrets.map((secret) => (
                <CopyField
                  key={secret.client_id}
                  label={t('admin.realm-file.apply.secret-label', {
                    client: secret.client_id,
                  })}
                  value={secret.clientSecret}
                />
              ))}
            </>
          )}
          <div>
            <Button type="button" variant="outline" onClick={onPlanAgain}>
              {t('admin.realm-file.apply.again')}
            </Button>
          </div>
        </div>
      </ChangeOutcome>
    );
  }
  if (planChanged) {
    return (
      <Alert variant="warning" data-import-outcome="plan-changed">
        <p>{t('admin.realm-file.apply.plan-changed')}</p>
        <p className="pt-2">
          <Button type="button" variant="outline" onClick={onPlanAgain}>
            {t('admin.realm-file.apply.plan-again')}
          </Button>
        </p>
      </Alert>
    );
  }
  if (result.kind === 'refused' && result.issues !== undefined) {
    return (
      <ImportIssues
        heading={t('admin.realm-file.invalid')}
        issues={result.issues}
        traceId={result.traceId ?? null}
      />
    );
  }
  return <StepUpOutcome result={result} />;
}

/** One value of the sandbox that describes its environment: selected to promote, or withheld. */
export interface EnvironmentOption {
  readonly path: string;
  /** Why the admin API withholds it; `null` for one selected. */
  readonly reason: string | null;
  readonly selected: boolean;
}

/**
 * The values of a promotion's plan that describe the sandbox's environment: those it withholds,
 * unselected, and those the admin selected, by path. None is selected until the admin selects it.
 */
export function environmentOptionsOf(plan: ImportPlan): EnvironmentOption[] {
  const options: EnvironmentOption[] = [
    ...plan.withheld.map((entry) => ({
      path: entry.path,
      reason: entry.reason,
      selected: false,
    })),
    ...plan.source.select.map((path) => ({
      path,
      reason: null,
      selected: true,
    })),
  ];
  return options.sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0
  );
}
