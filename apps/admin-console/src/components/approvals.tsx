import {
  Alert,
  Button,
  Card,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useId } from 'react';

import type {
  ApprovalRow,
  ApprovalStatus,
  ApproverCount,
  CallerRefusal,
} from '../server/approvals';
import { useUtcTime } from './administration';

/**
 * THE APPROVALS SCREENS' PARTS (#680): an approval request as a card, with
 * where the signed-in admin stands towards it and its rendered operation, the
 * words of its status and of each reason the two-admin rule gives for not
 * letting the admin approve it, and the warning a realm with fewer than two
 * admins who may approve shows.
 */

/** The break-glass runbook: how the host enrols a new admin when no second admin can approve. */
export const BREAK_GLASS_RUNBOOK =
  'https://docs.qauth.dev/operate/break-glass/';

/** A status in words. Each key is written out, so the catalog check reads it. */
export function statusText(t: Translator['t'], status: ApprovalStatus): string {
  switch (status) {
    case 'pending':
      return t('admin.approvals.status.pending');
    case 'approved':
      return t('admin.approvals.status.approved');
    case 'denied':
      return t('admin.approvals.status.denied');
    case 'cancelled':
      return t('admin.approvals.status.cancelled');
    case 'consumed':
      return t('admin.approvals.status.consumed');
    case 'expired':
      return t('admin.approvals.status.expired');
  }
}

/**
 * Why the admin may not approve a request, in words: the two-admin rule's
 * reasons (ADR-019 Decision 7), as the admin API names them. A reason the
 * console does not know reads as a refusal with no reason given.
 */
export function refusalText(
  t: Translator['t'],
  refusal: CallerRefusal
): string {
  switch (refusal) {
    case 'own_request':
      return t('admin.approvals.refusal.own-request');
    case 'already_approved':
      return t('admin.approvals.refusal.already-approved');
    case 'not_pending':
      return t('admin.approvals.refusal.not-pending');
    case 'recent_change':
      return t('admin.approvals.refusal.recent-change');
    case 'requester_passkey':
      return t('admin.approvals.refusal.requester-passkey');
    case 'shared_passkey':
      return t('admin.approvals.refusal.shared-passkey');
    case 'no_passkey':
      return t('admin.approvals.refusal.no-passkey');
    case 'no_factor':
      return t('admin.approvals.refusal.no-factor');
    default:
      return t('admin.approvals.refusal.other');
  }
}

/**
 * The warning of a realm where fewer than two admins may approve another
 * admin's request now (ADR-019 Decision 7: "A realm with one admin sees a
 * warning"): an operation the realm makes two-admin then cannot run, and the
 * way out is the break-glass runbook, whose new admin approves 7 days later.
 * Nothing when two or more may approve; a note when the admin may not read the
 * realm's admins, so the console cannot count them.
 */
export function ApproversNotice({
  count,
  realm,
}: {
  readonly count: ApproverCount;
  readonly realm: string;
}) {
  const { t } = useTranslator();
  if (count === null) {
    return (
      <Alert variant="info" data-approvers="unknown">
        {t('admin.approvers.unknown')}
      </Alert>
    );
  }
  if (count >= 2) return null;
  return (
    <Alert
      variant="warning"
      title={t('admin.approvers.title')}
      data-approvers={count}
    >
      <p>{t('admin.approvers.few', { count, realm })}</p>
      <p>
        <Link href={BREAK_GLASS_RUNBOOK}>{t('admin.approvers.runbook')}</Link>
      </p>
    </Alert>
  );
}

/**
 * One approval request: what it is for (its title as the admin API rendered it
 * when it was filed, or its operation once it is closed), who filed it, its
 * status, when it expires or ran, and how many approvals it holds of those it
 * needs. Then where the admin stands: Approve, which opens its approval page,
 * when they may approve it, or why they may not; Withdraw for its requester
 * while it waits. Details shows the operation as rendered, each line with the
 * value it replaces, and the requester's note as quoted text: never as the
 * operation, and never as markup.
 */
export function ApprovalCard({
  row,
  subject,
  busy,
  onCancel,
}: {
  readonly row: ApprovalRow;
  /** The signed-in admin's account, whose requests the card marks as theirs. */
  readonly subject: string | null;
  readonly busy: boolean;
  /** Withdraw it; offered on the admin's own pending request alone. */
  readonly onCancel?: (row: ApprovalRow) => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const headingId = useId();
  const title = row.display?.title ?? row.operation;
  const own = subject !== null && row.requester.accountId === subject;
  const refusal = row.caller.refusal;
  // The note as the admin API rendered it for display (ADR-019 Decision 6), never the raw text.
  const note = row.display?.reason?.text ?? null;
  return (
    <Card
      className="flex flex-col gap-3 p-4"
      data-approval={row.id}
      data-status={row.status}
      data-standing={refusal ?? 'may-approve'}
    >
      <Heading level={3} id={headingId} className="text-base">
        {title}
      </Heading>
      <KeyValueList
        aria-labelledby={headingId}
        items={[
          {
            key: 'operation',
            label: t('admin.approvals.field.operation'),
            value: row.operation,
            mono: true,
          },
          {
            key: 'status',
            label: t('admin.approvals.field.status'),
            value: statusText(t, row.status),
          },
          {
            key: 'requester',
            label: t('admin.approvals.field.requester'),
            // A service account files from CI (SDK-10, #707): a person's approval runs it.
            value: own
              ? `${row.requester.accountId} ${t('admin.admins.you')}`
              : row.requester.kind === 'service_account'
                ? `${row.requester.accountId} ${t('admin.approvals.service-account')}`
                : row.requester.accountId,
            mono: true,
          },
          {
            key: 'requested',
            label: t('admin.approvals.field.requested'),
            value: t('admin.approvals.utc', { time: time(row.createdAt) }),
          },
          row.usedAt === null
            ? {
                key: 'expires',
                label: t('admin.approvals.field.expires'),
                value: t('admin.approvals.utc', { time: time(row.expiresAt) }),
              }
            : {
                key: 'used',
                label: t('admin.approvals.field.used'),
                value: t('admin.approvals.utc', { time: time(row.usedAt) }),
              },
          {
            key: 'approvals',
            label: t('admin.approvals.field.approvals'),
            value: t('admin.approvals.count', {
              given: row.approvals.length,
              required: row.approvalsRequired,
            }),
          },
        ]}
      />
      <Text>
        {refusal === null
          ? t('admin.approvals.may-approve')
          : refusalText(t, refusal)}
      </Text>
      {refusal === null && row.approvalUrl !== null ? (
        <div>
          <Link
            href={row.approvalUrl}
            target="_blank"
            aria-label={t('admin.approvals.approve-label', {
              operation: title,
            })}
          >
            {t('admin.approvals.approve')}
          </Link>
        </div>
      ) : null}
      {own && row.status === 'pending' && onCancel !== undefined ? (
        <div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            aria-label={t('admin.approvals.cancel.label', { operation: title })}
            onClick={() => onCancel(row)}
          >
            {t('admin.approvals.cancel.open')}
          </Button>
        </div>
      ) : null}
      <details className="flex flex-col gap-2">
        <summary className="text-primary-text w-fit cursor-pointer text-sm font-medium underline underline-offset-4">
          {t('admin.approvals.details')}
        </summary>
        <div className="mt-2 flex flex-col gap-3">
          {row.display === null ? (
            <Text size="sm">{t('admin.approvals.details.closed')}</Text>
          ) : (
            <RenderedOperation display={row.display} />
          )}
          {note === null ? null : (
            <figure className="flex flex-col gap-1">
              <figcaption className="text-muted-foreground text-sm">
                {t('admin.approvals.note')}
              </figcaption>
              <blockquote
                data-note
                className="border-border text-foreground border-s-4 ps-3 text-sm wrap-anywhere whitespace-pre-wrap"
              >
                {note}
              </blockquote>
            </figure>
          )}
        </div>
      </details>
    </Card>
  );
}

/** The operation as the admin API rendered it when the request was filed: typed lines, never HTML. */
function RenderedOperation({
  display,
}: {
  readonly display: NonNullable<ApprovalRow['display']>;
}) {
  const { t } = useTranslator();
  const captionId = useId();
  if (display.fields.length === 0) {
    return <Text size="sm">{t('admin.approvals.details.no-fields')}</Text>;
  }
  return (
    <table
      aria-labelledby={captionId}
      className="w-full table-fixed border-collapse text-start text-sm"
    >
      <caption
        id={captionId}
        className="text-foreground pb-2 text-start font-semibold"
      >
        {t('admin.approvals.details.caption')}
      </caption>
      <thead>
        <tr className="border-border text-muted-foreground border-b">
          <th scope="col" className="py-2 pe-3 font-medium">
            {t('admin.approvals.details.field')}
          </th>
          <th scope="col" className="py-2 pe-3 font-medium">
            {t('admin.approvals.details.value')}
          </th>
          <th scope="col" className="py-2 font-medium">
            {t('admin.approvals.details.before')}
          </th>
        </tr>
      </thead>
      <tbody>
        {display.fields.map((field, index) => (
          <tr
            key={`${index}-${field.label}`}
            className="border-border border-b"
          >
            <th
              scope="row"
              className="text-foreground py-2 pe-3 align-top font-medium wrap-anywhere"
            >
              {field.label}
            </th>
            <td className="text-foreground py-2 pe-3 align-top font-mono wrap-anywhere">
              {field.value}
            </td>
            <td className="text-body py-2 align-top font-mono wrap-anywhere">
              {field.before ?? t('admin.approvals.details.no-before')}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The realm policy that holds the two-admin rule's mandatory set, as the admin API's diff names it. */
export const MANDATORY_SET_PATH = 'admin.twoAdminMandatoryOperations';

/**
 * Whether the mandatory set the admin API's preview read differs from `saved`, the set the
 * page loaded: another admin changed the rule since. The preview's change of
 * {@link MANDATORY_SET_PATH} holds the set as stored (`before`); with no such change, the set
 * stored is already `next`. A `before` that is no list of operations counts as changed.
 */
export function ruleMovedSince(
  saved: readonly string[],
  next: readonly string[],
  changes: readonly { readonly path: string; readonly before: unknown }[]
): boolean {
  const change = changes.find((entry) => entry.path === MANDATORY_SET_PATH);
  const stored = change === undefined ? next : (change.before ?? []);
  if (
    !Array.isArray(stored) ||
    !stored.every((entry) => typeof entry === 'string')
  )
    return true;
  const storedSet = new Set<string>(stored);
  const savedSet = new Set(saved);
  return (
    storedSet.size !== savedSet.size ||
    [...savedSet].some((entry) => !storedSet.has(entry))
  );
}

/** What a change of the set takes, as the rule protects itself: `none` when nothing changed. */
export type SetChangeNeeds = 'none' | 'one' | 'two';

/**
 * What changing the mandatory set from `saved` to `chosen` takes (ADR-019
 * Decision 7): a change that only adds operations takes one admin; one that
 * removes any takes two, which happens only while the set holds operations.
 * The admin API decides it; this is what the page says before it asks.
 */
export function setChangeNeeds(
  saved: readonly string[],
  chosen: ReadonlySet<string>
): SetChangeNeeds {
  const removes = saved.some((operation) => !chosen.has(operation));
  const adds = [...chosen].some((operation) => !saved.includes(operation));
  if (removes) return 'two';
  return adds ? 'one' : 'none';
}
