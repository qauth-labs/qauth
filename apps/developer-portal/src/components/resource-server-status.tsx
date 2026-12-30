import { Alert } from '@qauth-labs/ui';

import type { ResourceServerStatus } from '../server/auth-server-client';

/** How each status reads, what it means for the server's tokens, and its colours. */
export const RESOURCE_SERVER_STATUSES: Readonly<
  Record<
    ResourceServerStatus,
    {
      readonly label: string;
      readonly text: string;
      readonly alert: 'success' | 'error' | 'warning' | 'info';
      readonly tone: string;
    }
  >
> = {
  pending: {
    label: 'Pending approval',
    text: 'An administrator of this realm has not approved it yet. Until then its scopes are not granted for it. You get an email when it is reviewed.',
    alert: 'warning',
    tone: 'border-warning/40 bg-warning-surface text-warning',
  },
  approved: {
    label: 'Approved',
    text: 'Clients of this realm can get tokens for it, with the scopes it defines.',
    alert: 'success',
    tone: 'border-success/40 bg-success-surface text-success',
  },
  rejected: {
    label: 'Rejected',
    text: 'An administrator rejected it, and its scopes are not granted for it. Ask the realm’s administrators why; a change you make submits it again.',
    alert: 'error',
    tone: 'border-destructive/40 bg-destructive-surface text-destructive',
  },
  disabled: {
    label: 'Disabled',
    text: 'An administrator turned it off, and no token names it. Only an administrator can turn it on again.',
    alert: 'info',
    tone: 'border-border bg-muted text-body',
  },
};

/** A resource server's status as a short label, for a list. */
export function ResourceServerStatusLabel({
  status,
}: {
  status: ResourceServerStatus;
}) {
  const { label, tone } = RESOURCE_SERVER_STATUSES[status];
  return (
    <span
      className={`rounded-control border px-2 py-0.5 text-xs whitespace-nowrap ${tone}`}
    >
      {label}
    </span>
  );
}

/** A resource server's status, with what it means for its tokens, for its page. */
export function ResourceServerStatusNotice({
  status,
}: {
  status: ResourceServerStatus;
}) {
  const { label, text, alert } = RESOURCE_SERVER_STATUSES[status];
  return (
    // The state of the record, there from the start: read with the page, not an interruption.
    <Alert variant={alert} title={label} role="status">
      <p>{text}</p>
    </Alert>
  );
}
