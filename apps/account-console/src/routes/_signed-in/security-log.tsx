import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import {
  type ReportOutcome,
  SecurityLogPage,
} from '../../components/security-log';
import {
  CURSOR,
  isSecurityLogKind,
  PREVIEW_REPORTED,
  SECURITY_LOG_PREVIEWS,
  SECURITY_LOG_REPORT_ACTION,
  type SecurityLogKind,
  type SecurityLogPreview,
  type SecurityLogView,
} from '../../components/security-log-data';
import { loadSecurityLog } from '../../server/security-log';
import { useConsoleView } from '../_signed-in';

/** The report outcomes the checks' build shows by `?state=`, beside a few entries, with nothing sent. */
type ReportPreview = 'reported' | 'already-reported' | 'entry-gone';

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, a log with nothing in it (`empty`),
 * with nothing of the chosen kind (`empty-kind`), a few entries (`few`), and
 * beside them the outcomes of a report, shown with nothing sent: reported
 * (`reported`), reported already (`already-reported`), and gone from the
 * log (`entry-gone`).
 */
type SecurityLogState =
  | 'loading'
  | 'error'
  | ReportPreview
  | SecurityLogPreview;

const isSecurityLogPreview = (value: unknown): value is SecurityLogPreview =>
  typeof value === 'string' && Object.hasOwn(SECURITY_LOG_PREVIEWS, value);

const isReportPreview = (value: unknown): value is ReportPreview =>
  value === 'reported' ||
  value === 'already-reported' ||
  value === 'entry-gone';

/** The section's search: the kind and the cursor of the page shown, and `state` in the checks' build alone. */
function securityLogSearch(search: Record<string, unknown>): {
  kind?: SecurityLogKind;
  cursor?: string;
  state?: SecurityLogState;
} {
  const { kind, cursor } = search;
  const page = {
    ...(isSecurityLogKind(kind) ? { kind } : {}),
    ...(typeof cursor === 'string' && CURSOR.test(cursor) ? { cursor } : {}),
  };
  if (!STATE_PREVIEW) return page;
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isReportPreview(state) ||
    isSecurityLogPreview(state)
    ? { ...page, state }
    : page;
}

/** The outcomes the report previews show, about the phone's sign-in of the `few` entries. */
const REPORT_PREVIEWS: Readonly<Record<ReportPreview, ReportOutcome>> = {
  reported: {
    entryId: PREVIEW_REPORTED.id,
    result: {
      kind: 'done',
      name: SECURITY_LOG_REPORT_ACTION,
      data: { reported: PREVIEW_REPORTED.id },
    },
  },
  'already-reported': {
    entryId: PREVIEW_REPORTED.id,
    result: {
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: SECURITY_LOG_REPORT_ACTION,
    },
  },
  'entry-gone': {
    entryId: PREVIEW_REPORTED.id,
    result: {
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: SECURITY_LOG_REPORT_ACTION,
    },
  },
};

/** What the loader reads: the page of the log, or the preview the checks show. */
interface SecurityLogDeps {
  readonly kind: SecurityLogKind | undefined;
  readonly cursor: string | undefined;
  readonly preview: SecurityLogPreview | undefined;
}

/** The section's data, on the server alone: the account API's answer, or a state the checks show. */
const securityLog = createServerOnlyFn(
  (deps: SecurityLogDeps): Promise<SecurityLogView> =>
    STATE_PREVIEW && deps.preview !== undefined
      ? Promise.resolve(SECURITY_LOG_PREVIEWS[deps.preview])
      : loadSecurityLog(deps.kind, deps.cursor)
);

/**
 * The security log section, `/security-log` (#689, ACC-06): the account's
 * recent sign-ins and changes, filtered by kind (`?kind=`) and a page at a
 * time (`?cursor=`), and "This wasn't me" on a sign-in
 * (`components/security-log.tsx`), from the account API's log, read on the
 * server (`server/security-log.ts`). The browser keeps what the server
 * loaded (`shouldReload: false`), as the layout does: the filter and the
 * pages load whole pages. Its loading and error states render inside the
 * shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/security-log')({
  validateSearch: securityLogSearch,
  // Checked again: the layout's search passes every parameter on as it came.
  loaderDeps: ({ search }): SecurityLogDeps => ({
    kind: isSecurityLogKind(search.kind) ? search.kind : undefined,
    cursor:
      typeof search.cursor === 'string' && CURSOR.test(search.cursor)
        ? search.cursor
        : undefined,
    preview: isReportPreview(search.state)
      ? 'few'
      : isSecurityLogPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => securityLog(deps),
  shouldReload: false,
  head: sectionHead('security-log'),
  pendingComponent: () => <SectionPending section="security-log" />,
  errorComponent: () => <SectionFailed section="security-log" />,
  component: SecurityLogRoute,
});

function SecurityLogRoute() {
  const view = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <SectionPending section="security-log" />;
  if (STATE_PREVIEW && state === 'error')
    return <SectionFailed section="security-log" />;
  const preview =
    STATE_PREVIEW && isReportPreview(state)
      ? REPORT_PREVIEWS[state]
      : undefined;
  return (
    <SecurityLogPage
      view={view}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
