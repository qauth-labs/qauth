import { Heading } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  AccountDeletionPage,
  type AccountDeletionView,
} from '../../components/account-deletion';
import {
  ACCOUNT_DELETE_ACTION,
  type AccountDeletion,
  DELETION_PREVIEWS,
  type DeletionPreviewName,
} from '../../components/account-deletion-data';
import { headTranslator, pageTitle } from '../../components/console-shell';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import type { ActionResult } from '../../server/account-actions';
import { loadAccountDeletion } from '../../server/account-deletion';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/** A refusal of the deletion, as the console's runner answers it. */
const refused = (status: number, code: string): ActionResult => ({
  kind: 'refused',
  status,
  code,
  name: ACCOUNT_DELETE_ACTION,
});

/**
 * The states the checks' build shows by `?state=`, with nothing sent: another
 * word typed, the dialog open, a deletion that was refused, and one that
 * nothing answered.
 */
const VIEW_PREVIEWS = {
  mistyped: { mistyped: true },
  confirming: { confirming: true },
  refused: { answer: refused(429, 'too_many_requests') },
  undecided: { answer: refused(502, 'account_api_unavailable') },
} as const satisfies Record<string, AccountDeletionView>;

type ViewPreview = keyof typeof VIEW_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of `DELETION_PREVIEWS` in
 * place of the signed-in person's, and each state of `VIEW_PREVIEWS`.
 */
type DeletionState = 'loading' | 'error' | DeletionPreviewName | ViewPreview;

const isAccountPreview = (value: unknown): value is DeletionPreviewName =>
  typeof value === 'string' && Object.hasOwn(DELETION_PREVIEWS, value);

const isViewPreview = (value: unknown): value is ViewPreview =>
  typeof value === 'string' && Object.hasOwn(VIEW_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function deletionSearch(search: Record<string, unknown>): {
  state?: DeletionState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isAccountPreview(state) ||
    isViewPreview(state)
    ? { state }
    : {};
}

/** The page's data, on the server alone: the account API's answer, or the account a state shows. */
const accountDeletion = createServerOnlyFn(
  (preview: DeletionPreviewName | undefined): Promise<AccountDeletion> =>
    STATE_PREVIEW && preview !== undefined
      ? Promise.resolve(DELETION_PREVIEWS[preview])
      : loadAccountDeletion()
);

/** The page's `head`: its name, then the console's. */
function deletionHead({
  matches,
}: {
  matches: readonly { routeId: string; loaderData?: unknown }[];
}) {
  const translator = headTranslator(matches);
  return {
    meta: [
      { title: pageTitle(translator, translator.t('account.deletion.title')) },
    ],
  };
}

/**
 * The page's loading state, under its heading, or its error state, which
 * brings its own heading and names the request's trace id.
 */
function DeletionPageState({ state }: { readonly state: 'loading' | 'error' }) {
  const { t } = useTranslator();
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <div className="flex flex-col gap-4" data-account-deletion="loading">
      <Heading level={1}>{t('account.deletion.title')}</Heading>
      <SectionLoading />
    </div>
  );
}

/**
 * The account deletion page, `/security/delete-account` (#692), which the
 * sign-in and security section links to: what goes with the account, and its
 * deletion (`components/account-deletion.tsx`), from the account API's preview,
 * read on the server (`server/account-deletion.ts`). The browser keeps what the
 * server loaded (`shouldReload: false`), as the layout does. Its loading and
 * error states render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/security_/delete-account')({
  validateSearch: deletionSearch,
  loaderDeps: ({ search }) => ({
    preview: isAccountPreview(search.state) ? search.state : undefined,
  }),
  loader: ({ deps }) => accountDeletion(deps.preview),
  shouldReload: false,
  head: deletionHead,
  pendingComponent: () => <DeletionPageState state="loading" />,
  errorComponent: () => <DeletionPageState state="error" />,
  component: DeletionRoute,
});

function DeletionRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <DeletionPageState state="loading" />;
  if (STATE_PREVIEW && state === 'error')
    return <DeletionPageState state="error" />;
  const preview: AccountDeletionView | undefined =
    STATE_PREVIEW && isViewPreview(state) ? VIEW_PREVIEWS[state] : undefined;
  return (
    <AccountDeletionPage
      deletion={loaded}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
