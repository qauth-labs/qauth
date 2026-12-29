import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import { SecurityPage } from '../../components/sign-in-methods';
import {
  ACCOUNT_PREVIEWS,
  type AccountPreview,
} from '../../components/sign-in-methods-data';
import type { ActionResult } from '../../server/account-actions';
import { loadSignInMethods } from '../../server/sign-in-methods';
import { useConsoleView } from '../_signed-in';

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, each account state of
 * `ACCOUNT_PREVIEWS` in place of the signed-in person's, and a refused new
 * password, shown with nothing sent.
 */
type SecurityPreview =
  | 'loading'
  | 'error'
  | 'password-refused'
  | AccountPreview;

const isAccountPreview = (value: unknown): value is AccountPreview =>
  typeof value === 'string' && Object.hasOwn(ACCOUNT_PREVIEWS, value);

/** The section's search: `state` in the checks' build alone, nothing in any other. */
function securitySearch(search: Record<string, unknown>): {
  state?: SecurityPreview;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    state === 'password-refused' ||
    isAccountPreview(state)
    ? { state }
    : {};
}

/** The refusal `?state=password-refused` shows: a short password that is on a breach list. */
const REFUSED_PREVIEW: ActionResult = {
  kind: 'refused',
  status: 422,
  code: 'weak_password',
  reasons: ['too_short', 'breached'],
};

/** The section's data, on the server alone: the account API's answer, or a state the checks show. */
const signInMethods = createServerOnlyFn(
  (preview: AccountPreview | undefined) =>
    STATE_PREVIEW && preview !== undefined
      ? Promise.resolve(ACCOUNT_PREVIEWS[preview])
      : loadSignInMethods()
);

/**
 * The sign-in and security section, `/security` (#685, ACC-04): every way
 * the person signs in and the password change (`components/sign-in-methods.tsx`),
 * from the account API's sign-in methods, read on the server
 * (`server/sign-in-methods.ts`). The browser keeps what the server loaded
 * (`shouldReload: false`), as the layout does. Its loading and error states
 * render inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/security')({
  validateSearch: securitySearch,
  loaderDeps: ({ search }) => ({
    preview: isAccountPreview(search.state) ? search.state : undefined,
  }),
  loader: ({ deps }) => signInMethods(deps.preview),
  shouldReload: false,
  head: sectionHead('security'),
  pendingComponent: () => <SectionPending section="security" />,
  errorComponent: () => <SectionFailed section="security" />,
  component: SecurityRoute,
});

function SecurityRoute() {
  const methods = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <SectionPending section="security" />;
  if (STATE_PREVIEW && state === 'error')
    return <SectionFailed section="security" />;
  return (
    <SecurityPage
      methods={methods}
      csrf={csrf}
      {...(STATE_PREVIEW && state === 'password-refused'
        ? { preview: REFUSED_PREVIEW }
        : {})}
    />
  );
}
