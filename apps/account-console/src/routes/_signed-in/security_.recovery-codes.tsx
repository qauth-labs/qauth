import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { RecoveryCodesPage } from '../../components/recovery-codes';
import {
  PREVIEW_RECOVERY_CODES,
  RECOVERY_CODES_PREVIEWS,
  type RecoveryCodesPreview,
} from '../../components/recovery-codes-data';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import { methodHead, MethodPage } from '../../components/sign-in-methods';
import { loadRecoveryCodes } from '../../server/recovery-codes';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/**
 * The states the checks' build shows by `?state=`, beside a full set, with
 * nothing sent: a new set, shown once.
 */
const OUTCOME_PREVIEWS = {
  regenerated: { regenerated: PREVIEW_RECOVERY_CODES },
} as const;

type OutcomePreview = keyof typeof OUTCOME_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of `RECOVERY_CODES_PREVIEWS`
 * in place of the signed-in person's, and each state of `OUTCOME_PREVIEWS`.
 */
type RecoveryCodesState =
  | 'loading'
  | 'error'
  | RecoveryCodesPreview
  | OutcomePreview;

const isCodesPreview = (value: unknown): value is RecoveryCodesPreview =>
  typeof value === 'string' && Object.hasOwn(RECOVERY_CODES_PREVIEWS, value);

const isOutcomePreview = (value: unknown): value is OutcomePreview =>
  typeof value === 'string' && Object.hasOwn(OUTCOME_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function recoveryCodesSearch(search: Record<string, unknown>): {
  state?: RecoveryCodesState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isCodesPreview(state) ||
    isOutcomePreview(state)
    ? { state }
    : {};
}

/** The page's data, on the server alone: the account API's answers, or a state the checks show. */
const recoveryCodes = createServerOnlyFn(
  (preview: RecoveryCodesPreview | undefined) =>
    STATE_PREVIEW && preview !== undefined
      ? Promise.resolve(RECOVERY_CODES_PREVIEWS[preview])
      : loadRecoveryCodes()
);

/**
 * The page's loading state, under its heading and its way back, or its error
 * state, which brings its own heading and names the request's trace id.
 */
function RecoveryCodesState({
  state,
}: {
  readonly state: 'loading' | 'error';
}) {
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <MethodPage method="recovery-codes">
      <SectionLoading />
    </MethodPage>
  );
}

/**
 * The recovery codes page, `/security/recovery-codes` (#687, ACC-07), which
 * the sign-in and security section links to: how many codes the account has
 * left and a new set (`components/recovery-codes.tsx`), from the account
 * API's recovery codes and sign-in methods, read on the server
 * (`server/recovery-codes.ts`). The browser keeps what the server loaded
 * (`shouldReload: false`), as the layout does. Its loading and error states
 * render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/security_/recovery-codes')({
  validateSearch: recoveryCodesSearch,
  loaderDeps: ({ search }) => ({
    preview: isOutcomePreview(search.state)
      ? ('with-codes' as const)
      : isCodesPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => recoveryCodes(deps.preview),
  shouldReload: false,
  head: methodHead('recovery-codes'),
  pendingComponent: () => <RecoveryCodesState state="loading" />,
  errorComponent: () => <RecoveryCodesState state="error" />,
  component: RecoveryCodesRoute,
});

function RecoveryCodesRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <RecoveryCodesState state="loading" />;
  if (STATE_PREVIEW && state === 'error')
    return <RecoveryCodesState state="error" />;
  const preview =
    STATE_PREVIEW && isOutcomePreview(state)
      ? OUTCOME_PREVIEWS[state]
      : undefined;
  return (
    <RecoveryCodesPage
      codes={loaded}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
