import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  LinkedSignInsPage,
  type LinkOutcome,
} from '../../components/linked-sign-ins';
import {
  LINKED_SIGN_INS_PREVIEWS,
  type LinkedSignInsPreview,
} from '../../components/linked-sign-ins-data';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import { methodHead, MethodPage } from '../../components/sign-in-methods';
import { loadLinkedSignIns } from '../../server/linked-sign-ins';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/**
 * The outcomes the checks' build shows by `?state=`, beside the linked
 * accounts and the wallet, with nothing sent: an account linked, none linked,
 * one removed, and the last way to sign in kept.
 */
const OUTCOME_PREVIEWS = {
  added: { kind: 'linked', provider: 'Example Work' },
  'none-linked': { kind: 'none-linked', provider: 'Example School' },
  removed: { kind: 'removed', provider: 'Example School' },
  'last-credential': {
    kind: 'result',
    result: { kind: 'refused', status: 409, code: 'last_credential' },
  },
} as const satisfies Record<string, LinkOutcome>;

type OutcomePreview = keyof typeof OUTCOME_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of
 * `LINKED_SIGN_INS_PREVIEWS` in place of the signed-in person's, and each
 * outcome of `OUTCOME_PREVIEWS`.
 */
type LinkedState = 'loading' | 'error' | LinkedSignInsPreview | OutcomePreview;

const isLinkedPreview = (value: unknown): value is LinkedSignInsPreview =>
  typeof value === 'string' && Object.hasOwn(LINKED_SIGN_INS_PREVIEWS, value);

const isOutcomePreview = (value: unknown): value is OutcomePreview =>
  typeof value === 'string' && Object.hasOwn(OUTCOME_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function linkedSearch(search: Record<string, unknown>): {
  state?: LinkedState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isLinkedPreview(state) ||
    isOutcomePreview(state)
    ? { state }
    : {};
}

/** The page's data, on the server alone: the account API's answers, or a state the checks show. */
const linkedSignIns = createServerOnlyFn(
  (preview: LinkedSignInsPreview | undefined) =>
    STATE_PREVIEW && preview !== undefined
      ? Promise.resolve(LINKED_SIGN_INS_PREVIEWS[preview])
      : loadLinkedSignIns()
);

/**
 * The page's loading state, under its heading and its way back, or its error
 * state, which brings its own heading and names the request's trace id.
 */
function LinkedState({ state }: { readonly state: 'loading' | 'error' }) {
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <MethodPage method="linked-sign-ins">
      <SectionLoading />
    </MethodPage>
  );
}

/**
 * The linked sign-ins page, `/security/linked-sign-ins` (#1507), which the
 * sign-in and security section links to: the accounts at other providers and
 * the wallets that sign in to the person's account, and the ways to link and
 * remove one (`components/linked-sign-ins.tsx`), from the account API, read
 * on the server (`server/linked-sign-ins.ts`). The browser keeps what the
 * server loaded (`shouldReload: false`), as the layout does. Its loading and
 * error states render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/security_/linked-sign-ins')({
  validateSearch: linkedSearch,
  loaderDeps: ({ search }) => ({
    preview: isOutcomePreview(search.state)
      ? ('linked' as const)
      : isLinkedPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => linkedSignIns(deps.preview),
  shouldReload: false,
  head: methodHead('linked-sign-ins'),
  pendingComponent: () => <LinkedState state="loading" />,
  errorComponent: () => <LinkedState state="error" />,
  component: LinkedSignInsRoute,
});

function LinkedSignInsRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <LinkedState state="loading" />;
  if (STATE_PREVIEW && state === 'error') return <LinkedState state="error" />;
  const preview =
    STATE_PREVIEW && isOutcomePreview(state)
      ? OUTCOME_PREVIEWS[state]
      : undefined;
  return (
    <LinkedSignInsPage
      links={loaded}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
