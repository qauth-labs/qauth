import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { type PasskeyOutcome, PasskeysPage } from '../../components/passkeys';
import {
  PASSKEYS_PREVIEWS,
  type PasskeysPreview,
} from '../../components/passkeys-data';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import { methodHead, MethodPage } from '../../components/sign-in-methods';
import { loadPasskeys } from '../../server/passkeys';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/**
 * The outcomes the checks' build shows by `?state=`, beside two passkeys,
 * with nothing sent: a passkey added (the account's first, whose recovery
 * codes the set-up showed), none added, one renamed and one removed.
 */
const OUTCOME_PREVIEWS = {
  added: { kind: 'added', nicknames: ['Phone'], firstFactor: true },
  'none-added': { kind: 'none-added' },
  renamed: { kind: 'renamed', nickname: 'Work laptop' },
  removed: { kind: 'removed', nickname: 'Old phone' },
} as const satisfies Record<string, PasskeyOutcome>;

type OutcomePreview = keyof typeof OUTCOME_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of `PASSKEYS_PREVIEWS` in
 * place of the signed-in person's, and each outcome of `OUTCOME_PREVIEWS`.
 */
type PasskeysState = 'loading' | 'error' | PasskeysPreview | OutcomePreview;

const isPasskeysPreview = (value: unknown): value is PasskeysPreview =>
  typeof value === 'string' && Object.hasOwn(PASSKEYS_PREVIEWS, value);

const isOutcomePreview = (value: unknown): value is OutcomePreview =>
  typeof value === 'string' && Object.hasOwn(OUTCOME_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function passkeysSearch(search: Record<string, unknown>): {
  state?: PasskeysState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isPasskeysPreview(state) ||
    isOutcomePreview(state)
    ? { state }
    : {};
}

/** The page's data, on the server alone: the account API's answers, or a state the checks show. */
const passkeys = createServerOnlyFn((preview: PasskeysPreview | undefined) =>
  STATE_PREVIEW && preview !== undefined
    ? Promise.resolve(PASSKEYS_PREVIEWS[preview])
    : loadPasskeys()
);

/**
 * The page's loading state, under its heading and its way back, or its error
 * state, which brings its own heading and names the request's trace id.
 */
function PasskeysState({ state }: { readonly state: 'loading' | 'error' }) {
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <MethodPage method="passkeys">
      <SectionLoading />
    </MethodPage>
  );
}

/**
 * The passkeys page, `/security/passkeys` (#686, ACC-04), which the sign-in
 * and security section links to: the person's passkeys and the ways to add,
 * rename and remove one (`components/passkeys.tsx`), from the account API's
 * passkeys and sign-in methods, read on the server (`server/passkeys.ts`).
 * The browser keeps what the server loaded (`shouldReload: false`), as the
 * layout does. Its loading and error states render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/security_/passkeys')({
  validateSearch: passkeysSearch,
  loaderDeps: ({ search }) => ({
    preview: isOutcomePreview(search.state)
      ? ('with-passkeys' as const)
      : isPasskeysPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => passkeys(deps.preview),
  shouldReload: false,
  head: methodHead('passkeys'),
  pendingComponent: () => <PasskeysState state="loading" />,
  errorComponent: () => <PasskeysState state="error" />,
  component: PasskeysRoute,
});

function PasskeysRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <PasskeysState state="loading" />;
  if (STATE_PREVIEW && state === 'error')
    return <PasskeysState state="error" />;
  const preview =
    STATE_PREVIEW && isOutcomePreview(state)
      ? OUTCOME_PREVIEWS[state]
      : undefined;
  return (
    <PasskeysPage
      passkeys={loaded}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
