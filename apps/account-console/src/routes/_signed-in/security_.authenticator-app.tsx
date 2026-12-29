import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  type AuthenticatorAppOutcome,
  AuthenticatorAppPage,
} from '../../components/authenticator-app';
import {
  AUTHENTICATOR_APP_PREVIEWS,
  type AuthenticatorAppPreview,
  type ConsoleAuthenticatorApp,
  TOTP_REMOVE_ACTION,
  type TotpSetUp,
} from '../../components/authenticator-app-data';
import { PREVIEW_RECOVERY_CODES } from '../../components/recovery-codes-data';
import { SectionError, SectionLoading } from '../../components/section';
import { STATE_PREVIEW } from '../../components/section-route';
import { methodHead, MethodPage } from '../../components/sign-in-methods';
import {
  loadAuthenticatorApp,
  previewSetUp,
} from '../../server/authenticator-app';
import { useTraceId } from '../__root';
import { useConsoleView } from '../_signed-in';

/**
 * The states the checks' build shows by `?state=`, with nothing sent: a
 * set-up open, and with its first code refused; the app added, with the
 * account's first recovery codes; the app removed; and a removal refused,
 * as the account's last second factor the realm requires.
 */
/** One of those states: whether the account has an app, a set-up open, its code refused, and what the page says. */
interface OutcomeState {
  readonly enabled: boolean;
  readonly setUp?: true;
  readonly wrongCode?: true;
  readonly outcome?: AuthenticatorAppOutcome;
}

const OUTCOME_PREVIEWS = {
  'setting-up': { enabled: false, setUp: true },
  'wrong-code': { enabled: false, setUp: true, wrongCode: true },
  added: {
    enabled: true,
    outcome: { kind: 'added', recoveryCodes: PREVIEW_RECOVERY_CODES },
  },
  removed: { enabled: false, outcome: { kind: 'removed' } },
  'remove-refused': {
    enabled: true,
    outcome: {
      kind: 'result',
      result: {
        kind: 'refused',
        status: 409,
        code: 'second_factor_required',
        name: TOTP_REMOVE_ACTION,
      },
    },
  },
} as const satisfies Record<string, OutcomeState>;

type OutcomePreview = keyof typeof OUTCOME_PREVIEWS;

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the page's loading and error states, each account of `AUTHENTICATOR_APP_PREVIEWS`
 * in place of the signed-in person's, and each state of `OUTCOME_PREVIEWS`.
 */
type AuthenticatorAppState =
  | 'loading'
  | 'error'
  | AuthenticatorAppPreview
  | OutcomePreview;

const isAccountPreview = (value: unknown): value is AuthenticatorAppPreview =>
  typeof value === 'string' && Object.hasOwn(AUTHENTICATOR_APP_PREVIEWS, value);

const isOutcomePreview = (value: unknown): value is OutcomePreview =>
  typeof value === 'string' && Object.hasOwn(OUTCOME_PREVIEWS, value);

/** The page's search: `state` in the checks' build alone, nothing in any other. */
function authenticatorAppSearch(search: Record<string, unknown>): {
  state?: AuthenticatorAppState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isAccountPreview(state) ||
    isOutcomePreview(state)
    ? { state }
    : {};
}

/** What the page loads: the account's app, and in the checks' build a set-up to show. */
interface AuthenticatorAppData {
  readonly app: ConsoleAuthenticatorApp;
  readonly setUp?: TotpSetUp;
}

/**
 * The page's data, on the server alone: the account API's answer, or a state
 * the checks show, whose set-up's QR code the server draws as it draws a real one.
 */
const authenticatorApp = createServerOnlyFn(
  async (
    state: AuthenticatorAppPreview | OutcomePreview | undefined
  ): Promise<AuthenticatorAppData> => {
    if (STATE_PREVIEW && isAccountPreview(state))
      return { app: AUTHENTICATOR_APP_PREVIEWS[state] };
    if (STATE_PREVIEW && isOutcomePreview(state)) {
      const preview: OutcomeState = OUTCOME_PREVIEWS[state];
      return {
        app: { enabled: preview.enabled },
        ...(preview.setUp === true ? { setUp: previewSetUp() } : {}),
      };
    }
    return { app: await loadAuthenticatorApp() };
  }
);

/**
 * The page's loading state, under its heading and its way back, or its error
 * state, which brings its own heading and names the request's trace id.
 */
function AuthenticatorAppState({
  state,
}: {
  readonly state: 'loading' | 'error';
}) {
  const traceId = useTraceId();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <MethodPage method="authenticator-app">
      <SectionLoading />
    </MethodPage>
  );
}

/**
 * The authenticator app page, `/security/authenticator-app` (#687, ACC-07),
 * which the sign-in and security section links to: whether the account has
 * an app, and the ways to set one up and to remove it
 * (`components/authenticator-app.tsx`), from the account API's sign-in
 * methods, read on the server (`server/authenticator-app.ts`). The browser
 * keeps what the server loaded (`shouldReload: false`), as the layout does.
 * Its loading and error states render inside the shell.
 */
export const Route = createFileRoute('/_signed-in/security_/authenticator-app')(
  {
    validateSearch: authenticatorAppSearch,
    loaderDeps: ({ search }) => ({
      preview:
        isAccountPreview(search.state) || isOutcomePreview(search.state)
          ? search.state
          : undefined,
    }),
    loader: ({ deps }) => authenticatorApp(deps.preview),
    shouldReload: false,
    head: methodHead('authenticator-app'),
    pendingComponent: () => <AuthenticatorAppState state="loading" />,
    errorComponent: () => <AuthenticatorAppState state="error" />,
    component: AuthenticatorAppRoute,
  }
);

function AuthenticatorAppRoute() {
  const { app, setUp } = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <AuthenticatorAppState state="loading" />;
  if (STATE_PREVIEW && state === 'error')
    return <AuthenticatorAppState state="error" />;
  const shown: OutcomeState | undefined =
    STATE_PREVIEW && isOutcomePreview(state)
      ? OUTCOME_PREVIEWS[state]
      : undefined;
  const preview =
    shown !== undefined
      ? {
          ...(setUp === undefined ? {} : { setUp }),
          ...(shown.wrongCode === true ? { wrongCode: true } : {}),
          ...(shown.outcome === undefined ? {} : { outcome: shown.outcome }),
        }
      : undefined;
  return (
    <AuthenticatorAppPage
      app={app}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
