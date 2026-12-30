import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import { type EndOutcome, SessionsPage } from '../../components/sessions';
import {
  SESSIONS_PREVIEWS,
  type SessionsPreview,
} from '../../components/sessions-data';
import { loadSessions } from '../../server/sessions';
import { useConsoleView } from '../_signed-in';

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, this browser's session alone
 * (`only-this`), and the outcome of ending another one, shown with nothing
 * sent: ended (`ended`), and ended already (`already-ended`).
 */
type SessionsState =
  | 'loading'
  | 'error'
  | 'ended'
  | 'already-ended'
  | SessionsPreview;

const isSessionsPreview = (value: unknown): value is SessionsPreview =>
  typeof value === 'string' && Object.hasOwn(SESSIONS_PREVIEWS, value);

/** The section's search: `state` in the checks' build alone, nothing in any other. */
function sessionsSearch(search: Record<string, unknown>): {
  state?: SessionsState;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    state === 'ended' ||
    state === 'already-ended' ||
    isSessionsPreview(state)
    ? { state }
    : {};
}

/** The outcomes `?state=ended` and `?state=already-ended` show, beside this browser's session. */
const END_PREVIEWS: Readonly<Record<'ended' | 'already-ended', EndOutcome>> = {
  ended: {
    device: 'Safari on iPhone',
    result: { kind: 'done', name: 'sessions.end', data: null },
  },
  'already-ended': {
    device: 'Safari on iPhone',
    result: {
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'sessions.end',
    },
  },
};

/** The section's data, on the server alone: the account API's answer, or a state the checks show. */
const sessions = createServerOnlyFn((preview: SessionsPreview | undefined) =>
  STATE_PREVIEW && preview !== undefined
    ? Promise.resolve(SESSIONS_PREVIEWS[preview])
    : loadSessions()
);

/**
 * The sessions section, `/sessions` (#688, ACC-06): where the person is
 * signed in, the end of one session, and "Sign out everywhere"
 * (`components/sessions.tsx`), from the account API's sessions, read on the
 * server (`server/sessions.ts`). The browser keeps what the server loaded
 * (`shouldReload: false`), as the layout does. Its loading and error states
 * render inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/sessions')({
  validateSearch: sessionsSearch,
  loaderDeps: ({ search }) => ({
    preview:
      search.state === 'ended' || search.state === 'already-ended'
        ? 'only-this'
        : isSessionsPreview(search.state)
          ? search.state
          : undefined,
  }),
  loader: ({ deps }) => sessions(deps.preview),
  shouldReload: false,
  head: sectionHead('sessions'),
  pendingComponent: () => <SectionPending section="sessions" />,
  errorComponent: () => <SectionFailed section="sessions" />,
  component: SessionsRoute,
});

function SessionsRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <SectionPending section="sessions" />;
  if (STATE_PREVIEW && state === 'error')
    return <SectionFailed section="sessions" />;
  const preview =
    STATE_PREVIEW && (state === 'ended' || state === 'already-ended')
      ? END_PREVIEWS[state]
      : undefined;
  return (
    <SessionsPage
      sessions={loaded}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
