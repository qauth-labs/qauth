import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ConnectedAppsPage,
  type RemovalOutcome,
} from '../../components/connected-apps';
import {
  CONNECTED_APPS_CURSOR,
  CONNECTED_APPS_PREVIEWS,
  type ConnectedAppsPreview,
  type ConnectedAppsView,
  PREVIEW_REMOVED,
} from '../../components/connected-apps-data';
import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import { loadConnectedApps } from '../../server/connected-apps';
import { useConsoleView } from '../_signed-in';

/** The outcomes of a removal the checks' build shows by `?state=`, beside one app, with nothing sent. */
type RemovalPreview = RemovalOutcome['kind'];

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, no app (`empty`), one (`one`), a
 * page between two others (`later`), and beside one app the outcomes of a
 * removal: removed (`removed`), and removed before (`already-removed`).
 */
type ConnectedAppsState =
  | 'loading'
  | 'error'
  | RemovalPreview
  | ConnectedAppsPreview;

const isAppsPreview = (value: unknown): value is ConnectedAppsPreview =>
  typeof value === 'string' && Object.hasOwn(CONNECTED_APPS_PREVIEWS, value);

const isRemovalPreview = (value: unknown): value is RemovalPreview =>
  value === 'removed' || value === 'already-removed';

const cursorOf = (value: unknown): string | undefined =>
  typeof value === 'string' && CONNECTED_APPS_CURSOR.test(value)
    ? value
    : undefined;

/** The section's search: the cursor of the page shown, and `state` in the checks' build alone. */
function connectedAppsSearch(search: Record<string, unknown>): {
  cursor?: string;
  state?: ConnectedAppsState;
} {
  const cursor = cursorOf(search['cursor']);
  const page = cursor === undefined ? {} : { cursor };
  if (!STATE_PREVIEW) return page;
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isRemovalPreview(state) ||
    isAppsPreview(state)
    ? { ...page, state }
    : page;
}

/** What the loader reads: the page of the apps, or the preview the checks show. */
interface ConnectedAppsDeps {
  readonly cursor: string | undefined;
  readonly preview: ConnectedAppsPreview | undefined;
}

/** The section's data, on the server alone: the account API's answer, or a state the checks show. */
const connectedApps = createServerOnlyFn(
  (deps: ConnectedAppsDeps): Promise<ConnectedAppsView> =>
    STATE_PREVIEW && deps.preview !== undefined
      ? Promise.resolve(CONNECTED_APPS_PREVIEWS[deps.preview])
      : loadConnectedApps(deps.cursor)
);

/**
 * The connected apps section, `/connected-apps` (#691, ACC-11): the apps the
 * person let use their account, a page at a time (`?cursor=`), and the
 * removal of one's access (`components/connected-apps.tsx`), from the
 * account API's consents, read on the server (`server/connected-apps.ts`).
 * The browser keeps what the server loaded (`shouldReload: false`), as the
 * layout does: the pages load whole pages. Its loading and error states
 * render inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/connected-apps')({
  validateSearch: connectedAppsSearch,
  // Checked again: the layout's search passes every parameter on as it came.
  loaderDeps: ({ search }): ConnectedAppsDeps => ({
    cursor: cursorOf(search.cursor),
    preview: isRemovalPreview(search.state)
      ? 'one'
      : isAppsPreview(search.state)
        ? search.state
        : undefined,
  }),
  loader: ({ deps }) => connectedApps(deps),
  shouldReload: false,
  head: sectionHead('connected-apps'),
  pendingComponent: () => <SectionPending section="connected-apps" />,
  errorComponent: () => <SectionFailed section="connected-apps" />,
  component: ConnectedAppsRoute,
});

function ConnectedAppsRoute() {
  const view = Route.useLoaderData();
  const { state } = Route.useSearch();
  const { csrf } = useConsoleView();
  if (STATE_PREVIEW && state === 'loading')
    return <SectionPending section="connected-apps" />;
  if (STATE_PREVIEW && state === 'error')
    return <SectionFailed section="connected-apps" />;
  const preview: RemovalOutcome | undefined =
    STATE_PREVIEW && isRemovalPreview(state)
      ? { app: PREVIEW_REMOVED, kind: state }
      : undefined;
  return (
    <ConnectedAppsPage
      view={view}
      csrf={csrf}
      {...(preview === undefined ? {} : { preview })}
    />
  );
}
