import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { ADDRESSES_PREVIEWS, type AddressesPreview } from '../../components/addresses-data';
import { ProfilePage } from '../../components/profile';
import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import { loadAddresses } from '../../server/addresses';

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, and each account of
 * `ADDRESSES_PREVIEWS` in place of the signed-in person's.
 */
type ProfilePreview = 'loading' | 'error' | AddressesPreview;

const isAddressesPreview = (value: unknown): value is AddressesPreview =>
  typeof value === 'string' && Object.hasOwn(ADDRESSES_PREVIEWS, value);

/** The section's search: `state` in the checks' build alone, nothing in any other. */
function profileSearch(search: Record<string, unknown>): { state?: ProfilePreview } {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' || state === 'error' || isAddressesPreview(state) ? { state } : {};
}

/** The section's data, on the server alone: the account API's answer, or a state the checks show. */
const addresses = createServerOnlyFn((preview: AddressesPreview | undefined) =>
  STATE_PREVIEW && preview !== undefined
    ? Promise.resolve(ADDRESSES_PREVIEWS[preview])
    : loadAddresses()
);

/**
 * The profile section, `/profile` (#690): its heading, its line and the
 * account's email address, with the way to change it
 * (`components/profile.tsx`), from the account API's addresses, read on the
 * server (`server/addresses.ts`). The browser keeps what the server loaded
 * (`shouldReload: false`), as the layout does. Its loading and error states
 * render inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/profile')({
  validateSearch: profileSearch,
  loaderDeps: ({ search }) => ({
    preview: isAddressesPreview(search.state) ? search.state : undefined,
  }),
  loader: ({ deps }) => addresses(deps.preview),
  shouldReload: false,
  head: sectionHead('profile'),
  pendingComponent: () => <SectionPending section="profile" />,
  errorComponent: () => <SectionFailed section="profile" />,
  component: ProfileRoute,
});

function ProfileRoute() {
  const loaded = Route.useLoaderData();
  const { state } = Route.useSearch();
  if (STATE_PREVIEW && state === 'loading') return <SectionPending section="profile" />;
  if (STATE_PREVIEW && state === 'error') return <SectionFailed section="profile" />;
  return <ProfilePage addresses={loaded} />;
}
