import { PSEUDO_LOCALE } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ADDRESSES_PREVIEWS,
  type AddressesPreview,
} from '../../components/addresses-data';
import { ProfilePage } from '../../components/profile';
import {
  DETAILS_PREVIEWS,
  type DetailsPreview,
  PREVIEW_NO_DETAILS,
} from '../../components/profile-data';
import {
  SectionFailed,
  sectionHead,
  SectionPending,
  STATE_PREVIEW,
} from '../../components/section-route';
import { loadProfileSection } from '../../server/profile';
import { useConsoleView } from '../_signed-in';

/**
 * The states the checks' build shows by `?state=` (`components/section-route.tsx`):
 * the section's loading and error states, each account of
 * `ADDRESSES_PREVIEWS` in place of the signed-in person's addresses, each
 * state of the details' form in `DETAILS_PREVIEWS`, a person with no details
 * and no groups (`plain`), and a console with two languages (`languages`).
 */
type LoadedPreview = AddressesPreview | 'plain' | 'languages';
type ProfilePreview = 'loading' | 'error' | LoadedPreview | DetailsPreview;

const isAddressesPreview = (value: unknown): value is AddressesPreview =>
  typeof value === 'string' && Object.hasOwn(ADDRESSES_PREVIEWS, value);

const isLoadedPreview = (value: unknown): value is LoadedPreview =>
  value === 'plain' || value === 'languages' || isAddressesPreview(value);

const isDetailsPreview = (value: unknown): value is DetailsPreview =>
  typeof value === 'string' && Object.hasOwn(DETAILS_PREVIEWS, value);

/** The section's search: `state` in the checks' build alone, nothing in any other. */
function profileSearch(search: Record<string, unknown>): {
  state?: ProfilePreview;
} {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' ||
    state === 'error' ||
    isLoadedPreview(state) ||
    isDetailsPreview(state)
    ? { state }
    : {};
}

/** The section's data, on the server alone: the account API's answers, in part a state the checks show. */
const section = createServerOnlyFn(
  async (preview: LoadedPreview | undefined) => {
    const loaded = await loadProfileSection();
    if (!STATE_PREVIEW || preview === undefined) return loaded;
    if (preview === 'plain') return { ...loaded, profile: PREVIEW_NO_DETAILS };
    if (preview === 'languages')
      return { ...loaded, languages: ['en', PSEUDO_LOCALE] };
    return { ...loaded, addresses: ADDRESSES_PREVIEWS[preview] };
  }
);

/**
 * The profile section, `/profile` (#690, #698): the person's details and
 * groups, the account's email address and the language picker
 * (`components/profile.tsx`), from the account API's profile and addresses,
 * read on the server (`server/profile.ts`). The browser keeps what the server loaded
 * (`shouldReload: false`), as the layout does. Its loading and error states
 * render inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/profile')({
  validateSearch: profileSearch,
  loaderDeps: ({ search }) => ({
    preview: isLoadedPreview(search.state) ? search.state : undefined,
  }),
  loader: ({ deps }) => section(deps.preview),
  shouldReload: false,
  head: sectionHead('profile'),
  pendingComponent: () => <SectionPending section="profile" />,
  errorComponent: () => <SectionFailed section="profile" />,
  component: ProfileRoute,
});

function ProfileRoute() {
  const loaded = Route.useLoaderData();
  const { csrf } = useConsoleView();
  const { state } = Route.useSearch();
  if (STATE_PREVIEW && state === 'loading')
    return <SectionPending section="profile" />;
  if (STATE_PREVIEW && state === 'error')
    return <SectionFailed section="profile" />;
  return (
    <ProfilePage
      {...loaded}
      csrf={csrf}
      preview={
        STATE_PREVIEW && isDetailsPreview(state)
          ? DETAILS_PREVIEWS[state]
          : undefined
      }
    />
  );
}
