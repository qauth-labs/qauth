import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import type { ConsoleAddresses } from '../components/addresses-data';
import {
  type ConsoleProfile,
  consoleProfileOf,
  PROFILE_UPDATE_ACTION,
  type ProfileUpdateInput,
  profileUpdateInputOf,
} from '../components/profile-data';
import type { AccountAction } from './account-actions';
import { type AccountApi, AccountApiError, accountApiOf } from './account-api';
import { loadAddresses } from './addresses';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { PROFILE_UPDATE_ACTION };

/**
 * THE PROFILE SECTION'S DATA AND ITS ONE CHANGE (#698; ADR-020 fork E and
 * §3): what `/profile` reads of the account API (`account.profile.get`, and
 * the addresses of `addresses.ts`), and the change of the person's own
 * details (`account.profile.update`), both on the console's server. Neither
 * needs a recent sign-in: no detail is a credential or an address.
 *
 * A change names the version of the profile the page read (`If-Match`), so
 * one made elsewhere meanwhile is never overwritten: it is refused
 * `precondition_failed`, and the page says to load the profile again. The
 * realm's schema has the last word on each value: a refusal names the fields
 * and why (`unprocessable_content`), which the page says under each.
 */

/** What the profile page loads: the profile, the addresses and the languages it can be shown in. */
export interface ProfileSectionData {
  readonly profile: ConsoleProfile;
  readonly addresses: ConsoleAddresses;
  readonly languages: readonly string[];
}

/** The profile an answer of `/profile` holds, or a failure when the console cannot read it. */
function profileIn(
  answer: Awaited<ReturnType<AccountApi['call']>>
): ConsoleProfile {
  const profile = consoleProfileOf(answer.data, answer.etag);
  if (profile === undefined) {
    throw new Error(
      'the account API answered a profile the console cannot read'
    );
  }
  return profile;
}

/**
 * The signed-in person's profile, from the account API, on the server. A
 * session that ended, or a token the API no longer takes, sends the browser
 * to the signed-out page; any other failure fails the route, whose error
 * state names the request's trace id and whose cause goes to the log.
 */
async function loadProfile(): Promise<ConsoleProfile> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  try {
    return profileIn(
      await accountApiOf(person.session, settings.accountApiUrl).call(
        'GET',
        '/profile'
      )
    );
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
}

/** Everything the profile section shows. */
export async function loadProfileSection(): Promise<ProfileSectionData> {
  const [profile, addresses] = await Promise.all([
    loadProfile(),
    loadAddresses(),
  ]);
  return { profile, addresses, languages: currentRequest().locales };
}

/**
 * The largest change of a profile, as JSON: 56 KiB, inside the action route's
 * 64. A realm may have 64 fields of 255 characters, which no other action's
 * few fields come near; the account API never challenges the change, so none
 * of it is kept.
 */
const PROFILE_UPDATE_MAX_BYTES = 56 * 1024;

/**
 * Save the details the person changed (`account.profile.update`), answering
 * the profile after it, with the `ETag` its next change names.
 */
export const PROFILE_UPDATE: AccountAction = {
  input: profileUpdateInputOf,
  maxInputBytes: PROFILE_UPDATE_MAX_BYTES,
  async run(api, input) {
    const { etag, fields } = input as ProfileUpdateInput;
    return profileIn(
      await api.call(
        'PATCH',
        '/profile',
        { fields },
        { contentType: 'application/merge-patch+json', ifMatch: etag }
      )
    );
  },
};
