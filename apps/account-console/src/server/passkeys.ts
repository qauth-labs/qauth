import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  type ConsolePasskeys,
  PASSKEY_ADD_ACTION,
  PASSKEY_REMOVE_ACTION,
  PASSKEY_RENAME_ACTION,
  passkeyOf,
  passkeyRemoveInputOf,
  passkeyRenameInputOf,
  PASSKEYS_SHOWN,
  type PasskeySetUpStart,
  passkeysOf,
} from '../components/passkeys-data';
import {
  type AccountAction,
  ActionRefused,
  FreshSignInNeeded,
  type SignInFacts,
} from './account-actions';
import { type AccountApi, AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { PASSKEY_ADD_ACTION, PASSKEY_REMOVE_ACTION, PASSKEY_RENAME_ACTION };

/**
 * THE PASSKEYS PAGE'S DATA AND ITS CHANGES (#686, ACC-04; ADR-020 §1 and §3,
 * ADR-017 Decision 8): what `/security/passkeys` reads of the account API
 * (`account.passkeys.list`, `account.signInMethods.get`), and its three
 * changes, all on the console's server:
 *
 * - Add: no account API operation. A passkey belongs to the realm's host, so
 *   the realm's own pages create it: the action notes the passkeys the
 *   account has, and the runner sends the person to the realm's passkey
 *   set-up (`qauth_action=setup_passkey`), which signs them in afresh with
 *   the account's strongest factor first, refuses an unclaimed account, and
 *   shows the first recovery codes with the account's first factor beyond its
 *   password. Back on the page, the passkeys not noted are the new ones.
 * - Rename (`account.passkeys.update`): the account API takes it after any
 *   sign-in, since a name is no credential; the console asks for the recent
 *   sign-in with the account's strongest factor its other credential changes
 *   need (#686's ACC-02), then renames under the passkey's `ETag`.
 * - Remove (`account.passkeys.delete`): the account API asks for the recent
 *   sign-in itself (the runner's challenge), refuses the account's last way to
 *   sign in (`last_credential`) and the last second factor the realm requires
 *   of it (`second_factor_required`), and sends the "passkey removed" notice.
 *   The realm sends the "passkey added" notice when its set-up binds one.
 */

/** How recent a sign-in the console asks of a rename, in seconds: the account API's own rule. */
export const FRESH_SIGN_IN_SECONDS = 300;

/** How far ahead of the console's clock a sign-in may be dated, in seconds, as the account API allows. */
const CLOCK_SKEW_SECONDS = 60;

/** The `amr` values the account API names as the strongest factor of an account. */
const FACTORS: ReadonlySet<string> = new Set(['pop', 'otp', 'pwd']);

/**
 * The signed-in person's passkeys, from the account API, on the server: one
 * page of the list, the newest first, and the account's sign-in methods, for
 * whether the realm offers passkeys and whether the account has a password. A
 * session that ended, or a token the API no longer takes, sends the browser
 * to the signed-out page; any other failure fails the route, whose error
 * state names the request's trace id and whose cause goes to the log.
 */
export async function loadPasskeys(): Promise<ConsolePasskeys> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const api = accountApiOf(person.session, settings.accountApiUrl);
  let list: unknown;
  let methods: unknown;
  try {
    [{ data: list }, { data: methods }] = await Promise.all([
      api.call('GET', `/passkeys?limit=${PASSKEYS_SHOWN}`),
      api.call('GET', '/sign-in-methods'),
    ]);
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const passkeys = passkeysOf(list, methods);
  if (passkeys === undefined) {
    throw new Error(
      'the account API answered passkeys the console cannot read'
    );
  }
  return passkeys;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The account's sign-in methods, as far as the actions read them. */
interface MethodsRead {
  readonly available: boolean;
  readonly passkeyCount: number;
  readonly totp: boolean;
  /** The `amr` value a recent sign-in must hold: the account's strongest bound factor. */
  readonly factor: string;
}

async function readMethods(api: AccountApi): Promise<MethodsRead> {
  const { data } = await api.call('GET', '/sign-in-methods');
  const passkeys = isRecord(data) ? data['passkeys'] : undefined;
  const totp = isRecord(data) ? data['totp'] : undefined;
  const factor = isRecord(data) ? data['freshAuthenticationFactor'] : undefined;
  if (
    !isRecord(passkeys) ||
    typeof passkeys['available'] !== 'boolean' ||
    typeof passkeys['count'] !== 'number' ||
    !isRecord(totp) ||
    typeof totp['enabled'] !== 'boolean' ||
    typeof factor !== 'string' ||
    !FACTORS.has(factor)
  ) {
    throw new Error(
      'the account API answered sign-in methods the console cannot read'
    );
  }
  return {
    available: passkeys['available'],
    passkeyCount: passkeys['count'],
    totp: totp['enabled'],
    factor,
  };
}

/**
 * The `max_age` the sign-in must meet for a change that needs a recent one
 * with the account's strongest factor, or `undefined` when it meets it: the
 * account API's rule (`docs/integrate/account-api-backend`, "Fresh
 * authentication"). A sign-in older than {@link FRESH_SIGN_IN_SECONDS}, one
 * the ID token does not date, or one dated more than a minute ahead asks for
 * a sign-in that recent; a recent one whose `amr` lacks `factor` asks for one
 * now (`0`).
 */
export function freshSignInOwed(
  signIn: SignInFacts,
  factor: string,
  nowSeconds: number
): number | undefined {
  const { authTime, amr } = signIn;
  if (
    authTime === undefined ||
    nowSeconds - authTime > FRESH_SIGN_IN_SECONDS ||
    authTime - nowSeconds > CLOCK_SKEW_SECONDS
  ) {
    return FRESH_SIGN_IN_SECONDS;
  }
  return amr?.includes(factor) === true ? undefined : 0;
}

/**
 * Add a passkey: note the ids of the passkeys the account has, and whether a
 * new one would be its first factor beyond its password, then send the
 * person to the realm's passkey set-up (`setUp`). A realm that offers
 * no passkeys is refused (`passkeys_unavailable`) before the person leaves:
 * its authorization endpoint would refuse the set-up.
 */
export const PASSKEY_ADD: AccountAction = {
  async run(api): Promise<PasskeySetUpStart> {
    const methods = await readMethods(api);
    if (!methods.available)
      throw new ActionRefused(409, 'passkeys_unavailable');
    // The page the set-up comes back to shows the newest passkeys, as many as
    // this one page: the ones it shows that are not noted here are new.
    const { data } = await api.call('GET', `/passkeys?limit=${PASSKEYS_SHOWN}`);
    const items =
      isRecord(data) && Array.isArray(data['items'])
        ? data['items']
        : undefined;
    const known = (items as unknown[] | undefined)?.map(
      (item) => passkeyOf(item)?.id
    );
    if (known === undefined || known.some((id) => id === undefined)) {
      throw new Error(
        'the account API answered passkeys the console cannot read'
      );
    }
    return {
      known: known as string[],
      firstFactor: methods.passkeyCount === 0 && !methods.totp,
    };
  },
  setUp: () => ({ kind: 'passkey' }),
};

/**
 * Rename a passkey (`account.passkeys.update`): after a recent sign-in with
 * the account's strongest factor, which the console asks for itself
 * ({@link FreshSignInNeeded}), a JSON Merge Patch of its name under the
 * `ETag` it is read with. A passkey that is not the person's, or is gone, is
 * refused `not_found`; one changed between the read and the rename,
 * `precondition_failed`.
 */
export const PASSKEY_RENAME: AccountAction = {
  input: passkeyRenameInputOf,
  async run(api, input, { signIn }) {
    const { passkeyId, nickname } = input as {
      readonly passkeyId: string;
      readonly nickname: string;
    };
    const { factor } = await readMethods(api);
    const owed = freshSignInOwed(signIn, factor, Math.floor(Date.now() / 1000));
    if (owed !== undefined) throw new FreshSignInNeeded(owed);
    const read = await api.call('GET', `/passkeys/${passkeyId}`);
    if (read.etag === undefined) {
      throw new Error('the account API answered a passkey with no entity tag');
    }
    const { data } = await api.call(
      'PATCH',
      `/passkeys/${passkeyId}`,
      { nickname },
      { contentType: 'application/merge-patch+json', ifMatch: read.etag }
    );
    const renamed = passkeyOf(data);
    if (renamed === undefined) {
      throw new Error(
        'the account API answered a passkey the console cannot read'
      );
    }
    return { renamed: { id: renamed.id, nickname: renamed.nickname } };
  },
};

/**
 * Remove a passkey (`account.passkeys.delete`): the account API asks for a
 * recent sign-in with the account's strongest factor, or a recovery code in
 * place of a lost passkey (the runner's challenge); refuses the account's
 * last way to sign in (`last_credential`) and the last second factor the
 * realm requires (`second_factor_required`); and answers `not_found` for a
 * passkey that is not the person's, or is gone already.
 */
export const PASSKEY_REMOVE: AccountAction = {
  input: passkeyRemoveInputOf,
  async run(api, input) {
    const { passkeyId } = input as { readonly passkeyId: string };
    await api.call('DELETE', `/passkeys/${passkeyId}`);
    return { removed: passkeyId };
  },
};
