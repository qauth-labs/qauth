import {
  AdminApiError,
  type AdminOperations,
  type AdminSchemas,
} from '@qauth-labs/admin';
import { redirect } from '@tanstack/react-router';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  readable,
  type SecurityMap,
  securityOf,
} from './administration';
import { SIGNED_OUT_PATH } from './console-auth';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { PROVIDER_TYPE_PATTERN } from './identity-provider-path';
import { currentRequest } from './request-context';
import { profileFieldNames } from './user-profile';

/**
 * WHAT THE IDENTITY PROVIDER SCREENS LOAD AND ASK (#714, ADR-020 §3), on the
 * server only:
 *
 * - The realm's providers (`upstreamProviders.list`), generic OpenID Connect
 *   ones and configured plugins, in the order the sign-in page offers them,
 *   with the version of the order, which a new order names in `If-Match`; and
 *   the AuthMethod plugins the deployment installed (`plugins.list`).
 * - One provider (`upstreamProviders.get`) with its redirect URI, how many
 *   accounts are linked to it and its version, which every change of it names
 *   in `If-Match`; on its mappers tab, its claim mappers
 *   (`upstreamProviders.mappers.list`) and the fields of the realm's user
 *   profile schema, the only attributes a mapper writes.
 * - The test (`POST /actions/provider-test`, from the console's own pages with
 *   the session's check value, `handler.ts`): `upstreamProviders.test`, which
 *   reads the provider's discovery document, or resolves the endpoints set by
 *   hand, and says what failed. It signs nobody in and changes nothing, so it
 *   is a read, which needs no approval.
 *
 * The admin API never answers a client secret, only whether one is set, and
 * no page asks for one back. Every change of a provider, of its order or of
 * its mappers is a security operation (effect `credential-path`): it runs
 * through the step-up function with a passkey approval.
 */

/** The operations of the provider screens: whether each is a security operation is the admin API document's word. */
export const IDENTITY_PROVIDER_OPERATIONS = [
  'upstreamProviders.create',
  'upstreamProviders.reorder',
  'upstreamProviders.update',
  'upstreamProviders.enable',
  'upstreamProviders.disable',
  'upstreamProviders.delete',
  'upstreamProviders.mappers.create',
  'upstreamProviders.mappers.update',
  'upstreamProviders.mappers.delete',
] as const;

/** What a change on the provider list did, as the page loaded after it says (`?done=`). */
export type IdentityProvidersDone = 'reordered' | 'deleted';

/** What a change on a provider's page did, as the page loaded after it says (`?done=`). */
export type IdentityProviderDone =
  | 'created'
  | 'updated'
  | 'enabled'
  | 'disabled'
  | 'mapper-created'
  | 'mapper-updated'
  | 'mapper-deleted';

const LIST_DONE: ReadonlySet<string> = new Set<IdentityProvidersDone>([
  'reordered',
  'deleted',
]);
const PROVIDER_DONE: ReadonlySet<string> = new Set<IdentityProviderDone>([
  'created',
  'updated',
  'enabled',
  'disabled',
  'mapper-created',
  'mapper-updated',
  'mapper-deleted',
]);

/** An installed AuthMethod plugin, as `plugins.list` answers it. */
export type InstalledPlugin =
  AdminOperations['plugins.list']['data']['items'][number];

/** The admin's view of the realm's providers. */
export type IdentityProvidersView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The providers, in the order the sign-in page offers them. */
      readonly providers: readonly AdminSchemas.AdminUpstreamProvider[];
      /** Whether the realm holds more than the page shows: the page then takes no new order. */
      readonly more: boolean;
      /** The version of the order, which a new order names; `null` when the admin API gave none. */
      readonly etag: string | null;
      /** The installed plugins; `null` when the admin cannot read them. */
      readonly plugins: readonly InstalledPlugin[] | null;
      readonly done: IdentityProvidersDone | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** What the page that adds a provider needs. */
export type NewIdentityProviderView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The types the realm holds already: an alias is unique in a realm. */
      readonly taken: readonly string[];
      /** How many generic providers it holds. */
      readonly generic: number;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The tabs of a provider's page. */
export const PROVIDER_TABS = ['settings', 'mappers'] as const;

/** A tab of {@link PROVIDER_TABS}. */
export type ProviderTab = (typeof PROVIDER_TABS)[number];

/** The claim mappers of a provider, as its mappers tab shows them. */
export type ProviderMappersPanel =
  | {
      readonly kind: 'shown';
      /** The mappers, in the order they apply. */
      readonly mappers: readonly AdminSchemas.AdminUpstreamProviderMapper[];
      readonly more: boolean;
      /** The fields of the realm's user profile schema; `null` when the console could not read them. */
      readonly fields: readonly string[] | null;
    }
  | ListFailure;

/** The admin's view of one provider. */
export type IdentityProviderView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly provider: AdminSchemas.AdminUpstreamProviderDetail;
      /** Its version, which every change of it names; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly tab: ProviderTab;
      /** The mappers, on their tab alone. */
      readonly mappers: ProviderMappersPanel | null;
      readonly done: IdentityProviderDone | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no provider of this type: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** What `?done=` says, when `known` holds it, or `null`. */
function doneOf<T extends string>(
  url: URL | undefined,
  known: ReadonlySet<string>
): T | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && known.has(done)
    ? (done as T)
    : null;
}

/** The realm's providers, one page of the admin API's largest, which holds every one a realm may have. */
async function providersOf(admin: Admin, realmId: string) {
  return admin.upstreamProviders.list({
    path: { realmId },
    query: { limit: LIST_LIMIT },
  });
}

/** The providers of the realm (`upstreamProviders.list`), and the plugins the deployment installed. */
export async function loadIdentityProviders(): Promise<IdentityProvidersView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const [page, plugins] = await Promise.all([
      providersOf(admin, realmId),
      readable(
        async () =>
          (
            await admin.plugins.list({
              path: { realmId },
              query: { limit: LIST_LIMIT },
            })
          ).data.items
      ),
    ]);
    return {
      kind: 'shown',
      realm: view.selected,
      providers: page.data.items,
      more: page.data.nextCursor !== null,
      etag: page.etag ?? null,
      plugins,
      done: doneOf<IdentityProvidersDone>(url, LIST_DONE),
      security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
    };
  } catch (error) {
    return failureOf(
      error,
      'the console could not read the identity providers'
    );
  }
}

/** What the page that adds a provider needs: the realm, and which aliases it holds. */
export async function loadNewIdentityProvider(): Promise<NewIdentityProviderView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  try {
    const page = await providersOf(admin, view.selected.id);
    return {
      kind: 'shown',
      realm: view.selected,
      taken: page.data.items.map((provider) => provider.provider),
      generic: page.data.items.filter((provider) => provider.kind === 'oidc')
        .length,
      security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
    };
  } catch (error) {
    return failureOf(
      error,
      'the console could not read the identity providers'
    );
  }
}

/** The fields of the realm's user profile schema, or `null` when the admin API refuses or fails it. */
async function profileFieldsOf(
  admin: Admin,
  realmId: string
): Promise<readonly string[] | null> {
  try {
    const realm = await admin.realms.get({ path: { realmId } });
    return profileFieldNames(
      realm.data.policies as unknown as Readonly<Record<string, unknown>>
    );
  } catch (error) {
    if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the realm’s fields');
    return null;
  }
}

/** The mappers tab: the provider's claim mappers, in the order they apply. */
async function mappersOf(
  admin: Admin,
  realmId: string,
  provider: string
): Promise<ProviderMappersPanel> {
  try {
    const [page, fields] = await Promise.all([
      admin.upstreamProviders.mappers.list({
        path: { realmId, provider },
        query: { limit: LIST_LIMIT },
      }),
      profileFieldsOf(admin, realmId),
    ]);
    return {
      kind: 'shown',
      mappers: page.data.items,
      more: page.data.nextCursor !== null,
      fields,
    };
  } catch (error) {
    return failureOf(
      error,
      'the console could not read the mappers of the identity provider'
    );
  }
}

/** One provider of the realm (`upstreamProviders.get`), and its mappers on their tab (`?tab=mappers`). */
export async function loadIdentityProvider(
  type: string
): Promise<IdentityProviderView> {
  const view = await loadConsoleView();
  if (!PROVIDER_TYPE_PATTERN.test(type)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const tab: ProviderTab =
    url?.searchParams.get('tab') === 'mappers' ? 'mappers' : 'settings';
  try {
    const answer = await admin.upstreamProviders.get({
      path: { realmId, provider: type },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      provider: answer.data,
      etag: answer.etag ?? null,
      tab,
      mappers: tab === 'mappers' ? await mappersOf(admin, realmId, type) : null,
      done: doneOf<IdentityProviderDone>(url, PROVIDER_DONE),
      security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the provider's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the identity provider');
  }
}

/** A UUID, as the admin API names a realm. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What the test asks: a provider of a realm. */
export interface ProviderTestInput {
  readonly realmId: string;
  readonly provider: string;
}

/** What the test answers. */
export type ProviderTestAnswer =
  /** What the check found, a failed one too. */
  | {
      readonly kind: 'tested';
      readonly test: AdminSchemas.AdminUpstreamProviderTest;
    }
  /** The admin API refused the call: its status and its code. */
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string | null;
    }
  /** The admin's session ended: sign in again. */
  | { readonly kind: 'signedOut' }
  /** The admin API failed, or is busy with other checks. */
  | { readonly kind: 'failed' };

/** The test's input from its JSON body, or `undefined` when it is not one. */
export function providerTestInputOf(
  body: object
): ProviderTestInput | undefined {
  const { realmId, provider } = body as Record<string, unknown>;
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId))
    return undefined;
  if (typeof provider !== 'string' || !PROVIDER_TYPE_PATTERN.test(provider))
    return undefined;
  return { realmId: realmId.toLowerCase(), provider };
}

/**
 * Test a provider as it is stored (`upstreamProviders.test`): the page sends which one, never an
 * address, so the test reaches no host an approval did not put there. A failure is thrown for the
 * handler to log by its name.
 */
export async function runProviderTest(
  admin: Admin,
  input: ProviderTestInput
): Promise<ProviderTestAnswer> {
  try {
    const answer = await admin.upstreamProviders.test({
      path: { realmId: input.realmId, provider: input.provider },
    });
    return { kind: 'tested', test: answer.data };
  } catch (error) {
    if (isSignedOut(error)) return { kind: 'signedOut' };
    if (
      error instanceof AdminApiError &&
      error.status >= 400 &&
      error.status < 500
    ) {
      return {
        kind: 'refused',
        status: error.status,
        code: error.code ?? null,
      };
    }
    throw error;
  }
}
