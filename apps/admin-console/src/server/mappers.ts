import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';
import { redirect } from '@tanstack/react-router';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import { SIGNED_OUT_PATH } from './console-auth';
import {
  isRealmRefused,
  isSignedOut,
  logged,
  type requireSignedIn,
} from './console-data';
import { profileFieldNames } from './user-profile';

/**
 * WHAT THE TOKEN MAPPER SCREENS LOAD AND ASK (#704, ADR-020 §2 E), on the
 * server only: the Mappers tab of a client's page and of a scope's page.
 *
 * - The mappers of the client or the scope (`mappers.list`), in the order the
 *   claim step applies them, each with its version: an update and a deletion
 *   name it in `If-Match` (`"<version>"`, the mapper's ETag), so a change made
 *   since is refused, never overwritten.
 * - What the editor offers: the resources the realm registered and approved
 *   (`resourceServers.list`), the only ones an audience mapper adds, and the
 *   fields of the realm's user profile schema (`realms.get`), the attributes
 *   an attribute mapper copies.
 * - The preview (`POST /actions/mapper-preview`, from the console's own pages
 *   with the session's check value, `handler.ts`): the accounts of the realm
 *   it may run for (`users.list`), and the dry run of a mapper's document for
 *   one of them (`mappers.dryRun`), which answers the claims it adds, never a
 *   token.
 *
 * Adding, changing and removing a mapper are security operations (effect
 * `token-content`): each runs through the step-up function with a passkey
 * approval.
 */

/** The operations of the mapper screens: whether each is a security operation is the admin API document's word. */
export const MAPPER_OPERATIONS = [
  'mappers.create',
  'mappers.update',
  'mappers.delete',
] as const;

/** What a mapper is attached to: a client of the realm by its client_id, or a scope of its catalog. */
export type MapperAttachment =
  | { readonly client_id: string }
  | { readonly scope: string };

/** What a change of a mapper did, as the page loaded after it says (`?done=`). */
export type MappersDone =
  | 'mapper-created'
  | 'mapper-updated'
  | 'mapper-deleted';

const MAPPERS_DONE: ReadonlySet<string> = new Set<MappersDone>([
  'mapper-created',
  'mapper-updated',
  'mapper-deleted',
]);

/** The Mappers tab of a client or a scope. */
export type MappersPanel =
  | {
      readonly kind: 'shown';
      readonly attachment: MapperAttachment;
      /** The mappers, in the order the claim step applies them. */
      readonly mappers: readonly AdminSchemas.AdminTokenMapper[];
      /** Whether the client or the scope holds more than the tab shows. */
      readonly more: boolean;
      /** The resources the realm registered and approved; `null` when the console could not read them. */
      readonly resources: readonly string[] | null;
      /**
       * The names of the fields of the realm's user profile schema, which an attribute mapper
       * copies; `null` when the console could not read them.
       */
      readonly fields: readonly string[] | null;
      /** What the change before this page load did. */
      readonly done: MappersDone | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** What `?done=` says of a mapper, or `null`. */
export function mappersDoneOf(url: URL | undefined): MappersDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && MAPPERS_DONE.has(done)
    ? (done as MappersDone)
    : null;
}

/** The query that names the attachment in `mappers.list`. */
const attachmentQuery = (attachment: MapperAttachment) =>
  'client_id' in attachment
    ? { client_id: attachment.client_id }
    : { scope: attachment.scope };

/**
 * `read()`, or `null` when the admin API refuses or fails it: the editor then takes a typed value.
 * A session that ended goes to the signed-out page.
 */
async function offered<T>(
  read: () => Promise<T>,
  what: string
): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
    if (!isRealmRefused(error)) logged(error, what);
    return null;
  }
}

/** The resource indicators of the realm's approved resource servers, up to one page of them. */
async function approvedResources(
  admin: Admin,
  realmId: string
): Promise<readonly string[] | null> {
  return offered(async () => {
    const page = await admin.resourceServers.list({
      path: { realmId },
      query: { limit: LIST_LIMIT, status: 'approved' },
    });
    return page.data.items.map((server) => server.resource).sort();
  }, 'the console could not read the realm’s resource servers');
}

/** The names of the fields of the realm's user profile schema. */
async function profileFields(
  admin: Admin,
  realmId: string
): Promise<readonly string[] | null> {
  return offered(async () => {
    const realm = await admin.realms.get({ path: { realmId } });
    return profileFieldNames(
      realm.data.policies as unknown as Readonly<Record<string, unknown>>
    );
  }, 'the console could not read the realm’s profile fields');
}

/**
 * The Mappers tab of `attachment`: its mappers (`mappers.list`), one page of the admin API's
 * largest, which holds every mapper one client or one scope may hold, with what the editor offers.
 */
export async function loadMappersPanel(
  admin: Admin,
  realmId: string,
  attachment: MapperAttachment,
  url: URL | undefined
): Promise<MappersPanel> {
  try {
    const [page, resources, fields] = await Promise.all([
      admin.mappers.list({
        path: { realmId },
        query: { limit: LIST_LIMIT, ...attachmentQuery(attachment) },
      }),
      approvedResources(admin, realmId),
      profileFields(admin, realmId),
    ]);
    return {
      kind: 'shown',
      attachment,
      mappers: page.data.items,
      more: page.data.nextCursor !== null,
      resources,
      fields,
      done: mappersDoneOf(url),
      security: securityOf(MAPPER_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the token mappers');
  }
}

/** A UUID, as the admin API names a realm and an account. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The longest search of the realm's accounts, as the users page sends one. */
const QUERY_MAX_LENGTH = 255;

/** The most accounts one search of the preview offers. */
export const PREVIEW_ACCOUNTS_LIMIT = 10;

/** The preview's input from its JSON body: a search of the realm's accounts, or a dry run. */
export type MapperPreviewInput =
  | { readonly kind: 'accounts'; readonly realmId: string; readonly q: string }
  | {
      readonly kind: 'dry-run';
      readonly realmId: string;
      readonly userId: string;
      readonly definition: Readonly<Record<string, unknown>>;
    };

/** An account the preview may run for, as its search offers it. */
export interface PreviewAccount {
  readonly id: string;
  /** Its first and last name, or `null`. */
  readonly name: string | null;
  /** Its password's address, else its set-up link's, or `null`. */
  readonly address: string | null;
  readonly enabled: boolean;
}

/** What the preview answers. */
export type MapperPreviewAnswer =
  | {
      readonly kind: 'accounts';
      readonly accounts: readonly PreviewAccount[];
      /** Whether the realm holds more accounts that match than the search offers. */
      readonly more: boolean;
    }
  /** What the mapper adds, by token: claims only, never a token. */
  | {
      readonly kind: 'claims';
      readonly claims: AdminSchemas.AdminTokenMapperDryRun;
    }
  /** The admin API refused the call: its status, its code, and the members at fault. */
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string | null;
      readonly errors: readonly {
        readonly pointer: string;
        readonly message: string;
      }[];
    }
  /** The admin's session ended: sign in again. */
  | { readonly kind: 'signedOut' }
  /** The admin API failed. */
  | { readonly kind: 'failed' };

/** The preview's input from its JSON body, or `undefined` when it is not one. */
export function mapperPreviewInputOf(
  body: object
): MapperPreviewInput | undefined {
  const { realmId, q, userId, definition } = body as Record<string, unknown>;
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId))
    return undefined;
  const realm = realmId.toLowerCase();
  if (
    typeof q === 'string' &&
    userId === undefined &&
    definition === undefined
  ) {
    const query = q.trim();
    if (query.length > QUERY_MAX_LENGTH) return undefined;
    return { kind: 'accounts', realmId: realm, q: query };
  }
  if (
    q === undefined &&
    typeof userId === 'string' &&
    UUID_PATTERN.test(userId) &&
    typeof definition === 'object' &&
    definition !== null &&
    !Array.isArray(definition)
  ) {
    return {
      kind: 'dry-run',
      realmId: realm,
      userId: userId.toLowerCase(),
      definition: definition as Readonly<Record<string, unknown>>,
    };
  }
  return undefined;
}

/** An account of `users.list` as the preview's search offers it. */
function previewAccountOf(user: AdminSchemas.AdminUser): PreviewAccount {
  const name = [user.firstName, user.lastName]
    .filter((part): part is string => part !== null && part.trim() !== '')
    .join(' ')
    .trim();
  return {
    id: user.id,
    name: name === '' ? null : name,
    address:
      user.credentials.find((credential) => credential.type === 'password')
        ?.identifier ??
      user.invitation?.address ??
      null,
    enabled: user.enabled,
  };
}

/** The admin API's refusal as the preview answers it; anything else is thrown for the handler to log. */
function refusalOf(error: unknown): MapperPreviewAnswer {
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
      errors: error.errors.map(({ pointer, message }) => ({
        pointer,
        message,
      })),
    };
  }
  throw error;
}

/**
 * The preview: the realm's accounts that match a search (`users.list`), or the dry run of a
 * mapper's document for one of them (`mappers.dryRun`), which adds nothing to any token, signs
 * nothing and writes nothing. A failure is thrown for the handler to log by its name: the body,
 * which may hold a constant's value, is never logged.
 */
export async function runMapperPreview(
  admin: Admin,
  input: MapperPreviewInput
): Promise<MapperPreviewAnswer> {
  try {
    if (input.kind === 'accounts') {
      const page = await admin.users.list({
        path: { realmId: input.realmId },
        query: {
          limit: PREVIEW_ACCOUNTS_LIMIT,
          ...(input.q === '' ? {} : { q: input.q }),
        },
      });
      return {
        kind: 'accounts',
        accounts: page.data.items
          .filter((user) => !user.serviceAccount)
          .map(previewAccountOf),
        more: page.data.nextCursor !== null,
      };
    }
    const answer = await admin.mappers.dryRun({
      path: { realmId: input.realmId },
      body: {
        userId: input.userId,
        definition:
          input.definition as unknown as AdminSchemas.AdminTokenMapperDefinitionInput,
      },
    });
    return { kind: 'claims', claims: answer.data };
  } catch (error) {
    return refusalOf(error);
  }
}
