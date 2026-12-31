import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  readRealmKey,
  type RealmKeyMetadata,
  type RealmKeyState,
  realmKeyVersion,
  retiredWith,
  rotatedWith,
  waitingWith,
} from './key-state';

/**
 * THE KEY OPERATIONS OF THE ADMIN API (ADR-019 Decisions 7 and 9, ADR-020
 * Appendix, issue #1510): see a realm's keys, start a rotation before it is
 * due, and retire a key in an emergency.
 *
 * - `keys.list` and `keys.get` are reads (`keys.read`): the realm's keys by
 *   purpose with their state, dates and next planned rotation, the JWKS the
 *   realm serves, the hybrid-signing state, and for one key what retiring it
 *   would end. Metadata alone: no operation answers a private key.
 * - `keys.rotate` and `keys.retire` are security operations with the effect
 *   `key-custody`, reserved in `admin-operations-reserved.ts`: each needs
 *   `keys.security`, so `qauth:admin:security`, and an approval filed for
 *   exactly that key, by its `kid`. `qauth:admin:write` reaches neither.
 * - A rotation publishes the next key at once and signs with it only after
 *   the pre-publication window (#544). The key library rotates a purpose
 *   whole, so every active key of the purpose rotates with the one named,
 *   and the approver is shown each of them.
 * - A retirement takes a key that signs tokens (`token_signing` or
 *   `ml_dsa_token_signing`) and its hybrid set out at once
 *   (#551), and signs the realm out as far back as the key signed.
 *
 * Both read the key first (`loadState`) and are bound to its version, which
 * covers every key of its purpose: a key that moved between the approval and
 * the call is 412, and one the operation does not take is refused 409 before
 * anything is filed.
 *
 * The KEK rotation (`kek.rotate`) has no route and gets none here: it needs
 * both KEKs on one host, so it stays the host command
 * `auth-server:keys:rewrap` (#545).
 */

/** The ids of the key operations. */
export const KEY_OPERATION_IDS = Object.freeze({
  list: 'keys.list',
  get: 'keys.get',
  rotate: 'keys.rotate',
  retire: 'keys.retire',
} as const);

/** What `keys.rotate` and `keys.retire` read before they are classified and approved. */
export interface KeyChangeState extends RealmKeyState {
  /** `KEY_PREPUBLISH_DAYS`: what an approver is told of a rotation. */
  readonly prepublishDays: number;
  /** What a retirement would revoke from, epoch ms, at the time it was read. */
  readonly signedSince: number | null;
}

/** The key the call names, in the realm the authority stage resolved. */
async function namedKey(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<{ readonly state: RealmKeyState; readonly prepublishDays: number }> {
  // Read off the pipeline's state, not through the pipeline module, which
  // imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'A key operation reads its key only behind the admin pipeline'
    );
  }
  const { kid } = (input.params ?? {}) as { readonly kid?: unknown };
  const state = await readRealmKey(
    request.server,
    caller.targetRealm.id,
    String(kid),
    request.adminPipeline?.transaction
  );
  // Read when a call needs it, not when the module loads: the operation
  // registry imports it, and the environment is read and checked at import.
  const { env } = await import('../../../config/env');
  return { state, prepublishDays: env.KEY_PREPUBLISH_DAYS };
}

/** `keys.rotate`'s `loadState`: the key, refused 409 when it cannot be rotated. */
export async function loadRotationState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<KeyChangeState> {
  const { state, prepublishDays } = await namedKey(request, input);
  rotatedWith(state);
  return { ...state, prepublishDays, signedSince: null };
}

/** `keys.retire`'s `loadState`: the key, refused 409 when it cannot be retired. */
export async function loadRetirementState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<KeyChangeState> {
  const { state, prepublishDays } = await namedKey(request, input);
  const { signedSince } = retiredWith(state, Date.now());
  return { ...state, prepublishDays, signedSince };
}

/** The state a renderer was given. */
function stateOf(input: RenderInput, operation: string): KeyChangeState {
  const { state } = input;
  if (state === undefined || state === null) {
    throw new Error(
      `${operation} is rendered with the key it was filed against`
    );
  }
  return state as KeyChangeState;
}

/** A key as an approver reads it: its whole `kid`, with its algorithm. */
const shownKey = (key: RealmKeyMetadata): string =>
  `${key.kid} (${key.algorithm})`;

/** One field per key: a value is capped, and no `kid` of a list may be cut. */
const keyFields = (
  label: string,
  keys: readonly RealmKeyMetadata[]
): RenderedField[] => keys.map((key) => ({ label, value: shownKey(key) }));

const days = (count: number): string =>
  count === 1 ? '1 day' : `${String(count)} days`;

/** What an approver is shown of a rotation: every key that rotates, and when the next one signs. */
function renderRotation(input: RenderInput): RenderedOperation {
  const state = stateOf(input, KEY_OPERATION_IDS.rotate);
  const { key } = state;
  const others = rotatedWith(state).filter((other) => other.kid !== key.kid);
  const waiting = waitingWith(state);
  return {
    title: 'Rotate a key of the realm before its rotation is due',
    fields: [
      { label: 'key id (kid)', value: key.kid },
      { label: 'algorithm', value: key.algorithm },
      { label: 'purpose', value: key.purpose },
      ...keyFields('rotates with it', others),
      ...keyFields('next key that waits already', waiting),
      {
        label: 'effect',
        value: `The keys that sign now go on signing. ${waiting.length > 0 ? 'A next key that waits already is kept and signs on the date it already has, with no second one made. Any other next key' : 'The next key'} is published at once, and signs in their place only once it has been published for ${days(state.prepublishDays)}. No token and no session ends.`,
      },
    ],
  };
}

/** What an approver is shown of a retirement: every key that goes, and what ends with them. */
function renderRetirement(input: RenderInput): RenderedOperation {
  const state = stateOf(input, KEY_OPERATION_IDS.retire);
  const { key, keys, signedSince } = state;
  const others = keys.filter(
    (other) =>
      other.kid !== key.kid &&
      key.pairId !== null &&
      other.pairId === key.pairId &&
      other.status !== 'compromised'
  );
  const replaced = [key, ...others].some((other) => other.status === 'active');
  return {
    title: 'Retire a key of the realm in an emergency, at once',
    fields: [
      { label: 'key id (kid)', value: key.kid },
      { label: 'algorithm', value: key.algorithm },
      { label: 'state', value: key.status },
      ...keyFields('retired with it', others),
      {
        label: 'effect on tokens',
        value:
          'The keys leave the JWKS at once and every token they signed is refused, whatever its expiry. This cannot be undone.',
      },
      {
        label: 'effect on sessions',
        value:
          signedSince === null
            ? 'The keys never signed, so no session and no refresh token ends.'
            : `Every session of the realm used since ${new Date(signedSince).toISOString()} ends, each client with a back-channel logout URI is told, and every refresh token created or used since then is revoked. That may include the approver's own sign-in.`,
      },
      {
        label: 'replacement',
        value: replaced
          ? 'A new key signs in their place at once, with no pre-publication: a verifier that caches the JWKS refuses the new tokens until it reads it again.'
          : 'None is needed: the key that signs now goes on signing.',
      },
      {
        label: 'before the next restart',
        value:
          "If a key variable of the server, such as JWT_PRIVATE_KEY, still holds one of these keys, the operator must remove it: a server that starts with it refuses to start. The admin API cannot see the server's variables.",
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const KEY_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: KEY_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['keys.read'],
      description:
        "List a realm's keys by purpose: each one's state, algorithm, kid and dates, and the next planned rotation, with the JWKS the realm serves and its hybrid-signing state. Never a private key.",
    },
    {
      id: KEY_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['keys.read'],
      description:
        'Read one key of a realm and what retiring it would end: the keys that go with it, since when it signed, and the sessions and refresh tokens used since then. Never the private key.',
    },
    {
      id: KEY_OPERATION_IDS.rotate,
      class: 'security',
      changes: 'realm_key',
      effects: ['key-custody'],
      permissions: ['keys.security'],
      description:
        'Rotate an active key of a realm before its rotation is due, with every active key of its purpose: the next key is published at once and signs only after the pre-publication window. A next key that waits already is answered, and no second one is made.',
      loadState: loadRotationState,
      stateVersion: (state: unknown) =>
        realmKeyVersion(state as KeyChangeState),
      render: renderRotation,
    },
    {
      id: KEY_OPERATION_IDS.retire,
      class: 'security',
      changes: 'realm_key',
      effects: ['key-custody'],
      permissions: ['keys.security'],
      description:
        'Retire a token-signing key in an emergency, with its hybrid set: it leaves the JWKS at once, every token it signed is refused, a new key signs in its place, and the sessions and refresh tokens used since it began to sign end.',
      loadState: loadRetirementState,
      stateVersion: (state: unknown) =>
        realmKeyVersion(state as KeyChangeState),
      render: renderRetirement,
    },
  ] as AdminOperationDefinition[]);
