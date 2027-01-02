import { type AccountApi, isApprovalId } from './account-api';

/**
 * THE APPROVALS OF THE PERSON'S OWN ACCOUNT OPERATIONS, AS THE CONSOLE FILES
 * THEM (#1665). An operation that asks for a passkey runs only with an approval
 * of that exact operation: the console files it here, the person gives it on
 * the realm's own page, and the action runner (`account-actions.ts`) repeats
 * the call with it. What the API answers is checked before any of it is used:
 * the address of the approval page is where the person is sent with their
 * passkey, so it is the realm's or it is nothing.
 */

/**
 * The account operation an action calls, exactly as the call sends it: an
 * approval is bound to these values, and the call is refused when one differs.
 */
export interface ApprovalOperation {
  /** The operation's id, such as `account.agents.rootCeiling.update`. */
  readonly operation: string;
  /** The path parameters, decoded: printable ASCII, with no space and no `<` or `>`, as in `query`. */
  readonly params?: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, string>>;
  readonly body?: Readonly<Record<string, unknown>>;
}

/** An approval the account API filed, as far as the console needs it. */
export interface FiledApproval {
  readonly id: string;
  /** The realm's page where the person gives it. */
  readonly url: string;
  /** When it stops counting, in milliseconds since the epoch. */
  readonly expiresAt: number;
}

const STATUSES = [
  'pending',
  'approved',
  'declined',
  'withdrawn',
  'used',
  'expired',
] as const;

/** Where an approval stands. */
export type ApprovalStatus = (typeof STATUSES)[number];

const record = (value: unknown): Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** The longest address of an approval page the console hands on. */
const MAX_URL_LENGTH = 2048;

/**
 * `value` as an address on `realmOrigin`, else `undefined`. The scheme is
 * checked beside the origin, because a `blob:` URL takes the origin of the
 * page that made it.
 */
function approvalUrlOf(
  value: unknown,
  realmOrigin: string | undefined
): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_URL_LENGTH)
    return undefined;
  if (!URL.canParse(value)) return undefined;
  const url = new URL(value);
  return (url.protocol === 'https:' || url.protocol === 'http:') &&
    url.origin === realmOrigin &&
    url.username === '' &&
    url.password === ''
    ? url.href
    : undefined;
}

/**
 * File an approval of `operation`: `undefined` when the API answers anything
 * but a pending one whose page is on `realmOrigin`.
 *
 * @throws what {@link AccountApi.call} throws
 */
export async function fileApproval(
  api: AccountApi,
  { operation, params, query, body }: ApprovalOperation,
  realmOrigin: string | undefined
): Promise<FiledApproval | undefined> {
  const answer = await api.call('POST', '/approvals', {
    operation,
    params,
    query,
    body,
  });
  const filed = record(answer.data);
  const id = filed['id'];
  const url = approvalUrlOf(filed['approvalUrl'], realmOrigin);
  const expiresAt =
    typeof filed['expiresAt'] === 'string'
      ? Date.parse(filed['expiresAt'])
      : Number.NaN;
  return isApprovalId(id) &&
    filed['status'] === 'pending' &&
    url !== undefined &&
    !Number.isNaN(expiresAt)
    ? { id, url, expiresAt }
    : undefined;
}

/**
 * Where the approval `id` stands: `undefined` when the answer does not say.
 *
 * @throws what {@link AccountApi.call} throws
 */
export async function readApproval(
  api: AccountApi,
  id: string
): Promise<ApprovalStatus | undefined> {
  const read = record((await api.call('GET', `/approvals/${id}`)).data);
  return read['id'] === id
    ? STATUSES.find((status) => status === read['status'])
    : undefined;
}

/**
 * Take the approval `id` back, so it can no longer be given.
 *
 * @throws what {@link AccountApi.call} throws
 */
export async function withdrawApproval(
  api: AccountApi,
  id: string
): Promise<void> {
  await api.call('DELETE', `/approvals/${id}`);
}
