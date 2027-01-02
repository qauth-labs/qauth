import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';

import type { ApprovalPurpose } from '../approvals/factor';
import {
  CanonicalRequestError,
  type CanonicalValue,
} from '../approvals/op-hash';
import { parameterRecord } from '../approvals/request-parts';

/**
 * THE ACCOUNT OPERATION AN APPROVAL IS BOUND TO (ADR-019 Decision 7, #1665).
 *
 * The approval of an account operation approves one exact call of it: the
 * operation, its method, path parameters, query and body, the realm, the person
 * and the version of the row it changes. `op_hash` is the SHA-256 of that value
 * with the server's nonce (`opHashOf`), so a call with another body, for another
 * agent, by another person, or after the row changed, finds no approval.
 *
 * The parts are compared after the route's own validation: a filed request is
 * parsed with the schemas of the operation's route, as the call is.
 */

/** The purpose a person's approval of an account operation is made for: no other kind of approval has it. */
export const ACCOUNT_APPROVAL_PURPOSE: ApprovalPurpose =
  'qauth-account-approval';

/** A request of an account operation, as its route parsed it. */
export interface AccountRequestParts {
  readonly params: unknown;
  readonly query: unknown;
  readonly body: unknown;
}

/** What {@link accountCanonicalRequest} binds. */
export interface AccountCanonicalInput extends AccountRequestParts {
  readonly operationId: string;
  readonly method: string;
  readonly realmId: string;
  readonly userId: string;
  /** The version of the row the operation changes, as it was read. */
  readonly version: string;
}

/**
 * The canonical request of `input`: the method in upper case, the path
 * parameters and the query as plain objects, and an absent body as `null`.
 *
 * @throws {CanonicalRequestError} when the parameters or the query are not
 *   objects, or a part holds a value outside the I-JSON model the canonicalizer
 *   takes, such as a binary body. The message never quotes the request.
 */
export function accountCanonicalRequest(input: AccountCanonicalInput): {
  readonly [member: string]: CanonicalValue;
} {
  const params = parameterRecord(input.params ?? {});
  const query = parameterRecord(input.query ?? {});
  if (params === undefined || query === undefined) {
    throw new CanonicalRequestError(
      'the path parameters and the query are objects'
    );
  }
  const request = {
    operationId: input.operationId,
    method: input.method.toUpperCase(),
    params,
    query,
    body: input.body === undefined ? null : input.body,
    realmId: input.realmId,
    userId: input.userId,
    version: input.version,
  };
  try {
    canonicalizeJson(request);
  } catch {
    // What the canonicalizer says may quote a value, and a body may be a secret.
    throw new CanonicalRequestError('the request has no canonical form');
  }
  return request as { readonly [member: string]: CanonicalValue };
}
