import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';

import type { ApprovalPurpose } from '../../approvals/factor';
import {
  CanonicalRequestError,
  type CanonicalValue,
  isPlainObject,
} from '../../approvals/op-hash';
import { parameterRecord } from '../../approvals/request-parts';

/**
 * THE CANONICAL OPERATION (ADR-019 Decision 7, issue #512).
 *
 * An approval is bound to one exact request of one operation: its operation
 * id, method, path parameters, query and body, the realm it acts on and the
 * account that asks. The canonical request holds those, serialized with the
 * JSON Canonicalization Scheme (RFC 8785, the canonicalizer the admin audit
 * log hashes with), and `op_hash` is its SHA-256 with the server's nonce
 * (`opHashOf`, which every kind of approval shares,
 * `app/approvals/op-hash.ts`):
 *
 * - the admin pipeline computes the `op_hash` of the retried call with the
 *   approval's stored nonce and compares it with the stored one, so a changed
 *   body, path parameter, query, realm or requester finds no approval;
 * - the challenge an approver's factor signs is derived from it, so an
 *   approval given for one filing never approves another, even of the same
 *   request.
 *
 * Nothing else of the request is hashed: a digest without the nonce would let
 * anyone with a copy of the approvals table test guesses of a body, a secret
 * it may hold included, against it (#901). The approval never stores the
 * body, and its nonce is overwritten once it is closed or expired.
 *
 * An operation that reads state to classify (`loadState`) is also bound to
 * the version of the state it was filed against (`stateVersion`, #517), so an
 * approval of "this value replaces that one" never approves the same body
 * once the value it replaces has changed. Any other request has no such
 * member, so its `op_hash` is the one it always had.
 *
 * Values are compared after the route's own validation: the approval routes
 * parse the filed path parameters, query and body with the schemas of the
 * operation's route, as the retried call is parsed. The path's `realmId` is
 * the realm's stored id, so a retry that spells it in upper case still
 * matches.
 */

/** The purpose an admin approval's challenge is made for: no other kind of approval has it. */
export const ADMIN_APPROVAL_PURPOSE: ApprovalPurpose = 'qauth-approval';

/**
 * The most path parameters, the most query members, and the most values of one
 * repeated query member a filed request names, and the most path parameters a
 * value is sealed for: far more than any operation has. They are counted
 * before one is read.
 */
export const MAX_FILED_MEMBERS = 32;

/** Who files an approval: an account, of the realm it lives in. */
export type ApprovalRequester = {
  readonly kind: 'human' | 'service_account';
  /** The realm the account lives in. */
  readonly realmId: string;
  readonly accountId: string;
};

/** The request an approval is bound to, without the nonce. */
export type CanonicalRequest = {
  readonly operationId: string;
  /** Upper case, as HTTP names it. */
  readonly method: string;
  /** Every path parameter, `realmId` included. */
  readonly params: { readonly [name: string]: CanonicalValue };
  readonly query: { readonly [name: string]: CanonicalValue };
  /** `null` for a request with no body. */
  readonly body: CanonicalValue;
  /** The realm the operation acts on. */
  readonly realmId: string;
  readonly requester: ApprovalRequester;
  /** The version of the state the request was filed against, for an operation that reads state. */
  readonly stateVersion?: string;
};

/** The parts of a request {@link canonicalRequest} binds, as the route parsed them. */
export interface CanonicalRequestInput {
  readonly operationId: string;
  readonly method: string;
  readonly params: unknown;
  readonly query: unknown;
  readonly body: unknown;
  readonly realmId: string;
  readonly requester: ApprovalRequester;
  /**
   * The version of the state the operation read (`stateVersion` of its
   * classification), for an operation that reads state; `null` or absent for
   * any other one, which then has no `stateVersion` member.
   */
  readonly stateVersion?: string | null;
}

/**
 * Throw when a string of `value`, member names included, holds U+0000:
 * Postgres `jsonb` cannot store it, so such a request could be approved but
 * never filed.
 */
function assertStorable(value: unknown, path: string): void {
  if (typeof value === 'string') {
    if (value.includes('\u0000')) {
      throw new CanonicalRequestError(
        `${path} holds U+0000, which no approval can store`
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertStorable(item, `${path}[${index}]`));
    return;
  }
  if (isPlainObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      assertStorable(key, `${path} member name`);
      assertStorable(item, `${path}.${key}`);
    }
  }
}

/**
 * The canonical request of `input`: the method in upper case, the path
 * parameters and the query as plain objects of their own members, an absent
 * query as `{}`, an absent body as `null`, the path's `realmId` replaced by
 * the realm's stored id, and the state version when there is one.
 *
 * @throws {CanonicalRequestError} when the parameters or the query are not
 *   objects, or any part holds a value outside the I-JSON model the
 *   canonicalizer takes (a binary body among them) or a U+0000
 */
export function canonicalRequest(
  input: CanonicalRequestInput
): CanonicalRequest {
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
    params: { ...params, realmId: input.realmId },
    query,
    body: input.body === undefined ? null : input.body,
    realmId: input.realmId,
    requester: {
      kind: input.requester.kind,
      realmId: input.requester.realmId,
      accountId: input.requester.accountId,
    },
    ...(typeof input.stateVersion === 'string'
      ? { stateVersion: input.stateVersion }
      : {}),
  };
  assertStorable(request, 'the request');
  try {
    canonicalizeJson(request);
  } catch (error) {
    throw new CanonicalRequestError(
      `the request has no canonical form: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  return request as CanonicalRequest;
}
