import { isEgressError } from '@qauth-labs/fastify-plugin-egress';
import {
  MAX_STATUS_LIST_TOKEN_BYTES,
  readStatusListResponse,
  STATUS_LIST_TOKEN_MEDIA_TYPE,
  type StatusListFetchRequest,
  type StatusListFetchResult,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

/**
 * Fetch the status list a wallet credential names, through the egress client
 * (`fastify.egress`, ADR-019 Decision 8, #1860).
 *
 * ## The destination is the operator's, for one realm
 *
 * The URI comes out of the credential, but the status checker lets through only
 * one under a prefix of `OID4VP_STATUS_LIST_URI_ALLOWLIST`, which the operator
 * wrote. So its source is `operator`: when the list's host resolves to a private
 * address, the fetch is refused before anything is dialled, unless an entry of
 * the deployment's egress allowlist opens that address for the realm of the
 * sign-in.
 *
 * ## The bounds
 *
 * One deadline for the whole exchange, no redirect (it would leave the prefix the
 * operator allowed), and a cap on the body as it arrives. The body is handed on
 * with its `Content-Encoding` header: undoing gzip, under the same cap, and the
 * checks of the status and the media type are `readStatusListResponse`'s.
 *
 * The egress client logs and counts a fetch it refuses or that fails, as
 * `status_list`; the checker's audit line then says `endpoint-unavailable`.
 *
 * ## What is not the endpoint's failure
 *
 * The egress client makes a few calls at a time to one domain and lets a few
 * more wait. A fetch it had no room for, and one whose realm could not be read,
 * asked nothing of the endpoint: `not-sent`, which the checker refuses without
 * counting it towards the endpoint's circuit. Otherwise a crowd of sign-ins, or
 * two lists that hang, would shut out every list of a healthy host.
 *
 * @param fastify - server instance, for its egress client, repositories and log.
 * @param realmId - the realm the credential was presented in.
 * @param request - the list's URI, already allowlisted, and the time it may take.
 * @returns the token, or `failed` or `not-sent`, on which the credential is
 * refused. Never throws.
 */
export async function fetchStatusList(
  fastify: FastifyInstance,
  realmId: string,
  { uri, timeoutMs }: StatusListFetchRequest
): Promise<StatusListFetchResult> {
  try {
    // The egress allowlist names realms, not their ids.
    const realm = await fastify.repositories.realms.findById(realmId);
    if (realm === undefined) return { outcome: 'not-sent' };

    return readStatusListResponse(
      await fastify.egress.request({
        method: 'GET',
        url: uri,
        headers: {
          accept: STATUS_LIST_TOKEN_MEDIA_TYPE,
          'accept-encoding': 'gzip',
        },
        purpose: 'status_list',
        source: 'operator',
        realm: realm.name,
        limits: {
          totalTimeoutMs: timeoutMs,
          connectTimeoutMs: timeoutMs,
          maxResponseBytes: MAX_STATUS_LIST_TOKEN_BYTES,
          maxRedirects: 0,
        },
      })
    );
  } catch (error) {
    // The egress client has logged its own refusals and failures.
    if (isEgressError(error)) {
      return { outcome: error.unsent ? 'not-sent' : 'failed' };
    }
    fastify.log.error(
      { err: error, realmId },
      'failed to fetch a status list; refusing the credential'
    );
    return { outcome: 'not-sent' };
  }
}
