import { isEgressError } from '@qauth-labs/fastify-plugin-egress';
import {
  backchannelLogoutUriIgnoredFinding,
  backchannelLogoutUriProblem,
  cimdDisabledFinding,
  cimdDocumentFindings,
  cimdFetchFinding,
  type CimdFetchProblem,
  type CimdFinding,
  cimdReservedClientIdFinding,
  type CimdRuleFinding,
  cimdTrustPolicyFindings,
  cimdUrlFindings,
  type CimdVerdict,
  cimdVerdict,
  toCimdFinding,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import { checkBackchannelLogoutDestination } from './backchannel-logout-destination';
import { cimdRuleOptions } from './cimd';
import { cimdPolicyOf } from './cimd-policy';
import { isReservedCimdClientId } from './client-resolution';
import { egressGet } from './egress-get';
import type { RealmRow } from './request-realm';

/** The egress client's purpose of a validation's fetch, in its log lines and counters. */
export const CIMD_VALIDATION_EGRESS_PURPOSE = 'cimd_validation';

/** What the CIMD validator answers: the verdict authorization would reach, and every finding. */
export interface CimdValidation {
  readonly verdict: CimdVerdict;
  readonly findings: CimdFinding[];
}

/**
 * Validate the Client ID Metadata Document at `url` for `realm` (#604,
 * ADR-020 §3): every rule the authorization path applies to a CIMD client, in
 * its order, each problem as a finding.
 *
 * - The URL's form (CIMD -03 §3), the realm's switch, the identifiers the
 *   realm reserves (-03 §10.1) and its trust policy (#534, #696) are checked
 *   first: a URL any of them refuses is never fetched.
 * - The document is fetched as authorization fetches it: through the egress
 *   client, as a client's URL (`source: 'client'`, so no allowlist entry ever
 *   opens a private address, ADR-019 Decision 8), with the deployment's
 *   timeout and size limit, no redirect followed.
 * - Its rules are `cimdDocumentFindings`, which authorization runs too, and
 *   the address of its `backchannel_logout_uri` is checked as authorization
 *   checks it.
 *
 * Nothing is cached and nothing is stored: neither the document nor the
 * answer's headers leave this function, and a finding quotes none of the
 * document. Authorization's own document cache is neither read nor written,
 * so a validation shows the document as it is now and never changes what
 * authorization serves.
 *
 * `tx` is the transaction the realm's registered resources are read in: an
 * admin handler's, whose repositories refuse a read outside it.
 */
export async function validateCimdUrl(
  fastify: FastifyInstance,
  realm: RealmRow,
  url: string,
  tx?: Parameters<typeof isReservedCimdClientId>[3]
): Promise<CimdValidation> {
  const findings = (await ruleFindings(fastify, realm, url, tx)).map(toCimdFinding);
  return { verdict: cimdVerdict(findings), findings };
}

async function ruleFindings(
  fastify: FastifyInstance,
  realm: RealmRow,
  url: string,
  tx: Parameters<typeof isReservedCimdClientId>[3]
): Promise<CimdRuleFinding[]> {
  const urlFindings = cimdUrlFindings(url);
  if (urlFindings.length > 0) return urlFindings;

  const policy = cimdPolicyOf(fastify, realm);
  if (!policy.enabled) return [cimdDisabledFinding()];
  if (await isReservedCimdClientId(fastify, realm, url, tx)) return [cimdReservedClientIdFinding()];
  const policyFindings = cimdTrustPolicyFindings(new URL(url).hostname, policy);
  if (policyFindings.length > 0) return policyFindings;

  let result;
  try {
    result = await egressGet(fastify, url, {
      purpose: CIMD_VALIDATION_EGRESS_PURPOSE,
      source: 'client',
      realm: realm.name,
      timeoutMs: env.CIMD_FETCH_TIMEOUT_MS,
      maxBytes: env.CIMD_MAX_DOCUMENT_BYTES,
    });
  } catch (error) {
    return [cimdFetchFinding(fetchProblemOf(error))];
  }
  if (result.status !== 200) {
    return [cimdFetchFinding({ kind: 'status', status: result.status })];
  }
  let json: unknown;
  try {
    json = JSON.parse(result.body);
  } catch {
    return [cimdFetchFinding({ kind: 'not_json' })];
  }

  const { findings, document } = cimdDocumentFindings(url, json, cimdRuleOptions());
  // The address of the back-channel logout URI (#624), as authorization
  // checks it before it caches the document: a refusal costs the client the
  // URI, never the document. Its form is one of the document's rules.
  const backchannel = document?.backchannel_logout_uri;
  if (
    backchannel !== undefined &&
    backchannelLogoutUriProblem(backchannel) === undefined &&
    (await checkBackchannelLogoutDestination(fastify, backchannel, realm.name)) === 'blocked'
  ) {
    findings.push(
      backchannelLogoutUriIgnoredFinding(
        'backchannel_logout_uri names a host with an address that is not public.'
      )
    );
  }
  return findings;
}

/**
 * Why the egress client gave no answer, as authorization reads it: a timeout,
 * a network failure or a busy client may pass; every refusal, and a failure of
 * another kind, does not.
 */
function fetchProblemOf(error: unknown): CimdFetchProblem {
  if (!isEgressError(error)) return { kind: 'network' };
  switch (error.reason) {
    case 'address':
      return { kind: 'address' };
    case 'redirect':
      return { kind: 'redirect' };
    case 'size':
      return { kind: 'size', maxBytes: env.CIMD_MAX_DOCUMENT_BYTES };
    case 'timeout':
    case 'network':
    case 'busy':
      return error.outcome === 'failed' ? { kind: error.reason } : { kind: 'refused' };
    default:
      return { kind: 'refused' };
  }
}
