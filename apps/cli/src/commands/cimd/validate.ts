import {
  cimdDocumentFindings,
  cimdFetchFinding,
  type CimdFinding,
  cimdUrlFindings,
  type CimdVerdict,
  cimdVerdict,
  toCimdFinding,
} from '@qauth-labs/shared-validation';

import { parseCommandLine, switchFlag, uuidFlag } from '../../args';
import { CliError, UsageError } from '../../errors';
import { EXIT } from '../../exit-codes';
import { REMOTE_FLAGS, REMOTE_USAGE } from '../../remote/options';
import { AdminApiError, problemOf } from '../../remote/problem';
import type { Runtime } from '../../runtime';
import type { Command } from '../command';
import { adminClientOf, READ_SCOPE, realmPath } from '../realm/shared';
import { fetchCimdDocument } from './fetch-document';
import { validationText } from './validation-text';

/**
 * `qauth cimd validate <url>` (#604, ADR-020 §3): what QAuth would make of
 * the Client ID Metadata Document (CIMD) at a URL, every finding with its
 * fix, and exit 1 when one is an error.
 *
 * - With `--realm`, through the admin API (`cimd.validate`,
 *   `qauth:admin:read`): the realm's CIMD policy, the fetch through the
 *   server's egress client and every rule, as authorization applies them.
 * - Without it, without a server: the rules that need no realm's policy, the
 *   same ones the server runs (`@qauth-labs/shared-validation`), on a fetch
 *   that keeps the server's address rules (`./fetch-document.ts`).
 */

const FLAGS = Object.freeze({
  realm: { type: 'string' },
  json: { type: 'boolean' },
  ...REMOTE_FLAGS,
} as const);

/** What a validation says: the verdict and every finding, as the admin API answers them. */
export interface CimdValidation {
  readonly verdict: CimdVerdict;
  readonly findings: readonly CimdFinding[];
}

/** Validate `url` without a server: the rules that need no realm's policy. */
export async function validateWithoutServer(
  url: string
): Promise<CimdValidation> {
  const findings = await localFindings(url);
  return { verdict: cimdVerdict(findings), findings };
}

async function localFindings(url: string): Promise<CimdFinding[]> {
  const urlFindings = cimdUrlFindings(url).map(toCimdFinding);
  if (urlFindings.length > 0) return urlFindings;
  const fetched = await fetchCimdDocument(url);
  if (!fetched.ok) return [toCimdFinding(cimdFetchFinding(fetched.problem))];
  // No server, so no REDIRECT_URI_CUSTOM_SCHEMES: a bare custom scheme the
  // deployment may list is refused here, as a deployment that lists none
  // refuses it.
  return cimdDocumentFindings(url, fetched.json, {
    allowedRedirectSchemes: [],
  }).findings.map(toCimdFinding);
}

const SEVERITIES: ReadonlySet<string> = new Set(['error', 'warning', 'info']);
const VERDICTS: ReadonlySet<string> = new Set([
  'accepted',
  'refused',
  'unavailable',
]);

/** `value` as a validation, if it is one; the admin API's answer is checked, not trusted. */
function asValidation(value: unknown): CimdValidation | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { verdict, findings } = value as Record<string, unknown>;
  if (
    typeof verdict !== 'string' ||
    !VERDICTS.has(verdict) ||
    !Array.isArray(findings)
  ) {
    return undefined;
  }
  const valid = findings.every((entry: unknown) => {
    if (typeof entry !== 'object' || entry === null) return false;
    const { code, severity, field, message, hint } = entry as Record<
      string,
      unknown
    >;
    return (
      typeof code === 'string' &&
      typeof severity === 'string' &&
      SEVERITIES.has(severity) &&
      (field === null || typeof field === 'string') &&
      typeof message === 'string' &&
      typeof hint === 'string'
    );
  });
  return valid ? (value as CimdValidation) : undefined;
}

/** Validate `url` against `realmId` through the admin API. */
async function validateThroughRealm(
  url: string,
  realmId: string,
  values: Parameters<typeof adminClientOf>[0],
  runtime: Runtime
): Promise<CimdValidation> {
  const client = adminClientOf(values, runtime, READ_SCOPE);
  const response = await client.send({
    method: 'POST',
    path: `${realmPath(realmId)}/cimd/validate`,
    body: { url },
  });
  if (response.status !== 200) {
    throw new AdminApiError(
      problemOf(response.status, response.text),
      'The validation'
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.text);
  } catch {
    parsed = undefined;
  }
  const validation = asValidation(parsed);
  if (validation === undefined) {
    throw new CliError(
      'The admin API answered something that is not a validation.'
    );
  }
  return validation;
}

export const validateCommand: Command = {
  name: 'validate',
  summary: "Check a client's metadata document and print what to fix.",
  usage: [
    'Usage: qauth cimd validate <url> [--realm <id>] [--json]',
    '',
    'Says what QAuth would make of the Client ID Metadata Document (CIMD) at <url>, the URL',
    'an MCP client sends as its client_id: every finding, each with its fix. QAuth prints',
    'what it found, never the document.',
    '',
    'With --realm, the admin API validates it against that realm (cimd.validate,',
    "qauth:admin:read): the realm's CIMD policy, the fetch and every rule, as authorization",
    'applies them. Without it, the CLI checks on its own, without a server: the URL, the',
    "fetch and the document's rules, but no realm's trust policy, allow list or deny list,",
    'and no custom redirect URI scheme a deployment lists in REDIRECT_URI_CUSTOM_SCHEMES.',
    'Either way, nothing is fetched from an address that is not public.',
    '',
    '  --realm <id>    validate against this realm, by its id, through the admin API',
    '  --json          print the verdict and the findings as JSON',
    '',
    'Exits 1 when a finding is an error: QAuth would refuse the client, or cannot read',
    'its document now.',
    '',
    REMOTE_USAGE,
  ].join('\n'),

  async run(args, runtime) {
    const { values, positionals } = parseCommandLine(args, FLAGS, [
      'the URL of the document',
    ]);
    const url = positionals[0] ?? '';
    const json = switchFlag(values, 'json');
    let validation: CimdValidation;
    let throughRealm: boolean;
    if (values['realm'] !== undefined) {
      const realmId = uuidFlag(values, 'realm', "the realm's id");
      validation = await validateThroughRealm(url, realmId, values, runtime);
      throughRealm = true;
    } else {
      const remote = Object.keys(REMOTE_FLAGS).find(
        (flag) => values[flag] !== undefined
      );
      if (remote !== undefined) {
        throw new UsageError(
          `--${remote} is for the admin API: give --realm with it.`
        );
      }
      validation = await validateWithoutServer(url);
      throughRealm = false;
    }

    if (json) {
      runtime.stdout(
        `${JSON.stringify({ ...validation, policy: throughRealm ? 'realm' : 'none' }, null, 2)}\n`
      );
    } else {
      runtime.stdout(validationText(validation, { throughRealm }));
    }
    return validation.findings.some((finding) => finding.severity === 'error')
      ? EXIT.error
      : EXIT.ok;
  },
};
