import type {
  CimdFinding,
  CimdFindingSeverity,
} from '@qauth-labs/shared-validation';

import { printable } from '../../text';
import type { CimdValidation } from './validate';

/**
 * A CIMD validation as `qauth cimd validate` prints it (#604): the verdict,
 * then the findings grouped by severity, each with its fix, its member and
 * its code, as the portal's /cimd page shows them. Every text is passed
 * through `printable`: the admin API's answer is the server's, but a
 * terminal is never handed a control character.
 */

const GROUPS: readonly {
  readonly severity: CimdFindingSeverity;
  readonly title: string;
}[] = [
  { severity: 'error', title: 'Errors' },
  { severity: 'warning', title: 'Warnings' },
  { severity: 'info', title: 'Notes' },
];

function verdictLine(
  validation: CimdValidation,
  throughRealm: boolean
): string {
  switch (validation.verdict) {
    case 'accepted':
      return throughRealm
        ? 'This realm would accept the client.'
        : 'QAuth would accept the document: it passes every rule checked here.';
    case 'refused':
      return `${throughRealm ? 'This realm' : 'QAuth'} would refuse the client: authorization answers invalid_client until every error below is fixed.`;
    case 'unavailable':
    default:
      return 'QAuth cannot read the document now: until it can, authorization uses a valid copy it fetched earlier, if it holds one, and answers 503 otherwise.';
  }
}

function findingLines(finding: CimdFinding): string[] {
  const where = finding.field === null ? '' : `${printable(finding.field)}: `;
  return [
    `  ${where}${printable(finding.message)}`,
    `    How to fix: ${printable(finding.hint)}`,
    `    Code: ${printable(finding.code)}`,
  ];
}

/** The text of `validation`, ending with a newline. */
export function validationText(
  validation: CimdValidation,
  { throughRealm }: { readonly throughRealm: boolean }
): string {
  const lines = [verdictLine(validation, throughRealm)];
  if (!throughRealm) {
    lines.push(
      "Checked without a server: no realm's CIMD policy (its switch, trust policy, allow and",
      'deny lists) was applied. Give --realm to apply one.'
    );
  }
  for (const group of GROUPS) {
    const found = validation.findings.filter(
      (finding) => finding.severity === group.severity
    );
    if (found.length === 0) continue;
    lines.push('', `${group.title} (${found.length})`);
    for (const finding of found) lines.push(...findingLines(finding));
  }
  return `${lines.join('\n')}\n`;
}
