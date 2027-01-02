import type {
  CredentialAdapter,
  CredentialAdapterContext,
} from '../../credential-adapter/adapter.js';
import { readAnswer } from '../../credential-adapter/answers.js';
import type { CredentialAdapterErrorCode } from '../../credential-adapter/contract.js';
import { credentialAdapterErrorCode } from '../../credential-adapter/errors.js';
import { describe } from '../contract-kit.js';
import { type CallOutcome, type KitRun, KitStop } from './run.js';
import type { CredentialAdapterKitScenario } from './scenario.js';

/**
 * What every check of the credential adapter kit asks of one call (#1657): an
 * answer the contract takes, or a rejection with the right code.
 *
 * @experimental
 */

/**
 * What the checks of one run share.
 *
 * @experimental
 */
export interface Subject {
  readonly adapter: CredentialAdapter;
  readonly scenario: CredentialAdapterKitScenario;
  readonly run: KitRun;
}

/**
 * What `member` answers to `work`, held to the contract. The run stops when it
 * answers nothing the contract takes.
 *
 * @experimental
 */
export async function answered<
  TMember extends Parameters<typeof readAnswer>[0],
>(
  { run }: Subject,
  rule: string,
  member: TMember,
  work: (context: CredentialAdapterContext) => Promise<unknown>
) {
  return accepted(run, rule, member, await run.call(work));
}

/**
 * The answer of a call that is over, as {@link answered} reads it.
 *
 * @experimental
 */
export function accepted<TMember extends Parameters<typeof readAnswer>[0]>(
  run: KitRun,
  rule: string,
  member: TMember,
  outcome: CallOutcome<unknown>
) {
  if (outcome.kind === 'failed')
    return run.stop(rule, `${member}() rejected: ${describe(outcome.error)}`);
  const read = readAnswer(member, outcome.value);
  if ('answer' in read) return read.answer;
  for (const problem of read.problems) run.fail(rule, problem);
  throw new KitStop(rule);
}

/**
 * The call must have been rejected, with `code` and with no other.
 *
 * @experimental
 */
export function expectCode(
  run: KitRun,
  rule: string,
  member: string,
  outcome: CallOutcome<unknown>,
  code: CredentialAdapterErrorCode,
  when: string
): void {
  const expected = `it must reject with ${code}`;
  if (outcome.kind === 'answered') {
    run.fail(rule, `${member}() answered ${when}: ${expected}`);
    return;
  }
  const actual = credentialAdapterErrorCode(outcome.error);
  if (actual === code) return;
  run.fail(
    rule,
    actual === undefined
      ? `${member}() rejected with no CredentialAdapterError (${describe(outcome.error)}) ${when}: ${expected}`
      : `${member}() rejected with ${actual} ${when}: ${expected}`
  );
}
