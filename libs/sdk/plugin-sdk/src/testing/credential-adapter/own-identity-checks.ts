import { isDeepStrictEqual } from 'node:util';

import type { CredentialAdapterResource } from '../../credential-adapter/adapter.js';
import { describe } from '../contract-kit.js';
import { accepted, answered, expectCode, type Subject } from './outcome.js';
import type { CallOutcome, PlatformBehaviour } from './run.js';

/**
 * The checks of `ownIdentities` (#1657). They end with the removal of the
 * scenario's installation, so nothing that needs it may come after.
 *
 * @experimental
 */
export async function checkOwnIdentities(
  subject: Subject,
  { account, installationId }: CredentialAdapterResource
): Promise<void> {
  const { adapter, scenario, run } = subject;
  const own = adapter.ownIdentities;
  if (own === undefined) return;
  const rule = 'own-identities';
  if (scenario.ownIdentities === undefined) {
    return run.stop(
      rule,
      'the scenario must have ownIdentities for an adapter that has them'
    );
  }
  const { otherInstallation, isListPaged } = scenario.ownIdentities;

  const identity = await answered(subject, rule, 'identify', (context) =>
    own.identify(context)
  );
  run.noteText('the proof of identify()', identity.proof);
  if (identity.upstreamId !== scenario.identity.upstreamId) {
    run.fail(
      rule,
      `identify() answered the app ${identity.upstreamId}, and the key is that of ${scenario.identity.upstreamId}`
    );
  }

  for (const query of [{ id: account.id }, { login: account.login }]) {
    const read = await answered(subject, rule, 'readAccount', (context) =>
      own.readAccount(query, context)
    );
    if (!isDeepStrictEqual(read, account)) {
      run.fail(
        rule,
        `readAccount() by ${Object.keys(query).join()} answered another account than resolveResource()`
      );
    }
  }
  expectCode(
    run,
    rule,
    'readAccount',
    await run.call((context) =>
      own.readAccount({ login: 'kit-missing-account' }, context)
    ),
    'not_found',
    'for a login the platform does not have'
  );

  const list = (behaviour?: PlatformBehaviour) =>
    run.call((context) => own.listInstallations(context), behaviour);
  const read = (outcome: CallOutcome<unknown>) =>
    accepted(run, rule, 'listInstallations', outcome);
  const whole = await list();
  const installations = read(whole);
  for (const expected of [{ id: installationId, account }, otherInstallation]) {
    const found = installations.find(({ id }) => id === expected.id);
    if (found === undefined) {
      run.fail(rule, `listInstallations() left out ${expected.id}`);
    } else if (!isDeepStrictEqual(found.account, expected.account)) {
      run.fail(
        rule,
        `listInstallations() answered another account for ${expected.id} than the one it is on`
      );
    }
  }
  if (isListPaged && whole.requests < 2) {
    run.fail(
      rule,
      'the whole list took one request, and the scenario says it comes in pages (isListPaged): either the adapter reads the first page alone, or the platform has to put its installations on two'
    );
  }

  for (const when of ['', ' a second time, when it was gone already']) {
    const removed = await run.call((context) =>
      own.removeInstallation(installationId, context)
    );
    if (removed.kind === 'failed') {
      run.fail(
        rule,
        `removeInstallation() rejected${when}: ${describe(removed.error)}`
      );
    }
  }
  const left = read(await list()).map(({ id }) => id);
  if (left.includes(installationId)) {
    run.fail(
      rule,
      'removeInstallation() resolved, and the platform still lists the installation'
    );
  }
  if (!left.includes(otherInstallation.id)) {
    run.fail(rule, 'removeInstallation() removed another installation too');
  }
  run.checks.push(rule);
}
