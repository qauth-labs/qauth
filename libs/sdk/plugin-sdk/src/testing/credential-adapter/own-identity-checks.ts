import type { CredentialAdapterResource } from '../../credential-adapter/adapter.js';
import { describe } from '../contract-kit.js';
import { accepted, answered, expectCode, type Subject } from './outcome.js';
import { answer, type CallOutcome, type PlatformBehaviour } from './run.js';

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

  const identity = await answered(subject, rule, 'identify', (context) =>
    own.identify(context)
  );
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
    if (read.id !== account.id) {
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
  const whole = await list();
  const isListed = (outcome: CallOutcome<unknown>) =>
    accepted(run, rule, 'listInstallations', outcome).some(
      ({ id }) => id === installationId
    );
  if (!isListed(whole)) {
    run.fail(
      rule,
      `listInstallations() left out ${installationId}, the installation of the scenario's locations`
    );
  }
  if (whole.requests > 1) {
    expectCode(
      run,
      rule,
      'listInstallations',
      await list({
        failure: () => answer(503),
        failAfter: whole.requests - 1,
      }),
      'unavailable',
      'when the last page of the list could not be read'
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
  if (isListed(await list())) {
    run.fail(
      rule,
      'removeInstallation() resolved, and the platform still lists the installation'
    );
  }
  run.checks.push(rule);
}
