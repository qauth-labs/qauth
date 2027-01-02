import type { CredentialAdapter } from '../../credential-adapter/adapter.js';
import { CredentialAdapterContractError } from '../../credential-adapter/errors.js';
import { credentialAdapterManifest } from '../../credential-adapter/manifest.js';
import { credentialAdapterProblems } from '../../credential-adapter/validate.js';
import {
  configJsonSchemaIssues,
  unknownConfigMembers,
} from '../../lib/config-json-schema.js';
import { describe } from '../contract-kit.js';
import {
  checkDeletion,
  checkPlatformAnswers,
  checkResources,
  checkUnknownAction,
  checkVend,
} from './checks.js';
import { guardNetwork } from './network-guard.js';
import type { Subject } from './outcome.js';
import { checkOwnIdentities } from './own-identity-checks.js';
import { KitRun, KitStop } from './run.js';
import type {
  CredentialAdapterKitReport,
  CredentialAdapterKitScenario,
} from './scenario.js';

/**
 * The contract test kit of credential adapters (#1657): one function an
 * adapter's author calls, in any test runner, to check the adapter against the
 * contract, on a platform the author brings. It is test support, and it refuses
 * to run under `NODE_ENV=production`: while it runs, it replaces the global
 * `fetch` and the `connect` of Node's sockets.
 *
 * ```ts
 * import { checkCredentialAdapter } from '@qauth-labs/plugin-sdk/testing/credential-adapter';
 *
 * it('meets the credential adapter contract', async () => {
 *   await checkCredentialAdapter(credentialAdapter, {
 *     config: {},
 *     identity: { upstreamId: '4711' },
 *     locations: ['https://code.example/acme/one', 'https://code.example/acme/two'],
 *     permissions: ['contents:read', 'issues:write'],
 *     missingLocation: 'https://code.example/acme/none',
 *     egress: (request, options) => platform.answer(request, options),
 *     credentialRequest: (request) => platform.readCredentialRequest(request),
 *   });
 * });
 * ```
 *
 * EXPERIMENTAL, like the contract it checks.
 *
 * @experimental
 */

/**
 * Check `adapter` against the credential adapter contract. Each rule has a
 * name, which the report lists and every problem starts with:
 *
 * - `static`: the members of the adapter, and its contract version.
 * - `manifest`: the package's build can make its manifest, whose JSON Schema
 *   takes the scenario's config, as `configSchema` does.
 * - `resolve-resource`: each location answers an id that stays the same and is
 *   its own, with its account and its installation.
 * - `not-found`: a location the platform does not have rejects with
 *   `not_found`.
 * - `vend`: the answer has the contract's shape and is not expired.
 * - `explicit-lists`: each request for a credential names its resources and its
 *   permissions, exactly those that were asked for.
 * - `nothing-wider`: the answer names no resource and no permission that was
 *   not asked for.
 * - `platform-grant`: when the platform grants more than it was asked for, the
 *   answer says so.
 * - `unknown-action`: a permission the adapter does not know rejects with
 *   `unknown_action`, and the platform is asked for no credential.
 * - `failures`: a platform that cannot be reached, fails, limits or refuses
 *   rejects with the code of that.
 * - `no-redirect`: a request with an assertion or a credential follows no
 *   redirect to another host.
 * - `deletion`: a deleted credential is dead at the platform, and the call the
 *   holder is told of deletes one too; where `deletable` is false, neither is
 *   promised.
 * - `own-identities`, for an adapter that has them: the identity is the
 *   scenario's, an account reads the same by login and by id, the whole list of
 *   installations or none, and a removed one is gone.
 * - `egress-only`: the adapter opened no connection itself.
 * - `secrets-not-logged`: no log line carries an assertion or a credential.
 *
 * @throws CredentialAdapterContractError listing every problem found
 * @throws Error when `NODE_ENV` is `production`
 * @experimental
 */
export async function checkCredentialAdapter(
  adapter: CredentialAdapter,
  scenario: CredentialAdapterKitScenario
): Promise<CredentialAdapterKitReport> {
  if (process.env['NODE_ENV'] === 'production') {
    throw new Error(
      'checkCredentialAdapter is a test kit: it does not run with NODE_ENV=production'
    );
  }
  const guard = guardNetwork();
  const run = new KitRun(scenario, guard);
  try {
    await guard.run(() => runChecks({ adapter, scenario, run }));
  } catch (error) {
    if (!(error instanceof KitStop))
      run.fail('run', `it threw: ${describe(error)}`);
  } finally {
    guard.restore();
  }
  if (guard.calls() > 0) {
    run.fail(
      'egress-only',
      'the adapter went for the network itself: every call goes through context.egress'
    );
  }
  run.checks.push('egress-only');
  if (run.loggedSecret()) {
    run.fail(
      'secrets-not-logged',
      'a log line carries an app assertion or a credential'
    );
  }
  run.checks.push('secrets-not-logged');
  if (run.problems.size > 0) {
    const name = (adapter as { name?: unknown } | null)?.name;
    throw new CredentialAdapterContractError(
      `The credential adapter ${typeof name === 'string' ? name : ''}`.trim(),
      [...run.problems]
    );
  }
  return Object.freeze({ checks: Object.freeze([...run.checks]) });
}

async function runChecks(subject: Subject): Promise<void> {
  const { adapter, run } = subject;
  const problems = credentialAdapterProblems(adapter);
  for (const problem of problems) run.fail('static', problem);
  if (problems.length > 0) throw new KitStop('static');
  run.checks.push('static');

  checkConfig(subject);
  const resources = await checkResources(subject);
  await checkVend(subject, resources);
  await checkUnknownAction(subject, resources);

  const [resource] = resources;
  await checkPlatformAnswers(subject, resource);
  await checkDeletion(subject, resource);
  if (adapter.ownIdentities !== undefined)
    await checkOwnIdentities(subject, resource);
}

/** The config schema, and the manifest a build makes of the adapter. */
function checkConfig({ adapter, scenario, run }: Subject): void {
  const parsed = adapter.configSchema.safeParse(scenario.config);
  if (!parsed.success) {
    run.stop(
      'manifest',
      `configSchema refuses the scenario's config: ${parsed.error.message}`
    );
  }
  run.useConfig(parsed.data);
  try {
    const { configSchema } = credentialAdapterManifest({
      credentialAdapter: adapter,
    });
    const issues = new Set([
      ...configJsonSchemaIssues(configSchema, scenario.config),
      ...unknownConfigMembers(configSchema, scenario.config),
    ]);
    for (const issue of issues) {
      run.fail(
        'manifest',
        `the scenario's config does not pass the JSON Schema of configSchema at ${issue}`
      );
    }
  } catch (error) {
    if (!(error instanceof CredentialAdapterContractError)) throw error;
    for (const problem of error.problems) run.fail('manifest', problem);
  }
  run.checks.push('manifest');
}
