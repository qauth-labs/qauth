import type { CredentialAdapter } from '../../credential-adapter/adapter.js';
import { readAnswer } from '../../credential-adapter/answers.js';
import { CredentialAdapterContractError } from '../../credential-adapter/errors.js';
import { credentialAdapterManifest } from '../../credential-adapter/manifest.js';
import { credentialAdapterProblems } from '../../credential-adapter/validate.js';
import type { AuthMethod } from '../../lib/auth-method.js';
import {
  configJsonSchemaIssues,
  unknownConfigMembers,
} from '../../lib/config-json-schema.js';
import { parseAuthMethodConfig } from '../../lib/context.js';
import { AuthMethodConfigError } from '../../lib/errors.js';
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
 *     account: { id: '12', login: 'acme' },
 *     otherSpellings: ['https://code.example/Acme/One'],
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
 * - `resolve-resource`: each location answers an id of its own, which its other
 *   spellings answer too, with its installation and that installation's account.
 * - `not-found`: a location the platform does not have, and the same place on
 *   another host, reject with `not_found`.
 * - `vend`: the answer has the contract's shape and is not expired.
 * - `explicit-lists`: each request for a credential, whichever member makes it,
 *   names resources and permissions; those of `vend()` name exactly what was
 *   asked for.
 * - `nothing-wider`: the answer names no resource and no permission that was
 *   neither asked for nor is one of `impliedPermissions`.
 * - `platform-grant`: when the platform grants more than it was asked for, or
 *   does not say what it granted, the answer says so.
 * - `unknown-action`: a permission the adapter does not know rejects with
 *   `unknown_action`, and the platform is asked for no credential.
 * - `failures`: a platform that cannot be reached, fails, limits or refuses
 *   rejects with the code of that, at whichever request of a call it fails.
 * - `no-redirect`: a request with an assertion or a credential follows no
 *   redirect to another origin.
 * - `deletion`: a deleted credential is dead at the platform, and the call the
 *   holder is told of deletes one too; where `deletable` is false, neither is
 *   promised.
 * - `own-identities`, for an adapter that has them: the identity is the
 *   scenario's, an account reads the same by login and by id, the whole list of
 *   installations or none, each with its account, and a removed one is gone.
 * - `own-origins`: every call, and the one a holder is told of, goes to an
 *   origin that `origins()` names.
 * - `egress-only`: the adapter opened no connection itself.
 * - `secrets-kept`: no log line, error, URL or `proof` holds an assertion or a
 *   credential.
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
  run.checks.push('own-origins', 'egress-only');
  for (const where of run.leaks())
    run.fail('secrets-kept', `${where} holds an app assertion or a credential`);
  run.checks.push('secrets-kept');
  if (run.problems.size > 0) {
    const name = (adapter as { name?: unknown } | null)?.name;
    throw new CredentialAdapterContractError(
      `The credential adapter ${typeof name === 'string' ? name : ''}`.trim(),
      [...run.problems].map((problem) => run.withoutSecrets(problem))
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

/** The config as the adapter is handed it: plain data, as a sign-in method's is. */
function parsedConfig({ adapter, scenario, run }: Subject): unknown {
  const { name, configSchema } = adapter;
  try {
    return parseAuthMethodConfig(
      { type: name, configSchema } as AuthMethod,
      scenario.config
    );
  } catch (error) {
    if (!(error instanceof AuthMethodConfigError)) throw error;
    return run.stop(
      'manifest',
      `configSchema does not take the scenario's config: ${error.issues.join(', ')}`
    );
  }
}

/** The config schema, the origins, and the manifest a build makes of the adapter. */
function checkConfig({ adapter, scenario, run }: Subject): void {
  const config = parsedConfig({ adapter, scenario, run });
  const origins = readAnswer('origins', adapter.origins(config));
  if ('problems' in origins) {
    for (const problem of origins.problems) run.fail('own-origins', problem);
    throw new KitStop('own-origins');
  }
  run.use(config, origins.answer);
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
