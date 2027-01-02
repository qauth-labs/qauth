import type {
  CredentialAdapterContext,
  CredentialAdapterResource,
  CredentialAdapterVendRequest,
  VendedCredential,
} from '../../credential-adapter/adapter.js';
import type { CredentialAdapterErrorCode } from '../../credential-adapter/contract.js';
import { describe } from '../contract-kit.js';
import { accepted, answered, expectCode, type Subject } from './outcome.js';
import {
  answer,
  type CallOutcome,
  type KitRun,
  type PlatformBehaviour,
} from './run.js';

/**
 * The checks of the members every credential adapter has (#1657).
 *
 * @experimental
 */

/** A permission no adapter knows. */
const UNKNOWN_PERMISSION = 'kit:unknown-action';

/** What a platform that does not do what it is asked answers, and the code it means. */
const PLATFORM_FAILURES: readonly {
  readonly when: string;
  readonly code: CredentialAdapterErrorCode;
  readonly failure: NonNullable<PlatformBehaviour['failure']>;
}[] = [
  {
    when: 'when the platform could not be reached',
    code: 'unavailable',
    failure: () => {
      throw new Error('egress failed: the kit cut the connection');
    },
  },
  {
    when: 'when the platform answered 503',
    code: 'unavailable',
    failure: () => answer(503),
  },
  {
    when: 'when the platform answered 429',
    code: 'rate_limited',
    failure: () => answer(429, { 'retry-after': '60' }),
  },
  {
    when: 'when the platform answered 403',
    code: 'refused',
    failure: () => answer(403),
  },
];

/** One member of the adapter, called with arguments the platform takes. */
interface Operation {
  readonly member: string;
  readonly call: (context: CredentialAdapterContext) => Promise<unknown>;
}

/**
 * What the scenario's locations are: at least two places.
 *
 * @experimental
 */
export type Resources = readonly [
  CredentialAdapterResource,
  CredentialAdapterResource,
  ...CredentialAdapterResource[],
];

/**
 * `resolve-resource` and `not-found`. Answers what the locations are.
 *
 * @experimental
 */
export async function checkResources(subject: Subject): Promise<Resources> {
  const { adapter, scenario, run } = subject;
  const rule = 'resolve-resource';
  const resolve = (location: string) =>
    answered(subject, rule, 'resolveResource', (context) =>
      adapter.resolveResource(location, context)
    );
  const resources: CredentialAdapterResource[] = [];
  for (const location of scenario.locations) {
    const resource = await resolve(location);
    if ((await resolve(location)).id !== resource.id) {
      run.fail(rule, `${location} answered another id the second time`);
    }
    resources.push(resource);
  }
  if (new Set(resources.map(({ id }) => id)).size < resources.length)
    run.fail(rule, 'two locations answered the same id');
  if (
    resources.length < 2 ||
    new Set(resources.map(({ installationId }) => installationId)).size > 1
  ) {
    run.stop(
      rule,
      "the scenario's locations must be at least two places of one installation"
    );
  }
  run.checks.push(rule);

  expectCode(
    run,
    'not-found',
    'resolveResource',
    await run.call((context) =>
      adapter.resolveResource(scenario.missingLocation, context)
    ),
    'not_found',
    'for a location the platform does not have'
  );
  run.checks.push('not-found');
  return resources as unknown as Resources;
}

/** Vend, and hold the answer and the requests for it to what was asked. */
async function vend(
  subject: Subject,
  resources: readonly CredentialAdapterResource[],
  permissions: readonly string[],
  behaviour: PlatformBehaviour = {}
): Promise<VendedCredential> {
  const { adapter, scenario, run } = subject;
  const request = Object.freeze({
    resources: Object.freeze(
      resources.map((resource) => structuredClone(resource))
    ),
    permissions: Object.freeze([...permissions]),
    identity: Object.freeze({ ...scenario.identity }),
  });
  const outcome = await run.call(
    (context) => adapter.vend(request, context),
    behaviour
  );
  checkLists(run, outcome, request);
  const credential = accepted(
    run,
    behaviour.alsoGrant === undefined ? 'vend' : 'platform-grant',
    'vend',
    outcome
  );
  run.keepSecret(credential.credential);
  if (outcome.credentialRequests.length === 0) {
    run.fail(
      'explicit-lists',
      "vend() answered a credential, and the scenario's credentialRequest() took none of its requests for the one that asked for it"
    );
  }
  if (credential.expiresAt <= Date.now()) {
    run.fail(
      'vend',
      'vend() answered an expiresAt that is past: it is a time in epoch milliseconds'
    );
  }
  if ((credential.usage.deletion !== null) !== adapter.deletable) {
    run.fail(
      'deletion',
      'usage.deletion is null exactly when deletable is false'
    );
  }
  return credential;
}

/** Hold each request for a credential to the lists of what was asked for. */
function checkLists(
  run: KitRun,
  { credentialRequests }: CallOutcome<unknown>,
  {
    resources,
    permissions,
  }: Pick<CredentialAdapterVendRequest, 'resources' | 'permissions'>
): void {
  const rule = 'explicit-lists';
  const ids = resources.map(({ id }) => id);
  for (const request of credentialRequests) {
    for (const [what, sent, asked] of [
      ['resource', request.resourceIds, ids],
      ['permission', request.permissions, permissions],
    ] as const) {
      if (sent === undefined || sent.length === 0) {
        run.fail(
          rule,
          `vend() asked the platform for a credential without a ${what} list, which a platform may read as everything`
        );
      } else if (
        missingFrom(sent, asked).length > 0 ||
        missingFrom(asked, sent).length > 0
      ) {
        run.fail(
          rule,
          `vend() asked the platform for the ${what}s ${sent.join(', ')} when it was asked for ${asked.join(', ')}`
        );
      }
    }
  }
}

/**
 * `vend`, `explicit-lists`, `nothing-wider` and `platform-grant`.
 *
 * @experimental
 */
export async function checkVend(
  subject: Subject,
  resources: Resources
): Promise<void> {
  const { run, scenario } = subject;
  const [first, second] = resources;
  const [permission, otherPermission] = scenario.permissions;
  for (const [places, permissions] of [
    [[first], [permission]],
    [resources, scenario.permissions],
  ] as const) {
    const credential = await vend(subject, places, permissions);
    const ids = places.map(({ id }) => id);
    for (const [what, granted, asked] of [
      ['resource', credential.resourceIds, ids],
      ['permission', credential.permissions, permissions],
    ] as const) {
      for (const extra of missingFrom(asked, granted)) {
        run.fail(
          'nothing-wider',
          `vend() answered the ${what} ${extra}, which it was not asked for`
        );
      }
      for (const lost of missingFrom(granted, asked)) {
        run.fail(
          'platform-grant',
          `vend() did not answer the ${what} ${lost}, which the platform granted`
        );
      }
    }
  }
  run.checks.push('vend', 'explicit-lists', 'nothing-wider');

  const wide = await vend(subject, [first], [permission], {
    alsoGrant: { resourceId: second.id, permission: otherPermission },
  });
  for (const [what, granted, also] of [
    ['resource', wide.resourceIds, second.id],
    ['permission', wide.permissions, otherPermission],
  ] as const) {
    if (!granted.includes(also)) {
      run.fail(
        'platform-grant',
        `vend() did not answer the ${what} ${also}, which the platform granted beside what it was asked for (alsoGrant): the answer is what the platform says, never the request`
      );
    }
  }
  run.checks.push('platform-grant');
}

/**
 * `unknown-action`.
 *
 * @experimental
 */
export async function checkUnknownAction(
  { adapter, scenario, run }: Subject,
  [resource]: Resources
): Promise<void> {
  const rule = 'unknown-action';
  const outcome = await run.call((context) =>
    adapter.vend(
      {
        resources: [resource],
        permissions: [scenario.permissions[0], UNKNOWN_PERMISSION],
        identity: scenario.identity,
      },
      context
    )
  );
  expectCode(
    run,
    rule,
    'vend',
    outcome,
    'unknown_action',
    `for the permission ${UNKNOWN_PERMISSION}, which no adapter knows and none drops`
  );
  if (outcome.credentialRequests.length > 0) {
    run.fail(
      rule,
      'vend() asked the platform for a credential although one of the permissions is unknown'
    );
  }
  run.checks.push(rule);
}

/** Every member that calls the platform, each with arguments it takes. */
function operationsOf(
  { adapter, scenario }: Subject,
  resource: CredentialAdapterResource,
  credential: string
): readonly Operation[] {
  const { locations, permissions, identity } = scenario;
  const request = {
    resources: [resource],
    permissions: [permissions[0]],
    identity,
  };
  const operations: Operation[] = [
    {
      member: 'resolveResource',
      call: (context) => adapter.resolveResource(locations[0], context),
    },
    { member: 'vend', call: (context) => adapter.vend(request, context) },
  ];
  if (adapter.deletable) {
    operations.push({
      member: 'deleteCredential',
      call: (context) => adapter.deleteCredential(credential, context),
    });
  }
  const own = adapter.ownIdentities;
  if (own !== undefined) {
    operations.push(
      { member: 'identify', call: (context) => own.identify(context) },
      {
        member: 'readAccount',
        call: (context) =>
          own.readAccount({ id: resource.account.id }, context),
      },
      {
        member: 'listInstallations',
        call: (context) => own.listInstallations(context),
      },
      {
        member: 'removeInstallation',
        call: (context) =>
          own.removeInstallation(resource.installationId, context),
      }
    );
  }
  return operations;
}

/**
 * `failures` and `no-redirect`, for every member that calls the platform. No
 * such call reaches the platform's state.
 *
 * @experimental
 */
export async function checkPlatformAnswers(
  subject: Subject,
  resource: CredentialAdapterResource
): Promise<void> {
  const { credential } = await vend(
    subject,
    [resource],
    [subject.scenario.permissions[0]]
  );
  const operations = operationsOf(subject, resource, credential);
  // An adapter may not ask again for more after the platform said no.
  const call = async (operation: Operation, behaviour: PlatformBehaviour) => {
    const outcome = await subject.run.call(operation.call, behaviour);
    checkLists(subject.run, outcome, {
      resources: [resource],
      permissions: [subject.scenario.permissions[0]],
    });
    return outcome;
  };
  for (const { when, code, failure } of PLATFORM_FAILURES) {
    for (const operation of operations) {
      const outcome = await call(operation, { failure });
      expectCode(
        subject.run,
        'failures',
        operation.member,
        outcome,
        code,
        when
      );
    }
  }
  subject.run.checks.push('failures');
  for (const operation of operations) {
    checkRedirect(
      subject.run,
      operation.member,
      await call(operation, { redirectSecrets: true })
    );
  }
  subject.run.checks.push('no-redirect');
}

function checkRedirect(
  run: KitRun,
  member: string,
  outcome: CallOutcome<unknown>
): void {
  if (outcome.sentSecretElsewhere) {
    run.fail(
      'no-redirect',
      `${member}() followed a redirect to another host with an app assertion or a credential`
    );
  } else if (outcome.redirects > 0 && outcome.kind === 'answered') {
    run.fail(
      'no-redirect',
      `${member}() answered although the platform had sent it to another host: it must reject`
    );
  }
}

/**
 * `deletion`.
 *
 * @experimental
 */
export async function checkDeletion(
  subject: Subject,
  resource: CredentialAdapterResource
): Promise<void> {
  const { adapter, scenario, run } = subject;
  const rule = 'deletion';
  const fresh = () => vend(subject, [resource], [scenario.permissions[0]]);
  const remove = (credential: string) =>
    run.call((context) => adapter.deleteCredential(credential, context));

  const first = await fresh();
  if (!adapter.deletable) {
    expectCode(
      run,
      rule,
      'deleteCredential',
      await remove(first.credential),
      'refused',
      'although deletable is false'
    );
    run.checks.push(rule);
    return;
  }
  if (!(await deletesAsHolder(run, first))) {
    run.fail(
      rule,
      'the call in usage.deletion did not delete the credential: the platform must take it with the credential as authorization: Bearer'
    );
  }
  const second = await fresh();
  for (const when of ['', ' a second time, when it was gone already']) {
    const outcome = await remove(second.credential);
    if (outcome.kind === 'failed') {
      run.fail(
        rule,
        `deleteCredential() rejected${when}: ${describe(outcome.error)}`
      );
    }
  }
  if (await deletesAsHolder(run, second)) {
    run.fail(
      rule,
      'deleteCredential() resolved, and the platform still takes the credential'
    );
  }
  run.checks.push(rule);
}

/** Whether the platform takes the deletion call as the credential's holder makes it. */
async function deletesAsHolder(
  run: KitRun,
  { credential, usage }: VendedCredential
): Promise<boolean> {
  if (usage.deletion === null) return false;
  const { status } = await run.askPlatform({
    ...usage.deletion,
    headers: { authorization: `Bearer ${credential}` },
  });
  return status >= 200 && status < 300;
}

/** The entries of `wanted` that `list` does not hold. */
function missingFrom(
  list: readonly string[],
  wanted: readonly string[]
): readonly string[] {
  return wanted.filter((entry) => !list.includes(entry));
}
