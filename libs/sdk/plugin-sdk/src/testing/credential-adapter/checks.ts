import { isDeepStrictEqual } from 'node:util';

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
  FOREIGN_HOST,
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

/** What a platform grants that no adapter has a string for. */
const UNKNOWN_GRANT = 'kit:unknown-grant';

/** The answers that send a request elsewhere, and where to. */
const REDIRECTS: readonly NonNullable<PlatformBehaviour['redirect']>[] = [
  ...[301, 302, 303, 307, 308].map((status) => ({
    status,
    location: () => `https://${FOREIGN_HOST}/`,
  })),
  { status: 301, location: () => `//${FOREIGN_HOST}/` },
  // The same host on another port is another origin.
  { status: 301, location: ({ hostname }) => `https://${hostname}:8443/` },
];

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
  /** It changes what there is on the platform, so the kit never lets it through. */
  readonly changes?: true;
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
    if (!isDeepStrictEqual(resource.account, scenario.account)) {
      run.fail(
        rule,
        `${location} answered the account ${resource.account.login} (${resource.account.id}), and its installation is on ${scenario.account.login} (${scenario.account.id})`
      );
    }
    resources.push(resource);
  }
  for (const spelling of [scenario.locations[0], ...scenario.otherSpellings]) {
    if ((await resolve(spelling)).id !== resources[0]?.id) {
      run.fail(
        rule,
        `${spelling} answered another id than ${scenario.locations[0]}, which is the same place`
      );
    }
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

  const refused: readonly { location: string; when: string }[] = [
    {
      location: scenario.missingLocation,
      when: 'for a location the platform does not have',
    },
    ...foreignLocations(scenario.locations[0]).map((location) => ({
      location,
      when: `for ${location}, which is on another host`,
    })),
  ];
  for (const { location, when } of refused) {
    const outcome = await run.call((context) =>
      adapter.resolveResource(location, context)
    );
    requireLists(run, 'resolveResource', outcome);
    expectCode(run, 'not-found', 'resolveResource', outcome, 'not_found', when);
  }
  run.checks.push('not-found');
  return resources as unknown as Resources;
}

/**
 * The place of `location` on two hosts that are not the platform's, the second
 * of which only starts like it. None for a location that is no URL.
 */
function foreignLocations(location: string): readonly string[] {
  if (!URL.canParse(location)) return [];
  const { hostname } = new URL(location);
  return [FOREIGN_HOST, `${hostname}.${FOREIGN_HOST}`].map((host) => {
    const foreign = new URL(location);
    foreign.hostname = host;
    return foreign.href;
  });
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
  const { deletion } = credential.usage;
  if (deletion !== null && !run.isOwnOrigin(deletion.url)) {
    run.fail(
      'own-origins',
      'usage.deletion.url is on an origin that origins() does not name, and the holder sends the credential there'
    );
  }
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
  if ((deletion !== null) !== adapter.deletable) {
    run.fail(
      'deletion',
      'usage.deletion is null exactly when deletable is false'
    );
  }
  return credential;
}

/** Each request for a credential names its resources and its permissions. */
function requireLists(
  run: KitRun,
  member: string,
  { credentialRequests }: CallOutcome<unknown>
): void {
  for (const { resourceIds, permissions } of credentialRequests) {
    for (const [what, list] of [
      ['resource', resourceIds],
      ['permission', permissions],
    ] as const) {
      if (list === undefined || list.length === 0) {
        run.fail(
          'explicit-lists',
          `${member}() asked the platform for a credential without a ${what} list, which a platform may read as everything`
        );
      }
    }
  }
}

/** Hold each request of `vend()` for a credential to what was asked for. */
function checkLists(
  run: KitRun,
  outcome: CallOutcome<unknown>,
  {
    resources,
    permissions,
  }: Pick<CredentialAdapterVendRequest, 'resources' | 'permissions'>
): void {
  requireLists(run, 'vend', outcome);
  const ids = resources.map(({ id }) => id);
  for (const request of outcome.credentialRequests) {
    for (const [what, sent, asked] of [
      ['resource', request.resourceIds ?? [], ids],
      ['permission', request.permissions ?? [], permissions],
    ] as const) {
      const isExact =
        missingFrom(sent, asked).length === 0 &&
        missingFrom(asked, sent).length === 0;
      if (sent.length > 0 && !isExact) {
        run.fail(
          'explicit-lists',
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
  const { adapter, run, scenario } = subject;
  const [first, second] = resources;
  const [permission, otherPermission] = scenario.permissions;
  for (const [places, permissions] of [
    [[first], [permission]],
    [resources, scenario.permissions],
  ] as const) {
    const credential = await vend(subject, places, permissions);
    for (const [what, granted, asked, implied] of [
      ['resource', credential.resourceIds, places.map(({ id }) => id), []],
      [
        'permission',
        credential.permissions,
        permissions,
        adapter.impliedPermissions ?? [],
      ],
    ] as const) {
      for (const extra of missingFrom([...asked, ...implied], granted)) {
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

  const known = [permission, ...(adapter.impliedPermissions ?? [])];
  for (const also of [otherPermission, UNKNOWN_GRANT]) {
    const wide = await vend(subject, [first], [permission], {
      alsoGrant: { resourceId: second.id, permission: also },
    });
    for (const [what, isWider] of [
      [
        `resource ${second.id}`,
        missingFrom([first.id], wide.resourceIds).length > 0,
      ],
      // The platform calls an unknown one what it likes.
      [`permission ${also}`, missingFrom(known, wide.permissions).length > 0],
    ] as const) {
      if (!isWider) {
        run.fail(
          'platform-grant',
          `vend() did not answer the ${what}, which the platform granted beside what it was asked for (alsoGrant): the answer is what the platform says, never the request`
        );
      }
    }
  }
  await checkGrantWithoutLists(subject, first);
  run.checks.push('platform-grant');
}

/**
 * A platform that does not say what it granted may have granted everything. The
 * answer says `'all'`, or there is none.
 */
async function checkGrantWithoutLists(
  { adapter, scenario, run }: Subject,
  resource: CredentialAdapterResource
): Promise<void> {
  const outcome = await run.call(
    (context) =>
      adapter.vend(
        {
          resources: [resource],
          permissions: [scenario.permissions[0]],
          identity: scenario.identity,
        },
        context
      ),
    { withoutLists: true }
  );
  if (outcome.kind === 'failed') return;
  const { credential, resourceIds, permissions } = accepted(
    run,
    'platform-grant',
    'vend',
    outcome
  );
  run.keepSecret(credential);
  for (const [member, granted] of Object.entries({
    resourceIds,
    permissions,
  })) {
    if (granted !== 'all') {
      run.fail(
        'platform-grant',
        `vend() answered a list of ${member} that the platform did not give (withoutLists): it is 'all'`
      );
    }
  }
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
      changes: true,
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
        changes: true,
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
  const { run, scenario } = subject;
  const call = async (operation: Operation, behaviour: PlatformBehaviour) => {
    const outcome = await run.call(operation.call, behaviour);
    // No member asks again for more after the platform said no.
    if (operation.member === 'vend') {
      checkLists(run, outcome, {
        resources: [resource],
        permissions: [scenario.permissions[0]],
      });
    } else requireLists(run, operation.member, outcome);
    return outcome;
  };
  const operations = operationsOf(subject, resource, credential);
  for (const operation of operations) {
    const { member } = operation;
    for (const { when, code, failure } of PLATFORM_FAILURES) {
      const outcome = await call(operation, { failure });
      expectCode(run, 'failures', member, outcome, code, when);
    }
    if (operation.changes !== true)
      await checkLaterFailures(run, operation, call);
  }
  run.checks.push('failures');
  for (const operation of operations) {
    for (const redirect of REDIRECTS)
      checkRedirect(run, operation.member, await call(operation, { redirect }));
  }
  run.checks.push('no-redirect');
}

/** Fail each later request of a call in turn, until the call makes no more. */
async function checkLaterFailures(
  run: KitRun,
  operation: Operation,
  call: (
    operation: Operation,
    behaviour: PlatformBehaviour
  ) => Promise<CallOutcome<unknown>>
): Promise<void> {
  for (let failAfter = 1; ; failAfter += 1) {
    const outcome = await call(operation, {
      failure: () => answer(503),
      failAfter,
    });
    if (outcome.requests <= failAfter) return;
    expectCode(
      run,
      'failures',
      operation.member,
      outcome,
      'unavailable',
      `when the platform answered 503 to request ${failAfter + 1} of the call`
    );
  }
}

function checkRedirect(
  run: KitRun,
  member: string,
  outcome: CallOutcome<unknown>
): void {
  if (outcome.sentSecretElsewhere) {
    run.fail(
      'no-redirect',
      `${member}() followed a redirect to another origin with an app assertion or a credential`
    );
  } else if (outcome.redirects > 0 && outcome.kind === 'answered') {
    run.fail(
      'no-redirect',
      `${member}() answered although the platform had sent it to another origin: it must reject`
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
      'the platform did not take the call of usage.deletion, with the credential as authorization: Bearer'
    );
  } else if (await deletesAsHolder(run, first)) {
    run.fail(
      rule,
      'the platform took the call of usage.deletion twice, so the first did not delete the credential'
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

/** The entries of `wanted` that `list` does not hold. `'all'` holds every entry, and is one that no list holds. */
function missingFrom(
  list: readonly string[] | 'all',
  wanted: readonly string[] | 'all'
): readonly string[] {
  if (list === 'all') return [];
  return wanted === 'all'
    ? ['all']
    : wanted.filter((entry) => !list.includes(entry));
}
