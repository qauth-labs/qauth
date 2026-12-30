import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks, type WalkPath } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import {
  type AdminWalks,
  adminWalks,
  expectRefusal,
} from '../testing/admin-walks';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `admin.upstream-mappers` (graphs/flows/admin/upstream-mappers) on the real server, with
 * Postgres and Redis. What a stored mapper does at a sign-in is walked by the sign-in's own flows.
 */

const { id: flowId, walk } = flowWalks('admin/upstream-mappers');

type Given = WalkPath['given'];
type Later = 'CHANGE' | 'REMOVE';

const PROVIDER = 'oidc_corp';
/** A provider another realm has. */
const ELSEWHERE = 'oidc_elsewhere';
/** The fields of the realm's user profile schema. */
const FIELDS = ['department', 'team'];
const NAME = 'Department';
/** The name of the mapper that stands in the way of another. */
const TAKEN = 'Unit';
/** The most mappers a provider holds. */
const MOST = 50;

/** A request nothing refuses. */
const GRANTED: Given = {
  caller: 'securityAdmin',
  approval: 'approved',
  provider: 'found',
  attribute: 'field',
  place: 'free',
  mapper: 'current',
};

const ATTRIBUTES: Readonly<Record<string, string>> = {
  field: 'department',
  reserved: 'email',
  outsideSchema: 'nickname',
};
const definitionOf = ({ attribute }: Given) => ({
  claim: ['org', 'unit'],
  attribute: defined(ATTRIBUTES[String(attribute)]),
});

/** What tells the exits of one problem type apart: the member they name, or their words. */
const NAMES: Readonly<Record<string, string>> = {
  'validation_error.reserved_attribute': '/definition/attribute',
  'not_found.no_such_provider': ELSEWHERE,
  'unprocessable_content.outside_profile_schema': '"/definition/attribute"',
  'unprocessable_content.provider_full': 'the most mappers one holds',
};

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let admins: AdminWalks;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
    admins = await adminWalks(booted.app, defined(booted.admin));
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  const app = (): FastifyInstance => defined(booted).app;
  const mappers = () => app().repositories.upstreamProviderMappers;
  const stands = () =>
    mappers().listByProvider(realmId, { providerType: PROVIDER });

  const store = (realm: string, type: string) =>
    app().repositories.realmUpstreamProviders.create({
      realmId: realm,
      type,
      displayName: type,
      config: {},
    });

  beforeEach(async (context) => {
    if (booted === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app());
    realmId = (await admins.operator()).id;
    await store(realmId, PROVIDER);
    await store((await admins.realm()).id, ELSEWHERE);
    const { version } = defined(await app().policyStore.get(realmId));
    await app().policyStore.update(
      realmId,
      {
        userProfile: {
          fields: FIELDS.map((name) => ({
            name,
            label: name,
            help: null,
            type: 'text' as const,
            required: false,
            editor: 'user' as const,
            validators: [],
          })),
        },
      },
      { expectedVersion: version }
    );
  });

  /** A mapper another admin added. */
  async function held(name: string): Promise<void> {
    const made = await mappers().create(
      realmId,
      { providerType: PROVIDER },
      { name, definition: { claim: ['team'], attribute: 'team' } },
      new Set(FIELDS)
    );
    expect(made.ok, name).toBe(true);
  }

  const pathOf = ({ provider }: Given) =>
    provider === 'unknown' ? ELSEWHERE : PROVIDER;

  /** Asks to add the mapper. */
  function add(given: Given): Promise<LightMyRequestResponse> {
    const provider = pathOf(given);
    return admins.ask(realmId, given, {
      operation: 'upstreamProviders.mappers.create',
      method: 'POST',
      path: `upstream-providers/${provider}/mappers`,
      params: { provider },
      body: { name: NAME, definition: definitionOf(given) },
    });
  }

  /** Adds the mapper, which the provider then holds; its id and its ETag. */
  async function added() {
    const answer = await add(GRANTED);
    expect(answer.statusCode, answer.body).toBe(201);
    const { id } = answer.json<{ id: string }>();
    expect(await stands()).toEqual([
      expect.objectContaining({
        id,
        name: NAME,
        definition: definitionOf(GRANTED),
        version: 1,
      }),
    ]);
    return { id, etag: String(answer.headers['etag']) };
  }

  /** Asks to change or remove the mapper; a refusal leaves the provider's mappers as they were. */
  async function later(
    event: Later,
    given: Given,
    mapper: { readonly id: string; readonly etag: string }
  ): Promise<LightMyRequestResponse> {
    const provider = pathOf(given);
    const mapperId = given['mapper'] === 'unknown' ? randomUUID() : mapper.id;
    let before = await stands();
    const response = await admins.ask(realmId, given, {
      operation: `upstreamProviders.mappers.${event === 'CHANGE' ? 'update' : 'delete'}`,
      method: event === 'CHANGE' ? 'PATCH' : 'DELETE',
      path: `upstream-providers/${provider}/mappers/${mapperId}`,
      params: { provider, mapperId },
      etag: mapper.etag,
      ...(event === 'CHANGE'
        ? {
            body: {
              name: TAKEN,
              definition: { ...definitionOf(given), transform: 'trim' },
            },
          }
        : {}),
      meanwhile: async () => {
        if (given['mapper'] === 'moved') {
          const moved = await mappers().update(
            realmId,
            { providerType: PROVIDER },
            mapper.id,
            { name: 'Renamed', definition: definitionOf(GRANTED) },
            new Set(FIELDS),
            1
          );
          expect(moved.ok).toBe(true);
        }
        before = await stands();
      },
    });
    if (response.statusCode >= 300) expect(await stands()).toEqual(before);
    return response;
  }

  const told = (ends: string, response: LightMyRequestResponse) => {
    expectRefusal(ends, response);
    const name = NAMES[ends];
    if (name !== undefined) expect(response.body).toContain(name);
    return httpAnswer(response);
  };

  it('adds a mapper with an approval', () =>
    walk({ given: GRANTED, events: ['ADD'], ends: 'mapperStored' }, () =>
      added()
    ));

  it.each([
    [
      'that writes an identifier',
      { attribute: 'reserved', approval: 'missing' },
      'validation_error.reserved_attribute',
    ],
    [
      'for a role with no security permission',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission',
    ],
    [
      'for a token of the write scope',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope',
    ],
    [
      'without an approval, even to a provider the realm does not have',
      { provider: 'unknown', approval: 'missing' },
      'approval_required.no_approval',
    ],
    [
      'to a provider another realm has, though it was approved',
      { provider: 'unknown' },
      'not_found.no_such_provider',
    ],
    [
      'that writes no field of the realm’s profile schema',
      { attribute: 'outsideSchema' },
      'unprocessable_content.outside_profile_schema',
    ],
    [
      'to a provider that holds the most',
      { place: 'full' },
      'unprocessable_content.provider_full',
    ],
    [
      'under the name of another',
      { place: 'nameTaken' },
      'already_exists.name_taken',
    ],
  ] satisfies [string, Given, string][])(
    'adds no mapper %s',
    (_why, given, ends) =>
      walk(
        { given: { ...GRANTED, ...given }, events: ['ADD'], ends },
        async (path) => {
          const { place } = path.given;
          if (place === 'nameTaken') await held(NAME);
          if (place === 'full')
            for (let i = 0; i < MOST; i += 1) await held(`Other ${i}`);
          const before = await stands();
          const response = await add(path.given);
          expect(await stands()).toEqual(before);
          return told(ends, response);
        }
      )
  );

  const about = (
    title: string,
    event: Later,
    given: Given,
    ends: string
  ): { title: string; event: Later; given: Given; ends: string } => ({
    title,
    event,
    given,
    ends,
  });

  it.each([
    ...(['CHANGE', 'REMOVE'] as const).flatMap((event) => [
      about(
        `refuses ${event} for a role with no security permission`,
        event,
        { caller: 'noSecurityRole', approval: 'missing' },
        'forbidden.no_permission'
      ),
      about(
        `refuses ${event} for a token of the write scope`,
        event,
        { caller: 'writeScopeOnly', approval: 'missing' },
        'insufficient_scope.no_security_scope'
      ),
      about(
        `refuses ${event} at a provider another realm has, before it asks for an approval`,
        event,
        { provider: 'unknown', approval: 'missing' },
        'not_found.no_such_provider'
      ),
      about(
        `refuses ${event} of a mapper the provider does not have`,
        event,
        { mapper: 'unknown', approval: 'missing' },
        'not_found.no_such_mapper'
      ),
      about(
        `refuses ${event} of a mapper that moved since it was approved`,
        event,
        { mapper: 'moved' },
        'precondition_failed.mapper_moved'
      ),
      about(
        `refuses ${event} without an approval`,
        event,
        { approval: 'missing' },
        'approval_required.no_approval'
      ),
    ]),
    about(
      'lets no change write an identifier',
      'CHANGE',
      { attribute: 'reserved', approval: 'missing' },
      'validation_error.reserved_attribute'
    ),
    about(
      'lets no change write outside the realm’s profile schema',
      'CHANGE',
      { attribute: 'outsideSchema', approval: 'missing' },
      'unprocessable_content.outside_profile_schema'
    ),
    about(
      'gives no mapper the name of another',
      'CHANGE',
      { place: 'nameTaken' },
      'already_exists.name_taken'
    ),
    about('changes a mapper', 'CHANGE', {}, 'changed'),
    about('removes a mapper', 'REMOVE', {}, 'removed'),
  ])('$title', ({ event, given, ends }) => {
    const asked = { ...GRANTED, ...given };
    return walk(
      { given: GRANTED, events: ['ADD', { event, then: asked }], ends },
      async () => {
        const mapper = await added();
        if (asked['place'] === 'nameTaken') await held(TAKEN);
        const response = await later(event, asked, mapper);
        if (ends === 'changed')
          expect(await stands()).toEqual([
            expect.objectContaining({
              id: mapper.id,
              name: TAKEN,
              definition: { ...definitionOf(GRANTED), transform: 'trim' },
              version: 2,
            }),
          ]);
        if (ends === 'removed') expect(await stands()).toEqual([]);
        return told(ends, response);
      }
    );
  });
});
