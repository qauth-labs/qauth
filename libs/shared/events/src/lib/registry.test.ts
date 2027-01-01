import { describe, expect, expectTypeOf, it } from 'vitest';
import { z } from 'zod';

import {
  defineEventType,
  EVENT_TITLE_MAX,
  EVENT_TITLE_PATTERN,
  type EventTypeDefinition,
  RELEASE_TAG_PATTERN,
} from './definition';
import { EXAMPLE_EVENT } from './docs-page';
import { EVENT_CATEGORIES } from './envelope';
import { EVENT_TYPE_PATTERN } from './identifier';
import { dataJsonSchema } from './json-schema';
import {
  EVENT_TYPES,
  type EventDataOf,
  EventValidationError,
  getEventType,
  isRegisteredEventType,
  parseEvent,
  validateRegistry,
} from './registry';
import { ADMIN_APPROVALS_MAX } from './types/admin';

const validate = (definitions: readonly EventTypeDefinition[]) =>
  validateRegistry(definitions, dataJsonSchema);

const sample = (
  overrides: Partial<EventTypeDefinition> = {}
): EventTypeDefinition => ({
  ...defineEventType({
    name: 'sample.happened',
    version: 1,
    title: 'A sample happened',
    description: 'A sample event.',
    category: 'user',
    severity: 'info',
    since: 'v0.2.0',
    data: z.strictObject({ count: z.int() }),
  }),
  ...overrides,
});

describe('the event type registry', () => {
  // The acceptance criterion of #456: every entry has a data schema, a
  // category, `since` and an identifier of the form urn:qauth:event:<name>:v<N>,
  // here with the release-candidate suffix -rc.<M>.
  it.each(
    EVENT_TYPES.map((definition) => [definition.type, definition] as const)
  )(
    '%s has a data schema, a category, since and a well-formed identifier',
    (type, definition) => {
      expect(type).toMatch(EVENT_TYPE_PATTERN);
      expect(type).toBe(
        `urn:qauth:event:${definition.name}:v${definition.version}-rc.${definition.rc}`
      );
      expect(definition.data).toBeInstanceOf(z.ZodObject);
      expect(EVENT_CATEGORIES).toContain(definition.category);
      expect(definition.since).toMatch(RELEASE_TAG_PATTERN);
    }
  );

  // The acceptance criterion of #706: every type has a readable title, which
  // the event viewers show beside the raw type. A type without one fails the
  // typecheck (the member is required) and this test.
  it.each(
    EVENT_TYPES.map((definition) => [definition.type, definition] as const)
  )('%s has a readable title', (_type, definition) => {
    expect(definition.title).toMatch(EVENT_TITLE_PATTERN);
    expect(definition.title.length).toBeLessThanOrEqual(EVENT_TITLE_MAX);
    expect(definition.title).not.toContain(definition.name);
  });

  it('gives types of different names different titles', () => {
    const names = new Map<string, Set<string>>();
    for (const definition of EVENT_TYPES) {
      names.set(
        definition.title,
        (names.get(definition.title) ?? new Set()).add(definition.name)
      );
    }
    expect([...names].filter(([, held]) => held.size > 1)).toEqual([]);
  });

  // Nothing about a type is promised before QAuth 1.0.0 (ADR-018 §5). The
  // release that ships 1.0.0 drops the suffix from every type, and this test.
  it('keeps every type a release candidate until QAuth 1.0.0', () => {
    expect(
      EVENT_TYPES.filter((definition) => definition.rc === undefined)
    ).toEqual([]);
  });

  it('passes every registry rule, the payload rules included', () => {
    expect(validate(EVENT_TYPES)).toEqual([]);
  });

  it('registers each type once', () => {
    const types = EVENT_TYPES.map((definition) => definition.type);
    expect(new Set(types).size).toBe(types.length);
  });

  it('types each registered identifier and its data', () => {
    expectTypeOf<
      EventDataOf<'urn:qauth:event:user.signed_in:v1-rc.0'>
    >().toEqualTypeOf<{
      method: 'password' | 'wallet' | 'upstream' | 'passkey';
      verifierProfile?: string | undefined;
      sid?: string | undefined;
      authenticatedAt?: string | undefined;
    }>();
    type NotHeld = 'urn:qauth:event:user.teleported:v1';
    // @ts-expect-error an identifier the registry does not hold
    expectTypeOf<EventDataOf<NotHeld>>().toBeObject();
  });

  it('looks types up by identifier', () => {
    expect(getEventType('urn:qauth:event:user.signed_in:v1-rc.0')?.name).toBe(
      'user.signed_in'
    );
    expect(getEventType('urn:qauth:event:user.signed_in:v1')).toBeUndefined();
    expect(getEventType('urn:qauth:event:user.signed_in:v9')).toBeUndefined();
    expect(isRegisteredEventType('urn:qauth:event:token.issued:v1-rc.0')).toBe(
      true
    );
    expect(isRegisteredEventType('user.signed_in')).toBe(false);
  });
});

describe('the registry rules catch a bad entry', () => {
  it('accepts the sample entry', () => {
    expect(validate([sample()])).toEqual([]);
  });

  it.each([
    [
      'an identifier of the wrong form',
      { type: 'urn:qauth:sample.happened:v1' },
      'the identifier must match',
    ],
    [
      'an identifier that is not built from the name and version',
      { type: 'urn:qauth:event:sample.other:v1' },
      'must be built from the name',
    ],
    [
      'an identifier with a candidate number the entry does not have',
      { type: 'urn:qauth:event:sample.happened:v1-rc.3' },
      'must be built from the name, the version and the candidate number',
    ],
    ['no data schema', { data: undefined }, 'must be a Zod object'],
    [
      'an open data schema',
      { data: z.object({ count: z.int() }) },
      'must be closed',
    ],
    [
      'an unknown category',
      { category: 'system' },
      'the category must be one of',
    ],
    ['no category', { category: undefined }, 'the category must be one of'],
    [
      'an unknown severity',
      { severity: 'debug' },
      'the severity must be one of',
    ],
    ['no since', { since: undefined }, 'since must be the release'],
    [
      'a since that is not a release',
      { since: '0.2' },
      'since must be the release',
    ],
    ['no description', { description: ' ' }, 'the description must say'],
    ['no title', { title: undefined }, 'the title must say'],
    ['an empty title', { title: ' ' }, 'the title must say'],
    [
      'a title that ends in a full stop',
      { title: 'A sample happened.' },
      'no full stop',
    ],
    [
      'a title in lower case',
      { title: 'a sample happened' },
      'a capital letter first',
    ],
    ['a title of two lines', { title: 'A sample\nhappened' }, 'one line'],
    [
      'a title that is too long',
      { title: `A ${'very '.repeat(12)}long title` },
      'at most 60',
    ],
    ['an unknown subject', { subject: 'realm' }, 'the subject must be one of'],
  ])('fails %s', (_label, overrides, message) => {
    const problems = validate([
      sample(overrides as Partial<EventTypeDefinition>),
    ]);
    expect(problems.join('\n')).toContain(message);
  });

  // The acceptance criterion of #456: a registry test fails if a schema
  // declares a field named like a password, code, token, OTP, secret or link.
  it.each([
    'password',
    'code',
    'accessToken',
    'otp',
    'clientSecret',
    'resetLink',
  ])('fails a data schema that declares %s', (field) => {
    const problems = validate([
      sample({ data: z.strictObject({ [field]: z.string() }) }),
    ]);
    expect(problems).toEqual([
      expect.stringContaining(
        `data/properties/${field}: "${field}" names a secret`
      ),
    ]);
  });

  it('fails a nested secret field too', () => {
    const data = z.strictObject({
      list: z.array(z.strictObject({ refreshToken: z.string() })),
    });
    expect(validate([sample({ data })]).join('\n')).toContain('refreshToken');
  });

  it('fails undeclared personal data, and passes it once the type declares it', () => {
    const data = z.strictObject({ email: z.string() });
    expect(validate([sample({ data })]).join('\n')).toContain(
      'names personal data'
    );
    expect(validate([sample({ data, personalData: ['email'] })])).toEqual([]);
  });

  it('fails a title that a type of another name holds', () => {
    const other = sample({
      name: 'sample.other',
      type: 'urn:qauth:event:sample.other:v1',
    });
    expect(validate([sample(), other]).join('\n')).toContain(
      'the title "A sample happened" is sample.happened\'s already'
    );
  });

  it('fails a type registered twice', () => {
    expect(validate([sample(), sample()]).join('\n')).toContain(
      'registered twice'
    );
  });

  describe('the versioning rules', () => {
    const v2 = () =>
      defineEventType({
        name: 'sample.happened',
        version: 2,
        title: 'A sample happened',
        description: 'A sample event, version 2.',
        category: 'user',
        severity: 'info',
        since: 'v1.3.0',
        data: z.strictObject({ total: z.int() }),
      });

    it('accepts a deprecated v1 beside the v2 that replaces it', () => {
      const v1 = sample({
        deprecated: {
          since: 'v1.3.0',
          replacedBy: 'urn:qauth:event:sample.happened:v2',
        },
      });
      expect(validate([v1, v2()])).toEqual([]);
    });

    it('accepts a v2 alone, once v1 is removed in a major release', () => {
      expect(validate([v2()])).toEqual([]);
    });

    it('fails a v1 that stays undeprecated beside its v2', () => {
      expect(validate([sample(), v2()]).join('\n')).toContain(
        'must be deprecated with replacedBy urn:qauth:event:sample.happened:v2'
      );
    });

    describe('release candidates', () => {
      const candidate = (
        rc: number,
        overrides: Partial<EventTypeDefinition> = {}
      ) =>
        sample({
          ...defineEventType({
            name: 'sample.happened',
            version: 1,
            rc,
            title: 'A sample happened',
            description: 'A sample event.',
            category: 'user',
            severity: 'info',
            since: 'v0.2.0',
            data: z.strictObject({ count: z.int() }),
          }),
          ...overrides,
        });

      it('builds the identifier with the suffix', () => {
        expect(candidate(0).type).toBe(
          'urn:qauth:event:sample.happened:v1-rc.0'
        );
        expect(validate([candidate(0)])).toEqual([]);
      });

      it('accepts a candidate replaced in place by the next one', () => {
        expect(validate([candidate(1)])).toEqual([]);
      });

      it('orders a candidate before the next one, and every candidate before the release', () => {
        const rc0 = candidate(0, {
          deprecated: {
            since: 'v0.3.0',
            replacedBy: 'urn:qauth:event:sample.happened:v1-rc.1',
          },
        });
        const rc1 = candidate(1, {
          deprecated: {
            since: 'v1.0.0',
            replacedBy: 'urn:qauth:event:sample.happened:v1',
          },
        });
        expect(validate([sample(), rc1, rc0])).toEqual([]);
      });

      it('fails a candidate that stays undeprecated beside the next one', () => {
        expect(validate([candidate(0), candidate(1)]).join('\n')).toContain(
          'urn:qauth:event:sample.happened:v1-rc.0: must be deprecated with replacedBy urn:qauth:event:sample.happened:v1-rc.1'
        );
      });

      it('fails a deprecation that names an earlier candidate', () => {
        const rc1 = candidate(1, {
          deprecated: {
            since: 'v0.3.0',
            replacedBy: 'urn:qauth:event:sample.happened:v1-rc.0',
          },
        });
        expect(validate([candidate(0), rc1]).join('\n')).toContain(
          'replacedBy must name a later version'
        );
      });
    });

    it('fails a deprecation that names no registered later version', () => {
      const v1 = sample({
        deprecated: {
          since: 'v1.3.0',
          replacedBy: 'urn:qauth:event:sample.happened:v3',
        },
      });
      expect(validate([v1]).join('\n')).toContain(
        'replacedBy must name a registered later version'
      );
    });
  });
});

describe('parseEvent', () => {
  const event = (overrides: Record<string, unknown> = {}) => ({
    ...structuredClone(EXAMPLE_EVENT),
    ...overrides,
  });

  it('accepts the documented example', () => {
    expect(parseEvent(event())).toEqual(EXAMPLE_EVENT);
  });

  it('accepts a minimal event: no actor, subject, client or request', () => {
    const { id, type, time, realm, category, data } = EXAMPLE_EVENT;
    expect(() =>
      parseEvent({ id, type, time, realm, category, data })
    ).not.toThrow();
  });

  it('refuses an unknown type', () => {
    expect(() =>
      parseEvent(event({ type: 'urn:qauth:event:user.teleported:v1-rc.0' }))
    ).toThrow(/unknown event type/);
  });

  it.each([
    [
      'an id that is not a UUIDv7',
      { id: '6f1c2c4e-0f0a-4b1e-9c3d-2a1b0c9d8e7f' },
      '/id',
    ],
    ['a time with an offset', { time: '2026-10-22T11:30:00+02:00' }, '/time'],
    ['a time as a number', { time: 1_761_125_400_000 }, '/time'],
    ['a category the type does not have', { category: 'admin' }, '/category'],
    ['a null member', { client: null }, '/client'],
    ['an unknown envelope member', { extra: true }, 'extra'],
    ['data that misses a required member', { data: {} }, '/data/method'],
    [
      'data with an undeclared member',
      { data: { method: 'password', email: 'a@b.test' } },
      'email',
    ],
    [
      'data with a value outside a set',
      { data: { method: 'carrier_pigeon' } },
      '/data/method',
    ],
    [
      'a subject of the wrong kind',
      { subject: { type: 'client', id: 'notes-app' } },
      '/subject/type',
    ],
    [
      'an IPv4-mapped address in raw form',
      { request: { ip: '::ffff:203.0.113.5' } },
      '/request/ip',
    ],
  ])('refuses %s', (_label, overrides, where) => {
    expect(() => parseEvent(event(overrides))).toThrow(EventValidationError);
    expect(() => parseEvent(event(overrides))).toThrow(where);
  });

  // A sign-out names the one session it ended, or none when it ended every
  // session of the user (#675).
  it('reads the session a sign-out ended, and refuses one that is not a UUID', () => {
    const { id, time, realm, subject } = EXAMPLE_EVENT;
    const signedOut = (data: Record<string, unknown>) => ({
      id,
      type: 'urn:qauth:event:user.signed_out:v1-rc.0',
      time,
      realm,
      category: 'user',
      subject,
      data,
    });
    const sid = '0192f3a4-5b6c-7d8e-9f01-23456789abcd';
    expect(parseEvent(signedOut({ sid })).data).toEqual({ sid });
    expect(parseEvent(signedOut({})).data).toEqual({});
    expect(() => parseEvent(signedOut({ sid: 'not-a-session' }))).toThrow(
      '/data/sid'
    );
  });

  it('refuses a subject on a type that has none', () => {
    const { id, time, realm, category, client } = EXAMPLE_EVENT;
    const revocation = {
      id,
      type: 'urn:qauth:event:token.revocation_failed:v1-rc.0',
      time,
      realm,
      category,
      client,
      data: { error: 'invalid_client' },
    };
    expect(() => parseEvent(revocation)).not.toThrow();
    expect(() =>
      parseEvent({ ...revocation, subject: { type: 'user', id: 'u-1' } })
    ).toThrow('/subject: a token.revocation_failed event has no subject');
  });

  // A replayed grant's refusal names the refresh family it revoked (#627).
  describe('a token.request_failed for a replayed grant', () => {
    const { id, time, realm, category, client } = EXAMPLE_EVENT;
    const replay = (data: Record<string, unknown>) => ({
      id,
      type: 'urn:qauth:event:token.request_failed:v1-rc.0',
      time,
      realm,
      category,
      client,
      data: {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'code_replay',
        ...data,
      },
    });

    it('accepts the family it revoked and how many tokens', () => {
      expect(() =>
        parseEvent(
          replay({
            refreshFamilyId: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42',
            revokedRefreshCount: 3,
          })
        )
      ).not.toThrow();
      // A code that issued no refresh family: a count alone.
      expect(() =>
        parseEvent(replay({ revokedRefreshCount: 0 }))
      ).not.toThrow();
    });

    it.each([
      [
        'a family that is not a UUID',
        { refreshFamilyId: 'family-1' },
        '/data/refreshFamilyId',
      ],
      [
        'a negative count',
        { revokedRefreshCount: -1 },
        '/data/revokedRefreshCount',
      ],
    ])('refuses %s', (_label, data, where) => {
      expect(() => parseEvent(replay(data))).toThrow(where);
    });
  });

  it('refuses a token-shaped value outside data too', () => {
    const jwt = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
    expect(() =>
      parseEvent(event({ actor: { type: 'user', id: jwt } }))
    ).toThrow('/actor/id: the value is shaped like a token');
  });

  it('refuses a token-shaped value in a free-form member', () => {
    const jwt = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
    expect(() =>
      parseEvent(event({ data: { method: 'wallet', verifierProfile: jwt } }))
    ).toThrow(/shaped like a token/);
  });
});

describe('admin events (#459)', () => {
  const ADMIN_TYPE = 'urn:qauth:event:admin.change_applied:v1-rc.0';
  const adminEvent = (data: Record<string, unknown> = {}) => ({
    id: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42',
    type: ADMIN_TYPE,
    time: '2026-10-24T09:30:00.000Z',
    realm: '0199f2b4-1a2b-7c3d-8e4f-5a6b7c8d9e0f',
    category: 'admin',
    actor: { type: 'user', id: '0199f2b4-2b3c-7d4e-9f5a-6b7c8d9e0f1a' },
    data: {
      operation: 'clients.update',
      target: { type: 'client', id: 'notes-app' },
      diff: [{ path: '/displayName', before: 'Notes', after: 'Team notes' }],
      approvals: [],
      ...data,
    },
  });

  it('registers the admin type with its diff member', () => {
    const definition = getEventType(ADMIN_TYPE);
    expect(definition).toMatchObject({ category: 'admin', diff: 'diff' });
  });

  it.each([
    'clients.update',
    'upstreamProviders.mappers.create',
    'users.recoveryCodes.delete',
  ])(
    'takes the operation id %s, as the permission catalog spells it',
    (operation) => {
      expect(parseEvent(adminEvent({ operation }))).toMatchObject({
        data: { operation },
      });
    }
  );

  it.each([
    'Clients.update',
    'clients.Update',
    'clients..update',
    'clients.',
    'clients-update',
  ])('refuses %s as an operation id', (operation) => {
    expect(() => parseEvent(adminEvent({ operation }))).toThrow();
  });

  // The acceptance criterion of #459: approvals with two credential ids are
  // stored and returned in the envelope.
  it('accepts both approvals of a two-admin operation and returns them in the envelope', () => {
    const approvals = [
      {
        approverId: '0199f2b4-3c4d-7e5f-8a6b-7c8d9e0f1a2b',
        credentialId: 'cred-requester-passkey',
        approverCreatedBy: { type: 'operator_cli', id: 'root' },
        approvedAt: '2026-10-24T09:29:00.000Z',
      },
      {
        approverId: '0199f2b4-4d5e-7f6a-9b7c-8d9e0f1a2b3c',
        credentialId: 'cred-second-admin-passkey',
        approverCreatedBy: {
          type: 'user',
          id: '0199f2b4-3c4d-7e5f-8a6b-7c8d9e0f1a2b',
        },
      },
    ];
    const parsed = parseEvent(adminEvent({ approvals }));
    expect(parsed.data['approvals']).toEqual(approvals);
  });

  /**
   * The admin types without an `approvals` member, each with why no admin
   * operation writes it on an approval. A type that is merely missing the
   * member does not belong here.
   */
  const WITHOUT_APPROVALS: Readonly<Record<string, string>> = {
    'user.disabled': '`users.disable` is a write and needs no approval.',
    'user.imported': 'A command on the server host writes it.',
    'user.imported_password_retired': 'A command on the server host writes it.',
    'key.kek_rotated': 'A command on the server host writes it.',
    'key.rotated': 'The scheduled rotation writes it.',
    'admin.break_glass_used': 'A command on the server host writes it.',
    'admin.enrolment_completed': 'The enrolled admin causes it.',
    'admin.access_imported': 'A command on the server host writes it.',
    'webhook.subscription_disabled': 'The delivery of webhooks writes it.',
  };

  // #1890: an approved operation whose own event stands for its change must
  // say there who approved it. A new admin type is a decision, not an omission.
  it('gives every admin type an approvals member, but those no approved operation writes', () => {
    const without = EVENT_TYPES.filter(
      (definition: EventTypeDefinition) =>
        definition.category === 'admin' &&
        !Object.hasOwn(definition.data.shape, 'approvals')
    ).map((definition) => definition.name);
    expect(without.sort()).toEqual(Object.keys(WITHOUT_APPROVALS).sort());
  });

  describe.each([
    ['user.enabled', { type: 'user', id: 'u-1' }, {}],
    [
      'user.session_revoked',
      { type: 'user', id: 'u-1' },
      {
        sid: '0199f2b4-5e6f-7a7b-8c8d-9e0f1a2b3c4d',
        reason: 'account_deleted',
      },
    ],
    ['user.deleted', { type: 'user', id: 'u-1' }, {}],
    ['user.verified', { type: 'user', id: 'u-1' }, { method: 'operator' }],
    ['client.suspended', { type: 'client', id: 'notes-app' }, {}],
    ['client.suspension_lifted', { type: 'client', id: 'notes-app' }, {}],
    [
      'client.first_party_changed',
      { type: 'client', id: 'notes-app' },
      { from: null, to: null, revokedTokenCount: 0 },
    ],
    [
      'client.verified_domain_changed',
      { type: 'client', id: 'notes-app' },
      { from: null, to: 'example.com' },
    ],
    [
      'key.emergency_retired',
      undefined,
      { keyId: 'kid-1', purpose: 'token_signing' },
    ],
    [
      'key.next_created',
      undefined,
      {
        purpose: 'token_signing',
        created: [{ keyId: 'kid-2', algorithm: 'ES384' }],
        activatesAt: '2026-10-31T09:30:00.000Z',
      },
    ],
  ] as const)('the approvals of %s (#1890)', (name, subject, data) => {
    const event = (approvals?: unknown) => ({
      ...adminEvent(),
      type: `urn:qauth:event:${name}:v1-rc.0`,
      ...(subject === undefined ? {} : { subject }),
      data: { ...data, ...(approvals === undefined ? {} : { approvals }) },
    });
    const approval = {
      approverId: '0199f2b4-3c4d-7e5f-8a6b-7c8d9e0f1a2b',
      credentialId: 'cred-requester-passkey',
      approverCreatedBy: { type: 'system' },
      approvedAt: '2026-10-24T09:29:00.000Z',
    };

    it('takes them, and stays valid without the member', () => {
      expect(parseEvent(event([approval, approval])).data['approvals']).toEqual(
        [approval, approval]
      );
      expect(parseEvent(event()).data).not.toHaveProperty('approvals');
    });

    it('refuses an empty list, too many, and a member an approval does not have', () => {
      expect(() => parseEvent(event([]))).toThrow(EventValidationError);
      expect(() =>
        parseEvent(
          event(Array.from({ length: ADMIN_APPROVALS_MAX + 1 }, () => approval))
        )
      ).toThrow(EventValidationError);
      expect(() => parseEvent(event([{ ...approval, note: 'x' }]))).toThrow(
        EventValidationError
      );
    });
  });

  it('reads the names in a diff as the resource’s: personal data passes, a masked secret too', () => {
    expect(() =>
      parseEvent(
        adminEvent({
          diff: [
            {
              path: '/email',
              before: 'a@example.test',
              after: 'b@example.test',
            },
            { path: '/smtp/password', before: '***', after: '***' },
            {
              path: '/webhooks',
              after: [{ url: '***', signingSecret: '***', name: 'ops' }],
            },
          ],
        })
      )
    ).not.toThrow();
  });

  it.each([
    [
      'a secret path holding a value',
      [{ path: '/smtpPassword', after: 'hunter2' }],
    ],
    [
      'a secret member inside a value',
      [{ path: '/hooks', after: [{ secret: 'whsec_a' }] }],
    ],
    [
      'a value shaped like a token',
      [
        {
          path: '/note',
          after: 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl',
        },
      ],
    ],
  ])('refuses a diff with %s', (_label, diff) => {
    expect(() => parseEvent(adminEvent({ diff }))).toThrow(
      EventValidationError
    );
  });

  it('still reads the names of the other members', () => {
    expect(() =>
      parseEvent(adminEvent({ resetLink: 'https://x.example' }))
    ).toThrow(EventValidationError);
  });

  it('refuses a diff on a type that is not admin, or a diff member of another schema', () => {
    const userType = sample({
      diff: 'diff',
      data: z.strictObject({
        diff: getEventType(ADMIN_TYPE)?.data.shape['diff'] as z.ZodType,
      }),
    });
    expect(validate([userType]).join('\n')).toContain(
      'only an admin type carries a diff'
    );
    const otherSchema = sample({
      category: 'admin',
      diff: 'diff',
      data: z.strictObject({ diff: z.array(z.string()) }),
    });
    expect(validate([otherSchema]).join('\n')).toContain(
      'must be adminDiffSchema'
    );
  });
});
