import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { QAUTH_AGENT_ACTION } from './agent-action';
import {
  defineEventType,
  type EventTypeDefinition,
  type SsfEventMapping,
} from './definition';
import type { EventEnvelope } from './envelope';
import { dataJsonSchema } from './json-schema';
import { EVENT_TYPES, getEventType, validateRegistry } from './registry';
import {
  CAEP_CREDENTIAL_CHANGE,
  CAEP_SESSION_REVOKED,
  CAEP_TOKEN_CLAIMS_CHANGE,
  initiatingEntityOf,
  QAUTH_BREAK_GLASS_USED,
  QAUTH_KEK_ROTATED,
  QAUTH_SECEVENT_PATTERN,
  QAUTH_SSF_EVENTS,
  QAUTH_TOKEN_REVOKED,
  RISC_ACCOUNT_DISABLED,
  RISC_ACCOUNT_ENABLED,
  RISC_ACCOUNT_PURGED,
  ssfEventMembers,
  ssfMappingOf,
  STANDARD_SSF_EVENTS,
} from './ssf-mapping';
import { AGENT_END_REASONS, UNKNOWN_AGENT_END_REASON } from './types/agent';

const validate = (definitions: readonly EventTypeDefinition[]) =>
  validateRegistry(definitions, dataJsonSchema);

/** A security type of a test's own, with a user subject and two data members. */
const securityType = (
  overrides: Partial<EventTypeDefinition> = {}
): EventTypeDefinition => ({
  ...defineEventType({
    name: 'sample.changed',
    version: 1,
    rc: 0,
    title: 'A sample happened',
    description: 'A sample security change.',
    category: 'user',
    severity: 'info',
    since: 'v0.2.0',
    subject: 'user',
    data: z.strictObject({
      rebound: z.boolean().describe('A flag.'),
      note: z.string().optional().describe('An optional code.'),
      outcome: z
        .enum(['code_replay', 'refresh_replay'])
        .describe('A closed set.'),
      label: z.string().describe('An open string.'),
    }),
    security: true,
    ssf: { event: CAEP_SESSION_REVOKED },
  }),
  ...overrides,
});

const withMapping = (ssf: SsfEventMapping) => securityType({ ssf });

/** What a registered type is sent as, by its name. */
function registeredMapping(name: string): SsfEventMapping {
  const definition = getEventType(`urn:qauth:event:${name}:v1-rc.0`);
  const mapping = definition && ssfMappingOf(definition);
  if (mapping === undefined) throw new Error(`${name} has no mapping`);
  return mapping;
}

describe('the SSF rule of the registry (#540)', () => {
  // The unit acceptance criterion of #540: a security type that declares
  // neither a mapping nor `ssf: 'none'` fails the registry test.
  it('fails a security type that has neither a mapping nor ssf: none', () => {
    expect(validate([securityType({ ssf: undefined })]).join('\n')).toContain(
      "a security type must declare its SSF mapping, or ssf: 'none'"
    );
  });

  it("accepts a security type with a mapping, and one with ssf: 'none'", () => {
    expect(validate([securityType()])).toEqual([]);
    expect(
      validate([
        securityType({ ssf: 'none', ssfNote: 'No standard event says it.' }),
      ])
    ).toEqual([]);
  });

  it("fails ssf: 'none' with no ssfNote saying why", () => {
    expect(validate([securityType({ ssf: 'none' })]).join('\n')).toContain(
      "ssf: 'none' needs an ssfNote"
    );
  });

  it('fails a security flag that is not true', () => {
    expect(
      validate([securityType({ security: false as never })]).join('\n')
    ).toContain('security is true or absent');
  });

  it('fails an ssf that is neither a mapping nor none', () => {
    expect(
      validate([securityType({ ssf: 'all' as never })]).join('\n')
    ).toContain("ssf must be a mapping or 'none'");
  });

  it('fails a type that declares ssf without being a security type', () => {
    expect(
      validate([securityType({ security: undefined })]).join('\n')
    ).toContain('only a security type declares ssf');
    expect(
      validate([securityType({ security: undefined, ssf: 'none' })]).join('\n')
    ).toContain('only a security type declares ssf');
  });

  it('fails an ssfNote with no ssf', () => {
    expect(
      validate([
        securityType({ security: undefined, ssf: undefined, ssfNote: 'why' }),
      ]).join('\n')
    ).toContain('ssfNote explains a mapping, so it needs ssf');
  });

  it.each([
    [
      'an event URI QAuth does not know',
      { event: 'https://example.com/event-type/whatever' },
      'ssf.event must be a CAEP 1.0 or RISC 1.0 event',
    ],
    [
      'a QAuth-defined event that is not listed',
      { event: 'urn:qauth:secevent:sample-changed:v1-rc.0' },
      'is not a QAuth-defined SSF event',
    ],
    [
      'a member the event does not define',
      { event: CAEP_SESSION_REVOKED, members: { claims: { value: {} } } },
      'session-revoked defines no such member',
    ],
    [
      'no member the event requires',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: { credential_type: { value: 'password' } },
      },
      'ssf.members.change_type: credential-change requires it',
    ],
    [
      'a value outside the member’s closed set',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { value: 'password' },
          change_type: { value: 'rotate' },
        },
      },
      '"rotate" is not one of create, revoke, update, delete',
    ],
    [
      'a required member from an optional data member',
      {
        event: CAEP_TOKEN_CLAIMS_CHANGE,
        members: { claims: { data: 'note' } },
      },
      'a required member cannot come from the optional data.note',
    ],
    [
      'a required member through a map that misses a value',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { value: 'password' },
          change_type: { data: 'rebound', map: { true: 'update' } },
        },
      },
      'the map must list every value of data.rebound: false',
    ],
    [
      'a data member the type does not have',
      {
        event: CAEP_SESSION_REVOKED,
        members: { reason_admin: { data: 'missing' } },
      },
      'data.missing is not a member',
    ],
    [
      'a member QAuth computes',
      {
        event: CAEP_SESSION_REVOKED,
        members: { event_timestamp: { value: 1 } },
      },
      'QAuth sets event_timestamp from the envelope',
    ],
    [
      'a key subject without data.keyId',
      { event: CAEP_SESSION_REVOKED, subject: 'key' as const },
      'ssf.subject "key" needs a required data.keyId',
    ],
    [
      'an unknown initiating entity',
      { event: CAEP_SESSION_REVOKED, initiatingEntity: 'robot' },
      'ssf.initiatingEntity must be one of admin, user, policy, system',
    ],
    [
      'a closed member taken from data whose values fall outside it',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { value: 'password' },
          change_type: { data: 'outcome' },
        },
      },
      'data.outcome may hold code_replay, refresh_replay, not one of create, revoke, update, delete',
    ],
    [
      'a closed member taken from an open string',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { value: 'password' },
          change_type: { data: 'label' },
        },
      },
      'data.label may hold (an open set of values)',
    ],
    [
      'an object member taken from a string',
      {
        event: CAEP_SESSION_REVOKED,
        members: { reason_admin: { data: 'label' } },
      },
      'data.label is not an object, as reason_admin is',
    ],
    [
      'an object member given a string',
      {
        event: CAEP_TOKEN_CLAIMS_CHANGE,
        members: { claims: { value: 'scope' } },
      },
      '"scope" is not an object, as claims is',
    ],
    [
      'a string member mapped to an object',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { value: 'password' },
          change_type: {
            data: 'rebound',
            map: { true: { x: 1 }, false: 'create' },
          },
        },
      },
      '{"x":1} is not a string, as change_type is',
    ],
    [
      'a value that is not plain JSON',
      {
        event: CAEP_SESSION_REVOKED,
        members: { reason_admin: { value: new Date(0) as never } },
      },
      'a value must be plain JSON',
    ],
    [
      'a member source of neither form',
      {
        event: CAEP_SESSION_REVOKED,
        members: { reason_admin: { from: 'x' } as never },
      },
      'a member source is { value } or { data, map? }',
    ],
    [
      'an unknown subject source',
      { event: CAEP_SESSION_REVOKED, subject: 'actor' as never },
      'ssf.subject must be subject, client, key or realm',
    ],
    [
      'a clientOnly that is not true',
      { event: CAEP_SESSION_REVOKED, clientOnly: false as never },
      'ssf.clientOnly is true or absent',
    ],
    [
      'whenPresent on a required data member',
      {
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { data: 'label', whenPresent: true },
          change_type: { value: 'create' },
        },
      },
      'whenPresent is for a member the SSF event requires, from an optional data member',
    ],
    [
      'whenPresent on a member the event does not require',
      {
        event: CAEP_SESSION_REVOKED,
        members: { reason_admin: { data: 'note', whenPresent: true } },
      },
      'whenPresent is for a member the SSF event requires, from an optional data member',
    ],
    [
      'a whenPresent that is not true',
      {
        event: CAEP_TOKEN_CLAIMS_CHANGE,
        members: { claims: { data: 'note', whenPresent: false as never } },
      },
      'whenPresent is true or absent',
    ],
  ])('fails %s', (_label, mapping, message) => {
    expect(
      validate([withMapping(mapping as SsfEventMapping)]).join('\n')
    ).toContain(message);
  });

  it('lets a required member come from an optional data member with whenPresent (#1064)', () => {
    const problems = validate([
      withMapping({
        event: CAEP_CREDENTIAL_CHANGE,
        members: {
          credential_type: { data: 'note', whenPresent: true },
          change_type: { value: 'create' },
        },
      }),
    ]);
    expect(problems.join('\n')).not.toContain('ssf.members');
  });

  it('keeps a key subject to a type with no subject, and never to one client', () => {
    const keyType = (ssf: SsfEventMapping) =>
      securityType({
        subject: undefined,
        data: z.strictObject({ keyId: z.string().describe('A kid.') }),
        ssf,
      });
    expect(
      validate([keyType({ event: CAEP_SESSION_REVOKED, subject: 'key' })])
    ).toEqual([]);
    expect(
      validate([
        keyType({
          event: CAEP_SESSION_REVOKED,
          subject: 'key',
          clientOnly: true,
        }),
      ]).join('\n')
    ).toContain('an event about a key goes to every stream of the realm');
    // A user's type with a keyId member, such as a passkey's, cannot reach
    // the whole realm by calling itself a key event.
    expect(
      validate([
        securityType({
          data: z.strictObject({
            keyId: z.string().describe('A credential id.'),
          }),
          ssf: { event: CAEP_SESSION_REVOKED, subject: 'key' },
        }),
      ]).join('\n')
    ).toContain('ssf.subject "key" is for a type with no subject');
    // The SET names the key by a string: a keyId of any other kind would
    // leave every event of the type unsent.
    expect(
      validate([
        securityType({
          subject: undefined,
          data: z.strictObject({ keyId: z.int().describe('A number.') }),
          ssf: { event: CAEP_SESSION_REVOKED, subject: 'key' },
        }),
      ]).join('\n')
    ).toContain('ssf.subject "key" needs data.keyId to be a string');
  });

  // Any receiver may add any client of the realm as a subject, with no
  // relation checked: an event about a client must reach that client alone.
  it('keeps an event about a client to its own stream', () => {
    const clientType = (ssf: SsfEventMapping) =>
      securityType({ subject: 'client', ssf });
    const apiKeyType = (ssf: SsfEventMapping) =>
      securityType({ subject: 'api_key', ssf });
    const message =
      'an event about a client goes to its own stream only: set ssf.clientOnly';
    expect(
      validate([clientType({ event: CAEP_SESSION_REVOKED })]).join('\n')
    ).toContain(message);
    expect(
      validate([
        apiKeyType({ event: CAEP_SESSION_REVOKED, subject: 'client' }),
      ]).join('\n')
    ).toContain(message);
    // A user's type naming its client as the subject is about the client too.
    expect(
      validate([
        withMapping({ event: CAEP_SESSION_REVOKED, subject: 'client' }),
      ]).join('\n')
    ).toContain(message);
    expect(
      validate([clientType({ event: CAEP_SESSION_REVOKED, clientOnly: true })])
    ).toEqual([]);
    expect(
      validate([
        apiKeyType({
          event: CAEP_SESSION_REVOKED,
          subject: 'client',
          clientOnly: true,
        }),
      ])
    ).toEqual([]);
    // An event about a user is limited by the user's relation instead.
    expect(validate([withMapping({ event: CAEP_SESSION_REVOKED })])).toEqual(
      []
    );
  });

  // A session joins the user in a complex subject (#675): only a user's own
  // event, with the session as a string, can name one.
  it('keeps a session to a user event whose data holds it as a string', () => {
    expect(
      validate([withMapping({ event: CAEP_SESSION_REVOKED, session: 'note' })])
    ).toEqual([]);
    expect(
      validate([withMapping({ event: CAEP_SESSION_REVOKED, session: 'label' })])
    ).toEqual([]);
    // A string format, as a session id's UUID is, is a string.
    expect(
      validate([
        securityType({
          data: z.strictObject({
            sid: z.uuid().optional().describe('A session.'),
          }),
          ssf: { event: CAEP_SESSION_REVOKED, session: 'sid' },
        }),
      ])
    ).toEqual([]);
    expect(
      validate([
        withMapping({ event: CAEP_SESSION_REVOKED, session: 'missing' }),
      ]).join('\n')
    ).toContain("ssf.session: data.missing is not a member of the type's data");
    expect(
      validate([
        withMapping({ event: CAEP_SESSION_REVOKED, session: 'rebound' }),
      ]).join('\n')
    ).toContain('ssf.session: data.rebound is not a string');
    expect(
      validate([
        securityType({
          subject: 'client',
          ssf: {
            event: CAEP_SESSION_REVOKED,
            clientOnly: true,
            session: 'note',
          },
        }),
      ]).join('\n')
    ).toContain(
      'ssf.session needs ssf.subject "subject" and a type whose subject is a user'
    );
    expect(
      validate([
        withMapping({
          event: CAEP_SESSION_REVOKED,
          subject: 'client',
          clientOnly: true,
          session: 'note',
        }),
      ]).join('\n')
    ).toContain(
      'ssf.session needs ssf.subject "subject" and a type whose subject is a user'
    );
  });

  // Without its token the SET would name the user alone, and a receiver would end
  // everything of theirs (#1736).
  it('keeps a token to a user event that always names it, as a string', () => {
    const problemsOf = (ssf: Omit<SsfEventMapping, 'event'>) =>
      validate([withMapping({ event: CAEP_SESSION_REVOKED, ...ssf })]).join(
        '\n'
      );
    expect(problemsOf({ token: 'label' })).toBe('');
    for (const token of ['missing', 'note'])
      expect(problemsOf({ token })).toContain(
        `ssf.token needs a required data.${token}`
      );
    expect(problemsOf({ token: 'rebound' })).toContain(
      'ssf.token: data.rebound is not a string'
    );
    expect(problemsOf({ token: 'label', session: 'note' })).toContain(
      'ssf.token and ssf.session name one subject each'
    );
    expect(
      problemsOf({ token: 'label', subject: 'client', clientOnly: true })
    ).toContain(
      'ssf.token needs ssf.subject "subject" and a type whose subject is a user'
    );
  });

  it('fails an initiating entity that the data may leave out, and one CAEP does not know', () => {
    const problemsOf = (
      initiatingEntity: SsfEventMapping['initiatingEntity']
    ) =>
      validate([
        withMapping({ event: CAEP_SESSION_REVOKED, initiatingEntity }),
      ]).join('\n');
    const map = { code_replay: 'policy', refresh_replay: 'system' } as const;
    expect(problemsOf({ data: 'outcome', map })).toBe('');
    expect(
      problemsOf({ data: 'outcome', map: { code_replay: 'policy' } })
    ).toContain(
      'the map must list every value of data.outcome: refresh_replay'
    );
    for (const data of ['missing', 'note', 'label'])
      expect(problemsOf({ data, map })).toContain(
        `ssf.initiatingEntity needs a required data.${data} with a closed set of values`
      );
    expect(
      problemsOf({
        data: 'outcome',
        map: { ...map, refresh_replay: 'client' as never },
      })
    ).toContain('ssf.initiatingEntity must be one of');
    expect(problemsOf('client' as never)).toContain(
      'ssf.initiatingEntity must be one of'
    );
  });

  it('fails a subject mapping for a type whose subject is not a user or a client', () => {
    expect(
      validate([securityType({ subject: 'api_key' })]).join('\n')
    ).toContain(
      'ssf.subject "subject" needs a type whose subject is a user or a client'
    );
  });

  it('passes every registered type', () => {
    expect(validate(EVENT_TYPES)).toEqual([]);
  });
});

describe('the mapping table of #540', () => {
  const eventOf = (type: string) =>
    ssfMappingOf(getEventType(type) as EventTypeDefinition)?.event;

  it('maps sign-out to CAEP session-revoked', () => {
    expect(eventOf('urn:qauth:event:user.signed_out:v1-rc.0')).toBe(
      CAEP_SESSION_REVOKED
    );
  });

  // A sign-out that ended one session names it beside the user (#675).
  it('names the ended session of a sign-out by its sid', () => {
    const signedOut = getEventType(
      'urn:qauth:event:user.signed_out:v1-rc.0'
    ) as EventTypeDefinition;
    expect(ssfMappingOf(signedOut)?.session).toBe('sid');
  });

  it('maps consent withdrawal to CAEP token-claims-change', () => {
    expect(eventOf('urn:qauth:event:consent.revoked:v1-rc.0')).toBe(
      CAEP_TOKEN_CLAIMS_CHANGE
    );
  });

  it('maps client secret, API key and wallet credential changes to CAEP credential-change', () => {
    for (const type of [
      'urn:qauth:event:client.secret_rotated:v1-rc.0',
      'urn:qauth:event:api_key.created:v1-rc.0',
      'urn:qauth:event:api_key.revoked:v1-rc.0',
      'urn:qauth:event:wallet.linked:v1-rc.0',
    ]) {
      expect(eventOf(type), type).toBe(CAEP_CREDENTIAL_CHANGE);
    }
  });

  it('maps a passkey or an authenticator app bound or removed to CAEP credential-change (#1064)', () => {
    const added = ssfMappingOf(
      getEventType(
        'urn:qauth:event:user.credential_added:v1-rc.0'
      ) as EventTypeDefinition
    );
    const removed = ssfMappingOf(
      getEventType(
        'urn:qauth:event:user.credential_removed:v1-rc.0'
      ) as EventTypeDefinition
    );
    const event = (data: Record<string, unknown>) => ({
      time: '2026-11-12T09:00:00.000Z',
      category: 'user' as const,
      actor: { type: 'user' as const, id: 'u-1' },
      data,
    });
    if (added === undefined || removed === undefined)
      throw new Error('no mapping');
    expect(added.event).toBe(CAEP_CREDENTIAL_CHANGE);
    expect(
      ssfEventMembers(
        added,
        event({ type: 'passkey', authenticator: 'platform' })
      )
    ).toMatchObject({
      credential_type: 'fido2-platform',
      change_type: 'create',
      initiating_entity: 'user',
    });
    expect(
      ssfEventMembers(
        added,
        event({ type: 'passkey', authenticator: 'roaming' })
      )
    ).toMatchObject({
      credential_type: 'fido2-roaming',
    });
    expect(
      ssfEventMembers(
        removed,
        event({ type: 'totp', authenticator: 'app', whileNew: true })
      )
    ).toMatchObject({
      credential_type: 'app',
      change_type: 'delete',
    });
    // An event recorded before #1064 carries no authenticator: it is not sent.
    expect(ssfEventMembers(added, event({ type: 'passkey' }))).toBeUndefined();
  });

  it('maps user disable and enable to RISC account-disabled and account-enabled (#748)', () => {
    expect(eventOf('urn:qauth:event:user.disabled:v1-rc.0')).toBe(
      RISC_ACCOUNT_DISABLED
    );
    expect(eventOf('urn:qauth:event:user.enabled:v1-rc.0')).toBe(
      RISC_ACCOUNT_ENABLED
    );
  });

  it("maps an admin's deletion of an account to RISC account-purged, and each session it ended to CAEP session-revoked (#681)", () => {
    expect(eventOf('urn:qauth:event:user.deleted:v1-rc.0')).toBe(
      RISC_ACCOUNT_PURGED
    );
    expect(
      STANDARD_SSF_EVENTS.find((event) => event.uri === RISC_ACCOUNT_PURGED)
    ).toMatchObject({
      name: 'account-purged',
      definedIn: 'RISC 1.0 §2.2',
      members: {},
    });
    const revoked = getEventType(
      'urn:qauth:event:user.session_revoked:v1-rc.0'
    );
    const mapping = revoked === undefined ? undefined : ssfMappingOf(revoked);
    if (mapping === undefined)
      throw new Error('user.session_revoked has no SSF mapping');
    const members = ssfEventMembers(mapping, {
      time: '2026-11-15T09:30:00.000Z',
      category: 'admin',
      actor: { type: 'user', id: '0192a000-0000-7000-8000-0000000000e3' },
      data: {
        sid: '0192a000-0000-7000-8000-0000000000e5',
        reason: 'account_deleted',
      },
    });
    expect(members).toMatchObject({
      reason_admin: {
        en: 'The account was deleted; every session it held was revoked.',
      },
      initiating_entity: 'admin',
    });
  });

  it('maps a replay that revokes a refresh family to CAEP session-revoked', () => {
    expect(eventOf('urn:qauth:event:token.family_revoked:v1-rc.0')).toBe(
      CAEP_SESSION_REVOKED
    );
  });

  it('maps the end of an Authority Tree and of a node of one to CAEP session-revoked, for every receiver of the person (#1736)', () => {
    for (const [name, subject] of [
      ['agent.tree_revoked', { session: 'treeId' }],
      ['agent.node_revoked', { token: 'jti' }],
    ] as const) {
      const mapping = registeredMapping(name);
      expect(mapping, name).toMatchObject({
        event: CAEP_SESSION_REVOKED,
        ...subject,
      });
      expect(mapping, name).not.toHaveProperty('clientOnly');
    }
  });

  it('has a message for every reason a tree ends for, but for an unknown one', () => {
    for (const reason of AGENT_END_REASONS) {
      const members = ssfEventMembers(registeredMapping('agent.tree_revoked'), {
        time: '2027-01-02T09:30:00Z',
        category: 'user',
        data: { treeId: 't-1', endedBy: 'system', reason },
      });
      if (reason === UNKNOWN_AGENT_END_REASON)
        expect(members).not.toHaveProperty('reason_admin');
      else
        expect(members, reason).toMatchObject({
          reason_admin: { en: expect.stringMatching(/^[A-Z].*\.$/) },
        });
    }
  });

  it('keeps a realm subject to a type with no subject, and never to one client', () => {
    const realmType = (ssf: SsfEventMapping) =>
      securityType({
        subject: undefined,
        data: z.strictObject({ command: z.string().describe('A command.') }),
        ssf,
      });
    expect(
      validate([realmType({ event: CAEP_SESSION_REVOKED, subject: 'realm' })])
    ).toEqual([]);
    expect(
      validate([
        realmType({
          event: CAEP_SESSION_REVOKED,
          subject: 'realm',
          clientOnly: true,
        }),
      ]).join('\n')
    ).toContain('an event about the realm goes to every stream of the realm');
    // A user's type cannot reach the whole realm by calling itself a realm event.
    expect(
      validate([
        securityType({
          data: z.strictObject({ command: z.string().describe('A command.') }),
          ssf: { event: CAEP_SESSION_REVOKED, subject: 'realm' },
        }),
      ]).join('\n')
    ).toContain('ssf.subject "realm" is for a type with no subject');
  });

  it('announces a break-glass use to every stream of the realm, naming the command', () => {
    const definition = getEventType(
      'urn:qauth:event:admin.break_glass_used:v1-rc.0'
    ) as EventTypeDefinition;
    expect(definition).toMatchObject({
      category: 'admin',
      severity: 'critical',
      security: true,
    });
    expect(ssfMappingOf(definition)).toMatchObject({
      event: QAUTH_BREAK_GLASS_USED,
      subject: 'realm',
      members: { command: { data: 'command' } },
    });
  });

  it('announces a host KEK rotation to every stream of the realm, naming both references and the operator (#1137)', () => {
    const definition = getEventType(
      'urn:qauth:event:key.kek_rotated:v1-rc.0'
    ) as EventTypeDefinition;
    expect(definition).toMatchObject({
      category: 'admin',
      severity: 'critical',
      security: true,
    });
    expect(ssfMappingOf(definition)).toEqual({
      event: QAUTH_KEK_ROTATED,
      subject: 'realm',
      members: {
        from_kek_ref: { data: 'fromKekRef' },
        to_kek_ref: { data: 'toKekRef' },
        operating_system_user: { data: 'operatingSystemUser' },
      },
    });
  });

  it('maps RFC 7009 revocation to a QAuth-defined, versioned event', () => {
    expect(eventOf('urn:qauth:event:token.revoked:v1-rc.0')).toBe(
      QAUTH_TOKEN_REVOKED
    );
    expect(QAUTH_TOKEN_REVOKED).toMatch(
      /^urn:qauth:[a-z:-]+:v[1-9][0-9]*(-rc\.(0|[1-9][0-9]*))?$/
    );
  });

  it('names the kid of an emergency key retirement', () => {
    const mapping = ssfMappingOf(
      getEventType(
        'urn:qauth:event:key.emergency_retired:v1-rc.0'
      ) as EventTypeDefinition
    );
    expect(mapping).toMatchObject({
      subject: 'key',
      members: { kid: { data: 'keyId' } },
    });
  });

  // Nothing about a QAuth-defined identifier is promised before QAuth 1.0.0
  // (ADR-018 §5). The release that ships 1.0.0 drops the suffix, and this test.
  it('keeps every QAuth-defined SSF event a release candidate until QAuth 1.0.0', () => {
    for (const event of QAUTH_SSF_EVENTS) {
      expect(event.uri).toMatch(QAUTH_SECEVENT_PATTERN);
      expect(
        QAUTH_SECEVENT_PATTERN.exec(event.uri)?.[3],
        event.uri
      ).toBeDefined();
    }
    // The one QAuth receives (#1658), which ADR-014 §7 names by an address.
    expect(QAUTH_AGENT_ACTION).toMatch(
      /^https:\/\/schemas\.qauth\.dev\/secevent\/[a-z-]+\/v[1-9][0-9]*-rc\.(0|[1-9][0-9]*)$/
    );
  });

  it('maps only to events that are listed, and lists every QAuth-defined one in use', () => {
    const listed = new Set(
      [...STANDARD_SSF_EVENTS, ...QAUTH_SSF_EVENTS].map((e) => e.uri)
    );
    const used = EVENT_TYPES.flatMap((definition) => {
      const mapping = ssfMappingOf(definition);
      return mapping === undefined ? [] : [mapping.event];
    });
    for (const uri of used) expect(listed).toContain(uri);
    for (const event of QAUTH_SSF_EVENTS) expect(used).toContain(event.uri);
  });
});

// #1890: who approved an admin operation is for the realm's admins alone.
describe('the approvals of an admin event', () => {
  const mapped = EVENT_TYPES.filter(
    (definition: EventTypeDefinition) =>
      typeof definition.ssf === 'object' &&
      Object.hasOwn(definition.data.shape, 'approvals')
  );

  it('are in the types it is about', () => {
    expect(mapped.map((definition) => definition.name).sort()).toEqual([
      'key.emergency_retired',
      'user.deleted',
      'user.enabled',
      'user.session_revoked',
    ]);
  });

  it('are named by no SSF mapping', () => {
    const naming = EVENT_TYPES.filter((definition: EventTypeDefinition) => {
      const mapping = ssfMappingOf(definition);
      return (
        mapping?.session === 'approvals' ||
        Object.values(mapping?.members ?? {}).some(
          (source) => 'data' in source && source.data === 'approvals'
        )
      );
    });
    expect(naming).toEqual([]);
  });
});

describe('ssfEventMembers', () => {
  const event = (overrides: Record<string, unknown> = {}) => ({
    time: '2026-10-30T09:30:00.900Z',
    category: 'user' as const,
    actor: { type: 'user' as const, id: 'u-1' },
    data: {},
    ...overrides,
  });

  it('adds event_timestamp, the event time in whole seconds, and initiating_entity', () => {
    expect(ssfEventMembers({ event: CAEP_SESSION_REVOKED }, event())).toEqual({
      event_timestamp: Math.floor(
        Date.parse('2026-10-30T09:30:00.900Z') / 1000
      ),
      initiating_entity: 'user',
    });
  });

  it('fills fixed members and members from data, through a map', () => {
    const mapping: SsfEventMapping = {
      event: CAEP_CREDENTIAL_CHANGE,
      members: {
        credential_type: { value: 'verifiable-credential' },
        change_type: {
          data: 'rebound',
          map: { true: 'update', false: 'create' },
        },
      },
    };
    expect(
      ssfEventMembers(mapping, event({ data: { rebound: true } }))
    ).toMatchObject({
      credential_type: 'verifiable-credential',
      change_type: 'update',
    });
    expect(
      ssfEventMembers(mapping, event({ data: { rebound: false } }))
    ).toMatchObject({
      change_type: 'create',
    });
  });

  it('leaves out a member whose data member is absent', () => {
    const members = ssfEventMembers(
      {
        event: QAUTH_TOKEN_REVOKED,
        members: { token_type_hint: { data: 'typeHint' } },
      },
      event()
    );
    expect(members).not.toHaveProperty('token_type_hint');
  });

  it('answers undefined when a required member cannot be filled', () => {
    expect(
      ssfEventMembers(
        {
          event: CAEP_CREDENTIAL_CHANGE,
          members: {
            credential_type: { value: 'password' },
            change_type: { data: 'missing' },
          },
        },
        event()
      )
    ).toBeUndefined();
  });

  it('lets a mapping fix initiating_entity', () => {
    expect(
      ssfEventMembers(
        { event: CAEP_SESSION_REVOKED, initiatingEntity: 'policy' },
        event()
      )
    ).toMatchObject({ initiating_entity: 'policy' });
  });

  it.each([
    ['user', 'user'],
    ['admin', 'admin'],
    ['client', 'system'],
    ['node', 'system'],
    ['system', 'system'],
  ])(
    'reads who ended an Authority Tree from the event, not from its actor: %s is %s (#1736)',
    (endedBy, initiating) => {
      expect(
        ssfEventMembers(
          registeredMapping('agent.tree_revoked'),
          event({ actor: { type: 'client', id: 'app' }, data: { endedBy } })
        )
      ).toMatchObject({ initiating_entity: initiating });
    }
  );

  const PERSON = {
    type: 'user' as const,
    id: '0192a000-0000-7000-8000-0000000000e3',
  };
  const OTHER = {
    type: 'user' as const,
    id: '0192a000-0000-7000-8000-0000000000e4',
  };

  it('reads initiating_entity from the actor and the subject, whatever the category (CAEP 1.0 §2, #1842)', () => {
    for (const category of ['user', 'admin'] as const) {
      // A person's deletion of their own account is an admin event no admin made (#692).
      expect(
        initiatingEntityOf({ category, actor: PERSON, subject: PERSON }),
        category
      ).toBe('user');
      expect(
        initiatingEntityOf({ category, actor: PERSON, subject: OTHER }),
        category
      ).toBe('admin');
      expect(
        initiatingEntityOf({
          category,
          actor: { type: 'operator_cli', id: 'root' },
          subject: OTHER,
        }),
        category
      ).toBe('admin');
      expect(
        initiatingEntityOf({
          category,
          actor: { type: 'system' },
          subject: OTHER,
        }),
        category
      ).toBe('system');
      expect(
        initiatingEntityOf({
          category,
          actor: { type: 'client', id: 'notes-app' },
          subject: OTHER,
        }),
        category
      ).toBeUndefined();
      expect(initiatingEntityOf({ category }), category).toBeUndefined();
    }
  });

  it('reads initiating_entity from the category where the event does not name both accounts', () => {
    const client = { type: 'client' as const, id: 'notes-app' };
    for (const event of [
      { actor: PERSON },
      { actor: PERSON, subject: client },
      { actor: { type: 'user' as const }, subject: OTHER },
    ]) {
      expect(initiatingEntityOf({ category: 'user', ...event })).toBe('user');
      expect(initiatingEntityOf({ category: 'admin', ...event })).toBe('admin');
    }
  });

  /** The `initiating_entity` a registered type's event is sent with. */
  const sentInitiator = (
    name: string,
    parties: Pick<EventEnvelope, 'actor' | 'subject'>,
    data: Record<string, unknown> = {}
  ) => {
    const definition = getEventType(`urn:qauth:event:${name}:v1-rc.0`);
    const mapping =
      definition === undefined ? undefined : ssfMappingOf(definition);
    if (definition === undefined || mapping === undefined)
      throw new Error(`${name} has no SSF mapping`);
    const members = ssfEventMembers(mapping, {
      time: '2026-12-30T09:30:00.000Z',
      category: definition.category,
      ...parties,
      data,
    });
    if (members === undefined) throw new Error(`${name} is not sent`);
    return members['initiating_entity'];
  };

  it.each([
    ['consent.revoked', {}],
    // An admin acting for the person with an act-chain token (#523).
    ['user.signed_out', {}],
    ['user.credential_removed', { type: 'passkey', authenticator: 'platform' }],
  ])(
    'sends %s as an admin’s on another account, and as the user’s on their own (#1842)',
    (name, data) => {
      expect(sentInitiator(name, { actor: PERSON, subject: OTHER }, data)).toBe(
        'admin'
      );
      expect(
        sentInitiator(name, { actor: PERSON, subject: PERSON }, data)
      ).toBe('user');
    }
  );

  it('sends user.unclaimed_ended as the user’s: its actor proved the mailbox and is no admin (#1842)', () => {
    expect(
      sentInitiator('user.unclaimed_ended', { actor: PERSON, subject: OTHER })
    ).toBe('user');
  });
});
