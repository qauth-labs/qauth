import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  SECURITY_LOG_CREDENTIALS,
  SECURITY_LOG_KINDS,
  SECURITY_LOG_PREVIEWS,
  securityLogOf,
  securityLogReportInputOf,
} from './security-log-data';

/**
 * The security log as the page reads it from the account API's answer
 * (#689): only what the contract states, the newest first, with the cursor
 * of the next page; and the one input of a report.
 */

const A = '0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a';
const B = '6a5b4c3d-2e1f-4a0b-9c8d-7e6f5a4b3c2d';

const item = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  kind: 'signed_in',
  occurredAt: '2026-12-21T08:14:05Z',
  initiator: 'user',
  delegated: false,
  reportable: true,
  ...extra,
});

describe('the closed lists of the security log', () => {
  // The OpenAPI document the account API's contract publishes (`contract-export`).
  const { schemas } = (
    JSON.parse(
      readFileSync(
        join(
          import.meta.dirname,
          '../../../docs-site/public/account/v1-rc.1/openapi.json'
        ),
        'utf8'
      )
    ) as {
      components: {
        schemas: {
          SecurityLogKind: { enum: string[] };
          SecurityLogEntry: {
            properties: { credentialType: { enum: string[] } };
          };
        };
      };
    }
  ).components;

  it('are the published contract’s kinds, in its order', () => {
    expect(SECURITY_LOG_KINDS).toEqual(schemas.SecurityLogKind.enum);
  });

  it('are the published contract’s credentials', () => {
    expect(SECURITY_LOG_CREDENTIALS).toEqual(
      schemas.SecurityLogEntry.properties.credentialType.enum
    );
  });
});

describe('securityLogOf', () => {
  it('reads each entry with what the event recorded, and the next page’s cursor', () => {
    expect(
      securityLogOf({
        items: [
          item(A, {
            kind: 'new_device',
            device: { label: 'Safari on iPhone' },
            location: { country: 'JP', region: 'Tokyo', city: 'Shibuya' },
          }),
          item(B, {
            kind: 'credential_added',
            occurredAt: '2026-12-18T22:07:45.250Z',
            initiator: 'admin',
            delegated: true,
            reportable: false,
            client: {
              client_id: 'https://notes.example.com',
              client_name: 'Example Notes',
            },
            credentialType: 'passkey',
          }),
        ],
        nextCursor: 'eyJ0IjoxNzkxOTcxOTIwMDAwfQ',
      })
    ).toEqual({
      items: [
        {
          id: A,
          kind: 'new_device',
          occurredAt: '2026-12-21T08:14:05Z',
          initiator: 'user',
          delegated: false,
          reportable: true,
          device: 'Safari on iPhone',
          location: { country: 'JP', region: 'Tokyo', city: 'Shibuya' },
        },
        {
          id: B,
          kind: 'credential_added',
          occurredAt: '2026-12-18T22:07:45.250Z',
          initiator: 'admin',
          delegated: true,
          reportable: false,
          client: { id: 'https://notes.example.com', name: 'Example Notes' },
          credentialType: 'passkey',
        },
      ],
      nextCursor: 'eyJ0IjoxNzkxOTcxOTIwMDAwfQ',
    });
  });

  it('keeps nothing it does not show, such as a member the contract does not name', () => {
    const log = securityLogOf({
      items: [
        item(A, {
          ipAddress: '203.0.113.7',
          device: { label: 'Edge', ip: '203.0.113.7' },
        }),
      ],
      nextCursor: null,
    });
    expect(JSON.stringify(log)).not.toContain('203.0.113.7');
    expect(log?.items[0]).toEqual({ ...item(A), device: 'Edge' });
  });

  it('reads an AI agent’s new grant on a consent alone, and only when it is said (#1688)', () => {
    const read = (fields: Record<string, unknown>) =>
      securityLogOf({ items: [item(A, fields)], nextCursor: null })?.items[0];

    expect(read({ kind: 'consent_granted', newAgentGrant: true })).toEqual({
      ...item(A),
      kind: 'consent_granted',
      newAgentGrant: true,
    });
    for (const fields of [
      { kind: 'consent_granted' },
      { kind: 'consent_granted', newAgentGrant: false },
      { kind: 'consent_granted', newAgentGrant: 'yes' },
      { kind: 'signed_in', newAgentGrant: true },
    ]) {
      expect(read(fields)).toEqual({ ...item(A), kind: fields.kind });
    }
  });

  it('reads an app without a name, and an empty last page', () => {
    expect(
      securityLogOf({
        items: [
          item(A, {
            kind: 'consent_granted',
            client: { client_id: 'cli-tool' },
          }),
        ],
        nextCursor: null,
      })?.items[0]?.client
    ).toEqual({ id: 'cli-tool' });
    expect(securityLogOf({ items: [], nextCursor: null })).toEqual({
      items: [],
      nextCursor: null,
    });
  });

  it('keeps a sign-in whose app has an id the contract would refuse, and every other entry', () => {
    const log = securityLogOf({
      items: [
        item(A, {
          client: {
            client_id: 'https://app.example/c?x=\\',
            client_name: 'An app',
          },
        }),
        item(B, { client: { client_id: 'https://app.example/c?x=\\' } }),
        item('0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1b', {
          device: { label: '' },
          location: {},
        }),
      ],
      nextCursor: null,
    });

    expect(log).toEqual({
      items: [
        { ...item(A), client: { name: 'An app' } },
        { ...item(B), client: {} },
        item('0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1b'),
      ],
      nextCursor: null,
    });
  });

  it('leaves out the part of an entry the contract would refuse', () => {
    for (const [part, kept] of [
      [{ device: { label: 'x'.repeat(97) } }, {}],
      [{ location: { country: 'de' } }, {}],
      [{ location: { country: 'DE', city: 'x'.repeat(65) } }, {}],
      [{ client: { client_id: 'a b' } }, { client: {} }],
      [
        { client: { client_id: 'app', client_name: '' } },
        { client: { id: 'app' } },
      ],
    ]) {
      expect(
        securityLogOf({ items: [item(A, part)], nextCursor: null })?.items
      ).toEqual([{ ...item(A), ...kept }]);
    }
  });

  it('counts an entry it cannot read, and keeps the others', () => {
    expect(
      securityLogOf({
        items: [item(A), item(B, { kind: 'unknown_kind' })],
        nextCursor: null,
      })
    ).toEqual({ items: [item(A)], unreadable: 1, nextCursor: null });
  });

  it('refuses an answer the contract would not give, whole', () => {
    for (const bad of [
      null,
      [],
      { items: [] },
      { items: [], nextCursor: 'not a cursor' },
      { items: [item('A')], nextCursor: null },
      { items: [item(A.toUpperCase())], nextCursor: null },
      { items: [item(A, { kind: 'signed_out' })], nextCursor: null },
      {
        items: [item(A, { occurredAt: '2026-12-21T09:14:05+01:00' })],
        nextCursor: null,
      },
      { items: [item(A, { occurredAt: 'yesterday' })], nextCursor: null },
      { items: [item(A, { initiator: 'agent' })], nextCursor: null },
      { items: [item(A, { delegated: 'no' })], nextCursor: null },
      { items: [item(A, { reportable: undefined })], nextCursor: null },
      // A credential's change names its credential, and only a known one.
      { items: [item(A, { kind: 'credential_removed' })], nextCursor: null },
      { items: [item(A, { credentialType: 'sms' })], nextCursor: null },
      { items: Array.from({ length: 201 }, () => item(A)), nextCursor: null },
    ]) {
      expect(
        securityLogOf(bad),
        JSON.stringify(bad)?.slice(0, 120)
      ).toBeUndefined();
    }
  });
});

describe('the previews of the checks’ build', () => {
  it('are each what the page reads from the API', () => {
    for (const [name, view] of Object.entries(SECURITY_LOG_PREVIEWS)) {
      const answer = {
        items: view.log.items.map((entry) => ({
          id: entry.id,
          kind: entry.kind,
          occurredAt: entry.occurredAt,
          initiator: entry.initiator,
          delegated: entry.delegated,
          reportable: entry.reportable,
          ...(entry.device === undefined
            ? {}
            : { device: { label: entry.device } }),
          ...('location' in entry ? { location: entry.location } : {}),
          ...('credentialType' in entry
            ? { credentialType: entry.credentialType }
            : {}),
        })),
        nextCursor: view.log.nextCursor,
      };
      expect(securityLogOf(answer), name).toEqual(view.log);
    }
  });
});

describe('securityLogReportInputOf', () => {
  it('takes an entry’s id and nothing else', () => {
    expect(securityLogReportInputOf({ entryId: A })).toEqual({ entryId: A });
    for (const bad of [
      undefined,
      A,
      {},
      { entryId: A.toUpperCase() },
      { entryId: '../sessions/end-all' },
      { entryId: A, reason: 'not me' },
      { id: A },
    ]) {
      expect(
        securityLogReportInputOf(bad),
        JSON.stringify(bad)
      ).toBeUndefined();
    }
  });
});
