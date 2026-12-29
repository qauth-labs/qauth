import { describe, expect, it } from 'vitest';

import { type ImportPlan, renderPlan } from './plan-text';

/**
 * The plan's text as the CLI prints it (#532). The server's test of its own
 * renderer (`apps/auth-server/src/app/admin/imports/render.test.ts`) holds
 * this one to the same output for the same plans; these cases cover what a
 * terminal adds: no string of the plan drives it.
 */

/** An escape, a bell and a right-to-left override, written by code point. */
const ESC = String.fromCodePoint(0x1b);
const BEL = String.fromCodePoint(0x07);
const RLO = String.fromCodePoint(0x202e);

const plan = (
  key: string,
  realmId = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f'
): ImportPlan => ({
  realmId,
  baseVersion: 1,
  prune: true,
  digest: 'digest',
  class: 'security',
  effects: ['client_lifecycle'],
  permissions: ['clients.security'],
  scopes: ['qauth:admin:security'],
  approvalRequired: true,
  secretsToSet: ['mail.smtp.password'],
  warnings: [`The file names realm acme${ESC}[2J, not alpha.`],
  changes: [
    {
      section: 'clients',
      key,
      path: '',
      op: 'delete',
      before: { client_id: key, name: 'Old' },
      after: null,
      direction: 'tightening',
      class: 'security',
      effects: ['client_lifecycle'],
      permissions: ['clients.security'],
      scopes: ['qauth:admin:security'],
      secret: false,
      environmentBound: false,
      needsSecret: false,
    },
  ],
});

describe('renderPlan', () => {
  it('escapes a terminal escape, a line break and a reordering mark from the file', () => {
    const text = renderPlan(
      plan(`evil${ESC}]8;;https://x${BEL}\n  + forged${RLO}`)
    );
    for (const unsafe of [ESC, BEL, RLO]) expect(text).not.toContain(unsafe);
    expect(text).toContain(
      '  - evil\\u{001B}]8;;https://x\\u{0007}\\u{000A}  + forged\\u{202E}  [tightening; security: client_lifecycle]'
    );
    expect(text).toContain(
      'Warning: The file names realm acme\\u{001B}[2J, not alpha.'
    );
    expect(text.split('\n').filter((line) => line.startsWith('  +'))).toEqual(
      []
    );
  });

  it('lists a deleted item’s fields under it, and the secrets to set', () => {
    const text = renderPlan(plan('old'));
    expect(text).toContain(
      'Base: policies version 1; prune: yes, items the file leaves out are deleted'
    );
    expect(text).toContain('Effects: client_lifecycle');
    expect(text).toContain(
      '1 change: 0 loosening (marked !), 1 tightening, 0 neutral'
    );
    expect(text).toContain(
      'clients (1)\n  - old  [tightening; security: client_lifecycle]\n      client_id: "old"\n      name: "Old"'
    );
    expect(text).toContain(
      'Secrets to set on the realm itself: mail.smtp.password'
    );
    expect(text.endsWith('\n')).toBe(true);
  });
});
