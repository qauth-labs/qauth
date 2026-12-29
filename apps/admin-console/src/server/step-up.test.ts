import { describe, expect, it } from 'vitest';

import { returnPathOf } from './handler';
import { stepUpInputOf } from './step-up';

const REALM = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';

describe('the step-up function’s input', () => {
  it('is a start: an operation and its request, with an optional reason', () => {
    expect(
      stepUpInputOf({
        action: 'start',
        operation: 'clients.create',
        request: { path: { realmId: REALM }, body: { name: 'Billing' } },
        reason: 'A new client for billing',
        csrf: 'ignored here',
      })
    ).toEqual({
      action: 'start',
      operation: 'clients.create',
      request: { path: { realmId: REALM }, body: { name: 'Billing' } },
      reason: 'A new client for billing',
    });
  });

  it('or a continue, with the approval’s id', () => {
    expect(
      stepUpInputOf({
        action: 'continue',
        approvalId: 'b3d6a1c2-0000-4000-8000-000000000001',
      })
    ).toEqual({
      action: 'continue',
      approvalId: 'b3d6a1c2-0000-4000-8000-000000000001',
    });
  });

  it('is nothing else', () => {
    for (const value of [
      undefined,
      null,
      'start',
      { action: 'run' },
      { action: 'continue', approvalId: '../approvals' },
      { action: 'continue', approvalId: 'a'.repeat(65) },
      { action: 'start', operation: 'clients.create' },
      {
        action: 'start',
        operation: '../x',
        request: { path: { realmId: REALM } },
      },
      { action: 'start', operation: 'clients.create', request: { path: {} } },
      {
        action: 'start',
        operation: 'clients.create',
        request: { path: { realmId: 7 } },
      },
      {
        action: 'start',
        operation: 'clients.create',
        request: { path: { realmId: REALM }, headers: { 'if-match': 1 } },
      },
      {
        action: 'start',
        operation: 'clients.create',
        request: { path: { realmId: REALM } },
        reason: 'x'.repeat(501),
      },
    ]) {
      expect(stepUpInputOf(value), JSON.stringify(value)).toBeUndefined();
    }
  });
});

describe('where a new sign-in comes back to', () => {
  it('is a path of the console, else the start page', () => {
    expect(returnPathOf('/server-info?realm=x')).toBe('/server-info?realm=x');
    for (const value of [
      undefined,
      42,
      '',
      'server-info',
      '//attacker.example/',
      '/\\attacker.example',
      'https://attacker.example/',
      '/a b',
      `/${'a'.repeat(600)}`,
    ]) {
      expect(returnPathOf(value), String(value)).toBe('/');
    }
  });
});
