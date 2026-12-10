import * as contract from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import { stepShortName } from './components/start-page';
import {
  INTERACTION_ID_PATTERN,
  isTraceId,
  TRACE_ID_MAX_LENGTH,
  TRACE_ID_PATTERN,
} from './contract';
import { QAUTH_COOKIE_PREFIX } from './server/cookies';
import { UI_PREFIX } from './server/handler';
import { INTERACTION_ID } from './testing/render';

/**
 * The app writes out the few names of the Interaction API contract its
 * server needs (`contract.ts`), so its bundle does not carry the contract
 * library. These tests hold each one equal to the contract.
 */
describe('the ceremony app names the contract as it is', () => {
  it('serves the ceremony page path of the contract', () => {
    expect(contract.CEREMONY_PAGE_PREFIX.startsWith(UI_PREFIX)).toBe(true);
    expect(contract.ceremonyPagePath('a'.repeat(43))).toBe(`/ui/interaction/${'a'.repeat(43)}`);
  });

  it('reads an interaction id as the ceremony page path does', () => {
    for (const id of [INTERACTION_ID, 'a'.repeat(43), '-_'.repeat(21) + 'Z']) {
      expect(INTERACTION_ID_PATTERN.test(id), id).toBe(true);
      expect(() => contract.ceremonyPagePath(id)).not.toThrow();
    }
    for (const id of ['a'.repeat(42), 'a'.repeat(44), `${'a'.repeat(42)}+`, `${'a'.repeat(42)}=`]) {
      expect(INTERACTION_ID_PATTERN.test(id), id).toBe(false);
      expect(() => contract.ceremonyPagePath(id)).toThrow();
    }
  });

  it('reads a trace id as the contract does', () => {
    const contractPattern = new RegExp(contract.TRACE_ID_PATTERN);
    for (let codePoint = 0; codePoint <= 0x2ff; codePoint += 1) {
      const character = String.fromCodePoint(codePoint);
      expect(TRACE_ID_PATTERN.test(character), `U+${codePoint.toString(16)}`).toBe(
        contractPattern.test(character)
      );
    }
    expect(TRACE_ID_MAX_LENGTH).toBe(contract.TRACE_ID_MAX_LENGTH);
    for (const value of [
      '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      'x'.repeat(128),
      'x'.repeat(129),
      '',
      'a b',
      '<b>',
      'a"b',
      '~!#;=?',
      'é',
      42,
      undefined,
    ]) {
      expect(isTraceId(value), String(value)).toBe(contract.isTraceId(value));
    }
  });

  it('refuses the contract’s flow cookie', () => {
    expect(contract.FLOW_COOKIE_NAME.startsWith(QAUTH_COOKIE_PREFIX)).toBe(true);
  });

  it('reads the step names of the contract', () => {
    expect(stepShortName(contract.stepUrn('identifier'))).toBe('identifier');
    expect(stepShortName(contract.stepUrn('password'))).toBe('password');
    expect(stepShortName('urn:qauth:ia:identifier:v1-rc.1')).toBe('unknown');
    expect(stepShortName('something else')).toBe('unknown');
  });
});
