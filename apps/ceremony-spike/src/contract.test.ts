import * as contract from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import {
  CEREMONY_PAGE_PREFIX,
  FLOW_COOKIE_NAME,
  IDENTIFIER_STEP,
  INTERACTION_API_PREFIX,
  INTERACTION_ID_PATTERN,
  PASSWORD_STEP,
  QAUTH_COOKIE_PREFIX,
  stepUrn,
} from './contract';

describe('the spike names the contract as it is', () => {
  it('uses the contract paths and cookie', () => {
    expect(INTERACTION_API_PREFIX).toBe(contract.INTERACTION_API_PREFIX);
    expect(CEREMONY_PAGE_PREFIX).toBe(contract.CEREMONY_PAGE_PREFIX);
    expect(FLOW_COOKIE_NAME).toBe(contract.FLOW_COOKIE_NAME);
    expect(contract.FLOW_COOKIE_NAME.startsWith(QAUTH_COOKIE_PREFIX)).toBe(
      true
    );
  });

  it('writes step names as the contract does', () => {
    expect(stepUrn('identifier')).toBe(contract.stepUrn('identifier'));
    expect(IDENTIFIER_STEP).toBe(contract.stepUrn('identifier'));
    expect(PASSWORD_STEP).toBe(contract.stepUrn('password'));
  });

  it('reads an interaction id as the ceremony page path does', () => {
    const id = 'a'.repeat(43);
    expect(INTERACTION_ID_PATTERN.test(id)).toBe(true);
    expect(contract.ceremonyPagePath(id)).toBe(`${CEREMONY_PAGE_PREFIX}${id}`);
    expect(INTERACTION_ID_PATTERN.test('a'.repeat(42))).toBe(false);
    expect(() => contract.ceremonyPagePath('a'.repeat(42))).toThrow();
  });
});
