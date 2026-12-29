import { UPSTREAM_OIDC_TYPE_PATTERN } from '@qauth-labs/plugin-sdk';
import { describe, expect, it } from 'vitest';

import {
  idJagSubjectIssuer,
  idJagSubjectType,
  isIdJagSubjectType,
} from './id-jag-subject';

describe('an enterprise ID-JAG subject’s link type (#432)', () => {
  it('is oidc_ and the issuer identifier, read back whole', () => {
    for (const issuer of [
      'https://idp.example.com',
      'https://idp.example.com/',
      'https://login.example.com/tenant/v2.0',
      'http://localhost:8080',
    ]) {
      const type = idJagSubjectType(issuer);
      expect(type).toBe(`oidc_${issuer}`);
      expect(isIdJagSubjectType(type)).toBe(true);
      expect(idJagSubjectIssuer(type)).toBe(issuer);
    }
  });

  it('is never an upstream provider’s, a wallet’s or a first-party credential’s type', () => {
    for (const type of [
      'oidc_google',
      'oidc_corp_sso',
      'oidc_https',
      'password',
      'webauthn',
      'totp',
      'wallet',
      'did',
      'oidc_ftp://idp.example.com',
      'OIDC_https://idp.example.com',
    ]) {
      expect(isIdJagSubjectType(type), type).toBe(false);
      expect(idJagSubjectIssuer(type), type).toBeUndefined();
    }
  });

  it('cannot be taken by an upstream provider: no alias holds a colon', () => {
    expect(
      UPSTREAM_OIDC_TYPE_PATTERN.test('oidc_https://idp.example.com')
    ).toBe(false);
    expect(UPSTREAM_OIDC_TYPE_PATTERN.test('oidc_https')).toBe(true);
    expect(isIdJagSubjectType('oidc_https')).toBe(false);
  });
});
