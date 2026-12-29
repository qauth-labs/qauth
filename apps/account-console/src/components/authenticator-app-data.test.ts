import { describe, expect, it } from 'vitest';

import {
  authenticatorAppOf,
  totpCodeOf,
  totpConfirmedOf,
  totpConfirmInputOf,
  totpSetUpOf,
} from './authenticator-app-data';
import {
  PREVIEW_RECOVERY_CODES,
  recoveryCodeSetOf,
  recoveryCodesOf,
  recoveryCodesText,
} from './recovery-codes-data';

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const QR = { size: 49, path: 'M4,4h7v1h-7zM12,4h1v1h-1z' };

describe('what the authenticator app page reads (#687)', () => {
  it('reads whether the account has an app from its sign-in methods', () => {
    expect(authenticatorAppOf({ totp: { enabled: true } })).toEqual({
      enabled: true,
    });
    expect(authenticatorAppOf({ totp: { enabled: 'yes' } })).toBeUndefined();
    expect(authenticatorAppOf(null)).toBeUndefined();
  });

  it('reads a set-up: its secret, its QR path and when it lapses, nothing else', () => {
    const expiresAt = '2026-12-21T09:40:00Z';
    expect(
      totpSetUpOf({ secret: SECRET, qr: QR, expiresAt, extra: 1 })
    ).toEqual({
      secret: SECRET,
      qr: QR,
      expiresAt,
    });
    expect(totpSetUpOf({ secret: SECRET, expiresAt })).toEqual({
      secret: SECRET,
      expiresAt,
    });
    for (const bad of [
      { secret: SECRET.toLowerCase(), expiresAt },
      { secret: SECRET.slice(1), expiresAt },
      { secret: SECRET, expiresAt: 'soon' },
      {
        secret: SECRET,
        expiresAt,
        qr: { size: 49, path: 'M4,4h7v1h-7z<script>' },
      },
      { secret: SECRET, expiresAt, qr: { size: 49, path: '' } },
      { secret: SECRET, expiresAt, qr: { size: 20, path: QR.path } },
      { secret: SECRET, expiresAt, qr: { size: 186, path: QR.path } },
      { secret: SECRET, expiresAt, qr: { size: 49.5, path: QR.path } },
    ]) {
      expect(totpSetUpOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it('takes a typed code with its spaces out, as six digits', () => {
    expect(totpCodeOf('123456')).toBe('123456');
    expect(totpCodeOf(' 123 456 ')).toBe('123456');
    for (const bad of ['12345', '1234567', '12345a', '١٢٣٤٥٦', 123456, null]) {
      expect(totpCodeOf(bad), String(bad)).toBeUndefined();
    }
  });

  it('takes the first code alone as the confirmation’s input', () => {
    expect(totpConfirmInputOf({ code: '123456' })).toEqual({ code: '123456' });
    for (const bad of [
      { code: '123 456' },
      { code: '12345' },
      { code: 123456 },
      { code: '123456', emailCode: '654321' },
      {},
      ['123456'],
      null,
    ]) {
      expect(totpConfirmInputOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it('reads a confirmation, with the first recovery codes when it answered them', () => {
    const enabledAt = '2026-12-21T09:31:00Z';
    expect(totpConfirmedOf({ enabledAt })).toEqual({ enabledAt });
    expect(
      totpConfirmedOf({ enabledAt, recoveryCodes: PREVIEW_RECOVERY_CODES })
    ).toEqual({
      enabledAt,
      recoveryCodes: PREVIEW_RECOVERY_CODES,
    });
    expect(
      totpConfirmedOf({
        enabledAt,
        recoveryCodes: { ...PREVIEW_RECOVERY_CODES, codes: [] },
      })
    ).toBeUndefined();
    expect(totpConfirmedOf({})).toBeUndefined();
  });
});

describe('what the recovery codes page reads (#687)', () => {
  it('reads a set of ten codes as the contract states them', () => {
    expect(recoveryCodeSetOf(PREVIEW_RECOVERY_CODES)).toEqual(
      PREVIEW_RECOVERY_CODES
    );
    const { codes, issuedAt } = PREVIEW_RECOVERY_CODES;
    for (const bad of [
      { codes: codes.slice(1), issuedAt },
      { codes: [...codes.slice(1), 'abcd-efgh-jklm-npqr'], issuedAt },
      { codes: [...codes.slice(1), 'ABCDEFGHJKLMNPQR'], issuedAt },
      { codes, issuedAt: null },
    ]) {
      expect(recoveryCodeSetOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it('reads how many codes are left, and whether the account has a second factor', () => {
    const methods = (count: number, enabled: boolean) => ({
      passkeys: { count, available: true },
      totp: { enabled },
    });
    expect(
      recoveryCodesOf({ remaining: 3, issuedAt: null }, methods(1, false))
    ).toEqual({
      remaining: 3,
      issuedAt: null,
      secondFactor: true,
    });
    expect(
      recoveryCodesOf({ remaining: 0, issuedAt: null }, methods(0, false))
    ).toMatchObject({
      secondFactor: false,
    });
    expect(
      recoveryCodesOf({ remaining: 0, issuedAt: null }, methods(0, true))
    ).toMatchObject({
      secondFactor: true,
    });
    for (const status of [
      { remaining: 11, issuedAt: null },
      { remaining: -1, issuedAt: null },
      { remaining: 1.5, issuedAt: null },
      { remaining: 1, issuedAt: 'yesterday' },
    ]) {
      expect(
        recoveryCodesOf(status, methods(1, true)),
        JSON.stringify(status)
      ).toBeUndefined();
    }
  });

  it('writes the codes one a line, for the file and the clipboard', () => {
    expect(recoveryCodesText(PREVIEW_RECOVERY_CODES).split('\n')).toEqual([
      ...PREVIEW_RECOVERY_CODES.codes,
      '',
    ]);
  });
});
