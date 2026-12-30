import { describe, expect, it } from 'vitest';

import {
  NICKNAME_MAX_LENGTH,
  nicknameOf,
  passkeyOf,
  passkeyRemoveInputOf,
  passkeyRenameInputOf,
  PASSKEYS_PREVIEWS,
  passkeySetUpStartOf,
  passkeysOf,
} from './passkeys-data';

/** What the passkeys page reads of the account API, and what it sends (#686). */

const PASSKEY = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b',
  nickname: 'Phone',
  provider: 'Example Passkey Manager',
  backedUp: true,
  createdAt: '2026-10-02T09:30:00Z',
  lastUsedAt: null,
};

const METHODS = {
  password: { set: true, changedAt: null, minLength: 15, maxLength: 256 },
  passkeys: { count: 1, available: true },
};

describe('the passkeys the page reads', () => {
  it('keeps what the contract states, and only what the page shows', () => {
    expect(
      passkeysOf(
        { items: [{ ...PASSKEY, extra: 'x' }], nextCursor: null },
        METHODS
      )
    ).toEqual({
      items: [PASSKEY],
      more: false,
      available: true,
      passwordSet: true,
    });
    expect(passkeysOf({ items: [], nextCursor: 'next' }, METHODS)?.more).toBe(
      true
    );
    const unknownMaker = { ...PASSKEY, provider: undefined };
    expect(passkeyOf(unknownMaker)).toEqual({
      ...PASSKEY,
      provider: undefined,
    });
    expect(passkeyOf(unknownMaker)).not.toHaveProperty('provider');
  });

  it('reads nothing that is not what the contract states', () => {
    for (const passkey of [
      { ...PASSKEY, id: 'not-a-uuid' },
      { ...PASSKEY, nickname: '' },
      { ...PASSKEY, nickname: 'x'.repeat(NICKNAME_MAX_LENGTH + 1) },
      { ...PASSKEY, provider: '' },
      { ...PASSKEY, backedUp: 'yes' },
      { ...PASSKEY, createdAt: 'yesterday' },
      { ...PASSKEY, lastUsedAt: undefined },
    ]) {
      expect(passkeyOf(passkey)).toBeUndefined();
      expect(
        passkeysOf({ items: [passkey], nextCursor: null }, METHODS)
      ).toBeUndefined();
    }
    expect(
      passkeysOf({ items: [PASSKEY], nextCursor: 1 }, METHODS)
    ).toBeUndefined();
    expect(
      passkeysOf({ items: [PASSKEY], nextCursor: null }, {})
    ).toBeUndefined();
    expect(
      passkeysOf(
        { items: Array.from({ length: 101 }, () => PASSKEY), nextCursor: null },
        METHODS
      )
    ).toBeUndefined();
  });

  it('has previews the page can read', () => {
    for (const preview of Object.values(PASSKEYS_PREVIEWS)) {
      for (const passkey of preview.items)
        expect(passkeyOf(passkey)).toEqual(passkey);
    }
  });
});

describe('the names the page sends', () => {
  it('takes a trimmed name of one to 64 characters that the contract displays', () => {
    expect(nicknameOf('  Work phone ')).toBe('Work phone');
    expect(nicknameOf('Téléphone de Zoë')).toBe('Téléphone de Zoë');
    expect(nicknameOf('x'.repeat(64))).toBe('x'.repeat(64));
  });

  it('refuses an empty name, a long one, markup and characters that render as nothing', () => {
    for (const name of [
      '',
      '   ',
      'x'.repeat(65),
      '<b>Phone</b>',
      'Pho\u200Bne',
      'Line\nbreak',
      'Hangul\u3164filler',
      42,
      null,
    ]) {
      expect(nicknameOf(name)).toBeUndefined();
    }
  });
});

describe('the inputs of the page’s actions', () => {
  it('take a passkey’s id, and a rename its name, and nothing else', () => {
    expect(
      passkeyRenameInputOf({ passkeyId: PASSKEY.id, nickname: ' Laptop ' })
    ).toEqual({
      passkeyId: PASSKEY.id,
      nickname: 'Laptop',
    });
    expect(passkeyRemoveInputOf({ passkeyId: PASSKEY.id })).toEqual({
      passkeyId: PASSKEY.id,
    });
    expect(passkeyRenameInputOf({ passkeyId: PASSKEY.id })).toBeUndefined();
    expect(
      passkeyRenameInputOf({ passkeyId: '..', nickname: 'Laptop' })
    ).toBeUndefined();
    expect(
      passkeyRemoveInputOf({ passkeyId: PASSKEY.id, nickname: 'x' })
    ).toBeUndefined();
    expect(
      passkeyRemoveInputOf({ passkeyId: PASSKEY.id.toUpperCase() })
    ).toBeUndefined();
    expect(passkeyRemoveInputOf([PASSKEY.id])).toBeUndefined();
  });

  it('read the add action’s kept data back, and nothing else', () => {
    expect(
      passkeySetUpStartOf({ known: [PASSKEY.id], firstFactor: false })
    ).toEqual({
      known: [PASSKEY.id],
      firstFactor: false,
    });
    expect(
      passkeySetUpStartOf({ known: ['x'], firstFactor: false })
    ).toBeUndefined();
    expect(
      passkeySetUpStartOf({ known: [], firstFactor: 'yes' })
    ).toBeUndefined();
    expect(passkeySetUpStartOf(null)).toBeUndefined();
  });
});
