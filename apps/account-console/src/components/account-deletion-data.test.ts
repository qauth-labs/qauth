import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { SOURCE_CATALOG } from '@qauth-labs/ui/i18n';
import { describe, expect, it } from 'vitest';

import {
  accountDeleteInputOf,
  accountDeletionOf,
  DELETION_CONFIRMATION,
  isTypedConfirmation,
} from './account-deletion-data';

/**
 * What the account deletion page reads and sends (#692): the account API's
 * preview, as the contract states it, and the confirmation the person typed.
 */

const PREVIEW = {
  allowed: true,
  sessions: 3,
  consents: 2,
  credentials: 4,
  clients: 1,
  apiKeys: 5,
  agents: 3,
  activeAgents: 0,
};

describe('the preview of a deletion', () => {
  it('is read as the contract states it, and what the contract does not state is left out', () => {
    expect(
      accountDeletionOf({ ...PREVIEW, later: 'a member of a later version' })
    ).toEqual(PREVIEW);
  });

  it('is refused when a member is missing or is not what the contract states', () => {
    for (const member of Object.keys(PREVIEW)) {
      const { [member as keyof typeof PREVIEW]: _, ...rest } = PREVIEW;
      expect(accountDeletionOf(rest), member).toBeUndefined();
      expect(
        accountDeletionOf({ ...PREVIEW, [member]: '1' }),
        member
      ).toBeUndefined();
    }
    for (const sessions of [-1, 1.5, Number.NaN]) {
      expect(accountDeletionOf({ ...PREVIEW, sessions })).toBeUndefined();
    }
    for (const value of [null, undefined, [], 'preview']) {
      expect(accountDeletionOf(value)).toBeUndefined();
    }
  });
});

describe('the confirmation', () => {
  it('is the value the account API’s contract publishes', () => {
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
            DeletionRequest: {
              properties: { confirmation: { const: string } };
            };
          };
        };
      }
    ).components;
    expect(schemas.DeletionRequest.properties.confirmation.const).toBe(
      DELETION_CONFIRMATION
    );
  });

  it('is the action’s one input', () => {
    expect(
      accountDeleteInputOf({ confirmation: DELETION_CONFIRMATION })
    ).toEqual({
      confirmation: DELETION_CONFIRMATION,
    });
    for (const input of [
      {},
      { confirmation: 'delete' },
      { ...PREVIEW },
      null,
      'delete-account',
    ]) {
      expect(accountDeleteInputOf(input)).toBeUndefined();
    }
  });

  it('is typed as the word the page asks for, whatever its case and the spaces around it', () => {
    const word = SOURCE_CATALOG['account.deletion.form.word'].message;
    for (const typed of [word, word.toUpperCase(), ` ${word} `]) {
      expect(isTypedConfirmation(typed, word, 'en'), typed).toBe(true);
    }
    for (const typed of ['', ' ', 'delet', `${word} it`, null, undefined, 7]) {
      expect(isTypedConfirmation(typed, word, 'en'), String(typed)).toBe(false);
    }
    // A capital dotless I of Turkish, and a letter written as two characters.
    expect(isTypedConfirmation('SİL', 'sil', 'tr')).toBe(true);
    expect(isTypedConfirmation('lo\u0308schen', 'löschen', 'de')).toBe(true);
  });
});
