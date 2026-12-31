/**
 * Migration 0144 makes a linked wallet follow its account's address (#1853):
 * the two functions that change the address move the wallet row at the old one
 * too, and the rows that earlier changes left behind move once. What they do
 * is held by `migration-0144.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0144_wallet_follows_address';
const MIGRATION_IDX = 144;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** A migration's statements, split where drizzle-kit splits them, without comments. */
function statementsOf(tag: string): string[] {
  return readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), 'utf8')
    .split('--> statement-breakpoint')
    .map((chunk) =>
      chunk
        .split('\n')
        .filter((line) => !line.trim().startsWith('--'))
        .join('\n')
        .replace(/\s+/g, ' ')
        .trim()
    )
    .filter((statement) => statement !== '');
}

/** The one statement of `tag` that creates or replaces the function `name`, from its name on. */
function functionOf(tag: string, name: string): string {
  const found = statementsOf(tag).filter((statement) =>
    new RegExp(`^CREATE (OR REPLACE )?FUNCTION "${name}"`).test(statement)
  );
  expect(found, `${name} in ${tag}`).toHaveLength(1);
  return (found[0] ?? '').replace(/^CREATE (OR REPLACE )?FUNCTION /, '');
}

/** The part each function gained: the move of the wallet row at `from`. */
const walletMove = (to: string, from: string) =>
  `BEGIN UPDATE public."user_credentials" c SET "external_sub" = ${to}, "updated_at" = v_now WHERE c."realm_id" = p_realm_id AND c."user_id" = p_user_id AND c."provider_type" = 'wallet' AND c."external_sub" = ${from}; EXCEPTION WHEN unique_violation THEN NULL; -- Another wallet row holds the new address: this one stays. END; `;

describe('migration 0144 (a wallet follows its account’s address)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('gives the person’s change the move of the wallet row, and changes nothing else of it', () => {
    const name = 'users_change_own_password_identifier';
    const own = functionOf(MIGRATION_TAG, name);
    const move = walletMove('p_to', 'p_from');
    expect(own).toContain(move);
    expect(own.replace(move, '')).toBe(
      functionOf('0119_users_own_addresses', name)
    );
  });

  it('gives an admin’s change the same from the address the update replaced, and changes nothing else of it', () => {
    const name = 'users_change_password_identifier';
    const admin = functionOf(MIGRATION_TAG, name);
    const move = walletMove('p_identifier', 'v_from');
    expect(admin).toContain(move);
    expect(
      admin
        .replace(move, '')
        .replace('v_from text; ', '')
        .replace('before."external_sub", ', '')
        .replace('v_from, ', '')
    ).toBe(functionOf('0138_users_claimed_at', name));
  });

  it('runs both as the owner with a pinned search path, for the roles that ran them before', () => {
    for (const [name, signature, roles] of [
      [
        'users_change_own_password_identifier',
        '(uuid, uuid, varchar, varchar)',
        ['api'],
      ],
      ['users_change_password_identifier', '(uuid, uuid, varchar)', ['admin']],
    ] as const) {
      expect(functionOf(MIGRATION_TAG, name), name).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      expect(FUNCTION_GRANTS[`"${name}"${signature}`], name).toEqual(roles);
    }
    expect(statements.join(' ')).not.toMatch(/\b(DROP|GRANT|REVOKE)\b/);
  });

  it('locks the table against writes before it moves a row', () => {
    expect(statements).toHaveLength(5);
    expect(statements[2]).toBe(
      'LOCK TABLE "user_credentials" IN SHARE ROW EXCLUSIVE MODE;'
    );
  });
});
