import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { UpdateOAuthClient } from '../../types/repository';
import type { DbClient } from '../db';
import { createOAuthClientsRepository } from './oauth-clients.repository';

/**
 * SQL-shape tests for `upsertCimdClient`, so the property below is pinned on a
 * machine with no Docker daemon. The container-backed suite
 * (`repositories.integration.test.ts`) proves the behaviour against Postgres.
 */

/** An insert that returns the row it wrote: the client answers it with one row of no values. */
const INSERT_RETURNING = /^insert\b[\s\S]*\breturning\b/i;

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records queries instead of running them. */
function createRecordingDb(): { db: DbClient; queries: CapturedQuery[] } {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      queries.push({ text, values: params });
      const rows = INSERT_RETURNING.test(text) ? [[]] : [];
      return Promise.resolve({
        rows,
        rowCount: rows.length,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

const CIMD_ROW = {
  realmId: '11111111-1111-1111-1111-111111111111',
  clientId: 'https://app.example.com/client.json',
  clientSecretHash: 'sentinel-hash',
  name: 'Example',
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'none' as const,
  enabled: true,
};

// Regression (ANT-2026-SSI34ODQ): the resolver reads the row, fetches the
// client's own metadata document — for as long as the client's host makes it
// take — and only then upserts. The conflict set wrote `enabled` from that
// earlier read, so an operator's `enabled = false` committed during the fetch
// was overwritten with the stale `true`.
describe('createOAuthClientsRepository.upsertCimdClient', () => {
  it('can only narrow `enabled` on conflict: the live row AND the new value', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).upsertCimdClient(CIMD_ROW);

    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    const conflictSet = sql.slice(
      sql.indexOf('on conflict'),
      sql.indexOf('returning')
    );
    expect(conflictSet).toContain(
      '"enabled" = "oauth_clients"."enabled" and excluded.enabled'
    );
  });

  // Regression (ANT-2026-O8U3P920): only an operator-provisioned client gets
  // automatic error redirects. A CIMD document's host chooses its redirect
  // URIs, so neither a new row nor a refreshed one may carry the marker.
  it('never writes `provisioned_by_operator = true`, on insert or on conflict', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).upsertCimdClient({
      ...CIMD_ROW,
      provisionedByOperator: true,
    });

    expect(queries).toHaveLength(1);
    const { text, values } = defined(queries[0]);
    const sql = text.toLowerCase();
    const conflictAt = sql.indexOf('on conflict');
    const conflictSet = sql.slice(conflictAt, sql.indexOf('returning'));
    const inConflict = /"provisioned_by_operator" = \$(\d+)/.exec(conflictSet);
    expect(inConflict).not.toBeNull();
    expect(values[Number(inConflict?.[1]) - 1]).toBe(false);

    // The INSERT column list and its VALUES tuple, in order.
    const columns = sql
      .slice(sql.indexOf('(') + 1, sql.indexOf(')'))
      .split(',')
      .map((c) => c.trim());
    const tuple = sql.slice(
      sql.indexOf('values (') + 'values ('.length,
      conflictAt
    );
    const placeholders = tuple
      .slice(0, tuple.indexOf(')'))
      .split(',')
      .map((p) => p.trim());
    const at = columns.indexOf('"provisioned_by_operator"');
    expect(at).toBeGreaterThanOrEqual(0);
    const placeholder = /^\$(\d+)$/.exec(defined(placeholders[at]));
    expect(placeholder).not.toBeNull();
    expect(values[Number(placeholder?.[1]) - 1]).toBe(false);
  });

  // Regression (ANT-2026-DR5XI3LV): a suspension is operator state. The
  // statement must not name it at all, so a re-resolution can neither clear
  // it nor race an operator who is setting it.
  it('never names `suspended` or `suspended_at`', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).upsertCimdClient(CIMD_ROW);

    const sql = defined(queries[0]).text.toLowerCase();
    const conflictAt = sql.indexOf('on conflict');
    const conflictSet = sql.slice(conflictAt, sql.indexOf('returning'));
    expect(conflictSet).not.toContain('"suspended"');
    expect(conflictSet).not.toContain('"suspended_at"');

    // On insert the columns take their defaults (false / NULL), never a value
    // the caller passed.
    const columns = sql
      .slice(sql.indexOf('(') + 1, sql.indexOf(')'))
      .split(',')
      .map((c) => c.trim());
    const tuple = sql.slice(
      sql.indexOf('values (') + 'values ('.length,
      conflictAt
    );
    const placeholders = tuple
      .slice(0, tuple.indexOf(')'))
      .split(',')
      .map((p) => p.trim());
    expect(placeholders[columns.indexOf('"suspended"')]).toBe('default');
    expect(placeholders[columns.indexOf('"suspended_at"')]).toBe('default');
  });

  // #956: the scopes `client_credentials` may issue a CIMD client are the
  // operator's grant. A resolution writes none on a new row, whatever the
  // caller passed, and leaves the grant's list on an existing one.
  it('writes NULL for `client_credentials_scopes` on insert and never names it on conflict', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).upsertCimdClient({
      ...CIMD_ROW,
      clientCredentialsScopes: ['notes:read'],
    });

    expect(queries).toHaveLength(1);
    expect(
      insertedValues(defined(queries[0])).get('"client_credentials_scopes"')
    ).toBeNull();
    const sql = defined(queries[0]).text.toLowerCase();
    const conflictSet = sql.slice(
      sql.indexOf('on conflict'),
      sql.indexOf('returning')
    );
    expect(conflictSet).not.toContain('"client_credentials_scopes"');
    expect(conflictSet).not.toContain('"scopes"');
    expect(conflictSet).not.toContain('"audience"');
  });
});

/** The INSERT's column list and the parameter each column takes (`default` for none). */
function insertedValues(query: CapturedQuery): Map<string, unknown> {
  const sql = query.text.toLowerCase();
  const columns = sql
    .slice(sql.indexOf('(') + 1, sql.indexOf(')'))
    .split(',')
    .map((c) => c.trim());
  const tupleStart = sql.indexOf('values (') + 'values ('.length;
  const placeholders = sql
    .slice(tupleStart, sql.indexOf(')', tupleStart))
    .split(',')
    .map((p) => p.trim());
  return new Map(
    columns.map((column, i) => {
      const placeholder = /^\$(\d+)$/.exec(defined(placeholders[i]));
      return [
        column,
        placeholder
          ? query.values[Number(placeholder[1]) - 1]
          : placeholders[i],
      ];
    })
  );
}

// The hosted flows are operator-set the same way (#640, ADR-017 Decision 8).
const FIRST_PARTY_COLUMNS = [
  '"first_party_profile"',
  '"first_party_policy"',
  '"first_party_reason"',
  '"hosted_flows"',
  '"registration_challenge"',
  // #656: and the management API's allowlist (ADR-017 Decision 12).
  '"management_api_access"',
] as const;

/** What a caller might try to pass: a profile with its policy and reason, and a hosted flow. */
const FLAGGED = {
  firstPartyProfile: 'native_backend' as const,
  firstPartyPolicy: { flows: ['login'] },
  firstPartyReason: 'Our own app',
  hostedFlows: ['register'],
  registrationChallenge: true,
  managementApiAccess: true,
};

// #631 (ADR-017 Decision 2): first-partyness is operator-set. The paths that
// go through the repository (dynamic registration, the developer API, the
// server's own system client, CIMD materialisation) write no profile, policy
// or reason, whatever the caller passed.
describe('the repository writes no first-party profile (#631)', () => {
  it('create writes NULL for the first-party columns and the hosted flows', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).create({ ...CIMD_ROW, ...FLAGGED });

    expect(queries).toHaveLength(1);
    const inserted = insertedValues(defined(queries[0]));
    for (const column of FIRST_PARTY_COLUMNS) {
      expect(inserted.get(column), column).toBeNull();
    }
  });

  it('update never names them, whatever the caller passed at run time', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db)
      .update(CIMD_ROW.realmId, '22222222-2222-2222-2222-222222222222', {
        name: 'Renamed',
        ...(FLAGGED as unknown as UpdateOAuthClient),
      })
      .catch(() => undefined);

    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    const set = sql.slice(sql.indexOf(' set '), sql.indexOf(' where '));
    expect(set).toContain('"name"');
    for (const column of FIRST_PARTY_COLUMNS) {
      expect(set, column).not.toContain(column);
    }
  });

  it('upsertCimdClient writes NULL on insert and never names them on conflict', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).upsertCimdClient({
      ...CIMD_ROW,
      ...FLAGGED,
    });

    expect(queries).toHaveLength(1);
    const inserted = insertedValues(defined(queries[0]));
    for (const column of FIRST_PARTY_COLUMNS) {
      expect(inserted.get(column), column).toBeNull();
    }
    const sql = defined(queries[0]).text.toLowerCase();
    const conflictSet = sql.slice(
      sql.indexOf('on conflict'),
      sql.indexOf('returning')
    );
    for (const column of FIRST_PARTY_COLUMNS) {
      expect(conflictSet, column).not.toContain(column);
    }
  });
});

describe('createOAuthClientsRepository.updateByImport (#531)', () => {
  it('writes the realm-file columns and drops the secret, the owner and the suspension', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db)
      .updateByImport(
        CIMD_ROW.realmId,
        '22222222-2222-2222-2222-222222222222',
        {
          name: 'Renamed',
          audience: ['https://api.example.com'],
          hostedFlows: ['register'],
          managementApiAccess: true,
          ...({
            clientSecretHash: 'other-hash',
            developerId: '33333333-3333-3333-3333-333333333333',
            suspended: true,
            enabled: false,
            provisionedByOperator: false,
          } as object),
        }
      )
      .catch(() => undefined);

    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    const set = sql.slice(sql.indexOf(' set '), sql.indexOf(' where '));
    for (const column of [
      '"name"',
      '"audience"',
      '"hosted_flows"',
      '"management_api_access"',
      '"updated_at"',
    ]) {
      expect(set, column).toContain(column);
    }
    for (const column of [
      'client_secret_hash',
      'developer_id',
      '"suspended"',
      '"enabled"',
      'provisioned_by_operator',
    ]) {
      expect(set, column).not.toContain(column);
    }
    expect(sql).toContain('"realm_id" = $');
  });
});

// ANT-2026-DR5XI3LV: application code writes clients through `update`, and
// `UpdateOAuthClient` has no `suspended` / `suspendedAt`, so no route can set
// or lift a suspension, even by mistake. Pinned at compile time.
describe('UpdateOAuthClient', () => {
  it('cannot carry a suspension', () => {
    // @ts-expect-error -- `suspended` is operator state, not an update field.
    const lift: UpdateOAuthClient = { suspended: false };
    // @ts-expect-error -- nor is the time it began.
    const clear: UpdateOAuthClient = { suspendedAt: null };
    const owner: UpdateOAuthClient = { enabled: true };
    expect([lift, clear, owner]).toHaveLength(3);
  });

  // #593: only an admin sets the domain a screen shows first for a client.
  it('cannot carry a verified domain', () => {
    // @ts-expect-error -- `verifiedDomain` is admin state, not an update field.
    const verify: UpdateOAuthClient = { verifiedDomain: 'app.example.com' };
    // @ts-expect-error -- nor can an update clear it.
    const unverify: UpdateOAuthClient = { verifiedDomain: null };
    expect([verify, unverify]).toHaveLength(2);
  });

  // #631: only the operator sets a client's first-party profile.
  it('cannot carry a first-party profile, policy or reason', () => {
    // @ts-expect-error -- `firstPartyProfile` is operator state, not an update field.
    const flag: UpdateOAuthClient = { firstPartyProfile: 'web_redirect' };
    // @ts-expect-error -- nor can an update remove it.
    const unflag: UpdateOAuthClient = { firstPartyProfile: null };
    const policy: UpdateOAuthClient = {
      // @ts-expect-error -- nor write its policy.
      firstPartyPolicy: { flows: ['register'] },
    };
    // @ts-expect-error -- nor its reason.
    const reason: UpdateOAuthClient = { firstPartyReason: 'ours' };
    expect([flag, unflag, policy, reason]).toHaveLength(4);
  });

  // #640: only the operator lets a client start registration.
  it('cannot carry hosted flows', () => {
    // @ts-expect-error -- `hostedFlows` is operator state, not an update field.
    const allow: UpdateOAuthClient = { hostedFlows: ['register'] };
    // @ts-expect-error -- nor can an update clear it.
    const clear: UpdateOAuthClient = { hostedFlows: null };
    expect([allow, clear]).toHaveLength(2);
  });

  // #643: only the operator sets or lifts a client's registration challenge.
  it('cannot carry the registration challenge', () => {
    // @ts-expect-error -- `registrationChallenge` is operator state, not an update field.
    const lift: UpdateOAuthClient = { registrationChallenge: false };
    // @ts-expect-error -- nor can an update set it.
    const set: UpdateOAuthClient = { registrationChallenge: true };
    expect([lift, set]).toHaveLength(2);
  });

  // #656: only the operator lists a client on the management API's allowlist.
  it('cannot carry the management API allowlist', () => {
    // @ts-expect-error -- `managementApiAccess` is operator state, not an update field.
    const list: UpdateOAuthClient = { managementApiAccess: true };
    // @ts-expect-error -- nor can an update take a client off it.
    const unlist: UpdateOAuthClient = { managementApiAccess: null };
    expect([list, unlist]).toHaveLength(2);
  });
});

// #914: the scan behind the listing command and the boot warning reads only,
// a keyset page at a time in primary-key order, with the realm's name.
describe('createOAuthClientsRepository.findUnshowableRedirectUris', () => {
  it('reads a page of every realm by id, joined to the realm, and writes nothing', async () => {
    const { db, queries } = createRecordingDb();

    const scan =
      await createOAuthClientsRepository(db).findUnshowableRedirectUris();

    expect(scan).toEqual({ clients: [], scanned: 0, complete: true });
    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    expect(sql.startsWith('select ')).toBe(true);
    expect(sql).toContain(
      'inner join "realms" on "realms"."id" = "oauth_clients"."realm_id"'
    );
    expect(sql).toContain('order by "oauth_clients"."id" asc');
    expect(sql).not.toContain(' where ');
    expect(queries[0]?.values).toEqual([500]);
  });

  it('narrows to one realm when asked', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).findUnshowableRedirectUris({
      realmId: CIMD_ROW.realmId,
    });

    const sql = defined(queries[0]).text.toLowerCase();
    expect(sql).toContain('where "oauth_clients"."realm_id" = $1');
    expect(queries[0]?.values).toEqual([CIMD_ROW.realmId, 500]);
  });

  it('reads nothing once its deadline has passed', async () => {
    const { db, queries } = createRecordingDb();

    const scan = await createOAuthClientsRepository(
      db
    ).findUnshowableRedirectUris({
      deadline: Date.now() - 1,
    });

    expect(scan).toEqual({ clients: [], scanned: 0, complete: false });
    expect(queries).toHaveLength(0);
  });
});

// #664 (ADR-017 Decision 2): the boot warning's read of the clients whose
// operator switched PKCE off, every realm's, bounded and read only.
describe('createOAuthClientsRepository.findPkceWaivingClients', () => {
  it('reads native_backend clients whose policy says pkce_required false, joined to the realm, bounded', async () => {
    const { db, queries } = createRecordingDb();

    const found =
      await createOAuthClientsRepository(db).findPkceWaivingClients(51);

    expect(found).toEqual([]);
    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    expect(sql.startsWith('select ')).toBe(true);
    expect(sql).toContain(
      'inner join "realms" on "realms"."id" = "oauth_clients"."realm_id"'
    );
    expect(sql).toContain(
      `"oauth_clients"."first_party_policy" -> 'pkce_required' = 'false'::jsonb`
    );
    expect(sql).toContain(
      'order by "realms"."name" asc, "oauth_clients"."client_id" asc'
    );
    expect(queries[0]?.values).toEqual(['native_backend', 51]);
  });
});

// #1660, #1673 (ADR-014): the boot warnings' read of the agent clients, every
// realm's, bounded and read only.
describe('createOAuthClientsRepository.findAgentClients', () => {
  it('reads the settings the Authority Tree judges, of agent clients alone, those with a mode first, bounded', async () => {
    const { db, queries } = createRecordingDb();

    const found = await createOAuthClientsRepository(db).findAgentClients(1001);

    expect(found).toEqual([]);
    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    expect(sql).toBe(
      'select "realms"."name", "oauth_clients"."client_id", "oauth_clients"."is_agent", "oauth_clients"."max_agent_mode", "oauth_clients"."token_endpoint_auth_method", case when "oauth_clients"."jwks" is not null then true end, "oauth_clients"."jwks_uri", "oauth_clients"."grant_types", "oauth_clients"."scopes", "oauth_clients"."dpop_bound_access_tokens" from "oauth_clients" inner join "realms" on "realms"."id" = "oauth_clients"."realm_id" where "oauth_clients"."is_agent" = $1 order by "oauth_clients"."max_agent_mode" is null, "oauth_clients"."id" asc limit $2'
    );
    expect(queries[0]?.values).toEqual([true, 1001]);
  });
});

// #716 (ADR-017 Decision 10): the boot warning's read of the native_backend
// clients whose tokens are not DPoP-bound, every realm's, bounded and read only.
describe('createOAuthClientsRepository.findBearerNativeBackendClients', () => {
  it('reads the native_backend clients the operator switched DPoP off for while DPOP_ENABLED is on', async () => {
    const { db, queries } = createRecordingDb();

    const found = await createOAuthClientsRepository(
      db
    ).findBearerNativeBackendClients({
      dpopEnabled: true,
      limit: 51,
    });

    expect(found).toEqual([]);
    expect(queries).toHaveLength(1);
    const sql = defined(queries[0]).text.toLowerCase();
    expect(sql.startsWith('select ')).toBe(true);
    expect(sql).toContain(
      'inner join "realms" on "realms"."id" = "oauth_clients"."realm_id"'
    );
    expect(sql).toContain('"oauth_clients"."dpop_bound_access_tokens" = $2');
    expect(sql).toContain(
      'order by "realms"."name" asc, "oauth_clients"."client_id" asc'
    );
    expect(queries[0]?.values).toEqual(['native_backend', false, 51]);
  });

  it('reads every native_backend client while DPOP_ENABLED is off: none is DPoP-bound', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientsRepository(db).findBearerNativeBackendClients({
      dpopEnabled: false,
      limit: 51,
    });

    expect(defined(queries[0]).text.toLowerCase()).not.toContain(
      'dpop_bound_access_tokens'
    );
    expect(queries[0]?.values).toEqual(['native_backend', 51]);
  });
});
