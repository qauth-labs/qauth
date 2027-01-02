import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { is } from 'drizzle-orm';
import { getTableConfig, PgTable } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { ADMIN_AUDIT_LOG_WRITER_GRANTS } from '../admin-audit/grants';
import {
  EVENT_DELIVERY_COLUMNS,
  EVENT_DELIVERY_GRANTS,
} from '../events/delivery-grants';
import {
  EVENTS_WRITER_FUNCTIONS,
  EVENTS_WRITER_GRANTS,
} from '../events/grants';
import {
  EVENT_RETENTION_FUNCTIONS,
  EVENT_RETENTION_GRANTS,
  EVENT_RETENTION_REALM_COLUMNS,
} from '../events/retention-grants';
import type { TablePrivilege } from '../role-grants';
import * as schema from '../schema';
import {
  COLUMN_GRANTS,
  DEPLOYMENT_NODE_FUNCTIONS,
  FUNCTION_GRANTS,
  TABLE_GRANTS,
} from './grants-map';
import { DATABASE_ROLES, type DatabaseRole } from './roles';

/**
 * The grants map (issue #498): its invariants, and its agreement with the
 * schema, the migrations and the grant builders of the areas that defined
 * their roles' grants first. The container suite applies it to Postgres.
 */

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');

/** Every table the schema defines, with its columns. */
const SCHEMA_TABLES = new Map(
  (Object.values(schema) as unknown[])
    .filter((value): value is PgTable => is(value, PgTable))
    .map((table) => {
      const config = getTableConfig(table);
      return [
        config.name,
        config.columns.map((column) => column.name),
      ] as const;
    })
);

function privilegesOf(
  role: DatabaseRole,
  table: string
): readonly TablePrivilege[] {
  return TABLE_GRANTS[table]?.[role] ?? [];
}

function tablesOf(role: DatabaseRole): string[] {
  return Object.keys(TABLE_GRANTS).filter(
    (table) => privilegesOf(role, table).length > 0
  );
}

describe('the grants map (#498)', () => {
  it('names every table of the schema, and no other', () => {
    expect(Object.keys(TABLE_GRANTS).sort()).toEqual(
      [...SCHEMA_TABLES.keys()].sort()
    );
  });

  it('lists the tables in name order, with each privilege list in GRANT order', () => {
    const tables = Object.keys(TABLE_GRANTS);
    expect(tables).toEqual([...tables].sort());
    const order: readonly TablePrivilege[] = [
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ];
    for (const [table, roles] of Object.entries(TABLE_GRANTS)) {
      for (const [role, privileges] of Object.entries(roles)) {
        expect(DATABASE_ROLES, `${table}: ${role}`).toContain(role);
        expect(privileges, `${table}: ${role}`).toEqual(
          order.filter((privilege) => privileges?.includes(privilege))
        );
        expect(privileges?.length, `${table}: ${role}`).toBeGreaterThan(0);
      }
    }
  });

  it("lets the sign-in engine and the password changes delete a user's required actions, and admin add and clear one (#635, #1107, #700)", () => {
    expect(TABLE_GRANTS['user_required_actions']).toEqual({
      web: ['SELECT', 'INSERT', 'DELETE'],
      api: ['SELECT', 'INSERT', 'DELETE'],
      admin: ['SELECT', 'INSERT', 'DELETE'],
    });
  });

  it('gives the agent token ledger to api alone, which records, locks and purges its rows (#1672)', () => {
    expect(TABLE_GRANTS['agent_token_ledger']).toEqual({
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it('gives what agents did to api alone, which takes, reads and purges the reports and changes none (#1678)', () => {
    expect(TABLE_GRANTS['agent_actions']).toEqual({
      api: ['SELECT', 'INSERT', 'DELETE'],
    });
  });

  it('gives the record of what ended in a tree to the jobs of api that tell of it and purge it (#1736), and the function that ends it to each role that ends grants (#1702)', () => {
    expect(TABLE_GRANTS['agent_tree_ends']).toEqual({
      api: ['SELECT', 'UPDATE', 'DELETE'],
    });
    expect(
      FUNCTION_GRANTS[
        '"agent_tree_end"(uuid, uuid, uuid, uuid, text, text, bigint)'
      ]
    ).toEqual(['web', 'api', 'admin']);
  });

  it('lets admin alone ask how many nodes a change would end (#1725)', () => {
    expect(
      FUNCTION_GRANTS['"agent_nodes_ending"(uuid, text[], text[])']
    ).toEqual(['admin']);
  });

  it('lets api and admin end and count the trees of an agent through functions, and admin lock an agent it may not change (#1704)', () => {
    for (const signature of [
      '"agent_trees_end"(uuid, uuid, text, text, bigint)',
      '"agent_trees_count"(uuid, uuid[], bigint, bigint)',
      '"agent_tokens_revoked"(uuid, uuid, bigint, bigint, uuid, integer)',
    ])
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['api', 'admin']);
    expect(FUNCTION_GRANTS['"agents_lock"(uuid, uuid)']).toEqual([
      'web',
      'api',
      'admin',
    ]);
    expect(TABLE_GRANTS['agents']).toMatchObject({ admin: ['SELECT'] });
  });

  it('lets no role execute the function that deletes the agents of an account (#1715)', () => {
    expect(
      Object.keys(FUNCTION_GRANTS).filter((signature) =>
        signature.includes('agents_delete_of_owner')
      )
    ).toEqual([]);
  });

  it('lets admin see the live sessions of an agent and its public names through what shows no key, scope or upstream identity (#1730)', () => {
    for (const signature of [
      '"agent_live_sessions"(uuid, uuid, bigint, bigint, bigint, uuid, integer)',
      '"agent_live_totals"(uuid, uuid, bigint, bigint)',
    ])
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['admin']);
    expect(TABLE_GRANTS['agent_token_ledger']).not.toHaveProperty('admin');
    expect(COLUMN_GRANTS['agent_bindings']).toEqual({
      admin: ['agent_id', 'realm_id', 'platform', 'external_login'],
    });
  });

  it('lets api keep the agents, web show one and admin see who owns one, deletes none, and keeps the retired handles from every role (#1654, #1664)', () => {
    expect(TABLE_GRANTS['agents']).toEqual({
      web: ['SELECT'],
      api: ['SELECT', 'INSERT', 'UPDATE'],
      admin: ['SELECT'],
    });
    expect(TABLE_GRANTS['agent_avatars']).toEqual({
      web: ['SELECT'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT'],
    });
    expect(TABLE_GRANTS['agent_bindings']).toEqual({
      api: ['SELECT', 'INSERT', 'DELETE'],
    });
    expect(TABLE_GRANTS['agent_handles_retired']).toEqual({});
  });

  it('gives the bulk required-action jobs to admin alone, which never deletes one (#700)', () => {
    expect(TABLE_GRANTS['required_action_jobs']).toEqual({
      admin: ['SELECT', 'INSERT', 'UPDATE'],
    });
  });

  it('has admin write the realm-wide sign-outs, delete none, and the token endpoint read them (#1510)', () => {
    expect(TABLE_GRANTS['realm_session_revocations']).toEqual({
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE'],
    });
  });

  it("lets admin alone write each realm's brand logos, and the roles that mail read them (#695, #693)", () => {
    expect(TABLE_GRANTS['realm_brand_logos']).toEqual({
      web: ['SELECT'],
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it('lets the roles that tell an account of a change read its contact address, and web change none (#690, #693)', () => {
    expect(FUNCTION_GRANTS['"users_own_contact_address"(uuid, uuid)']).toEqual([
      'web',
      'api',
    ]);
    for (const signature of [
      '"users_change_own_contact_address"(uuid, uuid, varchar, varchar)',
      '"users_change_own_password_identifier"(uuid, uuid, varchar, varchar)',
    ] as const) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['api']);
    }
    expect(TABLE_GRANTS['user_invitations']?.web).toBeUndefined();
  });

  it("lets the account page and the account API remove an account's credentials (#670, #844, #1108)", () => {
    expect(TABLE_GRANTS['user_credentials']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it("lets web take and replace an account's recovery codes, and api count, delete, regenerate and confirm them (#649, #1107, #1108, #1109)", () => {
    expect(TABLE_GRANTS['user_recovery_codes']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it('lets admin alone file, decide and purge approvals, and append to the audit log it may not delete from (#903)', () => {
    expect(TABLE_GRANTS['admin_approvals']).toEqual({
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
    expect(TABLE_GRANTS['admin_audit_log']).toEqual({
      admin: ['SELECT', 'INSERT'],
    });
  });

  it('lets web reach approvals and the admin audit log through the approval functions alone (#617)', () => {
    for (const table of [
      'admin_approvals',
      'admin_audit_log',
      'admin_audit_log_checkpoints',
    ]) {
      expect(TABLE_GRANTS[table], table).not.toHaveProperty('web');
    }
    for (const signature of [
      '"admin_approval_for_approver"(uuid, uuid)',
      '"admin_approval_add_approval"(uuid, uuid, integer, uuid, uuid, text, text, bigint, uuid, bigint)',
      '"admin_approval_deny"(uuid, uuid, integer, bigint)',
      '"admin_audit_append_approval_decision"(uuid, uuid, bigint, bytea, bytea, text, uuid, text, text, jsonb, jsonb, text, bigint)',
    ]) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['web']);
    }
    expect(FUNCTION_GRANTS['"admin_audit_act_chain_head"(uuid)']).toEqual([
      'web',
      'api',
    ]);
  });

  it("lets the sign-in engines, web's and the authorization challenge endpoint's on api, read and advance the session epochs (#642, #665)", () => {
    expect(TABLE_GRANTS['user_session_epochs']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE'],
      api: ['SELECT', 'INSERT', 'UPDATE'],
    });
  });

  it("lets web read the realm's upstream providers and admin manage them (#639)", () => {
    expect(TABLE_GRANTS['realm_upstream_providers']).toEqual({
      web: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it("lets api read what names a realm's upstream provider, and never its config (#1507)", () => {
    expect(privilegesOf('api', 'realm_upstream_providers')).toEqual([]);
    expect(COLUMN_GRANTS['realm_upstream_providers']?.api).toEqual([
      'realm_id',
      'type',
      'display_name',
      'display_order',
      'hidden',
      'enabled',
      'marks_verified',
    ]);
  });

  it('lets api read whether a plugin is on and its verified switch, and never its config or secrets (#1656)', () => {
    expect(privilegesOf('api', 'realm_auth_method_plugins')).toEqual([]);
    expect(COLUMN_GRANTS['realm_auth_method_plugins']?.api).toEqual([
      'realm_id',
      'plugin_type',
      'enabled',
      'marks_verified',
    ]);
  });

  it("lets the mail senders of web and api read a realm's secrets, never write one (#529, #711)", () => {
    expect(TABLE_GRANTS['realm_secrets']).toEqual({
      web: ['SELECT'],
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE'],
      signer: ['SELECT', 'INSERT', 'UPDATE'],
    });
  });

  it('gives realm_keys to the signer alone', () => {
    expect(TABLE_GRANTS['realm_keys']).toEqual({
      signer: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
    expect(COLUMN_GRANTS['realm_keys']).toBeUndefined();
  });

  it("shows admin a realm's keys through one function, which names no column of their material (#1510)", () => {
    expect(FUNCTION_GRANTS['"realm_keys_metadata"(uuid)']).toEqual(['admin']);
    expect(privilegesOf('admin', 'realm_keys')).toEqual([]);
  });

  it('lets every role read realm_public_keys and only the signer write it', () => {
    for (const role of DATABASE_ROLES) {
      expect(privilegesOf(role, 'realm_public_keys'), role).toContain('SELECT');
      if (role !== 'signer')
        expect(privilegesOf(role, 'realm_public_keys'), role).toEqual([
          'SELECT',
        ]);
    }
    expect(privilegesOf('signer', 'realm_public_keys')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
    ]);
  });

  it('lets every role read realm_key_denylist and only the signer add to it (#551)', () => {
    for (const role of DATABASE_ROLES) {
      expect(privilegesOf(role, 'realm_key_denylist'), role).toEqual(
        role === 'signer' ? ['SELECT', 'INSERT'] : ['SELECT']
      );
    }
  });

  it('lets every role keep its node in the list through its functions alone, never the table (#499)', () => {
    expect(TABLE_GRANTS['deployment_nodes']).toEqual({});
    expect(COLUMN_GRANTS['deployment_nodes']).toBeUndefined();
    expect(DEPLOYMENT_NODE_FUNCTIONS).toHaveLength(4);
    for (const signature of DEPLOYMENT_NODE_FUNCTIONS) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(DATABASE_ROLES);
    }
  });

  it('gives audit_logs at most INSERT, to any role', () => {
    for (const role of DATABASE_ROLES) {
      expect(['INSERT']).toEqual(
        expect.arrayContaining([...privilegesOf(role, 'audit_logs')])
      );
    }
  });

  it('lets the event writers insert events and read none', () => {
    // `admin` writes the events of its operations (`user.verified`, #1052),
    // and `signer` the steps of the key rotation job (#542).
    for (const role of ['web', 'api', 'admin', 'signer'] as const) {
      for (const [table, privileges] of Object.entries(EVENTS_WRITER_GRANTS)) {
        expect(privilegesOf(role, table), `${role}: ${table}`).toEqual(
          privileges
        );
      }
      for (const signature of EVENTS_WRITER_FUNCTIONS) {
        expect(FUNCTION_GRANTS[signature], signature).toContain(role);
      }
    }
    // `delivery` writes one event, of a webhook subscription it disabled
    // (#538), through a function alone, and reads the stream whole, as it
    // always did.
    expect(privilegesOf('delivery', 'events')).not.toContain('INSERT');
    expect(
      FUNCTION_GRANTS[
        '"events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea)'
      ]
    ).toEqual(['delivery']);
    for (const signature of EVENTS_WRITER_FUNCTIONS) {
      expect(FUNCTION_GRANTS[signature], signature).toContain('delivery');
    }
  });

  it("lets delivery count a webhook subscription's failures and admin redeliver, through functions alone (#538)", () => {
    expect(privilegesOf('delivery', 'webhook_subscriptions')).toEqual([]);
    expect(COLUMN_GRANTS['webhook_subscriptions']?.delivery).toEqual([
      'id',
      'realm_id',
      'url',
      'event_types',
      'categories',
      'enabled',
    ]);
    expect(
      FUNCTION_GRANTS[
        '"webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer)'
      ]
    ).toEqual(['delivery']);
    expect(privilegesOf('admin', 'event_deliveries')).not.toContain('UPDATE');
    expect(
      FUNCTION_GRANTS['"event_deliveries_redeliver"(uuid, uuid, uuid, bigint)']
    ).toEqual(['admin']);
    // The delivery history with each event's type (0125, #1509): no SELECT on `events`.
    expect(
      FUNCTION_GRANTS[
        '"event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[])'
      ]
    ).toEqual(['admin']);
    expect(privilegesOf('admin', 'event_delivery_attempts')).toEqual([
      'SELECT',
    ]);
    expect(privilegesOf('delivery', 'event_delivery_attempts')).toEqual([
      'INSERT',
    ]);
    for (const role of ['web', 'api', 'signer'] as const) {
      expect(privilegesOf(role, 'event_delivery_attempts'), role).toEqual([]);
    }
  });

  it('lets delivery keep a SET and never read one, and api hand it out and end it (#1659)', () => {
    expect(privilegesOf('delivery', 'ssf_poll_sets')).toEqual([]);
    expect(
      FUNCTION_GRANTS[
        '"ssf_poll_sets_store"(uuid, uuid, text, jsonb, bigint, bigint)'
      ]
    ).toEqual(['delivery']);
    expect(COLUMN_GRANTS['ssf_poll_sets']).toEqual({
      delivery: ['stream_id', 'expires_at'],
    });
    expect(privilegesOf('api', 'ssf_poll_sets')).toEqual(['SELECT', 'DELETE']);
    for (const role of ['web', 'admin', 'signer'] as const) {
      expect(privilegesOf(role, 'ssf_poll_sets'), role).toEqual([]);
    }
    // What a refused or requeued SET changes on its delivery: through 0143 alone.
    expect(privilegesOf('api', 'event_deliveries')).not.toContain('UPDATE');
    expect(
      FUNCTION_GRANTS['"ssf_poll_sets_fail"(uuid, uuid[], text[], bigint)']
    ).toEqual(['api']);
    expect(FUNCTION_GRANTS['"ssf_poll_sets_requeue"(uuid, bigint)']).toEqual([
      'api',
    ]);
  });

  it('lets admin read pages of events through the functions of 0084 alone, and the retention marks (#539)', () => {
    expect(privilegesOf('admin', 'events')).toEqual(['INSERT']);
    expect(
      FUNCTION_GRANTS[
        '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint)'
      ]
    ).toEqual(['admin']);
    expect(
      FUNCTION_GRANTS['"events_read_window_end"(uuid, xid8, bigint)']
    ).toEqual(['admin']);
    // The event viewers' read and the oldest event kept (0115, #706).
    expect(
      FUNCTION_GRANTS[
        '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint)'
      ]
    ).toEqual(['admin']);
    expect(FUNCTION_GRANTS['"events_oldest_kept"(uuid)']).toEqual(['admin']);
    // A trigger on events moves the marks, as the table's owner: no role writes them.
    expect(privilegesOf('admin', 'event_retention_marks')).toEqual(['SELECT']);
    for (const role of ['web', 'api', 'signer', 'delivery'] as const) {
      expect(privilegesOf(role, 'event_retention_marks'), role).toEqual([]);
    }
    // Written by migration 0146 alone (#1868).
    expect(TABLE_GRANTS['event_plain_cursor_limits']).toEqual({
      admin: ['SELECT'],
    });
  });

  it("gives delivery its outbox and the retention job's tables, and nothing beyond them", () => {
    const expected = new Map<string, Set<TablePrivilege>>();
    for (const grants of [EVENT_DELIVERY_GRANTS, EVENT_RETENTION_GRANTS]) {
      for (const [table, privileges] of Object.entries(grants)) {
        const held = expected.get(table) ?? new Set<TablePrivilege>();
        privileges.forEach((privilege) => held.add(privilege));
        expected.set(table, held);
      }
    }
    expected.set('realm_public_keys', new Set<TablePrivilege>(['SELECT']));
    expected.set('realm_key_denylist', new Set<TablePrivilege>(['SELECT']));
    expect(tablesOf('delivery').sort()).toEqual([...expected.keys()].sort());
    for (const [table, privileges] of expected) {
      expect(new Set(privilegesOf('delivery', table)), table).toEqual(
        privileges
      );
    }
    const columns = Object.fromEntries(
      Object.entries(COLUMN_GRANTS).flatMap(([table, roles]) =>
        roles.delivery === undefined
          ? []
          : [[table, [...roles.delivery].sort()]]
      )
    );
    expect(columns).toEqual({
      ...Object.fromEntries(
        Object.entries(EVENT_DELIVERY_COLUMNS).map(([table, names]) => [
          table,
          [...names].sort(),
        ])
      ),
      realms: [
        ...new Set([
          ...(EVENT_DELIVERY_COLUMNS['realms'] ?? []),
          ...EVENT_RETENTION_REALM_COLUMNS,
        ]),
      ].sort(),
    });
    expect(FUNCTION_GRANTS['"events_oldest_unread_time"()']).toContain(
      'delivery'
    );
  });

  it('lets delivery delete events and move a chain anchor through the function of 0147 alone (#1866)', () => {
    expect(privilegesOf('delivery', 'events')).toEqual(['SELECT']);
    expect(privilegesOf('delivery', 'event_chain_anchors')).toEqual(['SELECT']);
    for (const signature of EVENT_RETENTION_FUNCTIONS) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['delivery']);
    }
    for (const role of DATABASE_ROLES) {
      expect(privilegesOf(role, 'events'), role).not.toContain('DELETE');
      if (role !== 'delivery')
        expect(privilegesOf(role, 'event_chain_anchors'), role).toEqual([]);
    }
  });

  it("lets signer read whose client an upstream provider's assertions speak for, and no plugin config or secret (#1073)", () => {
    expect(privilegesOf('signer', 'realm_auth_method_plugins')).toEqual([]);
    expect(privilegesOf('signer', 'realm_upstream_providers')).toEqual([]);
    expect(COLUMN_GRANTS['realm_auth_method_plugins']?.signer).toEqual([
      'realm_id',
      'plugin_type',
      'enabled',
      'assertion_client_id',
      'assertion_issuer',
      'assertion_algorithm',
    ]);
    expect(COLUMN_GRANTS['realm_auth_method_plugins']?.signer).not.toContain(
      'config'
    );
    expect(COLUMN_GRANTS['realm_auth_method_plugins']?.signer).not.toContain(
      'secrets'
    );
    expect(COLUMN_GRANTS['realm_upstream_providers']?.signer).toEqual([
      'realm_id',
      'type',
      'enabled',
      'config',
    ]);
  });

  it("gives admin the admin audit log's writer grants", () => {
    for (const [table, privileges] of Object.entries(
      ADMIN_AUDIT_LOG_WRITER_GRANTS
    )) {
      expect(privilegesOf('admin', table), table).toEqual(privileges);
    }
  });

  it("gives admin users.verify's two functions, and no credential read nor account write of its own (#1052)", () => {
    expect(privilegesOf('admin', 'user_credentials')).toEqual([]);
    expect(privilegesOf('admin', 'users')).toEqual(['SELECT']);
    expect(FUNCTION_GRANTS['"user_credential_proofs"(uuid, uuid)']).toEqual([
      'admin',
    ]);
    expect(
      FUNCTION_GRANTS[
        '"users_record_operator_verification"(uuid, uuid, uuid, bigint)'
      ]
    ).toEqual(['admin']);
  });

  it("gives admin users.delete's two functions and the session ending it reuses, never a table delete of an account (#681)", () => {
    // The lock is shared with a person's own deletion, on `api` (#692).
    expect(FUNCTION_GRANTS['"users_lock_for_deletion"(uuid, uuid)']).toEqual([
      'admin',
      'api',
    ]);
    expect(FUNCTION_GRANTS['"users_delete_account"(uuid, uuid)']).toEqual([
      'admin',
    ]);
    // What the sessions repository's `revokeForUser` runs: lock and revoke
    // the sessions, delete and return their registry rows, spend their codes.
    expect(privilegesOf('admin', 'sessions')).toEqual(['SELECT', 'UPDATE']);
    expect(privilegesOf('admin', 'session_clients')).toEqual([
      'SELECT',
      'DELETE',
    ]);
    expect(privilegesOf('admin', 'authorization_codes')).toEqual([
      'SELECT',
      'UPDATE',
    ]);
    // Nothing else of the account: the cascade removes the rest as the owner.
    for (const table of ['user_credentials', 'user_recovery_codes']) {
      expect(privilegesOf('admin', table), table).toEqual([]);
    }
    // Its consents it lists, revokes and exports (#699), and inserts none.
    expect(privilegesOf('admin', 'oauth_consents')).toEqual([
      'SELECT',
      'UPDATE',
    ]);
    // The links of a session's refresh families it reads, to end one
    // client's part of a session (#625), and writes none.
    expect(privilegesOf('admin', 'session_refresh_families')).toEqual([
      'SELECT',
    ]);
    // Its attributes it reads for the user list (#1322), and writes a
    // profile value through migration 0113's function alone (#697), which
    // `web` runs for the person's own at a sign-in (#1506), and `api` for
    // the person's own through the account API (#698).
    expect(privilegesOf('admin', 'user_attributes')).toEqual(['SELECT']);
    expect(
      FUNCTION_GRANTS[
        '"user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint)'
      ]
    ).toEqual(['admin', 'web', 'api']);
  });

  it("gives api a person's own deletion through its functions alone, never a table delete of an account (#692)", () => {
    expect(
      FUNCTION_GRANTS['"users_self_deletion_allowed"(uuid, uuid)']
    ).toEqual(['api']);
    expect(FUNCTION_GRANTS['"users_delete_own_account"(uuid, uuid)']).toEqual([
      'api',
    ]);
    // The admin's deletion, which skips a person's own rule, stays the admin role's.
    expect(FUNCTION_GRANTS['"users_delete_account"(uuid, uuid)']).toEqual([
      'admin',
    ]);
    expect(privilegesOf('api', 'users')).not.toContain('DELETE');
  });

  it('gives admin the account functions of 0098 and reads alone of what its user list shows (#1322)', () => {
    for (const signature of [
      '"users_invite"(uuid, varchar, varchar, varchar, bytea, bigint, bigint)',
      '"users_update_profile"(uuid, uuid, varchar, varchar, bigint)',
      '"users_set_enabled"(uuid, uuid, boolean)',
    ]) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['admin']);
    }
    // Each role that ends an account locks it so first (#1725).
    expect(FUNCTION_GRANTS['"users_lock_for_change"(uuid, uuid)']).toEqual([
      'web',
      'api',
      'admin',
    ]);
    expect(privilegesOf('admin', 'users')).toEqual(['SELECT']);
    for (const table of ['user_attributes', 'user_invitations']) {
      expect(privilegesOf('admin', table), table).toEqual(['SELECT']);
    }
    // Of the credentials, columns alone, never the hashes and secrets.
    expect(privilegesOf('admin', 'user_credentials')).toEqual([]);
    expect(COLUMN_GRANTS['user_credentials']?.admin).not.toContain(
      'credential_data'
    );
    // No role writes an invitation through a table grant.
    for (const role of DATABASE_ROLES) {
      expect(
        privilegesOf(role, 'user_invitations').filter(
          (privilege) => privilege !== 'SELECT'
        ),
        role
      ).toEqual([]);
    }
  });

  it("gives the sign-in engines, web's and the authorization challenge endpoint's on api, the end of an unclaimed account through 0104's two functions, never a table delete of an account (#641, #665)", () => {
    expect(
      FUNCTION_GRANTS['"users_lock_unclaimed"(uuid, uuid, varchar)']
    ).toEqual(['web', 'api']);
    expect(
      FUNCTION_GRANTS['"users_end_unclaimed"(uuid, uuid, varchar)']
    ).toEqual(['web', 'api']);
    // The account, the clients and the keys it owns as a developer go through
    // the function alone.
    for (const table of ['users', 'oauth_clients', 'api_keys']) {
      expect(privilegesOf('web', table), table).not.toContain('DELETE');
    }
    // What the sessions repository's `revokeForUser` runs before it, as the
    // admin's deletion runs it, and the events it records.
    expect(privilegesOf('web', 'sessions')).toContain('UPDATE');
    expect(privilegesOf('web', 'session_clients')).toContain('DELETE');
    expect(privilegesOf('web', 'events')).toEqual(['INSERT']);
    // `api` deletes no account but through the function either, and runs the
    // same revocation and events.
    expect(privilegesOf('api', 'users')).not.toContain('DELETE');
    expect(privilegesOf('api', 'sessions')).toContain('UPDATE');
    expect(privilegesOf('api', 'session_clients')).toContain('DELETE');
    expect(privilegesOf('api', 'events')).toEqual(['INSERT']);
  });

  it('gives admin the credential functions of 0100 and a recovery-code summary, never a secret or a table write (#1323)', () => {
    for (const signature of [
      '"users_issue_setup_link"(uuid, uuid, varchar, varchar, bytea, bigint, bigint)',
      '"user_credentials_for_removal"(uuid, uuid)',
      '"users_remove_credential"(uuid, uuid, uuid)',
      '"users_delete_recovery_codes"(uuid, uuid)',
      '"users_change_password_identifier"(uuid, uuid, varchar)',
    ]) {
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['admin']);
    }
    for (const table of [
      'user_credentials',
      'user_recovery_codes',
      'user_invitations',
    ]) {
      expect(
        privilegesOf('admin', table).filter(
          (privilege) => privilege !== 'SELECT'
        ),
        table
      ).toEqual([]);
    }
    expect(COLUMN_GRANTS['user_recovery_codes']?.admin).toEqual([
      'realm_id',
      'user_id',
      'created_at',
      'used_at',
    ]);
  });

  it("gives admin 0105's link and removal of an enterprise subject, never a table write (#432)", () => {
    expect(
      FUNCTION_GRANTS['"users_link_id_jag_subject"(uuid, uuid, text, text)']
    ).toEqual(['admin']);
    expect(
      FUNCTION_GRANTS['"users_unlink_id_jag_subject"(uuid, uuid, uuid)']
    ).toEqual(['admin']);
    expect(
      privilegesOf('admin', 'user_credentials').filter(
        (privilege) => privilege !== 'SELECT'
      )
    ).toEqual([]);
  });

  it("lets admin manage any client of a realm and revoke a client's tokens, never issue one (#632)", () => {
    expect(privilegesOf('admin', 'oauth_clients')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ]);
    expect(privilegesOf('admin', 'refresh_tokens')).toEqual([
      'SELECT',
      'UPDATE',
    ]);
  });

  it("lets web, api and admin move an account's security-change time through one function alone (#521)", () => {
    expect(
      FUNCTION_GRANTS['"admin_grants_record_security_change"(uuid, uuid)']
    ).toEqual(['web', 'api', 'admin']);
  });

  it('lets no role write who administers, nor delete a realm or a user', () => {
    for (const role of DATABASE_ROLES) {
      for (const table of ['admin_grants', 'admin_roles']) {
        expect(privilegesOf(role, table), `${role}: ${table}`).not.toContain(
          'INSERT'
        );
        expect(privilegesOf(role, table), `${role}: ${table}`).not.toContain(
          'UPDATE'
        );
      }
      for (const table of ['realms', 'realm_hosts', 'users']) {
        expect(privilegesOf(role, table), `${role}: ${table}`).not.toContain(
          'DELETE'
        );
      }
    }
  });

  it('grants columns only where the role holds no SELECT on the whole table, and only columns that exist', () => {
    for (const [table, roles] of Object.entries(COLUMN_GRANTS)) {
      for (const [role, columns] of Object.entries(roles)) {
        expect(
          privilegesOf(role as DatabaseRole, table),
          `${role}: ${table}`
        ).not.toContain('SELECT');
        for (const column of columns ?? []) {
          expect(SCHEMA_TABLES.get(table), `${table}.${column}`).toContain(
            column
          );
        }
      }
    }
  });

  it('lets the admin API alone write roles, groups and their assignments (#1324)', () => {
    expect(privilegesOf('admin', 'roles')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ]);
    expect(privilegesOf('admin', 'groups')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ]);
    for (const table of ['user_roles', 'group_members', 'group_roles']) {
      expect(privilegesOf('admin', table), table).toEqual([
        'SELECT',
        'INSERT',
        'DELETE',
      ]);
    }
    // `api` reads them for the role and group mappers of the claim step
    // (#703), and writes none; no other role holds anything on them.
    for (const table of [
      'roles',
      'user_roles',
      'groups',
      'group_members',
      'group_roles',
    ]) {
      expect(privilegesOf('api', table), table).toEqual(['SELECT']);
      for (const role of DATABASE_ROLES.filter(
        (candidate) => candidate !== 'admin' && candidate !== 'api'
      )) {
        expect(privilegesOf(role, table), `${table}: ${role}`).toEqual([]);
      }
    }
  });

  it('lets the claim step and the consent pages read the token mappers, and only the admin API write them (#703, #704)', () => {
    expect(privilegesOf('api', 'token_mappers')).toEqual(['SELECT']);
    expect(privilegesOf('web', 'token_mappers')).toEqual(['SELECT']);
    expect(privilegesOf('admin', 'token_mappers')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ]);
    for (const role of DATABASE_ROLES.filter(
      (candidate) =>
        candidate !== 'api' && candidate !== 'web' && candidate !== 'admin'
    )) {
      expect(privilegesOf(role, 'token_mappers'), role).toEqual([]);
    }
  });

  it('lets the upstream sign-in read the providers’ mappers, and only the admin API write them (#713)', () => {
    expect(privilegesOf('web', 'upstream_provider_mappers')).toEqual([
      'SELECT',
    ]);
    expect(privilegesOf('admin', 'upstream_provider_mappers')).toEqual([
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
    ]);
    for (const role of DATABASE_ROLES.filter(
      (candidate) => candidate !== 'web' && candidate !== 'admin'
    )) {
      expect(privilegesOf(role, 'upstream_provider_mappers'), role).toEqual([]);
    }
  });

  it('grants EXECUTE only on functions a migration took from PUBLIC', () => {
    const migrations = readdirSync(DRIZZLE_DIR)
      .filter((file) => file.endsWith('.sql'))
      .map((file) => readFileSync(path.join(DRIZZLE_DIR, file), 'utf8'))
      .join('\n');
    for (const [signature, roles] of Object.entries(FUNCTION_GRANTS)) {
      expect(migrations, signature).toContain(
        `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      );
      for (const role of roles) expect(DATABASE_ROLES).toContain(role);
    }
  });
});
