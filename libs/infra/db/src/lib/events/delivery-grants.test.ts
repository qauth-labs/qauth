import { describe, expect, it } from 'vitest';

import {
  EVENT_DELIVERY_COLUMNS,
  EVENT_DELIVERY_GRANTS,
  eventDeliveryGrantStatements,
} from './delivery-grants';

/**
 * The delivery role's grants (issue #460): it reads events, and reads and
 * writes only its own tables; since #538 it also writes the delivery history,
 * and the one event the webhook route records through a function alone. The container suite runs them
 * against Postgres.
 */
describe('eventDeliveryGrantStatements', () => {
  it('reads events and keeps its own queue, after revoking everything else', () => {
    expect(EVENT_DELIVERY_GRANTS).toEqual({
      events: ['SELECT'],
      event_deliveries: ['SELECT', 'INSERT', 'UPDATE'],
      event_delivery_positions: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      event_delivery_attempts: ['INSERT'],
      ssf_streams: ['SELECT'],
      ssf_poll_sets: ['INSERT'],
    });
    expect(EVENT_DELIVERY_COLUMNS).toEqual({
      realms: ['id', 'ssf_transmitter_enabled', 'issuer', 'name'],
      oauth_clients: [
        'id',
        'enabled',
        'suspended',
        'scopes',
        'realm_id',
        'client_id',
        'backchannel_logout_uri',
        'backchannel_logout_uri_source',
        'backchannel_logout_session_required',
        'id_token_signed_response_alg',
      ],
      ssf_stream_subjects: [
        'stream_id',
        'event_subject_type',
        'event_subject_id',
        'ended_at',
      ],
      ssf_poll_sets: ['stream_id', 'jti', 'expires_at'],
      webhook_subscriptions: [
        'id',
        'realm_id',
        'url',
        'event_types',
        'categories',
        'enabled',
      ],
    });
    // Never a subscription's secret reference: the signer alone resolves it.
    expect(EVENT_DELIVERY_COLUMNS['webhook_subscriptions']).not.toContain(
      'secret_ref'
    );
    // Nor a SET it signed for a receiver to poll (#1659).
    expect(EVENT_DELIVERY_COLUMNS['ssf_poll_sets']).not.toContain(
      'compact_set'
    );
    expect(eventDeliveryGrantStatements('qauth_delivery')).toEqual([
      'REVOKE ALL ON TABLE "events" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "event_deliveries" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "event_delivery_positions" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "event_delivery_attempts" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "ssf_streams" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "ssf_poll_sets" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "realms" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "oauth_clients" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "ssf_stream_subjects" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "ssf_poll_sets" FROM "qauth_delivery"',
      'REVOKE ALL ON TABLE "webhook_subscriptions" FROM "qauth_delivery"',
      'GRANT SELECT ON TABLE "events" TO "qauth_delivery"',
      'GRANT SELECT, INSERT, UPDATE ON TABLE "event_deliveries" TO "qauth_delivery"',
      'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "event_delivery_positions" TO "qauth_delivery"',
      'GRANT INSERT ON TABLE "event_delivery_attempts" TO "qauth_delivery"',
      'GRANT SELECT ON TABLE "ssf_streams" TO "qauth_delivery"',
      'GRANT INSERT ON TABLE "ssf_poll_sets" TO "qauth_delivery"',
      'GRANT SELECT ("id", "ssf_transmitter_enabled", "issuer", "name") ON TABLE "realms" TO "qauth_delivery"',
      'GRANT SELECT ("id", "enabled", "suspended", "scopes", "realm_id", "client_id", "backchannel_logout_uri", "backchannel_logout_uri_source", "backchannel_logout_session_required", "id_token_signed_response_alg") ON TABLE "oauth_clients" TO "qauth_delivery"',
      'GRANT SELECT ("stream_id", "event_subject_type", "event_subject_id", "ended_at") ON TABLE "ssf_stream_subjects" TO "qauth_delivery"',
      'GRANT SELECT ("stream_id", "jti", "expires_at") ON TABLE "ssf_poll_sets" TO "qauth_delivery"',
      'GRANT SELECT ("id", "realm_id", "url", "event_types", "categories", "enabled") ON TABLE "webhook_subscriptions" TO "qauth_delivery"',
      'GRANT EXECUTE ON FUNCTION "events_admin_chain_head"(uuid), "events_own_row"(uuid), "webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer), "events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea) TO "qauth_delivery"',
    ]);
  });

  it('quotes the role name as an identifier', () => {
    expect(eventDeliveryGrantStatements('odd"; DROP TABLE x; --')[0]).toBe(
      'REVOKE ALL ON TABLE "events" FROM "odd""; DROP TABLE x; --"'
    );
  });

  it.each([
    ['an empty name', ''],
    ['a NUL byte', 'a\0b'],
    ['a name over 63 bytes', 'r'.repeat(64)],
  ])('refuses %s', (_label, role) => {
    expect(() => eventDeliveryGrantStatements(role)).toThrow(TypeError);
  });
});
