import { InMemoryLogRecordExporter } from '@opentelemetry/sdk-logs';
import { resetSignatureBackends } from '@qauth-labs/core-crypto';
import { registerDeliveryMetrics } from '@qauth-labs/fastify-plugin-event-delivery';
import {
  bootMlDsaBackend,
  resetMlDsaBackendBoot,
} from '@qauth-labs/fastify-plugin-signer';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    METRICS_ENABLED: true,
    REQUEST_ID_HEADER: 'x-request-id',
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import {
  createEventTelemetry,
  type EventTelemetry,
} from '../helpers/event-telemetry';
import metricsRoute from '../internal/routes/metrics';
import metricsPlugin from './metrics';

/**
 * The whole `/metrics` surface (#801): every metric family a process can
 * serve, by name, type and label names, read from a scrape of an app that has
 * every optional source (the event store, retention, the egress client, the
 * ML-DSA boot step, the event telemetry export and the delivery role).
 *
 * The tables are the surface as it stood on prom-client 15.1.3, before the
 * move to `@prometheus-io/client`, and the families the move added, apart. A
 * change to them is a change of what operators' dashboards and alerts read:
 * list it in the CHANGELOG.
 */

type MetricType = 'counter' | 'gauge' | 'histogram' | 'summary';
type Family = readonly [
  name: string,
  type: MetricType,
  labels: readonly string[],
];

/** The default label every series carries (`plugins/metrics.ts`). */
const DEFAULT_LABEL = 'app';

const QAUTH_FAMILIES: readonly Family[] = [
  ['qauth_tokens_issued_total', 'counter', ['type', 'grant_type']],
  ['qauth_client_secret_checks_shed_total', 'counter', []],
  ['qauth_job_runs_total', 'counter', ['job', 'result']],
  ['qauth_events_retention_deleted_total', 'counter', ['category']],
  ['qauth_session_cache_lookups_total', 'counter', ['result']],
  ['qauth_session_postgres_reads_total', 'counter', ['result']],
  ['qauth_session_last_seen_writes_total', 'counter', ['result']],
  [
    'qauth_breached_password_checks_total',
    'counter',
    ['source', 'result', 'reason'],
  ],
  ['qauth_signer_refusals_total', 'counter', ['role', 'operation', 'reason']],
  ['qauth_internal_peer_refusals_total', 'counter', ['reason']],
  ['qauth_first_party_steps_total', 'counter', ['step', 'outcome']],
  ['qauth_security_notices_total', 'counter', ['notice', 'result']],
  ['qauth_events_oldest_unread_age_seconds', 'gauge', []],
  ['qauth_events_oldest_age_seconds', 'gauge', ['category']],
  [
    'qauth_egress_tls_key_exchanges_total',
    'counter',
    ['purpose', 'group', 'post_quantum'],
  ],
  ['qauth_ml_dsa_backend_info', 'gauge', ['backend', 'integrity', 'signs']],
  ['qauth_ml_dsa_signatures_total', 'counter', ['backend']],
  ['qauth_events_telemetry_dropped_total', 'counter', ['reason']],
  ['qauth_events_pending', 'gauge', ['kind']],
  ['qauth_events_delivery_lag_seconds', 'gauge', []],
  ['qauth_events_delivery_signer_held', 'gauge', []],
  ['qauth_events_delivery_signer_held_oldest_seconds', 'gauge', []],
  ['qauth_events_delivery_attempts_total', 'counter', ['kind', 'result']],
];

/** The client library's default process and runtime metrics, on every platform. */
const DEFAULT_FAMILIES: readonly Family[] = [
  ['process_cpu_user_seconds_total', 'counter', []],
  ['process_cpu_system_seconds_total', 'counter', []],
  ['process_cpu_seconds_total', 'counter', []],
  ['process_start_time_seconds', 'gauge', []],
  ['process_resident_memory_bytes', 'gauge', []],
  ['nodejs_eventloop_lag_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_min_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_max_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_mean_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_stddev_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_p50_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_p90_seconds', 'gauge', []],
  ['nodejs_eventloop_lag_p99_seconds', 'gauge', []],
  ['nodejs_active_resources', 'gauge', ['type']],
  ['nodejs_active_resources_total', 'gauge', []],
  ['nodejs_active_handles', 'gauge', ['type']],
  ['nodejs_active_handles_total', 'gauge', []],
  ['nodejs_active_requests', 'gauge', ['type']],
  ['nodejs_active_requests_total', 'gauge', []],
  ['nodejs_heap_size_total_bytes', 'gauge', []],
  ['nodejs_heap_size_used_bytes', 'gauge', []],
  ['nodejs_external_memory_bytes', 'gauge', []],
  ['nodejs_heap_space_size_total_bytes', 'gauge', ['space']],
  ['nodejs_heap_space_size_used_bytes', 'gauge', ['space']],
  ['nodejs_heap_space_size_available_bytes', 'gauge', ['space']],
  ['nodejs_version_info', 'gauge', ['version', 'major', 'minor', 'patch']],
  ['nodejs_gc_duration_seconds', 'histogram', ['kind']],
];

/** Default metrics read from `/proc`, served on Linux only (the image's platform). */
const LINUX_DEFAULT_FAMILIES: readonly Family[] = [
  ['process_virtual_memory_bytes', 'gauge', []],
  ['process_heap_bytes', 'gauge', []],
  ['process_open_fds', 'gauge', []],
  ['process_max_fds', 'gauge', []],
];

/**
 * Default metrics `@prometheus-io/client` 0.16 added, which prom-client 15
 * did not serve (#801): the event loop's utilization, sampled every 100 ms.
 */
const ADDED_DEFAULT_FAMILIES: readonly Family[] = [
  ['nodejs_eventloop_utilization_summary', 'summary', []],
  ['nodejs_eventloop_utilization_histogram', 'histogram', []],
];

function expectedFamilies(): readonly Family[] {
  return [
    ...QAUTH_FAMILIES,
    ...DEFAULT_FAMILIES,
    ...(process.platform === 'linux' ? LINUX_DEFAULT_FAMILIES : []),
    ...ADDED_DEFAULT_FAMILIES,
  ];
}

interface Sample {
  readonly line: string;
  readonly name: string;
  readonly labels: readonly string[];
}

interface Scrape {
  /** Each `# TYPE` line's family name and type. */
  readonly types: ReadonlyMap<string, string>;
  readonly samples: readonly Sample[];
}

/** Read the families and the samples of a Prometheus text exposition. */
function readScrape(body: string): Scrape {
  const types = new Map<string, string>();
  const samples: Sample[] = [];
  for (const line of body.split('\n')) {
    if (line === '' || line.startsWith('# HELP ')) continue;
    const type = /^# TYPE (\S+) (\S+)$/.exec(line);
    if (type !== null) {
      expect(
        types.has(defined(type[1])),
        `${type[1]} has a single TYPE line`
      ).toBe(false);
      types.set(defined(type[1]), defined(type[2]));
      continue;
    }
    const sample = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? \S+$/.exec(line);
    expect(sample, `"${line}" is a sample line`).not.toBeNull();
    if (sample === null) continue;
    const labels = [
      ...(sample[2] ?? '').matchAll(
        /([a-zA-Z_][a-zA-Z0-9_]*)="(?:[^"\\]|\\.)*"/g
      ),
    ];
    samples.push({
      line,
      name: defined(sample[1]),
      labels: labels.map((match) => defined(match[1])),
    });
  }
  return { types, samples };
}

/**
 * The family a sample belongs to, and the labels its type adds: a
 * histogram's `_bucket`, `_sum` and `_count` series (`le` on the buckets), a
 * summary's quantiles and its `_sum` and `_count`.
 */
function familyOf(
  sample: Sample,
  types: ReadonlyMap<string, string>
): { family: string; added: readonly string[] } | undefined {
  const type = types.get(sample.name);
  if (type === 'summary') return { family: sample.name, added: ['quantile'] };
  if (type !== undefined) return { family: sample.name, added: [] };
  const suffix = /^(.*)_(bucket|sum|count)$/.exec(sample.name);
  if (suffix === null) return undefined;
  const parentType = types.get(defined(suffix[1]));
  if (parentType === 'histogram') {
    return {
      family: defined(suffix[1]),
      added: suffix[2] === 'bucket' ? ['le'] : [],
    };
  }
  if (parentType === 'summary' && suffix[2] !== 'bucket')
    return { family: defined(suffix[1]), added: [] };
  return undefined;
}

const quiet = { info: () => undefined, warn: () => undefined };

/** The metrics plugin and route with every optional source a process can have. */
async function buildFullApp(
  telemetry: EventTelemetry
): Promise<FastifyInstance> {
  bootMlDsaBackend({
    log: quiet,
    enabledSignatureAlgorithms: ['EdDSA', 'ML-DSA-65'],
    holdsSigner: true,
    setting: 'typescript',
    status: {
      state: 'absent',
      expected: ['qauth-crypto-native.linux-x64-gnu.node'],
    },
  });
  const app = Fastify({ logger: false });
  app.decorate('repositories', {
    events: { oldestUnreadEventAge: async () => 0 },
    eventRetention: {
      oldestEventTimes: async () => ({ user: null, admin: null }),
    },
  } as unknown as FastifyInstance['repositories']);
  app.decorate('egress', {
    keyExchanges: () => ({ jwks: { X25519MLKEM768: 1 } }),
  } as unknown as FastifyInstance['egress']);
  app.decorate('eventTelemetry', telemetry);
  await app.register(metricsPlugin);
  await app.register(metricsRoute);

  const delivery = registerDeliveryMetrics(app.metrics.registry, {
    store: {
      pendingByKind: async () => ({ webhook: 1 }),
      deliveryLagSeconds: async () => 0,
    },
    kinds: ['webhook', 'ssf'],
    now: () => Date.now(),
    warn: () => undefined,
    signerHeld: () => undefined,
  });

  // One series of every labelled family, with all its labels.
  delivery.attempt('webhook', 'delivered');
  app.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'authorization_code',
  });
  app.metrics.jobRuns.inc({ job: 'purge-expired', result: 'success' });
  app.metrics.eventsRetentionDeleted.inc({ category: 'user' });
  app.metrics.sessionCacheLookups.inc({ result: 'hit' });
  app.metrics.sessionPostgresReads.inc({ result: 'ok' });
  app.metrics.sessionLastSeenWrites.inc({ result: 'written' });
  app.metrics.breachedPasswordChecks.inc({
    source: 'local',
    result: 'failed',
    reason: 'x',
  });
  app.metrics.signerRefusals.inc({
    role: 'web',
    operation: 'signJws',
    reason: 'not_allowed',
  });
  app.metrics.internalPeerRefusals.inc({ reason: 'denied' });
  app.metrics.firstPartySteps.inc({
    step: 'initial',
    outcome: 'redirect_to_web',
  });
  app.metrics.securityNotices.inc({
    notice: 'password_changed',
    result: 'sent',
  });
  return app;
}

describe('the /metrics surface (#801)', () => {
  let telemetry: EventTelemetry | undefined;

  afterEach(async () => {
    await telemetry?.shutdown();
    telemetry = undefined;
    resetSignatureBackends();
    resetMlDsaBackendBoot();
  });

  it('serves the same metric names, types and label names', async () => {
    telemetry = createEventTelemetry(
      { enabled: true, serviceName: 'qauth-test', exporterTimeoutMillis: 1000 },
      {
        log: quiet as unknown as FastifyBaseLogger,
        exporter: new InMemoryLogRecordExporter(),
      }
    );
    if (telemetry === undefined) throw new Error('the export is on');
    const app = await buildFullApp(telemetry);

    const res = await app.inject({ method: 'GET', url: '/metrics' });
    await app.close();

    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toBe(
      'text/plain; version=0.0.4; charset=utf-8'
    );
    const { types, samples } = readScrape(res.body);
    const expected = expectedFamilies();

    // Names and types: nothing missing, nothing renamed, nothing added but
    // the families listed as added.
    expect(
      Object.fromEntries([...types].sort(([a], [b]) => a.localeCompare(b)))
    ).toEqual(
      Object.fromEntries(
        expected
          .map(([name, type]) => [name, type] as const)
          .sort(([a], [b]) => a.localeCompare(b))
      )
    );

    // Labels: every series carries its family's label names, and the default one.
    const labelsOf = new Map(
      expected.map(([name, , labels]) => [name, labels])
    );
    const sampled = new Set<string>();
    for (const sample of samples) {
      const owner = familyOf(sample, types);
      expect(owner, `the family of "${sample.line}"`).toBeDefined();
      if (owner === undefined) continue;
      sampled.add(owner.family);
      expect([...sample.labels].sort(), sample.line).toEqual(
        [
          ...(labelsOf.get(owner.family) ?? []),
          ...owner.added,
          DEFAULT_LABEL,
        ].sort()
      );
    }
    // Every QAuth family was read with its labels, not only named.
    expect(
      QAUTH_FAMILIES.map(([name]) => name).filter((name) => !sampled.has(name))
    ).toEqual([]);
  });
});
