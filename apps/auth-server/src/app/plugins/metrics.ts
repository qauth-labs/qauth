import {
  collectDefaultMetrics,
  Counter,
  Gauge,
  Registry,
} from '@prometheus-io/client';
import { isPostQuantumTlsGroup } from '@qauth-labs/core-crypto';
import { hasRepository } from '@qauth-labs/fastify-plugin-db';
import {
  mlDsaBackendReport,
  mlDsaSignatureCount,
} from '@qauth-labs/fastify-plugin-signer';
import type { FastifyInstance, FastifyPluginOptions } from 'fastify';
import fp from 'fastify-plugin';

/**
 * Application metrics exposed to Prometheus.
 *
 * Decorated onto the Fastify instance as `fastify.metrics` so routes and helpers
 * can increment counters without importing a global singleton. The `registry`
 * is what the internal listener's `GET /internal/metrics` route serialises
 * (#123, #500).
 */
export interface AppMetrics {
  /** The `@prometheus-io/client` registry backing `GET /internal/metrics`. */
  registry: Registry;
  /**
   * Tokens issued (#123, #126). Labelled by `type` = `access` | `refresh` and
   * `grant_type` (e.g. `authorization_code`, `refresh_token`,
   * `client_credentials`, `token-exchange`).
   */
  tokensIssued: Counter<'type' | 'grant_type'>;
  /**
   * Client-secret checks refused with 503 before any hash was computed,
   * because `PASSWORD_HASH_QUEUE_LIMIT` of them were already waiting
   * (#751).
   */
  clientSecretChecksShed: Counter;
  /**
   * Background job runs (ADR-019 Decision 8). Labelled by `job` (the job's
   * name) and `result` = `success` | `failure` | `timeout`. A run skipped
   * because another node holds the job's lock is not counted; a lock that
   * cannot be taken counts as a `failure`.
   */
  jobRuns: Counter<'job' | 'result'>;
  /**
   * Events the retention job deleted (#536), by `category` = `user` |
   * `admin`.
   */
  eventsRetentionDeleted: Counter<'category'>;
  /**
   * Browser session cache reads (ADR-019 Decision 3, #469). Labelled by
   * `result` = `hit` | `miss` | `revoked` | `error`; hits over all reads is the
   * cache hit rate.
   */
  sessionCacheLookups: Counter<'result'>;
  /** Postgres reads of a browser session (#469), by `result` = `ok` | `error`. */
  sessionPostgresReads: Counter<'result'>;
  /**
   * Conditional `last_seen_at` updates of a browser session (#469), by
   * `result` = `written` | `skipped` (another node wrote first) | `error`.
   */
  sessionLastSeenWrites: Counter<'result'>;
  /**
   * Breach-list checks of a password (#635), by `source` = `local` |
   * `k_anonymity`, `result` = `listed` | `not_listed` | `failed`, and
   * `reason` for a failure (`not_configured`, `list_not_loaded`,
   * `lookup_blocked`, `lookup_failed`, `bad_response`), else empty. A realm
   * whose source is `off` checks nothing and counts nothing.
   */
  breachedPasswordChecks: Counter<'source' | 'result' | 'reason'>;
  /**
   * Calls the signer service refused a peer (#497), on a process that serves
   * it: by the peer's `role`, the `operation`, and `reason` = `not_allowed`
   * (the role's grant does not allow the call) | `rate_limited` (the peer
   * called faster than its rate) | `in_flight` (the peer had as many calls
   * running as one peer may).
   */
  signerRefusals: Counter<'role' | 'operation' | 'reason'>;
  /**
   * Requests the internal listener refused because their peer has no role
   * there (#1859), by `reason` = `no_certificate` | `unknown` (no name of the
   * certificate is in `INTERNAL_PEER_ROLES`) | `ambiguous` (its names map to
   * two roles) | `denied` (`INTERNAL_TLS_DENIED_CERTIFICATES` lists the
   * certificate). The label set is closed.
   */
  internalPeerRefusals: Counter<'reason'>;
  /**
   * Requests the authorization challenge endpoint answered (ADR-017 Decision
   * 11, #646, #665), while `FIRST_PARTY_LOGIN_ENABLED` is on: by the `step`
   * the request started or answered (`initial` for a request that starts a
   * transaction, the FiPA step's name for one that names the step it
   * answers, `continued` for any other later round) and its `outcome`: `code`,
   * `insufficient_authorization`, or the answer's `error` code
   * (`redirect_to_web`, `invalid_request`, `invalid_client`,
   * `unauthorized_client`, …). Both label sets are closed.
   */
  firstPartySteps: Counter<'step' | 'outcome'>;
  /**
   * Security notices to the accounts' owners (#693), by `notice` (its name in
   * the account API's contract) and `result` = `sent` (the mail transport took
   * it) | `failed` | `switched_off` (the realm turned this notice off) |
   * `no_address` (the account has no contact address, so only its security
   * log says it). Both label sets are closed.
   */
  securityNotices: Counter<'notice' | 'result'>;
}

declare module 'fastify' {
  interface FastifyInstance {
    metrics: AppMetrics;
  }
}

export const METRICS_PLUGIN_NAME = '@qauth-labs/metrics';

/**
 * Metrics plugin (#123, #126).
 *
 * Creates an isolated `@prometheus-io/client` {@link Registry} (so tests and multiple
 * instances do not clash on the global default registry), registers default
 * process/Node metrics, and defines the QAuth auth and session counters and, when the
 * database plugin is registered, the event store lag gauge. With the event
 * telemetry on, it also serves that export's drop counter. Decorates the
 * Fastify instance with {@link AppMetrics}.
 */
export const metricsPlugin = fp<FastifyPluginOptions>(
  async (fastify: FastifyInstance) => {
    const registry = new Registry();
    registry.setDefaultLabels({ app: 'auth-server' });

    // Default process/runtime metrics (CPU, memory, event-loop lag, GC, ...).
    collectDefaultMetrics({ register: registry });

    const tokensIssued = new Counter({
      name: 'qauth_tokens_issued_total',
      help: 'Total tokens issued by token type and grant type.',
      labelNames: ['type', 'grant_type'] as const,
      registers: [registry],
    });

    const clientSecretChecksShed = new Counter({
      name: 'qauth_client_secret_checks_shed_total',
      help: 'Client-secret checks refused with 503 because the Argon2 queue was full.',
      registers: [registry],
    });

    const jobRuns = new Counter({
      name: 'qauth_job_runs_total',
      help: 'Total background job runs by job and outcome.',
      labelNames: ['job', 'result'] as const,
      registers: [registry],
    });

    const eventsRetentionDeleted = new Counter({
      name: 'qauth_events_retention_deleted_total',
      help: 'Events the retention job deleted, by category.',
      labelNames: ['category'] as const,
      registers: [registry],
    });

    const sessionCacheLookups = new Counter({
      name: 'qauth_session_cache_lookups_total',
      help: 'Browser session cache reads by outcome; hit over all is the cache hit rate.',
      labelNames: ['result'] as const,
      registers: [registry],
    });

    const sessionPostgresReads = new Counter({
      name: 'qauth_session_postgres_reads_total',
      help: 'Postgres reads of a browser session by outcome.',
      labelNames: ['result'] as const,
      registers: [registry],
    });

    const sessionLastSeenWrites = new Counter({
      name: 'qauth_session_last_seen_writes_total',
      help: 'Conditional last-seen updates of a browser session by outcome.',
      labelNames: ['result'] as const,
      registers: [registry],
    });

    const breachedPasswordChecks = new Counter({
      name: 'qauth_breached_password_checks_total',
      help: 'Breach-list checks of a password by source and outcome.',
      labelNames: ['source', 'result', 'reason'] as const,
      registers: [registry],
    });

    const signerRefusals = new Counter({
      name: 'qauth_signer_refusals_total',
      help: 'Calls the signer service refused a peer, by role, operation and reason.',
      labelNames: ['role', 'operation', 'reason'] as const,
      registers: [registry],
    });

    const internalPeerRefusals = new Counter({
      name: 'qauth_internal_peer_refusals_total',
      help: 'Requests the internal listener refused a peer with no role, by reason.',
      labelNames: ['reason'] as const,
      registers: [registry],
    });

    const firstPartySteps = new Counter({
      name: 'qauth_first_party_steps_total',
      help: 'Requests the authorization challenge endpoint answered, by step and outcome.',
      labelNames: ['step', 'outcome'] as const,
      registers: [registry],
    });

    const securityNotices = new Counter({
      name: 'qauth_security_notices_total',
      help: "Security notices to the accounts' owners, by notice and what became of it.",
      labelNames: ['notice', 'result'] as const,
      registers: [registry],
    });

    // The event store's read lag (#457): how long the oldest committed event
    // has been held back from readers by an older transaction still open. It
    // is read from the database at each scrape, so it exists only when the
    // database plugin, registered before this one in the app, is present, and
    // only on a process whose roles read the event store (#495: `delivery`).
    // A failed read reports NaN, not a stale or a reassuring value.
    if (
      fastify.hasDecorator('repositories') &&
      hasRepository(fastify.repositories, 'events')
    ) {
      new Gauge({
        name: 'qauth_events_oldest_unread_age_seconds',
        help: 'Seconds the oldest committed event has been held back from readers by an older open transaction; 0 when none is.',
        registers: [registry],
        async collect() {
          try {
            this.set(await fastify.repositories.events.oldestUnreadEventAge());
          } catch (error) {
            fastify.log.warn(
              { err: error },
              'Could not read the event store lag for /metrics'
            );
            this.set(Number.NaN);
          }
        },
      });
    }

    // The age of each category's oldest event (#536): about the realm's
    // retention while the retention job keeps up, and growing past it when
    // the job stops or a destination holds events back. Read at each scrape,
    // through the retention repository, so it needs a database user that may
    // read events, on a process whose roles load it (#495: `delivery`); a
    // failed read reports NaN.
    if (
      fastify.hasDecorator('repositories') &&
      hasRepository(fastify.repositories, 'eventRetention')
    ) {
      new Gauge({
        name: 'qauth_events_oldest_age_seconds',
        help: "Seconds since each category's oldest stored event was written; 0 when it has none.",
        labelNames: ['category'] as const,
        registers: [registry],
        async collect() {
          try {
            const oldest =
              await fastify.repositories.eventRetention.oldestEventTimes();
            const now = Date.now();
            for (const category of ['user', 'admin'] as const) {
              const time = oldest[category];
              this.set(
                { category },
                time === null ? 0 : Math.max(0, now - time) / 1000
              );
            }
          } catch (error) {
            fastify.log.warn(
              { err: error },
              'Could not read the oldest event ages for /metrics'
            );
            for (const category of ['user', 'admin'] as const) {
              this.set({ category }, Number.NaN);
            }
          }
        },
      });
    }

    // The TLS key exchange of each connection the egress client made (#1188),
    // by the call's purpose and the group the handshake negotiated. A remote
    // server without ML-KEM still answers, over a classical group, and shows
    // here with `post_quantum="false"`. Read from the client's own counts at
    // each scrape: the egress plugin, registered before this one, made the
    // client before the registry existed.
    if (fastify.hasDecorator('egress')) {
      new Counter({
        name: 'qauth_egress_tls_key_exchanges_total',
        help: 'TLS connections the egress client made, by purpose and negotiated key exchange group.',
        labelNames: ['purpose', 'group', 'post_quantum'] as const,
        registers: [registry],
        collect() {
          this.reset();
          for (const [purpose, byGroup] of Object.entries(
            fastify.egress.keyExchanges()
          )) {
            for (const [group, count] of Object.entries(byGroup)) {
              this.inc(
                {
                  purpose,
                  group,
                  post_quantum: String(isPostQuantumTlsGroup(group)),
                },
                count
              );
            }
          }
        },
      });
    }

    // The ML-DSA backend the boot chose (#1197), for every parameter set it
    // enabled (#1198): one series that names it,
    // and the signatures each backend made, read from the boot step's own
    // counts at each scrape. A process not started from `main.ts`, such as a
    // test's app, chose none and has neither.
    if (mlDsaBackendReport() !== undefined) {
      new Gauge({
        name: 'qauth_ml_dsa_backend_info',
        help: 'The ML-DSA backend this process signs and verifies with, its binding checksum check, and whether the process signs; always 1.',
        labelNames: ['backend', 'integrity', 'signs'] as const,
        registers: [registry],
        collect() {
          this.reset();
          const report = mlDsaBackendReport();
          if (report === undefined) return;
          this.set(
            {
              backend: report.backend,
              integrity: report.integrity,
              signs: String(report.signs),
            },
            1
          );
        },
      });
      new Counter({
        name: 'qauth_ml_dsa_signatures_total',
        help: 'ML-DSA signatures this process made, of either parameter set, by backend.',
        labelNames: ['backend'] as const,
        registers: [registry],
        collect() {
          this.reset();
          for (const backend of ['native', 'typescript'] as const) {
            this.inc({ backend }, mlDsaSignatureCount(backend));
          }
        },
      });
    }

    // Event log records the OpenTelemetry export dropped (#541). The export
    // owns the counter, since it exists before this plugin; it is here only
    // when OTEL_EVENTS_ENABLED is on.
    if (fastify.eventTelemetry !== undefined) {
      registry.registerMetric(fastify.eventTelemetry.droppedRecords);
    }

    const metrics: AppMetrics = {
      registry,
      tokensIssued,
      clientSecretChecksShed,
      jobRuns,
      eventsRetentionDeleted,
      sessionCacheLookups,
      sessionPostgresReads,
      sessionLastSeenWrites,
      breachedPasswordChecks,
      signerRefusals,
      internalPeerRefusals,
      firstPartySteps,
      securityNotices,
    };
    fastify.decorate('metrics', metrics);

    fastify.log.debug('Metrics plugin registered');
  },
  {
    name: METRICS_PLUGIN_NAME,
  }
);

export default metricsPlugin;
