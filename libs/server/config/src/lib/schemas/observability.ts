import { z } from 'zod';

/**
 * The longest a realm may make a sign-in wait after repeated wrong passwords,
 * in seconds: one day. The bound came with the admin API's realm policy update
 * (#517, decided 2026-11-01): the wait is started by anyone who knows an
 * identifier, so a long one lets them keep its account out for as long as it
 * lasts.
 */
export const MAX_FAILED_LOGIN_LOCKOUT_SECONDS = 86_400;

/**
 * The floor of the wrong passwords in a row before each attempt waits (#1603,
 * ADR-017 Decision 7): the five of the sign-in engine's password ladder. A
 * realm may set fewer, never more.
 */
export const MAX_FAILED_LOGIN_ATTEMPTS = 5;

/**
 * The floor of the longest wait after repeated wrong passwords, in seconds
 * (#1603, ADR-017 Decision 7): the 15 minutes of the sign-in engine's password
 * ladder. A realm may set a longer one, never a shorter.
 */
export const MIN_FAILED_LOGIN_LOCKOUT_SECONDS = 900;

/**
 * Observability environment configuration schema.
 *
 * Covers structured logging presentation, request-id propagation, the Prometheus
 * metrics endpoint, and the seeds of the password failure ladder (QAuth §3.1.12 / §3.3).
 * `LOG_LEVEL` itself lives on the base schema and is honoured by the pino logger.
 */
export const observabilityEnvSchema = z.object({
  /**
   * Pretty-print logs via `pino-pretty` (human-readable, colourised).
   * Intended for local development only — production should emit JSON for log
   * shippers. Defaults to off; enable with `LOG_PRETTY=true`.
   */
  LOG_PRETTY: z
    .enum(['true', 'false', '1', '0'])
    .default('false')
    .transform((val) => val === 'true' || val === '1'),

  /**
   * Inbound/outbound HTTP header used to carry the request id. On the public
   * listener an incoming value of at most 128 printable ASCII characters,
   * without a space, `"`, `<` or `>`, is propagated onto the request-scoped
   * logger and echoed back on the response so a single request can be traced
   * end to end; any other is replaced by a UUID.
   */
  REQUEST_ID_HEADER: z.string().min(1).default('x-request-id'),

  /**
   * Enable the Prometheus metrics endpoint, `GET /internal/metrics` on the
   * internal listener (#500). Defaults to on, and then every process runs
   * the internal listener; set to `false` to serve no metrics.
   */
  METRICS_ENABLED: z
    .enum(['true', 'false', '1', '0'])
    .default('true')
    .transform((val) => val === 'true' || val === '1'),

  /**
   * The wrong passwords in a row after which each further attempt at an
   * address waits: from 1 to {@link MAX_FAILED_LOGIN_ATTEMPTS}, the floor of
   * the realm policy.
   *
   * This key and the one below seed a new realm's `bruteForce` policies
   * (#528), which the sign-in engine's failure ladder reads from the realm row
   * (#1603); a later change of a key leaves a realm that has its policies as
   * it is.
   */
  FAILED_LOGIN_MAX_ATTEMPTS: z.coerce
    .number()
    .int()
    .min(1)
    .max(MAX_FAILED_LOGIN_ATTEMPTS)
    .default(5),

  /**
   * The longest that wait gets, in seconds: it starts at one second and
   * doubles with each further wrong password. From
   * {@link MIN_FAILED_LOGIN_LOCKOUT_SECONDS}, the floor of the realm policy,
   * to {@link MAX_FAILED_LOGIN_LOCKOUT_SECONDS}.
   */
  FAILED_LOGIN_LOCKOUT_DURATION: z.coerce
    .number()
    .int()
    .min(MIN_FAILED_LOGIN_LOCKOUT_SECONDS)
    .max(MAX_FAILED_LOGIN_LOCKOUT_SECONDS)
    .default(900),
});

/**
 * Observability environment configuration type.
 */
export type ObservabilityEnv = z.infer<typeof observabilityEnvSchema>;
