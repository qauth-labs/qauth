import { parseChallengeOrigin } from './challenge-frame';
import { parseInteractionApiUrl } from './interaction-api';
import { parseCeremonyLocales } from './locales';
import { parseCeremonyTrustProxy } from './trust-proxy';

/**
 * The ceremony app's settings: the one place its code reads the environment.
 *
 * The app holds no private key and no server secret (ADR-019 Decision 5,
 * #618): it reads each step with the interaction id alone, embeds the CSRF
 * value the step read gives, and the browser posts every answer to the auth
 * server itself. Its one required setting is where the auth server's
 * Interaction API is; the others say how it listens and which proxy it
 * believes, and where a hosted bot challenge's frame is. `config.test.ts`
 * holds the list to this, and fails a setting
 * whose name reads as a secret or a key, or a read of the environment
 * anywhere else in the app's code.
 */

/** The settings the app reads itself, each documented in the app's README. */
export const CEREMONY_SETTINGS = [
  /** Required: the origin of the Interaction API (`interaction-api.ts`). */
  'INTERACTION_API_URL',
  /** The proxies whose `X-Forwarded-*` headers srvx believes (`trust-proxy.ts`). */
  'CEREMONY_TRUST_PROXY',
  /** `on` installs the test locale for the browser checks (`locales.ts`). */
  'CEREMONY_PSEUDO_LOCALE',
  /** The origin of the challenge host a hosted bot challenge runs on (`challenge-frame.ts`). */
  'CEREMONY_CHALLENGE_ORIGIN',
] as const;

/**
 * Whether this is Vite's dev server (`nx dev ceremony-app`), which Vite fixes
 * when it builds the code; `false` in the built server.
 */
export const DEV_SERVER: boolean = import.meta.env.DEV;

/** The settings srvx reads itself when the server starts: where it listens. */
export const SERVER_SETTINGS = ['PORT', 'HOST'] as const;

export type CeremonySetting = (typeof CEREMONY_SETTINGS)[number];

/** The environment as the app reads it: its settings only. */
export type CeremonyEnvironment = Readonly<
  Partial<Record<CeremonySetting, string>>
>;

export interface CeremonyConfig {
  /** The origin of the Interaction API: an `http` or `https` origin with no credentials. */
  readonly interactionApiUrl: string;
  /** srvx's `trustProxy`: `false`, or the proxies' addresses. */
  readonly trustProxy: false | string[];
  /** The locales the pages can be shown in. */
  readonly locales: readonly string[];
  /** The challenge host's origin, when a hosted bot challenge may run (#1021). */
  readonly challengeOrigin?: string;
}

/** The app's settings from the process's environment. */
export function processEnvironment(): CeremonyEnvironment {
  const env: Partial<Record<CeremonySetting, string>> = {};
  for (const name of CEREMONY_SETTINGS) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return env;
}

/**
 * The app's configuration, checked.
 *
 * @throws Error naming the first problem; `node-entry.ts` then stops before
 *   listening.
 */
export function readCeremonyConfig(
  env: CeremonyEnvironment = processEnvironment()
): CeremonyConfig {
  const challengeOrigin = parseChallengeOrigin(env.CEREMONY_CHALLENGE_ORIGIN);
  return {
    interactionApiUrl: parseInteractionApiUrl(env.INTERACTION_API_URL),
    trustProxy: parseCeremonyTrustProxy(env.CEREMONY_TRUST_PROXY),
    locales: parseCeremonyLocales(env.CEREMONY_PSEUDO_LOCALE),
    ...(challengeOrigin === undefined ? {} : { challengeOrigin }),
  };
}

/** `INTERACTION_API_URL` of the process's environment, checked: where a page reads its step. */
export function interactionApiUrl(): string {
  return parseInteractionApiUrl(processEnvironment().INTERACTION_API_URL);
}

/**
 * `CEREMONY_CHALLENGE_ORIGIN` of the process's environment, checked: the
 * challenge host a hosted bot challenge's page frames, or `undefined`.
 */
export function challengeOrigin(): string | undefined {
  return parseChallengeOrigin(processEnvironment().CEREMONY_CHALLENGE_ORIGIN);
}
